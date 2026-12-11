package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotGitRepo     = errors.New("not a git repository")
	validCommitRef    = regexp.MustCompile(`^[0-9a-fA-F]{4,64}$`)
	validBranchNameRe = regexp.MustCompile(`^[a-zA-Z0-9._/@-]{1,128}$`)
	gitRemoteURLRe    = regexp.MustCompile(`https?://[^\s<>"]+`)
	gitPushRefRe      = regexp.MustCompile(`(?m)^\s*(?:\*\s+\[new branch\]|[0-9a-fA-F]+\.\.\.?[0-9a-fA-F]+)\s+\S+\s+->\s+(\S+)`)
)

const (
	maxDiffBytes         = 1024 * 1024     // 1 MB diff cap
	maxGitOutputBytes    = 2 * 1024 * 1024 // 2 MB cap for general git subprocess output
	maxGitStatusBytes    = 4 * 1024 * 1024 // 4 MB cap for git status porcelain output
	maxGitStatusEntries  = 5000            // Per-section entry cap matching /fs/list
	defaultGitTimeout    = 15 * time.Second
	defaultGitNetTimeout = 60 * time.Second
	gitFieldSep          = "\x1f"
)

type GitFileStatus struct {
	Path   string `json:"path"`
	Status string `json:"status"`
}

type GitCommit struct {
	Hash         string `json:"hash"`
	Subject      string `json:"subject"`
	RelativeTime string `json:"relative_time"`
	Author       string `json:"author"`
}

type GitStatusResponse struct {
	IsRepo        bool            `json:"is_repo"`
	Root          string          `json:"root,omitempty"`
	Branch        string          `json:"branch,omitempty"`
	Upstream      string          `json:"upstream,omitempty"`
	Ahead         int             `json:"ahead,omitempty"`
	Behind        int             `json:"behind,omitempty"`
	Staged        []GitFileStatus `json:"staged,omitempty"`
	Unstaged      []GitFileStatus `json:"unstaged,omitempty"`
	Untracked     []GitFileStatus `json:"untracked,omitempty"`
	RecentCommits []GitCommit     `json:"recent_commits,omitempty"`
}

type GitDiffResponse struct {
	Diff      string `json:"diff"`
	Truncated bool   `json:"truncated,omitempty"`
	Binary    bool   `json:"binary,omitempty"`
}

type GitBranch struct {
	Name              string `json:"name"`
	Current           bool   `json:"current"`
	Upstream          string `json:"upstream,omitempty"`
	LastCommitTime    string `json:"last_commit_time,omitempty"`
	LastCommitSubject string `json:"last_commit_subject,omitempty"`
	Merged            bool   `json:"merged,omitempty"`
}

type GitBranchesResponse struct {
	Current  string      `json:"current"`
	Branches []GitBranch `json:"branches"`
}

type GitActionResponse struct {
	Output  string `json:"output"`
	Summary string `json:"summary,omitempty"`
	URL     string `json:"url,omitempty"`
}

func runGitWithTimeout(ctx context.Context, timeout time.Duration, dir string, args ...string) (string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	fullArgs := append([]string{"-C", dir}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	// GIT_LITERAL_PATHSPECS=1 disables pathspec magic/globs (e.g. `:(glob)*`, `*`)
	// so validated relative file paths are always treated strictly as literal paths.
	cmd.Env = cleanSubprocessEnv("GIT_TERMINAL_PROMPT=0", "GIT_LITERAL_PATHSPECS=1")
	stdout := newLimitedBuffer(maxGitOutputBytes)
	stderr := newLimitedBuffer(256 * 1024)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func runGit(ctx context.Context, dir string, args ...string) (string, string, error) {
	return runGitWithTimeout(ctx, defaultGitTimeout, dir, args...)
}

func runGitReadOnly(ctx context.Context, dir string, args ...string) (string, string, error) {
	roArgs := append([]string{"-c", "core.fsmonitor=false"}, args...)
	return runGitWithTimeout(ctx, defaultGitTimeout, dir, roArgs...)
}

func runGitLimited(ctx context.Context, dir string, maxOut int, args ...string) (out string, truncated bool, stderr string, err error) {
	ctx, cancel := context.WithTimeout(ctx, defaultGitTimeout)
	defer cancel()
	fullArgs := append([]string{"-C", dir, "-c", "core.fsmonitor=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Env = cleanSubprocessEnv("GIT_TERMINAL_PROMPT=0", "GIT_LITERAL_PATHSPECS=1")
	outBuf := newLimitedBuffer(maxOut)
	errBuf := newLimitedBuffer(64 * 1024)
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf
	err = cmd.Run()
	return outBuf.String(), outBuf.truncated, errBuf.String(), err
}

func (s *Server) resolveGitRoot(ctx context.Context, rawPath string) (string, error) {
	clean := resolvePath(rawPath, s.homeDir)
	if err := s.checkAllowedPath(clean); err != nil {
		return "", err
	}
	out, _, err := runGitReadOnly(ctx, clean, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", ErrNotGitRepo
	}
	root := strings.TrimSpace(out)
	if root == "" {
		return "", ErrNotGitRepo
	}
	if err := s.checkAllowedPath(root); err != nil {
		return "", err
	}
	return root, nil
}

func (s *Server) handleGitStatus(w http.ResponseWriter, r *http.Request) {
	rawPath := r.URL.Query().Get("path")
	root, err := s.resolveGitRoot(r.Context(), rawPath)
	if err != nil {
		if errors.Is(err, ErrNotGitRepo) {
			writeJSON(w, http.StatusOK, GitStatusResponse{IsRepo: false})
			return
		}
		writeGitLookupError(w, err)
		return
	}

	// Run git status (-z avoids C-quoting) and git log concurrently.
	var (
		statusOut, statusStderr string
		statusErr               error
		logOut                  string
		logErr                  error
		wg                      sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		statusOut, _, statusStderr, statusErr = runGitLimited(r.Context(), root, maxGitStatusBytes, "status", "--porcelain=v2", "--branch", "-uall", "-z")
	}()
	go func() {
		defer wg.Done()
		logOut, _, logErr = runGitReadOnly(r.Context(), root, "log", "-n", "20", "--format=%h%x1f%s%x1f%cr%x1f%an")
	}()
	wg.Wait()

	if statusErr != nil {
		writeJSONError(w, http.StatusInternalServerError, gitErrMsg(statusStderr, statusErr))
		return
	}

	resp := parseGitStatusPorcelainV2Z(root, statusOut)
	if logErr == nil {
		for _, line := range splitNonEmptyLines(logOut) {
			parts := strings.SplitN(line, gitFieldSep, 4)
			if len(parts) == 4 {
				resp.RecentCommits = append(resp.RecentCommits, GitCommit{
					Hash:         parts[0],
					Subject:      parts[1],
					RelativeTime: parts[2],
					Author:       parts[3],
				})
			}
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

func parseGitStatusPorcelainV2Z(root, raw string) GitStatusResponse {
	resp := GitStatusResponse{
		IsRepo:        true,
		Root:          root,
		Staged:        make([]GitFileStatus, 0),
		Unstaged:      make([]GitFileStatus, 0),
		Untracked:     make([]GitFileStatus, 0),
		RecentCommits: make([]GitCommit, 0),
	}

	tokens := strings.Split(raw, "\x00")
	for i := 0; i < len(tokens); i++ {
		rec := tokens[i]
		if rec == "" {
			continue
		}
		switch {
		case strings.HasPrefix(rec, "# branch.head "):
			resp.Branch = strings.TrimPrefix(rec, "# branch.head ")
		case strings.HasPrefix(rec, "# branch.upstream "):
			resp.Upstream = strings.TrimPrefix(rec, "# branch.upstream ")
		case strings.HasPrefix(rec, "# branch.ab "):
			fields := strings.Fields(strings.TrimPrefix(rec, "# branch.ab "))
			if len(fields) == 2 {
				resp.Ahead, _ = strconv.Atoi(strings.TrimPrefix(fields[0], "+"))
				resp.Behind, _ = strconv.Atoi(strings.TrimPrefix(fields[1], "-"))
			}
		case strings.HasPrefix(rec, "? "):
			if len(resp.Untracked) < maxGitStatusEntries {
				p := strings.TrimPrefix(rec, "? ")
				resp.Untracked = append(resp.Untracked, GitFileStatus{Path: p, Status: "?"})
			}
		case strings.HasPrefix(rec, "1 "):
			// 1 <XY> <sub> <mH> <mI> <mW> <hH> <hI> <path>
			parts := strings.SplitN(rec, " ", 9)
			if len(parts) == 9 && len(parts[1]) == 2 {
				xy := parts[1]
				p := parts[8]
				if xy[0] != '.' && len(resp.Staged) < maxGitStatusEntries {
					resp.Staged = append(resp.Staged, GitFileStatus{Path: p, Status: string(xy[0])})
				}
				if xy[1] != '.' && len(resp.Unstaged) < maxGitStatusEntries {
					resp.Unstaged = append(resp.Unstaged, GitFileStatus{Path: p, Status: string(xy[1])})
				}
			}
		case strings.HasPrefix(rec, "2 "):
			// With -z: "2 <XY> <sub> <mH> <mI> <mW> <hH> <hI> <X><score> <path>\0<origPath>\0"
			parts := strings.SplitN(rec, " ", 10)
			if len(parts) == 10 && len(parts[1]) == 2 {
				xy := parts[1]
				p := parts[9]
				if xy[0] != '.' && len(resp.Staged) < maxGitStatusEntries {
					resp.Staged = append(resp.Staged, GitFileStatus{Path: p, Status: string(xy[0])})
				}
				if xy[1] != '.' && len(resp.Unstaged) < maxGitStatusEntries {
					resp.Unstaged = append(resp.Unstaged, GitFileStatus{Path: p, Status: string(xy[1])})
				}
			}
			// Consume the following NUL-separated origPath token.
			if i+1 < len(tokens) {
				i++
			}
		case strings.HasPrefix(rec, "u "):
			parts := strings.SplitN(rec, " ", 11)
			if len(parts) == 11 && len(resp.Unstaged) < maxGitStatusEntries {
				resp.Unstaged = append(resp.Unstaged, GitFileStatus{Path: parts[10], Status: "U"})
			}
		}
	}
	return resp
}

func (s *Server) handleGitDiff(w http.ResponseWriter, r *http.Request) {
	root, err := s.resolveGitRoot(r.Context(), r.URL.Query().Get("path"))
	if err != nil {
		writeGitLookupError(w, err)
		return
	}

	commit := strings.TrimSpace(r.URL.Query().Get("commit"))
	file := strings.TrimSpace(r.URL.Query().Get("file"))
	staged := parseBoolQuery(r, "staged")
	untracked := parseBoolQuery(r, "untracked")

	if commit != "" {
		if !validCommitRef.MatchString(commit) {
			writeJSONError(w, http.StatusBadRequest, "invalid commit hash")
			return
		}
		out, bufTrunc, stderr, err := runGitLimited(r.Context(), root, maxDiffBytes+4096, "show", "--patch", "--stat", commit)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, gitErrMsg(stderr, err))
			return
		}
		writeDiffOutput(w, out, bufTrunc)
		return
	}

	if untracked && file != "" {
		target, err := safeRepoFile(root, file)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		info, err := os.Lstat(target)
		if err != nil {
			writeFSError(w, err)
			return
		}
		if !info.Mode().IsRegular() {
			writeJSONError(w, http.StatusBadRequest, "untracked path is not a regular file")
			return
		}
		if info.Size() > maxDiffBytes {
			writeJSON(w, http.StatusOK, GitDiffResponse{Diff: "", Truncated: true})
			return
		}
		f, err := os.Open(target)
		if err != nil {
			writeFSError(w, err)
			return
		}
		defer f.Close()

		data, err := io.ReadAll(io.LimitReader(f, maxDiffBytes+1))
		if err != nil {
			writeFSError(w, err)
			return
		}
		if len(data) > maxDiffBytes {
			writeJSON(w, http.StatusOK, GitDiffResponse{Diff: "", Truncated: true})
			return
		}
		if isBinaryContent(data) {
			writeJSON(w, http.StatusOK, GitDiffResponse{Binary: true})
			return
		}
		var b strings.Builder
		if len(data) == 0 {
			fmt.Fprintf(&b, "diff --git a/%s b/%s\nnew file\n--- /dev/null\n+++ b/%s\n", file, file, file)
			writeDiffOutput(w, b.String(), false)
			return
		}
		lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
		fmt.Fprintf(&b, "diff --git a/%s b/%s\nnew file\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n", file, file, file, len(lines))
		for _, ln := range lines {
			b.WriteByte('+')
			b.WriteString(ln)
			b.WriteByte('\n')
		}
		writeDiffOutput(w, b.String(), false)
		return
	}

	args := []string{"diff"}
	if staged {
		args = append(args, "--cached")
	}
	if file != "" {
		if _, err := safeRepoFile(root, file); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		args = append(args, "--", file)
	}

	out, bufTrunc, stderr, err := runGitLimited(r.Context(), root, maxDiffBytes+4096, args...)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, gitErrMsg(stderr, err))
		return
	}
	writeDiffOutput(w, out, bufTrunc)
}

func writeDiffOutput(w http.ResponseWriter, raw string, alreadyTruncated bool) {
	trimmed, cut := truncateUTF8(raw, maxDiffBytes)
	writeJSON(w, http.StatusOK, GitDiffResponse{
		Diff:      trimmed,
		Truncated: alreadyTruncated || cut,
	})
}

type gitStageRequest struct {
	Path  string   `json:"path"`
	Files []string `json:"files,omitempty"`
	All   bool     `json:"all,omitempty"`
}

func (s *Server) handleGitStage(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[gitStageRequest](w, r, 64*1024, false)
	if !ok {
		return
	}
	root, err := s.resolveGitRoot(r.Context(), req.Path)
	if err != nil {
		writeGitLookupError(w, err)
		return
	}

	var args []string
	if req.All || len(req.Files) == 0 {
		args = []string{"add", "-A"}
	} else {
		args = []string{"add", "--"}
		for _, f := range req.Files {
			if _, err := safeRepoFile(root, f); err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			args = append(args, f)
		}
	}

	out, stderr, err := runGit(r.Context(), root, args...)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, gitErrMsg(stderr, err))
		return
	}
	writeJSON(w, http.StatusOK, GitActionResponse{Output: strings.TrimSpace(out + stderr)})
}

func (s *Server) handleGitUnstage(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[gitStageRequest](w, r, 64*1024, false)
	if !ok {
		return
	}
	root, err := s.resolveGitRoot(r.Context(), req.Path)
	if err != nil {
		writeGitLookupError(w, err)
		return
	}

	_, _, headErr := runGit(r.Context(), root, "rev-parse", "--verify", "HEAD")
	hasHead := headErr == nil

	var args []string
	if req.All || len(req.Files) == 0 {
		if hasHead {
			args = []string{"reset", "HEAD"}
		} else {
			args = []string{"rm", "--cached", "-r", "."}
		}
	} else {
		if hasHead {
			args = []string{"reset", "HEAD", "--"}
		} else {
			args = []string{"rm", "--cached", "-r", "--"}
		}
		for _, f := range req.Files {
			if _, err := safeRepoFile(root, f); err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			args = append(args, f)
		}
	}

	out, stderr, err := runGit(r.Context(), root, args...)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, gitErrMsg(stderr, err))
		return
	}
	writeJSON(w, http.StatusOK, GitActionResponse{Output: strings.TrimSpace(out + stderr)})
}

type gitDiscardRequest struct {
	Path      string `json:"path"`
	File      string `json:"file"`
	Untracked bool   `json:"untracked,omitempty"`
}

func (s *Server) handleGitDiscard(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[gitDiscardRequest](w, r, 16*1024, false)
	if !ok {
		return
	}
	root, err := s.resolveGitRoot(r.Context(), req.Path)
	if err != nil {
		writeGitLookupError(w, err)
		return
	}
	if _, err := safeRepoFile(root, req.File); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.Untracked {
		// Delegate removal to git clean so tracked files, .git, and symlink targets
		// outside the repository can never be deleted.
		out, stderr, err := runGit(r.Context(), root, "clean", "-fd", "--", req.File)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, gitErrMsg(stderr, err))
			return
		}
		writeJSON(w, http.StatusOK, GitActionResponse{Output: strings.TrimSpace(out + stderr)})
		return
	}

	out, stderr, err := runGit(r.Context(), root, "checkout", "--", req.File)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, gitErrMsg(stderr, err))
		return
	}
	writeJSON(w, http.StatusOK, GitActionResponse{Output: strings.TrimSpace(out + stderr)})
}

type gitCommitRequest struct {
	Path     string `json:"path"`
	Message  string `json:"message"`
	StageAll bool   `json:"stage_all,omitempty"`
}

func (s *Server) handleGitCommit(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[gitCommitRequest](w, r, 64*1024, false)
	if !ok {
		return
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		writeJSONError(w, http.StatusBadRequest, "commit message is required")
		return
	}
	root, err := s.resolveGitRoot(r.Context(), req.Path)
	if err != nil {
		writeGitLookupError(w, err)
		return
	}

	if req.StageAll {
		if _, stderr, err := runGit(r.Context(), root, "add", "-A"); err != nil {
			writeJSONError(w, http.StatusBadRequest, gitErrMsg(stderr, err))
			return
		}
	}

	out, stderr, err := runGit(r.Context(), root, "commit", "-m", msg)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, gitErrMsg(out+"\n"+stderr, err))
		return
	}
	writeJSON(w, http.StatusOK, GitActionResponse{Output: strings.TrimSpace(out)})
}

type gitSyncRequest struct {
	Path string `json:"path"`
}

func (s *Server) handleGitPush(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[gitSyncRequest](w, r, 16*1024, false)
	if !ok {
		return
	}
	root, err := s.resolveGitRoot(r.Context(), req.Path)
	if err != nil {
		writeGitLookupError(w, err)
		return
	}

	// If current branch has no upstream yet, push with -u origin HEAD.
	_, _, upErr := runGit(r.Context(), root, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}")
	var out, stderr string
	if upErr != nil {
		out, stderr, err = runGitWithTimeout(r.Context(), defaultGitNetTimeout, root, "push", "-u", "origin", "HEAD")
	} else {
		out, stderr, err = runGitWithTimeout(r.Context(), defaultGitNetTimeout, root, "push")
	}
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, gitErrMsg(stderr, err))
		return
	}
	raw := strings.TrimSpace(out + "\n" + stderr)
	summary, remoteURL := summarizeGitSyncOutput(true, raw)
	writeJSON(w, http.StatusOK, GitActionResponse{
		Output:  raw,
		Summary: summary,
		URL:     remoteURL,
	})
}

func (s *Server) handleGitPull(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[gitSyncRequest](w, r, 16*1024, false)
	if !ok {
		return
	}
	root, err := s.resolveGitRoot(r.Context(), req.Path)
	if err != nil {
		writeGitLookupError(w, err)
		return
	}

	out, stderr, err := runGitWithTimeout(r.Context(), defaultGitNetTimeout, root, "pull")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, gitErrMsg(stderr, err))
		return
	}
	raw := strings.TrimSpace(out + "\n" + stderr)
	summary, remoteURL := summarizeGitSyncOutput(false, raw)
	writeJSON(w, http.StatusOK, GitActionResponse{
		Output:  raw,
		Summary: summary,
		URL:     remoteURL,
	})
}

func summarizeGitSyncOutput(isPush bool, raw string) (summary string, remoteURL string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if isPush {
			return "Pushed successfully", ""
		}
		return "Already up to date", ""
	}

	// Extract PR/remote link if present on remote: lines.
	for _, line := range strings.Split(trimmed, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "remote:") {
			if match := gitRemoteURLRe.FindString(line); match != "" {
				remoteURL = strings.TrimRight(match, ".,;)")
				break
			}
		}
	}

	lower := strings.ToLower(trimmed)
	if isPush {
		if strings.Contains(lower, "everything up-to-date") {
			return "Everything up to date", remoteURL
		}
		if matches := gitPushRefRe.FindStringSubmatch(trimmed); len(matches) == 2 {
			targetBranch := matches[1]
			if strings.Contains(trimmed, "[new branch]") {
				return "Published branch " + targetBranch, remoteURL
			}
			return "Pushed to " + targetBranch, remoteURL
		}
		if strings.Contains(trimmed, "[new branch]") {
			return "Published new branch", remoteURL
		}
		return "Pushed successfully", remoteURL
	}

	if strings.Contains(lower, "already up to date") || strings.Contains(lower, "already up-to-date") {
		return "Already up to date", remoteURL
	}
	for _, line := range strings.Split(trimmed, "\n") {
		l := strings.TrimSpace(line)
		if strings.Contains(l, "file changed") || strings.Contains(l, "files changed") {
			return "Pulled · " + l, remoteURL
		}
	}
	return "Pulled latest changes", remoteURL
}

func (s *Server) handleGitBranches(w http.ResponseWriter, r *http.Request) {
	root, err := s.resolveGitRoot(r.Context(), r.URL.Query().Get("path"))
	if err != nil {
		writeGitLookupError(w, err)
		return
	}

	var (
		branchOut, branchStderr string
		branchErr               error
		mergedOut               string
		mergedErr               error
		wg                      sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		branchOut, branchStderr, branchErr = runGitReadOnly(
			r.Context(),
			root,
			"branch",
			"--sort=-committerdate",
			"--format=%(HEAD)%1f%(refname:short)%1f%(upstream:short)%1f%(committerdate:relative)%1f%(contents:subject)",
		)
	}()
	go func() {
		defer wg.Done()
		mergedOut, _, mergedErr = runGitReadOnly(r.Context(), root, "branch", "--merged", "HEAD", "--format=%(refname:short)")
	}()
	wg.Wait()

	if branchErr != nil {
		writeJSONError(w, http.StatusInternalServerError, gitErrMsg(branchStderr, branchErr))
		return
	}

	mergedSet := make(map[string]bool)
	if mergedErr == nil {
		for _, line := range splitNonEmptyLines(mergedOut) {
			mergedSet[strings.TrimSpace(line)] = true
		}
	}

	branches := make([]GitBranch, 0)
	var currentBranch *GitBranch
	current := ""
	for _, line := range splitNonEmptyLines(branchOut) {
		parts := strings.SplitN(line, gitFieldSep, 5)
		if len(parts) < 2 {
			continue
		}
		isCurrent := parts[0] == "*"
		name := parts[1]
		upstream := ""
		if len(parts) >= 3 {
			upstream = parts[2]
		}
		lastCommitTime := ""
		if len(parts) >= 4 {
			lastCommitTime = parts[3]
		}
		lastCommitSubject := ""
		if len(parts) >= 5 {
			lastCommitSubject = parts[4]
		}
		entry := GitBranch{
			Name:              name,
			Current:           isCurrent,
			Upstream:          upstream,
			LastCommitTime:    lastCommitTime,
			LastCommitSubject: lastCommitSubject,
			Merged:            !isCurrent && mergedSet[name],
		}
		if isCurrent {
			current = name
			c := entry
			currentBranch = &c
		} else {
			branches = append(branches, entry)
		}
	}
	if currentBranch != nil {
		branches = append([]GitBranch{*currentBranch}, branches...)
	}

	writeJSON(w, http.StatusOK, GitBranchesResponse{
		Current:  current,
		Branches: branches,
	})
}

type gitCheckoutRequest struct {
	Path   string `json:"path"`
	Branch string `json:"branch"`
	Create bool   `json:"create,omitempty"`
}

func isValidBranchName(branch string) bool {
	if branch == "" ||
		strings.HasPrefix(branch, "-") ||
		strings.HasPrefix(branch, "/") ||
		strings.HasSuffix(branch, "/") ||
		strings.HasSuffix(branch, ".") ||
		strings.HasSuffix(branch, ".lock") ||
		strings.Contains(branch, "..") ||
		strings.Contains(branch, "//") ||
		strings.Contains(branch, "@{") ||
		branch == "@" {
		return false
	}
	return validBranchNameRe.MatchString(branch)
}

func (s *Server) handleGitCheckout(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[gitCheckoutRequest](w, r, 16*1024, false)
	if !ok {
		return
	}
	branch := strings.TrimSpace(req.Branch)
	if !isValidBranchName(branch) {
		writeJSONError(w, http.StatusBadRequest, "invalid branch name")
		return
	}
	root, err := s.resolveGitRoot(r.Context(), req.Path)
	if err != nil {
		writeGitLookupError(w, err)
		return
	}

	var args []string
	if req.Create {
		args = []string{"switch", "-c", branch}
	} else {
		args = []string{"switch", branch}
	}

	out, stderr, err := runGit(r.Context(), root, args...)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, gitErrMsg(stderr, err))
		return
	}
	writeJSON(w, http.StatusOK, GitActionResponse{Output: strings.TrimSpace(out + "\n" + stderr)})
}

type gitDeleteBranchRequest struct {
	Path   string `json:"path"`
	Branch string `json:"branch"`
	Force  bool   `json:"force,omitempty"`
}

func (s *Server) handleGitDeleteBranch(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[gitDeleteBranchRequest](w, r, 16*1024, false)
	if !ok {
		return
	}
	branch := strings.TrimSpace(req.Branch)
	if !isValidBranchName(branch) {
		writeJSONError(w, http.StatusBadRequest, "invalid branch name")
		return
	}
	root, err := s.resolveGitRoot(r.Context(), req.Path)
	if err != nil {
		writeGitLookupError(w, err)
		return
	}

	if curOut, _, curErr := runGit(r.Context(), root, "rev-parse", "--abbrev-ref", "HEAD"); curErr == nil {
		if strings.TrimSpace(curOut) == branch {
			writeJSONError(w, http.StatusBadRequest, "cannot delete the currently checked-out branch")
			return
		}
	}

	flag := "-d"
	if req.Force {
		flag = "-D"
	}
	out, stderr, err := runGit(r.Context(), root, "branch", flag, "--", branch)
	if err != nil {
		lowerErr := strings.ToLower(stderr)
		if !req.Force && strings.Contains(lowerErr, "not fully merged") {
			writeJSONError(w, http.StatusConflict, fmt.Sprintf("Branch %q has unmerged commits. Force delete to remove it anyway.", branch))
			return
		}
		writeJSONError(w, http.StatusBadRequest, gitErrMsg(stderr, err))
		return
	}
	writeJSON(w, http.StatusOK, GitActionResponse{
		Output:  strings.TrimSpace(out + "\n" + stderr),
		Summary: fmt.Sprintf("Deleted branch %s", branch),
	})
}

// safeRepoFile validates that rel is a relative path strictly inside root,
// is not inside .git, and does not escape root via symlinks.
func safeRepoFile(root, rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" || filepath.IsAbs(rel) {
		return "", errors.New("invalid relative file path")
	}
	cleanRoot := filepath.Clean(root)
	if evalRoot, err := filepath.EvalSymlinks(cleanRoot); err == nil {
		cleanRoot = evalRoot
	}

	target := filepath.Clean(filepath.Join(cleanRoot, rel))
	diff, err := filepath.Rel(cleanRoot, target)
	if err != nil || diff == "." || diff == ".." || strings.HasPrefix(diff, ".."+string(filepath.Separator)) {
		return "", errors.New("path escapes repository root")
	}

	// Forbid targeting .git (case-insensitively, for APFS/HFS+) or any nested .git directory.
	for _, seg := range strings.Split(filepath.ToSlash(diff), "/") {
		if strings.EqualFold(seg, ".git") {
			return "", errors.New("cannot operate on .git directory")
		}
	}

	// Ensure no parent directory or target symlink escapes cleanRoot.
	canonicalTarget := resolveNearestCanonical(target)
	if !isPathWithin(cleanRoot, canonicalTarget) || canonicalTarget == cleanRoot {
		return "", errors.New("path escapes repository root via symlink")
	}
	return target, nil
}

func writeGitLookupError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotGitRepo):
		writeJSONError(w, http.StatusBadRequest, "not a git repository")
	case errors.Is(err, ErrPathForbidden):
		writeJSONError(w, http.StatusForbidden, "path is outside allowed roots")
	default:
		writeInternalError(w, "git lookup failed", err)
	}
}

func gitErrMsg(stderr string, err error) string {
	trimmed := strings.TrimSpace(stderr)
	if trimmed != "" {
		return trimmed
	}
	return err.Error()
}
