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
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	ErrNotGitRepo      = errors.New("not a git repository")
	ErrGitLookupFailed = errors.New("git lookup failed")
	validCommitRef     = regexp.MustCompile(`^[0-9a-fA-F]{4,64}$`)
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
	DefaultBranch string          `json:"default_branch,omitempty"`
	AheadBase     *int            `json:"ahead_base,omitempty"`
	BehindBase    *int            `json:"behind_base,omitempty"`
	UpstreamGone  bool            `json:"upstream_gone,omitempty"`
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
	IsDefault         bool   `json:"is_default,omitempty"`
	AheadBase         *int   `json:"ahead_base,omitempty"`
	BehindBase        *int   `json:"behind_base,omitempty"`
	AheadUpstream     *int   `json:"ahead_upstream,omitempty"`
	BehindUpstream    *int   `json:"behind_upstream,omitempty"`
	UpstreamGone      bool   `json:"upstream_gone,omitempty"`
}

type GitBranchesResponse struct {
	Current       string      `json:"current"`
	DefaultBranch string      `json:"default_branch,omitempty"`
	Branches      []GitBranch `json:"branches"`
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
	// Verify the target directory exists and is readable before running git so
	// OS permission errors (e.g. macOS TCC on external volumes or Desktop/Documents)
	// are surfaced as 403 instead of being misreported as "not a git repository".
	dirFile, openErr := os.Open(clean)
	if openErr != nil {
		return "", openErr
	}
	info, statErr := dirFile.Stat()
	if statErr == nil && info.IsDir() {
		// On macOS, os.Open on a TCC-protected directory can succeed until ReadDir
		// or chdir is attempted; read at most one entry to surface EPERM early.
		if _, readErr := dirFile.ReadDir(1); readErr != nil && !errors.Is(readErr, io.EOF) {
			_ = dirFile.Close()
			return "", readErr
		}
	}
	_ = dirFile.Close()
	if statErr != nil {
		return "", statErr
	}
	if !info.IsDir() {
		return "", ErrNotGitRepo
	}

	out, stderr, err := runGitReadOnly(ctx, clean, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", classifyGitLookupError(stderr, err)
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

func classifyGitLookupError(stderr string, err error) error {
	if errors.Is(err, exec.ErrNotFound) {
		return err
	}
	trimmed := strings.TrimSpace(stderr)
	lower := strings.ToLower(trimmed)
	switch {
	case strings.Contains(lower, "operation not permitted") || strings.Contains(lower, "permission denied"):
		return os.ErrPermission
	case strings.Contains(lower, "not a git repository"):
		return ErrNotGitRepo
	case trimmed != "":
		return fmt.Errorf("%w: %s", ErrGitLookupFailed, trimmed)
	default:
		return ErrNotGitRepo
	}
}

func (s *Server) handleGitStatus(w http.ResponseWriter, r *http.Request) {
	rawPath := r.URL.Query().Get("path")
	summaryOnly := parseBoolQuery(r, "summary")
	root, err := s.resolveGitRoot(r.Context(), rawPath)
	if err != nil {
		if errors.Is(err, ErrNotGitRepo) {
			writeJSON(w, http.StatusOK, GitStatusResponse{IsRepo: false})
			return
		}
		writeGitLookupError(w, err)
		return
	}

	// Lightweight summary mode for session badges skips log, default-branch, and divergence lookups.
	if summaryOnly {
		statusOut, _, statusStderr, statusErr := runGitLimited(r.Context(), root, maxGitStatusBytes, "status", "--porcelain=v2", "--branch", "-uall", "-z")
		if statusErr != nil {
			writeJSONError(w, http.StatusInternalServerError, gitErrMsg(statusStderr, statusErr))
			return
		}
		writeJSON(w, http.StatusOK, parseGitStatusPorcelainV2Z(root, statusOut))
		return
	}

	// Run git status (-z avoids C-quoting), git log, and default-branch lookup concurrently.
	var (
		statusOut, statusStderr string
		statusErr               error
		logOut                  string
		logErr                  error
		defaultName, baseRef    string
		wg                      sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		statusOut, _, statusStderr, statusErr = runGitLimited(r.Context(), root, maxGitStatusBytes, "status", "--porcelain=v2", "--branch", "-uall", "-z")
	}()
	go func() {
		defer wg.Done()
		logOut, _, logErr = runGitReadOnly(r.Context(), root, "log", "-n", "20", "--format=%h%x1f%s%x1f%cr%x1f%an")
	}()
	go func() {
		defer wg.Done()
		defaultName, baseRef = resolveDefaultBranch(r.Context(), root)
	}()
	wg.Wait()

	if statusErr != nil {
		writeJSONError(w, http.StatusInternalServerError, gitErrMsg(statusStderr, statusErr))
		return
	}

	resp := parseGitStatusPorcelainV2Z(root, statusOut)
	if defaultName != "" {
		resp.DefaultBranch = defaultName
	}

	// Enrich current branch with base-branch divergence and gone-upstream detection.
	needBaseDiv := baseRef != "" && resp.Branch != "" && resp.Branch != "(detached)" && resp.Branch != defaultName
	needUpstreamCheck := resp.Branch != "" && resp.Branch != "(detached)" && !statusHasBranchAB(statusOut)
	if needBaseDiv || needUpstreamCheck {
		var enrichWG sync.WaitGroup
		if needBaseDiv {
			enrichWG.Add(1)
			go func() {
				defer enrichWG.Done()
				if ahead, behind, ok := gitRevListDivergence(r.Context(), root, baseRef, "HEAD"); ok {
					resp.AheadBase = &ahead
					resp.BehindBase = &behind
				}
			}()
		}
		if needUpstreamCheck {
			enrichWG.Add(1)
			go func() {
				defer enrichWG.Done()
				upOut, _, upErr := runGitReadOnly(
					r.Context(),
					root,
					"for-each-ref",
					"--format=%(upstream:short)%1f%(upstream:track)",
					"refs/heads/"+resp.Branch,
				)
				if upErr != nil {
					return
				}
				line := strings.TrimRight(upOut, "\r\n")
				if line == "" {
					return
				}
				parts := strings.SplitN(line, gitFieldSep, 2)
				upstream := strings.TrimSpace(parts[0])
				track := ""
				if len(parts) == 2 {
					track = parts[1]
				}
				if upstream != "" && resp.Upstream == "" {
					resp.Upstream = upstream
				}
				_, _, gone := parseUpstreamTrack(upstream != "", track)
				if gone {
					resp.UpstreamGone = true
				}
			}()
		}
		enrichWG.Wait()
	}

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
		lstatInfo, err := os.Lstat(target)
		if err != nil {
			writeFSError(w, err)
			return
		}
		if lstatInfo.Mode()&os.ModeSymlink != 0 || !lstatInfo.Mode().IsRegular() {
			writeJSONError(w, http.StatusBadRequest, "untracked path is not a regular file")
			return
		}
		// Open with O_NONBLOCK and verify the opened fd via f.Stat() to prevent
		// Stat->Open TOCTOU races or blocking on a FIFO swap.
		f, err := os.OpenFile(target, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			writeFSError(w, err)
			return
		}
		defer f.Close()

		info, err := f.Stat()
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

type gitFetchRequest struct {
	Path  string `json:"path"`
	Prune *bool  `json:"prune,omitempty"`
}

func (s *Server) handleGitFetch(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[gitFetchRequest](w, r, 16*1024, false)
	if !ok {
		return
	}
	root, err := s.resolveGitRoot(r.Context(), req.Path)
	if err != nil {
		writeGitLookupError(w, err)
		return
	}

	prune := true
	if req.Prune != nil {
		prune = *req.Prune
	}

	args := []string{"fetch"}
	if prune {
		args = append(args, "--prune")
	}

	out, stderr, err := runGitWithTimeout(r.Context(), defaultGitNetTimeout, root, args...)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, gitErrMsg(stderr, err))
		return
	}
	raw := strings.TrimSpace(out + "\n" + stderr)
	writeJSON(w, http.StatusOK, GitActionResponse{
		Output:  raw,
		Summary: summarizeGitFetchOutput(raw),
	})
}

func summarizeGitFetchOutput(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "Fetched · up to date"
	}

	updatedCount := 0
	newCount := 0
	prunedCount := 0
	for _, line := range strings.Split(trimmed, "\n") {
		l := strings.TrimSpace(line)
		switch {
		case strings.Contains(l, "[deleted]"):
			prunedCount++
		case strings.Contains(l, "[new branch]") || strings.Contains(l, "[new tag]"):
			newCount++
		case strings.Contains(l, " -> ") && (strings.Contains(l, "..") || strings.HasPrefix(l, "+ ")):
			updatedCount++
		}
	}

	parts := make([]string, 0, 3)
	if updatedCount > 0 {
		parts = append(parts, fmt.Sprintf("%d updated", updatedCount))
	}
	if newCount > 0 {
		parts = append(parts, fmt.Sprintf("%d new", newCount))
	}
	if prunedCount > 0 {
		parts = append(parts, fmt.Sprintf("%d pruned", prunedCount))
	}
	if len(parts) > 0 {
		return "Fetched · " + strings.Join(parts, ", ")
	}
	return "Fetched latest refs"
}

func statusHasBranchAB(raw string) bool {
	for _, tok := range strings.Split(raw, "\x00") {
		if strings.HasPrefix(tok, "# branch.ab ") {
			return true
		}
	}
	return false
}

// resolveDefaultBranch returns the display name of the repository's default branch
// (e.g. "main" or "master") and the git ref to compare divergence against (preferring
// the remote-tracking ref when available so divergence reflects the latest fetched base).
func resolveDefaultBranch(ctx context.Context, root string) (displayName string, baseRef string) {
	if out, _, err := runGitReadOnly(ctx, root, "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"); err == nil {
		ref := strings.TrimSpace(out)
		if strings.HasPrefix(ref, "refs/remotes/origin/") {
			name := strings.TrimPrefix(ref, "refs/remotes/origin/")
			if name != "" {
				if _, _, verifyErr := runGitReadOnly(ctx, root, "rev-parse", "--verify", "--quiet", ref); verifyErr == nil {
					return name, ref
				}
				localRef := "refs/heads/" + name
				if _, _, verifyErr := runGitReadOnly(ctx, root, "rev-parse", "--verify", "--quiet", localRef); verifyErr == nil {
					return name, localRef
				}
			}
		}
	}

	// Fallback: inspect common default branch refs in one git call.
	out, _, err := runGitReadOnly(
		ctx,
		root,
		"for-each-ref",
		"--format=%(refname)",
		"refs/remotes/origin/main",
		"refs/remotes/origin/master",
		"refs/heads/main",
		"refs/heads/master",
	)
	if err != nil {
		return "", ""
	}
	present := make(map[string]bool)
	for _, line := range splitNonEmptyLines(out) {
		present[strings.TrimSpace(line)] = true
	}
	for _, cand := range []string{"main", "master"} {
		remoteRef := "refs/remotes/origin/" + cand
		localRef := "refs/heads/" + cand
		if present[remoteRef] {
			return cand, remoteRef
		}
		if present[localRef] {
			return cand, localRef
		}
	}
	return "", ""
}

func parseUpstreamTrack(hasUpstream bool, rawTrack string) (ahead *int, behind *int, gone bool) {
	if !hasUpstream {
		return nil, nil, false
	}
	trimmed := strings.TrimSpace(rawTrack)
	trimmed = strings.TrimPrefix(trimmed, "[")
	trimmed = strings.TrimSuffix(trimmed, "]")
	trimmed = strings.TrimSpace(trimmed)

	a := 0
	b := 0
	if trimmed != "" {
		for _, part := range strings.Split(trimmed, ",") {
			p := strings.TrimSpace(part)
			switch {
			case p == "gone":
				gone = true
			case strings.HasPrefix(p, "ahead "):
				if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(p, "ahead "))); err == nil && n >= 0 {
					a = n
				}
			case strings.HasPrefix(p, "behind "):
				if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(p, "behind "))); err == nil && n >= 0 {
					b = n
				}
			}
		}
	}
	if gone {
		return nil, nil, true
	}
	return &a, &b, false
}

// gitRevListDivergence computes commits ahead of and behind baseRef for targetRef.
func gitRevListDivergence(ctx context.Context, root, baseRef, targetRef string) (ahead int, behind int, ok bool) {
	out, _, err := runGitReadOnly(ctx, root, "rev-list", "--left-right", "--count", baseRef+"..."+targetRef)
	if err != nil {
		return 0, 0, false
	}
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) != 2 {
		return 0, 0, false
	}
	behindVal, err1 := strconv.Atoi(fields[0])
	aheadVal, err2 := strconv.Atoi(fields[1])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return aheadVal, behindVal, true
}

const (
	maxBranchDivergenceCount   = 100
	branchDivergenceMaxWorkers = 6
)

func (s *Server) handleGitBranches(w http.ResponseWriter, r *http.Request) {
	root, err := s.resolveGitRoot(r.Context(), r.URL.Query().Get("path"))
	if err != nil {
		writeGitLookupError(w, err)
		return
	}

	var (
		branchOut, branchStderr string
		branchErr               error
		defaultName, baseRef    string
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
			"--format=%(HEAD)%1f%(refname:short)%1f%(upstream:short)%1f%(committerdate:relative)%1f%(contents:subject)%1f%(upstream:track)",
		)
	}()
	go func() {
		defer wg.Done()
		defaultName, baseRef = resolveDefaultBranch(r.Context(), root)
	}()
	wg.Wait()

	if branchErr != nil {
		writeJSONError(w, http.StatusInternalServerError, gitErrMsg(branchStderr, branchErr))
		return
	}

	mergedTarget := baseRef
	if mergedTarget == "" {
		mergedTarget = "HEAD"
	}
	mergedOut, _, mergedErr := runGitReadOnly(r.Context(), root, "branch", "--merged", mergedTarget, "--format=%(refname:short)")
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
		parts := strings.SplitN(line, gitFieldSep, 6)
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
		track := ""
		if len(parts) >= 6 {
			track = parts[5]
		}

		isDef := defaultName != "" && name == defaultName
		aheadUp, behindUp, gone := parseUpstreamTrack(upstream != "", track)
		entry := GitBranch{
			Name:              name,
			Current:           isCurrent,
			Upstream:          upstream,
			LastCommitTime:    lastCommitTime,
			LastCommitSubject: lastCommitSubject,
			Merged:            !isCurrent && !isDef && mergedSet[name],
			IsDefault:         isDef,
			AheadUpstream:     aheadUp,
			BehindUpstream:    behindUp,
			UpstreamGone:      gone,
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

	// Compute ahead/behind vs the default base ref for non-default branches with bounded concurrency.
	if baseRef != "" && len(branches) > 0 {
		type divJob struct {
			idx  int
			name string
		}
		jobs := make([]divJob, 0, len(branches))
		for i := range branches {
			if branches[i].IsDefault {
				continue
			}
			jobs = append(jobs, divJob{idx: i, name: branches[i].Name})
			if len(jobs) >= maxBranchDivergenceCount {
				break
			}
		}
		if len(jobs) > 0 {
			workers := branchDivergenceMaxWorkers
			if len(jobs) < workers {
				workers = len(jobs)
			}
			jobCh := make(chan divJob, len(jobs))
			for _, j := range jobs {
				jobCh <- j
			}
			close(jobCh)

			var divWG sync.WaitGroup
			for wIdx := 0; wIdx < workers; wIdx++ {
				divWG.Add(1)
				go func() {
					defer divWG.Done()
					for job := range jobCh {
						if ahead, behind, ok := gitRevListDivergence(r.Context(), root, baseRef, "refs/heads/"+job.name); ok {
							a, b := ahead, behind
							branches[job.idx].AheadBase = &a
							branches[job.idx].BehindBase = &b
						}
					}
				}()
			}
			divWG.Wait()
		}
	}

	writeJSON(w, http.StatusOK, GitBranchesResponse{
		Current:       current,
		DefaultBranch: defaultName,
		Branches:      branches,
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
	case os.IsPermission(err):
		if runtime.GOOS == "darwin" {
			writeJSONError(w, http.StatusForbidden, "permission denied — if this folder is on an external drive or protected macOS folder, grant runneld Full Disk Access in System Settings → Privacy & Security and restart runneld")
			return
		}
		writeJSONError(w, http.StatusForbidden, "permission denied")
	case os.IsNotExist(err):
		writeJSONError(w, http.StatusNotFound, "directory not found")
	case errors.Is(err, exec.ErrNotFound):
		writeJSONError(w, http.StatusServiceUnavailable, "git is not installed or not on runneld's PATH")
	case errors.Is(err, ErrGitLookupFailed):
		msg := strings.TrimSpace(strings.TrimPrefix(err.Error(), ErrGitLookupFailed.Error()+":"))
		if msg == "" {
			msg = "git lookup failed"
		}
		writeJSONError(w, http.StatusBadRequest, msg)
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
