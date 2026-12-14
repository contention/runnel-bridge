package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestUnitAuthMiddlewareAndRateLimit(t *testing.T) {
	const token = "super-long-secret-token-for-unit-tests-1234"
	srv := NewServer(NewTmuxClient("unused"), token)
	handler := srv.Handler()

	// 1. Health endpoint is unauthenticated.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /health, got %d", rec.Code)
	}

	// 2. Query ?token= is rejected by default.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/fs/dirs?token="+token, nil)
	req.RemoteAddr = "10.0.0.1:12345"
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when query token is disabled, got %d", rec.Code)
	}

	// 3. Query ?token= works only when explicitly enabled.
	srvLegacy := NewServer(NewTmuxClient("unused"), token, ServerConfig{AllowQueryToken: true})
	tmpDir := t.TempDir()
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/fs/dirs?path="+url.QueryEscape(tmpDir)+"&token="+token, nil)
	req.RemoteAddr = "10.0.0.2:12345"
	srvLegacy.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 when query token enabled, got %d", rec.Code)
	}

	// 4. Rate limiter locks out an IP after authMaxFailures consecutive 401s.
	for i := 0; i < authMaxFailures; i++ {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/fs/dirs", nil)
		req.RemoteAddr = "192.168.1.99:5555"
		req.Header.Set("Authorization", "Bearer wrong")
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, rec.Code)
		}
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/fs/dirs", nil)
	req.RemoteAddr = "192.168.1.99:5556"
	req.Header.Set("Authorization", "Bearer "+token) // Even valid token is blocked during lockout.
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after lockout, got %d", rec.Code)
	}
}

func TestUnitSafeRepoFileSecurity(t *testing.T) {
	outside := t.TempDir()
	secretFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "sub", "ok.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Symlink inside repo pointing outside repo.
	if err := os.Symlink(outside, filepath.Join(repo, "escape_dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretFile, filepath.Join(repo, "escape_file.txt")); err != nil {
		t.Fatal(err)
	}

	valid := []string{"sub/ok.txt", "newfile.go"}
	for _, rel := range valid {
		if _, err := safeRepoFile(repo, rel); err != nil {
			t.Errorf("expected %q to be valid, got error: %v", rel, err)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"../outside.txt",
		"/etc/passwd",
		".git",
		".git/config",
		".git/HEAD",
		".GIT",
		".GIT/config",
		".Git/HEAD",
		"sub/.git/config",
		"sub/.GIT/HEAD",
		"sub/../../outside.txt",
		"escape_dir",
		"escape_dir/secret.txt",
		"escape_dir/new_outside.txt",
		"escape_file.txt",
	}
	for _, rel := range invalid {
		if p, err := safeRepoFile(repo, rel); err == nil {
			t.Errorf("expected %q to be rejected, got path %q", rel, p)
		}
	}
}

func TestUnitGitDiscardProtectsGitDirAndTrackedFiles(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	repo := t.TempDir()
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	mustGit("init", "-b", "main")
	mustGit("config", "user.name", "Test")
	mustGit("config", "user.email", "test@example.com")

	tracked := filepath.Join(repo, "tracked.txt")
	if err := os.WriteFile(tracked, []byte("keep me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "tracked.txt")
	mustGit("commit", "-m", "init")

	untracked := filepath.Join(repo, "junk.tmp")
	if err := os.WriteFile(untracked, []byte("delete me\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	const token = "unit-test-token-value-1234567890"
	srv := NewServer(NewTmuxClient("unused"), token)
	handler := srv.Handler()

	postDiscard := func(file string, isUntracked bool) *httptest.ResponseRecorder {
		body, _ := json.Marshal(gitDiscardRequest{Path: repo, File: file, Untracked: isUntracked})
		req := httptest.NewRequest(http.MethodPost, "/git/discard", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Attempting to discard .git must be rejected.
	if rec := postDiscard(".git", true); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when discarding .git, got %d", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(repo, ".git")); err != nil {
		t.Fatalf(".git directory should still exist: %v", err)
	}

	// Passing untracked=true for a TRACKED file must NOT delete it (git clean ignores tracked files).
	_ = postDiscard("tracked.txt", true)
	if _, err := os.Stat(tracked); err != nil {
		t.Fatalf("tracked file must not be deleted when untracked=true: %v", err)
	}

	// Passing untracked=true for a genuinely untracked file removes it.
	if rec := postDiscard("junk.tmp", true); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 discarding untracked file, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(untracked); !os.IsNotExist(err) {
		t.Fatalf("expected untracked file to be deleted")
	}
}

func TestUnitFSRootJailReadOnlyAndSymlinkProtection(t *testing.T) {
	allowed := t.TempDir()
	outside := t.TempDir()

	allowedFile := filepath.Join(allowed, "hello.txt")
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(allowedFile, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkInAllowed := filepath.Join(allowed, "sym.txt")
	if err := os.Symlink(outsideFile, symlinkInAllowed); err != nil {
		t.Fatal(err)
	}
	localSymlink := filepath.Join(allowed, "local_sym.txt")
	if err := os.Symlink(allowedFile, localSymlink); err != nil {
		t.Fatal(err)
	}

	const token = "unit-test-token-value-1234567890"
	srv := NewServer(NewTmuxClient("unused"), token, ServerConfig{
		FSRoots: []string{allowed},
	})
	handler := srv.Handler()

	doReq := func(method, target string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, target, rdr)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Reading inside allowed root succeeds.
	if rec := doReq(http.MethodGet, "/fs/file?path="+url.QueryEscape(allowedFile), nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 reading allowed file, got %d", rec.Code)
	}
	// Reading outside allowed root is 403.
	if rec := doReq(http.MethodGet, "/fs/file?path="+url.QueryEscape(outsideFile), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 reading outside root, got %d", rec.Code)
	}
	// Reading symlink inside allowed root that points outside is 403.
	if rec := doReq(http.MethodGet, "/fs/file?path="+url.QueryEscape(symlinkInAllowed), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 reading escaping symlink, got %d", rec.Code)
	}
	// Overwriting a local symlink via PUT /fs/file is rejected.
	if rec := doReq(http.MethodPut, "/fs/file", FileWriteRequest{Path: localSymlink, Content: "x", Force: true}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 overwriting symlink, got %d", rec.Code)
	}

	// Read-only server blocks PUT /fs/file and POST /git/commit.
	roSrv := NewServer(NewTmuxClient("unused"), token, ServerConfig{ReadOnly: true})
	roReq := httptest.NewRequest(http.MethodPut, "/fs/file", strings.NewReader(`{"path":"/tmp/x","content":"a"}`))
	roReq.Header.Set("Authorization", "Bearer "+token)
	roRec := httptest.NewRecorder()
	roSrv.Handler().ServeHTTP(roRec, roReq)
	if roRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 in read-only mode, got %d", roRec.Code)
	}
}

func TestUnitParseGitStatusPorcelainV2Z(t *testing.T) {
	raw := strings.Join([]string{
		"# branch.oid 0123456789abcdef",
		"# branch.head feat/test",
		"# branch.upstream origin/feat/test",
		"# branch.ab +3 -1",
		"1 M. N... 100644 100644 100644 aaa bbb path with spaces/café.swift",
		"1 .M N... 100644 100644 100644 aaa bbb README.md",
		"1 MM N... 100644 100644 100644 aaa bbb both.go",
		"2 R. N... 100644 100644 100644 aaa bbb R100 new name.go",
		"old name.go",
		"u UU N... 100644 100644 100644 100644 aaa bbb ccc conflict.go",
		"? untracked file.txt",
		"",
	}, "\x00")

	resp := parseGitStatusPorcelainV2Z("/repo", raw)
	if !resp.IsRepo || resp.Branch != "feat/test" || resp.Upstream != "origin/feat/test" || resp.Ahead != 3 || resp.Behind != 1 {
		t.Fatalf("unexpected branch header parse: %+v", resp)
	}
	if len(resp.Staged) != 3 {
		t.Fatalf("expected 3 staged entries, got %+v", resp.Staged)
	}
	if resp.Staged[0].Path != "path with spaces/café.swift" || resp.Staged[2].Path != "new name.go" {
		t.Fatalf("unexpected staged paths: %+v", resp.Staged)
	}
	if len(resp.Unstaged) != 3 {
		t.Fatalf("expected 3 unstaged entries (incl conflict), got %+v", resp.Unstaged)
	}
	if resp.Unstaged[2].Status != "U" || resp.Unstaged[2].Path != "conflict.go" {
		t.Fatalf("expected conflict entry, got %+v", resp.Unstaged[2])
	}
	if len(resp.Untracked) != 1 || resp.Untracked[0].Path != "untracked file.txt" {
		t.Fatalf("unexpected untracked entries: %+v", resp.Untracked)
	}
}

func TestUnitTruncateUTF8AndLimitedBuffer(t *testing.T) {
	// Multi-byte emoji (4 bytes each): cutting at 5 bytes must back off to 4 bytes.
	input := "😀😀😀"
	out, truncated := truncateUTF8(input, 5)
	if !truncated || out != "😀" || !utf8.ValidString(out) {
		t.Fatalf("expected valid truncated utf8 '😀', got %q (truncated=%v)", out, truncated)
	}

	lb := newLimitedBuffer(8)
	_, _ = lb.Write([]byte("12345"))
	_, _ = lb.Write([]byte("67890"))
	if !lb.truncated || lb.String() != "12345678" {
		t.Fatalf("unexpected limitedBuffer state: %q truncated=%v", lb.String(), lb.truncated)
	}
}

func TestUnitValidationHelpers(t *testing.T) {
	if isValidSessionName(".") || isValidSessionName("..") || isValidSessionName("-bad") || isValidSessionName("a/b") {
		t.Fatalf("invalid session names should be rejected")
	}
	if !isValidSessionName("dev_1.2-main") {
		t.Fatalf("valid session name rejected")
	}
	if isValidWindowName("") || isValidWindowName("bad\tname") || isValidWindowName("bad\nname") {
		t.Fatalf("invalid window names should be rejected")
	}
	if !isValidWindowName("api server") {
		t.Fatalf("valid window name rejected")
	}
	if isValidBranchName("-flag") || isValidBranchName("a..b") || isValidBranchName("a@{0}") || isValidBranchName("foo.lock") || isValidBranchName("foo/") {
		t.Fatalf("invalid branch names should be rejected")
	}
	if !isValidBranchName("feat/audit-fixes") {
		t.Fatalf("valid branch name rejected")
	}
	if !isSameHostOrigin("https://mac.ts.net:7681", "mac.ts.net:7681", true) {
		t.Fatalf("expected same-host https origin to pass")
	}
	if isSameHostOrigin("http://mac.ts.net:7681", "mac.ts.net:7681", true) {
		t.Fatalf("expected http origin to be rejected when TLS is required")
	}
	if !isSameHostOrigin("http://mac.ts.net:7681", "mac.ts.net:7681", false) {
		t.Fatalf("expected same-host http origin to pass without TLS")
	}
	if isSameHostOrigin("javascript://mac.ts.net:7681", "mac.ts.net:7681", false) {
		t.Fatalf("expected non-http scheme origin to be rejected")
	}
	if isSameHostOrigin("https://evil.example.com", "mac.ts.net:7681", false) {
		t.Fatalf("expected cross-host origin to be rejected")
	}
}

func TestUnitGitBranchesMetadataAndDelete(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	repo := t.TempDir()
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	mustGit("init", "-b", "main")
	mustGit("config", "user.name", "Test")
	mustGit("config", "user.email", "test@example.com")

	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "a.txt")
	mustGit("commit", "-m", "initial commit")

	// Create a merged branch (pointing at same commit as main)
	mustGit("branch", "old/merged-branch")

	// Create an unmerged branch with a new commit
	mustGit("switch", "-c", "feat/unmerged")
	if err := os.WriteFile(filepath.Join(repo, "b.txt"), []byte("work\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "b.txt")
	mustGit("commit", "-m", "unmerged feature work")

	// Switch back to main
	mustGit("switch", "main")

	const token = "unit-test-token-value-1234567890"
	srv := NewServer(NewTmuxClient("unused"), token)
	handler := srv.Handler()

	doReq := func(method, target string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, target, rdr)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Branches endpoint includes current first, merged flags, and commit metadata.
	rec := doReq(http.MethodGet, "/git/branches?path="+url.QueryEscape(repo), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /git/branches, got %d: %s", rec.Code, rec.Body.String())
	}
	var brResp GitBranchesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &brResp); err != nil {
		t.Fatal(err)
	}
	if brResp.Current != "main" || len(brResp.Branches) != 3 {
		t.Fatalf("unexpected branches response: %+v", brResp)
	}
	if !brResp.Branches[0].Current || brResp.Branches[0].Name != "main" {
		t.Fatalf("expected current branch main first, got %+v", brResp.Branches[0])
	}
	byName := map[string]GitBranch{}
	for _, b := range brResp.Branches {
		byName[b.Name] = b
	}
	if !byName["old/merged-branch"].Merged {
		t.Fatalf("expected old/merged-branch to be marked merged: %+v", byName["old/merged-branch"])
	}
	if byName["feat/unmerged"].Merged {
		t.Fatalf("expected feat/unmerged not to be marked merged: %+v", byName["feat/unmerged"])
	}
	if byName["feat/unmerged"].LastCommitSubject != "unmerged feature work" || byName["feat/unmerged"].LastCommitTime == "" {
		t.Fatalf("expected commit metadata on feat/unmerged: %+v", byName["feat/unmerged"])
	}

	// 2. Deleting current branch is rejected with 400.
	rec = doReq(http.MethodPost, "/git/branch/delete", gitDeleteBranchRequest{Path: repo, Branch: "main"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 deleting current branch, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Safe delete succeeds on merged branch.
	rec = doReq(http.MethodPost, "/git/branch/delete", gitDeleteBranchRequest{Path: repo, Branch: "old/merged-branch"})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 deleting merged branch, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Safe delete on unmerged branch returns 409 Conflict.
	rec = doReq(http.MethodPost, "/git/branch/delete", gitDeleteBranchRequest{Path: repo, Branch: "feat/unmerged"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting unmerged branch without force, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Force delete removes unmerged branch.
	rec = doReq(http.MethodPost, "/git/branch/delete", gitDeleteBranchRequest{Path: repo, Branch: "feat/unmerged", Force: true})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 force-deleting unmerged branch, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. Read-only mode blocks branch deletion.
	roSrv := NewServer(NewTmuxClient("unused"), token, ServerConfig{ReadOnly: true})
	roBody, _ := json.Marshal(gitDeleteBranchRequest{Path: repo, Branch: "other"})
	roReq := httptest.NewRequest(http.MethodPost, "/git/branch/delete", bytes.NewReader(roBody))
	roReq.Header.Set("Authorization", "Bearer "+token)
	roRec := httptest.NewRecorder()
	roSrv.Handler().ServeHTTP(roRec, roReq)
	if roRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 in read-only mode, got %d", roRec.Code)
	}
}

func TestUnitSummarizeGitSyncOutput(t *testing.T) {
	pushNew := `Enumerating objects: 12, done.
Counting objects: 100% (12/12), done.
remote: Create a pull request for 'feat/ui' on GitHub by visiting:
remote:      https://github.com/contention/runnel/pull/new/feat/ui
To github.com:contention/runnel.git
 * [new branch]      HEAD -> feat/ui`
	summary, link := summarizeGitSyncOutput(true, pushNew)
	if summary != "Published branch feat/ui" {
		t.Fatalf("unexpected push new summary: %q", summary)
	}
	if link != "https://github.com/contention/runnel/pull/new/feat/ui" {
		t.Fatalf("unexpected PR link: %q", link)
	}

	pushFF := "To github.com:contention/runnel.git\n   1a2b3c4..5d6e7f8  main -> main"
	summary, link = summarizeGitSyncOutput(true, pushFF)
	if summary != "Pushed to main" || link != "" {
		t.Fatalf("unexpected push ff summary=%q link=%q", summary, link)
	}

	summary, _ = summarizeGitSyncOutput(true, "Everything up-to-date")
	if summary != "Everything up to date" {
		t.Fatalf("unexpected up-to-date push summary: %q", summary)
	}

	pullStat := "Updating 1a2b3c4..5d6e7f8\nFast-forward\n git.go | 10 +++++++---\n 1 file changed, 7 insertions(+), 3 deletions(-)"
	summary, _ = summarizeGitSyncOutput(false, pullStat)
	if summary != "Pulled · 1 file changed, 7 insertions(+), 3 deletions(-)" {
		t.Fatalf("unexpected pull stat summary: %q", summary)
	}

	summary, _ = summarizeGitSyncOutput(false, "Already up to date.")
	if summary != "Already up to date" {
		t.Fatalf("unexpected pull up-to-date summary: %q", summary)
	}
}

func TestUnitGitLiteralPathspecsEmptyDiffAndTabSubjects(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	repo := t.TempDir()
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	mustGit("init", "-b", "main")
	mustGit("config", "user.name", "Test Author")
	mustGit("config", "user.email", "test@example.com")

	tracked := filepath.Join(repo, "keep.txt")
	if err := os.WriteFile(tracked, []byte("original\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "keep.txt")
	mustGit("commit", "-m", "subject\twith\ttabs")

	// Modify tracked file and create untracked files (including an empty file).
	if err := os.WriteFile(tracked, []byte("modified\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	untracked := filepath.Join(repo, "untracked.txt")
	if err := os.WriteFile(untracked, []byte("keep-untracked\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	emptyFile := filepath.Join(repo, "empty.txt")
	if err := os.WriteFile(emptyFile, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	const token = "unit-test-token-value-1234567890"
	srv := NewServer(NewTmuxClient("unused"), token)
	handler := srv.Handler()

	doReq := func(method, target string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, target, rdr)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Wildcards and Git magic pathspecs must NOT wipe untracked or tracked files.
	for _, spec := range []string{"*", ":(glob)*"} {
		_ = doReq(http.MethodPost, "/git/discard", gitDiscardRequest{Path: repo, File: spec, Untracked: true})
		_ = doReq(http.MethodPost, "/git/discard", gitDiscardRequest{Path: repo, File: spec, Untracked: false})
	}
	if _, err := os.Stat(untracked); err != nil {
		t.Fatalf("untracked file should not be deleted by pathspec wildcard/magic: %v", err)
	}
	rawKeep, err := os.ReadFile(tracked)
	if err != nil || string(rawKeep) != "modified\n" {
		t.Fatalf("tracked file should not be reverted by pathspec wildcard/magic; got %q err=%v", string(rawKeep), err)
	}

	// 2. Empty untracked file diff should not synthesize a fake '+' line.
	rec := doReq(http.MethodGet, "/git/diff?path="+url.QueryEscape(repo)+"&file=empty.txt&untracked=1", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for empty untracked diff, got %d: %s", rec.Code, rec.Body.String())
	}
	var diffResp GitDiffResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &diffResp); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(diffResp.Diff, "@@ -0,0 +1,1 @@") {
		t.Fatalf("empty untracked file should not generate a phantom hunk: %q", diffResp.Diff)
	}

	// 3. Commit subject containing literal tabs parses cleanly in /git/status and /git/branches.
	rec = doReq(http.MethodGet, "/git/status?path="+url.QueryEscape(repo), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /git/status, got %d", rec.Code)
	}
	var stResp GitStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &stResp); err != nil {
		t.Fatal(err)
	}
	if len(stResp.RecentCommits) != 1 || stResp.RecentCommits[0].Subject != "subject\twith\ttabs" || stResp.RecentCommits[0].Author != "Test Author" {
		t.Fatalf("unexpected commit parse with tabs: %+v", stResp.RecentCommits)
	}
}

func TestUnitFSConflictOnDeleteTrailingJSONAndHeaders(t *testing.T) {
	tmp := t.TempDir()
	deletedPath := filepath.Join(tmp, "gone.txt")

	const token = "unit-test-token-value-1234567890"
	srv := NewServer(NewTmuxClient("unused"), token, ServerConfig{FSRoots: []string{tmp}})
	handler := srv.Handler()

	// 1. PUT with ExpectedSHA256 when file no longer exists must return 409 Conflict.
	body, _ := json.Marshal(FileWriteRequest{
		Path:           deletedPath,
		Content:        "recreated",
		ExpectedSHA256: "deadbeef",
		Force:          false,
	})
	req := httptest.NewRequest(http.MethodPut, "/fs/file", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when file was deleted on disk, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected security headers on JSON response, got %v", rec.Header())
	}

	// 2. Trailing JSON garbage must be rejected with 400.
	badBody := strings.NewReader(`{"path":"` + filepath.ToSlash(deletedPath) + `","content":"ok"} {"extra":1}`)
	req = httptest.NewRequest(http.MethodPut, "/fs/file", badBody)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on trailing JSON garbage, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestUnitAuthRateLimitCapAndTrustProxy(t *testing.T) {
	// 1. Rate limiter enforces maxEntries cap.
	limiter := newAuthRateLimiter()
	limiter.maxEntries = 5
	now := time.Now()
	for i := 0; i < 20; i++ {
		limiter.recordFailure("10.0.0."+strconv.Itoa(i), now.Add(time.Duration(i)*time.Millisecond))
	}
	if len(limiter.entries) > 5 {
		t.Fatalf("expected rate limiter entries to stay <= 5, got %d", len(limiter.entries))
	}

	// 2. TrustProxy extracts X-Forwarded-For only when RemoteAddr is loopback.
	const token = "super-long-secret-token-for-proxy-test-1234"
	srv := NewServer(NewTmuxClient("unused"), token, ServerConfig{TrustProxy: true})
	handler := srv.Handler()

	// Lock out proxied client 203.0.113.10 via 127.0.0.1.
	for i := 0; i < authMaxFailures; i++ {
		req := httptest.NewRequest(http.MethodGet, "/fs/dirs", nil)
		req.RemoteAddr = "127.0.0.1:4444"
		req.Header.Set("X-Forwarded-For", "203.0.113.10")
		req.Header.Set("Authorization", "Bearer wrong")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	}

	// Proxied client 203.0.113.10 is blocked (with Retry-After), while 203.0.113.20 is NOT blocked.
	req := httptest.NewRequest(http.MethodGet, "/fs/dirs", nil)
	req.RemoteAddr = "127.0.0.1:4445"
	req.Header.Set("X-Forwarded-For", "203.0.113.10")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for locked-out proxied client, got %d", rec.Code)
	}
	if ra, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil || ra < 1 || ra > 60 {
		t.Fatalf("expected valid Retry-After header, got %q", rec.Header().Get("Retry-After"))
	}

	tmpDir := t.TempDir()
	req2 := httptest.NewRequest(http.MethodGet, "/fs/dirs?path="+url.QueryEscape(tmpDir), nil)
	req2.RemoteAddr = "127.0.0.1:4446"
	req2.Header.Set("X-Forwarded-For", "203.0.113.20")
	req2.Header.Set("Authorization", "Bearer "+token)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected second proxied client not to be locked out, got %d", rec2.Code)
	}

	// Non-loopback peer cannot spoof X-Forwarded-For.
	nonLoopbackReq := httptest.NewRequest(http.MethodGet, "/fs/dirs", nil)
	nonLoopbackReq.RemoteAddr = "198.51.100.5:1234"
	nonLoopbackReq.Header.Set("X-Forwarded-For", "203.0.113.99")
	if got := clientIP(nonLoopbackReq, true); got != "198.51.100.5" {
		t.Fatalf("expected non-loopback peer IP to ignore X-Forwarded-For, got %q", got)
	}
}

func TestUnitReadOnlyFSRootOnSessionsAndCleanEnv(t *testing.T) {
	const token = "unit-test-token-value-1234567890"
	allowed := t.TempDir()
	outside := t.TempDir()

	// 1. Read-only mode blocks session mutations.
	roSrv := NewServer(NewTmuxClient("unused"), token, ServerConfig{ReadOnly: true})
	roHandler := roSrv.Handler()
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/sessions", `{"name":"dev"}`},
		{http.MethodPatch, "/sessions/dev", `{"name":"work"}`},
		{http.MethodDelete, "/sessions/dev", ``},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		roHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for %s %s in read-only mode, got %d", tc.method, tc.path, rec.Code)
		}
	}

	// 2. --fs-root blocks session dir outside allowed roots.
	jailSrv := NewServer(NewTmuxClient("unused"), token, ServerConfig{FSRoots: []string{allowed}})
	jailHandler := jailSrv.Handler()
	createBody, _ := json.Marshal(createSessionRequest{Name: "dev", Dir: outside})
	req := httptest.NewRequest(http.MethodPost, "/sessions", bytes.NewReader(createBody))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	jailHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 creating session with dir outside --fs-root, got %d: %s", rec.Code, rec.Body.String())
	}

	patchBody, _ := json.Marshal(map[string]string{"dir": outside})
	req = httptest.NewRequest(http.MethodPatch, "/sessions/dev", bytes.NewReader(patchBody))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	jailHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 updating session with dir outside --fs-root, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. cleanSubprocessEnv strips RUNNELD_TOKEN while preserving extra vars.
	t.Setenv("RUNNELD_TOKEN", "super-secret-value")
	env := cleanSubprocessEnv("EXTRA_KEY=1")
	foundExtra := false
	for _, kv := range env {
		if strings.HasPrefix(kv, "RUNNELD_TOKEN=") {
			t.Fatalf("cleanSubprocessEnv leaked RUNNELD_TOKEN")
		}
		if kv == "EXTRA_KEY=1" {
			foundExtra = true
		}
	}
	if !foundExtra {
		t.Fatalf("expected EXTRA_KEY=1 in cleaned env")
	}
}

func TestUnitConcurrentEvictAndStatusStateRaces(t *testing.T) {
	srv := NewServer(&TmuxClient{Binary: "nonexistent-tmux-binary-xyz"}, "token-12345678901234567890")

	// 1. Stress concurrent evictClientSession + setPTY + cleanupPTY (checks PERF-1 under -race).
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithCancel(context.Background())
			as := &attachSession{
				server:   srv,
				clientID: "iphone-1",
				ctx:      ctx,
				cancel:   cancel,
				done:     make(chan struct{}),
			}
			srv.evictClientSession("iphone-1", as)
			// Simulate PTY init racing with eviction from another goroutine.
			f, err := os.CreateTemp(t.TempDir(), "fake-pty-*")
			if err == nil {
				if !as.setPTY(nil, f, "/dev/ttys000") {
					// Already evicted; setPTY closed f.
				}
			}
			as.cleanupPTY()
			close(as.done)
			srv.unregisterClientSession("iphone-1", as)
		}()
	}
	wg.Wait()

	// 2. Stress concurrent acquireHiddenStatus + releaseHiddenStatus (checks PERF-2 under -race).
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			srv.acquireHiddenStatus(ctx, "$0")
			srv.releaseHiddenStatus("$0")
		}()
	}
	wg.Wait()

	srv.statusMu.Lock()
	remaining := len(srv.statusSaves)
	srv.statusMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected statusSaves to be cleaned up to 0 entries, got %d", remaining)
	}
}

func TestUnitCheckTmuxCachedNegativeAndConcurrent(t *testing.T) {
	srv := NewServer(&TmuxClient{Binary: "nonexistent-tmux-binary-xyz"}, "token-12345678901234567890")
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, _ := srv.checkTmuxCached(context.Background())
			if ok {
				t.Errorf("expected tmux_available=false for missing binary")
			}
		}()
	}
	wg.Wait()

	srv.tmuxCheckMu.Lock()
	checkedAt := srv.tmuxCheckedAt
	srv.tmuxCheckMu.Unlock()
	if checkedAt.IsZero() {
		t.Fatalf("expected negative tmux check timestamp to be cached")
	}
}

func TestUnitParseUpstreamTrackAndFetchSummary(t *testing.T) {
	if a, b, gone := parseUpstreamTrack(false, ""); a != nil || b != nil || gone {
		t.Fatalf("expected nil/nil/false without upstream, got %v/%v/%v", a, b, gone)
	}
	if a, b, gone := parseUpstreamTrack(true, ""); a == nil || b == nil || *a != 0 || *b != 0 || gone {
		t.Fatalf("expected 0/0/false for synced upstream, got %v/%v/%v", a, b, gone)
	}
	if a, b, gone := parseUpstreamTrack(true, "[ahead 3, behind 2]"); a == nil || b == nil || *a != 3 || *b != 2 || gone {
		t.Fatalf("expected 3/2/false, got %v/%v/%v", a, b, gone)
	}
	if a, b, gone := parseUpstreamTrack(true, "[gone]"); a != nil || b != nil || !gone {
		t.Fatalf("expected nil/nil/true for gone upstream, got %v/%v/%v", a, b, gone)
	}

	if got := summarizeGitFetchOutput(""); got != "Fetched · up to date" {
		t.Fatalf("unexpected empty fetch summary: %q", got)
	}
	sample := "From /tmp/origin.git\n   1111111..2222222  main -> origin/main\n * [new branch] feat/x -> origin/feat/x\n - [deleted] (none) -> origin/feat/old\n"
	if got := summarizeGitFetchOutput(sample); got != "Fetched · 1 updated, 1 new, 1 pruned" {
		t.Fatalf("unexpected mixed fetch summary: %q", got)
	}
}

func TestUnitGitBranchDivergenceUpstreamStateAndFetch(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	tmp := t.TempDir()
	remote := filepath.Join(tmp, "origin.git")
	repo := filepath.Join(tmp, "repo")
	peer := filepath.Join(tmp, "peer")

	mustGit := func(dir string, args ...string) {
		t.Helper()
		full := args
		if dir != "" {
			full = append([]string{"-C", dir}, args...)
		}
		cmd := exec.Command("git", full...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	writeFile := func(dir, name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Set up bare origin and primary clone on main.
	mustGit("", "init", "--bare", "-b", "main", remote)
	mustGit("", "clone", remote, repo)
	mustGit(repo, "config", "user.name", "Test")
	mustGit(repo, "config", "user.email", "test@example.com")
	writeFile(repo, "README.md", "v1\n")
	mustGit(repo, "add", "README.md")
	mustGit(repo, "commit", "-m", "initial")
	mustGit(repo, "push", "-u", "origin", "main")
	mustGit(repo, "remote", "set-head", "origin", "main")

	// 2. Create feat/merged (at main, already merged).
	mustGit(repo, "switch", "-c", "feat/merged")
	mustGit(repo, "switch", "main")

	// 3. Create feat/gone, push it, then delete it on origin from a peer clone.
	mustGit(repo, "switch", "-c", "feat/gone")
	writeFile(repo, "gone.txt", "gone\n")
	mustGit(repo, "add", "gone.txt")
	mustGit(repo, "commit", "-m", "gone commit")
	mustGit(repo, "push", "-u", "origin", "feat/gone")

	// 4. Create feat/diverged: 1 pushed commit + 1 unpushed commit (total 2 ahead of base).
	mustGit(repo, "switch", "main")
	mustGit(repo, "switch", "-c", "feat/diverged")
	writeFile(repo, "div1.txt", "1\n")
	mustGit(repo, "add", "div1.txt")
	mustGit(repo, "commit", "-m", "div 1")
	mustGit(repo, "push", "-u", "origin", "feat/diverged")
	writeFile(repo, "div2.txt", "2\n")
	mustGit(repo, "add", "div2.txt")
	mustGit(repo, "commit", "-m", "div 2 unpushed")

	// 5. Create feat/local (never pushed, 1 commit ahead).
	mustGit(repo, "switch", "main")
	mustGit(repo, "switch", "-c", "feat/local")
	writeFile(repo, "local.txt", "local\n")
	mustGit(repo, "add", "local.txt")
	mustGit(repo, "commit", "-m", "local wip")

	// 6. From a peer clone, advance origin/main by 1 commit and delete origin/feat/gone.
	mustGit("", "clone", remote, peer)
	mustGit(peer, "config", "user.name", "Peer")
	mustGit(peer, "config", "user.email", "peer@example.com")
	writeFile(peer, "main-update.txt", "from peer\n")
	mustGit(peer, "add", "main-update.txt")
	mustGit(peer, "commit", "-m", "peer main commit")
	mustGit(peer, "push", "origin", "main")
	mustGit(peer, "push", "origin", "--delete", "feat/gone")

	const token = "unit-test-token-value-1234567890"
	srv := NewServer(NewTmuxClient("unused"), token)
	handler := srv.Handler()

	doReq := func(method, target string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, target, rdr)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 7. POST /git/fetch prunes origin/feat/gone and updates origin/main.
	rec := doReq(http.MethodPost, "/git/fetch", map[string]any{"path": repo, "prune": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /git/fetch, got %d: %s", rec.Code, rec.Body.String())
	}
	var fetchResp GitActionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &fetchResp); err != nil {
		t.Fatalf("decode /git/fetch: %v", err)
	}
	if !strings.Contains(fetchResp.Summary, "updated") || !strings.Contains(fetchResp.Summary, "pruned") {
		t.Fatalf("expected fetch summary to mention updated and pruned, got %q (raw=%q)", fetchResp.Summary, fetchResp.Output)
	}

	// Read-only mode blocks POST /git/fetch.
	roSrv := NewServer(NewTmuxClient("unused"), token, ServerConfig{ReadOnly: true})
	roReq := httptest.NewRequest(http.MethodPost, "/git/fetch", strings.NewReader(`{"path":"`+repo+`"}`))
	roReq.Header.Set("Authorization", "Bearer "+token)
	roRec := httptest.NewRecorder()
	roSrv.Handler().ServeHTTP(roRec, roReq)
	if roRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for /git/fetch in read-only mode, got %d", roRec.Code)
	}

	// 8. GET /git/branches reports default_branch, base divergence, upstream sync, and gone state.
	rec = doReq(http.MethodGet, "/git/branches?path="+url.QueryEscape(repo), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /git/branches, got %d: %s", rec.Code, rec.Body.String())
	}
	var brResp GitBranchesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &brResp); err != nil {
		t.Fatalf("decode /git/branches: %v", err)
	}
	if brResp.DefaultBranch != "main" {
		t.Fatalf("expected default_branch=main, got %q", brResp.DefaultBranch)
	}
	byName := make(map[string]GitBranch, len(brResp.Branches))
	for _, b := range brResp.Branches {
		byName[b.Name] = b
	}

	mainBr := byName["main"]
	if !mainBr.IsDefault || mainBr.AheadBase != nil || mainBr.BehindBase != nil {
		t.Fatalf("unexpected main branch metadata: %+v", mainBr)
	}
	if mainBr.BehindUpstream == nil || *mainBr.BehindUpstream != 1 || mainBr.AheadUpstream == nil || *mainBr.AheadUpstream != 0 {
		t.Fatalf("expected main to be 0 ahead / 1 behind origin/main, got %+v", mainBr)
	}

	divBr := byName["feat/diverged"]
	if divBr.AheadBase == nil || *divBr.AheadBase != 2 || divBr.BehindBase == nil || *divBr.BehindBase != 1 {
		t.Fatalf("expected feat/diverged to be +2 -1 vs origin/main, got %+v", divBr)
	}
	if divBr.AheadUpstream == nil || *divBr.AheadUpstream != 1 || divBr.BehindUpstream == nil || *divBr.BehindUpstream != 0 {
		t.Fatalf("expected feat/diverged to be 1 ahead / 0 behind upstream, got %+v", divBr)
	}

	localBr := byName["feat/local"]
	if localBr.Upstream != "" || localBr.AheadUpstream != nil || localBr.UpstreamGone {
		t.Fatalf("expected feat/local to have no upstream, got %+v", localBr)
	}
	if localBr.AheadBase == nil || *localBr.AheadBase != 1 || localBr.BehindBase == nil || *localBr.BehindBase != 1 {
		t.Fatalf("expected feat/local to be +1 -1 vs origin/main, got %+v", localBr)
	}

	goneBr := byName["feat/gone"]
	if !goneBr.UpstreamGone {
		t.Fatalf("expected feat/gone to have upstream_gone=true, got %+v", goneBr)
	}
	if goneBr.AheadBase == nil || *goneBr.AheadBase != 1 || goneBr.BehindBase == nil || *goneBr.BehindBase != 1 {
		t.Fatalf("expected feat/gone to be +1 -1 vs origin/main, got %+v", goneBr)
	}

	mergedBr := byName["feat/merged"]
	if !mergedBr.Merged {
		t.Fatalf("expected feat/merged to be merged into origin/main, got %+v", mergedBr)
	}

	// 9. Switch to feat/gone and verify GET /git/status exposes default_branch, base divergence, and upstream_gone.
	mustGit(repo, "switch", "feat/gone")
	rec = doReq(http.MethodGet, "/git/status?path="+url.QueryEscape(repo), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /git/status, got %d: %s", rec.Code, rec.Body.String())
	}
	var stResp GitStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &stResp); err != nil {
		t.Fatalf("decode /git/status: %v", err)
	}
	if stResp.DefaultBranch != "main" || !stResp.UpstreamGone {
		t.Fatalf("expected default_branch=main and upstream_gone=true on /git/status, got %+v", stResp)
	}
	if stResp.AheadBase == nil || *stResp.AheadBase != 1 || stResp.BehindBase == nil || *stResp.BehindBase != 1 {
		t.Fatalf("expected +1 -1 base divergence on /git/status, got %+v", stResp)
	}
}

func TestUnitHardeningHealthScrollbackEventsAndTailscaleBind(t *testing.T) {
	// 1. Unauthenticated /health must NOT leak unread_notifications and must set security headers.
	srv := NewServer(NewTmuxClient("unused"), "unit-test-token-value-1234567890")
	srv.notifications.Create(createNotificationRequest{
		Session: "dev",
		Kind:    "permission",
		Title:   "Secret prompt",
		Source:  "hook",
	})
	handler := srv.Handler()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.TLS = &tls.ConnectionState{}
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /health, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "unread_notifications") {
		t.Fatalf("unauthenticated /health leaked unread_notifications: %s", rec.Body.String())
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" ||
		rec.Header().Get("Referrer-Policy") != "no-referrer" ||
		rec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("expected security + HSTS headers, got %v", rec.Header())
	}

	// 2. marshalScrollbackEvent bounds JSON size even with heavy ANSI escapes (\x1b -> \u001b)
	//    while preserving valid UTF-8 and keeping the newest bottom lines intact.
	var sb strings.Builder
	for i := 0; i < 400; i++ {
		sb.WriteString("\x1b[38;2;64;219;128m😀 line ")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString("\x1b[0m\n")
	}
	sb.WriteString("FINAL_BOTTOM_LINE")
	payload, err := marshalScrollbackEvent(scrollbackEvent{
		Type:         "scrollback",
		Data:         sb.String(),
		HistoryLines: 400,
		Alternate:    false,
	}, 2048)
	if err != nil {
		t.Fatalf("marshalScrollbackEvent failed: %v", err)
	}
	if len(payload) > 2048 {
		t.Fatalf("expected marshaled scrollback <= 2048 bytes, got %d", len(payload))
	}
	var decoded scrollbackEvent
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("failed to unmarshal bounded scrollback: %v", err)
	}
	if !utf8.ValidString(decoded.Data) {
		t.Fatalf("expected valid UTF-8 after scrollback trimming")
	}
	if !strings.HasSuffix(decoded.Data, "FINAL_BOTTOM_LINE") {
		t.Fatalf("expected newest bottom line to be preserved, got tail: %q", decoded.Data[max(0, len(decoded.Data)-40):])
	}

	// 3. registerEventClient evicts previous /events stream for the same clientID and cleans up.
	ctx1, cancel1 := context.WithCancel(context.Background())
	unreg1 := srv.registerEventClient("iphone-abc", cancel1)
	ctx2, cancel2 := context.WithCancel(context.Background())
	unreg2 := srv.registerEventClient("iphone-abc", cancel2)
	if ctx1.Err() == nil {
		t.Fatalf("expected first /events context to be cancelled when same client_id reconnects")
	}
	if ctx2.Err() != nil {
		t.Fatalf("expected second /events context to remain active")
	}
	unreg1() // Must not remove ctx2's registration.
	srv.clientsMu.Lock()
	_, stillRegistered := srv.eventClients["iphone-abc"]
	srv.clientsMu.Unlock()
	if !stillRegistered {
		t.Fatalf("stale unregister removed newer event client registration")
	}
	unreg2()
	srv.clientsMu.Lock()
	_, existsAfterUnreg := srv.eventClients["iphone-abc"]
	srv.clientsMu.Unlock()
	if existsAfterUnreg {
		t.Fatalf("expected eventClients map entry to be deleted after unregister")
	}

	// 4. Tailscale bind classification and resolution.
	if !isTailscaleBindAddr("100.64.1.2:7681") || !isTailscaleBindAddr("[fd7a:115c:a1e0::1]:7681") {
		t.Fatalf("expected Tailscale IPv4 and IPv6 addresses to be recognized")
	}
	if isTailscaleBindAddr("0.0.0.0:7681") || isTailscaleBindAddr("192.168.1.5:7681") || isTailscaleBindAddr("8.8.8.8:7681") {
		t.Fatalf("non-Tailscale addresses must not be classified as Tailscale bind addresses")
	}
	fakeTS := &TailscaleClient{
		findBinary: func() (string, error) { return "/usr/bin/tailscale", nil },
		runCmd: func(ctx context.Context, bin string, args ...string) (string, string, error) {
			return `{"BackendState":"Running","Self":{"TailscaleIPs":["fd7a:115c:a1e0::1","100.100.1.2"]}}`, "", nil
		},
	}
	resolved, err := resolveTailscaleBindAddr(context.Background(), ":8080", fakeTS)
	if err != nil || resolved != "100.100.1.2:8080" {
		t.Fatalf("expected 100.100.1.2:8080, got %q err=%v", resolved, err)
	}
}

func TestUnitGzipMiddlewareAndScrollbackHash(t *testing.T) {
	const token = "gzip-test-secret-token-1234567890"
	srv := NewServer(NewTmuxClient("unused"), token)
	handler := srv.Handler()

	// 1. Large file read compresses with gzip when Accept-Encoding: gzip is sent.
	tmpDir := t.TempDir()
	largePath := filepath.Join(tmpDir, "big.txt")
	largeContent := strings.Repeat("func runnelPerformanceCheck() { return 42 }\n", 200)
	if err := os.WriteFile(largePath, []byte(largeContent), 0o644); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/fs/file?path="+url.QueryEscape(largePath), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip Content-Encoding, got %q", rec.Header().Get("Content-Encoding"))
	}
	if rec.Body.Len() >= len(largeContent)/2 {
		t.Fatalf("expected significant gzip compression, raw=%d compressed=%d", len(largeContent), rec.Body.Len())
	}
	gr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip reader failed: %v", err)
	}
	defer gr.Close()
	decompressed, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("gzip read failed: %v", err)
	}
	var fileResp FileReadResponse
	if err := json.Unmarshal(decompressed, &fileResp); err != nil {
		t.Fatalf("decode gunzipped JSON: %v", err)
	}
	if fileResp.Content != largeContent {
		t.Fatalf("decompressed content mismatch")
	}

	// 2. Small /health response stays uncompressed even when client accepts gzip.
	smallReq := httptest.NewRequest(http.MethodGet, "/health", nil)
	smallReq.Header.Set("Accept-Encoding", "gzip")
	smallRec := httptest.NewRecorder()
	handler.ServeHTTP(smallRec, smallReq)
	if smallRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /health, got %d", smallRec.Code)
	}
	if smallRec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("expected small response to stay uncompressed, got %q", smallRec.Header().Get("Content-Encoding"))
	}

	// 3. Scrollback hash deduplication skips unchanged captures unless forced or invalidated.
	as := &attachSession{}
	snap := ScrollbackSnapshot{Data: "line 1\nline 2", HistoryLines: 12, Alternate: false}
	if as.checkAndUpdateScrollbackHash(snap, false) {
		t.Fatalf("first capture should not be reported unchanged")
	}
	if !as.checkAndUpdateScrollbackHash(snap, false) {
		t.Fatalf("identical capture should be reported unchanged")
	}
	if as.checkAndUpdateScrollbackHash(snap, true) {
		t.Fatalf("forced capture must bypass unchanged cache")
	}
	as.invalidateScrollbackHash()
	if as.checkAndUpdateScrollbackHash(snap, false) {
		t.Fatalf("invalidated capture must not be reported unchanged")
	}
	changed := ScrollbackSnapshot{Data: "line 1\nline 2\nline 3", HistoryLines: 13, Alternate: false}
	if as.checkAndUpdateScrollbackHash(changed, false) {
		t.Fatalf("modified scrollback should not be reported unchanged")
	}
}

func TestUnitGitStatusSummaryMode(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v: %s", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "a.txt")
	run("commit", "-m", "initial")
	if err := os.WriteFile(filepath.Join(repo, "untracked.txt"), []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	const token = "git-summary-test-token-12345678"
	srv := NewServer(NewTmuxClient("unused"), token)
	req := httptest.NewRequest(http.MethodGet, "/git/status?path="+url.QueryEscape(repo)+"&summary=1", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp GitStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.IsRepo || resp.Branch != "main" || len(resp.Untracked) != 1 {
		t.Fatalf("unexpected summary response: %+v", resp)
	}
	if len(resp.RecentCommits) != 0 {
		t.Fatalf("summary mode should omit recent commits, got %d", len(resp.RecentCommits))
	}
}

func TestUnitTmuxClientFeaturesAndPTYCoalescing(t *testing.T) {
	supported := []string{"tmux 3.2", "tmux 3.2a", "tmux 3.4", "tmux 3.8", "tmux next-3.5", "tmux master", "tmux 4.0"}
	for _, v := range supported {
		if !tmuxSupportsClientFeatures(v) {
			t.Fatalf("expected %q to support -T features", v)
		}
	}
	unsupported := []string{"", "tmux 2.9a", "tmux 3.0a", "tmux 3.1c", "invalid"}
	for _, v := range unsupported {
		if tmuxSupportsClientFeatures(v) {
			t.Fatalf("expected %q NOT to support -T features", v)
		}
	}

	if !shouldFastPathPTYChunk([]byte("a")) || !shouldFastPathPTYChunk([]byte("\x1b[32mok\x1b[0m")) {
		t.Fatalf("expected tiny interactive echoes to fast-path")
	}
	if shouldFastPathPTYChunk([]byte("\x1b[?1049h\x1b[H\x1b[2J")) {
		t.Fatalf("clear/alt-screen init chunk must coalesce instead of fast-pathing")
	}
	if shouldFastPathPTYChunk([]byte("\x1b[1;41r\x1b[41S\x1b[1;1H\x1b[1;42r\x1b[1;1H")) {
		t.Fatalf("tmux scroll-up clear chunk must coalesce instead of fast-pathing")
	}
	if shouldFastPathPTYChunk(bytes.Repeat([]byte("x"), 128)) {
		t.Fatalf("128B+ chunks must coalesce")
	}

	if !isScreenClearChunk([]byte("\x1b[1;41r\x1b[41S\x1b[1;1H")) {
		t.Fatalf("expected tmux DECSTBM+SU scroll-clear to be detected")
	}
	if isScreenClearChunk([]byte("\x1b[32mhello\x1b[0m")) {
		t.Fatalf("expected normal colored text not to be classified as screen clear")
	}
}

func TestUnitGitStatusErrorClassification(t *testing.T) {
	// 1. classifyGitLookupError distinguishes permissions, missing git, dubious ownership, and non-repo.
	if err := classifyGitLookupError("fatal: cannot change to '/Volumes/DevDrive/repos/runnel': Operation not permitted\n", errors.New("exit 128")); !os.IsPermission(err) {
		t.Fatalf("expected permission error for Operation not permitted, got %v", err)
	}
	if err := classifyGitLookupError("fatal: cannot open '.git': Permission denied\n", errors.New("exit 128")); !os.IsPermission(err) {
		t.Fatalf("expected permission error for Permission denied, got %v", err)
	}
	if err := classifyGitLookupError("fatal: not a git repository (or any of the parent directories): .git\n", errors.New("exit 128")); !errors.Is(err, ErrNotGitRepo) {
		t.Fatalf("expected ErrNotGitRepo, got %v", err)
	}
	if err := classifyGitLookupError("fatal: detected dubious ownership in repository at '/repo'\n", errors.New("exit 128")); !errors.Is(err, ErrGitLookupFailed) {
		t.Fatalf("expected ErrGitLookupFailed for dubious ownership, got %v", err)
	}
	if err := classifyGitLookupError("", exec.ErrNotFound); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("expected exec.ErrNotFound, got %v", err)
	}

	const token = "git-err-classification-token-12345"
	srv := NewServer(NewTmuxClient("unused"), token)
	handler := srv.Handler()

	// 2. Non-existent directory returns 404 instead of 200 {"is_repo": false}.
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	req := httptest.NewRequest(http.MethodGet, "/git/status?path="+url.QueryEscape(missingDir), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for nonexistent dir, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Unreadable directory (chmod 0000) returns 403 instead of 200 {"is_repo": false}.
	if os.Geteuid() != 0 {
		lockedDir := filepath.Join(t.TempDir(), "locked")
		if err := os.Mkdir(lockedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(lockedDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(lockedDir, 0o700) })

		req = httptest.NewRequest(http.MethodGet, "/git/status?path="+url.QueryEscape(lockedDir), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for unreadable dir, got %d: %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(strings.ToLower(rec.Body.String()), "permission denied") {
			t.Fatalf("expected permission denied error body, got %s", rec.Body.String())
		}
	}
}
