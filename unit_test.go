package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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
	if !isSameHostOrigin("https://mac.ts.net:7681", "mac.ts.net:7681") {
		t.Fatalf("expected same-host origin to pass")
	}
	if isSameHostOrigin("https://evil.example.com", "mac.ts.net:7681") {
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
