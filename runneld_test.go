package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestRunneldEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed")
	}

	socket := fmt.Sprintf("runneld-test-%d", time.Now().UnixNano())
	tmux := NewTmuxClient(socket)
	t.Cleanup(func() {
		_ = exec.Command("tmux", "-L", socket, "kill-server").Run()
	})

	const token = "test-secret-token"
	srv := NewServer(tmux, token)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Health endpoint works without auth.
	resp, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatalf("GET /health failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for /health, got %d", resp.StatusCode)
	}

	// 2. Unauthorized request is rejected.
	resp, err = http.Get(ts.URL + "/sessions")
	if err != nil {
		t.Fatalf("GET /sessions failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// 3. Empty session list when no tmux server is running yet.
	var listResp struct {
		Sessions []Session `json:"sessions"`
	}
	doJSON(t, http.MethodGet, ts.URL+"/sessions", token, nil, http.StatusOK, &listResp)
	if len(listResp.Sessions) != 0 {
		t.Fatalf("expected 0 sessions initially, got %d", len(listResp.Sessions))
	}

	// 3b. Verify directory browsing endpoint (/fs/dirs).
	tmpRoot := t.TempDir()
	dirA := filepath.Join(tmpRoot, "alpha")
	dirB := filepath.Join(tmpRoot, "beta")
	if err := os.Mkdir(dirA, 0o755); err != nil {
		t.Fatalf("mkdir alpha: %v", err)
	}
	if err := os.Mkdir(dirB, 0o755); err != nil {
		t.Fatalf("mkdir beta: %v", err)
	}
	var dirResp DirListResponse
	doJSON(t, http.MethodGet, ts.URL+"/fs/dirs?path="+url.QueryEscape(tmpRoot), token, nil, http.StatusOK, &dirResp)
	if len(dirResp.Entries) != 2 || dirResp.Entries[0].Name != "alpha" || dirResp.Entries[1].Name != "beta" {
		t.Fatalf("unexpected /fs/dirs entries: %+v", dirResp.Entries)
	}

	// 3c. Verify file list and file read endpoints (/fs/list, /fs/file).
	sampleFile := filepath.Join(tmpRoot, "hello.go")
	if err := os.WriteFile(sampleFile, []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatalf("write sample file: %v", err)
	}
	binFile := filepath.Join(tmpRoot, "blob.bin")
	if err := os.WriteFile(binFile, []byte{0x00, 0x01, 0x02, 0xff}, 0o644); err != nil {
		t.Fatalf("write bin file: %v", err)
	}
	var listFilesResp FileListResponse
	doJSON(t, http.MethodGet, ts.URL+"/fs/list?path="+url.QueryEscape(tmpRoot), token, nil, http.StatusOK, &listFilesResp)
	if len(listFilesResp.Entries) != 4 || !listFilesResp.Entries[0].IsDir || listFilesResp.Entries[2].IsDir {
		t.Fatalf("expected 2 dirs then 2 files, got %+v", listFilesResp.Entries)
	}
	var readResp FileReadResponse
	doJSON(t, http.MethodGet, ts.URL+"/fs/file?path="+url.QueryEscape(sampleFile), token, nil, http.StatusOK, &readResp)
	if readResp.Binary || readResp.TooLarge || readResp.SHA256 == "" || !strings.Contains(readResp.Content, "package main") {
		t.Fatalf("unexpected text file response: %+v", readResp)
	}
	var binResp FileReadResponse
	doJSON(t, http.MethodGet, ts.URL+"/fs/file?path="+url.QueryEscape(binFile), token, nil, http.StatusOK, &binResp)
	if !binResp.Binary || binResp.Content != "" {
		t.Fatalf("expected binary file detection, got %+v", binResp)
	}

	// 3d. Verify PUT /fs/file happy path, 409 conflict detection, and force overwrite.
	var writeResp FileWriteResponse
	doJSON(t, http.MethodPut, ts.URL+"/fs/file", token, FileWriteRequest{
		Path:           sampleFile,
		Content:        "package main\nfunc main() { println(\"hi\") }\n",
		ExpectedSHA256: readResp.SHA256,
	}, http.StatusOK, &writeResp)
	if writeResp.SHA256 == "" || writeResp.SHA256 == readResp.SHA256 {
		t.Fatalf("expected updated sha256 after write, got %+v", writeResp)
	}
	// Stale expected_sha256 must return 409 Conflict.
	doJSON(t, http.MethodPut, ts.URL+"/fs/file", token, FileWriteRequest{
		Path:           sampleFile,
		Content:        "stale write",
		ExpectedSHA256: readResp.SHA256,
	}, http.StatusConflict, nil)
	// Force overwrite succeeds despite stale hash.
	var forceResp FileWriteResponse
	doJSON(t, http.MethodPut, ts.URL+"/fs/file", token, FileWriteRequest{
		Path:           sampleFile,
		Content:        "package main\n// forced\n",
		ExpectedSHA256: readResp.SHA256,
		Force:          true,
	}, http.StatusOK, &forceResp)
	if forceResp.SHA256 == "" || forceResp.SHA256 == writeResp.SHA256 {
		t.Fatalf("expected updated sha256 after forced write, got %+v", forceResp)
	}

	// 4. Create a session with a default directory and verify duplicate fails with 409.
	var created Session
	doJSON(t, http.MethodPost, ts.URL+"/sessions", token, map[string]string{"name": "dev", "dir": dirA}, http.StatusCreated, &created)
	if created.Name != "dev" || created.Dir != dirA {
		t.Fatalf("expected session 'dev' with dir %q, got %+v", dirA, created)
	}
	doJSON(t, http.MethodPost, ts.URL+"/sessions", token, map[string]string{"name": "dev"}, http.StatusConflict, nil)

	// 5. Connect via WebSocket to attach to the session.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/sessions/dev/attach?cols=80&rows=24"
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization": []string{"Bearer " + token},
		},
	})
	if err != nil {
		t.Fatalf("websocket dial failed: %v", err)
	}
	defer conn.CloseNow()

	// Collect binary output, window events, scrollback, dir, and session rename events in background.
	textCh := make(chan windowsEvent, 32)
	renamedCh := make(chan string, 8)
	dirCh := make(chan string, 8)
	scrollbackCh := make(chan scrollbackEvent, 4)
	binCh := make(chan []byte, 256)
	readErrCh := make(chan error, 1)
	go func() {
		for {
			msgType, data, err := conn.Read(ctx)
			if err != nil {
				readErrCh <- err
				return
			}
			switch msgType {
			case websocket.MessageBinary:
				binCh <- data
			case websocket.MessageText:
				var probe struct {
					Type         string   `json:"type"`
					Windows      []Window `json:"windows"`
					Name         string   `json:"name"`
					Dir          string   `json:"dir"`
					Data         string   `json:"data"`
					HistoryLines int      `json:"history_lines"`
					Alternate    bool     `json:"alternate"`
				}
				if err := json.Unmarshal(data, &probe); err == nil {
					switch probe.Type {
					case "windows":
						textCh <- windowsEvent{Type: probe.Type, Windows: probe.Windows}
					case "session_renamed":
						renamedCh <- probe.Name
					case "session_dir":
						dirCh <- probe.Dir
					case "scrollback":
						scrollbackCh <- scrollbackEvent{
							Type:         probe.Type,
							Data:         probe.Data,
							HistoryLines: probe.HistoryLines,
							Alternate:    probe.Alternate,
						}
					}
				}
			}
		}
	}()

	// Expect initial windows event with 1 window.
	initialWin := waitWindows(t, textCh, func(w []Window) bool { return len(w) == 1 })
	firstWindowID := initialWin[0].ID

	// Send resize control message.
	sendJSON(t, ctx, conn, map[string]any{"type": "resize", "cols": 100, "rows": 30})

	// Send a command over binary frame and confirm output comes back (split the sentinel
	// so waitOutputContaining matches executed output rather than the shell's input echo).
	if err := conn.Write(ctx, websocket.MessageBinary, []byte("seq 1 60; printf 'RUNNELD_E2E_%s\\n' OK\r")); err != nil {
		t.Fatalf("failed to write terminal input: %v", err)
	}
	waitOutputContaining(t, binCh, "RUNNELD_E2E_OK")

	// Verify status bar is hidden while attached.
	if val, isLocal, err := tmux.SessionStatusOption(ctx, "dev"); err != nil || !isLocal || val != "off" {
		t.Fatalf("expected session status=off while attached, got val=%q local=%v err=%v", val, isLocal, err)
	}

	// Verify scrollback snapshot captures history cleanly.
	sendJSON(t, ctx, conn, map[string]any{"type": "get_scrollback", "lines": 500})
	select {
	case snap := <-scrollbackCh:
		if snap.Alternate || snap.HistoryLines == 0 || !strings.Contains(snap.Data, "RUNNELD_E2E_OK") {
			t.Fatalf("unexpected scrollback snapshot: alt=%v hist=%d len=%d", snap.Alternate, snap.HistoryLines, len(snap.Data))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for scrollback snapshot")
	}

	// Verify 1-line scroll up enters copy-mode and scroll down exits it cleanly.
	sendJSON(t, ctx, conn, map[string]any{"type": "scroll", "lines": 2})
	time.Sleep(150 * time.Millisecond)
	sendJSON(t, ctx, conn, map[string]any{"type": "scroll", "lines": -5})
	time.Sleep(150 * time.Millisecond)

	// Create a second window named "logs".
	sendJSON(t, ctx, conn, map[string]any{"type": "new_window", "name": "logs"})
	twoWins := waitWindows(t, textCh, func(w []Window) bool {
		return len(w) == 2 && w[1].Name == "logs" && w[1].Active
	})
	secondWindowID := twoWins[1].ID

	// Switch back to the first window.
	sendJSON(t, ctx, conn, map[string]any{"type": "select_window", "id": firstWindowID})
	waitWindows(t, textCh, func(w []Window) bool {
		return len(w) == 2 && w[0].ID == firstWindowID && w[0].Active
	})

	// Close the second window.
	sendJSON(t, ctx, conn, map[string]any{"type": "close_window", "id": secondWindowID})
	waitWindows(t, textCh, func(w []Window) bool {
		return len(w) == 1 && w[0].ID == firstWindowID
	})

	// Rename the open session over WebSocket and confirm controls still work.
	sendJSON(t, ctx, conn, map[string]any{"type": "rename_session", "name": "work"})
	select {
	case newName := <-renamedCh:
		if newName != "work" {
			t.Fatalf("expected session_renamed 'work', got %q", newName)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for session_renamed event")
	}

	// Update default session directory over WebSocket and verify new window opens there.
	sendJSON(t, ctx, conn, map[string]any{"type": "set_session_dir", "dir": dirB})
	waitDir := func(want string) {
		deadline := time.After(5 * time.Second)
		for {
			select {
			case got := <-dirCh:
				if got == want {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for session_dir %q", want)
			}
		}
	}
	waitDir(dirB)

	// Create a window after rename & dir change to verify both tracking and working directory.
	sendJSON(t, ctx, conn, map[string]any{"type": "new_window", "name": "after-rename"})
	waitWindows(t, textCh, func(w []Window) bool {
		return len(w) == 2 && w[1].Name == "after-rename"
	})

	resolvedDirB, _ := filepath.EvalSymlinks(dirB)
	panePathOut, _, err := tmux.run(ctx, "list-panes", "-t", "=work", "-F", "#{pane_current_path}")
	if err != nil {
		t.Fatalf("failed to read pane_current_path: %v", err)
	}
	gotPanePath := strings.TrimSpace(panePathOut)
	gotResolved, _ := filepath.EvalSymlinks(gotPanePath)
	if gotPanePath != dirB && gotResolved != resolvedDirB {
		t.Fatalf("expected new window to open in %q, got %q", dirB, gotPanePath)
	}

	// Disconnect cleanly; renamed session must remain alive in tmux.
	_ = conn.Close(websocket.StatusNormalClosure, "done")
	doJSON(t, http.MethodGet, ts.URL+"/sessions", token, nil, http.StatusOK, &listResp)
	if len(listResp.Sessions) != 1 || listResp.Sessions[0].Name != "work" {
		t.Fatalf("expected session 'work' to persist after detach, got %+v", listResp.Sessions)
	}

	// Delete the renamed session.
	doJSON(t, http.MethodDelete, ts.URL+"/sessions/work", token, nil, http.StatusNoContent, nil)
	doJSON(t, http.MethodGet, ts.URL+"/sessions", token, nil, http.StatusOK, &listResp)
	if len(listResp.Sessions) != 0 {
		t.Fatalf("expected 0 sessions after delete, got %+v", listResp.Sessions)
	}
}

func TestGitEndpoints(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	const token = "git-test-token"
	srv := NewServer(NewTmuxClient("unused-git-test"), token)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Non-git temp dir should report is_repo=false.
	plainDir := t.TempDir()
	var nonRepo GitStatusResponse
	doJSON(t, http.MethodGet, ts.URL+"/git/status?path="+url.QueryEscape(plainDir), token, nil, http.StatusOK, &nonRepo)
	if nonRepo.IsRepo {
		t.Fatalf("expected is_repo=false for plain dir")
	}

	// Create a bare remote + working repo.
	remoteDir := filepath.Join(t.TempDir(), "remote.git")
	repoDir := filepath.Join(t.TempDir(), "repo")
	mustGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
		}
	}
	if err := os.MkdirAll(remoteDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustGit(remoteDir, "init", "--bare")
	mustGit(repoDir, "init", "-b", "main")
	mustGit(repoDir, "config", "user.name", "Test User")
	mustGit(repoDir, "config", "user.email", "test@example.com")
	mustGit(repoDir, "remote", "add", "origin", remoteDir)

	// Create an untracked file and inspect status + synthesized untracked diff.
	fileA := filepath.Join(repoDir, "README.md")
	if err := os.WriteFile(fileA, []byte("# Hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var st GitStatusResponse
	doJSON(t, http.MethodGet, ts.URL+"/git/status?path="+url.QueryEscape(repoDir), token, nil, http.StatusOK, &st)
	if !st.IsRepo || st.Branch != "main" || len(st.Untracked) != 1 || st.Untracked[0].Path != "README.md" {
		t.Fatalf("unexpected initial git status: %+v", st)
	}

	var uDiff GitDiffResponse
	doJSON(t, http.MethodGet, ts.URL+"/git/diff?path="+url.QueryEscape(repoDir)+"&file=README.md&untracked=1", token, nil, http.StatusOK, &uDiff)
	if !strings.Contains(uDiff.Diff, "+# Hello") {
		t.Fatalf("expected untracked synthesized diff, got %q", uDiff.Diff)
	}

	// Stage, commit, and push initial branch.
	doJSON(t, http.MethodPost, ts.URL+"/git/stage", token, gitStageRequest{Path: repoDir, Files: []string{"README.md"}}, http.StatusOK, nil)
	doJSON(t, http.MethodPost, ts.URL+"/git/commit", token, gitCommitRequest{Path: repoDir, Message: "Initial commit"}, http.StatusOK, nil)
	doJSON(t, http.MethodPost, ts.URL+"/git/push", token, gitSyncRequest{Path: repoDir}, http.StatusOK, nil)

	// Modify file, check unstaged diff, then discard.
	if err := os.WriteFile(fileA, []byte("# Hello\nWorld\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var mDiff GitDiffResponse
	doJSON(t, http.MethodGet, ts.URL+"/git/diff?path="+url.QueryEscape(repoDir)+"&file=README.md", token, nil, http.StatusOK, &mDiff)
	if !strings.Contains(mDiff.Diff, "+World") {
		t.Fatalf("expected modified diff containing +World, got %q", mDiff.Diff)
	}
	doJSON(t, http.MethodPost, ts.URL+"/git/discard", token, gitDiscardRequest{Path: repoDir, File: "README.md"}, http.StatusOK, nil)

	// Create and switch to a new branch, list branches, and switch back to main.
	doJSON(t, http.MethodPost, ts.URL+"/git/checkout", token, gitCheckoutRequest{Path: repoDir, Branch: "feat/gui", Create: true}, http.StatusOK, nil)
	var branches GitBranchesResponse
	doJSON(t, http.MethodGet, ts.URL+"/git/branches?path="+url.QueryEscape(repoDir), token, nil, http.StatusOK, &branches)
	if branches.Current != "feat/gui" || len(branches.Branches) != 2 {
		t.Fatalf("unexpected branches response: %+v", branches)
	}
	doJSON(t, http.MethodPost, ts.URL+"/git/checkout", token, gitCheckoutRequest{Path: repoDir, Branch: "main"}, http.StatusOK, nil)

	// Pull should succeed cleanly.
	doJSON(t, http.MethodPost, ts.URL+"/git/pull", token, gitSyncRequest{Path: repoDir}, http.StatusOK, nil)
}

func TestWindowPanesZoomAndReorder(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed")
	}

	socket := fmt.Sprintf("runneld-reorder-%d", time.Now().UnixNano())
	tmux := NewTmuxClient(socket)
	t.Cleanup(func() {
		_ = exec.Command("tmux", "-L", socket, "kill-server").Run()
	})

	const token = "test-reorder-token"
	srv := NewServer(tmux, token)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	var created Session
	doJSON(t, http.MethodPost, ts.URL+"/sessions", token, map[string]string{"name": "work"}, http.StatusCreated, &created)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/sessions/work/attach?cols=80&rows=24"
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + token}},
	})
	if err != nil {
		t.Fatalf("ws dial failed: %v", err)
	}
	defer conn.CloseNow()

	windowsCh := make(chan windowsEvent, 32)
	go func() {
		for {
			msgType, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			if msgType == websocket.MessageText {
				var evt windowsEvent
				if json.Unmarshal(data, &evt) == nil && evt.Type == "windows" {
					windowsCh <- evt
				}
			}
		}
	}()

	initial := waitWindows(t, windowsCh, func(w []Window) bool { return len(w) == 1 })
	if initial[0].Panes != 1 || initial[0].Zoomed {
		t.Fatalf("expected 1 unzoomed pane initially, got %+v", initial[0])
	}

	// Split the active pane and verify pane count updates to 2.
	if out, err := exec.Command("tmux", "-L", socket, "split-window", "-t", initial[0].ID).CombinedOutput(); err != nil {
		t.Fatalf("split-window failed: %v (%s)", err, string(out))
	}
	afterSplit := waitWindows(t, windowsCh, func(w []Window) bool { return len(w) == 1 && w[0].Panes == 2 && !w[0].Zoomed })
	if afterSplit[0].Panes != 2 || afterSplit[0].Zoomed {
		t.Fatalf("expected 2 unzoomed panes after split, got %+v", afterSplit[0])
	}

	// Zoom the active pane and verify zoomed becomes true.
	if out, err := exec.Command("tmux", "-L", socket, "resize-pane", "-Z", "-t", initial[0].ID).CombinedOutput(); err != nil {
		t.Fatalf("resize-pane -Z failed: %v (%s)", err, string(out))
	}
	_ = waitWindows(t, windowsCh, func(w []Window) bool { return len(w) == 1 && w[0].Panes == 2 && w[0].Zoomed })

	// Create two additional windows so we have 3 windows to reorder.
	sendJSON(t, ctx, conn, map[string]any{"type": "new_window", "name": "second"})
	_ = waitWindows(t, windowsCh, func(w []Window) bool { return len(w) == 2 })
	sendJSON(t, ctx, conn, map[string]any{"type": "new_window", "name": "third"})
	three := waitWindows(t, windowsCh, func(w []Window) bool { return len(w) == 3 })

	activeBeforeReorder := three[2].ID // "third" is active after new_window
	desiredOrder := []string{three[2].ID, three[0].ID, three[1].ID}
	sendJSON(t, ctx, conn, map[string]any{
		"type":  "reorder_windows",
		"order": desiredOrder,
	})

	reordered := waitWindows(t, windowsCh, func(w []Window) bool {
		return len(w) == 3 &&
			w[0].ID == desiredOrder[0] &&
			w[1].ID == desiredOrder[1] &&
			w[2].ID == desiredOrder[2]
	})
	if reordered[0].Name != "third" || !reordered[0].Active || !reordered[1].Zoomed || reordered[1].Panes != 2 {
		t.Fatalf("unexpected reordered windows metadata: %+v", reordered)
	}

	// Reorder again moving an INACTIVE window into the active window's slot (index 0) and
	// verify the active window ("third") stays active and does not jump to another tab.
	secondOrder := []string{reordered[1].ID, reordered[2].ID, reordered[0].ID}
	sendJSON(t, ctx, conn, map[string]any{
		"type":  "reorder_windows",
		"order": secondOrder,
	})
	reordered2 := waitWindows(t, windowsCh, func(w []Window) bool {
		return len(w) == 3 &&
			w[0].ID == secondOrder[0] &&
			w[1].ID == secondOrder[1] &&
			w[2].ID == secondOrder[2]
	})
	if reordered2[2].ID != activeBeforeReorder || !reordered2[2].Active || reordered2[0].Active || reordered2[1].Active {
		t.Fatalf("expected active window %s to remain active after reorder, got %+v", activeBeforeReorder, reordered2)
	}

	// Close the active pane in the 2-pane window and verify pane count returns to 1.
	sendJSON(t, ctx, conn, map[string]any{
		"type": "close_pane",
		"id":   reordered2[0].ID,
	})
	afterClosePane := waitWindows(t, windowsCh, func(w []Window) bool {
		return len(w) == 3 && w[0].ID == reordered2[0].ID && w[0].Panes == 1 && !w[0].Zoomed
	})
	if afterClosePane[0].Panes != 1 || afterClosePane[0].Zoomed {
		t.Fatalf("expected 1 unzoomed pane after close_pane, got %+v", afterClosePane[0])
	}
}

func TestCrossSessionWindowIsolationAndReadOnlyWS(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed")
	}

	socket := fmt.Sprintf("runneld-iso-%d", time.Now().UnixNano())
	tmux := NewTmuxClient(socket)
	t.Cleanup(func() {
		_ = exec.Command("tmux", "-L", socket, "kill-server").Run()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Create two distinct sessions ("alpha" and "beta").
	if _, err := tmux.NewSession(ctx, "alpha", ""); err != nil {
		t.Fatalf("create alpha: %v", err)
	}
	if _, err := tmux.NewSession(ctx, "beta", ""); err != nil {
		t.Fatalf("create beta: %v", err)
	}
	betaWins, err := tmux.ListWindows(ctx, "beta")
	if err != nil || len(betaWins) == 0 {
		t.Fatalf("list beta windows: %v (%+v)", err, betaWins)
	}
	betaWinID := betaWins[0].ID

	// 1. Attempting to close/rename/select/close_pane on beta's @windowID from alpha must fail.
	if err := tmux.CloseWindow(ctx, "alpha", betaWinID, nil); err == nil {
		t.Fatalf("expected cross-session CloseWindow to be rejected")
	}
	if err := tmux.RenameWindow(ctx, "alpha", betaWinID, nil, "pwned"); err == nil {
		t.Fatalf("expected cross-session RenameWindow to be rejected")
	}
	if err := tmux.CloseActivePane(ctx, "alpha", betaWinID); err == nil {
		t.Fatalf("expected cross-session CloseActivePane to be rejected")
	}
	// Verify beta's window is still intact.
	afterBeta, err := tmux.ListWindows(ctx, "beta")
	if err != nil || len(afterBeta) != 1 || afterBeta[0].ID != betaWinID {
		t.Fatalf("expected beta window to remain intact, got %+v (err=%v)", afterBeta, err)
	}

	// 2. Read-only server rejects mutating WebSocket control frames while allowing ping/windows.
	const token = "readonly-ws-test-token-1234567890"
	roSrv := NewServer(tmux, token, ServerConfig{ReadOnly: true})
	ts := httptest.NewServer(roSrv.Handler())
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/sessions/alpha/attach?cols=80&rows=24"
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + token}},
	})
	if err != nil {
		t.Fatalf("ws dial failed: %v", err)
	}
	defer conn.CloseNow()

	errCh := make(chan string, 8)
	pongCh := make(chan struct{}, 4)
	go func() {
		for {
			msgType, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			if msgType == websocket.MessageText {
				var probe struct {
					Type    string `json:"type"`
					Message string `json:"message"`
				}
				if json.Unmarshal(data, &probe) == nil {
					switch probe.Type {
					case "error":
						errCh <- probe.Message
					case "pong":
						pongCh <- struct{}{}
					}
				}
			}
		}
	}()

	sendJSON(t, ctx, conn, map[string]any{"type": "new_window", "name": "blocked"})
	select {
	case msg := <-errCh:
		if !strings.Contains(msg, "read-only") {
			t.Fatalf("expected read-only error, got %q", msg)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for read-only error event")
	}

	sendJSON(t, ctx, conn, map[string]any{"type": "ping"})
	select {
	case <-pongCh:
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for pong on read-only WS")
	}

	// Confirm no new window was created in alpha.
	alphaWins, err := tmux.ListWindows(ctx, "alpha")
	if err != nil || len(alphaWins) != 1 {
		t.Fatalf("expected alpha to still have 1 window, got %+v (err=%v)", alphaWins, err)
	}
}

func doJSON(t *testing.T, method, url, token string, body any, wantStatus int, out any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req, err := http.NewRequest(method, url, &buf)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != wantStatus {
		t.Fatalf("%s %s: expected status %d, got %d", method, url, wantStatus, resp.StatusCode)
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("decode response: %v", err)
		}
	}
}

func sendJSON(t *testing.T, ctx context.Context, conn *websocket.Conn, payload any) {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	if err := conn.Write(ctx, websocket.MessageText, b); err != nil {
		t.Fatalf("write json frame: %v", err)
	}
}

func waitWindows(t *testing.T, ch <-chan windowsEvent, pred func([]Window) bool) []Window {
	t.Helper()
	deadline := time.After(6 * time.Second)
	var last []Window
	for {
		select {
		case evt := <-ch:
			last = evt.Windows
			if pred(evt.Windows) {
				return evt.Windows
			}
		case <-deadline:
			t.Fatalf("timed out waiting for windows condition; last snapshot: %+v", last)
		}
	}
}

func waitOutputContaining(t *testing.T, ch <-chan []byte, substr string) {
	t.Helper()
	deadline := time.After(6 * time.Second)
	var collected bytes.Buffer
	for {
		select {
		case chunk := <-ch:
			collected.Write(chunk)
			if strings.Contains(collected.String(), substr) {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for terminal output containing %q; got %q", substr, collected.String())
		}
	}
}

func TestCreateSessionDefaultsToHomeDir(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed")
	}

	fakeHome := t.TempDir()
	if eval, err := filepath.EvalSymlinks(fakeHome); err == nil {
		fakeHome = eval
	}

	socket := fmt.Sprintf("runneld-home-%d", time.Now().UnixNano())
	tmux := NewTmuxClient(socket)
	t.Cleanup(func() {
		_ = exec.Command("tmux", "-L", socket, "kill-server").Run()
	})

	const token = "test-default-home-token"
	srv := NewServer(tmux, token, ServerConfig{HomeDir: fakeHome})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	var created Session
	doJSON(t, http.MethodPost, ts.URL+"/sessions", token, map[string]string{"name": "home-default"}, http.StatusCreated, &created)
	if created.Dir != "" {
		t.Fatalf("expected @default_dir to remain unset when dir is omitted, got %q", created.Dir)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cwd, err := tmux.SessionCWD(ctx, "home-default")
	if err != nil {
		t.Fatalf("SessionCWD failed: %v", err)
	}
	if eval, err := filepath.EvalSymlinks(cwd); err == nil {
		cwd = eval
	}
	if cwd != fakeHome {
		t.Fatalf("expected new session without dir to start in home %q, got %q", fakeHome, cwd)
	}
}
