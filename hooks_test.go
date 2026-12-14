package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClassifyBellPaneOutput(t *testing.T) {
	t.Run("permission prompt extracts command context", func(t *testing.T) {
		pane := strings.Join([]string{
			"╭──────────────────────────────────────────╮",
			"│ Bash command                             │",
			"│   xcodebuild test -scheme Runnel         │",
			"│                                          │",
			"│ Do you want to proceed?                  │",
			"│ ❯ 1. Yes                                 │",
			"│   2. Yes, and don't ask again            │",
			"│   3. No                                  │",
			"│ Esc to cancel                            │",
			"╰──────────────────────────────────────────╯",
		}, "\n")
		kind, title, body := classifyBellPaneOutput(pane, "claude", "")
		if kind != "permission" {
			t.Fatalf("expected permission, got %q (title=%q body=%q)", kind, title, body)
		}
		if title != "Claude: Permission requested" {
			t.Fatalf("unexpected title: %q", title)
		}
		if !strings.Contains(body, "Do you want to proceed?") {
			t.Fatalf("expected permission context in body, got %q", body)
		}
	})

	t.Run("error output detected cleanly", func(t *testing.T) {
		pane := "\x1b[31mError: compilation failed in SessionListView.swift\x1b[0m\n"
		kind, title, body := classifyBellPaneOutput(pane, "agy", "")
		if kind != "error" {
			t.Fatalf("expected error, got %q", kind)
		}
		if title != "Antigravity: Error" {
			t.Fatalf("unexpected title: %q", title)
		}
		if body != "Error: compilation failed in SessionListView.swift" {
			t.Fatalf("unexpected body: %q", body)
		}
	})

	t.Run("idle known agent prompt classified as done", func(t *testing.T) {
		pane := "Committed and pushed 943b334 to origin/main.\n\n❯ \n  ? for help · shift+tab to toggle mode\n"
		kind, title, _ := classifyBellPaneOutput(pane, "claude", "")
		if kind != "done" {
			t.Fatalf("expected done, got %q", kind)
		}
		if title != "Claude: Task completed" {
			t.Fatalf("unexpected title: %q", title)
		}
	})

	t.Run("unknown command falls back to bell", func(t *testing.T) {
		pane := "hello world\n❯ \n"
		kind, title, body := classifyBellPaneOutput(pane, "mytool", "")
		if kind != "bell" || title != "" || body != "" {
			t.Fatalf("expected generic bell fallback, got (%q, %q, %q)", kind, title, body)
		}
	})

	t.Run("node-wrapped agent inferred from window name and classified as done", func(t *testing.T) {
		pane := "All 12 tests passed.\n\n❯ \n"
		kind, title, _ := classifyBellPaneOutputWithContext(pane, "node", "", "codex")
		if kind != "done" {
			t.Fatalf("expected done, got %q", kind)
		}
		if title != "Codex: Task completed" {
			t.Fatalf("unexpected title: %q", title)
		}
	})

	t.Run("interactive choice prompt classified as attention", func(t *testing.T) {
		pane := "Which environment should I target?\n  1. Staging\n  2. Production\nEnter to select · ↑/↓ to navigate\n"
		kind, title, body := classifyBellPaneOutputWithContext(pane, "2.1.7", "", "claude")
		if kind != "attention" {
			t.Fatalf("expected attention, got %q", kind)
		}
		if title != "Claude: Needs attention" {
			t.Fatalf("unexpected title: %q", title)
		}
		if !strings.Contains(body, "Which environment should I target?") {
			t.Fatalf("expected question in body, got %q", body)
		}
	})

	t.Run("working footer with esc to cancel is not misclassified as permission", func(t *testing.T) {
		pane := strings.Join([]string{
			"● Running unit tests (3/5)...",
			"  xcodebuild test -scheme Runnel",
			"  Working · Esc to cancel",
		}, "\n")
		kind, _, _ := classifyBellPaneOutput(pane, "agy", "")
		if kind == "permission" {
			t.Fatalf("expected working pane with 'Esc to cancel' NOT to be classified as permission, got %q", kind)
		}
	})
}

func TestApplyClaudeCodexAndGeminiHookPayloads(t *testing.T) {
	// Claude PreToolUse AskUserQuestion -> attention with question text.
	claudeAsk := createNotificationRequest{Agent: "claude", Source: "hook"}
	if applyClaudeHookPayload([]byte(`{"hook_event_name":"PreToolUse","tool_name":"AskUserQuestion","tool_input":{"questions":[{"question":"Use Postgres or SQLite?"}]}}`), &claudeAsk) {
		t.Fatalf("expected AskUserQuestion not to be skipped")
	}
	if claudeAsk.Kind != "attention" || claudeAsk.Title != "Claude: Needs your input" || claudeAsk.Body != "Use Postgres or SQLite?" {
		t.Fatalf("unexpected Claude AskUserQuestion payload: %+v", claudeAsk)
	}

	// Claude PreToolUse unrelated tool -> skipped.
	claudeOther := createNotificationRequest{Agent: "claude", Source: "hook"}
	if !applyClaudeHookPayload([]byte(`{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"/tmp/x"}}`), &claudeOther) {
		t.Fatalf("expected non-question PreToolUse to be skipped")
	}

	// Claude PermissionRequest extracts command from tool_input.
	claudePerm := createNotificationRequest{Agent: "claude", Source: "hook"}
	if applyClaudeHookPayload([]byte(`{"hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"swift test"}}`), &claudePerm) {
		t.Fatalf("expected PermissionRequest not to be skipped")
	}
	if claudePerm.Kind != "permission" || claudePerm.Body != "swift test" {
		t.Fatalf("unexpected Claude PermissionRequest payload: %+v", claudePerm)
	}

	// Claude Notification auth_success -> skipped.
	claudeAuth := createNotificationRequest{Agent: "claude", Source: "hook"}
	if !applyClaudeHookPayload([]byte(`{"hook_event_name":"Notification","notification_type":"auth_success","message":"Authenticated"}`), &claudeAuth) {
		t.Fatalf("expected auth_success notification to be skipped")
	}

	// Codex PermissionRequest & legacy agent-turn-complete.
	codexPerm := createNotificationRequest{Agent: "codex", Source: "hook"}
	if applyCodexHookPayload([]byte(`{"hook_event_name":"PermissionRequest","tool_name":"shell","tool_input":{"command":"git push origin main"}}`), &codexPerm) {
		t.Fatalf("expected Codex PermissionRequest not to be skipped")
	}
	if codexPerm.Kind != "permission" || codexPerm.Body != "git push origin main" {
		t.Fatalf("unexpected Codex PermissionRequest payload: %+v", codexPerm)
	}

	codexLegacy := createNotificationRequest{Agent: "codex", Source: "hook"}
	if applyCodexHookPayload([]byte(`{"type":"agent-turn-complete","last-assistant-message":"Finished refactoring parser."}`), &codexLegacy) {
		t.Fatalf("expected Codex legacy turn complete not to be skipped")
	}
	if codexLegacy.Kind != "done" || codexLegacy.Body != "Finished refactoring parser." {
		t.Fatalf("unexpected Codex legacy payload: %+v", codexLegacy)
	}

	// Gemini CLI Notification & AfterAgent.
	geminiNotif := createNotificationRequest{Agent: "gemini", Source: "hook"}
	if applyGeminiHookPayload([]byte(`{"event":"Notification","notification_type":"approval_required","message":"Run rm -rf dist"}`), &geminiNotif) {
		t.Fatalf("expected Gemini Notification not to be skipped")
	}
	if geminiNotif.Kind != "permission" || geminiNotif.Body != "Run rm -rf dist" {
		t.Fatalf("unexpected Gemini Notification payload: %+v", geminiNotif)
	}

	geminiDone := createNotificationRequest{Agent: "gemini", Source: "hook"}
	if applyGeminiHookPayload([]byte(`{"event":"AfterAgent","status":"completed","last_output":"Updated tests."}`), &geminiDone) {
		t.Fatalf("expected Gemini AfterAgent not to be skipped")
	}
	if geminiDone.Kind != "done" || geminiDone.Body != "Updated tests." {
		t.Fatalf("unexpected Gemini AfterAgent payload: %+v", geminiDone)
	}
}

func TestApplyAgyHookPayload(t *testing.T) {
	// 1. Normal completion -> done with user prompt context.
	req := createNotificationRequest{Agent: "agy", Source: "hook"}
	skip := applyAgyHookPayload([]byte(`{"hookEventName":"Stop","terminationReason":"NO_TOOL_CALL","lastUserInput":"Fix row padding jump"}`), &req)
	if skip {
		t.Fatalf("expected normal completion not to be skipped")
	}
	if req.Kind != "done" || req.Body != "Fix row padding jump" {
		t.Fatalf("unexpected done payload: %+v", req)
	}

	// 2. Error termination -> error with error message.
	errReq := createNotificationRequest{Agent: "agy", Source: "hook"}
	skip = applyAgyHookPayload([]byte(`{"hookEventName":"Stop","terminationReason":"ERROR","error":"context deadline exceeded"}`), &errReq)
	if skip {
		t.Fatalf("expected error termination not to be skipped")
	}
	if errReq.Kind != "error" || errReq.Body != "context deadline exceeded" {
		t.Fatalf("unexpected error payload: %+v", errReq)
	}

	// 3. User canceled -> skipped.
	cancelReq := createNotificationRequest{Agent: "agy", Source: "hook"}
	if !applyAgyHookPayload([]byte(`{"hookEventName":"Stop","terminationReason":"USER_CANCELED"}`), &cancelReq) {
		t.Fatalf("expected USER_CANCELED to be skipped")
	}

	// 4. PreToolUse ask_question -> attention with first question text.
	askReq := createNotificationRequest{Agent: "agy", Source: "hook"}
	askPayload := `{"hookEventName":"PreToolUse","toolCall":{"name":"ask_question","args":{"questions":[{"question":"Which target should we deploy to?","options":["Staging","Prod"]}]}}}`
	if applyAgyHookPayload([]byte(askPayload), &askReq) {
		t.Fatalf("expected PreToolUse ask_question not to be skipped")
	}
	if askReq.Kind != "attention" || askReq.Title != "Antigravity: Needs your input" || askReq.Body != "Which target should we deploy to?" {
		t.Fatalf("unexpected ask_question payload: %+v", askReq)
	}

	// 5. PreToolUse run_command with BypassSandbox: true -> permission requiring pane verification.
	bypassReq := createNotificationRequest{Agent: "agy", Source: "hook"}
	bypassPayload := `{"hookEventName":"PreToolUse","toolCall":{"name":"run_command","args":{"CommandLine":"git push origin main","BypassSandbox":true}}}`
	if applyAgyHookPayload([]byte(bypassPayload), &bypassReq) {
		t.Fatalf("expected BypassSandbox run_command not to be skipped")
	}
	if bypassReq.Kind != "permission" || bypassReq.Title != "Antigravity: Approval requested" || bypassReq.Body != "git push origin main" || !bypassReq.VerifyPanePermission {
		t.Fatalf("unexpected BypassSandbox payload: %+v", bypassReq)
	}

	// 6. PreToolUse sandboxed run_command or unrelated tool -> skipped.
	sandboxedReq := createNotificationRequest{Agent: "agy", Source: "hook"}
	if !applyAgyHookPayload([]byte(`{"hookEventName":"PreToolUse","toolCall":{"name":"run_command","args":{"CommandLine":"go test ./...","BypassSandbox":false}}}`), &sandboxedReq) {
		t.Fatalf("expected sandboxed run_command to be skipped")
	}
	otherReq := createNotificationRequest{Agent: "agy", Source: "hook"}
	if !applyAgyHookPayload([]byte(`{"hookEventName":"PreToolUse","toolCall":{"name":"read_file","args":{"Path":"/tmp/a"}}}`), &otherReq) {
		t.Fatalf("expected unrelated PreToolUse tool to be skipped")
	}
}

func TestHookManagerInstallIdempotencyAndUninstall(t *testing.T) {
	home := t.TempDir()
	claudeDir := filepath.Join(home, ".claude")
	geminiCfgDir := filepath.Join(home, ".gemini", "config")
	codexDir := filepath.Join(home, ".codex")
	if err := os.MkdirAll(claudeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(geminiCfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(codexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".gemini", "settings.json"), []byte(`{"theme":"dark"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pre-populate both config files with existing user settings and custom hooks that must be preserved.
	claudeSeed := `{
  "theme": "dark",
  "hooks": {
    "Stop": [
      {
        "matcher": "",
        "hooks": [
          {"type": "command", "command": "/usr/local/bin/my-custom-hook.sh"}
        ]
      }
    ]
  }
}`
	if err := os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(claudeSeed), 0o600); err != nil {
		t.Fatal(err)
	}

	agySeed := `{
  "my-custom-lint": {
    "PostToolUse": [
      {
        "matcher": "run_command",
        "hooks": [{"type": "command", "command": "./lint.sh"}]
      }
    ]
  }
}`
	if err := os.WriteFile(filepath.Join(geminiCfgDir, "hooks.json"), []byte(agySeed), 0o600); err != nil {
		t.Fatal(err)
	}

	hm := HookManager{
		HomeDir:  home,
		ExecPath: "/opt/homebrew/bin/runneld",
		Addr:     ":7681",
		LookPath: func(string) (string, error) { return "", os.ErrNotExist },
	}

	// Initially detected, not installed.
	st := hm.Status(true)
	if !st.TmuxBellHookActive || len(st.Agents) != 4 {
		t.Fatalf("unexpected initial status: %+v", st)
	}
	for _, a := range st.Agents {
		if !a.Detected || a.Installed {
			t.Fatalf("expected %s detected=true installed=false, got %+v", a.ID, a)
		}
	}

	// Install twice to verify idempotency.
	for i := 0; i < 2; i++ {
		res, err := hm.SetEnabled(true, nil, true)
		if err != nil {
			t.Fatalf("install pass %d failed: %v", i, err)
		}
		for _, a := range res.Agents {
			if !a.Installed {
				t.Fatalf("expected %s installed after pass %d", a.ID, i)
			}
		}
	}

	// Verify Claude settings kept theme + custom hook + exactly 1 Runnel entry per event.
	claudeObj, err := readJSONObject(filepath.Join(claudeDir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if claudeObj["theme"] != "dark" {
		t.Fatalf("lost existing Claude setting: %+v", claudeObj)
	}
	hooksMap := claudeObj["hooks"].(map[string]any)
	stopEntries := hooksMap["Stop"].([]any)
	if len(stopEntries) != 2 {
		t.Fatalf("expected 1 custom + 1 Runnel Stop hook entry (idempotent), got %d: %+v", len(stopEntries), stopEntries)
	}
	preToolEntries, ok := hooksMap["PreToolUse"].([]any)
	if !ok || len(preToolEntries) != 1 {
		t.Fatalf("expected 1 Claude PreToolUse (AskUserQuestion) entry, got %+v", hooksMap["PreToolUse"])
	}

	// Verify Codex and Gemini hooks were installed cleanly while preserving Gemini theme.
	codexObj, err := readJSONObject(filepath.Join(codexDir, "hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	codexHooks := codexObj["hooks"].(map[string]any)
	if len(codexHooks["PermissionRequest"].([]any)) != 1 || len(codexHooks["Stop"].([]any)) != 1 {
		t.Fatalf("unexpected Codex hooks: %+v", codexHooks)
	}
	geminiObj, err := readJSONObject(filepath.Join(home, ".gemini", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if geminiObj["theme"] != "dark" {
		t.Fatalf("lost existing Gemini CLI setting: %+v", geminiObj)
	}
	geminiHooks := geminiObj["hooks"].(map[string]any)
	if len(geminiHooks["Notification"].([]any)) != 1 || len(geminiHooks["AfterAgent"].([]any)) != 1 {
		t.Fatalf("unexpected Gemini CLI hooks: %+v", geminiHooks)
	}

	// Verify Agy hooks kept custom hook + added runnel-notify.
	agyObj, err := readJSONObject(filepath.Join(geminiCfgDir, "hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := agyObj["my-custom-lint"]; !ok {
		t.Fatalf("lost existing Agy hook: %+v", agyObj)
	}
	if _, ok := agyObj[agyHookEntryKey]; !ok {
		t.Fatalf("missing %s entry: %+v", agyHookEntryKey, agyObj)
	}
	runnelEntry, _ := agyObj[agyHookEntryKey].(map[string]any)
	if preTools, ok := runnelEntry["PreToolUse"].([]any); !ok || len(preTools) != 1 {
		t.Fatalf("expected PreToolUse hook in %s, got %+v", agyHookEntryKey, runnelEntry)
	}
	if stops, ok := runnelEntry["Stop"].([]any); !ok || len(stops) != 1 {
		t.Fatalf("expected Stop hook in %s, got %+v", agyHookEntryKey, runnelEntry)
	}

	// Uninstall removes only Runnel hooks and preserves user settings/hooks.
	res, err := hm.SetEnabled(false, nil, true)
	if err != nil {
		t.Fatalf("uninstall failed: %v", err)
	}
	for _, a := range res.Agents {
		if a.Installed {
			t.Fatalf("expected %s uninstalled, got %+v", a.ID, a)
		}
	}

	claudeAfter, _ := readJSONObject(filepath.Join(claudeDir, "settings.json"))
	if claudeAfter["theme"] != "dark" {
		t.Fatalf("theme lost on uninstall")
	}
	stopAfter := claudeAfter["hooks"].(map[string]any)["Stop"].([]any)
	if len(stopAfter) != 1 {
		t.Fatalf("expected custom Stop hook preserved after uninstall, got %+v", stopAfter)
	}
	if _, hasPerm := claudeAfter["hooks"].(map[string]any)["PermissionRequest"]; hasPerm {
		t.Fatalf("expected empty PermissionRequest hook array to be cleaned up")
	}

	agyAfter, _ := readJSONObject(filepath.Join(geminiCfgDir, "hooks.json"))
	if _, ok := agyAfter["my-custom-lint"]; !ok {
		t.Fatalf("custom Agy hook lost on uninstall")
	}
	if _, ok := agyAfter[agyHookEntryKey]; ok {
		t.Fatalf("expected %s deleted on uninstall", agyHookEntryKey)
	}
}

func TestNotificationHooksHTTPHandlers(t *testing.T) {
	home := t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, ".claude"), 0o755)
	_ = os.MkdirAll(filepath.Join(home, ".gemini", "config"), 0o755)

	token := "super-secret-hooks-token-1234567890"
	srv := NewServer(NewTmuxClient("nonexistent-socket-for-hooks-test"), token, ServerConfig{
		HomeDir:             home,
		ExecPath:            "/opt/homebrew/bin/runneld",
		DisableAutoBellHook: true,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. GET /notifications/hooks reports all 4 supported agents (claude + agy detected).
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/notifications/hooks", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var st NotificationHooksStatusResponse
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(st.Agents) != 4 {
		t.Fatalf("unexpected GET status: code=%d body=%+v", resp.StatusCode, st)
	}

	// 2. POST /notifications/hooks {enabled: true} installs for detected agents.
	postReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/notifications/hooks", bytes.NewBufferString(`{"enabled":true}`))
	postReq.Header.Set("Authorization", "Bearer "+token)
	postReq.Header.Set("Content-Type", "application/json")
	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	var installed NotificationHooksStatusResponse
	_ = json.NewDecoder(postResp.Body).Decode(&installed)
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", postResp.StatusCode)
	}
	for _, a := range installed.Agents {
		if a.Detected && !a.Installed {
			t.Fatalf("expected detected agent %s to be installed, got %+v", a.ID, a)
		}
	}

	// 3. Read-only server rejects POST /notifications/hooks with 403.
	roSrv := NewServer(NewTmuxClient("nonexistent-socket-for-hooks-test"), token, ServerConfig{
		HomeDir:             home,
		ReadOnly:            true,
		DisableAutoBellHook: true,
	})
	roTS := httptest.NewServer(roSrv.Handler())
	defer roTS.Close()

	roReq, _ := http.NewRequest(http.MethodPost, roTS.URL+"/notifications/hooks", bytes.NewBufferString(`{"enabled":false}`))
	roReq.Header.Set("Authorization", "Bearer "+token)
	roResp, err := http.DefaultClient.Do(roReq)
	if err != nil {
		t.Fatal(err)
	}
	roResp.Body.Close()
	if roResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden in read-only mode, got %d", roResp.StatusCode)
	}
}

func TestTmuxBellHookInstallAndCleanup(t *testing.T) {
	socket := fmt.Sprintf("runneld-bell-hook-%d", time.Now().UnixNano())
	client := NewTmuxClient(socket)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if ok, _, _ := client.CheckAvailable(ctx); !ok {
		t.Skip("tmux not available")
	}

	if _, err := client.NewSession(ctx, "hooktest", ""); err != nil {
		t.Fatalf("create isolated tmux session: %v", err)
	}
	defer func() {
		_, _, _ = client.run(context.Background(), "kill-server")
	}()

	if client.IsBellHookActive(ctx) {
		t.Fatalf("expected bell hook inactive before EnsureBellHook")
	}

	if err := client.EnsureBellHook(ctx, "/usr/local/bin/runneld", ":7681", ""); err != nil {
		t.Fatalf("EnsureBellHook failed: %v", err)
	}
	if !client.IsBellHookActive(ctx) {
		t.Fatalf("expected bell hook active after EnsureBellHook")
	}

	client.RemoveBellHook(ctx)
	if client.IsBellHookActive(ctx) {
		t.Fatalf("expected bell hook removed after RemoveBellHook")
	}
}
