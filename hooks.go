package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	tmuxBellHookSlot   = "alert-bell[99]"
	tmuxBellHookMarker = "notify --from-bell"
	agyHookEntryKey    = "runnel-notify"
)

// AgentHookStatus describes native hook detection & installation state for a coding agent.
type AgentHookStatus struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Detected   bool   `json:"detected"`
	Installed  bool   `json:"installed"`
	ConfigPath string `json:"config_path"`
}

// NotificationHooksStatusResponse reports both automatic tmux bell hook status
// and native per-agent hook status on this host.
type NotificationHooksStatusResponse struct {
	TmuxBellHookActive bool              `json:"tmux_bell_hook_active"`
	Agents             []AgentHookStatus `json:"agents"`
	Summary            string            `json:"summary,omitempty"`
}

type setNotificationHooksRequest struct {
	Enabled bool     `json:"enabled"`
	Agents  []string `json:"agents,omitempty"`
}

// MARK: - Tmux In-Memory Bell Hook & Pane Capture

func shellQuotePOSIX(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func tmuxDoubleQuoteEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

// resolveHookExecutable returns a stable binary invocation for hooks:
// prefers `runneld` on PATH when available, falling back to the current executable path.
func resolveHookExecutable(lookPath func(string) (string, error), currentExecutable func() (string, error)) string {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if currentExecutable == nil {
		currentExecutable = os.Executable
	}
	if p, err := lookPath("runneld"); err == nil && strings.TrimSpace(p) != "" {
		return p
	}
	if p, err := currentExecutable(); err == nil && strings.TrimSpace(p) != "" {
		return p
	}
	return "runneld"
}

func buildNotifyCLICommand(execPath, modeFlag, addr, socketName, tokenFile string) string {
	parts := []string{
		shellQuotePOSIX(execPath),
		"notify",
		modeFlag,
	}
	if trimmedAddr := strings.TrimSpace(addr); trimmedAddr != "" && trimmedAddr != ":7681" && trimmedAddr != "127.0.0.1:7681" {
		parts = append(parts, "--addr", shellQuotePOSIX(trimmedAddr))
	}
	if trimmedSock := strings.TrimSpace(socketName); trimmedSock != "" {
		parts = append(parts, "--socket", shellQuotePOSIX(trimmedSock))
	}
	if trimmedTokenFile := strings.TrimSpace(tokenFile); trimmedTokenFile != "" {
		if defPath, err := defaultTokenPath(); err != nil || filepath.Clean(trimmedTokenFile) != filepath.Clean(defPath) {
			parts = append(parts, "--token-file", shellQuotePOSIX(trimmedTokenFile))
		}
	}
	return strings.Join(parts, " ")
}

// BuildTmuxBellHookAction returns the tmux `run-shell -b` action string registered under `alert-bell[99]`.
// Only safe tmux IDs (#{pane_id}, #{window_id}) are expanded by tmux; session/window/command metadata
// is queried directly via `tmux display-message` inside `runneld notify` so untrusted titles never touch a shell.
func BuildTmuxBellHookAction(execPath, addr, socketName, tokenFile string) string {
	baseCmd := buildNotifyCLICommand(execPath, "--from-bell", addr, socketName, tokenFile)
	shellCmd := fmt.Sprintf(`%s --pane-id '#{pane_id}' --window-id '#{window_id}' >/dev/null 2>&1 || true`, baseCmd)
	return fmt.Sprintf(`run-shell -b "%s"`, tmuxDoubleQuoteEscape(shellCmd))
}

// EnsureBellHook installs runneld's in-memory global tmux `alert-bell[99]` hook
// without modifying ~/.tmux.conf or overwriting a user's alert-bell[0] hook.
func (c *TmuxClient) EnsureBellHook(ctx context.Context, execPath, addr, tokenFile string) error {
	action := BuildTmuxBellHookAction(execPath, addr, c.SocketName, tokenFile)
	_, stderr, err := c.run(ctx, "set-hook", "-g", tmuxBellHookSlot, action)
	if err == nil {
		return nil
	}
	if isNoServerError(stderr) {
		return err
	}
	// Fallback for older tmux versions that do not support indexed hook slots:
	// only set alert-bell if no user hook is already installed.
	existing, _, showErr := c.run(ctx, "show-hooks", "-g", "alert-bell")
	if showErr == nil {
		trimmed := strings.TrimSpace(existing)
		if trimmed == "" || trimmed == "alert-bell" || strings.Contains(trimmed, tmuxBellHookMarker) {
			_, stderr2, err2 := c.run(ctx, "set-hook", "-g", "alert-bell", action)
			if err2 != nil {
				return fmt.Errorf("tmux set-hook alert-bell: %s: %w", strings.TrimSpace(stderr2), err2)
			}
			return nil
		}
	}
	return fmt.Errorf("tmux set-hook %s: %s: %w", tmuxBellHookSlot, strings.TrimSpace(stderr), err)
}

// IsBellHookActive checks whether runneld's alert-bell hook is currently registered in tmux memory.
func (c *TmuxClient) IsBellHookActive(ctx context.Context) bool {
	out, _, err := c.run(ctx, "show-hooks", "-g", "alert-bell")
	if err != nil {
		return false
	}
	return strings.Contains(out, tmuxBellHookMarker)
}

// RemoveBellHook cleans up runneld's in-memory alert-bell hook on daemon shutdown.
func (c *TmuxClient) RemoveBellHook(ctx context.Context) {
	_, _, err := c.run(ctx, "set-hook", "-gu", tmuxBellHookSlot)
	if err == nil {
		return
	}
	// Only remove unindexed alert-bell if it belongs to runneld.
	out, _, showErr := c.run(ctx, "show-hooks", "-g", "alert-bell")
	if showErr == nil && strings.Contains(out, tmuxBellHookMarker) {
		_, _, _ = c.run(ctx, "set-hook", "-gu", "alert-bell")
	}
}

// CapturePaneTail captures the last `lines` lines of plain text from the target pane.
func (c *TmuxClient) CapturePaneTail(ctx context.Context, target string, lines int) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", ErrInvalidName
	}
	if lines <= 0 {
		lines = 25
	}
	out, stderr, err := c.runLimited(ctx, 64*1024, "capture-pane", "-p", "-t", target, "-S", fmt.Sprintf("-%d", lines))
	if err != nil {
		return "", fmt.Errorf("tmux capture-pane: %s: %w", strings.TrimSpace(stderr), err)
	}
	return out, nil
}

// MARK: - Bell Pane Classifier

var (
	ansiEscapeRe     = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	numberedChoiceRe = regexp.MustCompile(`^(?:[❯›>*•]\s*)?([1-9])\.\s+(.+)$`)
	exitCodeNonZero  = regexp.MustCompile(`(?i)\b(?:exit status|exited with code|exit code)\s+[1-9][0-9]*\b`)
)

func stripANSI(s string) string {
	return ansiEscapeRe.ReplaceAllString(s, "")
}

func isDecorativeLine(line string) bool {
	if line == "" {
		return true
	}
	for _, r := range line {
		switch {
		case r == ' ' || r == '\t' || r == '-' || r == '_' || r == '=' || r == '~' || r == '|' || r == '+' || r == '*':
			continue
		case r >= 0x2500 && r <= 0x257F: // Unicode box drawing
			continue
		default:
			return false
		}
	}
	return true
}

func tailNonEmptyLines(paneText string, maxLines int) []string {
	cleaned := strings.ReplaceAll(stripANSI(paneText), "\r", "")
	raw := strings.Split(cleaned, "\n")
	lines := make([]string, 0, len(raw))
	for _, l := range raw {
		trimmed := strings.TrimSpace(l)
		if trimmed != "" {
			lines = append(lines, trimmed)
		}
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return lines
}

var permissionPromptPhrases = []string{
	"do you want to proceed",
	"do you want to allow",
	"do you want to run",
	"do you want to make this edit",
	"do you want to execute",
	"allow once",
	"allow always",
	"always allow",
	"allow for this session",
	"allow command",
	"allow this",
	"allow tool",
	"approve this",
	"approve command",
	"approval required",
	"needs your approval",
	"run outside sandbox",
	"permission required",
	"permission requested",
	"waiting for approval",
	"press enter to confirm",
	"confirm execution",
	"[y/n]",
	"(y/n)",
}

var errorLinePrefixes = []string{
	"error:",
	"fatal:",
	"panic:",
	"exception:",
	"command failed",
	"build failed",
	"test failed",
	"traceback (most recent call last)",
}

var errorSubstrings = []string{
	"build failed",
	"test failed",
	"command failed",
	"unhandled exception",
	"segmentation fault",
}

var attentionPromptPhrases = []string{
	"enter to select",
	"select an option",
	"choose an option",
	"type your answer",
	"waiting for your input",
	"waiting for input",
	"space to toggle",
	"other (type your",
}

// inferAgentFromContext tries command first, then tmux window name, then pane text cues
// so Node/Python/semver-wrapped CLIs (where pane_current_command is "node" or "2.1.7")
// are still recognized for accurate bell classification.
func inferAgentFromContext(command, windowName, paneText string) string {
	if a := inferAgentFromCommand(command); a != "" {
		return a
	}
	if a := inferAgentFromCommand(windowName); a != "" {
		return a
	}
	lines := tailNonEmptyLines(paneText, 12)
	joined := strings.ToLower(strings.Join(lines, "\n"))
	switch {
	case strings.Contains(joined, "claude code") || strings.Contains(joined, "claude-code"):
		return "claude"
	case strings.Contains(joined, "antigravity") || strings.Contains(joined, "/grill-me"):
		return "agy"
	case strings.Contains(joined, "openai codex") || strings.Contains(joined, "codex cli"):
		return "codex"
	case strings.Contains(joined, "gemini cli") || strings.Contains(joined, "gemini-cli"):
		return "gemini"
	case strings.Contains(joined, "opencode"):
		return "opencode"
	case strings.Contains(joined, "aider"):
		return "aider"
	default:
		return ""
	}
}

// classifyBellPaneOutput inspects the bottom lines of a tmux pane that just rang the terminal bell
// and classifies the event into permission / attention / error / done / bell with a concise title and body.
func classifyBellPaneOutput(paneText, command, agent string) (kind, title, body string) {
	return classifyBellPaneOutputWithContext(paneText, command, agent, "")
}

func classifyBellPaneOutputWithContext(paneText, command, agent, windowName string) (kind, title, body string) {
	resolvedAgent := strings.TrimSpace(agent)
	if resolvedAgent == "" {
		resolvedAgent = inferAgentFromContext(command, windowName, paneText)
	}

	lines := tailNonEmptyLines(paneText, 16)
	if len(lines) == 0 {
		return "bell", "", ""
	}

	// 1. Permission / interactive approval prompt (inspect bottom 10 lines).
	permWindow := lines
	if len(permWindow) > 10 {
		permWindow = permWindow[len(permWindow)-10:]
	}
	if isPermissionPrompt(permWindow) {
		return "permission", defaultTitleForKind("permission", resolvedAgent, ""), extractPermissionContext(permWindow)
	}

	// 2. Interactive question / choice prompt needing user input.
	if isAttentionPrompt(permWindow) {
		return "attention", defaultTitleForKind("attention", resolvedAgent, ""), extractPermissionContext(permWindow)
	}

	// 3. Explicit failure / error output (inspect bottom 8 lines).
	errWindow := lines
	if len(errWindow) > 8 {
		errWindow = errWindow[len(errWindow)-8:]
	}
	if errLine := matchErrorLine(errWindow); errLine != "" {
		return "error", defaultTitleForKind("error", resolvedAgent, ""), errLine
	}

	// 4. Idle coding agent back at prompt -> task completed (only when an agent is recognized).
	if resolvedAgent != "" {
		doneWindow := lines
		if len(doneWindow) > 6 {
			doneWindow = doneWindow[len(doneWindow)-6:]
		}
		if isIdleAgentPrompt(doneWindow) {
			return "done", defaultTitleForKind("done", resolvedAgent, ""), ""
		}
	}

	// 5. Default fallback: generic bell.
	return "bell", "", ""
}

func isAttentionPrompt(lines []string) bool {
	for _, rawLine := range lines {
		line := strings.TrimSpace(strings.Trim(rawLine, "│┃|"))
		if isDecorativeLine(line) {
			continue
		}
		lower := strings.ToLower(line)
		for _, phrase := range attentionPromptPhrases {
			if strings.Contains(lower, phrase) {
				return true
			}
		}
	}
	return false
}

func isPermissionPrompt(lines []string) bool {
	hasChoice1Approval := false
	hasChoice2 := false

	for _, rawLine := range lines {
		line := strings.TrimSpace(strings.Trim(rawLine, "│┃|"))
		if isDecorativeLine(line) {
			continue
		}
		lower := strings.ToLower(line)
		for _, phrase := range permissionPromptPhrases {
			if strings.Contains(lower, phrase) {
				return true
			}
		}
		if m := numberedChoiceRe.FindStringSubmatch(line); len(m) == 3 {
			num := m[1]
			label := strings.ToLower(m[2])
			if num == "1" && (strings.HasPrefix(label, "yes") || strings.Contains(label, "allow") || strings.Contains(label, "approve")) {
				hasChoice1Approval = true
			}
			if num == "2" {
				hasChoice2 = true
			}
		}
	}
	return hasChoice1Approval && hasChoice2
}

func extractPermissionContext(lines []string) string {
	// Walk from bottom up skipping choice rows, cancel hints, and dividers to find the question or command.
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(strings.Trim(lines[i], "│┃|"))
		if isDecorativeLine(line) {
			continue
		}
		if numberedChoiceRe.MatchString(line) {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "esc to cancel") ||
			strings.Contains(lower, "tab to") ||
			strings.HasPrefix(lower, "enter to ") ||
			strings.HasPrefix(lower, "↑/↓") ||
			strings.HasPrefix(lower, "use arrow") {
			continue
		}
		if line != "" {
			return line
		}
	}
	return ""
}

func matchErrorLine(lines []string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(strings.Trim(lines[i], "│┃|"))
		if isDecorativeLine(line) {
			continue
		}
		trimmedLead := strings.TrimSpace(strings.TrimLeft(line, "✖✗✘❌!•·- "))
		lower := strings.ToLower(trimmedLead)
		for _, prefix := range errorLinePrefixes {
			if strings.HasPrefix(lower, prefix) {
				return trimmedLead
			}
		}
		for _, sub := range errorSubstrings {
			if strings.Contains(lower, sub) {
				return trimmedLead
			}
		}
		if exitCodeNonZero.MatchString(trimmedLead) {
			return trimmedLead
		}
	}
	return ""
}

func isIdleAgentPrompt(lines []string) bool {
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(strings.Trim(lines[i], "│┃|"))
		if isDecorativeLine(line) {
			continue
		}
		lower := strings.ToLower(line)
		if line == "❯" || line == "›" || line == ">" || line == ">>>" ||
			strings.HasPrefix(line, "❯ ") || strings.HasPrefix(line, "› ") || strings.HasPrefix(line, "> ") {
			return true
		}
		if strings.Contains(lower, "for shortcuts") ||
			strings.Contains(lower, "shift+tab") ||
			strings.Contains(lower, "? for help") ||
			strings.Contains(lower, "ctrl+c to exit") ||
			strings.Contains(lower, "ready for input") ||
			strings.Contains(lower, "task completed") {
			return true
		}
	}
	return false
}

// MARK: - Native Agent Hooks Manager (Claude Code, Antigravity, Codex CLI, Gemini CLI)

type HookManager struct {
	HomeDir    string
	ExecPath   string
	Addr       string
	SocketName string
	TokenFile  string
	LookPath   func(string) (string, error)
}

func (m HookManager) lookPath(bin string) (string, error) {
	if m.LookPath != nil {
		return m.LookPath(bin)
	}
	return exec.LookPath(bin)
}

func (m HookManager) claudeSettingsPath() string {
	return filepath.Join(m.HomeDir, ".claude", "settings.json")
}

func (m HookManager) agyHooksPath() string {
	return filepath.Join(m.HomeDir, ".gemini", "config", "hooks.json")
}

func (m HookManager) codexHooksPath() string {
	return filepath.Join(m.HomeDir, ".codex", "hooks.json")
}

func (m HookManager) geminiSettingsPath() string {
	return filepath.Join(m.HomeDir, ".gemini", "settings.json")
}

func (m HookManager) claudeDetected() bool {
	if info, err := os.Stat(filepath.Join(m.HomeDir, ".claude")); err == nil && info.IsDir() {
		return true
	}
	_, err := m.lookPath("claude")
	return err == nil
}

func (m HookManager) agyDetected() bool {
	if info, err := os.Stat(filepath.Join(m.HomeDir, ".gemini", "config")); err == nil && info.IsDir() {
		return true
	}
	if info, err := os.Stat(filepath.Join(m.HomeDir, ".gemini", "antigravity-cli")); err == nil && info.IsDir() {
		return true
	}
	_, err := m.lookPath("agy")
	return err == nil
}

func (m HookManager) codexDetected() bool {
	if info, err := os.Stat(filepath.Join(m.HomeDir, ".codex")); err == nil && info.IsDir() {
		return true
	}
	_, err := m.lookPath("codex")
	return err == nil
}

func (m HookManager) geminiDetected() bool {
	if info, err := os.Stat(m.geminiSettingsPath()); err == nil && !info.IsDir() {
		return true
	}
	_, err := m.lookPath("gemini")
	return err == nil
}

func (m HookManager) Status(tmuxBellActive bool) NotificationHooksStatusResponse {
	agents := []AgentHookStatus{
		{
			ID:         "claude",
			Name:       "Claude Code",
			Detected:   m.claudeDetected(),
			Installed:  isClaudeHookInstalled(m.claudeSettingsPath()),
			ConfigPath: m.claudeSettingsPath(),
		},
		{
			ID:         "agy",
			Name:       "Antigravity (agy)",
			Detected:   m.agyDetected(),
			Installed:  isAgyHookInstalled(m.agyHooksPath()),
			ConfigPath: m.agyHooksPath(),
		},
		{
			ID:         "codex",
			Name:       "Codex CLI",
			Detected:   m.codexDetected(),
			Installed:  isCodexHookInstalled(m.codexHooksPath()),
			ConfigPath: m.codexHooksPath(),
		},
		{
			ID:         "gemini",
			Name:       "Gemini CLI",
			Detected:   m.geminiDetected(),
			Installed:  isGeminiHookInstalled(m.geminiSettingsPath()),
			ConfigPath: m.geminiSettingsPath(),
		},
	}
	return NotificationHooksStatusResponse{
		TmuxBellHookActive: tmuxBellActive,
		Agents:             agents,
	}
}

func formatAgentNameList(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	case 2:
		return names[0] + " and " + names[1]
	default:
		return strings.Join(names[:len(names)-1], ", ") + ", and " + names[len(names)-1]
	}
}

func (m HookManager) SetEnabled(enabled bool, requestedAgents []string, tmuxBellActive bool) (NotificationHooksStatusResponse, error) {
	status := m.Status(tmuxBellActive)
	targets := make(map[string]bool)

	if len(requestedAgents) > 0 {
		for _, a := range requestedAgents {
			id := strings.ToLower(strings.TrimSpace(a))
			switch id {
			case "claude", "claude-code":
				targets["claude"] = true
			case "agy", "antigravity":
				targets["agy"] = true
			case "codex", "codex-cli":
				targets["codex"] = true
			case "gemini", "gemini-cli":
				targets["gemini"] = true
			default:
				return status, fmt.Errorf("unsupported agent %q (supported: claude, agy, codex, gemini)", a)
			}
		}
	} else {
		for _, a := range status.Agents {
			if enabled {
				if a.Detected || a.Installed {
					targets[a.ID] = true
				}
			} else {
				if a.Installed {
					targets[a.ID] = true
				}
			}
		}
	}

	if enabled && len(targets) == 0 {
		res := m.Status(tmuxBellActive)
		res.Summary = "No supported agents detected on this host; automatic tmux bell alerts remain active."
		return res, nil
	}

	var changedNames []string
	if targets["claude"] {
		cmd := buildNotifyCLICommand(m.ExecPath, "--from-claude-hook", m.Addr, m.SocketName, m.TokenFile)
		if enabled {
			if err := installClaudeHooks(m.claudeSettingsPath(), cmd); err != nil {
				return status, fmt.Errorf("install Claude Code hooks: %w", err)
			}
		} else {
			if err := uninstallClaudeHooks(m.claudeSettingsPath()); err != nil {
				return status, fmt.Errorf("uninstall Claude Code hooks: %w", err)
			}
		}
		changedNames = append(changedNames, "Claude Code")
	}

	if targets["agy"] {
		cmd := buildNotifyCLICommand(m.ExecPath, "--from-agy-hook", m.Addr, m.SocketName, m.TokenFile)
		if enabled {
			if err := installAgyHooks(m.agyHooksPath(), cmd); err != nil {
				return status, fmt.Errorf("install Antigravity hooks: %w", err)
			}
		} else {
			if err := uninstallAgyHooks(m.agyHooksPath()); err != nil {
				return status, fmt.Errorf("uninstall Antigravity hooks: %w", err)
			}
		}
		changedNames = append(changedNames, "Antigravity (agy)")
	}

	if targets["codex"] {
		cmd := buildNotifyCLICommand(m.ExecPath, "--from-codex-hook", m.Addr, m.SocketName, m.TokenFile)
		if enabled {
			if err := installCodexHooks(m.codexHooksPath(), cmd); err != nil {
				return status, fmt.Errorf("install Codex CLI hooks: %w", err)
			}
		} else {
			if err := uninstallCodexHooks(m.codexHooksPath()); err != nil {
				return status, fmt.Errorf("uninstall Codex CLI hooks: %w", err)
			}
		}
		changedNames = append(changedNames, "Codex CLI")
	}

	if targets["gemini"] {
		cmd := buildNotifyCLICommand(m.ExecPath, "--from-gemini-hook", m.Addr, m.SocketName, m.TokenFile)
		if enabled {
			if err := installGeminiHooks(m.geminiSettingsPath(), cmd); err != nil {
				return status, fmt.Errorf("install Gemini CLI hooks: %w", err)
			}
		} else {
			if err := uninstallGeminiHooks(m.geminiSettingsPath()); err != nil {
				return status, fmt.Errorf("uninstall Gemini CLI hooks: %w", err)
			}
		}
		changedNames = append(changedNames, "Gemini CLI")
	}

	updated := m.Status(tmuxBellActive)
	if len(changedNames) > 0 {
		if enabled {
			updated.Summary = "Installed native hooks for " + formatAgentNameList(changedNames)
		} else {
			updated.Summary = "Removed native hooks for " + formatAgentNameList(changedNames)
		}
	} else if !enabled {
		updated.Summary = "No native agent hooks were installed"
	}
	return updated, nil
}

// --- Shared JSON Event Hooks (Claude Code, Codex CLI, Gemini CLI) ---

type jsonHookEventSpec struct {
	Event   string
	Matcher string
	Name    string
	Timeout int
}

func isRunnelHookCommand(cmd, flagName string) bool {
	return strings.Contains(cmd, "notify --"+flagName) || strings.Contains(cmd, "notify -"+flagName)
}

func jsonHookEntryMatches(entry any, flagName string) bool {
	obj, ok := entry.(map[string]any)
	if !ok {
		return false
	}
	if cmd, ok := obj["command"].(string); ok && isRunnelHookCommand(cmd, flagName) {
		return true
	}
	inner, ok := obj["hooks"].([]any)
	if !ok {
		return false
	}
	for _, h := range inner {
		hObj, ok := h.(map[string]any)
		if !ok {
			continue
		}
		if cmd, ok := hObj["command"].(string); ok && isRunnelHookCommand(cmd, flagName) {
			return true
		}
	}
	return false
}

func filterNonRunnelJSONHookEntries(entries []any, flagName string) []any {
	out := make([]any, 0, len(entries))
	for _, entry := range entries {
		if jsonHookEntryMatches(entry, flagName) {
			// If an entry group mixes Runnel and non-Runnel hooks, strip only Runnel hooks.
			obj, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			inner, ok := obj["hooks"].([]any)
			if !ok {
				continue
			}
			keptInner := make([]any, 0, len(inner))
			for _, h := range inner {
				hObj, ok := h.(map[string]any)
				if ok {
					if cmd, ok := hObj["command"].(string); ok && isRunnelHookCommand(cmd, flagName) {
						continue
					}
				}
				keptInner = append(keptInner, h)
			}
			if len(keptInner) > 0 {
				cloned := make(map[string]any, len(obj))
				for k, v := range obj {
					cloned[k] = v
				}
				cloned["hooks"] = keptInner
				out = append(out, cloned)
			}
			continue
		}
		out = append(out, entry)
	}
	return out
}

func isJSONEventHookInstalled(path, flagName string, events []string) bool {
	root, err := readJSONObject(path)
	if err != nil || root == nil {
		return false
	}
	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok {
		return false
	}
	for _, ev := range events {
		entries, ok := hooksMap[ev].([]any)
		if !ok {
			continue
		}
		for _, entry := range entries {
			if jsonHookEntryMatches(entry, flagName) {
				return true
			}
		}
	}
	return false
}

func installJSONEventHooks(path, flagName, command string, specs []jsonHookEventSpec) error {
	root, err := readJSONObject(path)
	if err != nil {
		return err
	}
	if root == nil {
		root = make(map[string]any)
	}

	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok || hooksMap == nil {
		hooksMap = make(map[string]any)
	}

	for _, spec := range specs {
		handler := map[string]any{
			"type":    "command",
			"command": command,
		}
		if spec.Name != "" {
			handler["name"] = spec.Name
		}
		if spec.Timeout > 0 {
			handler["timeout"] = spec.Timeout
		}
		runnelEntry := map[string]any{
			"matcher": spec.Matcher,
			"hooks":   []any{handler},
		}

		var existing []any
		if arr, ok := hooksMap[spec.Event].([]any); ok {
			existing = filterNonRunnelJSONHookEntries(arr, flagName)
		}
		hooksMap[spec.Event] = append(existing, runnelEntry)
	}
	root["hooks"] = hooksMap
	return writeJSONFileAtomic(path, root)
}

func uninstallJSONEventHooks(path, flagName string, events []string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil
	}
	root, err := readJSONObject(path)
	if err != nil {
		return err
	}
	if root == nil {
		return nil
	}
	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok || hooksMap == nil {
		return nil
	}
	for _, ev := range events {
		arr, ok := hooksMap[ev].([]any)
		if !ok {
			continue
		}
		kept := filterNonRunnelJSONHookEntries(arr, flagName)
		if len(kept) == 0 {
			delete(hooksMap, ev)
		} else {
			hooksMap[ev] = kept
		}
	}
	if len(hooksMap) == 0 {
		delete(root, "hooks")
	} else {
		root["hooks"] = hooksMap
	}
	return writeJSONFileAtomic(path, root)
}

// --- Claude Code (~/.claude/settings.json) ---

var claudeHookEvents = []string{"PreToolUse", "Notification", "PermissionRequest", "Stop"}

var claudeHookSpecs = []jsonHookEventSpec{
	{Event: "PreToolUse", Matcher: "AskUserQuestion"},
	{Event: "Notification", Matcher: ""},
	{Event: "PermissionRequest", Matcher: ""},
	{Event: "Stop", Matcher: ""},
}

func isClaudeHookInstalled(path string) bool {
	return isJSONEventHookInstalled(path, "from-claude-hook", claudeHookEvents)
}

func installClaudeHooks(path, command string) error {
	return installJSONEventHooks(path, "from-claude-hook", command, claudeHookSpecs)
}

func uninstallClaudeHooks(path string) error {
	return uninstallJSONEventHooks(path, "from-claude-hook", claudeHookEvents)
}

// --- OpenAI Codex CLI (~/.codex/hooks.json) ---

var codexHookEvents = []string{"PermissionRequest", "Stop"}

var codexHookSpecs = []jsonHookEventSpec{
	{Event: "PermissionRequest", Matcher: "", Timeout: 5},
	{Event: "Stop", Matcher: "", Timeout: 5},
}

func isCodexHookInstalled(path string) bool {
	return isJSONEventHookInstalled(path, "from-codex-hook", codexHookEvents)
}

func installCodexHooks(path, command string) error {
	return installJSONEventHooks(path, "from-codex-hook", command, codexHookSpecs)
}

func uninstallCodexHooks(path string) error {
	return uninstallJSONEventHooks(path, "from-codex-hook", codexHookEvents)
}

// --- Gemini CLI (~/.gemini/settings.json) ---

var geminiHookEvents = []string{"Notification", "AfterAgent"}

var geminiHookSpecs = []jsonHookEventSpec{
	{Event: "Notification", Matcher: "*", Name: "runnel-notify", Timeout: 5000},
	{Event: "AfterAgent", Matcher: "*", Name: "runnel-notify", Timeout: 5000},
}

func isGeminiHookInstalled(path string) bool {
	return isJSONEventHookInstalled(path, "from-gemini-hook", geminiHookEvents)
}

func installGeminiHooks(path, command string) error {
	return installJSONEventHooks(path, "from-gemini-hook", command, geminiHookSpecs)
}

func uninstallGeminiHooks(path string) error {
	return uninstallJSONEventHooks(path, "from-gemini-hook", geminiHookEvents)
}

// --- Antigravity / agy (~/.gemini/config/hooks.json) ---

func isAgyHookInstalled(path string) bool {
	root, err := readJSONObject(path)
	if err != nil || root == nil {
		return false
	}
	entry, ok := root[agyHookEntryKey].(map[string]any)
	if !ok || entry == nil {
		return false
	}
	if enabled, ok := entry["enabled"].(bool); ok && !enabled {
		return false
	}
	stopHandlers, ok := entry["Stop"].([]any)
	return ok && len(stopHandlers) > 0
}

func installAgyHooks(path, command string) error {
	root, err := readJSONObject(path)
	if err != nil {
		return err
	}
	if root == nil {
		root = make(map[string]any)
	}
	handler := map[string]any{
		"type":    "command",
		"command": command,
		"timeout": 5,
	}
	root[agyHookEntryKey] = map[string]any{
		"PreToolUse": []any{
			map[string]any{
				"matcher": "ask_question|run_command",
				"hooks":   []any{handler},
			},
		},
		"Stop": []any{
			map[string]any{
				"type":    "command",
				"command": command,
				"timeout": 5,
			},
		},
	}
	return writeJSONFileAtomic(path, root)
}

func uninstallAgyHooks(path string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil
	}
	root, err := readJSONObject(path)
	if err != nil {
		return err
	}
	if root == nil {
		return nil
	}
	if _, exists := root[agyHookEntryKey]; !exists {
		return nil
	}
	delete(root, agyHookEntryKey)
	return writeJSONFileAtomic(path, root)
}

func readJSONObject(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return map[string]any{}, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return obj, nil
}

func writeJSONFileAtomic(path string, obj map[string]any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create dir %s: %w", dir, err)
	}

	perm := os.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		perm = info.Mode().Perm()
	}

	data, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".runneld-hook-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// MARK: - Server Integration & HTTP Handlers

func (s *Server) hookManager() HookManager {
	execPath := s.cfg.ExecPath
	if execPath == "" {
		execPath = resolveHookExecutable(nil, nil)
	}
	addr := s.cfg.ListenAddr
	if addr == "" && s.cfg.ListenPort > 0 && s.cfg.ListenPort != 7681 {
		addr = fmt.Sprintf(":%d", s.cfg.ListenPort)
	}
	return HookManager{
		HomeDir:    s.homeDir,
		ExecPath:   execPath,
		Addr:       addr,
		SocketName: s.tmux.SocketName,
		TokenFile:  s.cfg.TokenFile,
	}
}

const bellHookRecheckInterval = 30 * time.Second

// ensureTmuxBellHookAsync ensures the in-memory tmux alert-bell hook is installed
// whenever a tmux server is active, re-verifying periodically so tmux server restarts
// do not permanently drop alert-bell notifications.
func (s *Server) ensureTmuxBellHookAsync() {
	if s.cfg.DisableAutoBellHook {
		return
	}
	lastChecked := s.bellHookCheckedAt.Load()
	if lastChecked > 0 && time.Since(time.Unix(0, lastChecked)) < bellHookRecheckInterval {
		return
	}
	if !s.bellHookMu.TryLock() {
		return
	}
	go func() {
		defer s.bellHookMu.Unlock()
		if lc := s.bellHookCheckedAt.Load(); lc > 0 && time.Since(time.Unix(0, lc)) < bellHookRecheckInterval {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if s.tmux.IsBellHookActive(ctx) {
			s.bellHookCheckedAt.Store(time.Now().UnixNano())
			return
		}
		hm := s.hookManager()
		if err := s.tmux.EnsureBellHook(ctx, hm.ExecPath, hm.Addr, hm.TokenFile); err == nil {
			s.bellHookCheckedAt.Store(time.Now().UnixNano())
			slog.Info("registered in-memory tmux alert-bell hook")
		}
	}()
}

func (s *Server) handleNotificationHooksStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	tmuxActive := s.tmux.IsBellHookActive(ctx)
	if !tmuxActive && !s.cfg.DisableAutoBellHook {
		hm := s.hookManager()
		if err := s.tmux.EnsureBellHook(ctx, hm.ExecPath, hm.Addr, hm.TokenFile); err == nil {
			s.bellHookCheckedAt.Store(time.Now().UnixNano())
			tmuxActive = true
		}
	} else if tmuxActive {
		s.bellHookCheckedAt.Store(time.Now().UnixNano())
	}
	writeJSON(w, http.StatusOK, s.hookManager().Status(tmuxActive))
}

func (s *Server) handleSetNotificationHooks(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[setNotificationHooksRequest](w, r, 4096, false)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	tmuxActive := s.tmux.IsBellHookActive(ctx)
	res, err := s.hookManager().SetEnabled(req.Enabled, req.Agents, tmuxActive)
	if err != nil {
		if strings.Contains(err.Error(), "unsupported agent") {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeInternalError(w, "update notification hooks failed", err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// MARK: - CLI Subcommand: `runneld hooks`

func runHooksCommand(args []string) int {
	action := "status"
	flagArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action = strings.ToLower(strings.TrimSpace(args[0]))
		flagArgs = args[1:]
	}

	fs := flag.NewFlagSet("hooks", flag.ContinueOnError)
	addr := fs.String("addr", envOrDefault("RUNNELD_ADDR", ":7681"), "runneld listen address")
	socketName := fs.String("socket", os.Getenv("TMUX_SOCKET"), "Optional tmux socket name (-L)")
	tokenFile := fs.String("token-file", "", "Optional token file override")
	agentFlag := fs.String("agent", "", "Comma-separated agents to target (claude,agy,codex,gemini); defaults to detected agents")
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: resolve home dir: %v\n", err)
		return 1
	}

	hm := HookManager{
		HomeDir:    home,
		ExecPath:   resolveHookExecutable(nil, nil),
		Addr:       *addr,
		SocketName: *socketName,
		TokenFile:  *tokenFile,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tmuxActive := NewTmuxClient(*socketName).IsBellHookActive(ctx)

	var requested []string
	if strings.TrimSpace(*agentFlag) != "" {
		for _, part := range strings.Split(*agentFlag, ",") {
			if p := strings.TrimSpace(part); p != "" {
				requested = append(requested, p)
			}
		}
	}

	switch action {
	case "status":
		st := hm.Status(tmuxActive)
		printHooksStatus(st)
		return 0
	case "install":
		st, err := hm.SetEnabled(true, requested, tmuxActive)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if st.Summary != "" {
			fmt.Println("✓ " + st.Summary)
		}
		printHooksStatus(st)
		return 0
	case "uninstall", "remove":
		st, err := hm.SetEnabled(false, requested, tmuxActive)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if st.Summary != "" {
			fmt.Println("✓ " + st.Summary)
		}
		printHooksStatus(st)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "error: unknown hooks action %q (expected status, install, or uninstall)\n", action)
		return 2
	}
}

func printHooksStatus(st NotificationHooksStatusResponse) {
	bellState := "inactive (registers automatically when runneld + tmux are running)"
	if st.TmuxBellHookActive {
		bellState = "active (in-memory tmux alert-bell hook)"
	}
	fmt.Printf("  tmux bell alerts:  %s\n", bellState)
	for _, a := range st.Agents {
		state := "not detected"
		if a.Installed {
			state = "installed"
		} else if a.Detected {
			state = "detected (not installed)"
		}
		fmt.Printf("  %-18s %s (%s)\n", a.Name+":", state, a.ConfigPath)
	}
}

func promptYesNoDefaultYes(in io.Reader, prompt string) bool {
	fmt.Print(prompt)
	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "" || ans == "y" || ans == "yes"
}
