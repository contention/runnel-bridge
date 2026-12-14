package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrSessionNotFound  = errors.New("session not found")
	ErrSessionExists    = errors.New("session already exists")
	ErrInvalidName      = errors.New("invalid name")
	ErrInvalidDir       = errors.New("invalid directory")
	ErrTmuxNotInstalled = errors.New("tmux is not installed")
)

var (
	validSessionNameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	validSessionIDRe   = regexp.MustCompile(`^\$[0-9]+$`)
	validWindowIDRe    = regexp.MustCompile(`^@[0-9]+$`)
	validPaneIDRe      = regexp.MustCompile(`^%[0-9]+$`)
)

const (
	defaultTmuxCmdTimeout     = 10 * time.Second
	defaultTmuxMaxOutputBytes = 256 * 1024
	scrollbackMaxOutputBytes  = 4 * 1024 * 1024
	// Use a printable ASCII delimiter so tmux never sanitizes it in non-UTF-8
	// locales (e.g. launchd/systemd where tmux 3.8 turns 0x1f into '_').
	tmuxFieldSep = "<<RUNNELD_SEP>>"
)

func isValidSessionName(name string) bool {
	if !validSessionNameRe.MatchString(name) {
		return false
	}
	if name == "." || name == ".." || strings.HasPrefix(name, "-") {
		return false
	}
	return true
}

func isValidWindowName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Session represents a tmux session.
type Session struct {
	Name                 string `json:"name"`
	Windows              int    `json:"windows"`
	Attached             int    `json:"attached"`
	Created              int64  `json:"created"`
	Activity             int64  `json:"activity"`
	Dir                  string `json:"dir,omitempty"`
	UnreadNotifications  int    `json:"unread_notifications,omitempty"`
	HighestAttentionKind string `json:"highest_attention_kind,omitempty"`
}

// Window represents a tmux window inside a session.
type Window struct {
	ID           string `json:"id"`
	Index        int    `json:"index"`
	Name         string `json:"name"`
	Active       bool   `json:"active"`
	Panes        int    `json:"panes"`
	Zoomed       bool   `json:"zoomed"`
	ActivePaneID string `json:"active_pane_id,omitempty"`
}

// SessionSnapshot captures session metadata and windows from a single tmux invocation.
type SessionSnapshot struct {
	Name    string
	Dir     string
	Windows []Window
}

// TmuxClient executes tmux CLI commands against either the default server
// or an isolated socket (when SocketName is set, useful for tests).
type TmuxClient struct {
	Binary     string
	SocketName string

	featuresOnce sync.Once
	hasFeatures  bool
}

func NewTmuxClient(socketName string) *TmuxClient {
	return &TmuxClient{
		Binary:     "tmux",
		SocketName: socketName,
	}
}

func (c *TmuxClient) baseArgs(args ...string) []string {
	prefix := make([]string, 0, 3)
	if len(args) == 0 || args[0] != "-V" {
		// Force UTF-8 output regardless of launchd/systemd C locale so Unicode
		// window titles and directories are preserved intact.
		prefix = append(prefix, "-u")
	}
	if c.SocketName != "" {
		prefix = append(prefix, "-L", c.SocketName)
	}
	return append(prefix, args...)
}

// CheckAvailable reports whether the tmux binary is installed and returns its version string.
func (c *TmuxClient) CheckAvailable(ctx context.Context) (available bool, version string, err error) {
	if _, lookErr := exec.LookPath(c.Binary); lookErr != nil {
		return false, "", ErrTmuxNotInstalled
	}
	out, _, runErr := c.run(ctx, "-V")
	if runErr != nil {
		return false, "", runErr
	}
	return true, strings.TrimSpace(out), nil
}

func (c *TmuxClient) run(ctx context.Context, args ...string) (string, string, error) {
	return c.runLimited(ctx, defaultTmuxMaxOutputBytes, args...)
}

func (c *TmuxClient) runLimited(ctx context.Context, maxOut int, args ...string) (string, string, error) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultTmuxCmdTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, c.Binary, c.baseArgs(args...)...)
	cmd.Env = cleanSubprocessEnv()
	stdout := newLimitedBuffer(maxOut)
	stderr := newLimitedBuffer(64 * 1024)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if err != nil && errors.Is(err, exec.ErrNotFound) {
		return stdout.String(), stderr.String(), ErrTmuxNotInstalled
	}
	return stdout.String(), stderr.String(), err
}

// tmuxSupportsClientFeatures reports whether a `tmux -V` string represents tmux 3.2+,
// which added the top-level `-T features` client flag (including DECSET 2026 `sync`).
func tmuxSupportsClientFeatures(version string) bool {
	s := strings.ToLower(strings.TrimSpace(version))
	if s == "" {
		return false
	}
	s = strings.TrimPrefix(s, "tmux")
	s = strings.TrimSpace(s)
	if strings.Contains(s, "master") {
		return true
	}
	s = strings.TrimPrefix(s, "next-")
	parts := strings.SplitN(s, ".", 2)
	if len(parts) < 2 {
		return false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return false
	}
	minorStr := parts[1]
	end := 0
	for end < len(minorStr) && minorStr[end] >= '0' && minorStr[end] <= '9' {
		end++
	}
	if end == 0 {
		return false
	}
	minor, err := strconv.Atoi(minorStr[:end])
	if err != nil {
		return false
	}
	return major > 3 || (major == 3 && minor >= 2)
}

// SupportsClientFeatures reports whether the installed tmux supports `-T features` (tmux 3.2+).
func (c *TmuxClient) SupportsClientFeatures(ctx context.Context) bool {
	c.featuresOnce.Do(func() {
		checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		ok, ver, _ := c.CheckAvailable(checkCtx)
		c.hasFeatures = ok && tmuxSupportsClientFeatures(ver)
	})
	return c.hasFeatures
}

// AttachCommand builds the exec.Cmd used to attach a PTY to a tmux session.
func (c *TmuxClient) AttachCommand(ctx context.Context, sessionRef string, readOnly bool) (*exec.Cmd, error) {
	target, err := sessionTarget(sessionRef)
	if err != nil {
		return nil, err
	}
	cmdArgs := c.baseArgs()
	if c.SupportsClientFeatures(ctx) {
		// Advertise 24-bit color (`RGB`) and OSC 8 hyperlinks; tmux 3.8+ negotiates
		// DECSET 2026 synchronized output dynamically via DECRQM (?2026$p).
		cmdArgs = append(cmdArgs, "-T", "RGB,hyperlinks")
	}
	cmdArgs = append(cmdArgs, "attach-session")
	if readOnly {
		cmdArgs = append(cmdArgs, "-r")
	}
	cmdArgs = append(cmdArgs, "-t", target)
	cmd := exec.CommandContext(ctx, c.Binary, cmdArgs...)
	return cmd, nil
}

// ListSessions returns all active tmux sessions. If no tmux server is running,
// it returns an empty slice and nil error.
func (c *TmuxClient) ListSessions(ctx context.Context) ([]Session, error) {
	const format = "#{session_name}" + tmuxFieldSep + "#{session_windows}" + tmuxFieldSep + "#{session_attached}" + tmuxFieldSep + "#{session_created}" + tmuxFieldSep + "#{session_activity}" + tmuxFieldSep + "#{@default_dir}"
	out, stderr, err := c.run(ctx, "list-sessions", "-F", format)
	if err != nil {
		if isNoServerError(stderr) {
			return []Session{}, nil
		}
		return nil, fmt.Errorf("tmux list-sessions: %s: %w", strings.TrimSpace(stderr), err)
	}

	sessions := make([]Session, 0)
	for _, line := range splitNonEmptyLines(out) {
		parts := strings.Split(line, tmuxFieldSep)
		if len(parts) < 5 {
			continue
		}
		windows, _ := strconv.Atoi(parts[1])
		attached, _ := strconv.Atoi(parts[2])
		created, _ := strconv.ParseInt(parts[3], 10, 64)
		activity, _ := strconv.ParseInt(parts[4], 10, 64)
		dir := ""
		if len(parts) >= 6 {
			dir = parts[5]
		}
		sessions = append(sessions, Session{
			Name:     parts[0],
			Windows:  windows,
			Attached: attached,
			Created:  created,
			Activity: activity,
			Dir:      dir,
		})
	}
	return sessions, nil
}

// HasSession reports whether a session with the exact given name exists.
func (c *TmuxClient) HasSession(ctx context.Context, name string) (bool, error) {
	target, err := sessionTarget(name)
	if err != nil {
		return false, err
	}
	_, stderr, err := c.run(ctx, "has-session", "-t", target)
	if err != nil {
		if isNoServerError(stderr) || isNotFoundError(stderr) {
			return false, nil
		}
		return false, fmt.Errorf("tmux has-session: %s: %w", strings.TrimSpace(stderr), err)
	}
	return true, nil
}

// NewSession creates a new detached tmux session. If name is empty, tmux assigns one.
// When startDir is empty, tmux starts the session in the user's home directory without
// pinning @default_dir (so subsequent new windows follow the active pane's directory).
func (c *TmuxClient) NewSession(ctx context.Context, name, startDir string) (Session, error) {
	return c.NewSessionWithDefaultDir(ctx, name, startDir, "")
}

// NewSessionWithDefaultDir creates a new detached tmux session. When startDir is non-empty,
// the session starts there and saves @default_dir. When startDir is empty, the session starts
// in defaultStartDir (or os.UserHomeDir() if empty) without setting @default_dir so new
// sessions never inherit runneld's own working directory (such as "/" under launchd).
func (c *TmuxClient) NewSessionWithDefaultDir(ctx context.Context, name, startDir, defaultStartDir string) (Session, error) {
	const format = "#{session_id}" + tmuxFieldSep + "#{session_name}" + tmuxFieldSep + "#{session_windows}" + tmuxFieldSep + "#{session_attached}" + tmuxFieldSep + "#{session_created}" + tmuxFieldSep + "#{session_activity}"
	args := []string{"new-session", "-d", "-P", "-F", format}
	if name != "" {
		if !isValidSessionName(name) {
			return Session{}, ErrInvalidName
		}
		args = append(args, "-s", name)
	}
	cleanDir := ""
	if trimmedDir := strings.TrimSpace(startDir); trimmedDir != "" {
		validated, err := validateDirectory(trimmedDir)
		if err != nil {
			return Session{}, err
		}
		cleanDir = validated
		args = append(args, "-c", cleanDir)
	} else {
		launchDir := strings.TrimSpace(defaultStartDir)
		if launchDir == "" {
			if home, err := os.UserHomeDir(); err == nil {
				launchDir = strings.TrimSpace(home)
			}
		}
		if launchDir != "" {
			if validated, err := validateDirectory(launchDir); err == nil {
				args = append(args, "-c", validated)
			}
		}
	}

	out, stderr, err := c.run(ctx, args...)
	if err != nil {
		if strings.Contains(strings.ToLower(stderr), "duplicate session") {
			return Session{}, ErrSessionExists
		}
		return Session{}, fmt.Errorf("tmux new-session: %s: %w", strings.TrimSpace(stderr), err)
	}

	parts := strings.Split(strings.TrimSpace(out), tmuxFieldSep)
	if len(parts) >= 6 {
		sessionID := parts[0]
		windows, _ := strconv.Atoi(parts[2])
		if windows < 1 {
			windows = 1
		}
		attached, _ := strconv.Atoi(parts[3])
		created, _ := strconv.ParseInt(parts[4], 10, 64)
		activity, _ := strconv.ParseInt(parts[5], 10, 64)
		if cleanDir != "" {
			ref := parts[1]
			if validSessionIDRe.MatchString(sessionID) {
				ref = sessionID
			}
			_ = c.SetSessionDir(ctx, ref, cleanDir)
		}
		return Session{
			Name:     parts[1],
			Windows:  windows,
			Attached: attached,
			Created:  created,
			Activity: activity,
			Dir:      cleanDir,
		}, nil
	}

	createdName := strings.TrimSpace(out)
	if cleanDir != "" {
		_ = c.SetSessionDir(ctx, createdName, cleanDir)
	}
	return Session{Name: createdName, Windows: 1, Dir: cleanDir}, nil
}

// SessionCWD returns the session's saved @default_dir if set, otherwise the active pane's
// working directory, using a single tmux list-panes subprocess call.
func (c *TmuxClient) SessionCWD(ctx context.Context, sessionRef string) (string, error) {
	target, err := sessionTarget(sessionRef)
	if err != nil {
		return "", err
	}
	const format = "#{pane_active}" + tmuxFieldSep + "#{@default_dir}" + tmuxFieldSep + "#{pane_current_path}"
	out, stderr, err := c.run(ctx, "list-panes", "-t", target, "-F", format)
	if err != nil {
		if isNoServerError(stderr) || isNotFoundError(stderr) {
			return "", ErrSessionNotFound
		}
		return "", fmt.Errorf("tmux list-panes: %s: %w", strings.TrimSpace(stderr), err)
	}
	var fallback string
	for _, line := range splitNonEmptyLines(out) {
		parts := strings.SplitN(line, tmuxFieldSep, 3)
		if len(parts) != 3 {
			continue
		}
		if defaultDir := strings.TrimSpace(parts[1]); defaultDir != "" {
			return defaultDir, nil
		}
		if parts[0] == "1" {
			return parts[2], nil
		}
		if fallback == "" {
			fallback = parts[2]
		}
	}
	return fallback, nil
}

// ActivePaneDir returns the working directory of the active pane in the session.
func (c *TmuxClient) ActivePaneDir(ctx context.Context, sessionRef string) (string, error) {
	target, err := sessionTarget(sessionRef)
	if err != nil {
		return "", err
	}
	out, stderr, err := c.run(ctx, "list-panes", "-t", target, "-F", "#{pane_active}\t#{pane_current_path}")
	if err != nil {
		if isNoServerError(stderr) || isNotFoundError(stderr) {
			return "", ErrSessionNotFound
		}
		return "", fmt.Errorf("tmux list-panes: %s: %w", strings.TrimSpace(stderr), err)
	}
	var fallback string
	for _, line := range splitNonEmptyLines(out) {
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		if parts[0] == "1" {
			return parts[1], nil
		}
		if fallback == "" {
			fallback = parts[1]
		}
	}
	return fallback, nil
}

// resolveOptionTarget resolves a session name or "$id" into an exact "$id" for
// tmux show-option / set-option (which do not accept the "=" exact-match prefix).
func (c *TmuxClient) resolveOptionTarget(ctx context.Context, sessionRef string) (string, error) {
	if validSessionIDRe.MatchString(sessionRef) {
		return sessionRef, nil
	}
	return c.SessionID(ctx, sessionRef)
}

// SessionDir returns the saved @default_dir option for a session (or "" if unset).
func (c *TmuxClient) SessionDir(ctx context.Context, sessionRef string) (string, error) {
	target, err := c.resolveOptionTarget(ctx, sessionRef)
	if err != nil {
		return "", err
	}
	// -qv suppresses errors when @default_dir is unset on tmux 3.2+.
	out, _, err := c.run(ctx, "show-option", "-qv", "-t", target, "@default_dir")
	if err != nil {
		return "", nil
	}
	return strings.TrimSpace(out), nil
}

// SetSessionDir saves or clears @default_dir on the session so new windows open there.
func (c *TmuxClient) SetSessionDir(ctx context.Context, sessionRef, dir string) error {
	target, err := c.resolveOptionTarget(ctx, sessionRef)
	if err != nil {
		return err
	}
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		// -qu avoids failures when @default_dir was never set (tmux 3.2-3.4).
		_, stderr, err := c.run(ctx, "set-option", "-qu", "-t", target, "@default_dir")
		if err != nil && !isNoServerError(stderr) && !isNotFoundError(stderr) && !isUnsetOptionError(stderr) {
			return fmt.Errorf("tmux unset @default_dir: %s: %w", strings.TrimSpace(stderr), err)
		}
		return nil
	}
	cleanDir, err := validateDirectory(trimmed)
	if err != nil {
		return err
	}
	_, stderr, err := c.run(ctx, "set-option", "-t", target, "@default_dir", cleanDir)
	if err != nil {
		if isNoServerError(stderr) || isNotFoundError(stderr) {
			return ErrSessionNotFound
		}
		return fmt.Errorf("tmux set @default_dir: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

func validateDirectory(raw string) (string, error) {
	home, _ := os.UserHomeDir()
	clean := resolvePath(raw, home)
	info, err := os.Stat(clean)
	if err != nil || !info.IsDir() {
		return "", ErrInvalidDir
	}
	return clean, nil
}

// SessionID returns the immutable tmux session ID (e.g. "$0") for an exact session name.
func (c *TmuxClient) SessionID(ctx context.Context, name string) (string, error) {
	if !isValidSessionName(name) {
		return "", ErrInvalidName
	}
	out, stderr, err := c.run(ctx, "list-sessions", "-F", "#{session_id}\t#{session_name}")
	if err != nil {
		if isNoServerError(stderr) {
			return "", ErrSessionNotFound
		}
		return "", fmt.Errorf("tmux session id: %s: %w", strings.TrimSpace(stderr), err)
	}
	for _, line := range splitNonEmptyLines(out) {
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) == 2 && parts[1] == name && validSessionIDRe.MatchString(parts[0]) {
			return parts[0], nil
		}
	}
	return "", ErrSessionNotFound
}

// RenameSession renames a session identified by exact name or immutable "$id".
func (c *TmuxClient) RenameSession(ctx context.Context, sessionRef, newName string) error {
	target, err := sessionTarget(sessionRef)
	if err != nil {
		return err
	}
	newName = strings.TrimSpace(newName)
	if !isValidSessionName(newName) {
		return ErrInvalidName
	}
	_, stderr, err := c.run(ctx, "rename-session", "-t", target, "--", newName)
	if err != nil {
		lower := strings.ToLower(stderr)
		if strings.Contains(lower, "duplicate session") {
			return ErrSessionExists
		}
		if isNoServerError(stderr) || isNotFoundError(stderr) {
			return ErrSessionNotFound
		}
		return fmt.Errorf("tmux rename-session: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

// KillSession kills the named tmux session.
func (c *TmuxClient) KillSession(ctx context.Context, name string) error {
	target, err := sessionTarget(name)
	if err != nil {
		return err
	}
	_, stderr, err := c.run(ctx, "kill-session", "-t", target)
	if err != nil {
		if isNoServerError(stderr) || isNotFoundError(stderr) {
			return ErrSessionNotFound
		}
		return fmt.Errorf("tmux kill-session: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

// GetSessionSnapshot returns the session's current name, @default_dir, and window list
// using a single tmux list-windows subprocess call.
func (c *TmuxClient) GetSessionSnapshot(ctx context.Context, sessionRef string) (SessionSnapshot, error) {
	snap, _, _, err := c.getSessionSnapshotIfChanged(ctx, sessionRef, "")
	return snap, err
}

func (c *TmuxClient) getSessionSnapshotIfChanged(ctx context.Context, sessionRef, prevRaw string) (SessionSnapshot, string, bool, error) {
	target, err := sessionTarget(sessionRef)
	if err != nil {
		return SessionSnapshot{}, "", false, err
	}
	const format = "#{session_name}" + tmuxFieldSep + "#{@default_dir}" + tmuxFieldSep + "#{window_id}" + tmuxFieldSep + "#{window_index}" + tmuxFieldSep + "#{window_active}" + tmuxFieldSep + "#{window_panes}" + tmuxFieldSep + "#{window_zoomed_flag}" + tmuxFieldSep + "#{pane_id}" + tmuxFieldSep + "#{window_name}"
	out, stderr, err := c.run(ctx, "list-windows", "-t", target, "-F", format)
	if err != nil {
		if isNoServerError(stderr) || isNotFoundError(stderr) {
			return SessionSnapshot{}, "", false, ErrSessionNotFound
		}
		return SessionSnapshot{}, "", false, fmt.Errorf("tmux list-windows: %s: %w", strings.TrimSpace(stderr), err)
	}
	if prevRaw != "" && out == prevRaw {
		return SessionSnapshot{}, out, false, nil
	}

	snap := SessionSnapshot{
		Windows: make([]Window, 0),
	}
	for _, line := range splitNonEmptyLines(out) {
		parts := strings.SplitN(line, tmuxFieldSep, 9)
		if len(parts) != 9 {
			continue
		}
		if snap.Name == "" {
			snap.Name = parts[0]
			snap.Dir = parts[1]
		}
		idx, _ := strconv.Atoi(parts[3])
		panes, _ := strconv.Atoi(parts[5])
		if panes < 1 {
			panes = 1
		}
		snap.Windows = append(snap.Windows, Window{
			ID:           parts[2],
			Index:        idx,
			Active:       parts[4] == "1",
			Panes:        panes,
			Zoomed:       parts[6] == "1",
			ActivePaneID: strings.TrimSpace(parts[7]),
			Name:         parts[8],
		})
	}
	return snap, out, true, nil
}

// verifyWindowInSession ensures that a global tmux window ID ("@N") belongs to sessionRef
// so attached clients cannot target windows in unrelated tmux sessions.
func (c *TmuxClient) verifyWindowInSession(ctx context.Context, sessionRef, windowID string) error {
	if !validWindowIDRe.MatchString(windowID) {
		return ErrInvalidName
	}
	target, err := sessionTarget(sessionRef)
	if err != nil {
		return err
	}
	out, stderr, err := c.run(ctx, "list-windows", "-t", target, "-F", "#{window_id}")
	if err != nil {
		if isNoServerError(stderr) || isNotFoundError(stderr) {
			return ErrSessionNotFound
		}
		return fmt.Errorf("tmux list-windows: %s: %w", strings.TrimSpace(stderr), err)
	}
	for _, line := range splitNonEmptyLines(out) {
		if strings.TrimSpace(line) == windowID {
			return nil
		}
	}
	return errors.New("window not found in session")
}

// verifyPaneInSession ensures that a global tmux pane ID ("%N") belongs to sessionRef
// so attached clients cannot target panes in unrelated tmux sessions.
func (c *TmuxClient) verifyPaneInSession(ctx context.Context, sessionRef, paneID string) error {
	if !validPaneIDRe.MatchString(paneID) {
		return ErrInvalidName
	}
	target, err := sessionTarget(sessionRef)
	if err != nil {
		return err
	}
	out, stderr, err := c.run(ctx, "list-panes", "-s", "-t", target, "-F", "#{pane_id}")
	if err != nil {
		if isNoServerError(stderr) || isNotFoundError(stderr) {
			return ErrSessionNotFound
		}
		return fmt.Errorf("tmux list-panes: %s: %w", strings.TrimSpace(stderr), err)
	}
	for _, line := range splitNonEmptyLines(out) {
		if strings.TrimSpace(line) == paneID {
			return nil
		}
	}
	return errors.New("pane not found in session")
}

// SelectPane focuses a specific pane ("%N") within sessionRef (unzooming another pane if needed).
func (c *TmuxClient) SelectPane(ctx context.Context, sessionRef, paneID string) error {
	paneID = strings.TrimSpace(paneID)
	if err := c.verifyPaneInSession(ctx, sessionRef, paneID); err != nil {
		return err
	}
	_, stderr, err := c.run(ctx, "select-pane", "-t", paneID)
	if err != nil {
		return fmt.Errorf("tmux select-pane: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

// ListWindows returns all windows in the given session (name or "$id") ordered by tmux index.
func (c *TmuxClient) ListWindows(ctx context.Context, sessionRef string) ([]Window, error) {
	snap, err := c.GetSessionSnapshot(ctx, sessionRef)
	if err != nil {
		return nil, err
	}
	return snap.Windows, nil
}

// SelectWindow switches the active window in a session by window ID (e.g. "@1") or index.
func (c *TmuxClient) SelectWindow(ctx context.Context, sessionRef, windowID string, index *int) error {
	return c.selectWindowInternal(ctx, sessionRef, windowID, index, false)
}

// SelectWindowAndClearSizeOverride switches the active window and clears any window-local
// `window-size` override in a single tmux invocation when clearOverride is true.
func (c *TmuxClient) SelectWindowAndClearSizeOverride(ctx context.Context, sessionRef, windowID string, index *int, clearOverride bool) error {
	return c.selectWindowInternal(ctx, sessionRef, windowID, index, clearOverride)
}

func (c *TmuxClient) selectWindowInternal(ctx context.Context, sessionRef, windowID string, index *int, clearOverride bool) error {
	if windowID != "" {
		if err := c.verifyWindowInSession(ctx, sessionRef, windowID); err != nil {
			return err
		}
	}
	target, err := windowTarget(sessionRef, windowID, index)
	if err != nil {
		return err
	}
	args := []string{"select-window", "-t", target}
	if clearOverride {
		sessTarget, err := sessionTarget(sessionRef)
		if err == nil {
			args = append(args, ";", "set-window-option", "-qu", "-t", sessTarget, "window-size")
		}
	}
	_, stderr, err := c.run(ctx, args...)
	if err != nil {
		return fmt.Errorf("tmux select-window: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

// NewWindow creates a new window in the session (name or "$id") and makes it active.
// If the session has a saved @default_dir, the window opens there; otherwise it inherits
// the active pane's current working directory.
func (c *TmuxClient) NewWindow(ctx context.Context, sessionRef, name string) error {
	target, err := sessionTarget(sessionRef)
	if err != nil {
		return err
	}
	trimmedName := strings.TrimSpace(name)
	if trimmedName != "" && !isValidWindowName(trimmedName) {
		return ErrInvalidName
	}

	args := []string{"new-window", "-t", target}
	if defaultDir, err := c.SessionDir(ctx, sessionRef); err == nil && defaultDir != "" && !strings.HasPrefix(defaultDir, "-") {
		args = append(args, "-c", defaultDir)
	} else {
		args = append(args, "-c", "#{pane_current_path}")
	}
	if trimmedName != "" {
		args = append(args, "-n", trimmedName)
	}
	_, stderr, err := c.run(ctx, args...)
	if err != nil {
		return fmt.Errorf("tmux new-window: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

// CloseWindow kills a window in the session by ID or index.
func (c *TmuxClient) CloseWindow(ctx context.Context, sessionRef, windowID string, index *int) error {
	if windowID != "" {
		if err := c.verifyWindowInSession(ctx, sessionRef, windowID); err != nil {
			return err
		}
	}
	target, err := windowTarget(sessionRef, windowID, index)
	if err != nil {
		return err
	}
	_, stderr, err := c.run(ctx, "kill-window", "-t", target)
	if err != nil {
		return fmt.Errorf("tmux kill-window: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

// ScrollbackSnapshot holds an ANSI-colored capture of the active pane's scrollback
// plus visible screen for native client-side scrolling.
type ScrollbackSnapshot struct {
	Data         string
	HistoryLines int
	Alternate    bool
}

// CaptureScrollback captures up to maxLines of scrollback history plus the visible pane.
func (c *TmuxClient) CaptureScrollback(ctx context.Context, sessionRef string, maxLines int) (ScrollbackSnapshot, error) {
	target, err := sessionTarget(sessionRef)
	if err != nil {
		return ScrollbackSnapshot{}, err
	}
	if maxLines <= 0 {
		maxLines = 1500
	}
	if maxLines > 5000 {
		maxLines = 5000
	}

	metaOut, stderr, err := c.run(ctx, "display-message", "-p", "-t", target, "#{alternate_on}\t#{history_size}")
	if err != nil {
		return ScrollbackSnapshot{}, fmt.Errorf("tmux pane meta: %s: %w", strings.TrimSpace(stderr), err)
	}
	parts := strings.Split(strings.TrimSpace(metaOut), "\t")
	if len(parts) == 2 {
		if parts[0] == "1" {
			return ScrollbackSnapshot{Alternate: true}, nil
		}
		hist, _ := strconv.Atoi(parts[1])
		if hist <= 0 {
			return ScrollbackSnapshot{HistoryLines: 0, Alternate: false}, nil
		}
		if hist < maxLines {
			maxLines = hist
		}
		out, capErr, err := c.runLimited(ctx, scrollbackMaxOutputBytes, "capture-pane", "-p", "-e", "-t", target, "-S", fmt.Sprintf("-%d", maxLines))
		if err != nil {
			return ScrollbackSnapshot{}, fmt.Errorf("tmux capture-pane: %s: %w", strings.TrimSpace(capErr), err)
		}
		// Strip the single trailing newline so the bottom row aligns 1:1 with live view.
		out = strings.TrimSuffix(out, "\n")
		return ScrollbackSnapshot{
			Data:         out,
			HistoryLines: hist,
			Alternate:    false,
		}, nil
	}
	return ScrollbackSnapshot{}, nil
}

// SessionAttachOptions reads both session-local `status` and `window-size` options in a
// single `tmux show-options` invocation to minimize attach latency.
func (c *TmuxClient) SessionAttachOptions(ctx context.Context, sessionRef string) (statusVal string, hadLocalStatus bool, wsVal string, hadLocalWS bool, err error) {
	target, err := c.resolveOptionTarget(ctx, sessionRef)
	if err != nil {
		return "", false, "", false, err
	}
	out, _, runErr := c.run(ctx, "show-options", "-q", "-t", target)
	if runErr != nil {
		return "", false, "", false, nil
	}
	for _, line := range splitNonEmptyLines(out) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "status":
			statusVal = fields[1]
			hadLocalStatus = true
		case "window-size":
			wsVal = fields[1]
			hadLocalWS = true
		}
	}
	return statusVal, hadLocalStatus, wsVal, hadLocalWS, nil
}

// SessionStatusOption reads the session-local `status` option (if explicitly set).
func (c *TmuxClient) SessionStatusOption(ctx context.Context, sessionRef string) (value string, isLocal bool, err error) {
	target, err := c.resolveOptionTarget(ctx, sessionRef)
	if err != nil {
		return "", false, err
	}
	out, _, err := c.run(ctx, "show-option", "-q", "-t", target, "status")
	if err != nil {
		return "", false, nil
	}
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) >= 2 {
		return fields[1], true, nil
	}
	return "", false, nil
}

// SetSessionStatus sets or unsets the session-local `status` option.
func (c *TmuxClient) SetSessionStatus(ctx context.Context, sessionRef, value string, unset bool) error {
	target, err := c.resolveOptionTarget(ctx, sessionRef)
	if err != nil {
		return err
	}
	if unset {
		_, stderr, err := c.run(ctx, "set-option", "-qu", "-t", target, "status")
		if err != nil && !isNoServerError(stderr) && !isNotFoundError(stderr) && !isUnsetOptionError(stderr) {
			return fmt.Errorf("tmux unset status: %s: %w", strings.TrimSpace(stderr), err)
		}
		return nil
	}
	_, stderr, err := c.run(ctx, "set-option", "-t", target, "status", value)
	if err != nil && !isNoServerError(stderr) && !isNotFoundError(stderr) {
		return fmt.Errorf("tmux set status: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

// SessionWindowSizeOption reads the session-local `window-size` option (if explicitly set).
func (c *TmuxClient) SessionWindowSizeOption(ctx context.Context, sessionRef string) (value string, isLocal bool, err error) {
	target, err := c.resolveOptionTarget(ctx, sessionRef)
	if err != nil {
		return "", false, err
	}
	out, _, err := c.run(ctx, "show-option", "-q", "-t", target, "window-size")
	if err != nil {
		return "", false, nil
	}
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) >= 2 {
		return fields[1], true, nil
	}
	return "", false, nil
}

// SetSessionWindowSize sets or unsets the session-local `window-size` option.
func (c *TmuxClient) SetSessionWindowSize(ctx context.Context, sessionRef, value string, unset bool) error {
	target, err := c.resolveOptionTarget(ctx, sessionRef)
	if err != nil {
		return err
	}
	if unset {
		_, stderr, err := c.run(ctx, "set-option", "-qu", "-t", target, "window-size")
		if err != nil && !isNoServerError(stderr) && !isNotFoundError(stderr) && !isUnsetOptionError(stderr) {
			return fmt.Errorf("tmux unset window-size: %s: %w", strings.TrimSpace(stderr), err)
		}
		return nil
	}
	_, stderr, err := c.run(ctx, "set-option", "-t", target, "window-size", value)
	if err != nil && !isNoServerError(stderr) && !isNotFoundError(stderr) {
		return fmt.Errorf("tmux set window-size: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

// ClearWindowLocalSizeOverride unsets any window-local `window-size` (such as `manual` or `smallest`)
// on the active window so it inherits `window-size latest` and fills the attached client's screen.
func (c *TmuxClient) ClearWindowLocalSizeOverride(ctx context.Context, sessionRef string) error {
	target, err := sessionTarget(sessionRef)
	if err != nil {
		return err
	}
	_, stderr, err := c.run(ctx, "set-window-option", "-qu", "-t", target, "window-size")
	if err != nil && !isNoServerError(stderr) && !isNotFoundError(stderr) && !isUnsetOptionError(stderr) {
		return fmt.Errorf("tmux unset window-size: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

// SetSessionAttachOptions hides the status bar, enables `window-size latest`, and clears
// any active window-local size override in a single chained tmux invocation.
func (c *TmuxClient) SetSessionAttachOptions(ctx context.Context, sessionRef string) error {
	optTarget, err := c.resolveOptionTarget(ctx, sessionRef)
	if err != nil {
		return err
	}
	sessTarget, err := sessionTarget(sessionRef)
	if err != nil {
		return err
	}
	args := []string{
		"set-option", "-t", optTarget, "status", "off", ";",
		"set-option", "-t", optTarget, "window-size", "latest", ";",
		"set-window-option", "-qu", "-t", sessTarget, "window-size",
	}
	_, stderr, err := c.run(ctx, args...)
	if err != nil && !isNoServerError(stderr) && !isNotFoundError(stderr) && !isUnsetOptionError(stderr) {
		return fmt.Errorf("tmux set attach options: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

// RestoreSessionAttachOptions restores previously saved `status` and `window-size` options
// in a single chained tmux invocation.
func (c *TmuxClient) RestoreSessionAttachOptions(ctx context.Context, sessionRef, statusVal string, hadLocalStatus bool, wsVal string, hadLocalWS bool) error {
	optTarget, err := c.resolveOptionTarget(ctx, sessionRef)
	if err != nil {
		return err
	}
	args := make([]string, 0, 12)
	if !hadLocalStatus {
		args = append(args, "set-option", "-qu", "-t", optTarget, "status")
	} else {
		args = append(args, "set-option", "-t", optTarget, "status", statusVal)
	}
	args = append(args, ";")
	if !hadLocalWS {
		args = append(args, "set-option", "-qu", "-t", optTarget, "window-size")
	} else {
		args = append(args, "set-option", "-t", optTarget, "window-size", wsVal)
	}
	_, stderr, err := c.run(ctx, args...)
	if err != nil && !isNoServerError(stderr) && !isNotFoundError(stderr) && !isUnsetOptionError(stderr) {
		return fmt.Errorf("tmux restore attach options: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

// DetachOtherSessionClients detaches all other tmux clients currently attached to sessionRef
// while leaving keepTTY (and clients attached to other sessions) untouched.
func (c *TmuxClient) DetachOtherSessionClients(ctx context.Context, sessionRef, keepTTY string) (int, error) {
	target, err := sessionTarget(sessionRef)
	if err != nil {
		return 0, err
	}
	out, stderr, err := c.run(ctx, "list-clients", "-t", target, "-F", "#{client_tty}")
	if err != nil {
		if isNoServerError(stderr) || isNotFoundError(stderr) {
			return 0, nil
		}
		return 0, fmt.Errorf("tmux list-clients: %s: %w", strings.TrimSpace(stderr), err)
	}
	var toDetach []string
	for _, tty := range splitNonEmptyLines(out) {
		tty = strings.TrimSpace(tty)
		if tty == "" || tty == keepTTY {
			continue
		}
		toDetach = append(toDetach, tty)
	}
	if len(toDetach) == 0 {
		return 0, nil
	}
	args := make([]string, 0, len(toDetach)*4)
	for i, tty := range toDetach {
		if i > 0 {
			args = append(args, ";")
		}
		args = append(args, "detach-client", "-t", tty)
	}
	if _, _, dErr := c.run(ctx, args...); dErr != nil {
		// Fall back to individual detach calls if one client already vanished mid-batch.
		detached := 0
		for _, tty := range toDetach {
			if _, _, err := c.run(ctx, "detach-client", "-t", tty); err == nil {
				detached++
			}
		}
		return detached, nil
	}
	return len(toDetach), nil
}

// Scroll scrolls an alternate-screen app (vim, less, htop) by sending Up/Down keys,
// or scrolls an existing copy-mode pane if already in copy-mode. It deliberately does NOT
// enter copy-mode on normal panes, which use native client-side scrollback instead.
func (c *TmuxClient) Scroll(ctx context.Context, sessionRef string, lines int) error {
	if lines == 0 {
		return nil
	}
	target, err := sessionTarget(sessionRef)
	if err != nil {
		return err
	}

	absLines := lines
	if absLines < 0 {
		absLines = -absLines
	}
	if absLines > 60 {
		absLines = 60
	}

	// Query pane mode directly instead of interpolating target into nested if-shell strings.
	metaOut, stderr, err := c.run(ctx, "display-message", "-p", "-t", target, "#{pane_in_mode}\t#{alternate_on}")
	if err != nil {
		return fmt.Errorf("tmux scroll meta: %s: %w", strings.TrimSpace(stderr), err)
	}
	parts := strings.Split(strings.TrimSpace(metaOut), "\t")
	if len(parts) != 2 {
		return nil
	}

	count := strconv.Itoa(absLines)
	if parts[0] == "1" {
		dirCmd := "scroll-up"
		if lines < 0 {
			dirCmd = "scroll-down"
		}
		_, stderr, err = c.run(ctx, "send-keys", "-t", target, "-X", "-N", count, dirCmd)
	} else if parts[1] == "1" {
		key := "Up"
		if lines < 0 {
			key = "Down"
		}
		_, stderr, err = c.run(ctx, "send-keys", "-t", target, "-N", count, key)
	} else {
		return nil
	}

	if err != nil {
		return fmt.Errorf("tmux scroll: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

// RenameWindow renames a window in the session by ID or index.
func (c *TmuxClient) RenameWindow(ctx context.Context, sessionRef, windowID string, index *int, newName string) error {
	if windowID != "" {
		if err := c.verifyWindowInSession(ctx, sessionRef, windowID); err != nil {
			return err
		}
	}
	target, err := windowTarget(sessionRef, windowID, index)
	if err != nil {
		return err
	}
	newName = strings.TrimSpace(newName)
	if !isValidWindowName(newName) {
		return ErrInvalidName
	}
	_, stderr, err := c.run(ctx, "rename-window", "-t", target, "--", newName)
	if err != nil {
		return fmt.Errorf("tmux rename-window: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

// CloseActivePane closes the active pane in the active window (or in windowID if specified).
func (c *TmuxClient) CloseActivePane(ctx context.Context, sessionRef, windowID string) error {
	var target string
	var err error
	if windowID != "" {
		if err := c.verifyWindowInSession(ctx, sessionRef, windowID); err != nil {
			return err
		}
		target = windowID
	} else {
		target, err = sessionTarget(sessionRef)
		if err != nil {
			return err
		}
	}
	_, stderr, err := c.run(ctx, "kill-pane", "-t", target)
	if err != nil {
		return fmt.Errorf("tmux kill-pane: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

// ReorderWindows rearranges the session's windows into the exact sequence of window IDs
// specified by orderedIDs while preserving the session's existing sorted window indices
// and without changing the currently active window.
func (c *TmuxClient) ReorderWindows(ctx context.Context, sessionRef string, orderedIDs []string) error {
	if len(orderedIDs) < 2 {
		return nil
	}
	seen := make(map[string]bool, len(orderedIDs))
	for _, id := range orderedIDs {
		if !validWindowIDRe.MatchString(id) || seen[id] {
			return ErrInvalidName
		}
		seen[id] = true
	}

	current, err := c.ListWindows(ctx, sessionRef)
	if err != nil {
		return err
	}
	if len(current) != len(orderedIDs) {
		return errors.New("window list changed; try reordering again")
	}

	targetIndices := make([]int, len(current))
	indexByID := make(map[string]int, len(current))
	idByIndex := make(map[int]string, len(current))
	activeID := ""
	for i, w := range current {
		if !seen[w.ID] {
			return errors.New("window list changed; try reordering again")
		}
		if w.Active {
			activeID = w.ID
		}
		targetIndices[i] = w.Index
		indexByID[w.ID] = w.Index
		idByIndex[w.Index] = w.ID
	}
	sort.Ints(targetIndices)

	args := make([]string, 0, len(orderedIDs)*6+4)
	for pos, desiredID := range orderedIDs {
		targetIdx := targetIndices[pos]
		currentIdx := indexByID[desiredID]
		if currentIdx == targetIdx {
			continue
		}
		occupantID := idByIndex[targetIdx]
		if occupantID == "" {
			return errors.New("unexpected missing target window index")
		}
		if len(args) > 0 {
			args = append(args, ";")
		}
		args = append(args, "swap-window", "-d", "-s", desiredID, "-t", occupantID)
		indexByID[desiredID] = targetIdx
		indexByID[occupantID] = currentIdx
		idByIndex[targetIdx] = desiredID
		idByIndex[currentIdx] = occupantID
	}
	if len(args) == 0 {
		return nil
	}
	// tmux `swap-window` always focuses one of the swapped windows (-d selects src, without -d
	// selects dst). Chaining `select-window` in the same tmux command invocation restores the
	// previously active window atomically so reordering never switches tabs.
	if activeID != "" {
		args = append(args, ";", "select-window", "-t", activeID)
	}
	_, stderr, err := c.run(ctx, args...)
	if err != nil {
		return fmt.Errorf("tmux reorder windows: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

func sessionTarget(sessionRef string) (string, error) {
	if validSessionIDRe.MatchString(sessionRef) {
		return sessionRef, nil
	}
	if isValidSessionName(sessionRef) {
		return "=" + sessionRef, nil
	}
	return "", ErrInvalidName
}

func windowTarget(sessionRef, windowID string, index *int) (string, error) {
	targetSession, err := sessionTarget(sessionRef)
	if err != nil {
		return "", err
	}
	if windowID != "" {
		if !validWindowIDRe.MatchString(windowID) {
			return "", ErrInvalidName
		}
		return windowID, nil
	}
	if index == nil || *index < 0 {
		return "", ErrInvalidName
	}
	return fmt.Sprintf("%s:%d", targetSession, *index), nil
}

func splitNonEmptyLines(out string) []string {
	trimmed := strings.TrimRight(out, "\n")
	if trimmed == "" {
		return nil
	}
	raw := strings.Split(trimmed, "\n")
	res := raw[:0]
	for _, line := range raw {
		if line != "" {
			res = append(res, line)
		}
	}
	return res
}

func isNoServerError(stderr string) bool {
	s := strings.ToLower(stderr)
	return strings.Contains(s, "no server running") ||
		strings.Contains(s, "error connecting to") ||
		strings.Contains(s, "failed to connect to server")
}

func isNotFoundError(stderr string) bool {
	s := strings.ToLower(stderr)
	return strings.Contains(s, "can't find session") ||
		strings.Contains(s, "session not found") ||
		strings.Contains(s, "can't find window")
}

func isUnsetOptionError(stderr string) bool {
	s := strings.ToLower(stderr)
	return strings.Contains(s, "invalid option") || strings.Contains(s, "unknown option")
}
