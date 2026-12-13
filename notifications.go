package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const (
	maxStoredNotifications    = 200
	readNotificationTTL       = 24 * time.Hour
	hookBellSuppressionWindow = 3 * time.Second
	bellWindowCooldown        = 5 * time.Second
)

// Notification represents an attention/completion/permission event emitted by a coding agent or tmux bell.
type Notification struct {
	ID         string `json:"id"`
	Session    string `json:"session"`
	WindowID   string `json:"window_id,omitempty"`
	WindowName string `json:"window_name,omitempty"`
	PaneID     string `json:"pane_id,omitempty"`
	Kind       string `json:"kind"`
	Agent      string `json:"agent,omitempty"`
	Title      string `json:"title"`
	Body       string `json:"body,omitempty"`
	Source     string `json:"source,omitempty"`
	CreatedAt  int64  `json:"created_at"`
	Read       bool   `json:"read"`
}

type createNotificationRequest struct {
	Session    string `json:"session"`
	WindowID   string `json:"window_id,omitempty"`
	WindowName string `json:"window_name,omitempty"`
	PaneID     string `json:"pane_id,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Agent      string `json:"agent,omitempty"`
	Title      string `json:"title,omitempty"`
	Body       string `json:"body,omitempty"`
	Source     string `json:"source,omitempty"`
	Command    string `json:"command,omitempty"`
	Force      bool   `json:"force,omitempty"`
}

type ackNotificationsRequest struct {
	ID       string `json:"id,omitempty"`
	Session  string `json:"session,omitempty"`
	WindowID string `json:"window_id,omitempty"`
	All      bool   `json:"all,omitempty"`
}

var defaultBellCommandDenylist = map[string]struct{}{
	"zsh":  {},
	"bash": {},
	"fish": {},
	"sh":   {},
	"dash": {},
	"csh":  {},
	"tcsh": {},
	"vim":  {},
	"nvim": {},
	"vi":   {},
	"less": {},
	"more": {},
	"man":  {},
	"fzf":  {},
	"top":  {},
	"htop": {},
	"btop": {},
}

func normalizeNotificationKind(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "permission":
		return "permission"
	case "error":
		return "error"
	case "attention":
		return "attention"
	case "done":
		return "done"
	case "bell":
		return "bell"
	default:
		return "bell"
	}
}

func notificationKindPriority(kind string) int {
	switch normalizeNotificationKind(kind) {
	case "permission":
		return 5
	case "error":
		return 4
	case "attention":
		return 3
	case "done":
		return 2
	default:
		return 1
	}
}

func defaultTitleForKind(kind, agent, windowName string) string {
	prefix := ""
	if agent != "" {
		prefix = agentDisplayName(agent) + ": "
	}
	switch normalizeNotificationKind(kind) {
	case "permission":
		return prefix + "Permission requested"
	case "error":
		return prefix + "Error"
	case "attention":
		return prefix + "Needs attention"
	case "done":
		return prefix + "Task completed"
	default:
		if agent != "" {
			return agentDisplayName(agent) + " needs attention"
		}
		if windowName != "" {
			return "Bell in " + windowName
		}
		return "Bell"
	}
}

func agentDisplayName(agent string) string {
	switch strings.ToLower(strings.TrimSpace(agent)) {
	case "claude", "claude-code":
		return "Claude"
	case "codex":
		return "Codex"
	case "gemini":
		return "Gemini"
	case "agy", "antigravity":
		return "Antigravity"
	case "opencode":
		return "OpenCode"
	case "amp":
		return "Amp"
	case "aider":
		return "Aider"
	default:
		return strings.TrimSpace(agent)
	}
}

func inferAgentFromCommand(command string) string {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(command)))
	switch {
	case strings.Contains(base, "claude"):
		return "claude"
	case strings.Contains(base, "codex"):
		return "codex"
	case strings.Contains(base, "gemini"):
		return "gemini"
	case base == "agy" || strings.Contains(base, "antigravity"):
		return "agy"
	case strings.Contains(base, "opencode"):
		return "opencode"
	case base == "amp":
		return "amp"
	case strings.Contains(base, "aider"):
		return "aider"
	default:
		return ""
	}
}

func isDeniedBellCommand(command string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(command)))
	base = strings.TrimPrefix(base, "-")
	if base == "" {
		return false
	}
	_, denied := defaultBellCommandDenylist[base]
	return denied
}

func newNotificationID(now time.Time) string {
	var buf [6]byte
	_, _ = rand.Read(buf[:])
	return fmt.Sprintf("%d-%s", now.UnixNano(), hex.EncodeToString(buf[:]))
}

// NotificationStore holds in-memory notifications and fans out real-time events to WS /events clients.
type NotificationStore struct {
	mu          sync.Mutex
	items       []Notification
	lastHookAt  map[string]time.Time
	lastBellAt  map[string]time.Time
	subscribers map[uint64]chan []byte
	nextSubID   uint64
	now         func() time.Time
}

func NewNotificationStore() *NotificationStore {
	return &NotificationStore{
		items:       make([]Notification, 0, 32),
		lastHookAt:  make(map[string]time.Time),
		lastBellAt:  make(map[string]time.Time),
		subscribers: make(map[uint64]chan []byte),
		now:         time.Now,
	}
}

func windowThrottleKey(session, windowID string) string {
	return session + "\x00" + windowID
}

// Create validates, filters, deduplicates, stores, and broadcasts a notification.
// Returns (notification, true) when accepted, or (zero, false) when filtered/throttled.
func (st *NotificationStore) Create(req createNotificationRequest) (Notification, bool) {
	session := strings.TrimSpace(req.Session)
	if session == "" {
		return Notification{}, false
	}

	windowID := strings.TrimSpace(req.WindowID)
	windowName := strings.TrimSpace(req.WindowName)
	paneID := strings.TrimSpace(req.PaneID)
	source := strings.ToLower(strings.TrimSpace(req.Source))
	if source == "" {
		source = "cli"
	}
	kind := normalizeNotificationKind(req.Kind)
	agent := strings.TrimSpace(req.Agent)
	if agent == "" && req.Command != "" {
		agent = inferAgentFromCommand(req.Command)
	}

	now := st.now()
	key := windowThrottleKey(session, windowID)

	st.mu.Lock()
	st.pruneLocked(now)

	if source == "bell" && !req.Force {
		if isDeniedBellCommand(req.Command) {
			st.mu.Unlock()
			return Notification{}, false
		}
		if lastHook, ok := st.lastHookAt[key]; ok && now.Sub(lastHook) < hookBellSuppressionWindow {
			st.mu.Unlock()
			return Notification{}, false
		}
		if lastBell, ok := st.lastBellAt[key]; ok && now.Sub(lastBell) < bellWindowCooldown {
			st.mu.Unlock()
			return Notification{}, false
		}
		st.lastBellAt[key] = now
	} else if source == "hook" {
		st.lastHookAt[key] = now
	}

	var autoAckIDs []string
	if kind == "done" {
		for i := range st.items {
			item := &st.items[i]
			if item.Read || item.Session != session {
				continue
			}
			if item.Kind != "permission" && item.Kind != "attention" {
				continue
			}
			if windowID != "" && item.WindowID != "" && item.WindowID != windowID {
				continue
			}
			if paneID != "" && item.PaneID != "" && item.PaneID != paneID {
				continue
			}
			item.Read = true
			autoAckIDs = append(autoAckIDs, item.ID)
		}
	}

	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = defaultTitleForKind(kind, agent, windowName)
	}
	title, _ = truncateUTF8(title, 120)
	body, _ := truncateUTF8(strings.TrimSpace(req.Body), 160)

	n := Notification{
		ID:         newNotificationID(now),
		Session:    session,
		WindowID:   windowID,
		WindowName: windowName,
		PaneID:     paneID,
		Kind:       kind,
		Agent:      agent,
		Title:      title,
		Body:       body,
		Source:     source,
		CreatedAt:  now.Unix(),
		Read:       false,
	}

	st.items = append([]Notification{n}, st.items...)
	if len(st.items) > maxStoredNotifications {
		st.items = st.items[:maxStoredNotifications]
	}

	var frames [][]byte
	if len(autoAckIDs) > 0 {
		if payload, err := json.Marshal(map[string]any{"type": "ack", "ids": autoAckIDs}); err == nil {
			frames = append(frames, payload)
		}
	}
	if payload, err := json.Marshal(map[string]any{"type": "notification", "notification": n}); err == nil {
		frames = append(frames, payload)
	}
	st.broadcastLocked(frames...)
	st.mu.Unlock()

	return n, true
}

func (st *NotificationStore) List(unreadOnly bool) []Notification {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.pruneLocked(st.now())

	out := make([]Notification, 0, len(st.items))
	for _, item := range st.items {
		if unreadOnly && item.Read {
			continue
		}
		out = append(out, item)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out
}

func (st *NotificationStore) Ack(req ackNotificationsRequest) []string {
	id := strings.TrimSpace(req.ID)
	session := strings.TrimSpace(req.Session)
	windowID := strings.TrimSpace(req.WindowID)

	st.mu.Lock()
	defer st.mu.Unlock()

	var acked []string
	for i := range st.items {
		item := &st.items[i]
		if item.Read {
			continue
		}
		matched := false
		switch {
		case req.All:
			matched = true
		case id != "":
			matched = item.ID == id
		case session != "":
			if item.Session == session {
				if windowID == "" || item.WindowID == "" || item.WindowID == windowID {
					matched = true
				}
			}
		}
		if matched {
			item.Read = true
			acked = append(acked, item.ID)
		}
	}

	if len(acked) > 0 {
		if payload, err := json.Marshal(map[string]any{"type": "ack", "ids": acked}); err == nil {
			st.broadcastLocked(payload)
		}
	}
	return acked
}

func (st *NotificationStore) PruneSession(session string) {
	session = strings.TrimSpace(session)
	if session == "" {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()

	var removedIDs []string
	kept := st.items[:0]
	for _, item := range st.items {
		if item.Session == session {
			if !item.Read {
				removedIDs = append(removedIDs, item.ID)
			}
			continue
		}
		kept = append(kept, item)
	}
	st.items = kept

	if len(removedIDs) > 0 {
		if payload, err := json.Marshal(map[string]any{"type": "ack", "ids": removedIDs}); err == nil {
			st.broadcastLocked(payload)
		}
	}
}

func (st *NotificationStore) RenameSession(oldName, newName string) {
	oldName = strings.TrimSpace(oldName)
	newName = strings.TrimSpace(newName)
	if oldName == "" || newName == "" || oldName == newName {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for i := range st.items {
		if st.items[i].Session == oldName {
			st.items[i].Session = newName
		}
	}
}

func (st *NotificationStore) UnreadCount() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	count := 0
	for _, item := range st.items {
		if !item.Read {
			count++
		}
	}
	return count
}

func (st *NotificationStore) SessionSummary(session string) (int, string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	count := 0
	bestKind := ""
	bestPriority := 0
	for _, item := range st.items {
		if item.Read || item.Session != session {
			continue
		}
		count++
		if p := notificationKindPriority(item.Kind); p > bestPriority {
			bestPriority = p
			bestKind = item.Kind
		}
	}
	return count, bestKind
}

func (st *NotificationStore) Subscribe() (<-chan []byte, func()) {
	st.mu.Lock()
	st.nextSubID++
	id := st.nextSubID
	ch := make(chan []byte, 64)
	st.subscribers[id] = ch
	st.mu.Unlock()

	unsubscribe := func() {
		st.mu.Lock()
		if existing, ok := st.subscribers[id]; ok {
			delete(st.subscribers, id)
			close(existing)
		}
		st.mu.Unlock()
	}
	return ch, unsubscribe
}

func (st *NotificationStore) pruneLocked(now time.Time) {
	cutoff := now.Add(-readNotificationTTL).Unix()
	kept := st.items[:0]
	for _, item := range st.items {
		if item.Read && item.CreatedAt < cutoff {
			continue
		}
		kept = append(kept, item)
	}
	st.items = kept

	for k, t := range st.lastHookAt {
		if now.Sub(t) > time.Minute {
			delete(st.lastHookAt, k)
		}
	}
	for k, t := range st.lastBellAt {
		if now.Sub(t) > time.Minute {
			delete(st.lastBellAt, k)
		}
	}
}

func (st *NotificationStore) broadcastLocked(frames ...[]byte) {
	for _, frame := range frames {
		for _, ch := range st.subscribers {
			select {
			case ch <- frame:
			default:
			}
		}
	}
}

// MARK: - HTTP & WebSocket Handlers

func (s *Server) handleCreateNotification(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[createNotificationRequest](w, r, 16*1024, false)
	if !ok {
		return
	}
	if strings.TrimSpace(req.Session) == "" {
		writeJSONError(w, http.StatusBadRequest, "session is required")
		return
	}

	created, accepted := s.notifications.Create(req)
	if !accepted {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("unread")))
	unreadOnly := q == "1" || q == "true" || q == "yes"
	items := s.notifications.List(unreadOnly)
	writeJSON(w, http.StatusOK, map[string]any{"notifications": items})
}

func (s *Server) handleAckNotifications(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[ackNotificationsRequest](w, r, 4096, true)
	if !ok {
		return
	}
	acked := s.notifications.Ack(req)
	writeJSON(w, http.StatusOK, map[string]any{
		"acked":               acked,
		"unread_notifications": s.notifications.UnreadCount(),
	})
}

func (s *Server) handleEventsWS(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); origin != "" && !isSameHostOrigin(origin, r.Host, r.TLS != nil) {
		writeJSONError(w, http.StatusForbidden, "forbidden origin")
		return
	}

	if !s.tryAcquireWSSlot() {
		writeJSONError(w, http.StatusServiceUnavailable, "too many active connections")
		return
	}
	defer s.releaseWSSlot()

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Origin validated above; route protected by bearer auth.
	})
	if err != nil {
		slog.Warn("events websocket accept error", "err", err)
		return
	}
	defer conn.CloseNow()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Subscribe BEFORE snapshotting so no notifications are missed between snapshot and stream.
	subCh, unsubscribe := s.notifications.Subscribe()
	defer unsubscribe()

	snapshotPayload, err := json.Marshal(map[string]any{
		"type":          "snapshot",
		"notifications": s.notifications.List(true),
	})
	if err == nil {
		writeCtx, writeCancel := context.WithTimeout(ctx, 5*time.Second)
		writeErr := conn.Write(writeCtx, websocket.MessageText, snapshotPayload)
		writeCancel()
		if writeErr != nil {
			return
		}
	}

	// Reader goroutine handles client ping frames and detects disconnects.
	pongCh := make(chan struct{}, 4)
	go func() {
		defer cancel()
		for {
			msgType, data, readErr := conn.Read(ctx)
			if readErr != nil {
				return
			}
			if msgType != websocket.MessageText {
				continue
			}
			var msg struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(data, &msg) == nil && msg.Type == "ping" {
				select {
				case pongCh <- struct{}{}:
				default:
				}
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-pongCh:
			writeCtx, writeCancel := context.WithTimeout(ctx, 5*time.Second)
			err := conn.Write(writeCtx, websocket.MessageText, []byte(`{"type":"pong"}`))
			writeCancel()
			if err != nil {
				return
			}
		case frame, ok := <-subCh:
			if !ok {
				return
			}
			writeCtx, writeCancel := context.WithTimeout(ctx, 5*time.Second)
			err := conn.Write(writeCtx, websocket.MessageText, frame)
			writeCancel()
			if err != nil {
				return
			}
		}
	}
}

// MARK: - CLI Subcommand: `runneld notify`

type claudeHookInput struct {
	HookEventName string `json:"hook_event_name"`
	Message       string `json:"message"`
	Title         string `json:"title"`
	ToolName      string `json:"tool_name"`
	Notification  string `json:"notification_type"`
}

type agyHookInput struct {
	HookEventName     string `json:"hookEventName"`
	TerminationReason string `json:"terminationReason"`
	Error             string `json:"error"`
	FullyIdle         *bool  `json:"fullyIdle"`
	LastUserInput     string `json:"lastUserInput"`
}

func runNotifyCommand(args []string) int {
	fs := flag.NewFlagSet("notify", flag.ContinueOnError)
	addr := fs.String("addr", envOrDefault("RUNNELD_ADDR", ":7681"), "runneld listen address or base URL")
	tokenFlag := fs.String("token", "", "Optional bearer token override")
	tokenFile := fs.String("token-file", "", "Optional token file override")
	socketName := fs.String("socket", os.Getenv("TMUX_SOCKET"), "Optional tmux socket name (-L)")
	session := fs.String("session", "", "tmux session name (auto-detected from $TMUX_PANE when omitted)")
	windowID := fs.String("window-id", "", "tmux window ID (e.g. @2)")
	windowName := fs.String("window-name", "", "tmux window name")
	paneID := fs.String("pane-id", os.Getenv("TMUX_PANE"), "tmux pane ID (e.g. %5)")
	kind := fs.String("kind", "", "Notification kind: permission|error|attention|done|bell")
	agent := fs.String("agent", "", "Agent name (e.g. claude, codex, aider, opencode)")
	title := fs.String("title", "", "Notification headline")
	body := fs.String("body", "", "Notification body detail")
	command := fs.String("command", "", "Foreground command running in pane (used for bell filtering)")
	fromBell := fs.Bool("from-bell", false, "Mark event as coming from tmux alert-bell hook")
	fromClaudeHook := fs.Bool("from-claude-hook", false, "Parse Claude Code hook JSON from stdin")
	fromAgyHook := fs.Bool("from-agy-hook", false, "Parse Antigravity (agy) hook JSON from stdin")
	force := fs.Bool("force", false, "Bypass bell denylist and cooldown throttling")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *fromAgyHook {
		// Antigravity parses hook stdout strictly as protojson; always emit an empty valid JSON object.
		defer fmt.Println("{}")
	}

	req := createNotificationRequest{
		Session:    strings.TrimSpace(*session),
		WindowID:   strings.TrimSpace(*windowID),
		WindowName: strings.TrimSpace(*windowName),
		PaneID:     strings.TrimSpace(*paneID),
		Kind:       strings.TrimSpace(*kind),
		Agent:      strings.TrimSpace(*agent),
		Title:      strings.TrimSpace(*title),
		Body:       strings.TrimSpace(*body),
		Command:    strings.TrimSpace(*command),
		Source:     "cli",
		Force:      *force,
	}

	if *fromBell {
		req.Source = "bell"
		if req.Kind == "" {
			req.Kind = "bell"
		}
	}

	if *fromClaudeHook {
		req.Source = "hook"
		if req.Agent == "" {
			req.Agent = "claude"
		}
		applyClaudeHookStdin(&req)
	}

	if *fromAgyHook {
		req.Source = "hook"
		if req.Agent == "" {
			req.Agent = "agy"
		}
		if skip := applyAgyHookStdin(&req); skip {
			return 0
		}
	}

	// Auto-resolve missing tmux context from TMUX_PANE or windowID.
	tmux := NewTmuxClient(*socketName)
	if req.Session == "" || req.WindowID == "" || (*fromBell && req.Command == "") {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		target := req.PaneID
		if target == "" {
			target = req.WindowID
		}
		if target != "" {
			fmtStr := "#{session_name}" + tmuxFieldSep + "#{window_id}" + tmuxFieldSep + "#{window_name}" + tmuxFieldSep + "#{pane_id}" + tmuxFieldSep + "#{pane_current_command}"
			if out, _, err := tmux.run(ctx, "display-message", "-p", "-t", target, fmtStr); err == nil {
				parts := strings.Split(strings.TrimSpace(out), tmuxFieldSep)
				if len(parts) >= 5 {
					if req.Session == "" {
						req.Session = parts[0]
					}
					if req.WindowID == "" {
						req.WindowID = parts[1]
					}
					if req.WindowName == "" {
						req.WindowName = parts[2]
					}
					if req.PaneID == "" {
						req.PaneID = parts[3]
					}
					if req.Command == "" {
						req.Command = parts[4]
					}
				}
			}
		}
		cancel()
	}

	if req.Session == "" {
		// Native agent hooks also run when an agent is started outside tmux (e.g. IDE / plain terminal);
		// silently no-op instead of failing the agent's hook loop.
		if *fromClaudeHook || *fromAgyHook {
			return 0
		}
		fmt.Fprintln(os.Stderr, "error: --session is required when not running inside tmux")
		return 2
	}

	// For tmux bell alerts without an explicit kind/title, inspect the bottom lines of the pane
	// so agents get automatic permission / error / done classification with zero per-agent config.
	if *fromBell && req.Kind == "bell" && req.Title == "" && (req.Force || !isDeniedBellCommand(req.Command)) {
		target := req.PaneID
		if target == "" {
			target = req.WindowID
		}
		if target != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			if paneText, err := tmux.CapturePaneTail(ctx, target, 25); err == nil {
				classifiedKind, classifiedTitle, classifiedBody := classifyBellPaneOutput(paneText, req.Command, req.Agent)
				req.Kind = classifiedKind
				if classifiedTitle != "" {
					req.Title = classifiedTitle
				}
				if req.Body == "" && classifiedBody != "" {
					req.Body = classifiedBody
				}
			}
			cancel()
		}
	}

	token := resolveNotifyToken(*tokenFlag, *tokenFile)
	if token == "" {
		fmt.Fprintln(os.Stderr, "error: no runneld token found (set RUNNELD_TOKEN, --token-file, or run `runneld init`)")
		return 1
	}

	baseURL := resolveNotifyBaseURL(*addr)
	payload, err := json.Marshal(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: encode notification: %v\n", err)
		return 1
	}

	httpClient := &http.Client{Timeout: 2 * time.Second}
	httpReq, err := http.NewRequest(http.MethodPost, baseURL+"/notifications", bytes.NewReader(payload))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: build request: %v\n", err)
		return 1
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(httpReq)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to reach runneld at %s: %v\n", baseURL, err)
		return 1
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK {
		return 0
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	fmt.Fprintf(os.Stderr, "error: runneld returned HTTP %d: %s\n", resp.StatusCode, strings.TrimSpace(string(respBody)))
	return 1
}

func applyClaudeHookStdin(req *createNotificationRequest) {
	if isTerminalFile(os.Stdin) {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 32*1024))
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return
	}
	var hook claudeHookInput
	if err := json.Unmarshal(raw, &hook); err != nil {
		return
	}
	if req.Kind == "" {
		switch strings.ToLower(strings.TrimSpace(hook.HookEventName)) {
		case "permissionrequest":
			req.Kind = "permission"
		case "stop", "subagentstop":
			req.Kind = "done"
		case "notification":
			if strings.Contains(strings.ToLower(hook.Notification), "permission") {
				req.Kind = "permission"
			} else {
				req.Kind = "attention"
			}
		default:
			req.Kind = "attention"
		}
	}
	if req.Title == "" && strings.TrimSpace(hook.Title) != "" {
		req.Title = strings.TrimSpace(hook.Title)
	}
	if req.Body == "" {
		if msg := strings.TrimSpace(hook.Message); msg != "" {
			req.Body = msg
		} else if tool := strings.TrimSpace(hook.ToolName); tool != "" {
			req.Body = "Tool: " + tool
		}
	}
}

func applyAgyHookStdin(req *createNotificationRequest) (skip bool) {
	if isTerminalFile(os.Stdin) {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 32*1024))
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	return applyAgyHookPayload(raw, req)
}

func applyAgyHookPayload(raw []byte, req *createNotificationRequest) (skip bool) {
	var hook agyHookInput
	if err := json.Unmarshal(raw, &hook); err != nil {
		return false
	}
	reason := strings.ToUpper(strings.TrimSpace(hook.TerminationReason))
	if reason == "USER_CANCELED" {
		return true
	}
	errMsg := strings.TrimSpace(hook.Error)
	if req.Kind == "" {
		if reason == "ERROR" || errMsg != "" {
			req.Kind = "error"
		} else {
			req.Kind = "done"
		}
	}
	if req.Body == "" {
		if errMsg != "" {
			req.Body = errMsg
		} else if prompt := strings.TrimSpace(hook.LastUserInput); prompt != "" {
			req.Body = prompt
		}
	}
	return false
}

func resolveNotifyToken(flagToken, flagTokenFile string) string {
	if t := strings.TrimSpace(flagToken); t != "" {
		return t
	}
	if flagTokenFile != "" {
		if raw, err := os.ReadFile(flagTokenFile); err == nil {
			if t := strings.TrimSpace(string(raw)); t != "" {
				return t
			}
		}
	}
	if t := strings.TrimSpace(os.Getenv("RUNNELD_TOKEN")); t != "" {
		return t
	}
	if saved, _, err := readPersistedToken(); err == nil && saved != "" {
		return saved
	}
	return ""
}

func resolveNotifyBaseURL(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		return strings.TrimRight(trimmed, "/")
	}
	if strings.HasPrefix(trimmed, ":") {
		return "http://127.0.0.1" + trimmed
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err == nil {
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
		return "http://" + net.JoinHostPort(host, port)
	}
	return "http://" + trimmed
}
