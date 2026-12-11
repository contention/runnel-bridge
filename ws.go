package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/creack/pty"
)

// clientControlMessage represents JSON commands sent from the iOS app over WebSocket text frames.
type clientControlMessage struct {
	Type         string `json:"type"`
	Cols         uint16 `json:"cols,omitempty"`
	Rows         uint16 `json:"rows,omitempty"`
	Lines        int    `json:"lines,omitempty"`
	ID           string `json:"id,omitempty"`
	Index        *int   `json:"index,omitempty"`
	Name         string   `json:"name,omitempty"`
	Dir          string   `json:"dir,omitempty"`
	DetachOthers bool     `json:"detach_others,omitempty"`
	Order        []string `json:"order,omitempty"`
}

type windowsEvent struct {
	Type    string   `json:"type"`
	Windows []Window `json:"windows"`
}

type sessionRenamedEvent struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

type sessionDirEvent struct {
	Type string `json:"type"`
	Dir  string `json:"dir"`
}

type scrollbackEvent struct {
	Type         string `json:"type"`
	Data         string `json:"data"`
	HistoryLines int    `json:"history_lines"`
	Alternate    bool   `json:"alternate"`
}

type errorEvent struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

func (s *Server) handleAttach(w http.ResponseWriter, r *http.Request) {
	sessionName := r.PathValue("name")
	sessionID, err := s.tmux.SessionID(r.Context(), sessionName)
	if err != nil {
		writeTmuxError(w, err)
		return
	}

	// Reject cross-origin browser WebSocket upgrades while allowing native clients
	// (which omit Origin) and same-host browser origins.
	if origin := r.Header.Get("Origin"); origin != "" && !isSameHostOrigin(origin, r.Host) {
		writeJSONError(w, http.StatusForbidden, "forbidden origin")
		return
	}

	cols := parseDim(r.URL.Query().Get("cols"), 80, 20, 500)
	rows := parseDim(r.URL.Query().Get("rows"), 24, 5, 200)
	clientID := strings.TrimSpace(r.URL.Query().Get("client_id"))
	if len(clientID) > 128 {
		clientID = clientID[:128]
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Origin validated above; route protected by bearer auth.
	})
	if err != nil {
		slog.Warn("websocket accept error", "session", sessionName, "err", err)
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)

	s.activeWS.Add(1)
	defer s.activeWS.Done()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Evict any lingering zombie PTY from the same client before attaching a new one
	// so tmux never sees two competing clients from the same device.
	as := &attachSession{
		server:      s,
		sessionID:   sessionID,
		initialName: sessionName,
		clientID:    clientID,
		conn:        conn,
		ctx:         ctx,
		cancel:      cancel,
		done:        make(chan struct{}),
		cols:        cols,
		rows:        rows,
		refreshCh:   make(chan struct{}, 1),
		scrollCh:    make(chan struct{}, 1),
	}
	defer close(as.done)
	s.evictClientSession(clientID, as)
	defer s.unregisterClientSession(clientID, as)

	// Hide tmux's redundant status bar and set `window-size latest` while attached,
	// restoring the session's previous settings when the last client disconnects.
	s.acquireHiddenStatus(ctx, sessionID)
	defer s.releaseHiddenStatus(sessionID)

	cmd, err := s.tmux.AttachCommand(ctx, sessionID)
	if err != nil {
		_ = conn.Close(websocket.StatusInternalError, "failed to prepare tmux command")
		return
	}
	cmd.Env = append(os.Environ(), "TERM=xterm-256color", "COLORTERM=truecolor")

	ptmx, slaveTTY, err := startPTYWithSize(cmd, cols, rows)
	if err != nil {
		slog.Error("pty start error", "session", sessionName, "err", err)
		_ = conn.Close(websocket.StatusInternalError, "failed to attach to tmux")
		return
	}

	as.cmd = cmd
	as.ptmx = ptmx
	as.slaveTTY = slaveTTY
	as.lastActivity.Store(time.Now().UnixNano())
	defer func() {
		as.cleanupPTY()
		_ = cmd.Wait()
	}()

	as.run()
}

func startPTYWithSize(cmd *exec.Cmd, cols, rows uint16) (*os.File, string, error) {
	ptmx, tty, err := pty.Open()
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = tty.Close() }()

	slaveName := tty.Name()
	if err := pty.Setsize(ptmx, &pty.Winsize{Cols: cols, Rows: rows}); err != nil {
		_ = ptmx.Close()
		return nil, "", err
	}

	cmd.Stdin = tty
	cmd.Stdout = tty
	cmd.Stderr = tty
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}
	if err := cmd.Start(); err != nil {
		_ = ptmx.Close()
		return nil, "", err
	}
	return ptmx, slaveName, nil
}

type attachSession struct {
	server      *Server
	sessionID   string
	initialName string
	clientID    string
	slaveTTY    string
	conn        *websocket.Conn
	cmd         *exec.Cmd
	ptmx        *os.File
	ctx         context.Context
	cancel      context.CancelFunc
	done        chan struct{}

	sizeMu sync.Mutex
	cols   uint16
	rows   uint16

	writeMu     sync.Mutex
	cleanupOnce sync.Once

	refreshCh    chan struct{}
	lastActivity atomic.Int64

	scrollMu           sync.Mutex
	pendingScrollLines int
	scrollCh           chan struct{}
}

func (a *attachSession) forcePTYRedraw(cols, rows uint16) error {
	if a.ptmx == nil {
		return nil
	}
	// Briefly nudge width by 1 column before restoring target dimensions so the kernel
	// guarantees a SIGWINCH to tmux even if the PTY already had these dimensions.
	nudgeCols := cols
	if cols > 10 {
		nudgeCols = cols - 1
	} else {
		nudgeCols = cols + 1
	}
	_ = pty.Setsize(a.ptmx, &pty.Winsize{Cols: nudgeCols, Rows: rows})
	time.Sleep(20 * time.Millisecond)
	return pty.Setsize(a.ptmx, &pty.Winsize{Cols: cols, Rows: rows})
}

func (a *attachSession) cleanupPTY() {
	a.cleanupOnce.Do(func() {
		if a.ptmx != nil {
			_ = a.ptmx.Close()
		}
		if a.cmd != nil && a.cmd.Process != nil {
			_ = a.cmd.Process.Kill()
		}
	})
}

func (a *attachSession) markActive() {
	a.lastActivity.Store(time.Now().UnixNano())
}

func (a *attachSession) writeBinary(data []byte) error {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	writeCtx, writeCancel := context.WithTimeout(a.ctx, 10*time.Second)
	defer writeCancel()
	return a.conn.Write(writeCtx, websocket.MessageBinary, data)
}

func (a *attachSession) writeJSONFrame(v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return a.writeTextRaw(payload)
}

func (a *attachSession) writeTextRaw(payload []byte) error {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	writeCtx, writeCancel := context.WithTimeout(a.ctx, 5*time.Second)
	defer writeCancel()
	return a.conn.Write(writeCtx, websocket.MessageText, payload)
}

func (a *attachSession) triggerRefresh() {
	a.markActive()
	select {
	case a.refreshCh <- struct{}{}:
	default:
	}
}

func (a *attachSession) enqueueScroll(lines int) {
	if lines == 0 {
		return
	}
	a.markActive()
	a.scrollMu.Lock()
	a.pendingScrollLines += lines
	if a.pendingScrollLines > 120 {
		a.pendingScrollLines = 120
	} else if a.pendingScrollLines < -120 {
		a.pendingScrollLines = -120
	}
	a.scrollMu.Unlock()
	select {
	case a.scrollCh <- struct{}{}:
	default:
	}
}

func (a *attachSession) run() {
	var wg sync.WaitGroup

	wg.Add(4)
	go func() {
		defer wg.Done()
		a.scrollWorker()
	}()
	go func() {
		defer wg.Done()
		a.streamPTY()
	}()
	go func() {
		defer wg.Done()
		a.pollLoop()
	}()
	go func() {
		defer wg.Done()
		a.keepaliveLoop()
	}()

	a.readLoop()

	// Ensure PTY and child tmux client stop so streamPTY unblocks.
	a.cleanupPTY()
	wg.Wait()
}

func (a *attachSession) scrollWorker() {
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-a.scrollCh:
			for {
				a.scrollMu.Lock()
				lines := a.pendingScrollLines
				a.pendingScrollLines = 0
				a.scrollMu.Unlock()
				if lines == 0 {
					break
				}
				_ = a.server.tmux.Scroll(a.ctx, a.sessionID, lines)
			}
		}
	}
}

func (a *attachSession) streamPTY() {
	defer a.cancel()

	buf := make([]byte, 16*1024)
	for {
		n, readErr := a.ptmx.Read(buf)
		if n > 0 {
			a.markActive()
			if err := a.writeBinary(buf[:n]); err != nil {
				return
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				// On macOS, closing a PTY often surfaces as EIO; expected on detach.
			}
			a.writeMu.Lock()
			_ = a.conn.Close(websocket.StatusNormalClosure, "tmux detached")
			a.writeMu.Unlock()
			return
		}
	}
}

func (a *attachSession) pollLoop() {
	var lastSnapshot string
	lastSessionName := a.initialName
	lastSessionDir := "\x00" // sentinel so initial session_dir is always sent on connect

	sendIfChanged := func() {
		// Single tmux subprocess retrieves session name, @default_dir, and all windows.
		snap, err := a.server.tmux.GetSessionSnapshot(a.ctx, a.sessionID)
		if err != nil {
			return
		}

		if snap.Name != "" && snap.Name != lastSessionName {
			lastSessionName = snap.Name
			if err := a.writeJSONFrame(sessionRenamedEvent{Type: "session_renamed", Name: snap.Name}); err != nil {
				a.cancel()
				return
			}
		}

		if snap.Dir != lastSessionDir {
			lastSessionDir = snap.Dir
			if err := a.writeJSONFrame(sessionDirEvent{Type: "session_dir", Dir: snap.Dir}); err != nil {
				a.cancel()
				return
			}
		}

		encoded, err := json.Marshal(windowsEvent{Type: "windows", Windows: snap.Windows})
		if err != nil {
			return
		}
		encodedStr := string(encoded)
		if encodedStr == lastSnapshot {
			return
		}
		lastSnapshot = encodedStr

		if err := a.writeTextRaw(encoded); err != nil {
			a.cancel()
		}
	}

	sendIfChanged()

	const (
		activeInterval = 1 * time.Second
		idleInterval   = 3 * time.Second
		idleThreshold  = 10 * time.Second
	)

	timer := time.NewTimer(activeInterval)
	defer timer.Stop()

	nextInterval := func() time.Duration {
		last := time.Unix(0, a.lastActivity.Load())
		if time.Since(last) > idleThreshold {
			return idleInterval
		}
		return activeInterval
	}

	for {
		select {
		case <-a.ctx.Done():
			return
		case <-a.refreshCh:
			sendIfChanged()
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(activeInterval)
		case <-timer.C:
			sendIfChanged()
			timer.Reset(nextInterval())
		}
	}
}

func (a *attachSession) keepaliveLoop() {
	ticker := time.NewTicker(12 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-a.ctx.Done():
			return
		case <-ticker.C:
			pingCtx, pingCancel := context.WithTimeout(a.ctx, 5*time.Second)
			err := a.conn.Ping(pingCtx)
			pingCancel()
			if err != nil {
				a.cancel()
				return
			}
		}
	}
}

func (a *attachSession) readLoop() {
	for {
		msgType, data, err := a.conn.Read(a.ctx)
		if err != nil {
			a.cancel()
			return
		}

		switch msgType {
		case websocket.MessageBinary:
			if len(data) > 0 {
				a.markActive()
				if _, err := a.ptmx.Write(data); err != nil {
					a.cancel()
					return
				}
			}
		case websocket.MessageText:
			var ctrl clientControlMessage
			if err := json.Unmarshal(data, &ctrl); err != nil {
				_ = a.writeJSONFrame(errorEvent{Type: "error", Message: "invalid control json"})
				continue
			}
			if err := a.handleControlMessage(ctrl); err != nil {
				_ = a.writeJSONFrame(errorEvent{Type: "error", Message: err.Error()})
			}
		}
	}
}

func (a *attachSession) handleControlMessage(ctrl clientControlMessage) error {
	switch ctrl.Type {
	case "scroll":
		a.enqueueScroll(ctrl.Lines)
		return nil

	case "get_scrollback":
		snap, err := a.server.tmux.CaptureScrollback(a.ctx, a.sessionID, ctrl.Lines)
		if err != nil {
			return err
		}
		return a.writeJSONFrame(scrollbackEvent{
			Type:         "scrollback",
			Data:         snap.Data,
			HistoryLines: snap.HistoryLines,
			Alternate:    snap.Alternate,
		})

	case "resize":
		if ctrl.Cols < 10 || ctrl.Rows < 3 || ctrl.Cols > 500 || ctrl.Rows > 200 {
			return errors.New("resize dimensions out of bounds")
		}
		a.markActive()
		a.sizeMu.Lock()
		a.cols = ctrl.Cols
		a.rows = ctrl.Rows
		a.sizeMu.Unlock()
		return pty.Setsize(a.ptmx, &pty.Winsize{
			Cols: ctrl.Cols,
			Rows: ctrl.Rows,
		})

	case "fit_screen":
		a.markActive()
		a.sizeMu.Lock()
		cols, rows := a.cols, a.rows
		if ctrl.Cols >= 10 && ctrl.Cols <= 500 {
			cols = ctrl.Cols
			a.cols = cols
		}
		if ctrl.Rows >= 3 && ctrl.Rows <= 200 {
			rows = ctrl.Rows
			a.rows = rows
		}
		a.sizeMu.Unlock()

		if ctrl.DetachOthers {
			_, _ = a.server.tmux.DetachOtherSessionClients(a.ctx, a.sessionID, a.slaveTTY)
		}
		_ = a.server.tmux.SetSessionWindowSize(a.ctx, a.sessionID, "latest", false)
		_ = a.server.tmux.ClearWindowLocalSizeOverride(a.ctx, a.sessionID)
		return a.forcePTYRedraw(cols, rows)

	case "select_window":
		if err := a.server.tmux.SelectWindow(a.ctx, a.sessionID, ctrl.ID, ctrl.Index); err != nil {
			return err
		}
		_ = a.server.tmux.ClearWindowLocalSizeOverride(a.ctx, a.sessionID)
		a.sizeMu.Lock()
		cols, rows := a.cols, a.rows
		a.sizeMu.Unlock()
		_ = pty.Setsize(a.ptmx, &pty.Winsize{Cols: cols, Rows: rows})
		a.triggerRefresh()
		return nil

	case "new_window":
		if err := a.server.tmux.NewWindow(a.ctx, a.sessionID, ctrl.Name); err != nil {
			return err
		}
		a.triggerRefresh()
		return nil

	case "close_window":
		if err := a.server.tmux.CloseWindow(a.ctx, a.sessionID, ctrl.ID, ctrl.Index); err != nil {
			return err
		}
		a.triggerRefresh()
		return nil

	case "rename_window":
		if err := a.server.tmux.RenameWindow(a.ctx, a.sessionID, ctrl.ID, ctrl.Index, ctrl.Name); err != nil {
			return err
		}
		a.triggerRefresh()
		return nil

	case "reorder_windows":
		if err := a.server.tmux.ReorderWindows(a.ctx, a.sessionID, ctrl.Order); err != nil {
			return err
		}
		a.triggerRefresh()
		return nil

	case "close_pane":
		if err := a.server.tmux.CloseActivePane(a.ctx, a.sessionID, ctrl.ID); err != nil {
			return err
		}
		a.triggerRefresh()
		return nil

	case "rename_session":
		if err := a.server.tmux.RenameSession(a.ctx, a.sessionID, ctrl.Name); err != nil {
			return err
		}
		a.triggerRefresh()
		return nil

	case "set_session_dir":
		if err := a.server.tmux.SetSessionDir(a.ctx, a.sessionID, ctrl.Dir); err != nil {
			return err
		}
		a.triggerRefresh()
		return nil

	case "ping":
		return a.writeJSONFrame(map[string]string{"type": "pong"})

	default:
		return errors.New("unknown control message type")
	}
}

func isSameHostOrigin(origin, reqHost string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, reqHost)
}

func parseDim(raw string, fallback, minVal, maxVal uint16) uint16 {
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < int(minVal) || v > int(maxVal) {
		return fallback
	}
	return uint16(v)
}
