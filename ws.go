package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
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
	"unicode/utf8"

	"github.com/coder/websocket"
	"github.com/creack/pty"
)

const (
	// Keep marshaled scrollback JSON frames comfortably below iOS's 8 MB WebSocket frame limit
	// even when ANSI escape sequences (\x1b -> \u001b) expand up to 6x in JSON.
	maxScrollbackJSONBytes = 3 * 1024 * 1024
	scrollbackWriteTimeout = 15 * time.Second
)

// clientControlMessage represents JSON commands sent from the iOS app over WebSocket text frames.
type clientControlMessage struct {
	Type         string `json:"type"`
	Cols         uint16 `json:"cols,omitempty"`
	Rows         uint16 `json:"rows,omitempty"`
	Lines        int    `json:"lines,omitempty"`
	ID           string   `json:"id,omitempty"`
	PaneID       string   `json:"pane_id,omitempty"`
	Index        *int     `json:"index,omitempty"`
	Name         string   `json:"name,omitempty"`
	Dir          string   `json:"dir,omitempty"`
	DetachOthers bool     `json:"detach_others,omitempty"`
	Order        []string `json:"order,omitempty"`
	Force        bool     `json:"force,omitempty"`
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
	Data         string `json:"data,omitempty"`
	HistoryLines int    `json:"history_lines,omitempty"`
	Alternate    bool   `json:"alternate,omitempty"`
	Unchanged    bool   `json:"unchanged,omitempty"`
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
	s.ensureTmuxBellHookAsync()

	// Reject cross-origin browser WebSocket upgrades while allowing native clients
	// (which omit Origin) and same-host browser origins.
	if origin := r.Header.Get("Origin"); origin != "" && !isSameHostOrigin(origin, r.Host, r.TLS != nil) {
		writeJSONError(w, http.StatusForbidden, "forbidden origin")
		return
	}

	if !s.tryAcquireWSSlot() {
		writeJSONError(w, http.StatusServiceUnavailable, "too many active terminal connections")
		return
	}
	defer s.releaseWSSlot()

	cols := parseDim(r.URL.Query().Get("cols"), 80, 20, 500)
	rows := parseDim(r.URL.Query().Get("rows"), 24, 5, 200)
	clientID := strings.TrimSpace(r.URL.Query().Get("client_id"))
	if len(clientID) > 128 {
		clientID = clientID[:128]
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify:   true, // Origin validated above; route protected by bearer auth.
		CompressionMode:      websocket.CompressionNoContextTakeover,
		CompressionThreshold: 512,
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
		currentName: sessionName,
		clientID:    clientID,
		readOnly:    s.cfg.ReadOnly,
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

	// Abort early if we were already evicted or cancelled while waiting to attach.
	if ctx.Err() != nil {
		return
	}

	// Hide tmux's redundant status bar and set `window-size latest` while attached,
	// restoring the session's previous settings when the last client disconnects.
	if !s.cfg.ReadOnly {
		s.acquireHiddenStatus(ctx, sessionID)
		defer s.releaseHiddenStatus(sessionID)
	}

	if ctx.Err() != nil {
		return
	}

	cmd, err := s.tmux.AttachCommand(ctx, sessionID, s.cfg.ReadOnly)
	if err != nil {
		_ = conn.Close(websocket.StatusInternalError, "failed to prepare tmux command")
		return
	}
	cmd.Env = cleanSubprocessEnv("TERM=xterm-256color", "COLORTERM=truecolor")

	ptmx, slaveTTY, err := startPTYWithSize(cmd, cols, rows)
	if err != nil {
		slog.Error("pty start error", "session", sessionName, "err", err)
		_ = conn.Close(websocket.StatusInternalError, "failed to attach to tmux")
		return
	}

	if !as.setPTY(cmd, ptmx, slaveTTY) {
		_ = cmd.Wait()
		return
	}
	as.lastActivity.Store(time.Now().UnixNano())
	defer func() {
		as.cleanupPTY()
		_ = cmd.Wait()
	}()

	// Ensure context cancellation (server shutdown, eviction, keepalive timeout)
	// immediately closes ptmx so blocked PTY reads/writes always unblock.
	stopAfter := context.AfterFunc(ctx, as.cleanupPTY)
	defer stopAfter()

	as.run()
	if r.Context().Err() != nil {
		_ = conn.Close(websocket.StatusGoingAway, "server shutting down")
	}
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
	readOnly    bool
	conn        *websocket.Conn
	ctx         context.Context
	cancel      context.CancelFunc
	done        chan struct{}

	ptyMu     sync.Mutex
	cmd       *exec.Cmd
	ptmx      *os.File
	slaveTTY  string
	ptyClosed bool

	nameMu      sync.Mutex
	currentName string

	sizeMu sync.Mutex
	cols   uint16
	rows   uint16

	writeMu sync.Mutex

	refreshCh    chan struct{}
	lastActivity atomic.Int64

	scrollMu           sync.Mutex
	pendingScrollLines int
	scrollCh           chan struct{}

	scrollbackHashMu   sync.Mutex
	hasScrollbackHash  bool
	lastScrollbackHash [32]byte
}

func (a *attachSession) invalidateScrollbackHash() {
	a.scrollbackHashMu.Lock()
	a.hasScrollbackHash = false
	a.scrollbackHashMu.Unlock()
}

func (a *attachSession) checkAndUpdateScrollbackHash(snap ScrollbackSnapshot, force bool) bool {
	h := sha256.New()
	var meta [9]byte
	if snap.Alternate {
		meta[0] = 1
	}
	binary.LittleEndian.PutUint64(meta[1:], uint64(snap.HistoryLines))
	_, _ = h.Write(meta[:])
	_, _ = io.WriteString(h, snap.Data)
	var sum [32]byte
	h.Sum(sum[:0])

	a.scrollbackHashMu.Lock()
	defer a.scrollbackHashMu.Unlock()
	if !force && a.hasScrollbackHash && a.lastScrollbackHash == sum {
		return true
	}
	a.lastScrollbackHash = sum
	a.hasScrollbackHash = true
	return false
}

// setPTY attaches the initialized PTY/command to the session under ptyMu.
// If the session was already cleaned up (e.g. evicted concurrently), it closes
// ptmx and kills cmd immediately and returns false.
func (a *attachSession) setPTY(cmd *exec.Cmd, ptmx *os.File, slaveTTY string) bool {
	a.ptyMu.Lock()
	defer a.ptyMu.Unlock()
	if a.ptyClosed {
		if ptmx != nil {
			_ = ptmx.Close()
		}
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		return false
	}
	a.cmd = cmd
	a.ptmx = ptmx
	a.slaveTTY = slaveTTY
	return true
}

func (a *attachSession) currentPTY() (*os.File, string) {
	a.ptyMu.Lock()
	defer a.ptyMu.Unlock()
	if a.ptyClosed {
		return nil, ""
	}
	return a.ptmx, a.slaveTTY
}

func (a *attachSession) forcePTYRedraw(cols, rows uint16) error {
	ptmx, _ := a.currentPTY()
	if ptmx == nil {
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
	_ = pty.Setsize(ptmx, &pty.Winsize{Cols: nudgeCols, Rows: rows})
	timer := time.NewTimer(20 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-a.ctx.Done():
		return a.ctx.Err()
	case <-timer.C:
	}
	return pty.Setsize(ptmx, &pty.Winsize{Cols: cols, Rows: rows})
}

func (a *attachSession) cleanupPTY() {
	a.ptyMu.Lock()
	if a.ptyClosed {
		a.ptyMu.Unlock()
		return
	}
	a.ptyClosed = true
	ptmx := a.ptmx
	cmd := a.cmd
	a.ptyMu.Unlock()

	if ptmx != nil {
		_ = ptmx.Close()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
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
	return a.writeTextRawWithTimeout(payload, 5*time.Second)
}

func (a *attachSession) writeTextRawWithTimeout(payload []byte, timeout time.Duration) error {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	writeCtx, writeCancel := context.WithTimeout(a.ctx, timeout)
	defer writeCancel()
	return a.conn.Write(writeCtx, websocket.MessageText, payload)
}

func (a *attachSession) getSessionName() string {
	a.nameMu.Lock()
	defer a.nameMu.Unlock()
	return a.currentName
}

func (a *attachSession) setSessionName(name string) {
	a.nameMu.Lock()
	a.currentName = name
	a.nameMu.Unlock()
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

var (
	ansiClearScreen  = []byte("\x1b[2J")
	ansiAltScreen    = []byte("\x1b[?1049")
	ansiScrollRegion = []byte("\x1b[1;")
)

// isScreenClearChunk reports whether chunk contains a full-screen clear, alt-screen switch,
// or tmux's scroll-up viewport clear (\x1b[1;<rows>r\x1b[<rows>S). Coalescing these briefly
// merges the blanking sequence with the repaint that arrives milliseconds later into one
// atomic WebSocket frame so SwiftTerm never renders an intermediate blank screen.
func isScreenClearChunk(chunk []byte) bool {
	if bytes.Contains(chunk, ansiClearScreen) || bytes.Contains(chunk, ansiAltScreen) {
		return true
	}
	// Detect tmux's DECSTBM + SU full-screen clear (e.g. "\x1b[1;41r\x1b[41S").
	if idx := bytes.Index(chunk, ansiScrollRegion); idx >= 0 {
		rest := chunk[idx+len(ansiScrollRegion):]
		if rIdx := bytes.Index(rest, []byte("r\x1b[")); rIdx > 0 && rIdx <= 4 {
			after := rest[rIdx+3:]
			for i := 0; i < len(after) && i < 5; i++ {
				if after[i] == 'S' && i > 0 {
					return true
				}
				if after[i] < '0' || after[i] > '9' {
					break
				}
			}
		}
	}
	return false
}

// shouldFastPathPTYChunk returns true only for small interactive echoes that do not clear
// or reset the screen.
func shouldFastPathPTYChunk(chunk []byte) bool {
	if len(chunk) >= 128 {
		return false
	}
	return !isScreenClearChunk(chunk)
}

func (a *attachSession) streamPTY() {
	defer a.cancel()

	ptmx, _ := a.currentPTY()
	if ptmx == nil {
		return
	}

	// Read from the PTY on a dedicated goroutine so large tmux screen repaints
	// (which macOS PTYs split into ~1 KB reads) can be coalesced over a 3 ms window
	// into a single atomic WebSocket frame, preventing clear-then-partial-paint flashes
	// while keeping small interactive keystroke echoes at 0 ms added latency.
	chunkCh := make(chan []byte, 16)
	go func() {
		defer close(chunkCh)
		buf := make([]byte, 16*1024)
		for {
			n, readErr := ptmx.Read(buf)
			if n > 0 {
				cp := make([]byte, n)
				copy(cp, buf[:n])
				select {
				case chunkCh <- cp:
				case <-a.ctx.Done():
					return
				}
			}
			if readErr != nil {
				if !errors.Is(readErr, io.EOF) {
					// On macOS, closing a PTY often surfaces as EIO; expected on detach.
				}
				return
			}
		}
	}()

	const (
		normalCoalesceBytes = 32 * 1024
		clearCoalesceBytes  = 64 * 1024
		coalesceWindow      = 3 * time.Millisecond
		clearCoalesceWindow = 14 * time.Millisecond
	)

	batch := make([]byte, 0, clearCoalesceBytes)
	timer := time.NewTimer(coalesceWindow)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	defer timer.Stop()

	flush := func() bool {
		if len(batch) == 0 {
			return true
		}
		a.markActive()
		err := a.writeBinary(batch)
		batch = batch[:0]
		return err == nil
	}

	for {
		first, ok := <-chunkCh
		if !ok {
			// Cancel context first so concurrent writers exit immediately without
			// waiting on the close handshake.
			a.cancel()
			_ = a.conn.Close(websocket.StatusNormalClosure, "tmux detached")
			return
		}

		// Fast path: tiny interactive keystroke echo with nothing queued and no clear/reset sequences -> 0 ms.
		if shouldFastPathPTYChunk(first) && len(chunkCh) == 0 {
			a.markActive()
			if err := a.writeBinary(first); err != nil {
				return
			}
			continue
		}

		batch = append(batch[:0], first...)
		isClear := isScreenClearChunk(first)
		maxBytes := normalCoalesceBytes
		if isClear {
			maxBytes = clearCoalesceBytes
			timer.Reset(clearCoalesceWindow)
		} else {
			timer.Reset(coalesceWindow)
		}

	coalesceLoop:
		for len(batch) < maxBytes {
			select {
			case more, moreOK := <-chunkCh:
				if !moreOK {
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					_ = flush()
					a.cancel()
					_ = a.conn.Close(websocket.StatusNormalClosure, "tmux detached")
					return
				}
				batch = append(batch, more...)
				if !isClear && isScreenClearChunk(more) {
					isClear = true
					maxBytes = clearCoalesceBytes
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(clearCoalesceWindow)
				}
			case <-timer.C:
				break coalesceLoop
			case <-a.ctx.Done():
				return
			}
		}

		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		if !flush() {
			return
		}
	}
}

func (a *attachSession) pollLoop() {
	var lastRaw string
	var lastSnapshot string
	var lastActiveWindowKey string
	lastSessionName := a.initialName
	lastSessionDir := "\x00" // sentinel so initial session_dir is always sent on connect

	sendIfChanged := func() {
		// Single tmux subprocess retrieves session name, @default_dir, and all windows.
		// Raw stdout comparison avoids parsing and JSON marshaling on unchanged ticks.
		snap, raw, changed, err := a.server.tmux.getSessionSnapshotIfChanged(a.ctx, a.sessionID, lastRaw)
		if err != nil || !changed {
			return
		}
		lastRaw = raw

		if snap.Name != "" && snap.Name != lastSessionName {
			oldName := lastSessionName
			lastSessionName = snap.Name
			a.setSessionName(snap.Name)
			a.server.notifications.RenameSession(oldName, snap.Name)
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

		for _, win := range snap.Windows {
			if win.Active {
				activeKey := win.ID + ":" + win.ActivePaneID
				if lastActiveWindowKey != "" && activeKey != lastActiveWindowKey {
					a.invalidateScrollbackHash()
				}
				lastActiveWindowKey = activeKey
				break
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
				if a.readOnly {
					continue
				}
				a.markActive()
				ptmx, _ := a.currentPTY()
				if ptmx == nil {
					a.cancel()
					return
				}
				if _, err := ptmx.Write(data); err != nil {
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
	// Bound per-control tmux calls so a slow tmux command never starves keepalive pings.
	ctrlCtx, ctrlCancel := context.WithTimeout(a.ctx, 4*time.Second)
	defer ctrlCancel()

	switch ctrl.Type {
	case "scroll":
		if a.readOnly {
			return errors.New("runneld is running in read-only mode")
		}
		a.enqueueScroll(ctrl.Lines)
		return nil

	case "get_scrollback":
		snap, err := a.server.tmux.CaptureScrollback(ctrlCtx, a.sessionID, ctrl.Lines)
		if err != nil {
			return err
		}
		if a.checkAndUpdateScrollbackHash(snap, ctrl.Force) {
			return a.writeTextRaw([]byte(`{"type":"scrollback","unchanged":true}`))
		}
		payload, err := marshalScrollbackEvent(scrollbackEvent{
			Type:         "scrollback",
			Data:         snap.Data,
			HistoryLines: snap.HistoryLines,
			Alternate:    snap.Alternate,
		}, maxScrollbackJSONBytes)
		if err != nil {
			return err
		}
		return a.writeTextRawWithTimeout(payload, scrollbackWriteTimeout)

	case "resize":
		if ctrl.Cols < 10 || ctrl.Rows < 3 || ctrl.Cols > 500 || ctrl.Rows > 200 {
			return errors.New("resize dimensions out of bounds")
		}
		a.markActive()
		a.sizeMu.Lock()
		a.cols = ctrl.Cols
		a.rows = ctrl.Rows
		a.sizeMu.Unlock()
		ptmx, _ := a.currentPTY()
		if ptmx == nil {
			return nil
		}
		return pty.Setsize(ptmx, &pty.Winsize{
			Cols: ctrl.Cols,
			Rows: ctrl.Rows,
		})

	case "fit_screen":
		a.markActive()
		a.invalidateScrollbackHash()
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

		if !a.readOnly {
			_, slaveTTY := a.currentPTY()
			if ctrl.DetachOthers {
				_, _ = a.server.tmux.DetachOtherSessionClients(ctrlCtx, a.sessionID, slaveTTY)
			}
			_ = a.server.tmux.SetSessionWindowSize(ctrlCtx, a.sessionID, "latest", false)
			_ = a.server.tmux.ClearWindowLocalSizeOverride(ctrlCtx, a.sessionID)
		}
		return a.forcePTYRedraw(cols, rows)

	case "select_window":
		a.invalidateScrollbackHash()
		if err := a.server.tmux.SelectWindowAndClearSizeOverride(ctrlCtx, a.sessionID, ctrl.ID, ctrl.Index, !a.readOnly); err != nil {
			return err
		}
		if paneID := strings.TrimSpace(ctrl.PaneID); paneID != "" {
			// Best-effort pane focus: if the pane already exited, keep the window switch successful.
			_ = a.server.tmux.SelectPane(ctrlCtx, a.sessionID, paneID)
		}
		a.sizeMu.Lock()
		cols, rows := a.cols, a.rows
		a.sizeMu.Unlock()
		if ptmx, _ := a.currentPTY(); ptmx != nil {
			_ = pty.Setsize(ptmx, &pty.Winsize{Cols: cols, Rows: rows})
		}
		a.triggerRefresh()
		return nil

	case "new_window":
		if a.readOnly {
			return errors.New("runneld is running in read-only mode")
		}
		a.invalidateScrollbackHash()
		if err := a.server.tmux.NewWindow(ctrlCtx, a.sessionID, ctrl.Name); err != nil {
			return err
		}
		a.triggerRefresh()
		return nil

	case "close_window":
		if a.readOnly {
			return errors.New("runneld is running in read-only mode")
		}
		a.invalidateScrollbackHash()
		if err := a.server.tmux.CloseWindow(ctrlCtx, a.sessionID, ctrl.ID, ctrl.Index); err != nil {
			return err
		}
		a.triggerRefresh()
		return nil

	case "rename_window":
		if a.readOnly {
			return errors.New("runneld is running in read-only mode")
		}
		if err := a.server.tmux.RenameWindow(ctrlCtx, a.sessionID, ctrl.ID, ctrl.Index, ctrl.Name); err != nil {
			return err
		}
		a.triggerRefresh()
		return nil

	case "reorder_windows":
		if a.readOnly {
			return errors.New("runneld is running in read-only mode")
		}
		if err := a.server.tmux.ReorderWindows(ctrlCtx, a.sessionID, ctrl.Order); err != nil {
			return err
		}
		a.triggerRefresh()
		return nil

	case "close_pane":
		if a.readOnly {
			return errors.New("runneld is running in read-only mode")
		}
		a.invalidateScrollbackHash()
		if err := a.server.tmux.CloseActivePane(ctrlCtx, a.sessionID, ctrl.ID); err != nil {
			return err
		}
		a.triggerRefresh()
		return nil

	case "rename_session":
		if a.readOnly {
			return errors.New("runneld is running in read-only mode")
		}
		oldName := a.getSessionName()
		newName := strings.TrimSpace(ctrl.Name)
		if err := a.server.tmux.RenameSession(ctrlCtx, a.sessionID, newName); err != nil {
			return err
		}
		if newName != "" {
			a.setSessionName(newName)
			a.server.notifications.RenameSession(oldName, newName)
		}
		a.triggerRefresh()
		return nil

	case "set_session_dir":
		if a.readOnly {
			return errors.New("runneld is running in read-only mode")
		}
		if trimmed := strings.TrimSpace(ctrl.Dir); trimmed != "" {
			clean := resolvePath(trimmed, a.server.homeDir)
			if err := a.server.checkAllowedPath(clean); err != nil {
				return err
			}
		}
		if err := a.server.tmux.SetSessionDir(ctrlCtx, a.sessionID, ctrl.Dir); err != nil {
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

// marshalScrollbackEvent marshals ev and, if JSON escaping (e.g. ANSI ESC -> \u001b)
// pushes the frame past maxJSONBytes, trims the oldest leading lines on a clean UTF-8
// newline boundary so the newest bottom lines stay aligned 1:1 with the live terminal.
func marshalScrollbackEvent(ev scrollbackEvent, maxJSONBytes int) ([]byte, error) {
	payload, err := json.Marshal(ev)
	if err != nil || maxJSONBytes <= 0 || len(payload) <= maxJSONBytes {
		return payload, err
	}

	for len(payload) > maxJSONBytes && len(ev.Data) > 0 {
		// Estimate excess proportionally and drop at least 15% of remaining data per step
		// so convergence takes only a few iterations even under worst-case 6x JSON escaping.
		excessRatio := float64(len(payload)-maxJSONBytes) / float64(len(payload))
		if excessRatio < 0.15 {
			excessRatio = 0.15
		}
		dropBytes := int(float64(len(ev.Data)) * excessRatio)
		if dropBytes < 1 {
			dropBytes = 1
		}
		if dropBytes >= len(ev.Data) {
			ev.Data = ""
		} else {
			ev.Data = trimLeadingUTF8Lines(ev.Data, dropBytes)
		}
		payload, err = json.Marshal(ev)
		if err != nil {
			return nil, err
		}
	}
	return payload, nil
}

func trimLeadingUTF8Lines(s string, minDropBytes int) string {
	if minDropBytes <= 0 {
		return s
	}
	if minDropBytes >= len(s) {
		return ""
	}
	cut := minDropBytes
	for cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut++
	}
	if cut >= len(s) {
		return ""
	}
	// Advance to the next newline when possible so we don't slice mid-ANSI escape sequence.
	if nl := strings.IndexByte(s[cut:], '\n'); nl >= 0 && cut+nl+1 < len(s) {
		return s[cut+nl+1:]
	}
	return s[cut:]
}

func isSameHostOrigin(origin, reqHost string, requireTLS bool) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if requireTLS {
			return false
		}
	default:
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
