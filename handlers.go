package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const defaultMaxWSConnections = 64

type ServerConfig struct {
	FSRoots             []string
	ReadOnly            bool
	AllowQueryToken     bool
	TrustProxy          bool
	DisableFunnel       bool
	DisableAutoBellHook bool
	MaxWSConnections    int
	ListenPort          int
	ListenAddr          string
	TokenFile           string
	ExecPath            string
	HomeDir             string
	Tailscale           *TailscaleClient
}

type HealthResponse struct {
	Status              string `json:"status"`
	Version             string `json:"version,omitempty"`
	OS                  string `json:"os"`
	Arch                string `json:"arch"`
	TmuxAvailable       bool   `json:"tmux_available"`
	TmuxVersion         string `json:"tmux_version,omitempty"`
	UnreadNotifications int    `json:"unread_notifications,omitempty"`
}

type savedStatusState struct {
	mu                 sync.Mutex
	refs               int // guarded by Server.statusMu; prevents ABA map eviction while in use
	count              int
	hadLocal           bool
	prevValue          string
	hadLocalWindowSize bool
	prevWindowSize     string
}

type eventClientEntry struct {
	cancel context.CancelFunc
}

type Server struct {
	tmux          *TmuxClient
	tailscale     *TailscaleClient
	notifications *NotificationStore
	token         string
	cfg           ServerConfig

	homeDir      string
	allowedRoots []string

	statusMu    sync.Mutex
	statusSaves map[string]*savedStatusState

	clientsMu      sync.Mutex
	clientSessions map[string]*attachSession
	eventClients   map[string]*eventClientEntry

	activeWS      sync.WaitGroup
	activeWSCount atomic.Int64
	maxActiveWS   int64

	rootsRefreshMu   sync.Mutex
	rootsCacheMu     sync.Mutex
	cachedQuickRoots []DirEntry
	rootsCachedAt    time.Time

	tmuxRefreshMu sync.Mutex
	tmuxCheckMu   sync.Mutex
	cachedTmuxOK  bool
	cachedTmuxVer string
	tmuxCheckedAt time.Time

	bellHookMu        sync.Mutex
	bellHookCheckedAt atomic.Int64

	// Optional overrides for async permission-prompt verification (used in tests).
	permissionVerifyDelay time.Duration
	capturePaneTail       func(ctx context.Context, target string, lines int) (string, error)
}

func NewServer(tmux *TmuxClient, token string, cfgs ...ServerConfig) *Server {
	var cfg ServerConfig
	if len(cfgs) > 0 {
		cfg = cfgs[0]
	}

	home := strings.TrimSpace(cfg.HomeDir)
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	var resolvedRoots []string
	for _, raw := range cfg.FSRoots {
		clean := resolvePath(raw, home)
		if eval, err := filepath.EvalSymlinks(clean); err == nil {
			clean = eval
		}
		resolvedRoots = append(resolvedRoots, clean)
	}

	tsClient := cfg.Tailscale
	if tsClient == nil {
		tsClient = NewTailscaleClient(cfg.ListenPort)
	}
	if cfg.DisableFunnel {
		tsClient.disableFunnel = true
	}

	maxWS := int64(cfg.MaxWSConnections)
	if maxWS <= 0 {
		maxWS = defaultMaxWSConnections
	}

	return &Server{
		tmux:           tmux,
		tailscale:      tsClient,
		notifications:  NewNotificationStore(),
		token:          token,
		cfg:            cfg,
		homeDir:        home,
		allowedRoots:   resolvedRoots,
		statusSaves:    make(map[string]*savedStatusState),
		clientSessions: make(map[string]*attachSession),
		eventClients:   make(map[string]*eventClientEntry),
		maxActiveWS:    maxWS,
	}
}

func (s *Server) tryAcquireWSSlot() bool {
	for {
		cur := s.activeWSCount.Load()
		if cur >= s.maxActiveWS {
			return false
		}
		if s.activeWSCount.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (s *Server) releaseWSSlot() {
	s.activeWSCount.Add(-1)
}

// evictClientSession cancels any lingering attachSession for the same mobile clientID
// and waits briefly for its PTY to close so tmux never retains a ghost duplicate client.
func (s *Server) evictClientSession(clientID string, replacement *attachSession) {
	if clientID == "" {
		return
	}
	s.clientsMu.Lock()
	prev := s.clientSessions[clientID]
	if replacement != nil {
		s.clientSessions[clientID] = replacement
	}
	s.clientsMu.Unlock()

	if prev != nil && prev != replacement {
		prev.cancel()
		prev.cleanupPTY()
		select {
		case <-prev.done:
		case <-time.After(1 * time.Second):
		}
	}
}

func (s *Server) unregisterClientSession(clientID string, as *attachSession) {
	if clientID == "" {
		return
	}
	s.clientsMu.Lock()
	if cur, ok := s.clientSessions[clientID]; ok && cur == as {
		delete(s.clientSessions, clientID)
	}
	s.clientsMu.Unlock()
}

// registerEventClient evicts any prior /events stream for the same clientID so rapid
// mobile network transitions do not accumulate stale event WebSockets.
func (s *Server) registerEventClient(clientID string, cancel context.CancelFunc) func() {
	if clientID == "" {
		return func() {}
	}
	entry := &eventClientEntry{cancel: cancel}
	s.clientsMu.Lock()
	prev := s.eventClients[clientID]
	s.eventClients[clientID] = entry
	s.clientsMu.Unlock()

	if prev != nil {
		prev.cancel()
	}

	return func() {
		s.clientsMu.Lock()
		if cur, ok := s.eventClients[clientID]; ok && cur == entry {
			delete(s.eventClients, clientID)
		}
		s.clientsMu.Unlock()
	}
}

func (s *Server) WaitActiveConnections(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		s.activeWS.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (s *Server) acquireStatusStateRef(sessionID string, create bool) *savedStatusState {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	st, ok := s.statusSaves[sessionID]
	if !ok {
		if !create {
			return nil
		}
		st = &savedStatusState{}
		s.statusSaves[sessionID] = st
	}
	st.refs++
	return st
}

func (s *Server) releaseStatusStateRef(sessionID string, st *savedStatusState) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	st.refs--
	if st.refs <= 0 && st.count == 0 {
		if cur, exists := s.statusSaves[sessionID]; exists && cur == st {
			delete(s.statusSaves, sessionID)
		}
	}
}

// acquireHiddenStatus hides the tmux status bar and sets `window-size latest` for
// sessionID on the first attached client, serializing tmux calls per-session.
func (s *Server) acquireHiddenStatus(ctx context.Context, sessionID string) {
	st := s.acquireStatusStateRef(sessionID, true)
	st.mu.Lock()
	defer func() {
		st.mu.Unlock()
		s.releaseStatusStateRef(sessionID, st)
	}()

	if st.count > 0 {
		st.count++
		_ = s.tmux.ClearWindowLocalSizeOverride(ctx, sessionID)
		return
	}
	prevVal, hadLocal, prevWS, hadLocalWS, _ := s.tmux.SessionAttachOptions(ctx, sessionID)
	st.hadLocal = hadLocal
	st.prevValue = prevVal
	st.hadLocalWindowSize = hadLocalWS
	st.prevWindowSize = prevWS
	st.count = 1
	_ = s.tmux.SetSessionAttachOptions(ctx, sessionID)
}

func (s *Server) releaseHiddenStatus(sessionID string) {
	st := s.acquireStatusStateRef(sessionID, false)
	if st == nil {
		return
	}

	// Keep st.mu held across tmux restore so a reconnecting client cannot observe
	// half-restored options or race its hide against our restore.
	st.mu.Lock()
	defer func() {
		st.mu.Unlock()
		s.releaseStatusStateRef(sessionID, st)
	}()

	if st.count <= 0 {
		return
	}
	st.count--
	if st.count > 0 {
		return
	}
	restoreCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.tmux.RestoreSessionAttachOptions(
		restoreCtx,
		sessionID,
		st.prevValue,
		st.hadLocal,
		st.prevWindowSize,
		st.hadLocalWindowSize,
	)
}

func (s *Server) requireWritable(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.ReadOnly {
			writeJSONError(w, http.StatusForbidden, "runneld is running in read-only mode")
			return
		}
		next(w, r)
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Unauthenticated health probe for quick reachability and tmux availability checks.
	mux.HandleFunc("GET /health", s.handleHealth)

	authed := http.NewServeMux()
	authed.HandleFunc("GET /sessions", s.handleListSessions)
	authed.HandleFunc("POST /sessions", s.requireWritable(s.handleCreateSession))
	authed.HandleFunc("PATCH /sessions/{name}", s.requireWritable(s.handleUpdateSession))
	authed.HandleFunc("DELETE /sessions/{name}", s.requireWritable(s.handleDeleteSession))
	authed.HandleFunc("GET /sessions/{name}/windows", s.handleListWindows)
	authed.HandleFunc("GET /sessions/{name}/cwd", s.handleSessionCWD)
	authed.HandleFunc("GET /sessions/{name}/attach", s.handleAttach)
	authed.HandleFunc("GET /fs/dirs", s.handleListDirs)
	authed.HandleFunc("GET /fs/list", s.handleListFiles)
	authed.HandleFunc("GET /fs/file", s.handleReadFile)
	authed.HandleFunc("PUT /fs/file", s.requireWritable(s.handleWriteFile))
	authed.HandleFunc("GET /git/status", s.handleGitStatus)
	authed.HandleFunc("GET /git/diff", s.handleGitDiff)
	authed.HandleFunc("POST /git/stage", s.requireWritable(s.handleGitStage))
	authed.HandleFunc("POST /git/unstage", s.requireWritable(s.handleGitUnstage))
	authed.HandleFunc("POST /git/discard", s.requireWritable(s.handleGitDiscard))
	authed.HandleFunc("POST /git/commit", s.requireWritable(s.handleGitCommit))
	authed.HandleFunc("POST /git/push", s.requireWritable(s.handleGitPush))
	authed.HandleFunc("POST /git/pull", s.requireWritable(s.handleGitPull))
	authed.HandleFunc("POST /git/fetch", s.requireWritable(s.handleGitFetch))
	authed.HandleFunc("GET /git/branches", s.handleGitBranches)
	authed.HandleFunc("POST /git/checkout", s.requireWritable(s.handleGitCheckout))
	authed.HandleFunc("POST /git/branch/delete", s.requireWritable(s.handleGitDeleteBranch))
	authed.HandleFunc("GET /tailscale/status", s.handleTailscaleStatus)
	authed.HandleFunc("POST /tailscale/serve/start", s.requireWritable(s.handleTailscaleServeStart))
	authed.HandleFunc("POST /tailscale/serve/stop", s.requireWritable(s.handleTailscaleServeStop))
	authed.HandleFunc("GET /notifications", s.handleListNotifications)
	authed.HandleFunc("POST /notifications", s.requireWritable(s.handleCreateNotification))
	authed.HandleFunc("POST /notifications/ack", s.handleAckNotifications)
	authed.HandleFunc("GET /notifications/hooks", s.handleNotificationHooksStatus)
	authed.HandleFunc("POST /notifications/hooks", s.requireWritable(s.handleSetNotificationHooks))
	authed.HandleFunc("GET /events", s.handleEventsWS)

	mux.Handle("/", requireAuth(s.token, s.cfg.AllowQueryToken, s.cfg.TrustProxy, authed))
	return withSecurityHeaders(withGzip(mux))
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	tmuxOK, tmuxVer := s.checkTmuxCached(r.Context())
	writeJSON(w, http.StatusOK, HealthResponse{
		Status:        "ok",
		Version:       buildVersion,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		TmuxAvailable: tmuxOK,
		TmuxVersion:   tmuxVer,
	})
}

func (s *Server) checkTmuxCached(ctx context.Context) (bool, string) {
	readCache := func() (bool, string, bool) {
		s.tmuxCheckMu.Lock()
		defer s.tmuxCheckMu.Unlock()
		if s.tmuxCheckedAt.IsZero() {
			return false, "", false
		}
		ttl := 10 * time.Second
		if !s.cachedTmuxOK {
			ttl = 5 * time.Second
		}
		if time.Since(s.tmuxCheckedAt) < ttl {
			return s.cachedTmuxOK, s.cachedTmuxVer, true
		}
		return false, "", false
	}

	if ok, ver, fresh := readCache(); fresh {
		return ok, ver
	}

	// Serialize refreshes so concurrent /health probes don't stampede subprocesses.
	s.tmuxRefreshMu.Lock()
	defer s.tmuxRefreshMu.Unlock()

	if ok, ver, fresh := readCache(); fresh {
		return ok, ver
	}

	checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ok, ver, _ := s.tmux.CheckAvailable(checkCtx)

	s.tmuxCheckMu.Lock()
	s.cachedTmuxOK = ok
	s.cachedTmuxVer = ver
	s.tmuxCheckedAt = time.Now()
	s.tmuxCheckMu.Unlock()
	return ok, ver
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	sessions, err := s.tmux.ListSessions(r.Context())
	if err != nil {
		writeTmuxError(w, err)
		return
	}
	if len(sessions) > 0 {
		s.ensureTmuxBellHookAsync()
	}
	for i := range sessions {
		count, kind := s.notifications.SessionSummary(sessions[i].Name)
		sessions[i].UnreadNotifications = count
		sessions[i].HighestAttentionKind = kind
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

type createSessionRequest struct {
	Name string `json:"name"`
	Dir  string `json:"dir,omitempty"`
}

func (s *Server) defaultSessionStartDir() string {
	if s.homeDir != "" && s.checkAllowedPath(s.homeDir) == nil {
		return s.homeDir
	}
	if len(s.allowedRoots) > 0 {
		return s.allowedRoots[0]
	}
	return s.homeDir
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[createSessionRequest](w, r, 4096, true)
	if !ok {
		return
	}

	explicitDir := ""
	if trimmedDir := strings.TrimSpace(req.Dir); trimmedDir != "" {
		cleanDir := resolvePath(trimmedDir, s.homeDir)
		if err := s.checkAllowedPath(cleanDir); err != nil {
			writeFSError(w, err)
			return
		}
		explicitDir = cleanDir
	}

	session, err := s.tmux.NewSessionWithDefaultDir(r.Context(), req.Name, explicitDir, s.defaultSessionStartDir())
	if err != nil {
		writeTmuxError(w, err)
		return
	}
	s.ensureTmuxBellHookAsync()
	writeJSON(w, http.StatusCreated, session)
}

type updateSessionRequest struct {
	Name *string `json:"name,omitempty"`
	Dir  *string `json:"dir,omitempty"`
}

func (s *Server) handleUpdateSession(w http.ResponseWriter, r *http.Request) {
	currentName := r.PathValue("name")
	req, ok := decodeJSONBody[updateSessionRequest](w, r, 4096, false)
	if !ok {
		return
	}

	if req.Dir != nil {
		if trimmedDir := strings.TrimSpace(*req.Dir); trimmedDir != "" {
			cleanDir := resolvePath(trimmedDir, s.homeDir)
			if err := s.checkAllowedPath(cleanDir); err != nil {
				writeFSError(w, err)
				return
			}
		}
	}

	if req.Name != nil && *req.Name != currentName {
		oldName := currentName
		if err := s.tmux.RenameSession(r.Context(), currentName, *req.Name); err != nil {
			writeTmuxError(w, err)
			return
		}
		s.notifications.RenameSession(oldName, *req.Name)
		currentName = *req.Name
	}

	if req.Dir != nil {
		if err := s.tmux.SetSessionDir(r.Context(), currentName, *req.Dir); err != nil {
			writeTmuxError(w, err)
			return
		}
	}

	sessions, err := s.tmux.ListSessions(r.Context())
	if err == nil {
		for _, sess := range sessions {
			if sess.Name == currentName {
				writeJSON(w, http.StatusOK, sess)
				return
			}
		}
	}
	writeJSON(w, http.StatusOK, Session{Name: currentName})
}

func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := s.tmux.KillSession(r.Context(), name); err != nil {
		writeTmuxError(w, err)
		return
	}
	s.notifications.PruneSession(name)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSessionCWD(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	dir, err := s.tmux.SessionCWD(r.Context(), name)
	if err != nil {
		writeTmuxError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"dir": dir})
}

func (s *Server) handleListWindows(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	windows, err := s.tmux.ListWindows(r.Context(), name)
	if err != nil {
		writeTmuxError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"windows": windows})
}
