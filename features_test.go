package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnitHealthIncludesTmuxAvailability(t *testing.T) {
	const token = "unit-test-token-value-1234567890"

	// Missing tmux binary should still return HTTP 200 on /health with tmux_available=false,
	// and /sessions should return 503 with a clear message.
	missingTmux := &TmuxClient{Binary: "nonexistent-tmux-binary-xyz"}
	srv := NewServer(missingTmux, token)
	handler := srv.Handler()

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /health, got %d", rec.Code)
	}
	var health HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode /health: %v", err)
	}
	if health.Status != "ok" || health.TmuxAvailable {
		t.Fatalf("expected status=ok and tmux_available=false, got %+v", health)
	}

	req := httptest.NewRequest(http.MethodGet, "/sessions", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when tmux is missing, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestUnitLinuxAndMacQuickRoots(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home", "alice")
	volDir := filepath.Join(tmp, "Volumes")
	mntDir := filepath.Join(tmp, "mnt")
	mediaDir := filepath.Join(tmp, "media")
	srvDir := filepath.Join(tmp, "srv")

	for _, d := range []string{
		home,
		filepath.Join(volDir, "DevDrive"),
		filepath.Join(mntDir, "data"),
		filepath.Join(mntDir, "empty_unmounted"),
		filepath.Join(mediaDir, "usb"),
		srvDir,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Populate mounted dirs so they are not skipped as empty mountpoints.
	if err := os.WriteFile(filepath.Join(mntDir, "data", "marker"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mediaDir, "usb", "marker"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}

	macRoots := discoverQuickRootsForOS("darwin", home, volDir, []string{mntDir, mediaDir}, srvDir)
	if len(macRoots) != 2 || macRoots[0].Name != "Home" || macRoots[1].Name != "DevDrive" {
		t.Fatalf("unexpected macOS roots: %+v", macRoots)
	}

	linuxRoots := discoverQuickRootsForOS("linux", home, volDir, []string{mntDir, mediaDir}, srvDir)
	names := make([]string, 0, len(linuxRoots))
	for _, r := range linuxRoots {
		names = append(names, r.Name)
	}
	joined := strings.Join(names, ",")
	if joined != "Home,Root,srv,data,usb" {
		t.Fatalf("expected Linux roots Home,Root,srv,data,usb, got %s (%+v)", joined, linuxRoots)
	}
}

func TestUnitTailscaleStatusAndServeEndpoints(t *testing.T) {
	const token = "unit-test-token-value-1234567890"

	// 1. Tailscale CLI not installed.
	notInstalledTS := &TailscaleClient{
		findBinary: func() (string, error) { return "", exec.ErrNotFound },
		listPorts:  func(context.Context) []ListeningPort { return []ListeningPort{{Port: 3000, Process: "node"}} },
	}
	srv := NewServer(NewTmuxClient("unused"), token, ServerConfig{Tailscale: notInstalledTS})
	req := httptest.NewRequest(http.MethodGet, "/tailscale/status", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var st TailscaleStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Installed || st.Running || st.Error == "" || len(st.ListeningPorts) != 1 {
		t.Fatalf("unexpected not-installed response: %+v", st)
	}

	// 2. Running Tailscale with active serve & funnel routes + start/stop commands.
	var recordedCalls [][]string
	mockTS := &TailscaleClient{
		findBinary: func() (string, error) { return "/usr/local/bin/tailscale", nil },
		excludePorts: map[int]bool{
			7681: true,
		},
		listPorts: func(context.Context) []ListeningPort {
			return []ListeningPort{
				{Port: 3000, Process: "vite"},
				{Port: 7681, Process: "runneld"},
				{Port: 8080, Process: "go"},
			}
		},
		runCmd: func(_ context.Context, _ string, args ...string) (string, string, error) {
			recordedCalls = append(recordedCalls, append([]string(nil), args...))
			switch {
			case len(args) >= 2 && args[0] == "status" && args[1] == "--json":
				return `{
					"Version": "1.78.0",
					"BackendState": "Running",
					"Self": {
						"HostName": "dev-box",
						"DNSName": "dev-box.tailnet.ts.net.",
						"TailscaleIPs": ["100.64.1.2", "fd7a:115c:a1e0::1"],
						"Online": true
					},
					"CurrentTailnet": {
						"Name": "example.github",
						"MagicDNSSuffix": "tailnet.ts.net"
					}
				}`, "", nil
			case len(args) >= 3 && args[0] == "serve" && args[1] == "status" && args[2] == "--json":
				return `{
					"TCP": {
						"443": {"HTTPS": true},
						"8443": {"HTTPS": true}
					},
					"Web": {
						"dev-box.tailnet.ts.net:443": {
							"Handlers": {
								"/": {"Proxy": "http://127.0.0.1:3000"}
							}
						},
						"dev-box.tailnet.ts.net:8443": {
							"Handlers": {
								"/api": {"Proxy": "http://127.0.0.1:8080"}
							}
						}
					},
					"AllowFunnel": {
						"dev-box.tailnet.ts.net:8443": true
					}
				}`, "", nil
			case len(args) >= 1 && (args[0] == "serve" || args[0] == "funnel"):
				return "Available within your tailnet", "", nil
			default:
				return "", "unexpected command", errors.New("unexpected")
			}
		},
	}

	srv = NewServer(NewTmuxClient("unused"), token, ServerConfig{Tailscale: mockTS})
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

	rec = doReq(http.MethodGet, "/tailscale/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status failed: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.Installed || !st.Running || st.DNSName != "dev-box.tailnet.ts.net" {
		t.Fatalf("unexpected running status: %+v", st)
	}
	if len(st.ListeningPorts) != 2 {
		t.Fatalf("expected runneld port 7681 to be excluded, got %+v", st.ListeningPorts)
	}
	if len(st.Routes) != 2 {
		t.Fatalf("expected 2 routes, got %+v", st.Routes)
	}
	if st.Routes[0].URL != "https://dev-box.tailnet.ts.net" || st.Routes[0].Funnel {
		t.Fatalf("unexpected first route: %+v", st.Routes[0])
	}
	if st.Routes[1].URL != "https://dev-box.tailnet.ts.net:8443/api" || !st.Routes[1].Funnel {
		t.Fatalf("unexpected second route: %+v", st.Routes[1])
	}

	// Start serve route
	recordedCalls = nil
	rec = doReq(http.MethodPost, "/tailscale/serve/start", tailscaleServeStartRequest{
		Port:      5173,
		HTTPSPort: 8443,
		Path:      "/app",
		Funnel:    true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on serve start, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(recordedCalls) == 0 || strings.Join(recordedCalls[0], " ") != "funnel --bg --https=8443 --set-path=/app http://127.0.0.1:5173" {
		t.Fatalf("unexpected start args: %v", recordedCalls)
	}

	// runneld's own excluded port cannot be served/funneled.
	rec = doReq(http.MethodPost, "/tailscale/serve/start", tailscaleServeStartRequest{Port: 7681, Funnel: true})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when attempting to expose runneld listen port, got %d: %s", rec.Code, rec.Body.String())
	}

	// Invalid port rejected
	rec = doReq(http.MethodPost, "/tailscale/serve/start", tailscaleServeStartRequest{Port: 99999})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid port, got %d", rec.Code)
	}
	// Invalid funnel port rejected
	rec = doReq(http.MethodPost, "/tailscale/serve/start", tailscaleServeStartRequest{Port: 3000, HTTPSPort: 9000, Funnel: true})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported funnel port, got %d", rec.Code)
	}

	// Stop specific serve route
	recordedCalls = nil
	rec = doReq(http.MethodPost, "/tailscale/serve/stop", tailscaleServeStopRequest{HTTPSPort: 8443, Path: "/app"})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on serve stop, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(recordedCalls) == 0 || strings.Join(recordedCalls[0], " ") != "serve --https=8443 --set-path=/app off" {
		t.Fatalf("unexpected stop args: %v", recordedCalls)
	}

	// Stop specific funnel route uses `tailscale funnel ... off`
	recordedCalls = nil
	rec = doReq(http.MethodPost, "/tailscale/serve/stop", tailscaleServeStopRequest{HTTPSPort: 8443, Path: "/app", Funnel: true})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on funnel stop, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(recordedCalls) == 0 || strings.Join(recordedCalls[0], " ") != "funnel --https=8443 --set-path=/app off" {
		t.Fatalf("unexpected funnel stop args: %v", recordedCalls)
	}

	// DisableFunnel blocks funnel=true requests.
	noFunnelSrv := NewServer(NewTmuxClient("unused"), token, ServerConfig{
		DisableFunnel: true,
		Tailscale: &TailscaleClient{
			findBinary: mockTS.findBinary,
			runCmd:     mockTS.runCmd,
			listPorts:  mockTS.listPorts,
		},
	})
	nfReq := httptest.NewRequest(http.MethodPost, "/tailscale/serve/start", strings.NewReader(`{"port":3000,"funnel":true}`))
	nfReq.Header.Set("Authorization", "Bearer "+token)
	nfRec := httptest.NewRecorder()
	noFunnelSrv.Handler().ServeHTTP(nfRec, nfReq)
	if nfRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when funnel is disabled, got %d: %s", nfRec.Code, nfRec.Body.String())
	}

	// Reset all routes
	recordedCalls = nil
	rec = doReq(http.MethodPost, "/tailscale/serve/stop", tailscaleServeStopRequest{Reset: true})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on serve reset, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(recordedCalls) == 0 || strings.Join(recordedCalls[0], " ") != "serve reset" {
		t.Fatalf("unexpected reset args: %v", recordedCalls)
	}

	// Read-only mode blocks serve start/stop.
	roSrv := NewServer(NewTmuxClient("unused"), token, ServerConfig{ReadOnly: true, Tailscale: mockTS})
	roReq := httptest.NewRequest(http.MethodPost, "/tailscale/serve/start", strings.NewReader(`{"port":3000}`))
	roReq.Header.Set("Authorization", "Bearer "+token)
	roRec := httptest.NewRecorder()
	roSrv.Handler().ServeHTTP(roRec, roReq)
	if roRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 in read-only mode, got %d", roRec.Code)
	}
}

func TestUnitListeningPortParsers(t *testing.T) {
	lsofOut := "p123\ncnode\nn127.0.0.1:3000\nn[::1]:3000\np456\ncpython3\nn*:8000\n"
	ports := parseLsofListeningPorts(lsofOut)
	if len(ports) != 2 || ports[0].Port != 3000 || ports[0].Process != "node" || ports[1].Port != 8000 || ports[1].Process != "python3" {
		t.Fatalf("unexpected lsof parse: %+v", ports)
	}

	ssOut := `LISTEN 0 4096 127.0.0.1:5173 0.0.0.0:* users:(("vite",pid=999,fd=19))
LISTEN 0 128 [::]:8080 [::]:* users:(("caddy",pid=42,fd=7))`
	ssPorts := parseSSListeningPorts(ssOut)
	if len(ssPorts) != 2 || ssPorts[0].Port != 5173 || ssPorts[0].Process != "vite" || ssPorts[1].Port != 8080 || ssPorts[1].Process != "caddy" {
		t.Fatalf("unexpected ss parse: %+v", ssPorts)
	}

	procOut := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345
   1: 0100007F:1F90 00000000:0000 01 00000000:00000000 00:00000000 00000000  1000        0 12346`
	procPorts := parseProcNetTCP(procOut)
	if len(procPorts) != 1 || procPorts[0].Port != 3000 {
		t.Fatalf("unexpected /proc/net/tcp parse: %+v", procPorts)
	}

	// Empty / whitespace-only inputs must never panic.
	if addr, port := extractAddressPort(""); addr != "" || port != 0 {
		t.Fatalf("expected empty result for empty input, got %q:%d", addr, port)
	}
	if addr, port := extractAddressPort("   "); addr != "" || port != 0 {
		t.Fatalf("expected empty result for whitespace input, got %q:%d", addr, port)
	}
	if got := parseLsofListeningPorts("p123\ncnode\nn \n"); len(got) != 0 {
		t.Fatalf("expected 0 ports from blank lsof address line, got %+v", got)
	}
}

func TestUnitQRCodeAndServiceTemplates(t *testing.T) {
	uri := buildPairingURI("macmini:7681", "0123456789abcdef0123456789abcdef0123456789abcdef")
	if !strings.HasPrefix(uri, "runnel://pair?") {
		t.Fatalf("unexpected pairing URI: %s", uri)
	}
	if got := shortMagicDNSName("macmini.rhinoceros-major.ts.net."); got != "macmini" {
		t.Fatalf("expected shortMagicDNSName to return 'macmini', got %q", got)
	}
	if got := shortMagicDNSName("devbox"); got != "devbox" {
		t.Fatalf("expected shortMagicDNSName('devbox') == 'devbox', got %q", got)
	}

	qr, err := EncodeQR([]byte(uri))
	if err != nil {
		t.Fatalf("EncodeQR failed: %v", err)
	}
	if qr.Version < 1 || qr.Version > 10 || qr.Size != qr.Version*4+17 {
		t.Fatalf("unexpected QR dimensions: v=%d size=%d", qr.Version, qr.Size)
	}
	// Verify finder pattern centers (3,3), (3,size-4), (size-4,3) are dark.
	if !qr.Modules[3][3] || !qr.Modules[3][qr.Size-4] || !qr.Modules[qr.Size-4][3] {
		t.Fatalf("finder pattern centers should be dark")
	}
	// Verify fixed dark module at (size-8, 8).
	if !qr.Modules[qr.Size-8][8] {
		t.Fatalf("dark module must be set")
	}
	// Verify ISO/IEC 18004 format & version BCH codewords and Reed-Solomon zero syndromes.
	if got := formatInfoBits(0); got != 0x77C4 {
		t.Fatalf("expected formatInfoBits(0) == 0x77C4, got 0x%X", got)
	}
	if got := versionInfoBits(7); got != 0x07C94 {
		t.Fatalf("expected versionInfoBits(7) == 0x07C94, got 0x%X", got)
	}
	sampleData := []byte("runneld-rs-check")
	ec := rsComputeRemainder(sampleData, 10)
	fullPoly := append(append([]byte(nil), sampleData...), ec...)
	for rootIdx := 0; rootIdx < 10; rootIdx++ {
		var acc byte
		x := gfExp[rootIdx]
		for _, coef := range fullPoly {
			acc = gfMul(acc, x) ^ coef
		}
		if acc != 0 {
			t.Fatalf("Reed-Solomon syndrome at alpha^%d was %d, expected 0", rootIdx, acc)
		}
	}

	rendered := qr.RenderTerminal()
	if !strings.Contains(rendered, "█") || !strings.Contains(rendered, "\n") {
		t.Fatalf("terminal QR rendering looks empty")
	}

	// Test persisted token creation & reuse under custom XDG_CONFIG_HOME.
	tmpCfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpCfg)
	tok1, path1, created1, err := ensurePersistedToken("", false)
	if err != nil || !created1 || len(tok1) != 48 {
		t.Fatalf("first ensurePersistedToken failed: tok=%q created=%v err=%v", tok1, created1, err)
	}
	info, err := os.Stat(path1)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on token file, got %v (err=%v)", info.Mode().Perm(), err)
	}
	tok2, _, created2, err := ensurePersistedToken("", false)
	if err != nil || created2 || tok2 != tok1 {
		t.Fatalf("second ensurePersistedToken should reuse existing token")
	}
	// Rotating must generate a fresh token even if an override (e.g. RUNNELD_TOKEN env) is passed.
	tok3, _, created3, err := ensurePersistedToken(tok1, true)
	if err != nil || !created3 || tok3 == tok1 || len(tok3) != 48 {
		t.Fatalf("rotate=true should generate a brand-new token, got tok=%q created=%v err=%v", tok3, created3, err)
	}

	// Verify systemdQuote escapes '%' specifiers and validateServiceSpec rejects newlines.
	if got := systemdQuote("/opt/100%/bin/runneld"); got != "/opt/100%%/bin/runneld" {
		t.Fatalf("expected %% to be escaped in systemdQuote, got %q", got)
	}
	if err := validateServiceSpec(serviceSpec{BinaryPath: "/usr/bin/runneld", FSRoots: "/tmp\nExecStartPost=/bin/sh"}); err == nil {
		t.Fatalf("expected validateServiceSpec to reject newline injection")
	}

	// Verify launchd & systemd template rendering.
	spec := serviceSpec{
		BinaryPath: "/usr/local/bin/runneld",
		TokenFile:  "/home/alice/.config/runneld/token",
		Addr:       ":7681",
		ReadOnly:   true,
		LogPath:    "/Users/alice/Library/Logs/runneld.log",
		WorkingDir: "/Users/alice",
	}
	plist := renderLaunchAgentPlist(spec)
	if !strings.Contains(plist, launchAgentLabel) || !strings.Contains(plist, "--token-file") || !strings.Contains(plist, "--read-only") {
		t.Fatalf("unexpected plist output:\n%s", plist)
	}
	if !strings.Contains(plist, "<key>WorkingDirectory</key>\n    <string>/Users/alice</string>") {
		t.Fatalf("expected WorkingDirectory in plist output:\n%s", plist)
	}
	unit := renderSystemdUnit(spec)
	if !strings.Contains(unit, "ExecStart=/usr/local/bin/runneld --addr :7681 --token-file /home/alice/.config/runneld/token --read-only") {
		t.Fatalf("unexpected systemd unit output:\n%s", unit)
	}
}
