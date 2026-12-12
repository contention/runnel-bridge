package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const defaultTailscaleTimeout = 15 * time.Second

var validServePathRe = regexp.MustCompile(`^/[a-zA-Z0-9._~:@!$&'()*+,;=%/-]*$`)

// TailscaleRoute represents an active `tailscale serve` or `tailscale funnel` route.
type TailscaleRoute struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	HTTPSPort int    `json:"https_port"`
	Path      string `json:"path"`
	Target    string `json:"target"`
	Funnel    bool   `json:"funnel"`
	Scheme    string `json:"scheme"`
}

// ListeningPort describes a local TCP port currently listening on the host.
type ListeningPort struct {
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
	Address string `json:"address,omitempty"`
	PID     int    `json:"pid,omitempty"`
}

// TailscaleStatusResponse is returned by GET /tailscale/status.
type TailscaleStatusResponse struct {
	Installed      bool             `json:"installed"`
	Running        bool             `json:"running"`
	BackendState   string           `json:"backend_state,omitempty"`
	Version        string           `json:"version,omitempty"`
	Hostname       string           `json:"hostname,omitempty"`
	DNSName        string           `json:"dns_name,omitempty"`
	TailscaleIPs   []string         `json:"tailscale_ips,omitempty"`
	TailnetName    string           `json:"tailnet_name,omitempty"`
	AuthURL        string           `json:"auth_url,omitempty"`
	Routes         []TailscaleRoute `json:"routes"`
	ListeningPorts []ListeningPort  `json:"listening_ports"`
	ServeError     string           `json:"serve_error,omitempty"`
	Error          string           `json:"error,omitempty"`
	Hint           string           `json:"hint,omitempty"`
}

type tailscaleServeStartRequest struct {
	Port      int    `json:"port"`
	HTTPSPort int    `json:"https_port,omitempty"`
	Path      string `json:"path,omitempty"`
	Funnel    bool   `json:"funnel,omitempty"`
}

type tailscaleServeStopRequest struct {
	Reset     bool   `json:"reset,omitempty"`
	HTTPSPort int    `json:"https_port,omitempty"`
	Path      string `json:"path,omitempty"`
	Funnel    bool   `json:"funnel,omitempty"`
}

type tailscaleActionResponse struct {
	OK     bool                    `json:"ok"`
	Output string                  `json:"output,omitempty"`
	URL    string                  `json:"url,omitempty"`
	Status TailscaleStatusResponse `json:"status"`
}

// TailscaleClient wraps the local `tailscale` CLI with injectable command execution for unit tests.
type TailscaleClient struct {
	findBinary    func() (string, error)
	runCmd        func(ctx context.Context, bin string, args ...string) (string, string, error)
	listPorts     func(ctx context.Context) []ListeningPort
	excludePorts  map[int]bool
	disableFunnel bool
}

func NewTailscaleClient(excludePorts ...int) *TailscaleClient {
	excl := make(map[int]bool, len(excludePorts))
	for _, p := range excludePorts {
		if p > 0 {
			excl[p] = true
		}
	}
	return &TailscaleClient{
		findBinary:   findTailscaleBinary,
		runCmd:       runTailscaleCommand,
		listPorts:    detectListeningPorts,
		excludePorts: excl,
	}
}

func findTailscaleBinary() (string, error) {
	if p, err := exec.LookPath("tailscale"); err == nil {
		return p, nil
	}
	if runtime.GOOS == "darwin" {
		candidates := []string{
			"/opt/homebrew/bin/tailscale",
			"/usr/local/bin/tailscale",
			"/Applications/Tailscale.app/Contents/MacOS/Tailscale",
		}
		for _, c := range candidates {
			if info, err := os.Stat(c); err == nil && !info.IsDir() {
				return c, nil
			}
		}
	}
	return "", exec.ErrNotFound
}

func runTailscaleCommand(ctx context.Context, bin string, args ...string) (string, string, error) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultTailscaleTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = cleanSubprocessEnv()
	outBuf := newLimitedBuffer(256 * 1024)
	errBuf := newLimitedBuffer(64 * 1024)
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf
	err := cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

// Raw JSON schemas for `tailscale status --json` and `tailscale serve status --json`.
type rawTailscaleStatus struct {
	Version      string `json:"Version"`
	BackendState string `json:"BackendState"`
	AuthURL      string `json:"AuthURL"`
	Self         *struct {
		HostName     string   `json:"HostName"`
		DNSName      string   `json:"DNSName"`
		TailscaleIPs []string `json:"TailscaleIPs"`
		Online       bool     `json:"Online"`
	} `json:"Self"`
	CurrentTailnet *struct {
		Name           string `json:"Name"`
		MagicDNSSuffix string `json:"MagicDNSSuffix"`
	} `json:"CurrentTailnet"`
}

type rawServeStatus struct {
	TCP map[string]struct {
		HTTPS      bool   `json:"HTTPS"`
		HTTP       bool   `json:"HTTP"`
		TCPForward string `json:"TCPForward"`
	} `json:"TCP"`
	Web map[string]struct {
		Handlers map[string]struct {
			Proxy string `json:"Proxy"`
			Path  string `json:"Path"`
			Text  string `json:"Text"`
		} `json:"Handlers"`
	} `json:"Web"`
	AllowFunnel map[string]bool `json:"AllowFunnel"`
}

func (c *TailscaleClient) Status(ctx context.Context) TailscaleStatusResponse {
	return c.status(ctx, true, true)
}

// HostInfo queries only `tailscale status --json` (skipping port detection and
// `tailscale serve status`), avoiding unnecessary subprocesses during pairing host discovery.
func (c *TailscaleClient) HostInfo(ctx context.Context) TailscaleStatusResponse {
	return c.status(ctx, false, false)
}

func (c *TailscaleClient) status(ctx context.Context, includePorts, includeServe bool) TailscaleStatusResponse {
	resp := TailscaleStatusResponse{
		Routes:         []TailscaleRoute{},
		ListeningPorts: []ListeningPort{},
	}

	var (
		portsWg sync.WaitGroup
		ports   []ListeningPort
	)
	if includePorts {
		portsWg.Add(1)
		go func() {
			defer portsWg.Done()
			ports = c.filteredListeningPorts(ctx)
		}()
	}

	bin, err := c.findBinary()
	if err != nil {
		portsWg.Wait()
		if includePorts {
			resp.ListeningPorts = ports
		}
		resp.Installed = false
		resp.Error = "Tailscale CLI is not installed on this host."
		if runtime.GOOS == "darwin" {
			resp.Hint = "Install Tailscale from tailscale.com or run `brew install --cask tailscale`."
		} else {
			resp.Hint = "Install Tailscale on Linux: `curl -fsSL https://tailscale.com/install.sh | sh`"
		}
		return resp
	}
	resp.Installed = true

	stdout, stderr, err := c.runCmd(ctx, bin, "status", "--json")
	portsWg.Wait()
	if includePorts {
		resp.ListeningPorts = ports
	}
	if err != nil {
		msg, hint := classifyTailscaleError(stderr, err)
		resp.Error = msg
		resp.Hint = hint
		return resp
	}

	var raw rawTailscaleStatus
	if err := json.Unmarshal([]byte(stdout), &raw); err != nil {
		resp.Error = "Unable to parse Tailscale status output."
		return resp
	}

	resp.Version = strings.TrimSpace(raw.Version)
	resp.BackendState = strings.TrimSpace(raw.BackendState)
	resp.Running = resp.BackendState == "Running"
	resp.AuthURL = strings.TrimSpace(raw.AuthURL)

	if raw.Self != nil {
		resp.Hostname = strings.TrimSpace(raw.Self.HostName)
		resp.DNSName = strings.TrimSuffix(strings.TrimSpace(raw.Self.DNSName), ".")
		resp.TailscaleIPs = raw.Self.TailscaleIPs
	}
	if raw.CurrentTailnet != nil {
		resp.TailnetName = strings.TrimSpace(raw.CurrentTailnet.Name)
	}

	switch resp.BackendState {
	case "NeedsLogin":
		resp.Error = "Tailscale requires authentication on this host."
		resp.Hint = "Run `tailscale up` on your host or open the login URL to authenticate."
		return resp
	case "Stopped":
		resp.Error = "Tailscale is stopped on this host."
		resp.Hint = "Run `tailscale up` on your host to reconnect to your tailnet."
		return resp
	}

	if includeServe && resp.Running {
		serveOut, serveErrStr, serveErr := c.runCmd(ctx, bin, "serve", "status", "--json")
		if serveErr != nil {
			msg, hint := classifyTailscaleError(serveErrStr, serveErr)
			resp.ServeError = msg
			if resp.Hint == "" {
				resp.Hint = hint
			}
		} else {
			routes, parseErr := parseTailscaleServeJSON(serveOut, resp.DNSName)
			if parseErr != nil {
				resp.ServeError = "Unable to parse active Tailscale Serve routes."
			} else {
				resp.Routes = routes
			}
		}
	}

	return resp
}

func (c *TailscaleClient) StartServe(ctx context.Context, req tailscaleServeStartRequest) (string, error) {
	if req.Port < 1 || req.Port > 65535 {
		return "", errors.New("port must be between 1 and 65535")
	}
	if c.excludePorts[req.Port] {
		return "", errors.New("cannot expose the bridge's own listen port via Tailscale Serve or Funnel")
	}
	if req.Funnel && c.disableFunnel {
		return "", errors.New("Tailscale Funnel is disabled by server configuration")
	}
	httpsPort := req.HTTPSPort
	if httpsPort == 0 {
		httpsPort = 443
	}
	if httpsPort < 1 || httpsPort > 65535 {
		return "", errors.New("https_port must be between 1 and 65535")
	}
	if req.Funnel && httpsPort != 443 && httpsPort != 8443 && httpsPort != 10000 {
		return "", errors.New("Tailscale Funnel only supports HTTPS ports 443, 8443, or 10000")
	}

	cleanPath, err := normalizeServePath(req.Path)
	if err != nil {
		return "", err
	}

	bin, err := c.findBinary()
	if err != nil {
		return "", errors.New("tailscale CLI is not installed on this host")
	}

	subcmd := "serve"
	if req.Funnel {
		subcmd = "funnel"
	}

	args := []string{subcmd, "--bg", fmt.Sprintf("--https=%d", httpsPort)}
	if cleanPath != "/" {
		args = append(args, "--set-path="+cleanPath)
	}
	args = append(args, fmt.Sprintf("http://127.0.0.1:%d", req.Port))

	stdout, stderr, runErr := c.runCmd(ctx, bin, args...)
	combined := strings.TrimSpace(strings.Join(nonEmptyStrings(stdout, stderr), "\n"))
	if runErr != nil {
		msg, hint := classifyTailscaleError(stderr+"\n"+stdout, runErr)
		if hint != "" {
			return combined, fmt.Errorf("%s %s", msg, hint)
		}
		return combined, errors.New(msg)
	}

	return combined, nil
}

func (c *TailscaleClient) StopServe(ctx context.Context, req tailscaleServeStopRequest) (string, error) {
	bin, err := c.findBinary()
	if err != nil {
		return "", errors.New("tailscale CLI is not installed on this host")
	}

	if req.Reset {
		stdout, stderr, runErr := c.runCmd(ctx, bin, "serve", "reset")
		combined := strings.TrimSpace(strings.Join(nonEmptyStrings(stdout, stderr), "\n"))
		if runErr != nil {
			msg, hint := classifyTailscaleError(stderr+"\n"+stdout, runErr)
			if hint != "" {
				return combined, fmt.Errorf("%s %s", msg, hint)
			}
			return combined, errors.New(msg)
		}
		return combined, nil
	}

	httpsPort := req.HTTPSPort
	if httpsPort == 0 {
		httpsPort = 443
	}
	if httpsPort < 1 || httpsPort > 65535 {
		return "", errors.New("https_port must be between 1 and 65535")
	}

	cleanPath, err := normalizeServePath(req.Path)
	if err != nil {
		return "", err
	}

	subcmd := "serve"
	if req.Funnel {
		subcmd = "funnel"
	}
	args := []string{subcmd, fmt.Sprintf("--https=%d", httpsPort)}
	if cleanPath != "/" {
		args = append(args, "--set-path="+cleanPath)
	}
	args = append(args, "off")

	stdout, stderr, runErr := c.runCmd(ctx, bin, args...)
	combined := strings.TrimSpace(strings.Join(nonEmptyStrings(stdout, stderr), "\n"))
	if runErr != nil {
		msg, hint := classifyTailscaleError(stderr+"\n"+stdout, runErr)
		if hint != "" {
			return combined, fmt.Errorf("%s %s", msg, hint)
		}
		return combined, errors.New(msg)
	}
	return combined, nil
}

func (c *TailscaleClient) filteredListeningPorts(ctx context.Context) []ListeningPort {
	if c.listPorts == nil {
		return []ListeningPort{}
	}
	raw := c.listPorts(ctx)
	out := make([]ListeningPort, 0, len(raw))
	for _, p := range raw {
		if c.excludePorts[p.Port] {
			continue
		}
		out = append(out, p)
	}
	return out
}

func normalizeServePath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "/" {
		return "/", nil
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	if strings.Contains(trimmed, "..") || !validServePathRe.MatchString(trimmed) {
		return "", errors.New("path must be a valid URL path starting with '/'")
	}
	return trimmed, nil
}

func parseTailscaleServeJSON(rawJSON, fallbackDNS string) ([]TailscaleRoute, error) {
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return []TailscaleRoute{}, nil
	}

	var parsed rawServeStatus
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return nil, err
	}

	routes := make([]TailscaleRoute, 0)
	for hostPort, webCfg := range parsed.Web {
		host, portNum := splitHostPortDefault(hostPort, fallbackDNS, 443)
		isFunnel := parsed.AllowFunnel[hostPort]
		scheme := "https"
		if tcpCfg, ok := parsed.TCP[strconv.Itoa(portNum)]; ok && tcpCfg.HTTP && !tcpCfg.HTTPS {
			scheme = "http"
		}

		for mountPath, handler := range webCfg.Handlers {
			p := mountPath
			if p == "" {
				p = "/"
			}
			target := strings.TrimSpace(handler.Proxy)
			if target == "" && handler.Path != "" {
				target = "file://" + handler.Path
			}
			if target == "" && handler.Text != "" {
				target = "text"
			}
			urlStr := formatRouteURL(scheme, host, portNum, p)
			routes = append(routes, TailscaleRoute{
				ID:        fmt.Sprintf("%s:%d:%s", scheme, portNum, p),
				URL:       urlStr,
				HTTPSPort: portNum,
				Path:      p,
				Target:    target,
				Funnel:    isFunnel,
				Scheme:    scheme,
			})
		}
	}

	// Include pure TCP forwards if any exist without a Web entry.
	for portStr, tcpCfg := range parsed.TCP {
		if tcpCfg.TCPForward == "" {
			continue
		}
		portNum, err := strconv.Atoi(portStr)
		if err != nil {
			continue
		}
		host := fallbackDNS
		hostPort := fmt.Sprintf("%s:%d", host, portNum)
		routes = append(routes, TailscaleRoute{
			ID:        fmt.Sprintf("tcp:%d", portNum),
			URL:       fmt.Sprintf("tcp://%s:%d", host, portNum),
			HTTPSPort: portNum,
			Path:      "/",
			Target:    tcpCfg.TCPForward,
			Funnel:    parsed.AllowFunnel[hostPort],
			Scheme:    "tcp",
		})
	}

	sort.Slice(routes, func(i, j int) bool {
		if routes[i].HTTPSPort != routes[j].HTTPSPort {
			return routes[i].HTTPSPort < routes[j].HTTPSPort
		}
		return routes[i].Path < routes[j].Path
	})

	return routes, nil
}

func splitHostPortDefault(hostPort, fallbackHost string, defaultPort int) (string, int) {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		h := strings.TrimSuffix(strings.TrimSpace(hostPort), ".")
		if h == "" {
			h = fallbackHost
		}
		return h, defaultPort
	}
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		host = fallbackHost
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		port = defaultPort
	}
	return host, port
}

func formatRouteURL(scheme, host string, port int, path string) string {
	if host == "" {
		return ""
	}
	portSuffix := ""
	if (scheme == "https" && port != 443) || (scheme == "http" && port != 80) {
		portSuffix = fmt.Sprintf(":%d", port)
	}
	if path == "" || path == "/" {
		return fmt.Sprintf("%s://%s%s", scheme, host, portSuffix)
	}
	return fmt.Sprintf("%s://%s%s%s", scheme, host, portSuffix, path)
}

func buildServedURL(dnsName string, httpsPort int, path string) string {
	if dnsName == "" {
		return ""
	}
	return formatRouteURL("https", dnsName, httpsPort, path)
}

func classifyTailscaleError(stderr string, err error) (msg, hint string) {
	raw := strings.TrimSpace(stderr)
	lower := strings.ToLower(raw)

	switch {
	case strings.Contains(lower, "failed to connect to local tailscaled") ||
		strings.Contains(lower, "tailscaled") && strings.Contains(lower, "connect") ||
		strings.Contains(lower, "is tailscale running"):
		if runtime.GOOS == "darwin" {
			return "Tailscale daemon is not running.", "Open the Tailscale app on your Mac and sign in."
		}
		return "Tailscale daemon is not running.", "Start tailscaled (`sudo systemctl enable --now tailscaled`) and run `sudo tailscale up`."
	case strings.Contains(lower, "access denied") ||
		strings.Contains(lower, "permission denied") ||
		strings.Contains(lower, "operator"):
		return "Tailscale CLI lacks operator permissions for this user.", "Run `sudo tailscale set --operator=$USER` on your host."
	case strings.Contains(lower, "serve is not enabled") ||
		strings.Contains(lower, "https") && (strings.Contains(lower, "not enabled") || strings.Contains(lower, "enable")):
		return "HTTPS / Tailscale Serve is not enabled on your tailnet.", "Enable MagicDNS and HTTPS Certificates in the Tailscale admin console (DNS tab)."
	case strings.Contains(lower, "funnel") && (strings.Contains(lower, "not enabled") || strings.Contains(lower, "not available") || strings.Contains(lower, "node attribute")):
		return "Tailscale Funnel is not enabled for this node.", "Enable Funnel in your Tailscale admin console ACLs and DNS settings."
	case strings.Contains(lower, "logged out") || strings.Contains(lower, "needs login") || strings.Contains(lower, "not logged in"):
		return "Tailscale is not logged in on this host.", "Run `tailscale up` on your host to authenticate."
	}

	if raw != "" {
		// Return first meaningful line so UI stays crisp.
		for _, line := range strings.Split(raw, "\n") {
			if t := strings.TrimSpace(line); t != "" {
				return t, ""
			}
		}
	}
	if err != nil {
		return err.Error(), ""
	}
	return "Tailscale command failed.", ""
}

func nonEmptyStrings(vals ...string) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// --- HTTP Handlers ---

func (s *Server) handleTailscaleStatus(w http.ResponseWriter, r *http.Request) {
	status := s.tailscale.Status(r.Context())
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleTailscaleServeStart(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[tailscaleServeStartRequest](w, r, 4096, false)
	if !ok {
		return
	}

	out, err := s.tailscale.StartServe(r.Context(), req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	status := s.tailscale.Status(r.Context())
	httpsPort := req.HTTPSPort
	if httpsPort == 0 {
		httpsPort = 443
	}
	cleanPath, _ := normalizeServePath(req.Path)
	servedURL := buildServedURL(status.DNSName, httpsPort, cleanPath)

	writeJSON(w, http.StatusOK, tailscaleActionResponse{
		OK:     true,
		Output: out,
		URL:    servedURL,
		Status: status,
	})
}

func (s *Server) handleTailscaleServeStop(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[tailscaleServeStopRequest](w, r, 4096, true)
	if !ok {
		return
	}

	out, err := s.tailscale.StopServe(r.Context(), req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	status := s.tailscale.Status(r.Context())
	writeJSON(w, http.StatusOK, tailscaleActionResponse{
		OK:     true,
		Output: out,
		Status: status,
	})
}

// --- Listening local dev port detection (macOS + Linux) ---

func detectListeningPorts(ctx context.Context) []ListeningPort {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	switch runtime.GOOS {
	case "darwin":
		if bin, err := exec.LookPath("lsof"); err == nil {
			cmd := exec.CommandContext(ctx, bin, "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn")
			cmd.Env = cleanSubprocessEnv()
			outBuf := newLimitedBuffer(128 * 1024)
			cmd.Stdout = outBuf
			if cmd.Run() == nil || outBuf.buf.Len() > 0 {
				return parseLsofListeningPorts(outBuf.String())
			}
		}
	case "linux":
		if bin, err := exec.LookPath("ss"); err == nil {
			cmd := exec.CommandContext(ctx, bin, "-tlnpH")
			cmd.Env = cleanSubprocessEnv()
			outBuf := newLimitedBuffer(128 * 1024)
			cmd.Stdout = outBuf
			if cmd.Run() == nil && outBuf.buf.Len() > 0 {
				return parseSSListeningPorts(outBuf.String())
			}
		}
		// Fallback to /proc/net/tcp + /proc/net/tcp6 (requires no external tools).
		var combined []ListeningPort
		if raw, err := os.ReadFile("/proc/net/tcp"); err == nil {
			combined = append(combined, parseProcNetTCP(string(raw))...)
		}
		if raw6, err := os.ReadFile("/proc/net/tcp6"); err == nil {
			combined = append(combined, parseProcNetTCP(string(raw6))...)
		}
		return dedupeAndSortPorts(combined)
	}
	return []ListeningPort{}
}

// parseLsofListeningPorts parses `lsof -nP -iTCP -sTCP:LISTEN -F pcn` output.
func parseLsofListeningPorts(output string) []ListeningPort {
	var results []ListeningPort
	var curPID int
	var curCmd string

	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := scanner.Text()
		if len(line) < 2 {
			continue
		}
		tag := line[0]
		val := line[1:]
		switch tag {
		case 'p':
			curPID, _ = strconv.Atoi(val)
		case 'c':
			curCmd = val
		case 'n':
			addr, port := extractAddressPort(val)
			if port > 0 {
				results = append(results, ListeningPort{
					Port:    port,
					Process: curCmd,
					Address: addr,
					PID:     curPID,
				})
			}
		}
	}
	return dedupeAndSortPorts(results)
}

var ssProcessRe = regexp.MustCompile(`users:\(\("([^"]+)",pid=(\d+)`)

// parseSSListeningPorts parses `ss -tlnpH` output on Linux.
func parseSSListeningPorts(output string) []ListeningPort {
	var results []ListeningPort
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		// LISTEN 0 4096 127.0.0.1:3000 0.0.0.0:* users:(("node",pid=1234,fd=21))
		localAddr := fields[3]
		addr, port := extractAddressPort(localAddr)
		if port <= 0 {
			continue
		}
		var proc string
		var pid int
		if len(fields) >= 6 {
			rest := strings.Join(fields[5:], " ")
			if m := ssProcessRe.FindStringSubmatch(rest); len(m) == 3 {
				proc = m[1]
				pid, _ = strconv.Atoi(m[2])
			}
		}
		results = append(results, ListeningPort{
			Port:    port,
			Process: proc,
			Address: addr,
			PID:     pid,
		})
	}
	return dedupeAndSortPorts(results)
}

// parseProcNetTCP parses Linux /proc/net/tcp or /proc/net/tcp6 listening sockets (state 0A).
func parseProcNetTCP(output string) []ListeningPort {
	var results []ListeningPort
	scanner := bufio.NewScanner(strings.NewReader(output))
	first := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if first {
			first = false
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		// State 0A == TCP_LISTEN
		if !strings.EqualFold(fields[3], "0A") {
			continue
		}
		parts := strings.Split(fields[1], ":")
		if len(parts) != 2 {
			continue
		}
		portVal, err := strconv.ParseInt(parts[1], 16, 32)
		if err != nil || portVal <= 0 || portVal > 65535 {
			continue
		}
		results = append(results, ListeningPort{
			Port: int(portVal),
		})
	}
	return dedupeAndSortPorts(results)
}

func extractAddressPort(raw string) (string, int) {
	// Handle formats like "127.0.0.1:3000", "[::1]:3000", "*:8080", "127.0.0.1:3000 (LISTEN)"
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return "", 0
	}
	clean := fields[0]
	idx := strings.LastIndex(clean, ":")
	if idx < 0 || idx == len(clean)-1 {
		return "", 0
	}
	port, err := strconv.Atoi(clean[idx+1:])
	if err != nil || port < 1 || port > 65535 {
		return "", 0
	}
	addr := strings.Trim(clean[:idx], "[]")
	return addr, port
}

func dedupeAndSortPorts(in []ListeningPort) []ListeningPort {
	byPort := make(map[int]ListeningPort, len(in))
	for _, item := range in {
		if item.Port < 1 || item.Port > 65535 {
			continue
		}
		existing, ok := byPort[item.Port]
		if !ok || (existing.Process == "" && item.Process != "") {
			byPort[item.Port] = item
		}
	}
	out := make([]ListeningPort, 0, len(byPort))
	for _, v := range byPort {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Port < out[j].Port
	})
	if len(out) > 30 {
		out = out[:30]
	}
	return out
}
