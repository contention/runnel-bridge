package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	launchAgentLabel = "com.contention.runneld"
	systemdUnitName  = "runneld.service"
)

func runneldConfigDir() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "runneld"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "runneld"), nil
}

func defaultTokenPath() (string, error) {
	dir, err := runneldConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "token"), nil
}

func readPersistedToken() (string, string, error) {
	path, err := defaultTokenPath()
	if err != nil {
		return "", "", err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", path, err
	}
	return strings.TrimSpace(string(raw)), path, nil
}

func ensurePersistedToken(override string, rotate bool) (token string, path string, created bool, err error) {
	dir, err := runneldConfigDir()
	if err != nil {
		return "", "", false, err
	}
	path = filepath.Join(dir, "token")

	if !rotate && override == "" {
		if existing, readErr := os.ReadFile(path); readErr == nil {
			trimmed := strings.TrimSpace(string(existing))
			if trimmed != "" {
				warnIfInsecureTokenFile(path)
				return trimmed, path, false, nil
			}
		}
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", path, false, fmt.Errorf("create config dir %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o700)

	tok := ""
	if !rotate {
		tok = strings.TrimSpace(override)
	}
	if tok == "" {
		generated, genErr := generateToken()
		if genErr != nil {
			return "", path, false, genErr
		}
		tok = generated
	}

	// Atomic write with strict 0600 permissions so other local users cannot read the token.
	tmpFile, err := os.CreateTemp(dir, ".token-*")
	if err != nil {
		return "", path, false, err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return "", path, false, err
	}
	if _, err := tmpFile.WriteString(tok + "\n"); err != nil {
		_ = tmpFile.Close()
		return "", path, false, err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return "", path, false, err
	}
	if err := tmpFile.Close(); err != nil {
		return "", path, false, err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return "", path, false, err
	}
	cleanup = false
	return tok, path, true, nil
}

func buildPairingURI(host, token string) string {
	v := url.Values{}
	v.Set("host", strings.TrimSpace(host))
	v.Set("token", strings.TrimSpace(token))
	return "runnel://pair?" + v.Encode()
}

func parseListenPort(addr string) int {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 7681
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 7681
	}
	return p
}

func shortMagicDNSName(dnsName string) string {
	trimmed := strings.TrimSuffix(strings.TrimSpace(dnsName), ".")
	if trimmed == "" {
		return ""
	}
	if idx := strings.IndexByte(trimmed, '.'); idx > 0 {
		return trimmed[:idx]
	}
	return trimmed
}

func detectPairingHost(ctx context.Context, addr string) string {
	port := parseListenPort(addr)

	// 1. Prefer Tailscale MagicDNS short machine name (e.g. macmini:7681),
	//    falling back to Tailscale IPv4 if DNSName is unavailable.
	ts := NewTailscaleClient()
	status := ts.HostInfo(ctx)
	if status.Running {
		if short := shortMagicDNSName(status.DNSName); short != "" {
			return fmt.Sprintf("%s:%d", short, port)
		}
		for _, ip := range status.TailscaleIPs {
			if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
				return fmt.Sprintf("%s:%d", ip, port)
			}
		}
	}

	// 2. Fallback to primary non-loopback LAN IPv4 address.
	if ip := firstLANIPv4(); ip != "" {
		return fmt.Sprintf("%s:%d", ip, port)
	}

	// 3. Fallback to hostname.
	if host, err := os.Hostname(); err == nil && host != "" {
		return fmt.Sprintf("%s:%d", host, port)
	}
	return fmt.Sprintf("127.0.0.1:%d", port)
}

func firstLANIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
				continue
			}
			return v4.String()
		}
	}
	return ""
}

func printPairingBlock(host, token, tokenPath string, showQR bool) {
	uri := buildPairingURI(host, token)
	fmt.Println()
	fmt.Printf("  Host:        %s\n", host)
	fmt.Printf("  Token:       %s\n", token)
	if tokenPath != "" {
		fmt.Printf("  Token file:  %s\n", tokenPath)
	}
	fmt.Printf("  Pair URI:    %s\n", uri)

	if showQR {
		if qr, err := EncodeQR([]byte(uri)); err == nil {
			fmt.Println()
			fmt.Println("Scan this QR code in Runnel (Settings or Onboarding → Scan QR):")
			fmt.Println()
			fmt.Print(qr.RenderTerminal())
		}
	}
	fmt.Println()
}

func runInitCommand(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	addr := fs.String("addr", envOrDefault("RUNNELD_ADDR", ":7681"), "HTTP listen address")
	hostOverride := fs.String("host", "", "Override advertised host:port for pairing QR/URI")
	rotate := fs.Bool("rotate", false, "Generate a fresh token even if one already exists")
	noQR := fs.Bool("no-qr", false, "Do not print the terminal QR code")
	installSvc := fs.Bool("install-service", false, "Also install and start the background service")
	installHooks := fs.Bool("install-hooks", false, "Install native notification hooks for detected coding agents")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "error: unexpected argument %q\n", fs.Arg(0))
		return 2
	}

	token, tokenPath, created, err := ensurePersistedToken(os.Getenv("RUNNELD_TOKEN"), *rotate)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to save token: %v\n", err)
		return 1
	}

	if created {
		fmt.Printf("✓ Saved new token to %s (0600)\n", tokenPath)
	} else {
		fmt.Printf("✓ Using existing token at %s\n", tokenPath)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Prerequisite checks
	tmux := NewTmuxClient(os.Getenv("TMUX_SOCKET"))
	if ok, ver, _ := tmux.CheckAvailable(ctx); ok {
		fmt.Printf("✓ Found %s\n", ver)
	} else {
		fmt.Println("! Warning: tmux is not installed on this host.")
		if runtime.GOOS == "darwin" {
			fmt.Println("  Install with: brew install tmux")
		} else {
			fmt.Println("  Install with: sudo apt install -y tmux   (or dnf/pacman)")
		}
	}

	if _, err := exec.LookPath("git"); err == nil {
		fmt.Println("✓ Found git (Git sheet ready)")
	} else {
		fmt.Println("• Optional: git not found (install git to enable the in-app Git sheet)")
	}

	host := strings.TrimSpace(*hostOverride)
	if host == "" {
		host = detectPairingHost(ctx, *addr)
	}

	printPairingBlock(host, token, tokenPath, !*noQR)

	if home, homeErr := os.UserHomeDir(); homeErr == nil {
		hm := HookManager{
			HomeDir:    home,
			ExecPath:   resolveHookExecutable(nil, nil),
			Addr:       *addr,
			SocketName: os.Getenv("TMUX_SOCKET"),
		}
		hookStatus := hm.Status(false)
		var missingDetected []string
		for _, a := range hookStatus.Agents {
			if a.Detected && !a.Installed {
				missingDetected = append(missingDetected, a.Name)
			}
		}
		if len(missingDetected) > 0 {
			shouldInstall := *installHooks
			if !shouldInstall && isTerminalFile(os.Stdin) {
				prompt := fmt.Sprintf("Install native notification hooks for %s? [Y/n] ", strings.Join(missingDetected, " and "))
				shouldInstall = promptYesNoDefaultYes(os.Stdin, prompt)
			}
			if shouldInstall {
				if res, hookErr := hm.SetEnabled(true, nil, false); hookErr != nil {
					fmt.Fprintf(os.Stderr, "! Warning: failed to install native agent hooks: %v\n", hookErr)
				} else if res.Summary != "" {
					fmt.Println("✓ " + res.Summary)
				}
			}
		}
	}

	if *installSvc {
		return runServiceCommand([]string{"install", "--addr", *addr})
	}

	fmt.Println("Next steps:")
	if runtime.GOOS == "darwin" {
		fmt.Println("  • Start as background service:  runneld service install")
		fmt.Println("    (or if installed via Homebrew: brew services start runneld)")
	} else {
		fmt.Println("  • Start as systemd service:     runneld service install")
	}
	fmt.Println("  • Or run in the foreground:     runneld")
	fmt.Println("  • Manage native agent hooks:    runneld hooks status | install | uninstall")
	return 0
}

func runPairCommand(args []string) int {
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	addr := fs.String("addr", envOrDefault("RUNNELD_ADDR", ":7681"), "HTTP listen address")
	hostOverride := fs.String("host", "", "Override advertised host:port")
	noQR := fs.Bool("no-qr", false, "Print pairing URI without QR code")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "error: unexpected argument %q\n", fs.Arg(0))
		return 2
	}

	token := strings.TrimSpace(os.Getenv("RUNNELD_TOKEN"))
	tokenPath := ""
	if token == "" {
		var err error
		token, tokenPath, err = readPersistedToken()
		if err != nil || token == "" {
			fmt.Fprintln(os.Stderr, "No saved token found. Run `runneld init` first.")
			return 1
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	host := strings.TrimSpace(*hostOverride)
	if host == "" {
		host = detectPairingHost(ctx, *addr)
	}

	printPairingBlock(host, token, tokenPath, !*noQR)
	return 0
}

// --- Cross-platform background service management (launchd on macOS, systemd --user on Linux) ---

type serviceSpec struct {
	BinaryPath string
	TokenFile  string
	Addr       string
	Socket     string
	FSRoots    string
	ReadOnly   bool
	LogPath    string
	WorkingDir string
}

func (s serviceSpec) args() []string {
	args := []string{"--addr", s.Addr, "--token-file", s.TokenFile}
	if s.Socket != "" {
		args = append(args, "--socket", s.Socket)
	}
	if s.FSRoots != "" {
		args = append(args, "--fs-root", s.FSRoots)
	}
	if s.ReadOnly {
		args = append(args, "--read-only")
	}
	return args
}

func renderLaunchAgentPlist(spec serviceSpec) string {
	var argLines strings.Builder
	argLines.WriteString(fmt.Sprintf("        <string>%s</string>\n", xmlEscape(spec.BinaryPath)))
	for _, a := range spec.args() {
		argLines.WriteString(fmt.Sprintf("        <string>%s</string>\n", xmlEscape(a)))
	}

	workingDirBlock := ""
	if spec.WorkingDir != "" {
		workingDirBlock = fmt.Sprintf("    <key>WorkingDirectory</key>\n    <string>%s</string>\n", xmlEscape(spec.WorkingDir))
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>%s</string>
    <key>ProgramArguments</key>
    <array>
%s    </array>
%s    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
        <key>LANG</key>
        <string>en_US.UTF-8</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>%s</string>
    <key>StandardErrorPath</key>
    <string>%s</string>
</dict>
</plist>
`, launchAgentLabel, argLines.String(), workingDirBlock, xmlEscape(spec.LogPath), xmlEscape(spec.LogPath))
}

func renderSystemdUnit(spec serviceSpec) string {
	quoted := make([]string, 0, len(spec.args())+1)
	quoted = append(quoted, systemdQuote(spec.BinaryPath))
	for _, a := range spec.args() {
		quoted = append(quoted, systemdQuote(a))
	}
	execStart := strings.Join(quoted, " ")

	return fmt.Sprintf(`[Unit]
Description=runneld daemon for Runnel iOS
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=3
Environment=PATH=/usr/local/bin:/usr/bin:/bin

[Install]
WantedBy=default.target
`, execStart)
}

func validateServiceSpec(spec serviceSpec) error {
	fields := map[string]string{
		"binary path": spec.BinaryPath,
		"token file":  spec.TokenFile,
		"addr":        spec.Addr,
		"socket":      spec.Socket,
		"fs-root":     spec.FSRoots,
		"log path":    spec.LogPath,
		"working dir": spec.WorkingDir,
	}
	for name, val := range fields {
		if strings.ContainsAny(val, "\r\n\x00") {
			return fmt.Errorf("invalid %s: must not contain control characters", name)
		}
	}
	return nil
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}

func systemdQuote(s string) string {
	// Reject control chars defensively and escape '%' as '%%' so systemd does not
	// expand specifiers inside paths or flags.
	clean := strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(s)
	escaped := strings.ReplaceAll(clean, "%", "%%")
	if !strings.ContainsAny(escaped, " \t\"'\\") {
		return escaped
	}
	escaped = strings.ReplaceAll(escaped, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func runServiceCommand(args []string) int {
	if len(args) == 0 {
		printServiceUsage()
		return 2
	}

	action := args[0]
	rest := args[1:]

	switch action {
	case "install":
		return serviceInstall(rest)
	case "uninstall":
		return serviceUninstall()
	case "start":
		return serviceStart()
	case "stop":
		return serviceStop()
	case "status":
		return serviceStatus()
	default:
		printServiceUsage()
		return 2
	}
}

func printServiceUsage() {
	fmt.Println("Usage: runneld service <install|uninstall|start|stop|status> [flags]")
	fmt.Println()
	fmt.Println("Flags for install:")
	fmt.Println("  --addr <addr>        Listen address (default :7681)")
	fmt.Println("  --socket <name>      Optional tmux socket name (-L)")
	fmt.Println("  --fs-root <roots>    Optional comma-separated allowed roots")
	fmt.Println("  --read-only          Run runneld in read-only mode")
}

func serviceInstall(args []string) int {
	fs := flag.NewFlagSet("service install", flag.ContinueOnError)
	addr := fs.String("addr", envOrDefault("RUNNELD_ADDR", ":7681"), "HTTP listen address")
	socket := fs.String("socket", os.Getenv("TMUX_SOCKET"), "Optional tmux socket name")
	fsRoots := fs.String("fs-root", os.Getenv("RUNNELD_FS_ROOTS"), "Optional comma-separated allowed roots")
	readOnly := fs.Bool("read-only", false, "Run runneld in read-only mode")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "error: unexpected argument %q\n", fs.Arg(0))
		return 2
	}

	exePath, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: cannot resolve executable path: %v\n", err)
		return 1
	}
	if resolved, evalErr := filepath.EvalSymlinks(exePath); evalErr == nil {
		exePath = resolved
	}

	_, tokenPath, created, err := ensurePersistedToken(os.Getenv("RUNNELD_TOKEN"), false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to initialize token file: %v\n", err)
		return 1
	}
	if created {
		fmt.Printf("✓ Generated token at %s\n", tokenPath)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: cannot find home directory: %v\n", err)
		return 1
	}

	spec := serviceSpec{
		BinaryPath: exePath,
		TokenFile:  tokenPath,
		Addr:       *addr,
		Socket:     *socket,
		FSRoots:    *fsRoots,
		ReadOnly:   *readOnly,
		LogPath:    filepath.Join(home, "Library", "Logs", "runneld.log"),
		WorkingDir: home,
	}
	if err := validateServiceSpec(spec); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	switch runtime.GOOS {
	case "darwin":
		return installLaunchAgent(home, spec)
	case "linux":
		return installSystemdUserUnit(home, spec)
	default:
		fmt.Fprintf(os.Stderr, "error: automatic service installation is supported on macOS and Linux (got %s)\n", runtime.GOOS)
		return 1
	}
}

func launchAgentPlistPath(home string) string {
	return filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
}

func systemdUserUnitPath(home string) string {
	return filepath.Join(home, ".config", "systemd", "user", systemdUnitName)
}

const defaultServiceCmdTimeout = 15 * time.Second

func runServiceCmd(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultServiceCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = cleanSubprocessEnv()
	return cmd.CombinedOutput()
}

func installLaunchAgent(home string, spec serviceSpec) int {
	plistPath := launchAgentPlistPath(home)
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := os.MkdirAll(filepath.Dir(spec.LogPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	// Pre-create log file with 0600 permissions so logs are private to the owning user.
	if logFile, err := os.OpenFile(spec.LogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_ = logFile.Chmod(0o600)
		_ = logFile.Close()
	}

	content := renderLaunchAgentPlist(spec)
	if err := os.WriteFile(plistPath, []byte(content), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error: write plist: %v\n", err)
		return 1
	}

	domain := fmt.Sprintf("gui/%d", os.Getuid())
	// Bootout any previous copy (ignore errors if not loaded).
	_, _ = runServiceCmd("launchctl", "bootout", domain, plistPath)
	if out, err := runServiceCmd("launchctl", "bootstrap", domain, plistPath); err != nil {
		fmt.Fprintf(os.Stderr, "error: launchctl bootstrap failed: %v\n%s\n", err, strings.TrimSpace(string(out)))
		return 1
	}

	fmt.Printf("✓ Installed and started macOS LaunchAgent: %s\n", plistPath)
	fmt.Printf("  Logs: %s\n", spec.LogPath)
	fmt.Println("  Run `runneld pair` anytime to view your pairing QR code and token.")
	return 0
}

func installSystemdUserUnit(home string, spec serviceSpec) int {
	unitPath := systemdUserUnitPath(home)
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	content := renderSystemdUnit(spec)
	if err := os.WriteFile(unitPath, []byte(content), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error: write systemd unit: %v\n", err)
		return 1
	}

	if out, err := runServiceCmd("systemctl", "--user", "daemon-reload"); err != nil {
		fmt.Fprintf(os.Stderr, "error: systemctl --user daemon-reload failed: %v\n%s\n", err, strings.TrimSpace(string(out)))
		return 1
	}
	if out, err := runServiceCmd("systemctl", "--user", "enable", "--now", systemdUnitName); err != nil {
		fmt.Fprintf(os.Stderr, "error: systemctl --user enable --now failed: %v\n%s\n", err, strings.TrimSpace(string(out)))
		return 1
	}

	fmt.Printf("✓ Installed and started systemd user service: %s\n", unitPath)
	fmt.Println("  Logs: journalctl --user -u runneld -f")
	fmt.Println("  Tip:  Run `sudo loginctl enable-linger $USER` so runneld stays running after SSH logout/reboot.")
	return 0
}

func serviceUninstall() int {
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	switch runtime.GOOS {
	case "darwin":
		plistPath := launchAgentPlistPath(home)
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		_, _ = runServiceCmd("launchctl", "bootout", domain, plistPath)
		if err := os.Remove(plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "error: remove plist: %v\n", err)
			return 1
		}
		fmt.Println("✓ Stopped and removed macOS LaunchAgent.")
		return 0
	case "linux":
		unitPath := systemdUserUnitPath(home)
		_, _ = runServiceCmd("systemctl", "--user", "disable", "--now", systemdUnitName)
		if err := os.Remove(unitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "error: remove unit: %v\n", err)
			return 1
		}
		_, _ = runServiceCmd("systemctl", "--user", "daemon-reload")
		fmt.Println("✓ Stopped and removed systemd user service.")
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unsupported OS: %s\n", runtime.GOOS)
		return 1
	}
}

func serviceStart() int {
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	switch runtime.GOOS {
	case "darwin":
		plistPath := launchAgentPlistPath(home)
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		if out, err := runServiceCmd("launchctl", "bootstrap", domain, plistPath); err != nil {
			// If already bootstrapped, kickstart it.
			if out2, err2 := runServiceCmd("launchctl", "kickstart", "-k", domain+"/"+launchAgentLabel); err2 != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n%s\n%s\n", err2, string(out), string(out2))
				return 1
			}
		}
		fmt.Println("✓ Started runneld service.")
		return 0
	case "linux":
		if out, err := runServiceCmd("systemctl", "--user", "start", systemdUnitName); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n%s\n", err, strings.TrimSpace(string(out)))
			return 1
		}
		fmt.Println("✓ Started runneld service.")
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unsupported OS: %s\n", runtime.GOOS)
		return 1
	}
}

func serviceStop() int {
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	switch runtime.GOOS {
	case "darwin":
		plistPath := launchAgentPlistPath(home)
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		if out, err := runServiceCmd("launchctl", "bootout", domain, plistPath); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n%s\n", err, strings.TrimSpace(string(out)))
			return 1
		}
		fmt.Println("✓ Stopped runneld service.")
		return 0
	case "linux":
		if out, err := runServiceCmd("systemctl", "--user", "stop", systemdUnitName); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n%s\n", err, strings.TrimSpace(string(out)))
			return 1
		}
		fmt.Println("✓ Stopped runneld service.")
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unsupported OS: %s\n", runtime.GOOS)
		return 1
	}
}

func serviceStatus() int {
	switch runtime.GOOS {
	case "darwin":
		target := fmt.Sprintf("gui/%d/%s", os.Getuid(), launchAgentLabel)
		out, err := runServiceCmd("launchctl", "print", target)
		if err != nil {
			fmt.Println("runneld service is not running.")
			return 1
		}
		for _, line := range strings.Split(string(out), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "state =") || strings.HasPrefix(trimmed, "pid =") || strings.HasPrefix(trimmed, "path =") {
				fmt.Println(" ", trimmed)
			}
		}
		return 0
	case "linux":
		ctx, cancel := context.WithTimeout(context.Background(), defaultServiceCmdTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "systemctl", "--user", "status", "--no-pager", systemdUnitName)
		cmd.Env = cleanSubprocessEnv()
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return 1
		}
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unsupported OS: %s\n", runtime.GOOS)
		return 1
	}
}
