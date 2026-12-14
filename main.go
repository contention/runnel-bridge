package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"
)

var (
	buildVersion = "dev"
	buildCommit  = "none"
	buildDate    = "unknown"
)

func main() {
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		switch os.Args[1] {
		case "init":
			os.Exit(runInitCommand(os.Args[2:]))
		case "pair":
			os.Exit(runPairCommand(os.Args[2:]))
		case "service":
			os.Exit(runServiceCommand(os.Args[2:]))
		case "notify":
			os.Exit(runNotifyCommand(os.Args[2:]))
		case "hooks":
			os.Exit(runHooksCommand(os.Args[2:]))
		case "version":
			fmt.Printf("runneld %s (%s, %s/%s, built %s)\n", buildVersion, buildCommit, runtime.GOOS, runtime.GOARCH, buildDate)
			return
		case "serve":
			runServer(os.Args[2:])
			return
		case "help":
			printRootUsage()
			return
		}
	}

	runServer(os.Args[1:])
}

func printRootUsage() {
	fmt.Println("runneld — companion daemon for Runnel iOS")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  runneld [flags]                   Start runneld")
	fmt.Println("  runneld init [flags]              Generate/save token and display pairing QR code")
	fmt.Println("  runneld pair [flags]              Show saved pairing URI and QR code")
	fmt.Println("  runneld service <action> [flags]  Manage background service (install|uninstall|start|stop|status)")
	fmt.Println("  runneld notify [flags]            Send an agent or tmux bell notification to runneld")
	fmt.Println("  runneld hooks <action> [flags]    Manage native agent hooks (status|install|uninstall)")
	fmt.Println("  runneld version                   Print version information")
}

func runServer(args []string) {
	fs := flag.NewFlagSet("runneld", flag.ExitOnError)
	fs.Usage = func() {
		printRootUsage()
		fmt.Println()
		fmt.Println("Server flags:")
		fs.PrintDefaults()
	}

	defaultAddr := envOrDefault("RUNNELD_ADDR", ":7681")
	defaultToken := os.Getenv("RUNNELD_TOKEN")
	// Scrub RUNNELD_TOKEN from the process environment immediately so spawned
	// tmux sessions, shells, git hooks, and tailscale subprocesses never inherit it.
	_ = os.Unsetenv("RUNNELD_TOKEN")
	defaultSocket := os.Getenv("TMUX_SOCKET")
	defaultFSRoots := os.Getenv("RUNNELD_FS_ROOTS")

	addr := fs.String("addr", defaultAddr, "HTTP listen address (e.g. :7681 or 127.0.0.1:7681)")
	token := fs.String("token", "", "Bearer auth token (deprecated: prefer RUNNELD_TOKEN or --token-file)")
	tokenFile := fs.String("token-file", "", "Path to a file containing the bearer auth token")
	socket := fs.String("socket", defaultSocket, "Optional tmux socket name (-L)")
	tlsCert := fs.String("tls-cert", "", "Path to TLS certificate file (enables HTTPS/WSS when paired with --tls-key)")
	tlsKey := fs.String("tls-key", "", "Path to TLS private key file")
	fsRoots := fs.String("fs-root", defaultFSRoots, "Optional comma-separated root directories allowed for /fs, /git, and session dirs")
	readOnly := fs.Bool("read-only", false, "Disable file writes, mutating git/tailscale/session endpoints, and terminal input")
	allowQueryToken := fs.Bool("allow-query-token", false, "Allow legacy ?token= query parameter authentication")
	trustProxy := fs.Bool("trust-proxy", false, "Trust X-Forwarded-For / X-Real-IP headers from loopback reverse proxies for rate limiting")
	disableFunnel := fs.Bool("disable-funnel", false, "Disallow exposing local ports publicly via Tailscale Funnel")
	disableBellHook := fs.Bool("disable-bell-hook", false, "Disable automatic in-memory tmux alert-bell hook registration")
	tailscaleOnly := fs.Bool("tailscale-only", envBool("RUNNELD_TAILSCALE_ONLY"), "Bind exclusively to this host's Tailscale IPv4 address instead of all interfaces")
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "error: unexpected argument %q\n\n", fs.Arg(0))
		fs.Usage()
		os.Exit(2)
	}

	if (*tlsCert == "") != (*tlsKey == "") {
		slog.Error("both --tls-cert and --tls-key must be provided together")
		os.Exit(1)
	}

	authToken := strings.TrimSpace(defaultToken)
	if *tokenFile != "" {
		warnIfInsecureTokenFile(*tokenFile)
		raw, err := os.ReadFile(*tokenFile)
		if err != nil {
			slog.Error("failed to read --token-file", "path", *tokenFile, "err", err)
			os.Exit(1)
		}
		authToken = strings.TrimSpace(string(raw))
	}
	if *token != "" {
		slog.Warn("--token CLI flag exposes the secret in process listings; prefer RUNNELD_TOKEN or --token-file")
		authToken = strings.TrimSpace(*token)
	}
	if authToken == "" {
		if saved, path, err := readPersistedToken(); err == nil && saved != "" {
			warnIfInsecureTokenFile(path)
			authToken = saved
			slog.Info("loaded persisted token", "path", path)
		}
	}
	if authToken == "" {
		generated, err := generateToken()
		if err != nil {
			slog.Error("failed to generate auth token", "err", err)
			os.Exit(1)
		}
		authToken = generated
		if isTerminalFile(os.Stderr) {
			slog.Info("No RUNNELD_TOKEN or saved token found; generated ephemeral token (run `runneld init` to persist)", "token", authToken)
		} else {
			slog.Warn("No RUNNELD_TOKEN or saved token found; generated ephemeral token (omitted from non-TTY logs — run `runneld init` to persist a token)")
		}
	} else if len(authToken) < 24 {
		slog.Warn("RUNNELD_TOKEN is shorter than 24 characters; consider using a stronger secret")
	}

	listenAddr := *addr
	if *tailscaleOnly {
		tsCtx, tsCancel := context.WithTimeout(context.Background(), 5*time.Second)
		resolvedAddr, err := resolveTailscaleBindAddr(tsCtx, listenAddr, NewTailscaleClient())
		tsCancel()
		if err != nil {
			slog.Error("failed to resolve Tailscale bind address for --tailscale-only", "err", err)
			os.Exit(1)
		}
		listenAddr = resolvedAddr
	}

	useTLS := *tlsCert != "" && *tlsKey != ""
	if !useTLS && !isLoopbackAddr(listenAddr) && !isTailscaleBindAddr(listenAddr) {
		slog.Warn("listening on non-loopback address without TLS; ensure traffic is protected by Tailscale or a trusted VPN", "addr", listenAddr)
	}

	var allowedRoots []string
	for _, r := range strings.Split(*fsRoots, ",") {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			allowedRoots = append(allowedRoots, trimmed)
		}
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()

	tmux := NewTmuxClient(*socket)
	if ok, ver, _ := tmux.CheckAvailable(rootCtx); ok {
		slog.Info("detected tmux", "version", ver)
	} else {
		slog.Warn("tmux binary not found in PATH; install tmux before creating sessions")
	}

	srv := NewServer(tmux, authToken, ServerConfig{
		FSRoots:             allowedRoots,
		ReadOnly:            *readOnly,
		AllowQueryToken:     *allowQueryToken,
		TrustProxy:          *trustProxy,
		DisableFunnel:       *disableFunnel,
		DisableAutoBellHook: *disableBellHook,
		ListenPort:          parseListenPort(listenAddr),
		ListenAddr:          listenAddr,
		TokenFile:           *tokenFile,
		ExecPath:            resolveHookExecutable(nil, nil),
	})
	srv.ensureTmuxBellHookAsync()

	httpServer := &http.Server{
		Addr:              listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		BaseContext: func(net.Listener) context.Context {
			return rootCtx
		},
	}

	errCh := make(chan error, 1)
	go func() {
		slog.Info("runneld listening", "version", buildVersion, "addr", listenAddr, "tls", useTLS, "read_only", *readOnly, "tailscale_only", *tailscaleOnly)
		var err error
		if useTLS {
			err = httpServer.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			err = httpServer.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(stop)

	select {
	case err := <-errCh:
		slog.Error("server error", "err", err)
		rootCancel()
		os.Exit(1)
	case <-stop:
	}

	slog.Info("shutting down runneld...")
	// Cancel rootCtx first so active hijacked WebSockets unwind, kill child PTYs,
	// and restore tmux session status options before process exit.
	rootCancel()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if !*disableBellHook {
		tmux.RemoveBellHook(shutdownCtx)
	}
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		slog.Warn("http server shutdown error", "err", err)
	}
	srv.WaitActiveConnections(shutdownCtx)
}

func warnIfInsecureTokenFile(path string) {
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if info.Mode().Perm()&0o077 != 0 {
		slog.Warn("token file has overly permissive permissions; run `chmod 600` to protect it", "path", path, "mode", fmt.Sprintf("%04o", info.Mode().Perm()))
	}
}

func isTerminalFile(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envBool(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
}

func resolveTailscaleBindAddr(ctx context.Context, listenAddr string, ts *TailscaleClient) (string, error) {
	port := parseListenPort(listenAddr)
	info := ts.HostInfo(ctx)
	if !info.Running {
		if info.Error != "" {
			return "", errors.New(info.Error)
		}
		return "", errors.New("tailscale is not running on this host")
	}
	for _, rawIP := range info.TailscaleIPs {
		ip := net.ParseIP(strings.TrimSpace(rawIP))
		if v4 := ip.To4(); v4 != nil {
			return net.JoinHostPort(v4.String(), fmt.Sprintf("%d", port)), nil
		}
	}
	for _, rawIP := range info.TailscaleIPs {
		if ip := net.ParseIP(strings.TrimSpace(rawIP)); ip != nil {
			return net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)), nil
		}
	}
	return "", errors.New("tailscale did not report an IP address for this host")
}

func isTailscaleBindAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		// Tailscale CGNAT 100.64.0.0/10
		return v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
	}
	// Tailscale IPv6 ULA fd7a:115c:a1e0::/48
	return len(ip) == net.IPv6len && ip[0] == 0xfd && ip[1] == 0x7a && ip[2] == 0x11 && ip[3] == 0x5c && ip[4] == 0xa1 && ip[5] == 0xe0
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
