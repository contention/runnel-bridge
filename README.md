# Runnel Bridge (`runnel-bridge`)

Lightweight Go companion bridge for macOS and Linux (`amd64` / `arm64`) that connects your Mac or Linux server's live `tmux` coding & agent sessions, files, Git repositories, and Tailscale Serve controls to the **Runnel** iOS app over HTTP + WebSocket.

## Installation

### macOS (Homebrew)

```bash
brew install tmux
brew install contention/tap/runnel-bridge
runnel-bridge init
brew services start runnel-bridge
```

### Linux & macOS (Install Script)

```bash
curl -fsSL https://raw.githubusercontent.com/contention/runnel-bridge/main/scripts/install.sh | sh
runnel-bridge init
runnel-bridge service install
```

On headless Linux servers, enable lingering so your `systemd --user` service survives SSH logouts and reboots:

```bash
sudo loginctl enable-linger "$USER"
```

### Building from source

```bash
go build -o runnel-bridge .
./runnel-bridge init
./runnel-bridge --addr :7681
```

## Subcommands

| Command | Description |
| :--- | :--- |
| `runnel-bridge [flags]` | Start Runnel Bridge (automatically loads `~/.config/runnel-bridge/token` if no token flag/env is passed). |
| `runnel-bridge init [--rotate] [--host HOST]` | Generate/persist bearer token (`0600`), check `tmux`/`git`, and print a `runnel://pair?...` URI + terminal QR code. |
| `runnel-bridge pair [--host HOST] [--no-qr]` | Print current pairing URI, token, and terminal QR code. |
| `runnel-bridge service <install\|uninstall\|start\|stop\|status>` | Install or control the background service (`launchd` LaunchAgent on macOS, `systemd --user` on Linux). |
| `runnel-bridge version` | Print version, commit, and OS/architecture. |

### Server Flags & Environment Variables

| Flag | Env Var | Default | Description |
| :--- | :--- | :--- | :--- |
| `--addr` | `BRIDGE_ADDR` | `:7681` | Listen address (e.g. `127.0.0.1:7681` or `:7681`). |
| `--token-file` | `BRIDGE_TOKEN` | `~/.config/runnel-bridge/token` or ephemeral | Read bearer token from a file, env var, or persisted config file. |
| `--socket` | `TMUX_SOCKET` | default server | Optional `tmux -L <socket>` server name. |
| `--tls-cert`, `--tls-key` | — | off | Enable native HTTPS/WSS when both paths are supplied. |
| `--fs-root` | `BRIDGE_FS_ROOTS` | unrestricted | Optional comma-separated root directories allowed for `/fs/*`, `/git/*`, and session directories. |
| `--read-only` | — | `false` | Disable `PUT /fs/file`, mutating `/git/*`, `/tailscale/serve/*`, session mutations, and interactive PTY writes (`tmux attach -r`). |
| `--allow-query-token` | — | `false` | Opt-in legacy `?token=` query parameter auth (disabled by default; prefer `Authorization: Bearer`). |
| `--trust-proxy` | — | `false` | Trust `X-Forwarded-For` / `X-Real-IP` headers from loopback reverse proxies for per-client rate limiting. |
| `--disable-funnel` | — | `false` | Disallow exposing local ports publicly via Tailscale Funnel (`funnel: true`). |

## API

All routes except `GET /health` require `Authorization: Bearer <token>` (failed attempts are rate-limited per IP).

### Health & Sessions
- `GET /health` — liveness & host capability probe (`{"status":"ok","os":"linux","arch":"arm64","tmux_available":true,"tmux_version":"tmux 3.4"}`)
- `GET /sessions` — list tmux sessions
- `POST /sessions` — create session (`{"name":"dev","dir":"/optional/path"}`)
- `PATCH /sessions/{name}` — rename session and/or update `@default_dir`
- `DELETE /sessions/{name}` — kill session
- `GET /sessions/{name}/windows` — list windows in a session
- `GET /sessions/{name}/cwd` — get session default directory or active pane working directory

### Terminal Attach (WebSocket)
- `WS /sessions/{name}/attach?cols=80&rows=24` — attach PTY to `tmux`:
  - **Binary frames:** raw terminal I/O (UTF-8 / ANSI bytes)
  - **Text frames (client → bridge):** `resize`, `scroll`, `get_scrollback`, `select_window`, `new_window`, `close_window`, `rename_window`, `rename_session`, `set_session_dir`, `ping`
  - **Text frames (bridge → client):** `windows`, `session_renamed`, `session_dir`, `scrollback`, `pong`, `error`

### Filesystem
- `GET /fs/dirs?path=...&hidden=1` — list subdirectories and OS-aware quick roots (macOS `/Volumes/*`; Linux `/`, `/srv`, mounted `/mnt/*`, `/media/*`)
- `GET /fs/list?path=...&hidden=1` — list directories and files (capped at 5,000 entries)
- `GET /fs/file?path=...` — read regular UTF-8 file (up to 2 MB) with SHA-256 hash
- `PUT /fs/file` — atomic conflict-checked save (`{"path":"...","content":"...","expected_sha256":"...","force":false}`)

### Git
- `GET /git/status?path=...` — repo status (`--porcelain=v2 -z`), branch/ahead/behind, and recent 20 commits
- `GET /git/diff?path=...&file=...&staged=1&untracked=1&commit=...` — bounded UTF-8-safe diff (up to 1 MB)
- `GET /git/branches?path=...` — list local branches
- `POST /git/stage`, `POST /git/unstage`, `POST /git/discard`, `POST /git/commit`, `POST /git/push`, `POST /git/pull`, `POST /git/checkout`, `POST /git/branch/delete`

### Tailscale
- `GET /tailscale/status` — tailnet status, MagicDNS hostname, Tailscale IPs, active `tailscale serve`/`funnel` routes, and detected listening local ports
- `POST /tailscale/serve/start` — start `tailscale serve` (or `funnel`) for a local port (`{"port":3000,"https_port":443,"path":"/","funnel":false}`)
- `POST /tailscale/serve/stop` — stop a route (`{"https_port":443,"path":"/"}`) or reset all routes (`{"reset":true}`)
