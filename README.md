# runneld

Lightweight Go daemon for macOS and Linux (`amd64` / `arm64`) that connects your Mac or Linux server's live `tmux` coding & agent sessions, files, Git repositories, and Tailscale Serve controls to the **Runnel** iOS app over HTTP + WebSocket.

## Installation

### macOS (Homebrew)

```bash
brew install tmux
brew install contention/tap/runneld
runneld init
brew services start runneld
```

### Linux & macOS (Install Script)

```bash
curl -fsSL https://raw.githubusercontent.com/contention/runneld/main/scripts/install.sh | sh
runneld init
runneld service install
```

On headless Linux servers, enable lingering so your `systemd --user` service survives SSH logouts and reboots:

```bash
sudo loginctl enable-linger "$USER"
```

### Building from source

```bash
go build -o runneld .
./runneld init
./runneld --addr :7681
```

## Subcommands

| Command | Description |
| :--- | :--- |
| `runneld [flags]` | Start runneld (automatically loads `~/.config/runneld/token` if no token flag/env is passed). |
| `runneld init [--rotate] [--host HOST]` | Generate/persist bearer token (`0600`), check `tmux`/`git`, and print a `runnel://pair?...` URI + terminal QR code. |
| `runneld pair [--host HOST] [--no-qr]` | Print current pairing URI, token, and terminal QR code. |
| `runneld service <install\|uninstall\|start\|stop\|status>` | Install or control the background service (`launchd` LaunchAgent on macOS, `systemd --user` on Linux). |
| `runneld version` | Print version, commit, and OS/architecture. |

### Server Flags & Environment Variables

| Flag | Env Var | Default | Description |
| :--- | :--- | :--- | :--- |
| `--addr` | `RUNNELD_ADDR` | `:7681` | Listen address (e.g. `127.0.0.1:7681` or `:7681`). |
| `--token-file` | `RUNNELD_TOKEN` | `~/.config/runneld/token` or ephemeral | Read bearer token from a file, env var, or persisted config file. |
| `--socket` | `TMUX_SOCKET` | default server | Optional `tmux -L <socket>` server name. |
| `--tls-cert`, `--tls-key` | — | off | Enable native HTTPS/WSS when both paths are supplied. |
| `--fs-root` | `RUNNELD_FS_ROOTS` | unrestricted | Optional comma-separated root directories allowed for `/fs/*`, `/git/*`, and session directories. |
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
  - **Text frames (client → runneld):** `resize`, `scroll`, `get_scrollback`, `select_window`, `new_window`, `close_window`, `rename_window`, `rename_session`, `set_session_dir`, `ping`
  - **Text frames (runneld → client):** `windows`, `session_renamed`, `session_dir`, `scrollback`, `pong`, `error`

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

### Notifications & Agent Hooks
- `GET /notifications?unread=1` — list unread notifications
- `POST /notifications` — create a notification (`session`, `window_id`, `pane_id`, `kind`, `agent`, `title`, `body`)
- `POST /notifications/ack` — mark notifications read (`id`, `session`, `window_id`, `pane_id`, or `all: true`)
- `GET /notifications/hooks` / `POST /notifications/hooks` — inspect or toggle native agent hooks (`claude`, `agy`, `codex`, `gemini`) and tmux `alert-bell` status
- `WS /events` — real-time notification & ack stream with initial unread snapshot

#### Setting up notifications for CLI agents
- **Automatic (zero-config):** `runneld` registers an in-memory `tmux` `alert-bell[99]` hook automatically for any CLI agent or command that rings the terminal bell (`\a`), classifying permission prompts, input questions, errors, and completions.
- **Native hooks (Claude Code, Antigravity `agy`, Codex CLI, Gemini CLI):**
  ```bash
  runneld hooks install
  ```
  Or toggle individual detected agents directly inside **Host Settings** in the Runnel iOS app.
- **Custom agents / shell commands (OpenCode, Aider, build scripts):**
  Inside any `tmux` pane, `runneld notify` auto-detects session, window, and pane from `$TMUX_PANE`:
  ```bash
  make test && runneld notify --kind done --title "Tests passed" || runneld notify --kind error --title "Tests failed"
  ```

## License

MIT — see [LICENSE](LICENSE).
