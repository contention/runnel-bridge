#!/bin/sh
# Installer for Runnel Bridge (Linux & macOS)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/contention/runnel-bridge/main/scripts/install.sh | sh
#
# Optional env vars:
#   RUNNEL_BRIDGE_VERSION  Release tag (e.g. v0.1.0), defaults to latest release
#   RUNNEL_BRIDGE_DIR      Install directory (default: ~/.local/bin or /usr/local/bin if root)

set -eu

REPO="contention/runnel-bridge"
BIN_NAME="runnel-bridge"

info()  { printf '%s\n' "$*"; }
warn()  { printf 'Warning: %s\n' "$*" >&2; }
error() { printf 'Error: %s\n' "$*" >&2; exit 1; }

detect_os() {
    case "$(uname -s)" in
        Linux*)  echo "linux" ;;
        Darwin*) echo "darwin" ;;
        *)       error "Unsupported OS: $(uname -s). Supported: Linux, macOS." ;;
    esac
}

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64)  echo "amd64" ;;
        arm64|aarch64) echo "arm64" ;;
        *)             error "Unsupported architecture: $(uname -m). Supported: amd64, arm64." ;;
    esac
}

verify_sha256() {
    file="$1"
    expected="$2"
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$file" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$file" | awk '{print $1}')"
    else
        error "Neither sha256sum nor shasum found; refusing to install unverified binary."
    fi
    if [ "$actual" != "$expected" ]; then
        error "Checksum mismatch for $file (expected $expected, got $actual)"
    fi
}

validate_version() {
    case "$1" in
        ''|*[!a-zA-Z0-9._+-]*|*..*|/*)
            error "Invalid RUNNEL_BRIDGE_VERSION: $1"
            ;;
    esac
}

install_from_source() {
    install_dir="$1"
    if ! command -v go >/dev/null 2>&1; then
        error "No prebuilt release found and Go is not installed. Install Go or publish a GitHub release first."
    fi
    if ! command -v git >/dev/null 2>&1; then
        error "git is required to build from source."
    fi
    info "Building runnel-bridge from source..."
    src_dir="$TMP_DIR/src"
    git clone --depth 1 "https://github.com/${REPO}.git" "$src_dir"
    build_dir="$src_dir"
    if [ -f "$src_dir/bridge/go.mod" ]; then
        build_dir="$src_dir/bridge"
    fi
    (cd "$build_dir" && CGO_ENABLED=0 go build -o "$TMP_DIR/$BIN_NAME" .)
    mkdir -p "$install_dir"
    install -m 0755 "$TMP_DIR/$BIN_NAME" "$install_dir/$BIN_NAME"
}

OS="$(detect_os)"
ARCH="$(detect_arch)"

if [ -n "${RUNNEL_BRIDGE_DIR:-}" ]; then
    INSTALL_DIR="$RUNNEL_BRIDGE_DIR"
elif [ "$(id -u)" = "0" ]; then
    INSTALL_DIR="/usr/local/bin"
else
    INSTALL_DIR="${HOME}/.local/bin"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

if ! command -v curl >/dev/null 2>&1; then
    error "curl is required."
fi

VERSION="${RUNNEL_BRIDGE_VERSION:-}"
if [ -z "$VERSION" ]; then
    VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null \
        | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1 || true)"
fi

if [ -n "$VERSION" ]; then
    validate_version "$VERSION"
    VER_NUM="${VERSION#v}"
    ARCHIVE="${BIN_NAME}_${VER_NUM}_${OS}_${ARCH}.tar.gz"
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
    info "Downloading ${BIN_NAME} ${VERSION} (${OS}/${ARCH})..."
    if curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"; then
        if ! curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"; then
            error "Failed to download checksums.txt; refusing to install unverified binary."
        fi
        EXPECTED="$(awk -v f="${ARCHIVE}" '$2 == f || $2 == ("./" f) {print $1; exit}' "${TMP_DIR}/checksums.txt")"
        if [ -z "$EXPECTED" ]; then
            error "No SHA-256 checksum entry found for ${ARCHIVE} in checksums.txt; refusing to install."
        fi
        verify_sha256 "${TMP_DIR}/${ARCHIVE}" "$EXPECTED"
        info "✓ Verified SHA-256 checksum"
        tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
        mkdir -p "$INSTALL_DIR"
        install -m 0755 "${TMP_DIR}/${BIN_NAME}" "${INSTALL_DIR}/${BIN_NAME}"
    else
        warn "Prebuilt release asset ${ARCHIVE} was not available; attempting source build."
        install_from_source "$INSTALL_DIR"
    fi
else
    warn "No GitHub Release published yet; attempting source build."
    install_from_source "$INSTALL_DIR"
fi

info "✓ Installed ${BIN_NAME} to ${INSTALL_DIR}/${BIN_NAME}"

case ":$PATH:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        warn "${INSTALL_DIR} is not in your PATH."
        info "Add this line to your shell profile (~/.bashrc or ~/.zshrc):"
        info "  export PATH=\"${INSTALL_DIR}:\$PATH\""
        ;;
esac

if ! command -v tmux >/dev/null 2>&1; then
    info ""
    warn "tmux is not installed yet! Install it before connecting:"
    if [ "$OS" = "darwin" ]; then
        info "  brew install tmux"
    elif command -v apt-get >/dev/null 2>&1; then
        info "  sudo apt-get update && sudo apt-get install -y tmux git"
    elif command -v dnf >/dev/null 2>&1; then
        info "  sudo dnf install -y tmux git"
    elif command -v pacman >/dev/null 2>&1; then
        info "  sudo pacman -S tmux git"
    else
        info "  Install tmux using your system package manager."
    fi
fi

info ""
info "Next steps:"
info "  1. Initialize token & show pairing QR code:"
info "       ${INSTALL_DIR}/${BIN_NAME} init"
info "  2. Install and start the background service:"
info "       ${INSTALL_DIR}/${BIN_NAME} service install"
