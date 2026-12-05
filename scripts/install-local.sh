#!/usr/bin/env zsh
#
# Script: install-local.sh
# Description: Build and install Bastion.app and the bastion-fs CLI locally on macOS.
#
# Usage: ./scripts/install-local.sh [options]
#

set -euo pipefail

usage() {
  cat <<'EOF'
Build and install Bastion.app and the bastion-fs CLI locally on macOS.

Usage: ./scripts/install-local.sh [options]

Options:
  --app-dir <dir>    Target directory for Bastion.app (default: /Applications)
  --bin-dir <dir>    Target directory for bastion-fs CLI (default: ~/.local/bin)
  --sign <identity>  Codesign identity (default: $BASTION_CODESIGN_IDENTITY or "-")
  --offline          Pass --offline to cargo builds
  -h, --help         Show this help message

Examples:
  ./scripts/install-local.sh
  ./scripts/install-local.sh --app-dir ~/Applications --offline
  BASTION_CODESIGN_IDENTITY="Bastion Dev" ./scripts/install-local.sh
EOF
}

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd -P)"
APP_DIR="${BASTION_APP_DIR:-/Applications}"
BIN_DIR="${BASTION_BIN_DIR:-${HOME}/.local/bin}"
OFFLINE="${BASTION_CARGO_OFFLINE:-0}"
SIGN_ARG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --app-dir)
      if [[ $# -lt 2 ]]; then
        echo "Error: --app-dir requires a directory argument." >&2
        exit 1
      fi
      APP_DIR="$2"
      shift 2
      ;;
    --bin-dir)
      if [[ $# -lt 2 ]]; then
        echo "Error: --bin-dir requires a directory argument." >&2
        exit 1
      fi
      BIN_DIR="$2"
      shift 2
      ;;
    --sign)
      if [[ $# -lt 2 ]]; then
        echo "Error: --sign requires a codesign identity." >&2
        exit 1
      fi
      SIGN_ARG="$2"
      shift 2
      ;;
    --offline)
      OFFLINE="1"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

# Load local environment overrides (e.g. BASTION_CODESIGN_IDENTITY) and Rust PATH if present.
if [[ -f "${HOME}/.localrc" ]]; then
  source "${HOME}/.localrc" >/dev/null 2>&1 || true
fi
if [[ -f "${HOME}/.cargo/env" ]]; then
  source "${HOME}/.cargo/env"
fi
if ! command -v brew >/dev/null 2>&1 && [[ -x /opt/homebrew/bin/brew ]]; then
  eval "$(/opt/homebrew/bin/brew shellenv)"
fi
if [[ -d /opt/homebrew/opt/rustup/bin ]]; then
  export PATH="/opt/homebrew/opt/rustup/bin:${PATH}"
fi

SIGN_IDENTITY="${SIGN_ARG:-${BASTION_CODESIGN_IDENTITY:--}}"

if ! command -v cargo >/dev/null 2>&1; then
  echo "Error: cargo is required to build bastion-fs." >&2
  exit 1
fi
if ! command -v swift >/dev/null 2>&1; then
  echo "Error: swift / Xcode Command Line Tools are required to build Bastion.app." >&2
  exit 1
fi

STAGE_APP=""
STAGE_BIN=""
cleanup() {
  if [[ -n "$STAGE_APP" && -e "$STAGE_APP" ]]; then
    rm -rf "$STAGE_APP"
  fi
  if [[ -n "$STAGE_BIN" && -e "$STAGE_BIN" ]]; then
    rm -f "$STAGE_BIN"
  fi
}
trap cleanup EXIT INT TERM

CARGO_CLI_ARGS=(--release -p bastion-cli --manifest-path "$ROOT_DIR/Cargo.toml")
if [[ "$OFFLINE" == "1" ]]; then
  CARGO_CLI_ARGS+=(--offline)
fi

echo "[bastion-fs] Building release bastion-fs CLI..."
cargo build "${CARGO_CLI_ARGS[@]}"

CLI_SRC="$ROOT_DIR/target/release/bastion-fs"
if [[ ! -x "$CLI_SRC" ]]; then
  echo "Error: expected CLI binary at $CLI_SRC" >&2
  exit 1
fi

echo "[bastion-fs] Building and packaging BastionApp.app..."
BASTION_CARGO_OFFLINE="$OFFLINE" BASTION_CODESIGN_IDENTITY="$SIGN_IDENTITY" \
  "$ROOT_DIR/scripts/bundle-macos-app.sh"

APP_SRC="$ROOT_DIR/macos/dist/BastionApp.app"
if [[ ! -d "$APP_SRC" ]]; then
  echo "Error: expected app bundle at $APP_SRC" >&2
  exit 1
fi

GIT_REV="unknown"
if command -v git >/dev/null 2>&1 && git -C "$ROOT_DIR" rev-parse HEAD >/dev/null 2>&1; then
  GIT_REV="$(git -C "$ROOT_DIR" rev-parse HEAD)"
  if [[ -n "$(git -C "$ROOT_DIR" status --porcelain 2>/dev/null)" ]]; then
    GIT_REV="${GIT_REV}-dirty"
  fi
fi

# Safely ask a running BastionApp instance to quit so RAM sessions unmount cleanly before replacing the bundle.
if pgrep -x BastionApp >/dev/null 2>&1; then
  echo "[bastion-fs] Asking running BastionApp to quit cleanly..."
  osascript -e 'tell application id "io.bastionfs.app" to quit' >/dev/null 2>&1 || true
  waited=0
  while pgrep -x BastionApp >/dev/null 2>&1 && [[ $waited -lt 20 ]]; do
    sleep 0.5
    waited=$((waited + 1))
  done
  if pgrep -x BastionApp >/dev/null 2>&1; then
    echo "Error: BastionApp is still running (an encrypted document may be open). Close it and re-run." >&2
    exit 1
  fi
fi

mkdir -p "$APP_DIR" "$BIN_DIR"
DEST_APP="${APP_DIR}/Bastion.app"
STAGE_APP="${APP_DIR}/.Bastion.app.staging.$$"
DEST_BIN="${BIN_DIR}/bastion-fs"
STAGE_BIN="${BIN_DIR}/.bastion-fs.tmp.$$"

echo "[bastion-fs] Staging ${DEST_APP}..."
ditto "$APP_SRC" "$STAGE_APP"
printf '%s\n' "$GIT_REV" > "$STAGE_APP/Contents/Resources/git-revision.txt"

# Seal the bundle signature after writing git-revision.txt so codesign verification passes.
echo "[bastion-fs] Signing ${DEST_APP} (identity: ${SIGN_IDENTITY})..."
codesign --force --deep --sign "$SIGN_IDENTITY" "$STAGE_APP"

rm -rf "$DEST_APP"
mv "$STAGE_APP" "$DEST_APP"
STAGE_APP=""

touch "$DEST_APP"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$DEST_APP" >/dev/null 2>&1 || true

echo "[bastion-fs] Installing CLI to ${DEST_BIN}..."
cp "$CLI_SRC" "$STAGE_BIN"
chmod 755 "$STAGE_BIN"
codesign --force --sign "$SIGN_IDENTITY" "$STAGE_BIN"
mv -f "$STAGE_BIN" "$DEST_BIN"
STAGE_BIN=""

echo "[bastion-fs] Installed successfully (${GIT_REV}):"
echo "  App: ${DEST_APP}"
echo "  CLI: ${DEST_BIN}"
