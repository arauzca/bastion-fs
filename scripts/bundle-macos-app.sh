#!/bin/zsh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_PKG="$ROOT_DIR/macos/BastionApp"
DIST_DIR="$ROOT_DIR/macos/dist"
APP_BUNDLE="$DIST_DIR/BastionApp.app"

SIGN_IDENTITY="${BASTION_CODESIGN_IDENTITY:--}"
CARGO_ARGS=(--release -p bastion-ffi --manifest-path "$ROOT_DIR/Cargo.toml")
if [[ "${BASTION_CARGO_OFFLINE:-0}" == "1" ]]; then
  CARGO_ARGS+=(--offline)
fi

echo "[bastion-fs] Building release Rust FFI library..."
cargo build "${CARGO_ARGS[@]}"

echo "[bastion-fs] Building release SwiftUI BastionApp & bastion-pinentry..."
swift build -c release --package-path "$APP_PKG"

BIN_DIR="$(swift build -c release --package-path "$APP_PKG" --show-bin-path)"
BIN_PATH="$BIN_DIR/BastionApp"
PINENTRY_PATH="$BIN_DIR/bastion-pinentry"

if [[ ! -x "$BIN_PATH" ]]; then
  echo "Error: expected executable at $BIN_PATH" >&2
  exit 1
fi
if [[ ! -x "$PINENTRY_PATH" ]]; then
  echo "Error: expected pinentry helper at $PINENTRY_PATH" >&2
  exit 1
fi

ICON_SCRIPT="$ROOT_DIR/scripts/generate-app-icon.swift"
ICON_PATH="$APP_PKG/Resources/AppIcon.icns"
if [[ ! -f "$ICON_PATH" || "$ICON_SCRIPT" -nt "$ICON_PATH" ]]; then
  echo "[bastion-fs] Generating macOS AppIcon.icns..."
  swift "$ICON_SCRIPT" "$ICON_PATH"
fi

echo "[bastion-fs] Packaging $APP_BUNDLE..."
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

cp "$BIN_PATH" "$APP_BUNDLE/Contents/MacOS/BastionApp"
cp "$PINENTRY_PATH" "$APP_BUNDLE/Contents/MacOS/bastion-pinentry"
chmod +x "$APP_BUNDLE/Contents/MacOS/BastionApp" "$APP_BUNDLE/Contents/MacOS/bastion-pinentry"
cp "$APP_PKG/Resources/Info.plist" "$APP_BUNDLE/Contents/Info.plist"
cp "$ICON_PATH" "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
printf 'APPL????' > "$APP_BUNDLE/Contents/PkgInfo"

# Also install a stable copy for ~/.gnupg/gpg-agent.conf use even if BastionApp.app is moved.
mkdir -p "$HOME/.bastion/bin"
chmod 700 "$HOME/.bastion/bin"
cp "$PINENTRY_PATH" "$HOME/.bastion/bin/bastion-pinentry"
chmod 755 "$HOME/.bastion/bin/bastion-pinentry"

echo "[bastion-fs] Signing $APP_BUNDLE and bastion-pinentry (identity: $SIGN_IDENTITY)..."
codesign --force --deep --sign "$SIGN_IDENTITY" "$APP_BUNDLE"
codesign --force --sign "$SIGN_IDENTITY" "$HOME/.bastion/bin/bastion-pinentry"

# Refresh Finder / LaunchServices icon cache so macOS picks up the updated AppIcon immediately.
touch "$APP_BUNDLE"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APP_BUNDLE" >/dev/null 2>&1 || true

echo "[bastion-fs] Done! Launch with:"
echo "  open \"$APP_BUNDLE\""
echo "  open -a \"$APP_BUNDLE\" /tmp/bastion-demo"
