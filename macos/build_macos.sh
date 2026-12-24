#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DIST_DIR="$REPO_ROOT/dist"
APP_BUNDLE="$DIST_DIR/Samport.app"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/samport-macos-build.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

cp "$SCRIPT_DIR/Info.plist" "$APP_BUNDLE/Contents/Info.plist"
cp -X "$SCRIPT_DIR/AppIcon.icns" "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
cp -X "$REPO_ROOT/cli/samport-dex.py" "$APP_BUNDLE/Contents/Resources/fold8-dex.py"

if [ -f "$DIST_DIR/Samport.apk" ]; then
  cp -X "$DIST_DIR/Samport.apk" "$APP_BUNDLE/Contents/Resources/Samport.apk"
  cp -X "$DIST_DIR/Samport.apk" "$APP_BUNDLE/Contents/Resources/Fold8DeX.apk"
fi
if [ -f "$DIST_DIR/fold8-dex-daemon.jar" ]; then
  cp -X "$DIST_DIR/fold8-dex-daemon.jar" "$APP_BUNDLE/Contents/Resources/fold8-dex-daemon.jar"
fi

swiftc -O \
  -target arm64-apple-macos12.0 \
  -framework Cocoa \
  -framework CryptoKit \
  -framework Security \
  -framework AVFoundation \
  -framework CoreMedia \
  -framework VideoToolbox \
  -framework AudioToolbox \
  -framework UserNotifications \
  "$SCRIPT_DIR/SamportApp.swift" \
  -o "$TMP_DIR/Samport-arm64"

swiftc -O \
  -target x86_64-apple-macos12.0 \
  -framework Cocoa \
  -framework CryptoKit \
  -framework Security \
  -framework AVFoundation \
  -framework CoreMedia \
  -framework VideoToolbox \
  -framework AudioToolbox \
  -framework UserNotifications \
  "$SCRIPT_DIR/SamportApp.swift" \
  -o "$TMP_DIR/Samport-x86_64"

/usr/bin/lipo -create "$TMP_DIR/Samport-arm64" "$TMP_DIR/Samport-x86_64" -output "$APP_BUNDLE/Contents/MacOS/Samport"

/usr/bin/ditto --norsrc "$APP_BUNDLE" "$TMP_DIR/Samport-clean.app"
/usr/bin/xattr -cr "$TMP_DIR/Samport-clean.app"
/usr/bin/codesign --force --deep --sign - "$TMP_DIR/Samport-clean.app"
rm -rf "$APP_BUNDLE"
/usr/bin/ditto --norsrc "$TMP_DIR/Samport-clean.app" "$APP_BUNDLE"

echo "Built macOS Application: $APP_BUNDLE"
