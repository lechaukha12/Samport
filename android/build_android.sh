#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# Auto-detect JDK if default javac is missing or is macOS's unconfigured stub
if ! javac -version >/dev/null 2>&1; then
  for candidate in \
    "${JAVA_HOME:-}" \
    /opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home \
    /opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home \
    /opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home \
    /usr/local/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home \
    /usr/local/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home \
    /opt/homebrew/Cellar/openjdk@21/*/libexec/openjdk.jdk/Contents/Home \
    /opt/homebrew/Cellar/openjdk@17/*/libexec/openjdk.jdk/Contents/Home; do
    if [ -n "$candidate" ] && [ -x "$candidate/bin/javac" ]; then
      export JAVA_HOME="$candidate"
      export PATH="$JAVA_HOME/bin:$PATH"
      break
    fi
  done
fi

if ! javac -version >/dev/null 2>&1; then
  echo "[!] Error: JDK 11+ (javac) not found. Set JAVA_HOME or install OpenJDK 21." >&2
  exit 1
fi

# Auto-detect Android SDK
SDK=""
for candidate in \
  "${ANDROID_SDK_ROOT:-}" \
  "${ANDROID_HOME:-}" \
  "/opt/homebrew/share/android-commandlinetools" \
  "$HOME/Library/Android/sdk" \
  "$HOME/Android/Sdk" \
  "/usr/local/lib/android/sdk"; do
  if [ -n "$candidate" ] && [ -d "$candidate/platforms" ] && [ -d "$candidate/build-tools" ]; then
    SDK="$candidate"
    break
  fi
done

if [ -z "$SDK" ]; then
  echo "[!] Error: Android SDK not found. Set ANDROID_SDK_ROOT or ANDROID_HOME." >&2
  exit 1
fi

BT="$SDK/build-tools/35.0.0"
if [ ! -d "$BT" ]; then
  BT="$(ls -d "$SDK/build-tools/"* 2>/dev/null | sort -V | tail -n 1 || true)"
fi
ANDROID_JAR="$SDK/platforms/android-35/android.jar"
if [ ! -f "$ANDROID_JAR" ]; then
  ANDROID_JAR="$(ls -d "$SDK/platforms/android-"*/android.jar 2>/dev/null | sort -V | tail -n 1 || true)"
fi

if [ ! -x "$BT/aapt2" ] || [ ! -f "$ANDROID_JAR" ]; then
  echo "[!] Error: Android build-tools or android.jar not found under $SDK." >&2
  echo "    Install build-tools;35.0.0 and platforms;android-35 via sdkmanager." >&2
  exit 1
fi

BUILD_DIR="$SCRIPT_DIR/build"
DIST_DIR="$REPO_ROOT/dist"

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR/classes" "$BUILD_DIR/dex" "$BUILD_DIR/compiled_res" "$BUILD_DIR/gen" "$DIST_DIR"

"$BT/aapt2" compile --dir "$SCRIPT_DIR/res" -o "$BUILD_DIR/compiled_res/res.zip"
"$BT/aapt2" link \
  -o "$BUILD_DIR/unaligned.apk" \
  -I "$ANDROID_JAR" \
  --manifest "$SCRIPT_DIR/AndroidManifest.xml" \
  --java "$BUILD_DIR/gen" \
  "$BUILD_DIR/compiled_res/res.zip"

javac --release 11 \
  -cp "$ANDROID_JAR" \
  -d "$BUILD_DIR/classes" \
  "$BUILD_DIR/gen/com/fold8/dex/R.java" \
  "$SCRIPT_DIR/src/com/fold8/dex/"*.java

"$BT/d8" \
  --lib "$ANDROID_JAR" \
  --min-api 31 \
  --output "$BUILD_DIR/dex" \
  "$BUILD_DIR/classes/com/fold8/dex/"*.class

cp "$BUILD_DIR/dex/classes.dex" "$BUILD_DIR/classes.dex"
rm -f "$DIST_DIR/fold8-dex-daemon.jar"
(cd "$BUILD_DIR" && zip -q "$DIST_DIR/fold8-dex-daemon.jar" classes.dex && zip -q "$BUILD_DIR/unaligned.apk" classes.dex)

"$BT/zipalign" -f -p 4 "$BUILD_DIR/unaligned.apk" "$BUILD_DIR/aligned.apk"

KEYSTORE="${SAMPORT_KEYSTORE:-$SCRIPT_DIR/samport-debug.keystore}"
KEY_ALIAS="${SAMPORT_KEY_ALIAS:-fold8dex}"
STORE_PASS="${SAMPORT_KEYSTORE_PASS:-fold8dex123}"
KEY_PASS="${SAMPORT_KEY_PASS:-$STORE_PASS}"

if [ ! -f "$KEYSTORE" ]; then
  keytool -genkeypair -v \
    -keystore "$KEYSTORE" \
    -alias "$KEY_ALIAS" \
    -keyalg RSA \
    -keysize 2048 \
    -validity 10000 \
    -storepass "$STORE_PASS" \
    -keypass "$KEY_PASS" \
    -dname "CN=Samport, OU=Mobile, O=Samport, L=HCMC, S=VN, C=VN"
fi

"$BT/apksigner" sign \
  --ks "$KEYSTORE" \
  --ks-key-alias "$KEY_ALIAS" \
  --ks-pass "pass:$STORE_PASS" \
  --key-pass "pass:$KEY_PASS" \
  --out "$DIST_DIR/Samport.apk" \
  "$BUILD_DIR/aligned.apk"

echo "Built Android APK: $DIST_DIR/Samport.apk"
echo "Built Android Daemon JAR: $DIST_DIR/fold8-dex-daemon.jar"
