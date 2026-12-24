#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

if [ ! -f "dist/Samport.apk" ] || [ ! -f "dist/fold8-dex-daemon.jar" ]; then
  echo "[!] Missing dist/Samport.apk or dist/fold8-dex-daemon.jar." >&2
  echo "    Run ./android/build_android.sh first or place Android build artifacts in dist/." >&2
  exit 1
fi

echo "[*] Building Samport for Linux (dist/Samport-Linux-$(uname -m))..."
python3 -m pip install --upgrade pip
python3 -m pip install -r desktop/requirements.txt

pyinstaller --noconfirm --onefile --windowed \
  --name "Samport-Linux-$(uname -m)" \
  --add-data "assets/samport-icon.png:assets" \
  --add-data "dist/Samport.apk:dist" \
  --add-data "dist/fold8-dex-daemon.jar:dist" \
  desktop/samport_desktop.py

echo "[+] Built Linux executable: $REPO_ROOT/dist/Samport-Linux-$(uname -m)"
