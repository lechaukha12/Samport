@echo off
setlocal enabledelayedexpansion

echo [*] Building Samport for Windows (Samport.exe)...
cd /d "%~dp0\.."

if not exist "dist\Samport.apk" (
  echo [!] Missing dist\Samport.apk. Run android/build_android.sh first or download Android build artifacts into dist\.
  exit /b 1
)
if not exist "dist\fold8-dex-daemon.jar" (
  echo [!] Missing dist\fold8-dex-daemon.jar. Run android/build_android.sh first or download Android build artifacts into dist\.
  exit /b 1
)

python -m pip install --upgrade pip
python -m pip install -r desktop\requirements.txt pillow

pyinstaller --noconfirm --onefile --windowed ^
  --name "Samport" ^
  --icon "assets\samport-icon.png" ^
  --add-data "assets\samport-icon.png;assets" ^
  --add-data "dist\Samport.apk;dist" ^
  --add-data "dist\fold8-dex-daemon.jar;dist" ^
  desktop\samport_desktop.py

if exist "dist\Samport.exe" (
  echo [+] Built Windows executable: dist\Samport.exe
) else (
  echo [!] Build failed.
  exit /b 1
)
