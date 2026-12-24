<p align="center">
  <img src="assets/samport-icon.png" width="136" alt="Samport Icon" />
</p>

<h1 align="center">Samport</h1>

<p align="center">
  <strong>Universal Native Samsung Wireless &amp; Wired DeX + iPhone-Mirroring-Style Phone Mirror + Ecosystem Continuity Suite for macOS, Windows &amp; Linux (One UI 6 / 7 / 8 / 9 — Android 14–17)</strong><br/>
  Passive Phone Host (<code>DeX | Mirror</code> + <code>Start</code>) &amp; Single-Button PC Connect • Native Android OS Keyguard Unlock • Auto Display-Matched DeX Resolution (<code>1080p60</code> / <code>1440p60 QHD</code> / <code>4K30</code>) • SurfaceFlinger Phone-Only Curtain w/ <code>TRUSTED_OVERLAY</code> &amp; Kernel <code>EVIOCGRAB</code> • Wi-Fi WMM Voice QoS Mouse &amp; Trackpad • Native macOS Notification Sync w/ Real Android App Icons • Zero-Fork Binder Telemetry • Unified Rotating Action Logs • Live English / Vietnamese UI
</p>

<p align="center">
  <a href="https://github.com/lechaukha12/Samport/releases/latest"><strong>Download Latest Release (.dmg, .apk, Windows &amp; Linux)</strong></a> •
  <a href="docs/ARCHITECTURE_AND_PROTOCOL.md"><strong>Technical Architecture &amp; Protocol Docs</strong></a>
</p>

---

## Overview

Samsung discontinued the official **DeX for Mac** client years ago, never released a **DeX for Linux** client, and starting with **One UI 7, One UI 8, and One UI 9 (Android 15–17)** completely removed the legacy `DeXonPC` USB/daemon stack (`com.sec.android.app.dexonpc`) on **Windows** as well.

**Samport** restores a first-class, native **Samsung DeX** (`mode = 2`) and **iPhone-Mirroring-style Phone Mirroring** (`mode = 0`) experience across **macOS, Windows, and Linux** for **all modern Samsung Galaxy devices** (Galaxy S, Note, A, Tab, Z Fold, and Z Flip running **One UI 6–9 / Android 14–17**, verified live on **Galaxy Z Fold8 `SM-F971B`**). It implements Samsung's proprietary **Wi-Fi Display (WFD) Sink &amp; UIBC protocol** directly on the desktop, paired with a minimalist passive **Samport Android APK** and a zero-fork `UID 2000` in-memory daemon for instant Wireless Wi-Fi LAN or Wired USB-C sessions without keeping ADB or Developer Options active.

---

## iPhone-Mirroring-Style Connection Flow

Samport uses a clean, predictable two-sided remote model inspired by Apple iPhone Mirroring:

1. **On your Galaxy Phone (Passive Host)**:
   - Open **Samport** (or tap the Quick Settings tile). The phone UI displays **only** the **`DeX | Mirror`** mode switch and a single **`Start` / `Stop`** button.
   - Tapping **`Start`** marks the phone as **Ready for Remote** in the chosen mode (persisted locally to the daemon) — the phone never actively pushes unsolicited remote windows onto your computer.
2. **On your Mac / Windows / Linux PC (Single-Button Client)**:
   - The minimalist frameless **Samport** Dashboard and Menu Bar / System Tray expose a **single `Connect` / `Disconnect` button**.
   - Clicking **`Connect`** queries the phone's Ready state and chosen mode (`DeX` or `Mirror`), starts the native WFD session automatically over USB-C (if plugged in) or Wi-Fi LAN, and hides the Dashboard window while the session is active.
3. **Native Android OS Unlock for Phone Mirror (`mode = 0`)**:
   - When connecting in **Phone Mirror** mode while the phone is locked, Samport relies **100% on Android OS's real Lockscreen (Keyguard)** — never custom authentication prompts or keyguard bypasses.
   - The phone wakes natively so you can unlock with your **real Fingerprint, Face, or Passcode** on the device.
   - The exact instant Android OS unlocks (`IWindowManager.isKeyguardLocked() == false`), Samport automatically raises the phone-only **Remote Status Curtain** and activates kernel touch/power-key isolation.

---

## Complete Feature Matrix

| Feature | Description |
| :--- | :--- |
| **Samport Auth v2 (Authenticated &amp; Encrypted LAN Protocol)** | One-time USB-C setup provisions a 256-bit shared pairing key (`0600` on desktop, `MODE_PRIVATE` on Android). Every TCP `:7240` command &amp; binary sub-protocol requires **`AUT2` HMAC-SHA256** authentication with ±120s timestamp &amp; rolling nonce replay protection; UDP `:7238` and loopback-only `127.0.0.1:7239` require **`SAUTH:` HMAC-SHA256**; and phone-to-desktop notifications, clipboard &amp; browser handoffs use **AES-256-GCM encrypted unicast (`SENC:`)** strictly to the paired desktop IP (zero plaintext LAN broadcasts, zero `/system/bin/sh -c` command injection, strict `http`/`https`-only URL handoff). |
| **Universal Samsung Galaxy Support (One UI 6–9)** | Dynamically resolves `IDisplayManager$Stub` Binder transactions across One UI 6, 7, 8, and 9, auto-detects the device's real name (`device_name` / `marketname`), and detects foldable vs. flat hardware (`isFoldable`) so foldable-only controls automatically hide on Galaxy S / Note / A / Tab devices. |
| **Minimalist Passive-Phone / Single-Connect UX** | Phone UI shows strictly **`DeX | Mirror`** + **`Start` / `Stop`**; desktop Dashboard (`300×292`, frameless draggable window on macOS) and Menu Bar / Tray expose strictly a single **`Connect` / `Disconnect`** action with zero clutter and zero emoji icons (native macOS SF Symbols). |
| **Auto Display-Matched DeX Resolution (`1080p60` / `1440p60` / `4K30`)** | Defaults to **`Auto`**: inspects your computer monitor's real physical pixel resolution (`backingScaleFactor` / `devicePixelRatio`) and automatically picks **`1440p60 QHD (2560×1440)`** on 4K/5K/6K/Retina displays (`>= 3400px` wide or `>= 2000px` tall — crisp 2× integer scaling on 5K Studio Displays at full 60 fps) or **`1080p60 (1920×1080)`** on standard FHD screens. Manual override (`Auto / 1080p60 / 1440p60 / 4K30`) is available in Menu Bar / Tray -> `Preferences -> DeX Resolution`. |
| **SurfaceFlinger Phone-Only Curtain + `TRUSTED_OVERLAY` + Kernel `EVIOCGRAB`** | During **Phone Mirror (`mode = 0`)**, once Android OS is unlocked, `Fold8DeXDaemon` composites a full-bleed dark status curtain (`SamportMirrorCurtain`) directly into `SurfaceFlinger` at Z-layer `2,000,000,000` with `METADATA_SEC_INTERNAL_ONLY` (`toInternalDisplay: true`, 100% invisible on the Mac/PC video stream) and `TRUSTED_OVERLAY` (so Android 12+ `InputDispatcher` never blocks Mac UIBC touch events). Linux kernel `EVIOCGRAB` intercepts physical touchscreen touches (allowing only a strict tap on the **"Disconnect"** pill while blocking accidental touches and bottom swipe-ups) AND grabs the physical Power key (`pmic_pwrkey`) so pressing Power toggles only the phone's physical OLED screen without locking the remote desktop session. |
| **iPhone-Mirroring Frameless Phone Bezel &amp; Spring Hover Bar (macOS)** | In **Phone Mirror mode**, the macOS window renders as a clean rounded phone bezel with no permanent titlebar. Hovering near the top edge smoothly animates a frosted-glass bar (`CASpringAnimation`) in a dedicated `34pt` slot strictly **above** the phone screen (**0% overlap with the Android status bar**), holding native traffic lights and the live **`Cover | Inner`** foldable switcher on Galaxy Z Fold devices. |
| **Direct Wi-Fi LAN Wireless ↔ Wired USB-C Automatic Handover** | Connects directly over Wi-Fi LAN (`<phoneIP>:7240` → RTSP `<phoneIP>:7236`) with **zero ADB required**, and automatically switches to a zero-latency wired USB-C tunnel (`127.0.0.1`) whenever a USB-C cable is plugged in (and seamlessly hands back to Wi-Fi LAN if unplugged mid-session). |
| **Low-Latency Hardware H.264 Decoding &amp; 48 kHz Stereo Audio** | Receives Samsung's RFC 4571 RTP-over-TCP MPEG-TS stream on port `19000` (H.264 PID `0x1011`, WFD LPCM 48 kHz 16-bit Stereo PID `0x1100`). Transport-aware bitrate/QP tuning gives razor-sharp wired USB streams (`QP 8–18`, up to `44–65 Mbps`) and bufferbloat-free Wi-Fi streams (`10–22 Mbps` 1080p / `14–30 Mbps` 1440p). macOS enqueues `CMSampleBuffer` directly on the `.userInteractive` demuxer thread (off Main Thread) with `.linear` magnification filtering; Windows/Linux decodes via FFmpeg/PyAV + Qt6 `QAudioSink` (WASAPI / PipeWire / PulseAudio). |
| **Wi-Fi WMM Voice QoS Mouse, Hover, Smooth Wheel &amp; Pinch** | Tags `UIBC` and `INPT` mouse sockets with **`NET_SERVICE_TYPE_VO` + `IP_TOS 0xB8` (DSCP EF / Wi-Fi WMM AC_VO)**, coalesces rapid drags/scrolls with latest-wins delivery, pauses hover packets during clicks/drags, and handles both discrete and smooth/Logi Options+/Mos physical mouse wheels (`ACTION_SCROLL`, `SOURCE_MOUSE`), 60 Hz pointer hover (`ACTION_HOVER_MOVE`), PC right-click (`BUTTON_SECONDARY` in DeX; `BACK` in Mirror), 2-finger trackpad scroll with `OverScroller` fling, and 2-finger Pinch-to-Zoom. |
| **Virtual USB HID Keyboard (`"DeX keyboard"`) &amp; Local IME Policy** | Registers a kernel `/dev/uhid` keyboard via `HIDC` (`inputCategory = 1`) and enforces `touch_keyboard = 1`, `keyboard_dex = 1`, `show_ime_with_hard_keyboard = 0` so typing on your computer never wakes the phone screen or pops up the on-screen soft keyboard. |
| **Native Notification Sync w/ Real Android App Icons** | Zero-config `SamportNotificationService` pushes live phone notifications directly into **native macOS Notification Center (`UNUserNotificationCenter`)** (and Qt Tray notifications on Windows/Linux) complete with the **real Android app icon** (`SICO`/`GICO` attachment cache) and click-to-open-app on phone (`OPEN_APP`). |
| **Compact Menu Bar / System Tray Continuity Center** | Persistent macOS Menu Bar (`NSStatusItem` with SF Symbols) &amp; Windows/Linux System Tray featuring **Live Phone Battery &amp; Charging** (zero-fork Binder `IBatteryPropertiesRegistrar`), **`Utilities` submenu** (1-Click 5G Wi-Fi Hotspot, Do Not Disturb Sync, Find My Phone, Now Playing Media Controls, Proximity Auto-Lock), and **`Preferences` submenu** (DeX Resolution `Auto/1080p/1440p/4K`, Language `Auto/EN/VI`, Open Desktop Action Logs, Export Phone Action Logs). |
| **2-Way Text &amp; Image Clipboard + Lossless Screenshot (`Cmd/Ctrl+Shift+S`)** | Copy/Paste UTF-8 text or **images (`PNG`/`TIFF`)** bi-directionally. Press `Cmd/Ctrl + Shift + S` to capture a lossless PNG screenshot from the active phone/DeX display directly into your computer's Clipboard, or `Cmd/Ctrl + Shift + C` to pull the latest phone screenshot/photo. |
| **Incoming Call Popup &amp; 2-Way Browser Handoff (`Cmd/Ctrl+Shift+U`)** | Instant incoming call popup with **Answer on Speaker**, **Reject**, and **Reject + Busy SMS** even when the remote window is closed. Press `Cmd/Ctrl + Shift + U` to open your active Mac/PC browser tab on the phone, or share any mobile link to **"Samport (Open on Mac / PC)"**. |
| **Native Vietnamese (Telex / VNI / OpenKey / EVKey) &amp; Drag-and-Drop Files** | Full `NSTextInputClient` (macOS) &amp; `QInputMethodEvent` (Windows/Linux) composition with real-time diff commit (`COMMIT_TEXT`), plus Finder / Explorer Drag &amp; Drop file transfers directly to `/sdcard/Download/`. |
| **Unified Rotating Action Audit Logs** | Records every connection step, mode change, Keyguard unlock event, curtain transition, and error with timestamps across both devices: macOS `~/Library/Logs/Samport/samport.log` (5 MB rotation), Windows/Linux `~/.samport/logs/samport.log` (`%LOCALAPPDATA%\Samport\logs\samport.log`), and Android `/sdcard/Documents/Samport/samport_phone.log` + `/data/local/tmp/samport_actions.log` (2 MB rotation, 1-click pull via TCP `:7240` `GLOG`). |
| **Zero-Fork Thermal &amp; Battery Engine (`0.0%` Idle CPU)** | Uses in-process Binder reflection (`IBatteryPropertiesRegistrar`, `IWindowManager`, `INotificationManager`, `ITelecomService`, `IAudioService`) instead of periodic `dumpsys` shell forks, with 12-second idle backoff sleep and zero background ADB polling storms — keeping the phone cool at **`0.0%` idle CPU**. |

---

## Screenshots

| Samsung Wireless DeX Lock Screen | Full Samsung Wireless DeX Desktop on macOS / PC |
| :---: | :---: |
| ![DeX Lock Screen](assets/dex-lockscreen.png) | ![DeX Desktop](assets/dex-desktop-1080p60.png) |

---

## Architecture & How It Works

```mermaid
sequenceDiagram
    participant Phone as Galaxy Phone (Samport.apk)
    participant Daemon as Fold8DeXDaemon (UID 2000)
    participant OS as Android OS Keyguard & SurfaceFlinger
    participant WFD as One UI 6-9 WFD Source (:7236)
    participant Desktop as macOS / Windows / Linux (Samport)

    Note over Phone,Daemon: Step 1 — Passive Phone Ready (User taps Start)
    Phone->>Daemon: TCP 127.0.0.1:7240 AUT2(HMAC) + SET_REMOTE_CONFIG:1:<mode 2=DeX | 0=Mirror>
    Phone->>Daemon: TCP 127.0.0.1:7240 AUT2(HMAC) + SCRT (Upload full-bleed curtain PNG)

    Note over Desktop,WFD: Step 2 — Single-Button Desktop Connect (USB-C or Wi-Fi LAN)
    Desktop->>Daemon: TCP :7240 AUT2(HMAC) + GET_REMOTE_CONFIG
    Daemon-->>Desktop: REMOTE_CONFIG:1:<mode>
    Desktop->>Daemon: TCP :7240 AUT2(HMAC) + START_WFD_DEX:<ip>:<mode>[:WxH]:<USB|WIFI>
    Daemon->>WFD: IDisplayManager connectWifiDisplayWithConfig (connectionType=2, mode=2 or 0)

    alt mode == 0 (Phone Mirror)
        Daemon->>OS: Wake screen + Check IWindowManager.isKeyguardLocked()
        Note over OS: If locked: Android OS natively prompts Fingerprint / Face / Passcode
        OS-->>Daemon: isKeyguardLocked() == false (Unlocked)
        Daemon->>OS: SurfaceControl Z=2B SamportMirrorCurtain (TRUSTED_OVERLAY + toInternalDisplay)
        Daemon->>OS: Kernel EVIOCGRAB (touchscreens -> tap Disconnect only; pmic_pwrkey -> OLED toggle)
    end

    Desktop->>WFD: TCP Connect RTSP :7236 (M1 -> M7 Handshake, H.264 Level 5.2)
    WFD->>Desktop: RTP-over-TCP :19000 (MPEG-TS H.264 1080p60/1440p60/4K30 + LPCM 48kHz)
    Desktop->>WFD: UIBC TCP (WMM AC_VO / DSCP EF: Touch, Pinch, HIDC /dev/uhid Keyboard)
    Desktop->>Daemon: TCP :7240 (INPT QoS Mouse/Hover/Wheel, Clipboard, Screenshots, Icons, IME, Files, GLOG)
```

For full binary-level reverse-engineering details (dynamic Binder transaction resolution, RTSP M1–M7 headers, transport-aware `wfdconfig.txt` tuning, MPEG-TS LPCM sub-headers, UIBC &amp; `/dev/uhid` packets, `SurfaceControl` Z=2B `TRUSTED_OVERLAY` curtain, native `IWindowManager.isKeyguardLocked()` watcher, `EVIOCGRAB` touch + power-key isolation, zero-fork `IBatteryPropertiesRegistrar` telemetry, and TCP `:7240` binary sub-protocols), see **[docs/ARCHITECTURE_AND_PROTOCOL.md](docs/ARCHITECTURE_AND_PROTOCOL.md)**.

---

## Quick Start (Installation)

### 1. macOS (Apple Silicon &amp; Intel Universal Binary, macOS 12.0+)
1. Download **`Samport.dmg`** and **`Samport.apk`** from the [**Latest Release**](https://github.com/lechaukha12/Samport/releases/latest).
2. Open `Samport.dmg`, drag **`Samport.app`** to `/Applications`, and launch it. *(If Gatekeeper prompts on first launch, run `xattr -cr /Applications/Samport.app` once).*
3. **One-Time USB Setup**: Plug your Samsung Galaxy phone into your Mac with USB Debugging enabled **one time**. `Samport.app` automatically installs `Samport.apk`, grants `android.permission.WRITE_SECURE_SETTINGS`, starts `Fold8DeXDaemon`, and launches **Samport** on your phone.
4. **Start &amp; Connect**: On your phone, choose **`DeX`** or **`Mirror`** and tap **`Start`**. On your Mac, click **`Connect`** (works over USB-C or wirelessly over Wi-Fi LAN once unplugged).

### 2. Windows 10 / 11 &amp; Linux (Ubuntu / Debian / Fedora / Arch)
1. Ensure **Python 3.10+** and **ADB (`platform-tools`)** are installed on your PC:
   - **Windows**: `winget install Google.PlatformTools`
   - **Ubuntu / Debian**: `sudo apt install adb python3-pip`
   - **Fedora**: `sudo dnf install android-tools python3-pip`
   - **Arch Linux**: `sudo pacman -S android-tools python-pip`
2. Install dependencies and launch **Samport Desktop** (or extract `Samport-Windows-Linux.zip` from the Latest Release):
   ```bash
   pip install -r desktop/requirements.txt
   python desktop/samport_desktop.py
   ```
3. Or build a standalone single-file executable (**`dist/Samport.exe`** on Windows or **`dist/Samport-Linux-x86_64`** on Linux):
   - **Windows**: Run `desktop\build_windows.bat`
   - **Linux**: Run `chmod +x desktop/build_linux.sh && ./desktop/build_linux.sh`
4. Plug your Galaxy phone into your PC via USB **one time** to install `Samport.apk` and bootstrap the daemon, then select **`DeX | Mirror`** + tap **`Start`** on the phone and click **`Connect`** on your PC.

---

## Keyboard &amp; Mouse Shortcuts

| Shortcut (macOS) | Shortcut (Windows / Linux) | Action |
| :--- | :--- | :--- |
| **Left Click / Drag** | **Left Click / Drag** | Touch tap / drag |
| **Right Click (in DeX)** | **Right Click (in DeX)** | Native DeX Desktop Right-Click Context Menu |
| **Right Click (in Phone Mirror)** | **Right Click (in Phone Mirror)** | Android `BACK` navigation |
| **`Cmd + Right Click`** or **`Cmd + [`** | **`Ctrl + Right Click`** or **`Ctrl + [`** | Android `BACK` navigation (in any mode) |
| **Middle Click** | **Middle Click** | Android `BACK` navigation |
| **Hover Top Edge (Phone Mirror)** | — | Spring-animated frosted hover bar (Traffic Lights + foldable `Cover \| Inner`) |
| **Physical Power Key (on Phone)** | **Physical Power Key (on Phone)** | Toggles only the phone's physical OLED screen without locking the remote session |
| **2-Finger Trackpad / Wheel Scroll** | **Mouse Wheel / Touchpad Scroll** | Smooth cursor-anchored scrolling (trackpad fling + discrete/smooth physical mouse wheel) |
| **2-Finger Trackpad Pinch** | **Trackpad Pinch** | Multi-touch Pinch-to-Zoom in browsers, Gallery &amp; Maps |
| **`Cmd + C` / `Cmd + X`** | **`Ctrl + C` / `Ctrl + X`** | Copy / Cut text from phone to Desktop Clipboard |
| **`Cmd + V`** | **`Ctrl + V`** | Paste text OR image from Desktop Clipboard to phone |
| **`Cmd + Shift + S`** | **`Ctrl + Shift + S`** | Capture raw lossless PNG screenshot of phone/DeX directly into Desktop Clipboard |
| **`Cmd + Shift + C`** | **`Ctrl + Shift + C`** | Pull latest phone photo / screenshot directly into Desktop Clipboard |
| **`Cmd + Shift + U`** | **`Ctrl + Shift + U`** | Handoff active Safari / Chrome tab (or Clipboard URL) to open on phone |
| **`Cmd + A`** | **`Ctrl + A`** | Select All on phone |
| **`Cmd + Z` / `Cmd + Shift + Z`** | **`Ctrl + Z` / `Ctrl + Shift + Z`** | Undo / Redo on phone |
| **`Ctrl + Cmd + F`** | **`F11` / `Ctrl + F`** | Toggle Native Full Screen |
| **Drag &amp; Drop File(s)** | **Drag &amp; Drop File(s)** | Instant file transfer to `/sdcard/Download/` on phone |

---

## Action &amp; Diagnostic Logs

Samport writes structured, timestamped audit logs for every connection, mode switch, Keyguard unlock check, curtain event, and transport handover:

| Platform | Log Location | How to Open |
| :--- | :--- | :--- |
| **macOS** | `~/Library/Logs/Samport/samport.log` (rotates at 5 MB) | Menu Bar -> `Preferences` -> `Open Action Logs (Mac)` |
| **Windows** | `%LOCALAPPDATA%\Samport\logs\samport.log` (rotates at 5 MB) | System Tray -> `Preferences` -> `Open Action Logs` |
| **Linux** | `~/.samport/logs/samport.log` (rotates at 5 MB) | System Tray -> `Preferences` -> `Open Action Logs` |
| **Android Phone** | `/sdcard/Documents/Samport/samport_phone.log` &amp; `/data/local/tmp/samport_actions.log` (rotates at 2 MB) | Desktop Menu Bar / Tray -> `Preferences` -> `Export Phone Action Logs` (`GLOG`) |

---

## Repository Structure

```text
Samport/
├── macos/
│   ├── SamportApp.swift      # Native macOS WFD Sink, off-Main-Thread VideoToolbox/CoreAudio, WMM QoS UIBC/INPT, Auto-Res, Frameless Dashboard, Hover Bezel, SF-Symbol Menu Bar & Action Logger
│   ├── Info.plist            # macOS App Bundle metadata
│   ├── AppIcon.icns          # macOS S-ribbon iconset
│   └── build_macos.sh        # Compiles Universal (arm64 + x86_64) dist/Samport.app
├── desktop/
│   ├── samport_desktop.py    # Native Windows & Linux Desktop Client (PySide6/Qt6 + PyAV/FFmpeg + QAudioSink + Single-Connect UX + Action Logger)
│   ├── requirements.txt      # Python dependencies for Windows & Linux
│   ├── build_windows.bat     # Builds standalone dist/Samport.exe on Windows
│   └── build_linux.sh        # Builds standalone dist/Samport-Linux-x86_64 on Linux
├── android/
│   ├── AndroidManifest.xml   # Android manifest (MainActivity, Bridge, NotificationListener, Quick Tile, BootReceiver)
│   ├── res/                  # One UI Adaptive Icons & drawable resources (S-ribbon logo kit)
│   ├── src/com/fold8/dex/
│   │   ├── SamportCrypto.java              # Samport Auth v2 (AUT2 HMAC-SHA256, SAUTH UDP signing, SENC AES-256-GCM, replay cache, URL/IPv4 validators)
│   │   ├── MainActivity.java               # Passive phone UI: strictly DeX | Mirror toggle + Start / Stop button
│   │   ├── DeXController.java              # Local daemon client (SET_REMOTE_CONFIG, LOG_ACTION), USB pair-key import & NsdManager bootstrap
│   │   ├── DeXBridgeService.java           # Signed UDP LAN discovery (Port 7238) + offscreen SCRT curtain PNG renderer/uploader
│   │   ├── DeXTileService.java             # Quick Settings Tile ("Samport") toggling passive Ready state
│   │   ├── SamportNotificationService.java # Real-time NotificationListenerService + Android App Icon PNG uploader (SICO)
│   │   ├── ShareToMacActivity.java         # Android Share Sheet target ("Open on Mac / PC") for 2-way Web Handoff
│   │   ├── BootReceiver.java               # Resets stale session state & auto-starts bridge listener on device boot
│   │   └── Fold8DeXDaemon.java             # Zero-fork UID 2000 daemon (loopback UDP 127.0.0.1:7239 & AUT2-authenticated TCP :7240: WFD, Keyguard watcher, SurfaceControl Z=2B curtain, EVIOCGRAB, Continuity, GLOG)
│   └── build_android.sh      # Compiles and signs dist/Samport.apk + dist/fold8-dex-daemon.jar
├── cli/
│   └── samport-dex.py        # Standalone Python WFD Sink & diagnostic CLI controller
├── docs/
│   └── ARCHITECTURE_AND_PROTOCOL.md # Deep-dive reverse engineering & protocol spec (One UI 6–9)
└── assets/
    ├── samport-icon.png
    ├── dex-desktop-1080p60.png
    └── dex-lockscreen.png
```

---

## Building from Source

```bash
# 1. Build Android APK (dist/Samport.apk) and UID 2000 daemon (dist/fold8-dex-daemon.jar)
chmod +x android/build_android.sh macos/build_macos.sh desktop/build_linux.sh
./android/build_android.sh

# 2a. Build macOS Universal App Bundle (dist/Samport.app — arm64 + x86_64)
./macos/build_macos.sh

# 2b. Build Linux Standalone Binary (dist/Samport-Linux-x86_64)
./desktop/build_linux.sh

# 2c. Build Windows Standalone Executable (dist\Samport.exe)
desktop\build_windows.bat
```

---

## License

Released under the [MIT License](LICENSE).
