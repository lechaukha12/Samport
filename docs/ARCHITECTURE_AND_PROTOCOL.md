# Samport — Technical Architecture & One UI 6–9 Wireless DeX / Continuity Protocol Specification

This document details the reverse engineering of Samsung's native **Wireless DeX / Wi-Fi Display** stack, **iPhone-Mirroring-style passive connection & native Android OS Keyguard unlock**, **SurfaceFlinger `TRUSTED_OVERLAY` phone-only curtain & kernel `EVIOCGRAB` isolation**, **Wi-Fi WMM QoS input**, and **zero-fork Binder Continuity Suite** across **One UI 6, 7, 8, and 9 (Android 14–17)** — verified live on the **Galaxy Z Fold8 (`SM-F971B`)** and designed to run universally across flat and foldable Samsung Galaxy devices.

---

## 1. Why Legacy "DeX on PC" & Overlay Tricks Fail or Degrade on Modern One UI

### 1.1 Removal of Legacy `DeXonPC`
On older Samsung firmware (One UI 3–6), wired/wireless DeX for PC relied on `DeXonPC.apk` (`com.sec.android.app.dexonpc`) and the `/system/bin/ss_conn_daemon2` USB gadget daemon (`/dev/android_ssusbcon`).
On One UI 7, 8, and 9 (`SM-F971B` and newer flagships):
- `SEC_FLOATING_FEATURE_COMMON_CONFIG_DEX_MODE` is set to `standalone,dual,wireless,newdex` (`dexforpc` is removed).
- `com.sec.android.app.dexonpc` is completely absent from `/system`, `/product`, and `/priv-app`.
- Although `SemWifiDisplayConfig` retains a legacy `CONNECTION_TYPE_USB = 3` (`setUsbConnection`), calling it on One UI 8/9 enters a half-initialized state in `WifiDisplayController` where `disconnect()` fails to reset `mRemoteDisplayConnected`, wedging `DisplayManagerService` until reboot.

### 1.2 Why `overlay_display_devices` + `scrcpy` Is Suboptimal
Using `settings put global overlay_display_devices 1920x1080/160` creates a developer simulated display (`Display.TYPE_OVERLAY = 4`) rather than a native Wireless DeX display (`Display.TYPE_WIFI = 3`), which:
1. Leaves an unremovable simulated display window on the phone's primary screen or breaks foldable screen transitions.
2. Requires `scrcpy` running continuously over an active ADB session.
3. Does not use Samsung's hardware WFD MPEG-TS muxer, LPCM audio router, or UIBC `/dev/uhid` input channel.

---

## 2. Reverse Engineering Samsung's Native Wireless DeX Stack (One UI 6–9)

Key system components analyzed from the Galaxy Z Fold8 (`SM-F971B`, Android 17 / One UI 9.0):
- `/system/framework/services.jar` (`DisplayManagerService`, `WifiDisplayAdapter`, `WifiDisplayController`, `DisplayGroupAllocator`, `LogicalDisplayMapper`, `DisplayControl`, `InputMethodManagerService`, `WindowManagerService`)
- `/system/framework/framework.jar` (`IDisplayManager`, `SemWifiDisplayConfig`, `RemoteDisplay`, `SurfaceControl`, `IBatteryPropertiesRegistrar`, `IWindowManager`)
- `/system/framework/uibc_java.jar` (`com.samsung.android.wfd.WFDUibcManager`, `DeXMode`, `WFDMode`)
- `/system/priv-app/TouchWizHome_2017/TouchWizHome_2017.apk` (`[DMS_UI]WifiDisplayConnector`)
- `/system/lib64/libremotedisplay_wfd.so` (`android::WifiDisplaySource`, `android::TSPacketizer`)
- `/system/lib64/libsecuibc.so` &amp; `/system/lib64/libuibc.so` (`android::UIBCServerSession`, `android::UIBCInputInjector`, `android::HIDInputDevice`)

### 2.1 How One UI Activates Desktop Mode on a Wi-Fi Display
In `com.android.server.display.DisplayGroupAllocator`:
```java
public final boolean isDesktopModeSupportedOnDisplayLocked(LogicalDisplay logicalDisplay, int displayType) {
    if (!this.mCanDeviceEnterDesktopMode) return false;
    if (displayType == 1) return this.mCanDefaultDisplayEnterDesktopMode;
    if (displayType == 2 || displayType == 4
        || (displayType == 3 && (logicalDisplay.getDisplayInfoLocked().flags & 67108864) != 0)
        || (CoreRune.DW_SUPPORT_VIRTUAL_SECONDARY_DISPLAYS && displayType == 5)) {
        return logicalDisplay.mCanHostTasks;
    }
    return false;
}
```
And in `com.android.server.display.WifiDisplayAdapter.addDisplayDeviceLocked`:
```java
if (wifiDisplay.getMode() == 2) { // MODE_WIRELESS_DEX = 2
    flags = 67108864 | ((1048704 | flags) & (~64)); // Sets 0x04000000 (FLAG_WIRELESS_DEX)
}
```
A Wi-Fi Display (`Display.TYPE_WIFI = 3`) enters **Samsung DeX Desktop Mode** if and only if its `SemWifiDisplayConfig` carries `mode = 2` (`MODE_WIRELESS_DEX`). Passing `mode = 0` (`MODE_DEFAULT`) mirrors `Display 0` directly through the exact same hardware pipeline (**Phone Mirror mode**).

### 2.2 Bypassing Wi-Fi Direct (802.11 P2P) Using `CONNECTION_TYPE_AP = 2`
In `WifiDisplayAdapter.java`, Samsung's `WifiDisplayController` supports **`connectionType = 2` (`CONNECTION_TYPE_AP` — standard Wi-Fi LAN / infrastructure TCP/IP)** combined with either `mode = 2` (DeX) or `mode = 0` (Phone Mirror):
```java
if (config.getConnectionType() == 2 || config.getConnectionType() == 3) {
    mRemoteDisplayInterface = config.getIpAddress() + ":7236";
    wifiDisplay.setMode(config.getMode());
    mRemoteDisplay = RemoteDisplay.listen(mRemoteDisplayInterface, ...);
}
```
Because macOS locks out standard 802.11 Wi-Fi Direct P2P in favor of Apple AWDL, using `CONNECTION_TYPE_AP = 2` lets `libremotedisplay_wfd.so` (`WifiDisplaySource`) bind directly to `<phone_wifi_ip>:7236` (Wi-Fi LAN) or `127.0.0.1:7236` (wired USB-C tunnel) with zero P2P pairing required.

### 2.3 Dynamic Binder Transaction Resolution Across One UI 6 / 7 / 8 / 9
`IDisplayManager$Stub` transaction indices vary across One UI / Android releases. At startup, `Fold8DeXDaemon` dynamically resolves:
- `IDisplayManager$Stub.TRANSACTION_connectWifiDisplayWithConfig` (fallback `33` on One UI 8/9)
- `IDisplayManager$Stub.TRANSACTION_disconnectWifiDisplay` (fallback `15` on One UI 8/9)

And invokes `service call display <sTxConnectWifiDisplayWithConfig>` with the exact `SemWifiDisplayConfig.writeToParcel` layout:
1. `i32 1`: Non-null typed object marker (`SemWifiDisplayConfig`)
2. `s16 "02:11:22:33:44:55"`: `mP2pMacAddress`
3. `s16 "<listenIP>"`: `mIpAddress` (`<phone_wifi_ip>` for Wi-Fi LAN, `127.0.0.1` for USB-C)
4. `s16 "7236"`: `mPort`
5. `s16 "<sinkName>"`: `mDeviceName` (`"Samport DeX"` or `"Samport Mirror"`)
6. `i32 2`: `mConnectionType = 2` (`CONNECTION_TYPE_AP`)
7. `i32 0`: `mFlags = 0`
8. `i32 <wfdMode>`: `mMode` (`2` = DeX, `0` = Phone Mirror)
9. `i32 4` followed by `"initparams"` entries (`connection-type=2`, `mode=<wfdMode>`, `frequency=5180`, `high_resolution_mode=true`), `"getparams"` (`0`), and `"setparams"` (`0`)
10. `null`: `IWifiDisplayConnectionCallback`

Clean teardown calls `service call display <sTxDisconnectWifiDisplay>`.

---

## 3. Passive Phone Host &amp; WFD RTSP Handshake (TCP Port 7236)

### 3.1 Passive Phone Host State Machine (`SET_REMOTE_CONFIG` / `GET_REMOTE_CONFIG`)
To match Apple iPhone Mirroring's mental model, the phone acts purely as a passive host:
1. On the phone, `MainActivity` (and `DeXTileService`) shows only the **`DeX | Mirror`** toggle and a single **`Start` / `Stop`** button.
2. Tapping **`Start`** sends `SET_REMOTE_CONFIG:1:<mode>` (`mode = 2` DeX, `0` Mirror) to `Fold8DeXDaemon` on `127.0.0.1:7240` (persisted in `/data/local/tmp/samport_state.conf`). No remote session is initiated from the phone.
3. On the desktop, clicking the single **`Connect`** button queries `GET_REMOTE_CONFIG` (with short retry backoff over newly-forwarded USB ports):
   - If the phone responds `REMOTE_CONFIG:0:<mode>`, the desktop aborts cleanly and prompts the user to tap **Start** on the phone.
   - If the phone responds `REMOTE_CONFIG:1:<mode>`, the desktop immediately starts `START_WFD_DEX:<ip>:<mode>[:WxH]:<USB|WIFI>` using the phone's selected mode.

### 3.2 RTSP M1–M7 Negotiation (`libremotedisplay_wfd.so`)
Once the desktop connects as a TCP client to `<connectHost>:7236`, `libremotedisplay_wfd.so` executes the WFD RTSP state machine (`M1` through `M7`):

1. **M1 (`Source -> Sink`)**: `OPTIONS * RTSP/1.0` -> Sink replies `200 OK` with `Public: org.wfa.wfd1.0, GET_PARAMETER, SET_PARAMETER`.
2. **M2 (`Sink -> Source`)**: `OPTIONS * RTSP/1.0` with `Require: org.wfa.wfd1.0` -> Source replies `200 OK`.
3. **M3 (`Source -> Sink`)**: `GET_PARAMETER` requesting capabilities. Sink advertises **H.264 High Profile Level 5.2 (`3f`)** covering 1080p60, 1440p60 QHD, and 4K30:
   ```http
   wfd_video_formats: 38 00 03 3f 003fffff ffffffff 0003ffff 00 0000 0000 00 none none
   wfd_audio_codecs: LPCM 00000002 00
   wfd_client_rtp_ports: RTP/AVP/TCP;unicast 19000 0 mode=play
   wfd_content_protection: none
   wfd_uibc_capability: input_category_list=GENERIC, HIDC;generic_cap_list=Keyboard, Mouse, SingleTouch, MultiTouch;hidc_cap_list=Keyboard/USB, Mouse/USB, SingleTouch/USB, MultiTouch/USB;port=none
   wfd_sec_screensharing: yes
   wfd_sec_portrait_display: disable
   wfd_sec_rotation: none
   wfd_sec_hw_rotation: none
   wfd_sec_framerate: 60
   ```
4. **M4 (`Source -> Sink`)**: `SET_PARAMETER` negotiates `RTP/AVP/TCP;unicast 19000 0 mode=play` (causing `WifiDisplaySource` to connect as a TCP client to desktop port `19000`) and reports the phone's UIBC TCP port (`port=4321`).
5. **M5 (`Source -> Sink`)**: `SET_PARAMETER` with `wfd_trigger_method: SETUP`.
6. **M6 (`Sink -> Source`)**: `SETUP rtsp://<phoneIP>/wfd1.0/streamid=0` with `Transport: RTP/AVP/TCP;unicast;client_port=19000`. Source connects to desktop port `19000` and returns `Session: <id>;timeout=30`; desktop connects to `uibcPort`.
7. **M7 (`Sink -> Source`)**: `PLAY rtsp://<phoneIP>/wfd1.0/streamid=0`. A dedicated RTSP keep-alive thread answers periodic `GET_PARAMETER` heartbeats with `200 OK` so the 30-second RTSP session never times out.

---

## 4. Media Demuxing, Auto Display Resolution &amp; Video/Audio Pipeline

### 4.1 RFC 4571 Framing &amp; RTP Header (TCP Port 19000)
Over TCP port `19000`, each packet follows **RFC 4571**:
- **2-byte Big-Endian length** `L`
- **12-byte RTP header** (Payload Type `33` = `MP2T`)
- **`L - 12` bytes of MPEG-TS payload** (`N × 188-byte` packets, typically `7 × 188 = 1316` bytes)

### 4.2 Auto Display Resolution &amp; Transport-Aware `wfdconfig.txt` Tuning (PID `0x1011`)
For DeX mode (`mode = 2`), Samport defaults to **`Auto`** resolution (`resolveAutoDexResolution()`):
- Queries the active computer screen's true physical pixel dimensions (`NSScreen.frame × backingScaleFactor` on macOS; `QScreen.size() × devicePixelRatio()` on Windows/Linux).
- Displays with **physical width `>= 3400px` or physical height `>= 2000px`** (e.g. 5K Studio Display, 4K monitors, 16" MacBook Pro Retina) automatically negotiate **`2560×1440 @ 60fps` (QHD)** — providing exact 2× integer scaling on 5K monitors with crisp text and full 60 fps fluidity.
- Standard laptops and 1080p monitors automatically negotiate **`1920×1080 @ 60fps`**.
- Manual overrides (`1080p60`, `1440p60`, `4K30`) are available in Menu Bar / Tray -> `Preferences -> DeX Resolution`.

Before starting WFD, `Fold8DeXDaemon` writes `/sdcard/Documents/wfd/wfdconfig.txt` (`video_codec R1_H.264`, `audio_codec LPCM`, `hdcp 0`, `r2 0`) with **transport-aware bitrate &amp; QP ceilings** to maximize wired sharpness while preventing Wi-Fi TCP bufferbloat:

| Resolution | Wired USB-C (`bitrate_min / init / max`, `QP`) | Wi-Fi LAN (`bitrate_min / init / max`, `QP`) |
| :--- | :--- | :--- |
| **`1920×1080 @ 60fps`** | `23 / 32 / 42 Mbps`, `QP 8–18` | `10 / 16 / 22 Mbps`, `QP 12–23` |
| **`2560×1440 @ 60fps`** | `28 / 40 / 54 Mbps`, `QP 8–18` | `14 / 20 / 30 Mbps`, `QP 12–24` |
| **`3840×2160 @ 30fps`** | `34 / 46 / 62 Mbps`, `QP 9–20` | `18 / 26 / 36 Mbps`, `QP 13–25` |

### 4.3 Low-Latency Rendering Pipeline (macOS &amp; Windows/Linux)
- **PID `0x1011` (`4113`)** carries PES packets of H.264 Annex-B NAL units.
- On macOS, SPS (`7`) and PPS (`8`) construct a `CMVideoFormatDescription`, VCL slices (`1`/`5`) are converted to 4-byte AVCC framing, and `CMSampleBuffer` is enqueued **directly on the `.userInteractive` demuxer thread** (never marshaled through the macOS Main Thread) into `AVSampleBufferDisplayLayer` with `kCMSampleAttachmentKey_DisplayImmediately`.
- The display layer automatically flushes on `formatUpdated` or `.failed` status and sets `magnificationFilter = .linear`, `minificationFilter = .trilinear`, `allowsEdgeAntialiasing = false`, and `shouldRasterize = false` for sharp text rendering on Retina/5K displays.

### 4.4 Audio Track (MPEG-TS PID `0x1100` — WFD LPCM 48 kHz Stereo)
- **PID `0x1100` (`4352`)** carries PES packets (`00 00 01 BD`) containing a **4-byte WFD LPCM sub-header** (`a0 06 00 11`) followed by **`1920` bytes (10 ms) of 48 kHz 16-bit Big-Endian Signed Integer Stereo PCM**.
- On macOS, `LPCMAudioPlayer` streams these slices directly into `AudioQueueNewOutput` (`kLinearPCMFormatFlagIsBigEndian`). On Windows/Linux, `samport_desktop.py` byte-swaps to Little-Endian PCM and feeds `Qt6 QAudioSink` (`WASAPI` / `PipeWire` / `PulseAudio`).

---

## 5. UIBC Input Protocol (`libsecuibc.so`), Wi-Fi WMM QoS &amp; Virtual USB Keyboard

### 5.1 Wi-Fi WMM Voice QoS &amp; Input Coalescing
Over Wi-Fi LAN, high-bitrate H.264 video TCP frames compete with small interactive mouse/touch packets in router and NIC TX queues. Samport eliminates Wi-Fi mouse jitter through four mechanisms:
1. **WMM Voice / DSCP EF Marking**: Both `UIBCClient` and `DaemonInputClient` (`INPT` persistent TCP socket) set `TCP_NODELAY`, `SO_NET_SERVICE_TYPE = NET_SERVICE_TYPE_VO` (macOS), and `IP_TOS = 0xB8` (DSCP Expedited Forwarding -> Wi-Fi WMM `AC_VO`), matched by `sock.setTrafficClass(0xB8)` inside `Fold8DeXDaemon`.
2. **Latest-Wins Coalescing**: `mouseDragged` and `scrollWheel` events coalesce pending moves/deltas on a lock-protected slot so stale intermediate coordinates never pile up behind a Wi-Fi stall.
3. **Click/Drag Hover Suppression**: `ACTION_HOVER_MOVE` packets are suppressed while any mouse button is held down or while the window is not key (`.activeInKeyWindow`), preventing hover events from fighting active clicks/drags.
4. **Physical Mouse Wheel Detection (including Logi Options+ / Mos / MX Master)**: Smooth-scroll drivers emit `hasPreciseScrollingDeltas = true` with empty `phase` &amp; `momentumPhase`. Samport classifies `!hasPreciseScrollingDeltas || (phase.isEmpty && momentumPhase.isEmpty)` as a physical mouse wheel and routes it via `INPT` type `2` (`ACTION_SCROLL`, `SOURCE_MOUSE`), while true 2-finger trackpad gestures use cursor-anchored UIBC touch drags with Android `OverScroller` inertial fling.

### 5.2 Generic Touch / Mouse Event (`inputCategory = 0`, `typeId = 0 / 1 / 2`)
14-byte packet:
```text
Offset  Size  Description
0       2     UIBC Header: 0x00 0x00 (Version=0, TimestampFlag=0, InputCategory=0 GENERIC)
2       2     Total Packet Length (Big-Endian UInt16 = 14)
4       1     Generic IE ID: 0 = Down, 1 = Up, 2 = Move (Hover or Drag)
5       2     Generic IE Payload Length (Big-Endian UInt16 = 6)
7       1     Number of Pointers = 1
8       1     Pointer ID = 0
9       2     X Coordinate (Big-Endian UInt16, 0..videoWidth-1)
11      2     Y Coordinate (Big-Endian UInt16, 0..videoHeight-1)
13      1     Zero Padding (0x00)
```
> **DeX Standby Wake**: When Wireless DeX (`mode = 2`) starts while the phone is locked, sending a single UIBC tap at the center of the DeX frame after 1.1s dismisses the DeX standby prompt automatically.

### 5.3 Generic Key Event (`typeId = 3` KeyDown, `typeId = 4` KeyUp)
10-byte packet (`[0x00, 0x00, 0x00, 10, typeId, 0x00, 5, 0x00, keyHi, keyLo]`).

### 5.4 Virtual USB HID Keyboard (`"DeX keyboard"` via `/dev/uhid`) &amp; Local IME Policy
- Immediately after connecting to UIBC, Samport sends an 18-byte `HIDC` (`inputCategory = 1`) USB Boot Keyboard Input Report packet:
  ```text
  [0x00, 0x01, 0x00, 18, 0x01 (USB), 0x00 (Keyboard), 0x00 (InputReport), 0x00, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0x00]
  ```
- `libsecuibc.so` registers a real kernel `/dev/uhid` device named **`"DeX keyboard"`**. Paired with `touch_keyboard = 1`, `keyboard_dex = 1`, and `show_ime_with_hard_keyboard = 0` (restored to `1` on disconnect), `InputMethodManagerService` keeps IME policy strictly local and never wakes `Display 0` or opens the on-screen soft keyboard.

---

## 6. Phone Mirror Mode (`mode = 0`): Native Keyguard Unlock, SurfaceFlinger `TRUSTED_OVERLAY` Curtain &amp; `EVIOCGRAB`

### 6.1 Edge-to-Edge Zero-Pillarbox Cropping &amp; Floating Hover Bar (macOS)
- In `mode = 0`, `libremotedisplay_wfd.so` pillarboxes `Display 0` (`w × h`) inside the `1920 × 1080` stream with `pillarBox = (1920 - (w * 1080 / h)) / 2`.
- Samport queries `GET_PHONE_DISPLAY_SIZE`, locks window aspect ratio to `w : h`, expands `AVSampleBufferDisplayLayer` horizontally (`layerW = layerH * 16 / 9`, `masksToBounds = true`) to crop 100% of pillarbox bars, and maps UIBC touch coordinates relative to `displayLayer.frame` for 1:1 accuracy.
- On macOS, **Phone Mirror** uses a borderless transparent window containing `PhoneMirrorHoverRootView`:
  - The phone display sits inside a rounded bezel container (`cornerRadius = 22pt`) positioned below a dedicated **`34pt` transparent top slot**.
  - `PhoneMirrorHoverHeaderView` (`NSVisualEffectView` `.hudWindow`) stays hidden (`alpha = 0`) until the pointer enters the top edge hover zone, then animates cleanly into the `34pt` slot above the bezel using `CASpringAnimation` — displaying the 3 native traffic light buttons (and `Cover | Inner` pill on foldables) with **0% overlap over the Android status bar**.
  - On flat Samsung devices (`sIsFoldableDevice == 0`), the `Cover | Inner` pill is automatically hidden.

### 6.2 Continuous Native Android OS Lifecycle Watcher (`IPowerManager.isInteractive()` + `IWindowManager.isKeyguardLocked()`)
When starting **Phone Mirror (`mode = 0`)**:
1. `Fold8DeXDaemon` wakes the physical display (`input keyevent 224`) — it **never** calls `wm dismiss-keyguard` and **never** spawns a custom authentication activity.
2. A continuous **`SamportMirrorLifecycleWatcher`** thread runs for the entire Mirror session generation (`sWfdSessionGeneration == expectedGen`), polling zero-fork Binder handles `IPowerManager.isInteractive()` and `IWindowManager.isKeyguardLocked()` every `250 ms`:
   - **While sleeping, Dozing/AOD, or locked (`!awake || locked`)**: Immediately releases **all** `EVIOCGRAB` locks (both touchscreens and `pmic_pwrkey`) and hides `SamportMirrorCurtain`, so the user always retains 100% native physical wake & Fingerprint / Face / PIN unlock on Android's real Lockscreen (even under strict Device Admin `maximumTimeToLock` policies that force `mStayOn=false`).
   - **While awake & unlocked (`awake && !locked`)**: Automatically raises `SamportMirrorCurtain` + `EVIOCGRAB`, and detects mid-session fold/unfold display dimension changes to resize the curtain seamlessly.
3. **Active PC User-Activity Keep-Awake (`INPT` type `4`)**: When the desktop user actively clicks, drags, scrolls, or types during Mirror, the desktop sends a throttled `INPT` type `4` heartbeat (at most once per 8s) so `Fold8DeXDaemon` calls zero-fork `IPowerManager.userActivity()` to keep the display awake while actively used, while still allowing normal Android sleep & lock when genuinely idle. Desktop users can also trigger `WAKE_PHONE` from Menu Bar -> `Utilities -> Wake Phone Screen`.

### 6.3 Direct `SurfaceControl` Phone-Only Curtain (`Z = 2,000,000,000`, `TRUSTED_OVERLAY`, `SCRT`)
Rather than relying on `TYPE_APPLICATION_OVERLAY` (which requires `SYSTEM_ALERT_WINDOW` and can be obscured by system bars), `Fold8DeXDaemon` creates a native **`SurfaceControl` BufferStateLayer** directly in `SurfaceFlinger`:
- **Z-Layer**: `2,000,000,000` (above apps, status bar, and navigation bar on the physical panel).
- **Phone-Only Visibility**: Sets `SurfaceControl.Transaction.setMetadata(sc, 32, 1)` (`METADATA_SEC_INTERNAL_ONLY = 32 -> 1`, causing `SurfaceFlinger` `outputFilter{toInternalDisplay: true}` so the curtain is rendered **exclusively on the physical phone panel** and is **100% invisible** in the WFD stream sent to Mac/PC).
- **Android 12+ Untrusted Touch Fix (`TRUSTED_OVERLAY`)**: Calls `tx.setTrustedOverlay(sc, true)` (with fallback `TrustedOverlay.ENABLED = 2`), setting `inputConfig = NO_INPUT_CHANNEL | TRUSTED_OVERLAY` in `InputDispatcher` so Android never drops remote Mac/PC UIBC touches under the curtain.
- **APK Offscreen PNG Blit (`SCRT`)**: Because standalone `app_process` lacks an Android `Application` typeface context (triggering `libhwui` `gDefaultTypeface` assertions if calling `Canvas.drawText`), `DeXBridgeService` renders the full-bleed S-ribbon logo, localized status copy, and **"Disconnect"** pill offscreen inside the APK process and uploads the PNG over TCP `127.0.0.1:7240` (`SCRT`) for `Fold8DeXDaemon` to blit onto the `SurfaceControl` buffer (with a pure vector fallback if no `SCRT` bitmap has been uploaded yet).

### 6.4 Kernel-Level Touch &amp; Power-Key Isolation (`EVIOCGRAB`)
Because `Fold8DeXDaemon` runs as `uid = 2000 (shell)` with supplementary group `1004 (input)`, it invokes Linux `EVIOCGRAB` (`0x40044590`) via `android.system.Os.ioctlInt(fd, 0x40044590)` on two device classes:
1. **Physical Touchscreens** (`/dev/input/eventX` matching `sec_touchscreen` / `sec_touchscreen2`, explicitly excluding `Smart View input device`):
   - **Zero accidental physical touches**: Android `InputFlinger` receives zero physical finger events while mirroring, while `Smart View input device` remains ungrabbed for 100% responsive Mac/PC UIBC input.
   - **10-Slot evdev Protocol B Tap-Only "Disconnect" Detection w/ Visual Feedback**: A blocking `read()` thread (0.0% idle CPU) tracks all 10 multi-touch slots (`ABS_MT_SLOT = 0x2f`) independently, renders an immediate pressed-state highlight on `SamportMirrorCurtain` when a finger touches down on the **"Disconnect"** pill, rejects edge/bottom swipes, logs every tap diagnostic (`[CURTAIN_TOUCH]`), and stops strictly its own session generation (`stopWfdSessionInternal(expectedGen)`) so stale callbacks can never terminate a newer session. Whenever a new `START_WFD_DEX` increments `sWfdSessionGeneration`, grab readers are rebuilt cleanly for the new generation (`sTouchGrabGeneration`).
   - **Unrestricted PC Mirror Control**: `Fold8DeXDaemon` does **not** apply global `IStatusBarService.disable()` flags to Display 0, ensuring PC Home/Recents/Notification Shade gestures remain 100% functional in Mirror mode while `EVIOCGRAB` isolates physical phone touches. All Display 0 `INPT` events are clamped strictly inside `[0 .. W-1] × [0 .. H-1]` and tagged with `MotionFlag::FROM_WFD` (`0x08000000`) to bypass Samsung's `INTERNAL_PRESENTATION_ONLY` `BlackScreenView`, and 60 Hz mouse hover (`ACTION_HOVER_MOVE`) is restricted to DeX external displays (`displayId > 0`).
2. **Physical Power Key (`pmic_pwrkey` / `gpio_keys`)**:
   - Captures `EV_KEY` `KEY_POWER` (`0x74`) so pressing the phone's physical Power button toggles **only** the physical OLED display power state (`DisplayControl.setDisplayPowerMode` OFF/ON) without triggering Android's global sleep/lockscreen or interrupting the live Mac/PC remote session.
3. **Kernel-Guaranteed Crash Safety**: Closing the file descriptors (or even `SIGKILL`) causes the Linux kernel to release all `EVIOCGRAB` locks automatically.

### 6.5 Full-Scale 0 dB `r_submix` Audio in Phone Mirror
- In `mode = 0`, Samsung's `DesktopModeHelper` defaults to `l_dex_key;path=none`, scaling `r_submix` by speaker volume.
- `Fold8DeXDaemon` calls `AudioSystem.setParameters("screen_state=on")`, `SemAudioSystem.setPolicyParameters("l_dex_key;path=dex")`, `IAudioService.forceRemoteSubmixFullVolume(true, token)`, and sets `STREAM_MUSIC` on `AUDIO_DEVICE_OUT_REMOTE_SUBMIX` (`25`) to `15/15`, restoring the user's original speaker volume on `STOP_WFD_DEX`.

---

## 7. Automatic Wireless (Wi-Fi LAN) ↔ Wired (USB-C) Transport

- **Pure Wi-Fi LAN Mode (Zero ADB)**: When no USB cable is plugged in, the desktop discovers the phone over UDP `:7238` (`MAC_DISCOVER` -> `FOLD8_APK_HERE:<ip>:<hasPerm>:<daemonAlive>:<active>`) or pings cached `<phoneIP>:7240` directly, checks `GET_REMOTE_CONFIG`, sends `START_WFD_DEX`, and connects RTSP to `<phoneIP>:7236`. If the daemon isn't running yet (e.g. post-reboot), it falls back to `MAC_REQUEST_START` on UDP `:7238` so `Samport.apk` bootstraps it automatically.
- **Wired USB-C Tunnel**: When a physical USB-C data cable is detected, RTSP (`7236`), RTP-over-TCP (`19000`), UIBC, and Daemon TCP (`7240`) tunnel over `127.0.0.1` via USB-C.
- **Live Hot-Plug &amp; Hot-Unplug Handover**: Plugging or unplugging USB-C mid-session migrates the live session seamlessly between USB-C and Wi-Fi LAN while preserving window geometry.

---

## 8. Samport Auth v2 Security, TCP `:7240` Protocol, Action Audit Logging &amp; Zero-Fork Thermal Architecture

`Fold8DeXDaemon` runs persistently in RAM under `uid = 2000` (`com.android.shell`), listening on **loopback-only UDP `127.0.0.1:7239`** and **authenticated TCP `0.0.0.0:7240`**.

### 8.1 Samport Auth v2 (Key Provisioning, Wire Authentication &amp; Encryption)
All cross-device control, telemetry, notification, clipboard, and handoff traffic is authenticated (and sensitive UDP pushes encrypted) using a 256-bit shared pairing key (`pair_key`, 64 lowercase hex characters):

- **USB-C One-Time Key Provisioning (Multi-PC Support)**: During the one-time USB-C setup, each desktop generates a 32-byte CSPRNG key stored locally with `0600` permissions (`~/Library/Application Support/Samport/pair_key` on macOS; `%LOCALAPPDATA%\Samport\pair_key` on Windows; `~/.config/samport/pair_key` on Linux). The key is merged (MRU deduplicated, up to 8 trusted computers) into `/data/local/tmp/samport_pair.key` (`chmod 600`) for `Fold8DeXDaemon`, and only when a new key is added or the APK is installed is it staged to app-private storage (`getExternalFilesDir(null)/.pair_key.tmp`), imported by `DeXController` into `MODE_PRIVATE` `SharedPreferences` (`android:allowBackup="false"`), and immediately wiped/deleted.
- **TCP `:7240` `AUT2` Envelope (HMAC-SHA256 + Replay Protection)**:
  - Binary sub-protocols (`INPT`, `FILE`, `SCRN`, `GIMG`, `PIMG`, `GICO`, `GLOG`, `SCRT`, `SICO`):
    `AUT2 (4B) || tsSec (8B BE int64) || nonce (16B) || innerMagic (4B) || HMAC-SHA256(key, "SAMPORT-TCP-V2" || tsSec || nonce || innerMagic)`
  - Text `CMD\n` sub-protocol:
    `AUT2 (4B) || tsSec (8B BE int64) || nonce (16B) || "CMD\n" (4B) || cmdLen (4B BE uint32) || cmdUtf8 || HMAC-SHA256(key, "SAMPORT-TCP-V2" || tsSec || nonce || "CMD\n" || cmdLen || cmdUtf8)`
  - Unauthenticated LAN connections are immediately rejected (`ERR:AUTH_REQUIRED` / `ERR:AUTH_FAILED`). Timestamps outside ±120s or duplicate nonces in the rolling replay cache are dropped.
- **UDP `:7238` &amp; Loopback `127.0.0.1:7239` `SAUTH:` Envelope**:
  - Format: `SAUTH:<tsSec>:<nonceHex16>:<hmacHex64>:<payload>`, where HMAC-SHA256 is computed over `"SAMPORT-UDP-V2:<tsSec>:<nonceHex16>:<payload>"`.
  - UDP `:7239` is bound strictly to `127.0.0.1` and accepts only an explicit loopback allowlist (`RENDER_CURTAIN`, `PHONE_CURTAIN_STOPPED`, `PHONE_OVERLAY_DISCONNECT`, `PUSH_NOTIF:`, `PUSH_HANDOFF_URL:`, `STOP_WFD_DEX`, `MAC_DEX_DISCONNECTED`, `SET_REMOTE_CONFIG:`, `LOG_ACTION:`).
  - `DeXBridgeService` (`:7238`) no longer acts as an arbitrary command relay to `:7239` and accepts only signed `SAUTH:` packets from the paired desktop (plus loopback-only internal curtain/overlay intents).
- **UDP `:7237` `SENC:` Encrypted Unicast Push (AES-256-GCM)**:
  - Format: `SENC:<base64(iv12 || ciphertext || tag16)>`, AES-256-GCM with AAD `"SAMPORT-UDP-ENC-V2"` and plaintext `"<tsSec>:<nonceHex8>:<payload>"`.
  - Notifications, handoff URLs, and disconnect events are sent **exclusively via encrypted unicast** to the authenticated paired desktop IP (`sPairedDesktopIP:7237`) — never broadcast in plaintext to `255.255.255.255`.
- **Command-Execution &amp; URL Hardening**:
  - All daemon actions that accept parameters (`FILE` MediaScanner, `OPEN_URL`, `OPEN_APP`, `START_WFD_DEX`, `REJECT_SMS`, `PIMG`) invoke binaries directly via `ProcessBuilder` (`execve` argv arrays) with strict validation (`isValidIPv4`, `isValidHttpUrl`, package-name regex) and zero `/system/bin/sh -c` interpolation.
  - Desktop &amp; Android handoff URLs strictly require `http://` or `https://` with valid host and reject whitespace, control characters, and non-HTTP schemes (`file://`, `smb://`, `javascript:`, etc.).

### 8.2 TCP `:7240` Binary &amp; Text Sub-Protocols
Every TCP connection to `:7240` is wrapped in the `AUT2` authentication header carrying an inner 4-byte ASCII magic:

| Magic | Direction | Purpose |
| :--- | :--- | :--- |
| `CMD\n` | Bidirectional | Line-delimited control protocol (`PING`, `SET_REMOTE_CONFIG`, `GET_REMOTE_CONFIG`, `GET_KEYGUARD_LOCKED`, `WAKE_PHONE`, `LOG_ACTION`, `START_WFD_DEX`, `STOP_WFD_DEX`, `SET_FOLD_SCREEN`, `GET_PHONE_DISPLAY_SIZE`, `GET_DEVICE_INFO`, `GET_CONTINUITY_STATE`, `SET_CLIP`, `GET_CLIP`, `PASTE_CLIP`, `COPY_CLIP`, `CUT_CLIP`, `SELECT_ALL`, `UNDO`, `REDO`, `COMMIT_TEXT`, `KEYEVENT`, `RIGHT_CLICK`, `MOUSE_HOVER`, `MOUSE_SCROLL`, `PUSH_NOTIF`, `PUSH_HANDOFF_URL`, `TOGGLE_HOTSPOT`, `SET_DND`, `RING_PHONE`, `MEDIA_CTRL`, `CALL_ACTION`, `OPEN_URL`, `GET_BROWSER_URL`, `OPEN_APP`). |
| `INPT` | Desktop -> Phone | Persistent `TCP_NODELAY` + `IP_TOS 0xB8` (WMM AC_VO) 17-byte binary input stream (`[type:1B, nx:4B, ny:4B, vx:4B, vy:4B]`): `1 = ACTION_HOVER_MOVE` (DeX desktop 60 Hz pointer hover), `2 = ACTION_SCROLL` (physical mouse wheel via `AXIS_VSCROLL`/`AXIS_HSCROLL`, `SOURCE_MOUSE`), `3 = BUTTON_SECONDARY` right-click, `4 = USER_ACTIVITY_POKE` (throttled 8s keep-awake heartbeat on active Mirror click/drag/key). |
| `SCRT` | APK -> Daemon | `DeXBridgeService` uploads pre-rendered full-bleed curtain PNG (`w(4B)` + `h(4B)` + `pngLen(4B)` + `pngBytes`) for `Fold8DeXDaemon` to blit onto the `SurfaceControl` Z=2B layer. |
| `GLOG` | Phone -> Desktop | Exports the phone's rotating action audit log (`/sdcard/Documents/Samport/samport_phone.log` / `/data/local/tmp/samport_actions.log`) as `OKLG` + `len(4B)` + UTF-8 bytes so the desktop user can inspect or attach phone logs in 1 click. |
| `FILE` | Desktop -> Phone | Drag-and-Drop file streaming (`nameLen(4B)` + `nameUtf8` + `fileSize(8B)` + raw bytes -> `/sdcard/Download/<name>` + MediaScanner broadcast). |
| `SCRN` | Phone -> Desktop | 1-Click lossless PNG screenshot (`screencap -p -d <displayId>`) returned as `OKIM` + `len(4B)` + raw PNG bytes. |
| `GIMG` | Phone -> Desktop | Pulls latest phone screenshot/camera photo directly to Desktop Clipboard (`OKIM` + `len(4B)` + image bytes). |
| `PIMG` | Desktop -> Phone | Pastes Desktop Clipboard PNG/TIFF image into `/sdcard/Pictures/Samport/` and indexes it in Gallery. |
| `SICO` | APK -> Daemon | `SamportNotificationService` uploads rendered Android app launcher icon PNGs (`pkgLen` + `pkg` + `pngLen` + `pngBytes`) into the daemon's in-memory `sAppIconCache` (up to 80 packages). |
| `GICO` | Phone -> Desktop | Desktop fetches the cached real Android app icon PNG by package name and attaches it as a `UNNotificationAttachment` to macOS native notifications (`UNUserNotificationCenter`). |

### 8.3 Native Notification Sync Pipeline
1. `SamportNotificationService` (`NotificationListenerService`, auto-granted via `cmd notification allow_listener`) receives `onNotificationPosted`.
2. It uploads the source app's rendered launcher icon PNG once via authenticated `AUT2` + `SICO` (caching the package only after receiving `OK:ICON`), and forwards the payload (`appName:title:body::pkg`) strictly to `127.0.0.1:7239` via signed `SAUTH:` `PUSH_NOTIF:` (zero LAN broadcast).
3. `Fold8DeXDaemon` pushes the notification to the paired desktop IP over AES-256-GCM encrypted UDP `:7237` (`SENC:`) and retains a bounded 16-slot FIFO queue for `GET_CONTINUITY_STATE`.
4. On macOS, `SamportApp.swift` decrypts `SENC:`, fetches the real app icon via `AUT2` + `GICO`, attaches it as a `UNNotificationAttachment`, and delivers a single unified native **`UNUserNotificationCenter`** notification (clicking the notification sends `OPEN_APP:<base64Pkg>` to launch that app on the phone).

### 8.4 Unified Rotating Action Audit Logs
- **macOS (`SamportLogger`)**: Serialized `.utility` queue writing `[YYYY-MM-DD HH:mm:ss.SSS] [CATEGORY] message` to `~/Library/Logs/Samport/samport.log` (auto-rotates to `samport.log.1` at 5 MB).
- **Windows / Linux (`samport_desktop.py`)**: Writes identical structured logs to `%LOCALAPPDATA%\Samport\logs\samport.log` (Windows) or `~/.samport/logs/samport.log` (Linux), rotating at 5 MB.
- **Android (`Fold8DeXDaemon.logAction` + `LOG_ACTION:`)**: Appends both APK UI actions and daemon WFD/Keyguard/Curtain/EVIOCGRAB events to `/sdcard/Documents/Samport/samport_phone.log` and `/data/local/tmp/samport_actions.log` (rotates at 2 MB), pullable from Desktop via `GLOG`.

### 8.5 Zero-Fork Thermal &amp; Battery Engineering (`0.0%` Idle CPU)
Earlier prototypes polled Android state by spawning `dumpsys` child shells every few seconds, which could warm the phone during idle periods and fail under SELinux restrictions on sysfs battery nodes. `Fold8DeXDaemon` eliminates shell-fork overhead:
- **Accurate Battery % &amp; Charging**: Primary read uses in-process Binder **`IBatteryPropertiesRegistrar.getProperty(BATTERY_PROPERTY_CAPACITY = 4, BATTERY_PROPERTY_STATUS = 6)`** (0 forks, <0.1 ms, immune to sysfs SELinux denials that previously caused stale `100%` readings), with `/sys/class/power_supply/battery/` and 15-second cached `dumpsys battery` fallbacks (`sBatteryPct` initialized to `-1` until verified).
- **Keyguard, DND, Call Ringing &amp; Media Active State**: Read in-process via cached Binder reflection handles (`IWindowManager.isKeyguardLocked()`, `INotificationManager.getZenMode()`, `ITelecomService.isRinging()`, `IAudioService.isMusicActive()`).
- **On-Demand Media Metadata**: `dumpsys media_session` is queried **only** while audio is actively playing (`isMusicActive() == true`) and throttled to once every 10 seconds (or immediately after a `MEDIA_CTRL` button press).
- **12-Second Idle Sleep**: When no desktop client has polled `GET_CONTINUITY_STATE` within the last 15 seconds, the monitor thread backs off to a 12-second sleep (`0.0%` idle CPU on both `com.fold8.dex` and `Fold8DeXDaemon`).
- **Zero macOS ADB Polling Storm**: `SamportApp.swift` checks USB cable presence via lightweight `adb devices` only when idle and avoids repeated Python controller subprocess polls.

---

## 9. Cross-Platform Desktop Clients

Because 100% of the Galaxy side (`Samport.apk` + `fold8-dex-daemon.jar`) communicates over standard TCP/UDP sockets (`RTSP :7236`, `RTP-over-TCP :19000`, `UIBC`, `UDP :7237/:7238/:7239`, `TCP :7240`), the Android stack is completely OS-agnostic:

1. **macOS Native Client (`macos/SamportApp.swift`)**:
   - **Architecture**: Universal Binary (`arm64` Apple Silicon + `x86_64` Intel).
   - **UI &amp; Input**: `AppKit` (frameless transparent-titlebar Dashboard, `PhoneMirrorHoverRootView`, `PhoneMirrorHoverHeaderView`, `NSTextInputClient`, SF-Symbol `NSStatusItem` Menu Bar with compact `Utilities` &amp; `Preferences` submenus, `UNUserNotificationCenter`, live `EN`/`VI` localization, zero emojis).
   - **Video**: Apple `VideoToolbox` / `CMVideoFormatDescription` / off-Main-Thread `AVSampleBufferDisplayLayer` (`.linear` magnification filter).
   - **Audio**: Apple `AudioToolbox` (`AudioQueueNewOutput`, 48 kHz 16-bit Big-Endian Stereo LPCM).
2. **Windows &amp; Linux Native Client (`desktop/samport_desktop.py`)**:
   - **UI &amp; Input**: `PySide6` (`Qt6` single-button `Connect` Dashboard, `QSystemTrayIcon`, `QInputMethodEvent` for Vietnamese/Unicode IME, `QGuiApplication.clipboard()`, Explorer/File Manager drag-and-drop, Auto/Manual DeX resolution selector, unified action logs, zero emojis).
   - **Video**: `PyAV` (`FFmpeg` `av.CodecContext.create("h264", "r")` with `SLICE` multi-threading) with zero-pillarbox rendering in `QPainter`.
   - **Audio**: `PySide6.QtMultimedia.QAudioSink` (`WASAPI` on Windows, `PipeWire`/`PulseAudio` on Linux) with real-time Big-Endian -> Little-Endian LPCM conversion.
   - **CI &amp; Packaging**: `desktop/build_windows.bat`, `desktop/build_linux.sh`, and `.github/workflows/build_cross_platform.yml` build standalone executables bundled with `Samport.apk` and `fold8-dex-daemon.jar`.
