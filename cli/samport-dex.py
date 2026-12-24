#!/usr/bin/env python3
"""
Fold8 DeX Controller & Native Wireless DeX (WFD/UIBC) Sink for macOS (One UI 9 / Android 17+)

Supports three execution modes:
1. wfd-usb (Default, Zero scrcpy):
   Triggers Samsung's native Wireless DeX engine (SemWifiDisplayConfig.MODE_WIRELESS_DEX=2,
   CONNECTION_TYPE_AP=2) on 127.0.0.1:7236 via IDisplayManager Transaction 33, tunnels
   RTSP (7236), RTP-over-TCP (19000), and UIBC over USB ADB, and streams 1080p60 H.264.
2. wfd-wifi (Zero scrcpy, Pure Wi-Fi LAN):
   Triggers Samsung's native Wireless DeX engine on the Fold8's Wi-Fi interface (swlan0/wlan0)
   and connects RTSP/RTP-over-TCP/UIBC directly over Wi-Fi LAN with zero ADB port forwarding.
3. overlay-scrcpy (Legacy fallback):
   Uses OverlayDisplayAdapter ('external,should_show_system_decorations,disable_window_interaction')
   and scrcpy for custom non-1080p resolutions.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

DEFAULT_ADB = "/opt/homebrew/bin/adb"
DEFAULT_SCRCPY = "/opt/homebrew/bin/scrcpy"
DEFAULT_FFPLAY = "/opt/homebrew/bin/ffplay"
STATE_FILE = Path.home() / ".fold8_dex_state.json"


def find_bin(name: str, fallback: str, required: bool = True) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    if Path(fallback).is_file():
        return fallback
    if required:
        raise RuntimeError(f"Không tìm thấy '{name}'. Hãy cài qua Homebrew: brew install {name}")
    return None


def build_uibc_touch(action: int, x: int, y: int) -> bytes:
    """Build a 14-byte WFD UIBC Generic Touch packet (ie_id: 0=DOWN, 1=UP, 2=MOVE)."""
    x = max(0, min(1919, int(x)))
    y = max(0, min(1079, int(y)))
    return struct.pack(">BBHBHBBHHB", 0x00, 0x00, 14, action, 6, 1, 0, x, y, 0)


def build_uibc_key(action: int, key_code_1: int, key_code_2: int = 0) -> bytes:
    """Build a 12-byte WFD UIBC Generic Key packet (ie_id: 3=KEY_DOWN, 4=KEY_UP)."""
    return struct.pack(">BBHBHBHH", 0x00, 0x00, 12, action, 5, 0, key_code_1 & 0xFFFF, key_code_2 & 0xFFFF)


def build_uibc_scroll(vertical: bool, direction: int, amount: int) -> bytes:
    """Build a 10-byte WFD UIBC Generic Scroll packet (ie_id: 6=VERT, 7=HORIZ)."""
    ie_id = 6 if vertical else 7
    scroll_word = ((direction & 1) << 13) | (amount & 0x1FFF)
    return struct.pack(">BBHBHHB", 0x00, 0x00, 10, ie_id, 2, scroll_word, 0)


class RtspReader:
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.buf = b""

    def recv_msg(self) -> tuple[str, int, str]:
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise EOFError("RTSP socket closed")
            self.buf += chunk
        header_part, self.buf = self.buf.split(b"\r\n\r\n", 1)
        headers_text = header_part.decode("utf-8", errors="replace")
        content_length = 0
        cseq = 1
        for line in headers_text.split("\r\n"):
            low = line.lower()
            if low.startswith("content-length:"):
                content_length = int(line.split(":", 1)[1].strip())
            elif low.startswith("cseq:"):
                cseq = int(line.split(":", 1)[1].strip())
        while len(self.buf) < content_length:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise EOFError("RTSP socket closed during body")
            self.buf += chunk
        body = self.buf[:content_length].decode("utf-8", errors="replace")
        self.buf = self.buf[content_length:]
        return headers_text, cseq, body


class Fold8DeXController:
    def __init__(self, serial: str | None = None) -> None:
        self.adb_bin = find_bin("adb", DEFAULT_ADB, required=True)
        self.scrcpy_bin = find_bin("scrcpy", DEFAULT_SCRCPY, required=False)
        self.ffplay_bin = find_bin("ffplay", DEFAULT_FFPLAY, required=False)
        self.serial = serial

    def _adb_cmd(self, *args: str) -> list[str]:
        cmd = [self.adb_bin]
        if self.serial:
            cmd.extend(["-s", self.serial])
        cmd.extend(args)
        return cmd

    def adb(self, *args: str, timeout: float = 12.0, check: bool = True) -> subprocess.CompletedProcess[str]:
        r = subprocess.run(
            self._adb_cmd(*args),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if check and r.returncode != 0:
            msg = (r.stderr or r.stdout).strip() or f"ADB exited with code {r.returncode}"
            raise RuntimeError(msg)
        return r

    def shell(self, *args: str, timeout: float = 12.0, check: bool = True) -> str:
        r = self.adb("shell", *args, timeout=timeout, check=check)
        return r.stdout.strip()

    def list_devices(self) -> list[dict[str, str]]:
        r = subprocess.run(
            [self.adb_bin, "devices", "-l"],
            capture_output=True,
            text=True,
            timeout=8.0,
        )
        devices: list[dict[str, str]] = []
        for line in r.stdout.splitlines()[1:]:
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 2:
                serial = parts[0]
                state = parts[1]
                meta = {}
                for token in parts[2:]:
                    if ":" in token:
                        k, v = token.split(":", 1)
                        meta[k] = v
                transport = "wifi" if (":" in serial or "._adb" in serial or "._tcp" in serial) else "usb"
                devices.append({
                    "serial": serial,
                    "state": state,
                    "transport": transport,
                    "model": meta.get("model", ""),
                    "device": meta.get("device", ""),
                })
        return devices

    def ensure_device(self) -> dict[str, str]:
        devices = [d for d in self.list_devices() if d["state"] == "device"]
        if not devices:
            raise RuntimeError("Chưa tìm thấy thiết bị ADB nào ở trạng thái 'device'. Hãy cắm cáp USB hoặc kết nối ADB Wi-Fi.")
        if self.serial:
            for d in devices:
                if d["serial"] == self.serial:
                    return d
            raise RuntimeError(f"Không tìm thấy thiết bị ADB có serial '{self.serial}'.")
        usb_devs = [d for d in devices if d["transport"] == "usb"]
        chosen = usb_devs[0] if usb_devs else devices[0]
        self.serial = chosen["serial"]
        return chosen

    def get_display_ids(self) -> set[str]:
        out = self.shell("cmd", "display", "get-displays", "-i", check=False)
        ids = set(re.findall(r"\b\d+\b", out))
        if not ids:
            out_full = self.shell("cmd", "display", "get-displays", check=False)
            ids = set(re.findall(r"Display id (\d+)", out_full))
        return ids or {"0"}

    def is_keyguard_locked(self) -> bool:
        out = self.shell("dumpsys", "window", "policy", check=False)
        if not out:
            out = self.shell("dumpsys", "window", check=False)
        if "showing=true" in out or "mKeyguardShowing=true" in out:
            if "mKeyguardOccluded=true" not in out:
                return True
        return False

    def wake_and_unlock_if_possible(self) -> bool:
        self.shell("input", "keyevent", "KEYCODE_WAKEUP", check=False)
        self.shell("wm", "dismiss-keyguard", check=False)
        time.sleep(0.2)
        return not self.is_keyguard_locked()

    def get_wifi_ip(self) -> str | None:
        for iface in ("swlan0", "wlan0"):
            out = self.shell("ip", "-4", "-o", "addr", "show", iface, check=False)
            m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
        out = self.shell("ip", "-4", "-o", "addr", "show", check=False)
        for m in re.finditer(r"\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)", out):
            iface, ip = m.group(1), m.group(2)
            if iface != "lo" and not iface.startswith("rmnet") and not iface.startswith("dummy"):
                return ip
        return None

    def get_status(self) -> dict[str, Any]:
        devices = self.list_devices()
        active = [d for d in devices if d["state"] == "device"]
        status: dict[str, Any] = {
            "adb_bin": self.adb_bin,
            "scrcpy_bin": self.scrcpy_bin,
            "ffplay_bin": self.ffplay_bin,
            "native_wfd_supported": True,
            "devices": devices,
            "connected": len(active) > 0,
        }
        if not active:
            return status

        dev = self.ensure_device()
        model = self.shell("getprop", "ro.product.model", check=False)
        oneui = self.shell("getprop", "ro.build.version.oneui", check=False)
        android_ver = self.shell("getprop", "ro.build.version.release", check=False)
        overlay = self.shell("settings", "get", "global", "overlay_display_devices", check=False)
        awake = self.shell("settings", "get", "global", "stay_on_while_plugged_in", check=False)
        status.update({
            "selected_device": dev,
            "model": model,
            "android_version": android_ver,
            "oneui_version": oneui,
            "wifi_ip": self.get_wifi_ip(),
            "keyguard_locked": self.is_keyguard_locked(),
            "display_ids": sorted(self.get_display_ids(), key=lambda x: int(x)),
            "overlay_display_devices": overlay,
            "stay_on_while_plugged_in": awake,
        })
        return status

    def connect_wireless(self, target: str) -> str:
        if ":" not in target:
            target = f"{target}:5555"
        r = subprocess.run(
            [self.adb_bin, "connect", target],
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        out = (r.stdout + "\n" + r.stderr).strip()
        if r.returncode != 0 or "cannot connect" in out.lower() or "failed" in out.lower():
            raise RuntimeError(f"Kết nối ADB không dây thất bại ({target}): {out}")
        self.serial = target
        return out

    def enable_wireless_from_usb(self, port: int = 5555) -> dict[str, Any]:
        dev = self.ensure_device()
        ip = self.get_wifi_ip()
        if not ip:
            raise RuntimeError("Điện thoại chưa kết nối Wi-Fi (swlan0/wlan0 chưa có IP). Hãy kết nối cùng mạng Wi-Fi với Mac.")
        self.adb("tcpip", str(port), timeout=10.0)
        time.sleep(1.2)
        target = f"{ip}:{port}"
        connect_out = self.connect_wireless(target)
        return {
            "previous_serial": dev["serial"],
            "wifi_ip": ip,
            "port": port,
            "wireless_serial": target,
            "message": connect_out,
        }

    def trigger_wfd_dex(self, listen_ip: str = "127.0.0.1", sink_name: str = "MacBook DeX") -> dict[str, Any]:
        """
        Triggers Samsung One UI 9's native Wireless DeX engine (WifiDisplayAdapter + libremotedisplay_wfd.so)
        via IDisplayManager.connectWifiDisplayWithConfig (Transaction 33) with:
        - mode = 2 (SemWifiDisplayConfig.MODE_WIRELESS_DEX)
        - connectionType = 2 (SemWifiDisplayConfig.CONNECTION_TYPE_AP)
        """
        dev = self.ensure_device()
        self.shell("service call display 15", check=False)
        time.sleep(0.35)
        self.shell("settings", "put", "global", "wifi_display_on", "1", check=False)
        time.sleep(0.25)
        cmd = (
            f'service call display 33 i32 1 '
            f's16 "02:11:22:33:44:55" s16 "{listen_ip}" s16 "7236" s16 "{sink_name}" '
            f'i32 2 i32 0 i32 2 '
            f'i32 2 i32 1 s16 "connection-type" s16 "2" i32 1 s16 "mode" s16 "2" '
            f'i32 0 i32 0 null'
        )
        out = self.shell(cmd, check=False)
        return {
            "serial": dev["serial"],
            "listen_ip": listen_ip,
            "rtsp_port": 7236,
            "binder_result": out,
        }

    def cleanup(self) -> dict[str, Any]:
        try:
            dev = self.ensure_device()
        except RuntimeError:
            return {"serial": self.serial, "skipped": "device_disconnected"}

        saved_awake = None
        had_state_file = STATE_FILE.exists()
        if had_state_file:
            try:
                st = json.loads(STATE_FILE.read_text())
                saved_awake = st.get("awake_before")
            except Exception:
                pass

        # Disconnect any active Wireless DeX / WFD session
        self.shell("service call display 15", check=False)
        self.adb("forward", "--remove-all", check=False)
        self.adb("reverse", "--remove-all", check=False)

        # Clean up any legacy overlay display if present; only restore stay_on_while_plugged_in if overlay mode saved it
        self.shell("settings", "delete", "global", "overlay_display_devices", check=False)
        if had_state_file:
            if saved_awake in (None, "null", ""):
                self.shell("settings", "put", "global", "stay_on_while_plugged_in", "0", check=False)
            else:
                self.shell("settings", "put", "global", "stay_on_while_plugged_in", str(saved_awake), check=False)

        for _ in range(15):
            if self.get_display_ids() == {"0"}:
                break
            time.sleep(0.2)

        if had_state_file:
            try:
                STATE_FILE.unlink()
            except OSError:
                pass

        return {
            "serial": dev["serial"],
            "overlay_after": self.shell("settings", "get", "global", "overlay_display_devices", check=False),
            "awake_after": self.shell("settings", "get", "global", "stay_on_while_plugged_in", check=False),
            "display_ids": sorted(self.get_display_ids(), key=lambda x: int(x)),
        }

    def start_wfd_dex(
        self,
        use_wifi_lan: bool = False,
        fps: int = 60,
        record_path: str | None = None,
        time_limit: int | None = None,
        auto_unlock: bool = True,
    ) -> dict[str, Any]:
        """
        Standalone Python WFD RTSP/RTP-over-TCP/UIBC Sink.
        Streams the live 1080p60 MPEG-TS H.264 Wireless DeX desktop to ffplay (if installed)
        and/or records to record_path, with automatic UIBC touch unlock.
        """
        dev = self.ensure_device()
        rtp_server: socket.socket | None = None
        rtsp: socket.socket | None = None
        uibc_port: int | None = None
        session_id: str | None = None
        rtp_conn: socket.socket | None = None
        uibc_sock: socket.socket | None = None
        ffplay_proc: subprocess.Popen[bytes] | None = None
        rec_file = None
        my_cseq = 1
        total_bytes = 0
        t_start = time.time()
        phone_ip = "127.0.0.1"
        stop_flag = False

        def _on_sig(signum: int, _frame: Any) -> None:
            nonlocal stop_flag
            stop_flag = True
            # Raise KeyboardInterrupt so blocking recv()/accept() unwind promptly (PEP 475)
            raise KeyboardInterrupt()

        prev_sigint = signal.signal(signal.SIGINT, _on_sig)
        prev_sigterm = signal.signal(signal.SIGTERM, _on_sig)

        try:
            if use_wifi_lan:
                phone_ip = self.get_wifi_ip() or ""
                if not phone_ip:
                    raise RuntimeError("Không tìm thấy IP Wi-Fi của thiết bị (swlan0/wlan0).")
                self.adb("forward", "--remove-all", check=False)
                self.adb("reverse", "--remove-all", check=False)
                connect_host = phone_ip
            else:
                phone_ip = "127.0.0.1"
                connect_host = "127.0.0.1"
                self.adb("forward", "tcp:7236", "tcp:7236")
                self.adb("reverse", "tcp:19000", "tcp:19000")

            rtp_server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            rtp_server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            rtp_server.bind(("0.0.0.0", 19000))
            rtp_server.listen(4)
            rtp_server.settimeout(12.0)

            self.trigger_wfd_dex(listen_ip=phone_ip)
            time.sleep(0.55)

            for attempt in range(8):
                try:
                    rtsp = socket.create_connection((connect_host, 7236), timeout=5.0)
                    break
                except OSError:
                    if attempt == 7:
                        raise
                    time.sleep(0.35)
            assert rtsp is not None
            rtsp.settimeout(10.0)
            reader = RtspReader(rtsp)
            rec_file = open(record_path, "wb") if record_path else None

            while not stop_flag:
                hdr, cseq, body = reader.recv_msg()
                first_line = hdr.split("\r\n")[0]
                if first_line.startswith("OPTIONS"):
                    rtsp.sendall(
                        f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nPublic: org.wfa.wfd1.0, GET_PARAMETER, SET_PARAMETER\r\n\r\n".encode()
                    )
                    rtsp.sendall(
                        f"OPTIONS * RTSP/1.0\r\nCSeq: {my_cseq}\r\nRequire: org.wfa.wfd1.0\r\n\r\n".encode()
                    )
                    my_cseq += 1
                elif first_line.startswith("GET_PARAMETER"):
                    if "wfd_video_formats" in body:
                        m3_body = (
                            "wfd_video_formats: 38 00 03 1f 0001ffff 0000ffff 0000ffff 00 0000 0000 00 none none\r\n"
                            "wfd_audio_codecs: AAC 00000001 00\r\n"
                            "wfd_client_rtp_ports: RTP/AVP/TCP;unicast 19000 0 mode=play\r\n"
                            "wfd_content_protection: none\r\n"
                            "wfd_uibc_capability: input_category_list=GENERIC, HIDC;generic_cap_list=Keyboard, Mouse, SingleTouch, MultiTouch;hidc_cap_list=Keyboard/USB, Mouse/USB, SingleTouch/USB, MultiTouch/USB;port=none\r\n"
                            "wfd_sec_screensharing: yes\r\n"
                            "wfd_sec_portrait_display: disable\r\n"
                            "wfd_sec_rotation: none\r\n"
                            "wfd_sec_hw_rotation: none\r\n"
                            f"wfd_sec_framerate: {fps}\r\n"
                        )
                        rtsp.sendall(
                            f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: text/parameters\r\nContent-Length: {len(m3_body)}\r\n\r\n{m3_body}".encode()
                        )
                    else:
                        rtsp.sendall(f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n".encode())
                elif first_line.startswith("SET_PARAMETER"):
                    m = re.search(r"port=(\d+)", body)
                    if m:
                        uibc_port = int(m.group(1))
                    rtsp.sendall(f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n".encode())
                    if "wfd_trigger_method: SETUP" in body:
                        rtsp.sendall(
                            f"SETUP rtsp://{phone_ip}/wfd1.0/streamid=0 RTSP/1.0\r\nCSeq: {my_cseq}\r\nTransport: RTP/AVP/TCP;unicast;client_port=19000\r\n\r\n".encode()
                        )
                        my_cseq += 1
                        rtp_conn, _ = rtp_server.accept()
                        rtp_conn.settimeout(5.0)
                elif first_line.startswith("RTSP/1.0 200 OK"):
                    if "Transport:" in hdr and session_id is None:
                        for line in hdr.split("\r\n"):
                            if line.lower().startswith("session:"):
                                session_id = line.split(":", 1)[1].strip().split(";")[0].strip()
                        if uibc_port:
                            if not use_wifi_lan:
                                self.adb("forward", f"tcp:{uibc_port}", f"tcp:{uibc_port}")
                            uibc_sock = socket.create_connection((connect_host, uibc_port), timeout=5.0)
                        rtsp.sendall(
                            f"PLAY rtsp://{phone_ip}/wfd1.0/streamid=0 RTSP/1.0\r\nCSeq: {my_cseq}\r\nSession: {session_id}\r\n\r\n".encode()
                        )
                        my_cseq += 1
                    elif session_id is not None and cseq >= 3:
                        if self.ffplay_bin and not time_limit:
                            ffplay_proc = subprocess.Popen(
                                [
                                    self.ffplay_bin,
                                    "-fflags", "nobuffer",
                                    "-flags", "low_delay",
                                    "-framedrop",
                                    "-strict", "experimental",
                                    "-window_title", f"Samsung Wireless DeX ({'Wi-Fi LAN' if use_wifi_lan else 'USB WFD'})",
                                    "-i", "pipe:0",
                                ],
                                stdin=subprocess.PIPE,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                            )
                        t_stream = time.time()
                        unlocked = False
                        rtsp.setblocking(False)
                        ka_buf = reader.buf
                        reader.buf = b""
                        assert rtp_conn is not None
                        while not stop_flag:
                            if time_limit and (time.time() - t_stream) >= time_limit:
                                break
                            if ffplay_proc and ffplay_proc.poll() is not None:
                                break
                            # Non-destructive non-blocking RTSP keep-alive parser (handles split bodies & EOF)
                            try:
                                chunk = rtsp.recv(4096)
                                if chunk == b"":
                                    break
                                ka_buf += chunk
                            except BlockingIOError:
                                pass
                            while b"\r\n\r\n" in ka_buf:
                                hdr_idx = ka_buf.find(b"\r\n\r\n")
                                hdr_str = ka_buf[:hdr_idx].decode("utf-8", errors="replace")
                                ka_cseq = 1
                                ka_len = 0
                                for line in hdr_str.split("\r\n"):
                                    low = line.lower()
                                    if low.startswith("cseq:"):
                                        ka_cseq = int(line.split(":", 1)[1].strip())
                                    elif low.startswith("content-length:"):
                                        ka_len = int(line.split(":", 1)[1].strip())
                                total_need = hdr_idx + 4 + max(0, ka_len)
                                if len(ka_buf) < total_need:
                                    break
                                ka_buf = ka_buf[total_need:]
                                if hdr_str.startswith(("GET_PARAMETER", "SET_PARAMETER", "OPTIONS")):
                                    rtsp.setblocking(True)
                                    rtsp.settimeout(2.0)
                                    try:
                                        rtsp.sendall(f"RTSP/1.0 200 OK\r\nCSeq: {ka_cseq}\r\n\r\n".encode())
                                    finally:
                                        rtsp.setblocking(False)

                            hdr2 = b""
                            try:
                                while len(hdr2) < 2:
                                    part = rtp_conn.recv(2 - len(hdr2))
                                    if not part:
                                        raise EOFError("RTP stream ended")
                                    hdr2 += part
                            except TimeoutError:
                                if not hdr2:
                                    continue
                                raise
                            pkt_len = struct.unpack(">H", hdr2)[0]
                            if pkt_len < 12:
                                continue
                            pkt = b""
                            while len(pkt) < pkt_len:
                                try:
                                    part = rtp_conn.recv(pkt_len - len(pkt))
                                    if not part:
                                        raise EOFError("RTP packet truncated")
                                    pkt += part
                                except TimeoutError:
                                    if stop_flag:
                                        break
                                    continue
                            if len(pkt) < pkt_len:
                                break
                            ts_payload = pkt[12:]
                            total_bytes += len(ts_payload)
                            if rec_file:
                                rec_file.write(ts_payload)
                            if ffplay_proc and ffplay_proc.stdin:
                                try:
                                    ffplay_proc.stdin.write(ts_payload)
                                except BrokenPipeError:
                                    break
                            if auto_unlock and not unlocked and (time.time() - t_stream) >= 1.1 and uibc_sock:
                                uibc_sock.sendall(build_uibc_touch(0, 960, 540))
                                time.sleep(0.04)
                                uibc_sock.sendall(build_uibc_touch(1, 960, 540))
                                unlocked = True
                        break
        except KeyboardInterrupt:
            pass
        finally:
            signal.signal(signal.SIGINT, prev_sigint)
            signal.signal(signal.SIGTERM, prev_sigterm)
            if rec_file:
                rec_file.close()
            if ffplay_proc is not None:
                if ffplay_proc.stdin:
                    try:
                        ffplay_proc.stdin.close()
                    except Exception:
                        pass
                if ffplay_proc.poll() is None:
                    ffplay_proc.terminate()
                try:
                    ffplay_proc.wait(timeout=3.0)
                except Exception:
                    ffplay_proc.kill()
            if uibc_sock:
                uibc_sock.close()
            if rtp_conn:
                rtp_conn.close()
            if rtp_server:
                rtp_server.close()
            if rtsp:
                rtsp.close()
            self.cleanup()

        return {
            "mode": "wfd-wifi" if use_wifi_lan else "wfd-usb",
            "serial": dev["serial"],
            "phone_ip": phone_ip,
            "session_id": session_id,
            "uibc_port": uibc_port,
            "mpeg_ts_bytes": total_bytes,
            "duration_sec": round(time.time() - t_start, 2),
        }

    def start_overlay_scrcpy(
        self,
        resolution: str = "1920x1080",
        dpi: int = 160,
        fps: int = 60,
        audio: bool = False,
        window_width: int = 1440,
        record_path: str | None = None,
        time_limit: int | None = None,
    ) -> dict[str, Any]:
        if not self.scrcpy_bin:
            raise RuntimeError("Chế độ overlay-scrcpy cần cài đặt scrcpy. Hãy dùng chế độ mặc định wfd-usb hoặc wfd-wifi (Zero scrcpy).")
        dev = self.ensure_device()
        self.wake_and_unlock_if_possible()

        current_overlay = self.shell("settings", "get", "global", "overlay_display_devices", check=False)
        if current_overlay not in ("null", ""):
            self.shell("settings", "delete", "global", "overlay_display_devices", check=False)
            time.sleep(0.6)

        awake_before = self.shell("settings", "get", "global", "stay_on_while_plugged_in", check=False)
        ids_before = self.get_display_ids()
        overlay_spec = f"{resolution}/{dpi},external,should_show_system_decorations,disable_window_interaction"

        self.shell("settings", "put", "global", "stay_on_while_plugged_in", "7", check=False)
        self.shell("settings", "put", "global", "overlay_display_devices", overlay_spec)

        created_ids: set[str] = set()
        for _ in range(30):
            created_ids = self.get_display_ids() - ids_before
            if created_ids:
                break
            time.sleep(0.2)

        if not created_ids:
            self.shell("settings", "delete", "global", "overlay_display_devices", check=False)
            if awake_before in (None, "null", ""):
                self.shell("settings", "put", "global", "stay_on_while_plugged_in", "0", check=False)
            else:
                self.shell("settings", "put", "global", "stay_on_while_plugged_in", str(awake_before), check=False)
            raise RuntimeError("Không tạo được màn hình ngoài ảo (external display) trên thiết bị.")

        display_id = sorted(created_ids, key=lambda x: int(x))[-1]
        state = {
            "serial": dev["serial"],
            "transport": dev["transport"],
            "display_id": display_id,
            "overlay_spec": overlay_spec,
            "awake_before": awake_before,
            "started_at": time.time(),
        }
        STATE_FILE.write_text(json.dumps(state, indent=2))

        scrcpy_cmd = [
            self.scrcpy_bin,
            "-s", dev["serial"],
            f"--display-id={display_id}",
            "--stay-awake",
            f"--max-fps={fps}",
            f"--window-title=Galaxy Z Fold8 DeX ({dev['transport'].upper()} - Display {display_id})",
            f"--window-width={window_width}",
        ]
        if not audio:
            scrcpy_cmd.append("--no-audio")
        if record_path:
            scrcpy_cmd.append(f"--record={record_path}")
        if time_limit:
            scrcpy_cmd.append(f"--time-limit={time_limit}")

        proc = subprocess.Popen(scrcpy_cmd)
        try:
            exit_code = proc.wait()
        finally:
            cleanup_res = self.cleanup()

        return {
            "session": state,
            "scrcpy_exit_code": exit_code,
            "cleanup": cleanup_res,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Điều khiển Samsung DeX (Native Wireless DeX WFD/UIBC) trên Galaxy Z Fold8 từ macOS")
    parser.add_argument(
        "action",
        nargs="?",
        default="start",
        choices=["start", "status", "wireless", "wfd-trigger", "cleanup"],
    )
    parser.add_argument(
        "--mode",
        default="wfd-usb",
        choices=["wfd-usb", "wfd-wifi", "overlay-scrcpy"],
        help="Chế độ DeX: wfd-usb (Native WFD qua USB, không scrcpy), wfd-wifi (Native WFD qua Wi-Fi LAN, không scrcpy), overlay-scrcpy",
    )
    parser.add_argument("-s", "--serial", help="Serial ADB hoặc IP:Port của thiết bị")
    parser.add_argument("--connect", help="Kết nối tới IP:Port ADB không dây trước khi chạy")
    parser.add_argument("--listen-ip", help="IP lắng nghe RTSP 7236 cho lệnh wfd-trigger (127.0.0.1 hoặc Wi-Fi IP)")
    parser.add_argument("--resolution", default="1920x1080", help="Độ phân giải DeX (mặc định: 1920x1080)")
    parser.add_argument("--dpi", type=int, default=160, help="Mật độ điểm ảnh DPI (mặc định: 160)")
    parser.add_argument("--fps", type=int, default=60, help="Giới hạn khung hình (mặc định: 60)")
    parser.add_argument("--audio", action="store_true", help="Truyền cả âm thanh từ Fold8 sang Mac")
    parser.add_argument("--window-width", type=int, default=1440, help="Chiều rộng cửa sổ trên Mac (mặc định: 1440)")
    parser.add_argument("--record", help="Đường dẫn lưu video (.ts hoặc .mp4)")
    parser.add_argument("--time-limit", type=int, help="Giới hạn thời gian chạy (giây)")
    parser.add_argument("--json", action="store_true", help="In kết quả dạng JSON")
    args = parser.parse_args()

    ctrl = Fold8DeXController(serial=args.serial)

    try:
        if args.connect:
            ctrl.connect_wireless(args.connect)

        if args.action == "status":
            res = ctrl.get_status()
        elif args.action == "wireless":
            res = ctrl.enable_wireless_from_usb()
        elif args.action == "wfd-trigger":
            ctrl.ensure_device()
            ip = args.listen_ip or ("127.0.0.1" if args.mode == "wfd-usb" else (ctrl.get_wifi_ip() or "127.0.0.1"))
            res = ctrl.trigger_wfd_dex(listen_ip=ip)
        elif args.action == "cleanup":
            res = ctrl.cleanup()
        else:
            if args.mode in ("wfd-usb", "wfd-wifi"):
                res = ctrl.start_wfd_dex(
                    use_wifi_lan=(args.mode == "wfd-wifi"),
                    fps=args.fps,
                    record_path=args.record,
                    time_limit=args.time_limit,
                )
            else:
                res = ctrl.start_overlay_scrcpy(
                    resolution=args.resolution,
                    dpi=args.dpi,
                    fps=args.fps,
                    audio=args.audio,
                    window_width=args.window_width,
                    record_path=args.record,
                    time_limit=args.time_limit,
                )

        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        else:
            print(f"[Lỗi] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
