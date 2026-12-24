package com.fold8.dex;

import android.content.ContentResolver;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public final class DeXController {
    public static final int MAC_UDP_PORT = 7237;
    public static final int APK_UDP_PORT = 7238;
    public static final int LOCAL_DAEMON_PORT = 7239;
    private static final String PREFS_NAME = "fold8_dex_prefs";
    private static final String KEY_MAC_IP = "mac_ip";
    private static final String KEY_REMOTE_WAKE = "remote_wake_enabled";
    private static final String KEY_REMOTE_READY = "remote_ready";
    private static final String KEY_DEX_ACTIVE = "dex_active";
    private static final String KEY_WFD_MODE = "wfd_mode"; // 2 = Samsung DeX, 0 = Phone Mirror
    private static final String KEY_FOLD_INNER = "fold_inner_screen"; // false = Cover (OUTER), true = Inner (INNER)
    private static final String KEY_PAIR_SECRET_HEX = "samport_pair_key_hex";
    private static final String KEY_PAIR_SECRETS_HEX = "samport_pair_keys_hex";
    private static final String KEY_ACTIVE_PAIR_HEX = "samport_active_pair_key_hex";
    private static final String STAGED_KEY_FILENAME = ".pair_key.tmp";
    private static final int MAX_PAIRED_KEYS = 8;

    private static volatile List<byte[]> sCachedPairKeys = new ArrayList<>();
    private static final AtomicBoolean sBootstrapInFlight = new AtomicBoolean(false);

    public interface DaemonReadyCallback {
        void onResult(boolean readyVerified, boolean needsUsbSetup, String message);
    }

    public static boolean isVi() {
        try {
            String lang = java.util.Locale.getDefault().getLanguage();
            return lang != null && lang.toLowerCase().startsWith("vi");
        } catch (Throwable e) {
            return false;
        }
    }

    public static String tr(String vi, String en) {
        return isVi() ? vi : en;
    }

    public static boolean hasWriteSecureSettings(Context context) {
        return context.checkSelfPermission("android.permission.WRITE_SECURE_SETTINGS")
                == PackageManager.PERMISSION_GRANTED;
    }

    /**
     * Imports one or more USB-provisioned 256-bit pairing secrets staged in app-private external storage
     * (protected by Android 11+ Scoped Storage), merges them (up to 8 unique desktops, MRU order) into
     * MODE_PRIVATE SharedPreferences, and immediately wipes/deletes the staging file.
     */
    public static synchronized List<byte[]> getPairKeys(Context context) {
        if (context == null) {
            return new ArrayList<>(sCachedPairKeys);
        }
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        java.util.LinkedHashSet<String> hexSet = new java.util.LinkedHashSet<>();
        boolean changed = false;

        // 1. Import any newly staged keys from USB provisioning (newest first)
        try {
            File extDir = context.getExternalFilesDir(null);
            if (extDir != null) {
                File staged = new File(extDir, STAGED_KEY_FILENAME);
                if (staged.exists() && staged.isFile() && staged.canRead()) {
                    try (BufferedReader br = new BufferedReader(new FileReader(staged))) {
                        String line;
                        while ((line = br.readLine()) != null) {
                            String clean = line.trim().toLowerCase(java.util.Locale.US);
                            if (SamportCrypto.parseHexKey(clean) != null) {
                                hexSet.add(clean);
                                changed = true;
                            }
                        }
                    }
                    try {
                        if (!staged.delete() && staged.exists()) {
                            // Android 11-17 FUSE may deny unlink on shell-owned files; overwrite/truncate immediately
                            new java.io.FileOutputStream(staged, false).close();
                        }
                    } catch (Throwable ignored) {}
                }
            }
        } catch (Throwable ignored) {}

        // 2. Merge existing persisted keys (Multi-PC + legacy single-key migration)
        if (changed || sCachedPairKeys.isEmpty()) {
            try {
                String multi = prefs.getString(KEY_PAIR_SECRETS_HEX, "");
                if (multi != null && !multi.isEmpty()) {
                    for (String line : multi.split("\n")) {
                        String clean = line.trim().toLowerCase(java.util.Locale.US);
                        if (SamportCrypto.parseHexKey(clean) != null) {
                            hexSet.add(clean);
                        }
                    }
                }
                String legacy = prefs.getString(KEY_PAIR_SECRET_HEX, "");
                if (legacy != null && !legacy.isEmpty()) {
                    String clean = legacy.trim().toLowerCase(java.util.Locale.US);
                    if (SamportCrypto.parseHexKey(clean) != null) {
                        hexSet.add(clean);
                    }
                }
            } catch (Throwable ignored) {}

            List<byte[]> parsedList = new ArrayList<>();
            StringBuilder persisted = new StringBuilder();
            String newestHex = null;
            for (String h : hexSet) {
                if (parsedList.size() >= MAX_PAIRED_KEYS) break;
                byte[] b = SamportCrypto.parseHexKey(h);
                if (b != null) {
                    if (newestHex == null) newestHex = h;
                    parsedList.add(b);
                    if (persisted.length() > 0) persisted.append('\n');
                    persisted.append(h);
                }
            }
            if (changed && !parsedList.isEmpty()) {
                prefs.edit()
                        .putString(KEY_PAIR_SECRETS_HEX, persisted.toString())
                        .putString(KEY_PAIR_SECRET_HEX, newestHex)
                        .apply();
            }
            sCachedPairKeys = parsedList;
        }
        return new ArrayList<>(sCachedPairKeys);
    }

    public static synchronized byte[] getPairKey(Context context) {
        List<byte[]> keys = getPairKeys(context);
        return keys.isEmpty() ? null : keys.get(0);
    }

    public static void saveActiveDesktopKey(Context context, byte[] key) {
        if (context == null || key == null || key.length != 32) return;
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_ACTIVE_PAIR_HEX, SamportCrypto.toHex(key))
                .apply();
    }

    public static byte[] getActiveDesktopKey(Context context) {
        if (context != null) {
            try {
                String hex = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                        .getString(KEY_ACTIVE_PAIR_HEX, "");
                byte[] parsed = SamportCrypto.parseHexKey(hex);
                if (parsed != null) return parsed;
            } catch (Throwable ignored) {}
        }
        return getPairKey(context);
    }

    public static boolean isPaired(Context context) {
        return !getPairKeys(context).isEmpty();
    }

    public static void applyDeXKeyboardPolicy(Context context, boolean dexActive) {
        if (!hasWriteSecureSettings(context)) return;
        try {
            ContentResolver cr = context.getContentResolver();
            if (dexActive) {
                Settings.Global.putInt(cr, "touch_keyboard", 1);
                Settings.Global.putInt(cr, "keyboard_dex", 1);
                Settings.Secure.putInt(cr, "show_ime_with_hard_keyboard", 0);
            } else {
                Settings.Secure.putInt(cr, "show_ime_with_hard_keyboard", 1);
            }
        } catch (Throwable ignored) {}
    }

    public static String getSavedMacIP(Context context) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        return prefs.getString(KEY_MAC_IP, "");
    }

    public static void saveMacIP(Context context, String macIP) {
        if (macIP == null || !SamportCrypto.isValidIPv4(macIP.trim())) return;
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_MAC_IP, macIP.trim())
                .apply();
    }

    public static boolean isRemoteWakeEnabled(Context context) {
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getBoolean(KEY_REMOTE_WAKE, true);
    }

    public static void setRemoteWakeEnabled(Context context, boolean enabled) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putBoolean(KEY_REMOTE_WAKE, enabled)
                .apply();
    }

    public static boolean isRemoteReady(Context context) {
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getBoolean(KEY_REMOTE_READY, false);
    }

    public static void setRemoteReady(Context context, boolean ready) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putBoolean(KEY_REMOTE_READY, ready)
                .apply();
    }

    public static boolean isBootstrapInFlight() {
        return sBootstrapInFlight.get();
    }

    public static boolean syncRemoteConfigToDaemonSync(Context context) {
        int ready = isRemoteReady(context) ? 1 : 0;
        int mode = getSelectedWfdMode(context);
        String resp = sendLocalDaemonCommand(context, "SET_REMOTE_CONFIG:" + ready + ":" + mode, 1200);
        return resp != null && resp.startsWith("OK:REMOTE_CONFIG:");
    }

    public static void syncRemoteConfigToDaemon(final Context context) {
        final Context appCtx = context.getApplicationContext();
        new Thread(() -> syncRemoteConfigToDaemonSync(appCtx), "SamportSyncRemoteConfig").start();
    }

    /**
     * Passively opens temporary Wireless ADB TLS port (using permanent WRITE_SECURE_SETTINGS)
     * so paired Mac/PC can restart Fold8DeXDaemon after a reboot or daemon exit.
     */
    public static String openWirelessBootstrapIfPermitted(Context context) {
        if (!hasWriteSecureSettings(context)) {
            return "ERR:NO_PERM";
        }
        String phoneIP = getWifiIpAddress(context);
        if (phoneIP.isEmpty()) {
            return "ERR:NO_WIFI";
        }
        try {
            ContentResolver cr = context.getContentResolver();
            Settings.Global.putLong(cr, "adb_allowed_connection_time", 0L);
            Settings.Global.putInt(cr, "adb_enabled", 1);
            Settings.Global.putInt(cr, "adb_wifi_enabled", 0);
            try { Thread.sleep(250); } catch (InterruptedException ignored) {}
            Settings.Global.putInt(cr, "adb_wifi_enabled", 1);
            int tlsPort = discoverLocalAdbTlsPort(context, 3800);
            return "OK:BOOTSTRAP:" + phoneIP + ":" + tlsPort;
        } catch (Throwable e) {
            return "ERR:BOOTSTRAP:" + e.getMessage();
        }
    }

    /**
     * Verifies Fold8DeXDaemon is alive & ACKs SET_REMOTE_CONFIG:1:<mode> before marking the phone Ready.
     * Serialized via sBootstrapInFlight so rapid double-taps cannot collide or toggle adb_wifi_enabled mid-connect.
     */
    public static void ensureDaemonAndMarkReadyAsync(final Context context, final DaemonReadyCallback cb) {
        final Context appCtx = context.getApplicationContext();
        final Handler mainHandler = new Handler(Looper.getMainLooper());
        if (!sBootstrapInFlight.compareAndSet(false, true)) {
            if (cb != null) {
                mainHandler.post(() -> cb.onResult(isRemoteReady(appCtx), false, ""));
            }
            return;
        }
        final int mode = getSelectedWfdMode(appCtx);
        final String modeName = (mode == 0) ? "Mirror" : "DeX";
        new Thread(() -> {
            try {
                // Fast path: daemon already running
                String ack = sendLocalDaemonCommand(appCtx, "SET_REMOTE_CONFIG:1:" + mode, 1200);
                if (ack != null && ack.startsWith("OK:REMOTE_CONFIG:")) {
                    setRemoteReady(appCtx, true);
                    DeXBridgeService.startIfEnabled(appCtx);
                    DeXBridgeService.refreshNotification(appCtx);
                    logPhoneAction(appCtx, "READY", "User tapped Start -> Daemon ACKed Ready (" + modeName + ")");
                    DeXBridgeService.notifyTileUpdate(appCtx);
                    if (cb != null) mainHandler.post(() -> cb.onResult(true, false, ""));
                    return;
                }

                // Daemon absent: attempt passive wireless bootstrap if WRITE_SECURE_SETTINGS & pair key exist
                if (!hasWriteSecureSettings(appCtx) || !isPaired(appCtx)) {
                    setRemoteReady(appCtx, false);
                    DeXBridgeService.refreshNotification(appCtx);
                    DeXBridgeService.notifyTileUpdate(appCtx);
                    String msg = tr(
                            "Cần cắm cáp USB 1 lần vào máy tính để kích hoạt & ghép nối bảo mật",
                            "Connect USB once to activate & pair phone service");
                    if (cb != null) mainHandler.post(() -> cb.onResult(false, true, msg));
                    return;
                }

                String bootRes = openWirelessBootstrapIfPermitted(appCtx);
                if (bootRes.startsWith("OK:BOOTSTRAP:")) {
                    String[] parts = bootRes.split(":");
                    String phoneIP = (parts.length >= 3) ? parts[2] : getWifiIpAddress(appCtx);
                    String tlsPort = (parts.length >= 4) ? parts[3] : "0";
                    // Encrypted (AES-256-GCM) passive bootstrap request: Mac/PC restarts daemon ONLY
                    sendEncryptedUdpToMac(appCtx, "FOLD8_NEED_DAEMON_BOOTSTRAP:" + phoneIP + ":" + tlsPort, true);

                    long deadline = System.currentTimeMillis() + 6500L;
                    while (System.currentTimeMillis() < deadline) {
                        try { Thread.sleep(400); } catch (InterruptedException ignored) {}
                        String retryAck = sendLocalDaemonCommand(appCtx, "SET_REMOTE_CONFIG:1:" + mode, 900);
                        if (retryAck != null && retryAck.startsWith("OK:REMOTE_CONFIG:")) {
                            try {
                                Settings.Global.putInt(appCtx.getContentResolver(), "adb_wifi_enabled", 0);
                            } catch (Throwable ignored) {}
                            setRemoteReady(appCtx, true);
                            DeXBridgeService.startIfEnabled(appCtx);
                            DeXBridgeService.refreshNotification(appCtx);
                            logPhoneAction(appCtx, "READY", "Passive wireless bootstrap succeeded -> Daemon ACKed Ready (" + modeName + ")");
                            DeXBridgeService.notifyTileUpdate(appCtx);
                            if (cb != null) mainHandler.post(() -> cb.onResult(true, false, ""));
                            return;
                        }
                    }
                    try {
                        Settings.Global.putInt(appCtx.getContentResolver(), "adb_wifi_enabled", 0);
                    } catch (Throwable ignored) {}
                }

                setRemoteReady(appCtx, false);
                DeXBridgeService.refreshNotification(appCtx);
                DeXBridgeService.notifyTileUpdate(appCtx);
                String errMsg = tr(
                        "Dịch vụ nền chưa chạy — cắm cáp USB 1 lần hoặc mở Samport trên máy tính rồi thử lại",
                        "Phone service offline — connect USB once or open Samport on PC, then retry");
                if (cb != null) mainHandler.post(() -> cb.onResult(false, true, errMsg));
            } finally {
                sBootstrapInFlight.set(false);
            }
        }, "SamportEnsureDaemonReady").start();
    }

    public static void logPhoneAction(final Context context, final String category, final String message) {
        if (message == null || message.isEmpty()) return;
        final Context appCtx = (context != null) ? context.getApplicationContext() : null;
        final String safeCat = (category != null && !category.isEmpty()) ? category.replace(":", "_") : "APP";
        final String safeMsg = message.replace('\n', ' ').replace('\r', ' ');
        new Thread(() -> {
            sendLocalDaemonCommand(appCtx, "LOG_ACTION:" + safeCat + ":" + safeMsg, 600);
        }, "SamportLogAction").start();
    }

    public static void logPhoneAction(final String category, final String message) {
        logPhoneAction(null, category, message);
    }

    public static boolean isDeXMarkedActive(Context context) {
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getBoolean(KEY_DEX_ACTIVE, false);
    }

    public static void setDeXMarkedActive(Context context, boolean active) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putBoolean(KEY_DEX_ACTIVE, active)
                .apply();
    }

    public static int getSelectedWfdMode(Context context) {
        int m = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getInt(KEY_WFD_MODE, 2);
        return (m == 0) ? 0 : 2;
    }

    public static void setSelectedWfdMode(Context context, int mode) {
        int normalized = (mode == 0) ? 0 : 2;
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putInt(KEY_WFD_MODE, normalized)
                .apply();
    }

    public static boolean isFoldInnerScreenSelected(Context context) {
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getBoolean(KEY_FOLD_INNER, false);
    }

    public static void setFoldInnerScreenSelected(Context context, boolean inner) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putBoolean(KEY_FOLD_INNER, inner)
                .apply();
    }

    public static String getWifiIpAddress(Context context) {
        try {
            WifiManager wm = (WifiManager) context.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm != null) {
                WifiInfo info = wm.getConnectionInfo();
                if (info != null) {
                    int ip = info.getIpAddress();
                    if (ip != 0) {
                        return (ip & 0xFF) + "." + ((ip >> 8) & 0xFF) + "." + ((ip >> 16) & 0xFF) + "." + ((ip >> 24) & 0xFF);
                    }
                }
            }
        } catch (Throwable ignored) {}

        try {
            Enumeration<NetworkInterface> en = NetworkInterface.getNetworkInterfaces();
            while (en != null && en.hasMoreElements()) {
                NetworkInterface nif = en.nextElement();
                if (!nif.isUp() || nif.isLoopback()) continue;
                String name = nif.getName();
                if (!name.startsWith("wlan") && !name.startsWith("swlan")) continue;
                Enumeration<InetAddress> addrs = nif.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (addr instanceof Inet4Address && !addr.isLoopbackAddress()) {
                        return addr.getHostAddress();
                    }
                }
            }
        } catch (Throwable ignored) {}
        return "";
    }

    public static boolean isLocalDaemonAlive(Context context, int timeoutMs) {
        String resp = sendLocalDaemonCommand(context, "PING", timeoutMs);
        return resp != null && resp.startsWith("PONG");
    }

    public static boolean isLocalDaemonAlive() {
        return isLocalDaemonAlive(null, 250);
    }

    public static String sendLocalDaemonCommand(Context context, String cmd, int timeoutMs) {
        if (cmd == null) return null;
        try (DatagramSocket sock = new DatagramSocket()) {
            sock.setSoTimeout(timeoutMs);
            byte[] key = (context != null) ? getPairKey(context) : (sCachedPairKeys.isEmpty() ? null : sCachedPairKeys.get(0));
            String wire = cmd;
            if (key != null) {
                String signed = SamportCrypto.signUdpText(key, cmd);
                if (signed != null) {
                    wire = signed;
                }
            }
            byte[] data = wire.getBytes(StandardCharsets.UTF_8);
            InetAddress localhost = InetAddress.getByName("127.0.0.1");
            DatagramPacket pkt = new DatagramPacket(data, data.length, localhost, LOCAL_DAEMON_PORT);
            sock.send(pkt);
            byte[] buf = new byte[16384];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            sock.receive(resp);
            return new String(resp.getData(), 0, resp.getLength(), StandardCharsets.UTF_8).trim();
        } catch (Throwable e) {
            return null;
        }
    }

    public static String sendLocalDaemonCommand(String cmd, int timeoutMs) {
        return sendLocalDaemonCommand(null, cmd, timeoutMs);
    }

    /**
     * Sends an AES-256-GCM encrypted UDP message ("SENC:...") to the paired computer ONLY.
     * Plaintext UDP broadcasts are never sent.
     */
    public static void sendEncryptedUdpToMac(Context context, String payload, boolean allowEncryptedSubnetBroadcast) {
        byte[] key = getActiveDesktopKey(context);
        if (key == null || payload == null || payload.isEmpty()) return;

        List<InetAddress> targets = new ArrayList<>();
        String savedMac = getSavedMacIP(context);
        if (!savedMac.isEmpty() && SamportCrypto.isValidIPv4(savedMac)) {
            try { targets.add(InetAddress.getByName(savedMac)); } catch (Throwable ignored) {}
        }
        if (allowEncryptedSubnetBroadcast) {
            try {
                Enumeration<NetworkInterface> en = NetworkInterface.getNetworkInterfaces();
                while (en != null && en.hasMoreElements()) {
                    NetworkInterface nif = en.nextElement();
                    if (!nif.isUp() || nif.isLoopback()) continue;
                    for (InterfaceAddress ia : nif.getInterfaceAddresses()) {
                        InetAddress bcast = ia.getBroadcast();
                        if (bcast != null && !targets.contains(bcast)) {
                            targets.add(bcast);
                        }
                    }
                }
            } catch (Throwable ignored) {}
        }
        if (targets.isEmpty()) return;

        try (DatagramSocket sock = new DatagramSocket()) {
            if (allowEncryptedSubnetBroadcast) {
                sock.setBroadcast(true);
            }
            // Send 2 rounds with a fresh nonce per send to avoid replay collisions while maintaining reliability
            for (int round = 0; round < 2; round++) {
                String enc = SamportCrypto.encryptUdpMessage(key, payload);
                if (enc == null) return;
                byte[] data = enc.getBytes(StandardCharsets.UTF_8);
                for (InetAddress target : targets) {
                    try {
                        DatagramPacket pkt = new DatagramPacket(data, data.length, target, MAC_UDP_PORT);
                        sock.send(pkt);
                    } catch (Throwable ignored) {}
                }
                if (round == 0) {
                    try { Thread.sleep(60); } catch (InterruptedException ignored) {}
                }
            }
        } catch (Throwable ignored) {}
    }

    /**
     * Discovers ONLY this phone's own Wireless ADB TLS port via mDNS (strictly matching phoneIP or 127.0.0.1)
     * with serialized NsdManager.resolveService() so concurrent discoveries on multi-device LANs never drop.
     */
    private static int discoverLocalAdbTlsPort(Context context, long timeoutMs) {
        final NsdManager nsd = (NsdManager) context.getSystemService(Context.NSD_SERVICE);
        if (nsd == null) return 0;

        final AtomicInteger foundPort = new AtomicInteger(0);
        final CountDownLatch latch = new CountDownLatch(1);
        final String phoneIP = getWifiIpAddress(context);
        final ConcurrentLinkedQueue<NsdServiceInfo> resolveQueue = new ConcurrentLinkedQueue<>();
        final AtomicBoolean resolving = new AtomicBoolean(false);

        final Runnable[] pumpRef = new Runnable[1];
        pumpRef[0] = () -> {
            if (foundPort.get() > 0) return;
            if (!resolving.compareAndSet(false, true)) return;
            NsdServiceInfo next = resolveQueue.poll();
            if (next == null) {
                resolving.set(false);
                return;
            }
            try {
                nsd.resolveService(next, new NsdManager.ResolveListener() {
                    @Override
                    public void onResolveFailed(NsdServiceInfo info, int errorCode) {
                        resolving.set(false);
                        pumpRef[0].run();
                    }

                    @Override
                    public void onServiceResolved(NsdServiceInfo info) {
                        try {
                            InetAddress host = info.getHost();
                            int port = info.getPort();
                            if (port > 0 && host != null) {
                                String hostAddr = host.getHostAddress();
                                // Strictly match THIS phone's IP or loopback — NEVER accept another device's port!
                                if ((!phoneIP.isEmpty() && phoneIP.equals(hostAddr)) || "127.0.0.1".equals(hostAddr)) {
                                    foundPort.set(port);
                                    latch.countDown();
                                }
                            }
                        } finally {
                            resolving.set(false);
                            if (foundPort.get() == 0) {
                                pumpRef[0].run();
                            }
                        }
                    }
                });
            } catch (Throwable e) {
                resolving.set(false);
                pumpRef[0].run();
            }
        };

        NsdManager.DiscoveryListener listener = new NsdManager.DiscoveryListener() {
            @Override
            public void onStartDiscoveryFailed(String serviceType, int errorCode) {
                latch.countDown();
            }

            @Override
            public void onStopDiscoveryFailed(String serviceType, int errorCode) {}

            @Override
            public void onDiscoveryStarted(String serviceType) {}

            @Override
            public void onDiscoveryStopped(String serviceType) {}

            @Override
            public void onServiceFound(NsdServiceInfo serviceInfo) {
                if (foundPort.get() == 0 && serviceInfo != null) {
                    resolveQueue.offer(serviceInfo);
                    pumpRef[0].run();
                }
            }

            @Override
            public void onServiceLost(NsdServiceInfo serviceInfo) {}
        };

        try {
            nsd.discoverServices("_adb-tls-connect._tcp.", NsdManager.PROTOCOL_DNS_SD, listener);
            latch.await(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (Throwable ignored) {
        } finally {
            try { nsd.stopServiceDiscovery(listener); } catch (Throwable ignored) {}
        }
        return foundPort.get();
    }
}
