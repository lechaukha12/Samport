package com.fold8.dex;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ServiceInfo;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.provider.Settings;
import android.service.quicksettings.TileService;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.InputStreamReader;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

public final class DeXBridgeService extends Service {
    public static final String ACTION_STATE_UPDATED = "com.fold8.dex.ACTION_STATE_UPDATED";
    public static final String ACTION_REFRESH_NOTIF = "com.fold8.dex.ACTION_REFRESH_NOTIF";
    private static final String CHANNEL_ID = "fold8_dex_bridge";
    private static final int NOTIF_ID = 7236;

    private volatile boolean isRunning = false;
    private volatile DatagramSocket udpSocket;
    private Thread listenerThread;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    private final BroadcastReceiver notifSyncReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            startForegroundWithNotif(buildNotifText());
        }
    };

    public static void startIfEnabled(Context context) {
        try {
            Intent intent = new Intent(context, DeXBridgeService.class);
            context.startForegroundService(intent);
        } catch (Throwable ignored) {
            try {
                context.startService(new Intent(context, DeXBridgeService.class));
            } catch (Throwable ignored2) {}
        }
    }

    public static void refreshNotification(Context context) {
        try {
            Intent intent = new Intent(ACTION_REFRESH_NOTIF);
            intent.setPackage(context.getPackageName());
            context.sendBroadcast(intent);
        } catch (Throwable ignored) {}
    }

    public static void notifyTileUpdate(Context context) {
        try {
            TileService.requestListeningState(context, new ComponentName(context, DeXTileService.class));
        } catch (Throwable ignored) {}
        try {
            Intent bcast = new Intent(ACTION_STATE_UPDATED);
            bcast.setPackage(context.getPackageName());
            context.sendBroadcast(bcast);
        } catch (Throwable ignored) {}
    }

    @Override
    public void onCreate() {
        super.onCreate();
        DeXController.getPairKey(this);
        IntentFilter filter = new IntentFilter();
        filter.addAction(ACTION_STATE_UPDATED);
        filter.addAction(ACTION_REFRESH_NOTIF);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(notifSyncReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(notifSyncReceiver, filter);
        }
        startForegroundWithNotif(buildNotifText());
        DeXController.syncRemoteConfigToDaemon(this);
        startUdpListener();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        DeXController.getPairKey(this);
        startForegroundWithNotif(buildNotifText());
        DeXController.syncRemoteConfigToDaemon(this);
        if (!isRunning) {
            startUdpListener();
        }
        if (DeXController.isRemoteReady(this) && DeXController.getSelectedWfdMode(this) == 0) {
            prewarmCurtainAsync();
        }
        return START_STICKY;
    }

    private void prewarmCurtainAsync() {
        new Thread(() -> {
            try {
                android.util.DisplayMetrics dm = getResources().getDisplayMetrics();
                int w = Math.max(480, dm.widthPixels);
                int h = Math.max(480, dm.heightPixels);
                renderAndUploadCurtainPng(w, h);
            } catch (Throwable ignored) {}
        }, "SamportPrewarmCurtain").start();
    }

    private String buildNotifText() {
        boolean ready = DeXController.isRemoteReady(this);
        boolean active = DeXController.isDeXMarkedActive(this);
        String modeLabel = (DeXController.getSelectedWfdMode(this) == 0) ? "Mirror" : "DeX";
        if (active && ready) {
            return DeXController.tr("Đang kết nối từ xa (" + modeLabel + ")", "Remote session active (" + modeLabel + ")");
        }
        if (ready) {
            return DeXController.tr("Sẵn sàng kết nối (" + modeLabel + ")", "Ready for connection (" + modeLabel + ")");
        }
        return DeXController.tr("Samport đang chờ bật Sẵn sàng", "Samport standing by");
    }

    private void startForegroundWithNotif(String text) {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) {
                NotificationChannel ch = new NotificationChannel(
                        CHANNEL_ID,
                        "Samport Wireless DeX Bridge",
                        NotificationManager.IMPORTANCE_LOW
                );
                ch.setDescription("Giữ kết nối tự động giữa Samport và MacBook DeX");
                nm.createNotificationChannel(ch);
            }
            Intent openIntent = new Intent(this, MainActivity.class);
            PendingIntent pi = PendingIntent.getActivity(
                    this, 0, openIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
            );
            Notification notif = new Notification.Builder(this, CHANNEL_ID)
                    .setContentTitle("Samport — Samsung Wireless DeX")
                    .setContentText(text)
                    .setSmallIcon(android.R.drawable.ic_menu_share)
                    .setContentIntent(pi)
                    .setOngoing(true)
                    .build();
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else {
                startForeground(NOTIF_ID, notif);
            }
        } catch (Throwable ignored) {}
    }

    private synchronized void startUdpListener() {
        if (isRunning) return;
        isRunning = true;
        listenerThread = new Thread(() -> {
            DatagramSocket sock = null;
            try {
                sock = new DatagramSocket(null);
                sock.setReuseAddress(true);
                sock.bind(new InetSocketAddress(DeXController.APK_UDP_PORT));
                udpSocket = sock;
                byte[] buf = new byte[16384];

                while (isRunning && !sock.isClosed()) {
                    try {
                        DatagramPacket pkt = new DatagramPacket(buf, buf.length);
                        sock.receive(pkt);
                        String rawMsg = new String(pkt.getData(), 0, pkt.getLength(), StandardCharsets.UTF_8).trim();
                        String senderIP = pkt.getAddress().getHostAddress();
                        boolean isLoopback = pkt.getAddress().isLoopbackAddress();
                        handleIncomingUdp(sock, pkt, rawMsg, senderIP, isLoopback);
                    } catch (Throwable pktErr) {
                        if (!isRunning || sock.isClosed()) break;
                    }
                }
            } catch (Throwable ignored) {
            } finally {
                isRunning = false;
                if (sock != null) {
                    try { sock.close(); } catch (Throwable ignored) {}
                }
                if (udpSocket == sock) {
                    udpSocket = null;
                }
            }
        }, "Fold8DeXUdpBridge");
        listenerThread.setDaemon(true);
        listenerThread.start();
    }

    private void handleIncomingUdp(DatagramSocket sock, DatagramPacket pkt, String rawMsg, String senderIP, boolean isLoopback) {
        if (rawMsg == null || rawMsg.isEmpty()) return;

        // 1. Local-only internal commands from Fold8DeXDaemon on 127.0.0.1
        if (isLoopback) {
            if (rawMsg.startsWith("RENDER_CURTAIN:")) {
                String[] p = rawMsg.split(":");
                final int w = (p.length >= 2) ? parseIntSafe(p[1], 1248) : 1248;
                final int h = (p.length >= 3) ? parseIntSafe(p[2], 1972) : 1972;
                new Thread(() -> renderAndUploadCurtainPng(w, h), "SamportRenderCurtain").start();
                sendRawReply(sock, pkt, "OK:RENDERING");
                return;
            }

            if (rawMsg.equals("PHONE_CURTAIN_STOPPED")) {
                DeXController.setDeXMarkedActive(this, false);
                new Thread(() -> {
                    DeXController.sendEncryptedUdpToMac(getApplicationContext(), "FOLD8_WFD_STOPPED", false);
                }, "SamportCurtainNotifyMac").start();
                startForegroundWithNotif(buildNotifText());
                notifyTileUpdate(this);
                sendRawReply(sock, pkt, "OK:NOTIFIED");
                return;
            }

            if (rawMsg.equals("PHONE_OVERLAY_DISCONNECT")) {
                DeXController.logPhoneAction(this, "SESSION", "User tapped Disconnect on Mirror curtain");
                DeXController.setDeXMarkedActive(this, false);
                new Thread(() -> {
                    DeXController.sendLocalDaemonCommand(getApplicationContext(), "STOP_WFD_DEX", 2500);
                    DeXController.sendEncryptedUdpToMac(getApplicationContext(), "FOLD8_WFD_STOPPED", false);
                }, "SamportCurtainDisconnect").start();
                startForegroundWithNotif(buildNotifText());
                notifyTileUpdate(this);
                sendRawReply(sock, pkt, "OK:DISCONNECTING");
                return;
            }
        }

        // 2. Authenticated remote desktop commands ONLY (HMAC-SHA256 + timestamp + nonce replay check)
        // Supports multiple paired computers (up to 8 keys stored in MODE_PRIVATE prefs).
        java.util.List<byte[]> pairKeys = DeXController.getPairKeys(this);
        if (pairKeys.isEmpty()) {
            // Unpaired: ignore all remote LAN packets silently
            return;
        }
        byte[] matchedKey = null;
        String msg = null;
        for (byte[] candidate : pairKeys) {
            String verified = SamportCrypto.verifyUdpText(candidate, rawMsg, "bridge7238");
            if (verified != null) {
                matchedKey = candidate;
                msg = verified;
                break;
            }
        }
        if (msg == null || matchedKey == null) {
            // Invalid HMAC, expired timestamp, or replay -> drop silently
            return;
        }
        final byte[] pairKey = matchedKey;

        if (!isLoopback && senderIP != null && !senderIP.isEmpty()) {
            DeXController.saveMacIP(this, senderIP);
            DeXController.saveActiveDesktopKey(this, pairKey);
        }

        String phoneIP = DeXController.getWifiIpAddress(this);
        boolean hasPerm = DeXController.hasWriteSecureSettings(this);
        boolean active = DeXController.isDeXMarkedActive(this);
        boolean ready = DeXController.isRemoteReady(this);
        int selectedMode = DeXController.getSelectedWfdMode(this);

        if (msg.startsWith("MAC_DISCOVER")) {
            // Fast 150ms liveness probe (keeps total reply well within desktop's 900ms discovery timeout)
            boolean daemonAlive = DeXController.isLocalDaemonAlive(this, 150);
            String reply = "FOLD8_APK_HERE:" + phoneIP + ":" + (hasPerm ? 1 : 0) + ":" + (daemonAlive ? 1 : 0)
                    + ":" + (active ? 1 : 0) + ":" + (ready ? 1 : 0) + ":" + selectedMode;
            sendSignedReply(sock, pkt, pairKey, reply);
            return;
        }

        if (msg.startsWith("MAC_REQUEST_BOOTSTRAP")) {
            // Execute off the UDP listener thread so 4s NSD resolution never blocks other packets
            final DatagramPacket reqCopy = new DatagramPacket(new byte[0], 0, pkt.getAddress(), pkt.getPort());
            final String peer = senderIP;
            new Thread(() -> {
                DeXController.logPhoneAction(this, "BOOTSTRAP", "Paired computer requested wireless daemon bootstrap (" + peer + ")");
                if (DeXController.isLocalDaemonAlive(this, 250)) {
                    DeXController.syncRemoteConfigToDaemonSync(this);
                    sendEncryptedReply(sock, reqCopy, pairKey, "OK:DAEMON_ALREADY_ALIVE:" + DeXController.getWifiIpAddress(this));
                    return;
                }
                String bootRes = DeXController.openWirelessBootstrapIfPermitted(this);
                sendEncryptedReply(sock, reqCopy, pairKey, bootRes);
            }, "SamportRemoteBootstrap").start();
            return;
        }

        if (msg.startsWith("MAC_SYNC_CONFIG")) {
            boolean synced = DeXController.syncRemoteConfigToDaemonSync(this);
            sendSignedReply(sock, pkt, pairKey, (synced ? "OK:SYNCED:" : "ERR:SYNC_FAILED:") + (ready ? 1 : 0) + ":" + selectedMode);
            return;
        }

        if (msg.startsWith("MAC_REQUEST_START")) {
            if (!ready) {
                DeXController.logPhoneAction(this, "CONNECT", "Rejected UDP start from " + senderIP + ": phone not Ready");
                sendSignedReply(sock, pkt, pairKey, "ERR:PHONE_NOT_READY");
                return;
            }
            boolean synced = DeXController.syncRemoteConfigToDaemonSync(this);
            sendSignedReply(sock, pkt, pairKey, synced ? ("ACK:READY:" + selectedMode) : "ERR:DAEMON_UNREACHABLE");
            return;
        }

        if (msg.startsWith("MAC_DEX_CONNECTED")) {
            DeXController.setDeXMarkedActive(this, true);
            if (hasPerm) {
                try {
                    Settings.Global.putInt(getContentResolver(), "adb_wifi_enabled", 0);
                } catch (Throwable ignored) {}
            }
            startForegroundWithNotif(buildNotifText());
            notifyTileUpdate(this);
            DeXController.logPhoneAction(this, "SESSION", "Paired computer connected (" + senderIP + ", mode=" + (selectedMode == 0 ? "Mirror" : "DeX") + ")");
            sendSignedReply(sock, pkt, pairKey, "ACK:CONNECTED");
            return;
        }

        if (msg.startsWith("MAC_DEX_DISCONNECTED")) {
            // Desktop already stops the daemon directly over TCP :7240; only update APK UI/notification here
            // (avoids async duplicate STOP_WFD_DEX racing against rapid reconnects or resolution switches).
            DeXController.logPhoneAction(this, "SESSION", "Paired computer disconnected (" + senderIP + ")");
            DeXController.setDeXMarkedActive(this, false);
            startForegroundWithNotif(buildNotifText());
            notifyTileUpdate(this);
            sendSignedReply(sock, pkt, pairKey, "ACK:STOPPED");
            return;
        }

        if (msg.startsWith("MAC_REQUEST_STOP")) {
            DeXController.logPhoneAction(this, "SESSION", "Paired computer requested stop (" + senderIP + ")");
            DeXController.setDeXMarkedActive(this, false);
            new Thread(() -> {
                DeXController.sendLocalDaemonCommand(getApplicationContext(), "STOP_WFD_DEX", 2500);
            }, "SamportRemoteStop").start();
            startForegroundWithNotif(buildNotifText());
            notifyTileUpdate(this);
            sendSignedReply(sock, pkt, pairKey, "ACK:STOPPED");
        }
    }

    private void sendRawReply(DatagramSocket sock, DatagramPacket req, String reply) {
        try {
            byte[] data = reply.getBytes(StandardCharsets.UTF_8);
            DatagramPacket resp = new DatagramPacket(data, data.length, req.getAddress(), req.getPort());
            sock.send(resp);
        } catch (Throwable ignored) {}
    }

    private void sendSignedReply(DatagramSocket sock, DatagramPacket req, byte[] key, String reply) {
        String signed = SamportCrypto.signUdpText(key, reply);
        if (signed != null) {
            sendRawReply(sock, req, signed);
        }
    }

    private void sendEncryptedReply(DatagramSocket sock, DatagramPacket req, byte[] key, String reply) {
        String enc = SamportCrypto.encryptUdpMessage(key, reply);
        if (enc != null) {
            sendRawReply(sock, req, enc);
        }
    }

    private static int parseIntSafe(String s, int fallback) {
        try { return Integer.parseInt(s.trim()); } catch (Throwable e) { return fallback; }
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    /**
     * Renders the iPhone-Mirroring-style status screen on the Main Thread (so Android Views / TextView
     * always have a valid Looper), then compresses & uploads the PNG off-thread over TCP 127.0.0.1:7240.
     */
    private void renderAndUploadCurtainPng(int panelW, int panelH) {
        try {
            final int w = Math.max(480, Math.min(3200, panelW));
            final int h = Math.max(480, Math.min(3200, panelH));
            final AtomicReference<Bitmap> bmpRef = new AtomicReference<>(null);
            final CountDownLatch renderLatch = new CountDownLatch(1);

            mainHandler.post(() -> {
                try {
                    FrameLayout root = new FrameLayout(DeXBridgeService.this);
                    root.setBackgroundColor(Color.parseColor("#060A2E"));

                    LinearLayout centerBox = new LinearLayout(DeXBridgeService.this);
                    centerBox.setOrientation(LinearLayout.VERTICAL);
                    centerBox.setGravity(Gravity.CENTER_HORIZONTAL);

                    ImageView logo = new ImageView(DeXBridgeService.this);
                    logo.setImageResource(R.drawable.ic_samport_logo);
                    logo.setScaleType(ImageView.ScaleType.FIT_CENTER);
                    LinearLayout.LayoutParams logoLp = new LinearLayout.LayoutParams(dp(92), dp(92));
                    logoLp.bottomMargin = dp(24);
                    centerBox.addView(logo, logoLp);

                    LinearLayout badge = new LinearLayout(DeXBridgeService.this);
                    badge.setOrientation(LinearLayout.HORIZONTAL);
                    badge.setGravity(Gravity.CENTER_VERTICAL);
                    badge.setPadding(dp(16), dp(7), dp(16), dp(7));
                    GradientDrawable badgeBg = new GradientDrawable();
                    badgeBg.setColor(Color.parseColor("#1F3B82F6"));
                    badgeBg.setCornerRadius(dp(999));
                    badgeBg.setStroke(dp(1), Color.parseColor("#5560A5FA"));
                    badge.setBackground(badgeBg);

                    View dot = new View(DeXBridgeService.this);
                    GradientDrawable dotBg = new GradientDrawable();
                    dotBg.setShape(GradientDrawable.OVAL);
                    dotBg.setColor(Color.parseColor("#38BDF8"));
                    dot.setBackground(dotBg);
                    LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dp(8), dp(8));
                    dotLp.rightMargin = dp(8);
                    badge.addView(dot, dotLp);

                    TextView badgeTxt = new TextView(DeXBridgeService.this);
                    badgeTxt.setText(DeXController.tr("Đang kết nối với máy tính", "Connected to Mac / PC"));
                    badgeTxt.setTextColor(Color.parseColor("#BAE6FD"));
                    badgeTxt.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
                    badgeTxt.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
                    badge.addView(badgeTxt);

                    LinearLayout.LayoutParams badgeLp = new LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
                    badgeLp.bottomMargin = dp(20);
                    centerBox.addView(badge, badgeLp);

                    TextView title = new TextView(DeXBridgeService.this);
                    title.setText(DeXController.tr("Điện thoại đang được sử dụng\ntừ xa qua Samport", "Phone is in use\nremotely via Samport"));
                    title.setTextColor(Color.WHITE);
                    title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22f);
                    title.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
                    title.setGravity(Gravity.CENTER);
                    title.setLineSpacing(dp(4), 1.0f);
                    LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
                    titleLp.bottomMargin = dp(12);
                    centerBox.addView(title, titleLp);

                    TextView sub = new TextView(DeXBridgeService.this);
                    sub.setText(DeXController.tr("Nhấn nút Nguồn để tắt / bật màn hình", "Press Power button to toggle screen"));
                    sub.setTextColor(Color.parseColor("#94A3B8"));
                    sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
                    sub.setGravity(Gravity.CENTER);
                    centerBox.addView(sub);

                    FrameLayout.LayoutParams centerLp = new FrameLayout.LayoutParams(
                            FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.CENTER);
                    centerLp.leftMargin = dp(32);
                    centerLp.rightMargin = dp(32);
                    centerLp.bottomMargin = dp(60);
                    root.addView(centerBox, centerLp);

                    TextView btnDisconnect = new TextView(DeXBridgeService.this);
                    btnDisconnect.setText(DeXController.tr("Ngắt kết nối", "Disconnect"));
                    btnDisconnect.setTextColor(Color.WHITE);
                    btnDisconnect.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16.5f);
                    btnDisconnect.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
                    btnDisconnect.setGravity(Gravity.CENTER);
                    GradientDrawable btnBg = new GradientDrawable();
                    btnBg.setColor(Color.parseColor("#DC2626"));
                    btnBg.setCornerRadius(dp(999));
                    btnBg.setStroke(dp(1), Color.parseColor("#66FCA5A5"));
                    btnDisconnect.setBackground(btnBg);

                    int btnW = (int) (w * 0.52f);
                    int btnH = Math.min((int) (h * 0.082f), dp(56));
                    int btnTop = (int) (h * 0.83f - btnH / 2f);
                    FrameLayout.LayoutParams btnLp = new FrameLayout.LayoutParams(btnW, btnH, Gravity.TOP | Gravity.CENTER_HORIZONTAL);
                    btnLp.topMargin = btnTop;
                    root.addView(btnDisconnect, btnLp);

                    int mw = View.MeasureSpec.makeMeasureSpec(w, View.MeasureSpec.EXACTLY);
                    int mh = View.MeasureSpec.makeMeasureSpec(h, View.MeasureSpec.EXACTLY);
                    root.measure(mw, mh);
                    root.layout(0, 0, w, h);

                    Bitmap bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
                    Canvas canvas = new Canvas(bmp);
                    root.draw(canvas);
                    bmpRef.set(bmp);
                } catch (Throwable renderErr) {
                    android.util.Log.w("SamportCurtain", "Curtain View render failed: " + renderErr);
                    DeXController.logPhoneAction(DeXBridgeService.this, "CURTAIN_ERR", "Render failed: " + renderErr);
                } finally {
                    renderLatch.countDown();
                }
            });

            if (!renderLatch.await(3000, TimeUnit.MILLISECONDS)) {
                DeXController.logPhoneAction(this, "CURTAIN_ERR", "Main-thread render timed out (" + w + "x" + h + ")");
                return;
            }
            Bitmap bmp = bmpRef.get();
            if (bmp == null) return;

            ByteArrayOutputStream bos = new ByteArrayOutputStream(65536);
            try {
                bmp.compress(Bitmap.CompressFormat.PNG, 90, bos);
            } finally {
                bmp.recycle();
            }
            byte[] pngBytes = bos.toByteArray();
            if (pngBytes.length < 64) return;

            byte[] key = DeXController.getPairKey(this);
            try (Socket sock = new Socket()) {
                sock.connect(new InetSocketAddress("127.0.0.1", 7240), 1000);
                sock.setSoTimeout(2500);
                DataOutputStream dos = new DataOutputStream(sock.getOutputStream());
                if (key != null) {
                    long tsSec = System.currentTimeMillis() / 1000L;
                    byte[] nonce = SamportCrypto.randomBytes(16);
                    byte[] magic = "SCRT".getBytes(StandardCharsets.UTF_8);
                    byte[] hmac = SamportCrypto.computeTcpAuthHmac(key, tsSec, nonce, magic, null);
                    dos.writeBytes("AUT2");
                    dos.writeLong(tsSec);
                    dos.write(nonce);
                    dos.write(magic);
                    dos.write(hmac);
                } else {
                    dos.writeBytes("SCRT");
                }
                dos.writeInt(w);
                dos.writeInt(h);
                dos.writeInt(pngBytes.length);
                dos.write(pngBytes);
                dos.flush();
                // Wait for daemon ACK before closing so TCP FIN never races the upload
                BufferedReader br = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
                String ack = br.readLine();
                if (ack == null || !ack.startsWith("OK:")) {
                    DeXController.logPhoneAction(this, "CURTAIN_ERR", "SCRT upload rejected: " + ack);
                }
            }
        } catch (Throwable uploadErr) {
            android.util.Log.w("SamportCurtain", "Curtain upload failed: " + uploadErr);
            DeXController.logPhoneAction(this, "CURTAIN_ERR", "SCRT upload exception: " + uploadErr);
        }
    }

    @Override
    public void onDestroy() {
        isRunning = false;
        try { unregisterReceiver(notifSyncReceiver); } catch (Throwable ignored) {}
        DatagramSocket s = udpSocket;
        udpSocket = null;
        if (s != null) {
            try { s.close(); } catch (Throwable ignored) {}
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
