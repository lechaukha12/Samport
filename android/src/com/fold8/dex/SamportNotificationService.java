package com.fold8.dex;

import android.app.Notification;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.drawable.BitmapDrawable;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;
import android.util.Base64;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Real-time Notification Sync Listener for Samport Continuity Suite.
 * Notifications are NEVER broadcast in plaintext to the LAN; they are pushed strictly to the
 * local Fold8DeXDaemon (127.0.0.1), which delivers them encrypted (AES-256-GCM) to the paired PC
 * and queues them for authenticated USB/Wi-Fi Continuity polling.
 */
public final class SamportNotificationService extends NotificationListenerService {

    private final ConcurrentHashMap<String, Long> recentSigs = new ConcurrentHashMap<>();
    private final Set<String> uploadedIconPkgs = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private final ExecutorService pushExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "SamportNotifPush");
        t.setDaemon(true);
        return t;
    });

    @Override
    public void onNotificationPosted(StatusBarNotification sbn) {
        if (sbn == null) return;
        try {
            final String pkg = sbn.getPackageName();
            if (pkg == null || pkg.isEmpty()) return;
            if ("com.fold8.dex".equals(pkg) || "android".equals(pkg) || "com.android.systemui".equals(pkg)) {
                return;
            }
            if (sbn.isOngoing()) {
                return;
            }
            Notification notif = sbn.getNotification();
            if (notif == null) return;
            if ((notif.flags & Notification.FLAG_GROUP_SUMMARY) != 0) {
                return;
            }

            Bundle extras = notif.extras;
            if (extras == null) return;

            CharSequence titleCs = extras.getCharSequence(Notification.EXTRA_TITLE);
            CharSequence textCs = extras.getCharSequence(Notification.EXTRA_BIG_TEXT);
            if (textCs == null || textCs.length() == 0) {
                textCs = extras.getCharSequence(Notification.EXTRA_TEXT);
            }

            String title = titleCs != null ? titleCs.toString().trim() : "";
            String text = textCs != null ? textCs.toString().trim() : "";
            if (title.isEmpty() && text.isEmpty()) return;

            long now = System.currentTimeMillis();
            String sig = pkg + "|" + title + "|" + text;
            Long prevTs = recentSigs.get(sig);
            if (prevTs != null && (now - prevTs) < 6000L) {
                return;
            }
            recentSigs.put(sig, now);
            if (recentSigs.size() > 64) {
                recentSigs.clear();
                recentSigs.put(sig, now);
            }

            String appLabel = resolveAppLabel(pkg);
            final String payload = b64(appLabel) + ":" + b64(title) + ":" + b64(text) + "::" + b64(pkg);
            pushExecutor.execute(() -> {
                if (!uploadedIconPkgs.contains(pkg)) {
                    ensureAppIconUploadedToDaemon(pkg);
                }
                String resp = DeXController.sendLocalDaemonCommand(getApplicationContext(), "PUSH_NOTIF:" + payload, 800);
                // If daemon restarted or evicted its icon cache, it replies OK:NOTIF_QUEUED:NEED_ICON
                if (resp != null && resp.contains("NEED_ICON")) {
                    uploadedIconPkgs.remove(pkg);
                    ensureAppIconUploadedToDaemon(pkg);
                }
            });
        } catch (Throwable ignored) {}
    }

    private void ensureAppIconUploadedToDaemon(String pkg) {
        if (pkg == null || pkg.isEmpty()) return;
        try {
            PackageManager pm = getPackageManager();
            Drawable d = pm.getApplicationIcon(pkg);
            if (d == null) return;
            Bitmap bmp;
            if (d instanceof BitmapDrawable && ((BitmapDrawable) d).getBitmap() != null) {
                Bitmap orig = ((BitmapDrawable) d).getBitmap();
                bmp = Bitmap.createScaledBitmap(orig, 72, 72, true);
            } else {
                bmp = Bitmap.createBitmap(72, 72, Bitmap.Config.ARGB_8888);
                Canvas canvas = new Canvas(bmp);
                d.setBounds(0, 0, canvas.getWidth(), canvas.getHeight());
                d.draw(canvas);
            }
            ByteArrayOutputStream bos = new ByteArrayOutputStream(4096);
            bmp.compress(Bitmap.CompressFormat.PNG, 90, bos);
            if (!(d instanceof BitmapDrawable) || ((BitmapDrawable) d).getBitmap() != bmp) {
                bmp.recycle();
            }
            byte[] pngBytes = bos.toByteArray();
            if (pngBytes.length < 32 || pngBytes.length > 256 * 1024) return;

            byte[] pkgBytes = pkg.getBytes(StandardCharsets.UTF_8);
            byte[] key = DeXController.getPairKey(getApplicationContext());
            try (Socket sock = new Socket()) {
                sock.connect(new InetSocketAddress("127.0.0.1", 7240), 700);
                sock.setSoTimeout(1500);
                DataOutputStream dos = new DataOutputStream(sock.getOutputStream());
                if (key != null) {
                    long tsSec = System.currentTimeMillis() / 1000L;
                    byte[] nonce = SamportCrypto.randomBytes(16);
                    byte[] magic = "SICO".getBytes(StandardCharsets.UTF_8);
                    byte[] hmac = SamportCrypto.computeTcpAuthHmac(key, tsSec, nonce, magic, null);
                    dos.writeBytes("AUT2");
                    dos.writeLong(tsSec);
                    dos.write(nonce);
                    dos.write(magic);
                    dos.write(hmac);
                } else {
                    dos.writeBytes("SICO");
                }
                dos.writeInt(pkgBytes.length);
                dos.write(pkgBytes);
                dos.writeInt(pngBytes.length);
                dos.write(pngBytes);
                dos.flush();
                BufferedReader br = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
                String ack = br.readLine();
                if (ack != null && ack.startsWith("OK:ICON")) {
                    uploadedIconPkgs.add(pkg);
                }
            }
        } catch (Throwable ignored) {}
    }

    private String resolveAppLabel(String pkg) {
        try {
            PackageManager pm = getPackageManager();
            ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
            CharSequence label = pm.getApplicationLabel(ai);
            if (label != null && label.length() > 0) {
                return label.toString();
            }
        } catch (Throwable ignored) {}
        return pkg;
    }

    private static String b64(String s) {
        if (s == null || s.isEmpty()) return "";
        return Base64.encodeToString(s.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
    }

    @Override
    public void onDestroy() {
        pushExecutor.shutdownNow();
        super.onDestroy();
    }
}
