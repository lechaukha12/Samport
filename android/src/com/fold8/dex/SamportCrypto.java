package com.fold8.dex;

import android.util.Base64;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Shared cryptographic primitives for Samport Auth v2 (Android <-> macOS <-> Windows/Linux):
 * - HMAC-SHA256 authentication for TCP :7240 ("AUT2") and UDP :7238/:7239 ("SAUTH:")
 * - AES-256-GCM authenticated encryption for Phone -> Desktop UDP :7237 ("SENC:")
 * - Rolling timestamp (+/- 120s) and nonce replay protection
 */
public final class SamportCrypto {
    public static final String TCP_DOMAIN = "SAMPORT-TCP-V2";
    public static final String UDP_AUTH_DOMAIN = "SAMPORT-UDP-V2";
    public static final String UDP_ENC_AAD = "SAMPORT-UDP-ENC-V2";
    public static final long MAX_CLOCK_SKEW_SEC = 120L;
    private static final long REPLAY_TTL_MS = 180_000L;
    private static final int MAX_NONCE_CACHE = 2048;

    private static final SecureRandom RNG = new SecureRandom();
    private static final Object REPLAY_LOCK = new Object();
    private static final LinkedHashMap<String, Long> SEEN_NONCES = new LinkedHashMap<>(256, 0.75f, false);

    private SamportCrypto() {}

    public static byte[] parseHexKey(String hex) {
        if (hex == null) return null;
        String clean = hex.trim().toLowerCase(java.util.Locale.US);
        if (clean.length() != 64) return null;
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) {
            int hi = Character.digit(clean.charAt(i * 2), 16);
            int lo = Character.digit(clean.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    public static String toHex(byte[] bytes) {
        if (bytes == null) return "";
        char[] hexChars = new char[bytes.length * 2];
        final char[] digits = "0123456789abcdef".toCharArray();
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            hexChars[i * 2] = digits[v >>> 4];
            hexChars[i * 2 + 1] = digits[v & 0x0F];
        }
        return new String(hexChars);
    }

    public static byte[] randomBytes(int len) {
        byte[] b = new byte[len];
        RNG.nextBytes(b);
        return b;
    }

    public static byte[] hmacSha256(byte[] key, byte[]... parts) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            for (byte[] p : parts) {
                if (p != null && p.length > 0) {
                    mac.update(p);
                }
            }
            return mac.doFinal();
        } catch (Throwable t) {
            return null;
        }
    }

    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a == null || b == null || a.length != b.length) return false;
        return MessageDigest.isEqual(a, b);
    }

    public static boolean checkTimestampAndRecordNonce(String scope, long tsSec, String nonceId) {
        if (nonceId == null || nonceId.length() < 8) return false;
        long nowSec = System.currentTimeMillis() / 1000L;
        if (Math.abs(nowSec - tsSec) > MAX_CLOCK_SKEW_SEC) {
            return false;
        }
        long nowMs = System.currentTimeMillis();
        String cacheKey = scope + ":" + nonceId;
        synchronized (REPLAY_LOCK) {
            // Evict expired entries
            Iterator<Map.Entry<String, Long>> it = SEEN_NONCES.entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<String, Long> e = it.next();
                if ((nowMs - e.getValue()) > REPLAY_TTL_MS || SEEN_NONCES.size() > MAX_NONCE_CACHE) {
                    it.remove();
                } else {
                    break;
                }
            }
            if (SEEN_NONCES.containsKey(cacheKey)) {
                return false;
            }
            SEEN_NONCES.put(cacheKey, nowMs);
            return true;
        }
    }

    /**
     * Sign a text UDP packet:
     * SAUTH:<tsSec>:<nonceHex16>:<hmacHex64>:<payload>
     */
    public static String signUdpText(byte[] key, String payload) {
        if (key == null || key.length != 32 || payload == null) return null;
        long tsSec = System.currentTimeMillis() / 1000L;
        String nonceHex = toHex(randomBytes(8));
        String canonical = UDP_AUTH_DOMAIN + ":" + tsSec + ":" + nonceHex + ":" + payload;
        byte[] mac = hmacSha256(key, canonical.getBytes(StandardCharsets.UTF_8));
        if (mac == null) return null;
        return "SAUTH:" + tsSec + ":" + nonceHex + ":" + toHex(mac) + ":" + payload;
    }

    /**
     * Verify a signed text UDP packet and return the inner payload, or null if invalid/replayed.
     */
    public static String verifyUdpText(byte[] key, String rawMsg, String scope) {
        if (key == null || key.length != 32 || rawMsg == null || !rawMsg.startsWith("SAUTH:")) {
            return null;
        }
        // SAUTH:<ts>:<nonce>:<hmac>:<payload...>
        int p1 = rawMsg.indexOf(':', 6);
        if (p1 <= 6) return null;
        int p2 = rawMsg.indexOf(':', p1 + 1);
        if (p2 <= p1 + 1) return null;
        int p3 = rawMsg.indexOf(':', p2 + 1);
        if (p3 <= p2 + 1) return null;

        long tsSec;
        try {
            tsSec = Long.parseLong(rawMsg.substring(6, p1));
        } catch (Throwable e) {
            return null;
        }
        String nonceHex = rawMsg.substring(p1 + 1, p2);
        String macHex = rawMsg.substring(p2 + 1, p3);
        String payload = rawMsg.substring(p3 + 1);

        byte[] providedMac = parseHexKey(macHex);
        if (providedMac == null) return null;

        String canonical = UDP_AUTH_DOMAIN + ":" + tsSec + ":" + nonceHex + ":" + payload;
        byte[] expectedMac = hmacSha256(key, canonical.getBytes(StandardCharsets.UTF_8));
        if (!constantTimeEquals(expectedMac, providedMac)) {
            return null;
        }
        if (!checkTimestampAndRecordNonce(scope, tsSec, nonceHex)) {
            return null;
        }
        return payload;
    }

    /**
     * Encrypt a sensitive UDP message with AES-256-GCM:
     * SENC:<base64(nonce12 || ciphertext || tag16)>
     * Plaintext format: "<tsSec>:<nonceHex8>:<payload>"
     */
    public static String encryptUdpMessage(byte[] key, String payload) {
        if (key == null || key.length != 32 || payload == null) return null;
        try {
            long tsSec = System.currentTimeMillis() / 1000L;
            String innerNonce = toHex(randomBytes(4));
            String plain = tsSec + ":" + innerNonce + ":" + payload;
            byte[] iv = randomBytes(12);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            cipher.updateAAD(UDP_ENC_AAD.getBytes(StandardCharsets.UTF_8));
            byte[] ct = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));
            ByteBuffer bb = ByteBuffer.allocate(iv.length + ct.length);
            bb.put(iv);
            bb.put(ct);
            return "SENC:" + Base64.encodeToString(bb.array(), Base64.NO_WRAP);
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * Decrypt and replay-check a "SENC:..." UDP message.
     */
    public static String decryptUdpMessage(byte[] key, String rawMsg, String scope) {
        if (key == null || key.length != 32 || rawMsg == null || !rawMsg.startsWith("SENC:")) {
            return null;
        }
        try {
            byte[] blob = Base64.decode(rawMsg.substring(5).trim(), Base64.DEFAULT);
            if (blob == null || blob.length < 12 + 16 + 1) return null;
            byte[] iv = new byte[12];
            System.arraycopy(blob, 0, iv, 0, 12);
            byte[] ct = new byte[blob.length - 12];
            System.arraycopy(blob, 12, ct, 0, ct.length);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            cipher.updateAAD(UDP_ENC_AAD.getBytes(StandardCharsets.UTF_8));
            byte[] pt = cipher.doFinal(ct);
            String plain = new String(pt, StandardCharsets.UTF_8);
            int c1 = plain.indexOf(':');
            if (c1 <= 0) return null;
            int c2 = plain.indexOf(':', c1 + 1);
            if (c2 <= c1 + 1) return null;
            long tsSec = Long.parseLong(plain.substring(0, c1));
            String innerNonce = plain.substring(c1 + 1, c2);
            String ivHex = toHex(iv);
            if (!checkTimestampAndRecordNonce(scope, tsSec, ivHex + "_" + innerNonce)) {
                return null;
            }
            return plain.substring(c2 + 1);
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * Compute HMAC-SHA256 for TCP :7240 "AUT2" preamble:
     * - Binary commands: HMAC(key, "SAMPORT-TCP-V2" || tsSec(8B) || nonce(16B) || innerMagic(4B))
     * - Text "CMD\n":    HMAC(key, "SAMPORT-TCP-V2" || tsSec(8B) || nonce(16B) || "CMD\n" || cmdLen(4B) || cmdUtf8)
     */
    public static byte[] computeTcpAuthHmac(byte[] key, long tsSec, byte[] nonce16, byte[] innerMagic4, byte[] cmdBytesOrNull) {
        if (key == null || key.length != 32 || nonce16 == null || nonce16.length != 16
                || innerMagic4 == null || innerMagic4.length != 4) {
            return null;
        }
        ByteBuffer tsBuf = ByteBuffer.allocate(8);
        tsBuf.putLong(tsSec);
        byte[] domain = TCP_DOMAIN.getBytes(StandardCharsets.UTF_8);
        if (cmdBytesOrNull != null) {
            ByteBuffer lenBuf = ByteBuffer.allocate(4);
            lenBuf.putInt(cmdBytesOrNull.length);
            return hmacSha256(key, domain, tsBuf.array(), nonce16, innerMagic4, lenBuf.array(), cmdBytesOrNull);
        }
        return hmacSha256(key, domain, tsBuf.array(), nonce16, innerMagic4);
    }

    public static boolean isValidIPv4(String ip) {
        if (ip == null) return false;
        String s = ip.trim();
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) return false;
        for (String p : parts) {
            if (p.isEmpty() || p.length() > 3) return false;
            for (int i = 0; i < p.length(); i++) {
                char ch = p.charAt(i);
                if (ch < '0' || ch > '9') return false;
            }
            int v = Integer.parseInt(p);
            if (v < 0 || v > 255) return false;
        }
        return true;
    }

    public static boolean isValidHttpUrl(String url) {
        if (url == null) return false;
        String s = url.trim();
        if (s.length() < 10 || s.length() > 4096) return false;
        String low = s.toLowerCase(java.util.Locale.US);
        if (!low.startsWith("http://") && !low.startsWith("https://")) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c <= 0x1F || c == 0x7F || Character.isWhitespace(c)) return false;
        }
        try {
            java.net.URI u = new java.net.URI(s);
            String scheme = u.getScheme();
            String host = u.getHost();
            return scheme != null && ("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme))
                    && host != null && !host.isEmpty();
        } catch (Throwable e) {
            return false;
        }
    }
}
