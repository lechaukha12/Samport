package com.fold8.dex;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.util.Base64;
import android.widget.Toast;

import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Web & Link Handoff receiver ("Open on Mac / PC (Samport)") in Android's native Share sheet.
 * Sends validated HTTP(S) URLs strictly to the local daemon (127.0.0.1:7239), which forwards them
 * encrypted (AES-256-GCM) to the paired computer (never broadcast in plaintext over LAN).
 */
public final class ShareToMacActivity extends Activity {

    private static final Pattern URL_PATTERN = Pattern.compile("(https?://[^\\s\"'<>]+)");

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        handleShareIntent(getIntent());
        finish();
    }

    private void handleShareIntent(Intent intent) {
        if (intent == null) return;
        String sharedText = intent.getStringExtra(Intent.EXTRA_TEXT);
        if ((sharedText == null || sharedText.isEmpty()) && intent.getData() != null) {
            sharedText = intent.getDataString();
        }
        if (sharedText == null || sharedText.trim().isEmpty()) {
            return;
        }
        String raw = sharedText.trim();
        Matcher m = URL_PATTERN.matcher(raw);
        final String targetUrl = m.find() ? m.group(1) : raw;
        if (!SamportCrypto.isValidHttpUrl(targetUrl)) {
            Toast.makeText(
                    this,
                    DeXController.tr("Chỉ hỗ trợ liên kết http:// hoặc https://", "Only http:// or https:// links are supported"),
                    Toast.LENGTH_SHORT
            ).show();
            return;
        }
        final String encoded = Base64.encodeToString(targetUrl.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);

        Toast.makeText(
                this,
                DeXController.tr("Đang mở trên máy tính (Samport)...", "Opening on computer (Samport)..."),
                Toast.LENGTH_SHORT
        ).show();

        final android.content.Context appCtx = getApplicationContext();
        new Thread(() -> {
            DeXController.sendLocalDaemonCommand(appCtx, "PUSH_HANDOFF_URL:" + encoded, 800);
        }, "SamportHandoffShare").start();
    }
}
