package com.fold8.dex;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Minimalist iPhone-Mirroring-style Phone Ready UI:
 * - Only displays the DeX / Mirror mode toggle and a single Start / Stop button to make the phone ready
 *   to accept incoming remote connections from paired Mac / PC.
 */
public final class MainActivity extends Activity {

    private TextView tvStatus;
    private TextView tabDeX;
    private TextView tabMirror;
    private Button btnStartStop;
    private volatile boolean isPreparing = false;
    private volatile boolean isStopping = false;
    private volatile boolean daemonVerifiedAlive = false;
    private volatile String lastErrorMessage = "";
    private volatile int activeSessionMode = -1;
    private final AtomicLong verifyGen = new AtomicLong(0);

    private final BroadcastReceiver stateReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (!isStopping && !isPreparing) {
                verifyDaemonAndRefreshAsync();
            }
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        DeXController.getPairKey(this);
        DeXController.setRemoteWakeEnabled(this, true);
        buildUi();
        DeXBridgeService.startIfEnabled(this);
        DeXController.logPhoneAction(this, "UI", "MainActivity opened (ready="
                + DeXController.isRemoteReady(this) + ", mode="
                + (DeXController.getSelectedWfdMode(this) == 0 ? "Mirror" : "DeX") + ")");
    }

    @Override
    protected void onResume() {
        super.onResume();
        DeXController.getPairKey(this);
        IntentFilter filter = new IntentFilter(DeXBridgeService.ACTION_STATE_UPDATED);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(stateReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(stateReceiver, filter);
        }
        verifyDaemonAndRefreshAsync();
        refreshUiState();
    }

    @Override
    protected void onPause() {
        super.onPause();
        try {
            unregisterReceiver(stateReceiver);
        } catch (Throwable ignored) {}
    }

    private int dp(int value) {
        return (int) TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, value, getResources().getDisplayMetrics()
        );
    }

    private GradientDrawable roundedBg(int fillColor, int cornerDp) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fillColor);
        gd.setCornerRadius(dp(cornerDp));
        return gd;
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER);
        root.setBackgroundColor(Color.parseColor("#060A2E"));
        root.setPadding(dp(32), dp(32), dp(32), dp(32));

        ImageView logoView = new ImageView(this);
        int logoResId = getResources().getIdentifier("ic_samport_logo", "drawable", getPackageName());
        if (logoResId != 0) {
            logoView.setImageResource(logoResId);
        }
        logoView.setScaleType(ImageView.ScaleType.FIT_CENTER);
        LinearLayout.LayoutParams logoLp = new LinearLayout.LayoutParams(dp(96), dp(96));
        logoLp.bottomMargin = dp(16);
        root.addView(logoView, logoLp);

        TextView title = new TextView(this);
        title.setText("Samport");
        title.setTextColor(Color.WHITE);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 26);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setGravity(Gravity.CENTER);
        root.addView(title);

        tvStatus = new TextView(this);
        tvStatus.setText(DeXController.tr("Chưa sẵn sàng", "Not Ready"));
        tvStatus.setTextColor(Color.parseColor("#8B949E"));
        tvStatus.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        tvStatus.setGravity(Gravity.CENTER);
        tvStatus.setPadding(0, dp(8), 0, dp(24));
        root.addView(tvStatus);

        LinearLayout modePill = new LinearLayout(this);
        modePill.setOrientation(LinearLayout.HORIZONTAL);
        modePill.setGravity(Gravity.CENTER);
        modePill.setPadding(dp(4), dp(4), dp(4), dp(4));
        modePill.setBackground(roundedBg(Color.parseColor("#11183C"), 21));
        LinearLayout.LayoutParams pillLp = new LinearLayout.LayoutParams(dp(240), dp(44));
        pillLp.bottomMargin = dp(22);

        tabDeX = new TextView(this);
        tabDeX.setText("DeX");
        tabDeX.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        tabDeX.setTypeface(Typeface.DEFAULT_BOLD);
        tabDeX.setGravity(Gravity.CENTER);
        tabDeX.setOnClickListener(v -> onModeSelected(2));

        tabMirror = new TextView(this);
        tabMirror.setText("Mirror");
        tabMirror.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        tabMirror.setTypeface(Typeface.DEFAULT_BOLD);
        tabMirror.setGravity(Gravity.CENTER);
        tabMirror.setOnClickListener(v -> onModeSelected(0));

        LinearLayout.LayoutParams tabLp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1.0f);
        modePill.addView(tabDeX, tabLp);
        modePill.addView(tabMirror, tabLp);
        root.addView(modePill, pillLp);

        btnStartStop = new Button(this);
        btnStartStop.setAllCaps(false);
        btnStartStop.setTextColor(Color.WHITE);
        btnStartStop.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        btnStartStop.setTypeface(Typeface.DEFAULT_BOLD);
        btnStartStop.setPadding(dp(28), dp(16), dp(28), dp(16));
        btnStartStop.setOnClickListener(v -> onStartStopClicked());

        LinearLayout.LayoutParams btnLp = new LinearLayout.LayoutParams(
                dp(240),
                LinearLayout.LayoutParams.WRAP_CONTENT
        );
        root.addView(btnStartStop, btnLp);

        setContentView(root);
    }

    private void verifyDaemonAndRefreshAsync() {
        final long myGen = verifyGen.incrementAndGet();
        final Context appCtx = getApplicationContext();
        new Thread(() -> {
            String resp = DeXController.sendLocalDaemonCommand(appCtx, "GET_REMOTE_CONFIG", 1200);
            if (verifyGen.get() != myGen || isPreparing || isStopping) return;

            if (resp != null && resp.startsWith("REMOTE_CONFIG:")) {
                daemonVerifiedAlive = true;
                lastErrorMessage = "";
                String[] parts = resp.substring("REMOTE_CONFIG:".length()).trim().split(":");
                if (parts.length >= 4 && "1".equals(parts[2].trim())) {
                    activeSessionMode = "0".equals(parts[3].trim()) ? 0 : 2;
                    DeXController.setDeXMarkedActive(appCtx, true);
                } else {
                    activeSessionMode = -1;
                    DeXController.setDeXMarkedActive(appCtx, false);
                }
                // Only sync saved config if no bootstrap/start transition is running
                if (!DeXController.isBootstrapInFlight() && !isPreparing && !isStopping) {
                    DeXController.syncRemoteConfigToDaemonSync(appCtx);
                }
            } else {
                daemonVerifiedAlive = false;
                activeSessionMode = -1;
                DeXController.setDeXMarkedActive(appCtx, false);
            }
            if (verifyGen.get() == myGen) {
                refreshUiState();
            }
        }, "SamportVerifyDaemon").start();
    }

    private void onModeSelected(int mode) {
        if (isPreparing || isStopping || (DeXController.isDeXMarkedActive(this) && daemonVerifiedAlive)) return;
        int current = DeXController.getSelectedWfdMode(this);
        if (current == mode) return;
        DeXController.setSelectedWfdMode(this, mode);
        String modeName = (mode == 0) ? "Mirror" : "DeX";
        DeXController.logPhoneAction(this, "MODE", "Phone mode toggled to " + modeName
                + " (ready=" + DeXController.isRemoteReady(this) + ")");
        DeXController.syncRemoteConfigToDaemon(this);
        DeXBridgeService.refreshNotification(this);
        DeXBridgeService.notifyTileUpdate(this);
        refreshUiState();
    }

    private void onStartStopClicked() {
        if (isPreparing || isStopping) return;
        boolean currentlyReady = DeXController.isRemoteReady(this) && daemonVerifiedAlive;
        int mode = DeXController.getSelectedWfdMode(this);

        if (!currentlyReady) {
            isPreparing = true;
            verifyGen.incrementAndGet();
            lastErrorMessage = "";
            refreshUiState();
            DeXController.ensureDaemonAndMarkReadyAsync(this, (readyVerified, needsUsbSetup, message) -> {
                isPreparing = false;
                daemonVerifiedAlive = readyVerified;
                lastErrorMessage = readyVerified ? "" : message;
                refreshUiState();
            });
        } else {
            isStopping = true;
            verifyGen.incrementAndGet();
            DeXController.setRemoteReady(this, false);
            DeXController.setDeXMarkedActive(this, false);
            activeSessionMode = -1;
            lastErrorMessage = "";
            DeXController.logPhoneAction(this, "READY", "User tapped Stop -> Phone NOT READY (stopping any active session)");
            DeXBridgeService.refreshNotification(this);
            refreshUiState();

            final Context appCtx = getApplicationContext();
            new Thread(() -> {
                try {
                    DeXController.sendLocalDaemonCommand(appCtx, "SET_REMOTE_CONFIG:0:" + mode, 1200);
                    DeXController.sendLocalDaemonCommand(appCtx, "STOP_WFD_DEX", 3000);
                    DeXController.sendEncryptedUdpToMac(appCtx, "FOLD8_WFD_STOPPED", false);
                } finally {
                    isStopping = false;
                    DeXBridgeService.refreshNotification(appCtx);
                    DeXBridgeService.notifyTileUpdate(appCtx);
                    refreshUiState();
                }
            }, "SamportStopReady").start();
        }
    }

    private void refreshUiState() {
        final boolean savedReady = DeXController.isRemoteReady(this);
        final boolean alive = daemonVerifiedAlive;
        final boolean effectiveReady = savedReady && alive && !isStopping;
        final boolean active = DeXController.isDeXMarkedActive(this) && effectiveReady;
        final boolean preparing = isPreparing;
        final boolean stopping = isStopping;
        final String errMsg = lastErrorMessage;
        final int wfdMode = DeXController.getSelectedWfdMode(this);
        final int liveMode = (active && activeSessionMode >= 0) ? activeSessionMode : wfdMode;
        final String modeLabel = (liveMode == 0) ? "Mirror" : "DeX";
        runOnUiThread(() -> {
            btnStartStop.setEnabled(!preparing && !stopping);
            boolean modeLocked = preparing || stopping || active;
            tabDeX.setEnabled(!modeLocked);
            tabMirror.setEnabled(!modeLocked);
            tabDeX.setAlpha(modeLocked ? 0.55f : 1.0f);
            tabMirror.setAlpha(modeLocked ? 0.55f : 1.0f);

            if (liveMode == 2) {
                tabDeX.setTextColor(Color.WHITE);
                tabDeX.setBackground(roundedBg(Color.parseColor("#2563EB"), 17));
                tabMirror.setTextColor(Color.parseColor("#8B949E"));
                tabMirror.setBackground(null);
            } else {
                tabMirror.setTextColor(Color.WHITE);
                tabMirror.setBackground(roundedBg(Color.parseColor("#2563EB"), 17));
                tabDeX.setTextColor(Color.parseColor("#8B949E"));
                tabDeX.setBackground(null);
            }

            if (preparing) {
                tvStatus.setText(DeXController.tr("Đang chuẩn bị dịch vụ...", "Preparing service..."));
                tvStatus.setTextColor(Color.parseColor("#F59E0B"));
                btnStartStop.setText(DeXController.tr("Đang kết nối...", "Starting..."));
                btnStartStop.setBackground(roundedBg(Color.parseColor("#334155"), 28));
            } else if (stopping) {
                tvStatus.setText(DeXController.tr("Đang dừng phiên...", "Stopping..."));
                tvStatus.setTextColor(Color.parseColor("#8B949E"));
                btnStartStop.setText(DeXController.tr("Đang dừng...", "Stopping..."));
                btnStartStop.setBackground(roundedBg(Color.parseColor("#334155"), 28));
            } else if (active && effectiveReady) {
                tvStatus.setText(DeXController.tr(
                        "Đang được điều khiển từ xa (" + modeLabel + ")",
                        "Remote session active (" + modeLabel + ")"));
                tvStatus.setTextColor(Color.parseColor("#3FB950"));
                btnStartStop.setText(DeXController.tr("Dừng", "Stop"));
                btnStartStop.setBackground(roundedBg(Color.parseColor("#DA3633"), 28));
            } else if (effectiveReady) {
                tvStatus.setText(DeXController.tr(
                        "Sẵn sàng kết nối (" + modeLabel + ")",
                        "Ready for connection (" + modeLabel + ")"));
                tvStatus.setTextColor(Color.parseColor("#38BDF8"));
                btnStartStop.setText(DeXController.tr("Dừng", "Stop"));
                btnStartStop.setBackground(roundedBg(Color.parseColor("#DA3633"), 28));
            } else if (!errMsg.isEmpty()) {
                tvStatus.setText(errMsg);
                tvStatus.setTextColor(Color.parseColor("#F59E0B"));
                btnStartStop.setText(DeXController.tr("Thử lại", "Retry"));
                btnStartStop.setBackground(roundedBg(Color.parseColor("#2563EB"), 28));
            } else if (savedReady && !alive) {
                tvStatus.setText(DeXController.tr(
                        "Dịch vụ nền chưa chạy — bấm Bắt đầu để khởi động lại hoặc cắm cáp USB 1 lần",
                        "Phone service offline — tap Start to recover or connect USB once"));
                tvStatus.setTextColor(Color.parseColor("#F59E0B"));
                btnStartStop.setText(DeXController.tr("Bắt đầu", "Start"));
                btnStartStop.setBackground(roundedBg(Color.parseColor("#2563EB"), 28));
            } else {
                tvStatus.setText(DeXController.tr("Chưa sẵn sàng", "Not Ready"));
                tvStatus.setTextColor(Color.parseColor("#8B949E"));
                btnStartStop.setText(DeXController.tr("Bắt đầu", "Start"));
                btnStartStop.setBackground(roundedBg(Color.parseColor("#2563EB"), 28));
            }
        });
    }
}
