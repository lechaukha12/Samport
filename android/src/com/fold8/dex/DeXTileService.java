package com.fold8.dex;

import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

import java.util.concurrent.atomic.AtomicBoolean;

public final class DeXTileService extends TileService {

    private final AtomicBoolean isPreparing = new AtomicBoolean(false);
    private volatile boolean daemonAlive = false;

    @Override
    public void onStartListening() {
        super.onStartListening();
        updateTileState();
        new Thread(() -> {
            daemonAlive = DeXController.isLocalDaemonAlive(getApplicationContext(), 250);
            if (!daemonAlive && DeXController.isDeXMarkedActive(getApplicationContext())) {
                DeXController.setDeXMarkedActive(getApplicationContext(), false);
            }
            updateTileState();
        }, "SamportTileProbe").start();
    }

    @Override
    public void onClick() {
        super.onClick();
        if (isPreparing.get()) return;
        boolean currentlyReady = DeXController.isRemoteReady(this) && daemonAlive;
        int mode = DeXController.getSelectedWfdMode(this);
        if (!currentlyReady) {
            if (!isPreparing.compareAndSet(false, true)) return;
            updateTileState();
            DeXController.ensureDaemonAndMarkReadyAsync(this, (ok, needsUsb, msg) -> {
                isPreparing.set(false);
                daemonAlive = ok;
                DeXBridgeService.refreshNotification(getApplicationContext());
                updateTileState();
            });
        } else {
            DeXController.setRemoteReady(this, false);
            DeXController.setDeXMarkedActive(this, false);
            DeXController.logPhoneAction(this, "TILE", "QS Tile tapped -> Phone NOT READY");
            DeXBridgeService.refreshNotification(getApplicationContext());
            updateTileState();
            new Thread(() -> {
                DeXController.sendLocalDaemonCommand(getApplicationContext(), "SET_REMOTE_CONFIG:0:" + mode, 1200);
                DeXController.sendLocalDaemonCommand(getApplicationContext(), "STOP_WFD_DEX", 2500);
                DeXController.sendEncryptedUdpToMac(getApplicationContext(), "FOLD8_WFD_STOPPED", false);
                DeXBridgeService.notifyTileUpdate(getApplicationContext());
            }, "SamportTileStop").start();
        }
    }

    private void updateTileState() {
        Tile tile = getQsTile();
        if (tile == null) return;
        boolean preparing = isPreparing.get();
        boolean ready = DeXController.isRemoteReady(this) && daemonAlive;
        boolean active = DeXController.isDeXMarkedActive(this) && daemonAlive;
        String modeLabel = (DeXController.getSelectedWfdMode(this) == 0) ? "Mirror" : "DeX";
        tile.setLabel("Samport");
        if (preparing) {
            tile.setState(Tile.STATE_ACTIVE);
            tile.setSubtitle(DeXController.tr("Đang chuẩn bị...", "Starting..."));
        } else if (active && ready) {
            tile.setState(Tile.STATE_ACTIVE);
            tile.setSubtitle(DeXController.tr("Đang kết nối (" + modeLabel + ")", "Active (" + modeLabel + ")"));
        } else if (ready) {
            tile.setState(Tile.STATE_ACTIVE);
            tile.setSubtitle(DeXController.tr("Sẵn sàng (" + modeLabel + ")", "Ready (" + modeLabel + ")"));
        } else {
            tile.setState(Tile.STATE_INACTIVE);
            tile.setSubtitle(DeXController.tr("Chạm để sẵn sàng", "Tap to start"));
        }
        tile.updateTile();
    }
}
