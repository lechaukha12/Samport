package com.fold8.dex;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public final class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        if (Intent.ACTION_BOOT_COMPLETED.equals(action) || Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
            DeXController.setDeXMarkedActive(context, false);
            if (Intent.ACTION_BOOT_COMPLETED.equals(action)) {
                // Fold8DeXDaemon does not survive device reboot; clear Ready so Tile & Notification never claim Ready falsely.
                DeXController.setRemoteReady(context, false);
            }
            if (DeXController.isRemoteWakeEnabled(context)) {
                DeXBridgeService.startIfEnabled(context);
            }
            DeXBridgeService.notifyTileUpdate(context);
        }
    }
}
