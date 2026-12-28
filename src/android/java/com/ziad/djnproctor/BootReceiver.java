package com.ziad.djnproctor;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

import java.util.TimeZone;

public class BootReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context ctx, Intent intent) {
        // Only the two protected system actions, exactly.
        String action = intent == null ? null : intent.getAction();
        if (!Intent.ACTION_BOOT_COMPLETED.equals(action)
                && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
            return;
        }
        final PendingResult pending = goAsync();
        final Context app = ctx.getApplicationContext();
        final String act = action;
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    UpdateCheck.revokeExpiredGrant(app);
                    Store store = Store.get(app);
                    long now = System.currentTimeMillis();
                    synchronized (Store.docLock()) {
                        if (Intent.ACTION_BOOT_COMPLETED.equals(act)) {
                            Engine.onDeviceRestarted(app, store, now);
                        } else {
                            Engine.checkpoint(app, store, now, true);
                        }
                        try {
                            Logic.generateScheduled(store.doc, now,
                                    TimeZone.getDefault());
                        } catch (IllegalArgumentException
                                clockOutOfRange) {
                            // Clock outside the supported range:
                            // tick/schedule/widget still run.
                        }
                    }
                    Engine.tick(app, store, now);
                    Engine.scheduleAll(app, store);
                    ProctorWidget.updateAll(app);
                } finally {
                    pending.finish();
                }
            }
        }, "boot-receiver").start();
    }
}
