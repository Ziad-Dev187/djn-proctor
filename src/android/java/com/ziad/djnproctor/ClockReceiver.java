package com.ziad.djnproctor;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public class ClockReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context ctx, Intent intent) {
        // Only the two protected system actions, exactly. Anything else
        // that reaches this exported receiver is refused untouched.
        String action = intent == null ? null : intent.getAction();
        boolean exactAlarm = "android.app.action."
                .concat("SCHEDULE_EXACT_ALARM_PERMISSION_STATE_CHANGED")
                .equals(action);
        if (!Intent.ACTION_TIME_CHANGED.equals(action)
                && !Intent.ACTION_TIMEZONE_CHANGED.equals(action)
                && !exactAlarm) {
            return;
        }
        final PendingResult pending = goAsync();
        final Context app = ctx.getApplicationContext();
        final boolean exact = exactAlarm;
        final String act = action;
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    if (exact) {
                        Engine.onExactAlarmPermissionChanged(app,
                                Store.get(app));
                        return;
                    }
                    Store store = Store.get(app);
                    long now = System.currentTimeMillis();
                    Engine.onClockChanged(app, store, now,
                            Intent.ACTION_TIMEZONE_CHANGED.equals(act)
                                    ? "timezone" : "time");
                    Engine.tick(app, store, now);
                    Engine.scheduleAll(app, store);
                    ProctorWidget.updateAll(app);
                } finally {
                    pending.finish();
                }
            }
        }, "clock-receiver").start();
    }
}
