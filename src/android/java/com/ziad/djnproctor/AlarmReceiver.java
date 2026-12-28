package com.ziad.djnproctor;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

import java.util.TimeZone;

public class AlarmReceiver extends BroadcastReceiver {
    @Override public void onReceive(final Context ctx,
                                    final Intent intent) {
        final PendingResult pending = goAsync();
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    handle(ctx.getApplicationContext(), intent);
                } finally {
                    pending.finish();
                }
            }
        }, "alarm-receiver").start();
    }
    private void handle(Context ctx, Intent intent) {
        Store store = Store.get(ctx);
        long now = System.currentTimeMillis();
        int kind = intent.getIntExtra(Engine.EXTRA_KIND, 0);
        if (kind == 99 || UpdateCheck.ACTION_GRANT_EXPIRY.equals(
                intent.getAction())) {
            UpdateCheck.revokeExpiredGrant(ctx);
            return;
        }
        String sessionId = intent.getStringExtra(Engine.EXTRA_SESSION);
        Engine.tick(ctx, store, now);
        // Re-fetch after the tick and capture primitives
        // under the document lock: the tick may have moved
        // or removed the session, and its fields are mutable
        // shared state. Notifications fire from the snapshot.
        String state;
        long plannedStart;
        String areaName;
        boolean timeUp;
        boolean breakDone;
        boolean pauseDone;
        synchronized (Store.docLock()) {
            Model.Session s = store.doc.session(sessionId);
            // Window check: a stale alarm from an old
            // plannedStart or state never notifies outside
            // its kind's window.
            if (s != null && !Logic.alarmNotificationDue(kind,
                    s.plannedStart, now)) {
                Engine.scheduleAll(ctx, store);
                return;
            }
            if (s == null) {
                Engine.scheduleAll(ctx, store);
                return;
            }
            state = s.state;
            plannedStart = s.plannedStart;
            Model.Area area = store.doc.area(s.areaId);
            areaName = area != null ? area.name : "";
            timeUp = Engine.timeUp(s);
            breakDone = breakElapsed(store, s);
            pauseDone = pauseElapsed(store, s);
        }
        switch (kind) {
            case Engine.K_REMIND_10:
                if ("scheduled".equals(state)) {
                    Notify.showFor(ctx, sessionId, kind, Notify.CH_REMIND,
                            L.s("المراقب — جلسة بعد عشر دقائق", "Djn Proctor — session in ten minutes"),
                            L.s("المجال: " + areaName + ". جهّز أدواتك قبل الموعد.",
                                "Area: " + areaName + ". Prepare your tools before the hour."),
                            false);
                }
                break;
            case Engine.K_REMIND_0:
                if ("scheduled".equals(state)) {
                    Notify.showFor(ctx, sessionId, kind, Notify.CH_REMIND,
                            L.s("المراقب — حان موعد الجلسة", "Djn Proctor — the session hour has come"),
                            L.s("المجال: " + areaName + ". ابدأ تسجيل الحضور الآن.",
                                "Area: " + areaName + ". Begin check-in now."),
                            true);
                }
                break;
            case Engine.K_LATE_5:
                if ("scheduled".equals(state)) {
                    Notify.showFor(ctx, sessionId, kind, Notify.CH_REMIND,
                            L.s("المراقب — تأخر خمس دقائق", "Djn Proctor — five minutes late"),
                            L.s("الجلسة لم تبدأ بعد. التأخر يُخصم من درجة التركيز، دقيقة بدقيقة.",
                                "The session has not begun. Lateness is deducted from the focus score, minute by minute."),
                            true);
                }
                break;
            case Engine.K_LATE_15:
                if ("scheduled".equals(state)) {
                    Notify.showFor(ctx, sessionId, kind, Notify.CH_REMIND,
                            L.s("المراقب — تأخر خمس عشرة دقيقة", "Djn Proctor — fifteen minutes late"),
                            L.s("عند ثلاثين دقيقة تُسجّل الجلسة فائتة. ابدأ تسجيل الحضور الآن إن كنت ستلتزم.",
                                "At thirty minutes the session is recorded missed. Begin check-in now if you will keep it."),
                            true);
                }
                break;
            case Engine.K_TIME_UP:
                if ("active".equals(state) && timeUp) {
                    Notify.showFor(ctx, sessionId, kind, Notify.CH_SESSION,
                            L.s("المراقب — اكتمل وقت الجلسة", "Djn Proctor — session time complete"),
                            L.s("ضع القلم. افتح التطبيق وسجّل النتيجة ليُغلق المحضر.",
                                "Pens down. Open the app and record the outcome to close the record."),
                            true);
                }
                break;
            case Engine.K_BREAK_END:
                if ("break".equals(state) && breakDone) {
                    Notify.showFor(ctx, sessionId, kind, Notify.CH_SESSION,
                            L.s("المراقب — انتهت الاستراحة", "Djn Proctor — break over"),
                            L.s("عد إلى مقعدك الآن. التأخر يُسجّل دقيقة بدقيقة.",
                                "Return to your seat now. Lateness is recorded minute by minute."),
                            true);
                }
                break;
            case Engine.K_PAUSE_END:
                if ("paused".equals(state) && pauseDone) {
                    Notify.showFor(ctx, sessionId, kind, Notify.CH_SESSION,
                            L.s("المراقب — بلغ الإيقاف حدّه", "Djn Proctor — pause limit reached"),
                            L.s("استأنف الجلسة. ما زاد عن الحد يُخصم من الدرجة.",
                                "Resume the session. Time beyond the limit is deducted."),
                            true);
                }
                break;
            default:
                break;
        }
        Engine.scheduleAll(ctx, store);
        ProctorWidget.updateAll(ctx);
    }

    private boolean breakElapsed(Store store, Model.Session s) {
        Model.Template t = store.doc.template(s.templateId);
        return t != null && Engine.stateElapsedMs(s) >= t.breakMinutes * Logic.MIN;
    }
    private boolean pauseElapsed(Store store, Model.Session s) {
        Model.Template t = store.doc.template(s.templateId);
        return t != null && Engine.stateElapsedMs(s) >= t.pauseMaxMinutes * Logic.MIN;
    }
}

