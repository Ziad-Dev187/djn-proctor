package com.ziad.djnproctor;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.widget.RemoteViews;


/** Home-screen widget: current or next session at a glance. */
public class ProctorWidget extends AppWidgetProvider {
    @Override public void onUpdate(Context ctx, AppWidgetManager mgr, int[] ids) {
        // A widget refresh never crashes the host process: a
        // concurrent document change mid-build is retried on
        // the next update, exactly as updateAll already does.
        try {
            if (ids.length > 0) {
                mgr.updateAppWidget(ids, build(ctx));
            }
        } catch (Exception ignored) { }
    }

    static void updateAll(Context ctx) {
        try {
            AppWidgetManager mgr = AppWidgetManager.getInstance(ctx);
            int[] ids = mgr.getAppWidgetIds(new ComponentName(ctx, ProctorWidget.class));
            if (ids.length > 0) {
                mgr.updateAppWidget(ids, build(ctx));
            }
        } catch (Exception ignored) { }
    }

    private static RemoteViews build(Context ctx) {
        Store store = Store.get(ctx);
        long now = System.currentTimeMillis();
        RemoteViews rv = new RemoteViews(ctx.getPackageName(), R.layout.widget_proctor);
        rv.setTextViewText(R.id.widget_title, "Djn Proctor — " + L.s("المراقب", "The Proctor"));
        // Capture primitives under the document lock: the
        // session objects are mutable and shared, so reading
        // their fields (or the area lookup) unlocked could
        // mix two states in one line.
        String liveState = null;
        String liveAreaName = "";
        long liveRemainingMs = 0;
        boolean hasNext = false;
        long nextPlannedStart = 0;
        String nextAreaName = "";
        synchronized (Store.docLock()) {
            Model.Session live = null;
            Model.Session next = null;
            for (Model.Session cand : store.sessionsSnapshot()) {
                if (cand.isLive()) live = cand;
                if (("scheduled".equals(cand.state)
                        || "checkin".equals(cand.state))
                        && cand.plannedStart + 30 * Logic.MIN >= now
                        && (next == null
                                || cand.plannedStart
                                    < next.plannedStart)) {
                    next = cand;
                }
            }
            if (live != null) {
                Model.Area area = store.doc.area(live.areaId);
                liveState = live.state;
                liveAreaName = area != null ? area.name : "";
                liveRemainingMs = Engine.focusRemainingMs(live);
            }
            if (next != null) {
                Model.Area area = store.doc.area(next.areaId);
                hasNext = true;
                nextPlannedStart = next.plannedStart;
                nextAreaName = area != null ? area.name : "";
            }
        }
        String line;
        if (liveState != null && ("active".equals(liveState)
                || "paused".equals(liveState)
                || "break".equals(liveState))) {
            line = L.stateName(liveState) + " · "
                    + liveAreaName + " · "
                    + L.s("المتبقي ", "remaining ")
                    + Engine.fmtDuration(liveRemainingMs);
        } else {
            if (hasNext) {
                // The widget never shows goal text.
                line = L.s("الجلسة القادمة ", "Next session ")
                        + Engine.fmtClock(nextPlannedStart) + " · "
                        + nextAreaName;
            } else {
                line = L.s("لا جلسة قادمة. حدّد موعدك التالي.",
                        "No session ahead. Set your next hour.");
            }
        }
        rv.setTextViewText(R.id.widget_line, Ui.clean(line));
        Intent open = new Intent(ctx, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(ctx, 77, open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        rv.setOnClickPendingIntent(R.id.widget_root, pi);
        return rv;
    }
}
