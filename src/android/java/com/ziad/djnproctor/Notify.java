package com.ziad.djnproctor;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.media.AudioAttributes;
import android.media.RingtoneManager;
import android.net.Uri;

/** Proctor notifications: reminders, session calls, records.
 *  On Android O+ the channel, not the builder, governs sound and
 *  vibration, and a channel's settings cannot be changed after
 *  creation — so the channel id encodes the effective sound/vibrate
 *  combination (and, for session calls, DND bypass), and changing a
 *  setting simply routes to the matching channel. */
final class Notify {
    private Notify() {}

    static final String CH_REMIND = "reminders";
    static final String CH_SESSION = "session";

    private static String channelId(String base, boolean sound,
                                    boolean vibrate, boolean bypassDnd) {
        return base + (sound ? "_s" : "_q") + (vibrate ? "_v" : "_n")
                + (bypassDnd ? "_b" : "");
    }

    private static void ensureChannel(Context ctx, String base, boolean sound,
                                      boolean vibrate, boolean bypassDnd) {
        NotificationManager nm = (NotificationManager)
                ctx.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        String id = channelId(base, sound, vibrate, bypassDnd);
        boolean session = CH_SESSION.equals(base);
        NotificationChannel existing = nm.getNotificationChannel(id);
        if (existing != null) {
            // Name/description follow the current language; the
            // importance and sound the user set stay untouched.
            existing.setName(session
                    ? L.s("أثناء الجلسة", "During a session")
                    : L.s("تذكيرات الجلسات", "Session reminders"));
            existing.setDescription(session
                    ? L.s("انتهاء الكتلة والاستراحة والجلسة",
                            "Block, break and session endings")
                    : L.s("تنبيه قبل الجلسة وعند التأخر",
                            "Calls before a session and when it is late"));
            nm.createNotificationChannel(existing);
            return;
        }
        NotificationChannel ch = new NotificationChannel(id,
                session ? L.s("أثناء الجلسة", "During a session")
                        : L.s("تذكيرات الجلسات", "Session reminders"),
                sound || vibrate ? NotificationManager.IMPORTANCE_HIGH
                        : NotificationManager.IMPORTANCE_DEFAULT);
        ch.setDescription(session
                ? L.s("انتهاء الكتلة والاستراحة والجلسة",
                        "Block, break and session endings")
                : L.s("تنبيه قبل الجلسة وعند التأخر",
                        "Calls before a session and when it is late"));
        ch.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
        if (sound) {
            ch.setSound(RingtoneManager.getDefaultUri(
                    RingtoneManager.TYPE_NOTIFICATION),
                    new AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_NOTIFICATION)
                            .setContentType(
                                    AudioAttributes.CONTENT_TYPE_SONIFICATION)
                            .build());
        } else {
            ch.setSound(null, null);
        }
        ch.enableVibration(vibrate);
        if (vibrate) ch.setVibrationPattern(new long[]{0, 250, 150, 250, 150, 400});
        // Session calls must be heard over the session's own DND;
        // reminders must not bypass the user's DND.
        if (bypassDnd) ch.setBypassDnd(true);
        nm.createNotificationChannel(ch);
    }

    /** True when the user has lowered a channel's importance so
     *  calls would be silent or invisible; the UI must say so. */
    static boolean channelsMuted(Context ctx) {
        NotificationManager nm = (NotificationManager)
                ctx.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return true;
        if (!nm.areNotificationsEnabled()) return true;
        Store store = Store.get(ctx);
        boolean sound = store.doc.settings.alertsSound;
        boolean escalate = store.doc.settings.alertsEscalate;
        // Every variant actually used: non-escalating calls take
        // the no-vibrate channel, escalating calls the vibrate one.
        java.util.List<String> ids = new java.util.ArrayList<String>();
        ids.addAll(Logic.notificationChannelIds(false, sound,
                escalate, false));
        ids.addAll(Logic.notificationChannelIds(true, sound,
                escalate, Perms.dndAccess(ctx)));
        for (String id : ids) {
            NotificationChannel ch = nm.getNotificationChannel(id);
            if (ch != null && ch.getImportance()
                    <= NotificationManager.IMPORTANCE_LOW) return true;
        }
        return false;
    }

    static void ensureChannels(Context ctx) {
        Store store = Store.get(ctx);
        boolean sound = store.doc.settings.alertsSound;
        boolean vibrate = store.doc.settings.alertsEscalate;
        ensureChannel(ctx, CH_REMIND, sound, vibrate, false);
        ensureChannel(ctx, CH_SESSION, sound, vibrate, Perms.dndAccess(ctx));
    }

    static void show(Context ctx, int id, String channel, String title,
                     String body, boolean escalate) {
        showTagged(ctx, null, id, channel, title, body, escalate);
    }

    /** Tag carries the session+kind identity, so a hash collision in
     *  the numeric id cannot merge two sessions' notifications. */
    static void showFor(Context ctx, String sessionId, int kind,
                        String channel, String title, String body,
                        boolean escalate) {
        showTagged(ctx, sessionId + ":" + kind, idFor(sessionId, kind),
                channel, title, body, escalate);
    }

    private static void showTagged(Context ctx, String tag, int id,
                                   String base, String title, String body,
                                   boolean escalate) {
        Store store = Store.get(ctx);
        boolean sound = store.doc.settings.alertsSound;
        boolean vibrate = escalate && store.doc.settings.alertsEscalate;
        boolean bypass = CH_SESSION.equals(base) && Perms.dndAccess(ctx);
        ensureChannel(ctx, base, sound, vibrate, bypass);
        String channel = channelId(base, sound, vibrate, bypass);
        Intent open = new Intent(ctx, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                        | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        open.setData(Uri.parse("djnproctor://notify/"
                + Uri.encode(tag == null ? String.valueOf(id) : tag)));
        PendingIntent pi = PendingIntent.getActivity(ctx, id, open,
                PendingIntent.FLAG_UPDATE_CURRENT
                        | PendingIntent.FLAG_IMMUTABLE);
        Notification publicVersion = new Notification.Builder(ctx, channel)
                .setSmallIcon(R.drawable.ic_stat_seal)
                .setContentTitle("Djn Proctor")
                .setContentText(L.s("تنبيه جلسة.", "Session reminder."))
                .build();
        Notification.Builder b = new Notification.Builder(ctx, channel)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(publicVersion)
                .setSmallIcon(R.drawable.ic_stat_seal)
                .setContentTitle(Ui.clean(title))
                .setContentText(Ui.clean(body))
                .setStyle(new Notification.BigTextStyle().bigText(Ui.clean(body)))
                .setContentIntent(pi)
                .setAutoCancel(true)
                .setCategory(Notification.CATEGORY_REMINDER);
        NotificationManager nm = (NotificationManager)
                ctx.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null && Perms.notificationsOn(ctx)) {
            nm.notify(tag, id, b.build());
        }
    }

    static int idFor(String sessionId, int kind) {
        return Logic.stableId(sessionId, kind);
    }
}
