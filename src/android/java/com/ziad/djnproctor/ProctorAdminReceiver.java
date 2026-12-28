package com.ziad.djnproctor;

import android.app.admin.DeviceAdminReceiver;
import android.content.Context;
import android.content.Intent;

/** Optional stronger lock: while device admin is active the app cannot
 *  be uninstalled. The user enables it knowingly and can remove it in
 *  system Settings outside sessions. It grants no other power: the
 *  policies file requests nothing beyond being an admin. */
public class ProctorAdminReceiver extends DeviceAdminReceiver {
    @Override public void onEnabled(Context ctx, Intent intent) {
        Store store = Store.get(ctx);
        store.doc.settings.strongerLock = true;
        store.save();
    }

    @Override public void onDisabled(Context ctx, Intent intent) {
        Store store = Store.get(ctx);
        store.doc.settings.strongerLock = false;
        Model.Session live = store.doc.liveSession();
        if (live != null) {
            // As the disable warning states: recorded in the record.
            Logic.appendEvent(store.doc, "permission_lost", live.id,
                    "kind=device_admin", System.currentTimeMillis());
        }
        store.save();
    }

    @Override public CharSequence onDisableRequested(Context ctx, Intent intent) {
        Store store = Store.get(ctx);
        Model.Session live = store.doc.liveSession();
        if (live != null) {
            return L.s("هناك جلسة جارية. إيقاف القفل الأقوى أثناء الجلسة سيُسجّل في المحضر.",
                    "A session is running. Turning off the stronger lock now will be recorded.");
        }
        return L.s("سيصبح إلغاء تثبيت المراقب ممكنًا من جديد.",
                "Uninstalling Djn Proctor will become possible again.");
    }
}
