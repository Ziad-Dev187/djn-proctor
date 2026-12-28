package com.ziad.djnproctor;

import android.app.AlarmManager;
import android.app.NotificationManager;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;

/** Permission state checks. Every sensitive permission is explained in
 *  the UI before the system page is opened, with the consequence of
 *  refusing stated plainly. */
final class Perms {
    private Perms() {}

    static boolean accessibilityOn(Context ctx) {
        String enabled = Settings.Secure.getString(ctx.getContentResolver(),
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        if (enabled == null) return false;
        ComponentName want = new ComponentName(ctx, ProctorAccessibilityService.class);
        for (String part : enabled.split(":")) {
            ComponentName cn = ComponentName.unflattenFromString(part);
            if (want.equals(cn)) return true;
        }
        return false;
    }

    static boolean dndAccess(Context ctx) {
        NotificationManager nm = (NotificationManager)
                ctx.getSystemService(Context.NOTIFICATION_SERVICE);
        return nm != null && nm.isNotificationPolicyAccessGranted();
    }

    static boolean notificationsOn(Context ctx) {
        if (Build.VERSION.SDK_INT < 33) return true;
        return ctx.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                == PackageManager.PERMISSION_GRANTED;
    }

    static boolean exactAlarms(Context ctx) {
        if (Build.VERSION.SDK_INT < 31) return true;
        AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
        return am != null && am.canScheduleExactAlarms();
    }

    static boolean deviceAdminOn(Context ctx) {
        DevicePolicyManager dpm = (DevicePolicyManager)
                ctx.getSystemService(Context.DEVICE_POLICY_SERVICE);
        return dpm != null && dpm.isAdminActive(
                new ComponentName(ctx, ProctorAdminReceiver.class));
    }

    static boolean batteryUnrestricted(Context ctx) {
        android.os.PowerManager pm = (android.os.PowerManager)
                ctx.getSystemService(Context.POWER_SERVICE);
        return pm != null && pm.isIgnoringBatteryOptimizations(ctx.getPackageName());
    }

    static Intent accessibilitySettings() {
        return new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    }
    static Intent dndSettings() {
        return new Intent(Settings.ACTION_NOTIFICATION_POLICY_ACCESS_SETTINGS)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    }
    static Intent exactAlarmSettings(Context ctx) {
        Intent i = new Intent(Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM,
                Uri.parse("package:" + ctx.getPackageName()));
        return i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    }
    static Intent batterySettings(Context ctx) {
        Intent i = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                Uri.parse("package:" + ctx.getPackageName()));
        return i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    }
    static Intent appSettings(Context ctx) {
        Intent i = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:" + ctx.getPackageName()));
        return i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    }
    static Intent deviceAdminSettings(Context ctx) {
        Intent i = new Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN);
        i.putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN,
                new ComponentName(ctx, ProctorAdminReceiver.class));
        i.putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                L.s("قفل أقوى اختياري: يمنع إلغاء تثبيت المراقب حتى توقفه بنفسك من الإعدادات خارج الجلسات.",
                    "Optional stronger lock: prevents uninstalling Djn Proctor until you turn it off yourself in Settings, outside sessions."));
        return i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    }
}
