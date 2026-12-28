package com.ziad.djnproctor;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;

import javax.net.ssl.HttpsURLConnection;

/** Update check against GitHub releases. An update is offered only when
 *  the downloaded APK's SHA-256 matches the release's SHA256SUMS;
 *  on any mismatch the file is deleted when deletion succeeds and
 *  nothing is offered. Failure messages name the actual failure:
 *  no release, network, HTTP status, missing or ambiguous assets,
 *  hash mismatch, archive mismatch, oversize or storage. */
final class UpdateCheck {
    private UpdateCheck() {}

    static final String REPO = "Ziad-Dev187/djn-proctor";

    static final class Outcome {
        String message;
        File apk; // verified, ready to install
        String expectedHash; // re-verified immediately before install
    }

    /** One overall deadline for the whole check+download, so a slow
     *  drip cannot hold the update thread forever. */
    static final long OVERALL_DEADLINE_MS = 5 * 60_000L;

    // One BUSY for update, import, export and session start:
    // Manage.acquireBusy/releaseBusy is the single token guard.
    static final long MAX_APK_BYTES = 64L * 1024 * 1024;
    static final long GRANT_MS = 2 * 60 * 60_000L;

    private static final class UpdateFailure extends Exception {
        final String kind;
        UpdateFailure(String kind, String detail) {
            super(detail);
            this.kind = kind;
        }
    }
    private static String failureMessage(String kind, String detail) {
        if ("no_release".equals(kind)) {
            return L.s("لا توجد نسخة منشورة بعد على GitHub.",
                    "No published release on GitHub yet.");
        }
        if ("asset_missing".equals(kind)) {
            return L.s("أصل من أصول النسخة المنشورة مفقود على GitHub (404)؛ رُفض التحديث ولم يُثبّت شيء.",
                    "A published release asset is missing on GitHub (404); update refused, nothing installed.");
        }
        if ("http".equals(kind)) {
            return L.s("رد GitHub بحالة " + detail + "؛ رُفض التحديث ولم يُثبّت شيء.",
                    "GitHub answered HTTP " + detail + "; update refused, nothing installed.");
        }
        if ("deadline".equals(kind)) {
            return L.s("انتهت مهلة فحص التحديث أو تنزيله؛ لم يُثبّت شيء. تحقق من الاتصال وحاول مجددًا.",
                    "The update check or download timed out; nothing was installed. Check the connection and try again.");
        }
        if ("too_large".equals(kind)) {
            return L.s("ملف التحديث أكبر من الحد المسموح؛ رُفض ولم يُثبّت شيء.",
                    "The update file exceeds the allowed size; refused, nothing installed.");
        }
        if ("redirect".equals(kind)) {
            return L.s("تحويلة تنزيل التحديث غير صالحة أو خرجت عن مضيفي GitHub المسموحين؛ رُفض التحديث.",
                    "The update download redirect was invalid or left the allowed GitHub hosts; update refused.");
        }
        return L.s("تعذّر الوصول إلى GitHub الآن (شبكة أو DNS أو TLS)؛ لم يُثبّت شيء.",
                "GitHub could not be reached now (network, DNS or TLS); nothing was installed.");
    }
    private static String deletedNote(boolean deleted) {
        return deleted ? L.s(" حُذف الملف.", " The file was deleted.")
                : L.s(" تعذّر حذف الملف؛ سيُحذف عند الفحص التالي.",
                        " The file could not be deleted; it will be removed on the next check.");
    }

    static Outcome check(Context ctx) {
        Outcome out = new Outcome();
        long busyToken = Manage.acquireBusy();
        if (busyToken == 0) {
            out.message = L.s("عمل آخر جارٍ؛ انتظر نتيجته ثم حاول مجددًا.",
                    "Other work is running; wait for its result, then try again.");
            return out;
        }
        try {
            revokeExpiredGrantLocked(ctx);
            return checkInner(ctx, out);
        } finally {
            Manage.releaseBusy(busyToken);
        }
    }

    private static volatile HttpsURLConnection activeConnection;
    private static volatile long activeDeadline;
    private static Outcome checkInner(Context ctx, Outcome out) {
        final long deadline = System.nanoTime()
                + OVERALL_DEADLINE_MS * 1_000_000L;
        activeDeadline = deadline;
        // Hard watchdog: disconnects a blocked connection at the
        // deadline even if DNS/TLS/read ignores its timeouts.
        Thread watchdog = new Thread(new Runnable() {
            @Override public void run() {
                try {
                    long waitMs = (deadline - System.nanoTime())
                            / 1_000_000L;
                    if (waitMs > 0) Thread.sleep(waitMs);
                } catch (InterruptedException ignored) { return; }
                if (activeDeadline == deadline) {
                    HttpsURLConnection conn = activeConnection;
                    if (conn != null) conn.disconnect();
                }
            }
        }, "update-watchdog");
        watchdog.setDaemon(true);
        watchdog.start();
        try {
            String json = get("https://api.github.com/repos/" + REPO
                    + "/releases/latest", deadline, true);
            Map<String, Object> rel = Json.obj(Json.parse(json));
            String tag = Json.str(rel, "tag_name", "");
            if (Logic.releaseFlagState(rel, "draft") != 0
                    || Logic.releaseFlagState(rel, "prerelease") != 0) {
                out.message = L.s(
                        "النسخة المنشورة مسودة أو تجريبية؛ رُفض التحديث ولم يُثبّت شيء.",
                        "The published release is a draft or prerelease; update refused, nothing installed.");
                return out;
            }
            String currentVersion = currentVersionName(ctx);
            int versionCmp;
            try {
                versionCmp = Logic.compareVersions(tag, currentVersion);
            } catch (Exception e) {
                out.message = L.s("رقم إصدار النسخة المنشورة غير مفهوم؛ رُفض التحديث.",
                        "The published release version is not readable; update refused.");
                return out;
            }
            if (versionCmp <= 0) {
                out.message = L.s("أنت على أحدث نسخة (" + currentVersion
                                + "). لا يُنزّل إصدار مساوٍ أو أقدم.",
                        "You are on the latest version (" + currentVersion
                                + "). An equal or older release is never downloaded.");
                return out;
            }
            String apkUrl = null, apkName = null, sumsUrl = null;
            String sumsName = null;
            int apkAssets = 0, sumsAssets = 0;
            for (Object o : Json.arr(rel.get("assets"))) {
                Map<String, Object> asset = Json.obj(o);
                String name = Json.str(asset, "name", "");
                String url = Json.str(asset, "browser_download_url", "");
                if (name.toLowerCase().endsWith(".apk")) {
                    apkUrl = url; apkName = name; apkAssets++;
                }
                if ("SHA256SUMS".equals(name)
                        || "SHA256SUMS.txt".equals(name)) {
                    sumsUrl = url; sumsName = name; sumsAssets++;
                }
            }
            if (apkAssets != 1 || sumsAssets > 1) {
                out.message = L.s(
                        "أصول النسخة المنشورة غامضة (أكثر من ملف APK أو بصمات)؛ رُفض التحديث.",
                        "The release assets are ambiguous (more than one APK or sums file); update refused.");
                return out;
            }
            if (apkUrl == null) {
                out.message = L.s("لا توجد نسخة منشورة بعد.", "No published release yet.");
                return out;
            }
            String safeApkName = Logic.sanitizeApkAssetName(apkName);
            if (safeApkName == null) {
                out.message = L.s("اسم ملف النسخة غير آمن؛ رُفض التحديث.",
                        "The release asset name is unsafe; update refused.");
                return out;
            }
            if (!Logic.isReleaseAssetUrl(apkUrl, tag, apkName)
                    || (sumsUrl != null && !Logic.isReleaseAssetUrl(
                            sumsUrl, tag, sumsName))) {
                out.message = L.s("رابط أصل النسخة ليس من مضيفي GitHub المسموحين؛ رُفض التحديث.",
                        "The release asset URL is not on an allowed GitHub host; update refused.");
                return out;
            }
            if (sumsUrl == null) {
                out.message = L.s(
                        "وُجدت نسخة " + tag + " لكن بلا ملف بصمات، فرفضت عرضها.",
                        "Release " + tag + " has no sums file, so it is not offered.");
                return out;
            }
            String sums = get(sumsUrl, deadline, false);
            // Exactly one line, naming exactly this asset, valid hex.
            String expected = Logic.parseSha256Sums(sums, apkName);
            if (expected == null) {
                out.message = L.s("بصمة النسخة غير موجودة في ملف البصمات؛ رُفض التحديث.",
                        "The APK hash is missing from the sums file; update refused.");
                return out;
            }
            File dir = new File(ctx.getFilesDir(), "updates");
            if (!dir.isDirectory() && !dir.mkdirs()) {
                out.message = failureMessage("network", "");
                return out;
            }
            // Only stale temp files are cleared before the
            // download: a previously verified, ready APK survives
            // any failure of this check and is replaced only by a
            // newly verified file.
            File[] stale = dir.listFiles();
            if (stale == null) {
                // Scan failure is not silent: do not download over
                // an unknown updates directory.
                out.message = failureMessage("network", "");
                return out;
            }
            for (File f : stale) {
                if (f.getName().endsWith(".tmp")) f.delete();
            }
            File apk = new File(dir, safeApkName);
            File tmp = new File(dir, safeApkName + "."
                    + Long.toHexString(System.nanoTime()) + ".tmp");
            try {
                download(apkUrl, tmp, deadline);
            } catch (UpdateFailure e) {
                boolean deleted = !tmp.exists() || tmp.delete();
                out.message = failureMessage(e.kind, e.getMessage())
                        + deletedNote(deleted);
                return out;
            } catch (Exception e) {
                boolean deleted = !tmp.exists() || tmp.delete();
                out.message = failureMessage("network", "")
                        + deletedNote(deleted);
                return out;
            }
            String actual = sha256File(tmp);
            if (!expected.equals(actual)) {
                boolean deleted = tmp.delete();
                out.message = L.s(
                        "بصمة الملف المنزّل لا تطابق البصمة المنشورة؛ رُفض التحديث.",
                        "Downloaded file hash does not match the published hash; update refused.")
                        + deletedNote(deleted);
                return out;
            }
            if (!archiveIsNewer(ctx, tmp, tag)) {
                boolean deleted = tmp.delete();
                out.message = L.s(
                        "الملف المنزّل ليس نسخة أحدث موقّعة بنفس مفتاح هذا التطبيق؛ رُفض التحديث.",
                        "The downloaded file is not a newer build signed with this app's key; update refused.")
                        + deletedNote(deleted);
                return out;
            }
            if (!tmp.renameTo(apk)) {
                boolean deleted = tmp.delete();
                out.message = L.s("تعذّر حفظ ملف التحديث في التخزين؛ رُفض التحديث.",
                        "Could not store the update file; update refused.")
                        + deletedNote(deleted);
                return out;
            }
            File[] others = dir.listFiles();
            if (others != null) {
                for (File f : others) {
                    if (!f.equals(apk)
                            && f.getName().toLowerCase().endsWith(".apk")) {
                        f.delete();
                    }
                }
            }
            out.apk = apk;
            out.expectedHash = expected;
            out.message = L.s("نسخة " + tag + " جاهزة وبصمتها مطابقة.",
                    "Release " + tag + " is ready and its hash matches.");
            return out;
        } catch (UpdateFailure e) {
            out.message = failureMessage(e.kind, e.getMessage());
            return out;
        } catch (Exception e) {
            out.message = failureMessage("network", "");
            return out;
        }
    }

    private static Uri lastGrantUri;
    private static Object lastGrantToken;
    private static File grantFile(Context ctx) {
        return new File(ctx.getFilesDir(), "updates/grant.txt");
    }
    /** Revokes a persisted grant whose expiry passed while the
     *  process was dead; reschedules a live one. Revoke always
     *  runs inside BUSY so it can never race a check/install
     *  writing a newer grant. */
    private static final java.util.concurrent.atomic.AtomicBoolean
            GRANT_RETRY_RUNNING =
            new java.util.concurrent.atomic.AtomicBoolean(false);
    static void revokeExpiredGrant(final Context ctx) {
        long busyToken = Manage.acquireBusy();
        if (busyToken == 0) {
            // Grant expiry works even while BUSY is held: retry
            // on a handler until BUSY frees, one loop only. The
            // locked pass re-reads grant.txt, so a newer grant is
            // rescheduled, never revoked by an old retry.
            if (!GRANT_RETRY_RUNNING.compareAndSet(false, true)) return;
            final android.os.Handler handler =
                    new android.os.Handler(
                            android.os.Looper.getMainLooper());
            final Runnable[] self = new Runnable[1];
            self[0] = new Runnable() {
                @Override public void run() {
                    long token = Manage.acquireBusy();
                    if (token == 0) {
                        handler.postDelayed(self[0], 1000L);
                        return;
                    }
                    try {
                        revokeExpiredGrantLocked(ctx);
                    } finally {
                        Manage.releaseBusy(token);
                        GRANT_RETRY_RUNNING.set(false);
                    }
                }
            };
            handler.postDelayed(self[0], 1000L);
            return;
        }
        try {
            revokeExpiredGrantLocked(ctx);
        } finally {
            Manage.releaseBusy(busyToken);
        }
    }
    private static void revokeGrantUri(Context ctx, Uri uri) {
        if (uri == null) return;
        try {
            ctx.revokeUriPermission(uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION);
        } catch (Exception ignored) { }
        if (uri.equals(lastGrantUri)) {
            lastGrantUri = null;
            lastGrantToken = null;
        }
    }
    private static Uri grantUriFromText(String text) {
        if (text == null) return null;
        String first = text.trim().split("\\|", -1)[0].trim();
        try {
            Uri uri = Uri.parse(first);
            if (!"content".equals(uri.getScheme())
                    || !"com.ziad.djnproctor.files"
                            .equals(uri.getAuthority())
                    || uri.getPath() == null
                    || !uri.getPath().startsWith("/updates/")) {
                return null;
            }
            return uri;
        } catch (Exception e) {
            return null;
        }
    }
    /** Caller holds BUSY. A corrupt grant file is revoked (when a
     *  URI can be extracted) and deleted, never left in place. */
    /** Caller holds BUSY. Deletes update APKs that are installed,
     *  superseded, unreadable, or a week old; a verified newer APK
     *  inside the week stays ready to install. Runs at app start,
     *  boot, grant expiry and every check via the grant pass. */
    private static void cleanupStaleApksLocked(Context ctx) {
        try {
            File dir = new File(ctx.getFilesDir(), "updates");
            File[] files = dir.listFiles();
            if (files == null) return;
            long current = versionCodeOf(ctx.getPackageManager()
                    .getPackageInfo(ctx.getPackageName(), 0));
            long now = System.currentTimeMillis();
            for (File f : files) {
                if (!f.getName().toLowerCase().endsWith(".apk")) {
                    continue;
                }
                long archive = -1;
                try {
                    android.content.pm.PackageInfo info = ctx
                            .getPackageManager().getPackageArchiveInfo(
                                    f.getAbsolutePath(), 0);
                    if (info != null
                            && ctx.getPackageName().equals(
                                    info.packageName)) {
                        archive = versionCodeOf(info);
                    }
                } catch (Exception ignored) { }
                if (Logic.updateApkStale(f.lastModified(), now,
                        archive, current)) {
                    f.delete();
                }
            }
        } catch (Exception ignored) { }
    }
    private static void revokeExpiredGrantLocked(Context ctx) {
        cleanupStaleApksLocked(ctx);
        File f = grantFile(ctx);
        if (!f.isFile()) return;
        String text = null;
        try {
            // Bounded read: an oversized grant file is
            // corrupt and revokes below, never loaded whole.
            byte[] grantBytes;
            java.io.FileInputStream gin =
                    new java.io.FileInputStream(f);
            try {
                grantBytes = Logic.readBounded(gin, 4096, -1);
            } finally { gin.close(); }
            text = new String(grantBytes,
                    StandardCharsets.UTF_8).trim();
            String[] parts = text.split("\\|", -1);
            Uri uri = grantUriFromText(text);
            if (parts.length != 5 || uri == null) {
                // An unbound grant from before hash binding is
                // never served or kept: revoke and delete.
                revokeGrantUri(ctx, uri);
                f.delete();
                return;
            }
            long expiry = Long.parseLong(parts[1]);
            long remain = expiry - System.currentTimeMillis();
            if (remain <= 0 || remain > GRANT_MS + 5 * 60_000L) {
                // Expired, or an expiry no grant of ours could
                // carry: corrupt, revoke and delete.
                revokeGrantUri(ctx, uri);
                f.delete();
            } else {
                lastGrantUri = uri;
                Object token = new Object();
                lastGrantToken = token;
                scheduleGrantRevoke(ctx, uri, remain, token);
            }
        } catch (Exception e) {
            revokeGrantUri(ctx, grantUriFromText(text));
            f.delete();
        }
    }
    static final String ACTION_GRANT_EXPIRY =
            "com.ziad.djnproctor.GRANT_EXPIRY";
    private static void scheduleGrantRevoke(final Context ctx,
            final Uri uri, long delayMs, final Object token) {
        // AlarmManager survives process death; the handler is only
        // an in-process backup. Both keep token identity, so an
        // old timer never revokes a newer grant for the same URI.
        try {
            android.app.AlarmManager am = (android.app.AlarmManager)
                    ctx.getSystemService(Context.ALARM_SERVICE);
            if (am != null) {
                Intent intent = new Intent(ctx, AlarmReceiver.class);
                intent.setAction(ACTION_GRANT_EXPIRY);
                intent.putExtra(Engine.EXTRA_KIND, 99);
                android.app.PendingIntent pi =
                        android.app.PendingIntent.getBroadcast(ctx, 99,
                                intent,
                                android.app.PendingIntent.FLAG_UPDATE_CURRENT
                                        | android.app.PendingIntent
                                                .FLAG_IMMUTABLE);
                long at = System.currentTimeMillis()
                        + Math.max(0L, delayMs);
                if (Build.VERSION.SDK_INT >= 31
                        && am.canScheduleExactAlarms()) {
                    am.setExactAndAllowWhileIdle(
                            android.app.AlarmManager.RTC_WAKEUP, at, pi);
                } else {
                    am.setAndAllowWhileIdle(
                            android.app.AlarmManager.RTC_WAKEUP, at, pi);
                }
            }
        } catch (Exception ignored) { }
        final android.os.Handler handler =
                new android.os.Handler(android.os.Looper.getMainLooper());
        final Runnable[] self = new Runnable[1];
        self[0] = new Runnable() {
            @Override public void run() {
                if (token != lastGrantToken) return;
                long busyToken = Manage.acquireBusy();
                if (busyToken == 0) {
                    handler.postDelayed(self[0], 1000L);
                    return;
                }
                try {
                    if (token != lastGrantToken) return;
                    revokeGrantUri(ctx, uri);
                    grantFile(ctx).delete();
                } finally {
                    Manage.releaseBusy(busyToken);
                }
            }
        };
        handler.postDelayed(self[0], Math.max(0L, delayMs));
    }
    /** Atomic grant.txt: temp file in the same directory, synced,
     *  then renamed over the old grant. */
    private static void writeGrantFileAtomic(File gf, String text)
            throws Exception {
        File dir = gf.getParentFile();
        if (dir != null) dir.mkdirs();
        File tmp = new File(dir, gf.getName() + "."
                + Long.toHexString(System.nanoTime()) + ".tmp");
        try {
            FileOutputStream out = new FileOutputStream(tmp);
            try {
                out.write(text.getBytes(StandardCharsets.UTF_8));
                out.flush();
                out.getFD().sync();
            } finally {
                out.close();
            }
            try {
                java.nio.file.Files.move(tmp.toPath(), gf.toPath(),
                        java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            } catch (Exception atomicFailed) {
                if (!tmp.renameTo(gf)) {
                    throw new java.io.IOException("grant rename");
                }
            }
        } finally {
            if (tmp.exists()) tmp.delete();
        }
    }

    /** Re-verifies hash, signature and version immediately before
     *  handing the APK to the system installer; the per-URI grant
     *  is persisted with its expiry so it is revoked even if this
     *  process dies first. Runs off the main thread. */
    static boolean install(Context ctx, File apk, String expectedHash) {
        // BUSY during install: no check may replace the APK while
        // it is being verified and handed to the installer.
        long busyToken = Manage.acquireBusy();
        if (busyToken == 0) return false;
        try {
            return installInner(ctx, apk, expectedHash);
        } finally {
            Manage.releaseBusy(busyToken);
        }
    }
    /** Caller already holds the unified BUSY token. */
    static boolean installUnderBusy(Context ctx, File apk,
                                    String expectedHash) {
        return installInner(ctx, apk, expectedHash);
    }
    private static boolean installInner(Context ctx, File apk,
                                        String expectedHash) {
        revokeExpiredGrantLocked(ctx);
        Uri uri = null;
        try {
            if (apk == null || expectedHash == null || !apk.isFile()) {
                return false;
            }
            File dir = new File(ctx.getFilesDir(), "updates");
            if (!apk.getCanonicalPath().startsWith(
                    dir.getCanonicalPath() + File.separator)) {
                return false;
            }
            if (!expectedHash.equalsIgnoreCase(sha256File(apk))) {
                return false;
            }
            if (!archiveIsNewer(ctx, apk, null)) return false;
            uri = new Uri.Builder().scheme("content")
                    .authority("com.ziad.djnproctor.files")
                    .appendPath("updates").appendPath(apk.getName())
                    .build();
            long expiry = System.currentTimeMillis() + GRANT_MS;
            File gf = grantFile(ctx);
            gf.getParentFile().mkdirs();
            Object token = new Object();
            // The grant binds the exact APK name and hash the
            // installer may read; ShareProvider re-verifies
            // both before serving, shrinking the window where
            // a local write could swap the verified file.
            writeGrantFileAtomic(gf, uri.toString() + "|" + expiry
                    + "|" + System.nanoTime() + "|" + apk.getName()
                    + "|" + expectedHash.toLowerCase(
                            java.util.Locale.ROOT));
            lastGrantUri = uri;
            lastGrantToken = token;
            scheduleGrantRevoke(ctx, uri, GRANT_MS, token);
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(uri,
                    "application/vnd.android.package-archive");
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                    | Intent.FLAG_ACTIVITY_NEW_TASK);
            ctx.startActivity(intent);
            return true;
        } catch (Exception e) {
            if (uri != null) {
                try {
                    ctx.revokeUriPermission(uri,
                            Intent.FLAG_GRANT_READ_URI_PERMISSION);
                } catch (Exception ignored) { }
                if (uri.equals(lastGrantUri)) {
                    lastGrantUri = null;
                    lastGrantToken = null;
                    grantFile(ctx).delete();
                }
            }
            return false;
        }
    }

    static boolean canInstall(Context ctx) {
        if (Build.VERSION.SDK_INT < 26) return true;
        return ctx.getPackageManager().canRequestPackageInstalls();
    }

    private static String currentVersionName(Context ctx) {
        try {
            String v = ctx.getPackageManager()
                    .getPackageInfo(ctx.getPackageName(), 0).versionName;
            return v == null ? "0" : v;
        } catch (Exception e) {
            return "0";
        }
    }
    private static long versionCodeOf(android.content.pm.PackageInfo info) {
        return Build.VERSION.SDK_INT >= 28 ? info.getLongVersionCode()
                : info.versionCode;
    }
    private static boolean archiveIsNewer(Context ctx, File apk, String tag) {
        try {
            int flags = Build.VERSION.SDK_INT >= 28
                    ? android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES
                    : android.content.pm.PackageManager.GET_SIGNATURES;
            android.content.pm.PackageInfo archive = ctx.getPackageManager()
                    .getPackageArchiveInfo(apk.getAbsolutePath(), flags);
            if (archive == null || !ctx.getPackageName().equals(archive.packageName)) {
                return false;
            }
            if (tag != null) {
                String want = tag;
                if (archive.versionName == null
                        || !want.equals(archive.versionName)) return false;
            }
            android.content.pm.PackageInfo current = ctx.getPackageManager()
                    .getPackageInfo(ctx.getPackageName(), flags);
            if (versionCodeOf(archive) <= versionCodeOf(current)) return false;
            // Same signing key as the installed app, or it is not an
            // update of this app whatever the hash file claims.
            java.util.Set<String> archiveCerts = certHashes(archive);
            java.util.Set<String> currentCerts = certHashes(current);
            // A rotated key is accepted when the archive signing
            // history proves lineage from the installed key.
            return Logic.signingLineageAccepted(currentCerts,
                    archiveCerts, certHistoryHashes(archive));
        } catch (Exception e) {
            return false;
        }
    }
    private static java.util.Set<String> certHistoryHashes(
            android.content.pm.PackageInfo info) throws Exception {
        java.util.Set<String> out = new java.util.HashSet<String>();
        if (Build.VERSION.SDK_INT >= 28 && info.signingInfo != null) {
            android.content.pm.Signature[] sigs =
                    info.signingInfo.getSigningCertificateHistory();
            if (sigs != null) {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                for (android.content.pm.Signature sig : sigs) {
                    StringBuilder b = new StringBuilder();
                    for (byte x : md.digest(sig.toByteArray())) {
                        b.append(String.format("%02x", x & 0xff));
                    }
                    out.add(b.toString());
                }
            }
        }
        return out;
    }
    private static java.util.Set<String> certHashes(
            android.content.pm.PackageInfo info) throws Exception {
        java.util.Set<String> out = new java.util.HashSet<String>();
        byte[][] certs;
        if (Build.VERSION.SDK_INT >= 28 && info.signingInfo != null) {
            android.content.pm.Signature[] sigs =
                    info.signingInfo.getApkContentsSigners();
            certs = new byte[sigs.length][];
            for (int i = 0; i < sigs.length; i++) certs[i] = sigs[i].toByteArray();
        } else if (info.signatures != null) {
            certs = new byte[info.signatures.length][];
            for (int i = 0; i < info.signatures.length; i++) {
                certs[i] = info.signatures[i].toByteArray();
            }
        } else {
            return out;
        }
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        for (byte[] cert : certs) {
            StringBuilder b = new StringBuilder();
            for (byte x : md.digest(cert)) b.append(String.format("%02x", x & 0xff));
            out.add(b.toString());
        }
        return out;
    }

    private static boolean allowedUrl(String url) {
        // https, allowed host, port 443 only, no fragment/credentials.
        return Logic.isAllowedUpdateUrl(url);
    }
    private static int remainingTimeout(long deadline) throws UpdateFailure {
        int remain = Logic.remainingTimeoutMs(deadline, System.nanoTime());
        if (remain <= 0) throw new UpdateFailure("deadline", "");
        return remain;
    }

    /** Same framing rules as the AI pinned transport, as far as
     *  HttpsURLConnection exposes them: one Content-Length,
     *  Transfer-Encoding only chunked, Content-Encoding
     *  identity only (any gzip update body refuses, empty or
     *  not, exactly as on Windows), and Trailer declarations
     *  naming only allowed trailer fields. */
    private static void validateFraming(HttpsURLConnection conn,
            String kind) throws Exception {
        if (Logic.updateFramingGzip(conn.getHeaderFields(),
                conn.getResponseCode(), kind) == null) {
            throw new UpdateFailure("http", "framing");
        }
    }
    private static String get(String url, long deadline, boolean latest)
            throws Exception {
        return get(url, 0, deadline, latest);
    }
    private static String get(String url, int hops, long deadline,
                              boolean latest) throws Exception {
        Exception last = null;
        for (java.net.InetAddress addr : publicAddresses(url, deadline)) {
            try {
                return getAt(url, hops, deadline, latest, addr);
            } catch (UpdateFailure e) {
                throw e; // HTTP/redirect/too-large: no address retry
            } catch (Exception e) {
                last = e;
            }
        }
        if (last != null) throw last;
        throw new java.io.IOException("address refused");
    }
    private static String getAt(String url, int hops, long deadline,
                              boolean latest,
                              java.net.InetAddress addr) throws Exception {
        HttpsURLConnection conn = open(url, deadline, addr);
        try {
            conn.setReadTimeout(Math.min(60_000, remainingTimeout(deadline)));
            int code = conn.getResponseCode();
            if (code >= 300 && code < 400
                    && !Logic.updateRedirectAllowed(code)) {
                throw new UpdateFailure("redirect", "");
            }
            if (Logic.updateRedirectAllowed(code)) {
                String location = conn.getHeaderField("Location");
                if (location == null || hops >= 5) {
                    throw new UpdateFailure("redirect", "");
                }
                String resolved = Logic.resolveRedirectUrl(url,
                        location);
                String next = resolved == null ? null
                        : Logic.canonicalUpdateUrl(resolved);
                if (next == null) {
                    throw new UpdateFailure("redirect", "");
                }
                return get(next, hops + 1, deadline, latest);
            }
            if (code == 404) {
                throw new UpdateFailure(latest && hops == 0
                        ? "no_release" : "asset_missing", "404");
            }
            if (code < 200 || code >= 300) {
                throw new UpdateFailure("http", Integer.toString(code));
            }
            validateFraming(conn, latest ? "json" : "sums");
            InputStream in = conn.getInputStream();
            try {
                long declared = conn.getContentLengthLong();
                ByteArrayOutputStream body = new ByteArrayOutputStream(
                        declared > 0
                                ? (int) Math.min(declared,
                                        2 * 1024 * 1024)
                                : 8192);
                byte[] buf = new byte[8192];
                while (true) {
                    conn.setReadTimeout(Math.min(60_000,
                            remainingTimeout(deadline)));
                    int n = in.read(buf);
                    if (n <= 0) break;
                    if (body.size() + n > 2 * 1024 * 1024) {
                        throw new UpdateFailure("too_large", "");
                    }
                    body.write(buf, 0, n);
                }
                return new String(body.toByteArray(),
                        StandardCharsets.UTF_8);
            } finally { in.close(); }
        } finally {
            if (activeConnection == conn) activeConnection = null;
            conn.disconnect();
        }
    }

    private static void download(String url, File dest, long deadline)
            throws Exception {
        download(url, dest, 0, deadline);
    }
    private static void download(String url, File dest, int hops, long deadline)
            throws Exception {
        Exception last = null;
        for (java.net.InetAddress addr : publicAddresses(url, deadline)) {
            try {
                downloadAt(url, dest, hops, deadline, addr);
                return;
            } catch (UpdateFailure e) {
                throw e;
            } catch (Exception e) {
                last = e; // next address truncates and rewrites dest
            }
        }
        if (last != null) throw last;
        throw new java.io.IOException("address refused");
    }
    private static void downloadAt(String url, File dest, int hops, long deadline,
                              java.net.InetAddress addr) throws Exception {
        HttpsURLConnection conn = open(url, deadline, addr);
        try {
            conn.setReadTimeout(Math.min(60_000, remainingTimeout(deadline)));
            int code = conn.getResponseCode();
            if (code >= 300 && code < 400
                    && !Logic.updateRedirectAllowed(code)) {
                throw new UpdateFailure("redirect", "");
            }
            if (Logic.updateRedirectAllowed(code)) {
                String location = conn.getHeaderField("Location");
                if (location == null || hops >= 5) {
                    throw new UpdateFailure("redirect", "");
                }
                String resolved = Logic.resolveRedirectUrl(url,
                        location);
                String next = resolved == null ? null
                        : Logic.canonicalUpdateUrl(resolved);
                if (next == null) {
                    throw new UpdateFailure("redirect", "");
                }
                download(next, dest, hops + 1, deadline);
                return;
            }
            if (code == 404) throw new UpdateFailure("asset_missing", "404");
            if (code < 200 || code >= 300) {
                throw new UpdateFailure("http", Integer.toString(code));
            }
            validateFraming(conn, "apk");
            InputStream in = conn.getInputStream();
            try {
                FileOutputStream out = new FileOutputStream(dest);
                try {
                    byte[] buf = new byte[16384];
                    long total = 0;
                    while (true) {
                        conn.setReadTimeout(Math.min(60_000,
                                remainingTimeout(deadline)));
                        int n = in.read(buf);
                        if (n <= 0) break;
                        total += n;
                        if (total > MAX_APK_BYTES) {
                            throw new UpdateFailure("too_large", "");
                        }
                        out.write(buf, 0, n);
                    }
                    out.getFD().sync();
                } finally { out.close(); }
            } finally { in.close(); }
        } finally {
            if (activeConnection == conn) activeConnection = null;
            conn.disconnect();
        }
    }

    private static java.util.List<java.net.InetAddress> publicAddresses(
            String url, long deadline) throws Exception {
        if (!allowedUrl(url)) {
            throw new UpdateFailure("redirect", "");
        }
        URL u = new URL(url);
        String host = u.getHost();
        if (host == null || host.isEmpty()) {
            throw new UpdateFailure("redirect", "");
        }
        java.util.List<java.net.InetAddress> out =
                new java.util.ArrayList<java.net.InetAddress>();
        for (java.net.InetAddress addr : Ai.resolveHost(host, deadline)) {
            if (!Logic.isBlockedIpBytes(addr.getAddress())) out.add(addr);
        }
        if (out.isEmpty()) throw new java.io.IOException("address refused");
        return out;
    }
    private static HttpsURLConnection open(String url, long deadline,
            java.net.InetAddress pinned) throws Exception {
        if (!allowedUrl(url)) {
            throw new UpdateFailure("redirect", "");
        }
        URL u = new URL(url);
        HttpsURLConnection conn = (HttpsURLConnection)
                u.openConnection(java.net.Proxy.NO_PROXY);
        conn.setSSLSocketFactory(new PinnedSocketFactory(pinned));
        int remain = remainingTimeout(deadline);
        conn.setConnectTimeout(Math.min(20_000, remain));
        conn.setReadTimeout(Math.min(60_000, remain));
        conn.setInstanceFollowRedirects(false);
        conn.setRequestProperty("Accept", "application/vnd.github+json");
        conn.setRequestProperty("Accept-Encoding", "identity");
        conn.setRequestProperty("User-Agent", "DjnProctor");
        activeConnection = conn;
        activeDeadline = deadline;
        return conn;
    }

    private static String sha256File(File f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        java.io.FileInputStream in = new java.io.FileInputStream(f);
        byte[] buf = new byte[16384];
        int n;
        while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
        in.close();
        StringBuilder b = new StringBuilder();
        for (byte x : md.digest()) b.append(String.format("%02x", x & 0xff));
        return b.toString();
    }

    /** Plain-socket connect redirected to the checked public
     *  address; layered TLS delegated with the original host so
     *  SNI and hostname verification name the consented host. */
    private static final class PinnedSocketFactory
            extends javax.net.ssl.SSLSocketFactory {
        private final javax.net.ssl.SSLSocketFactory delegate =
                Ai.revocationSocketFactory();
        private final java.net.InetAddress pinned;
        PinnedSocketFactory(java.net.InetAddress pinned) {
            this.pinned = pinned;
        }
        @Override public String[] getDefaultCipherSuites() {
            return delegate.getDefaultCipherSuites();
        }
        @Override public String[] getSupportedCipherSuites() {
            return delegate.getSupportedCipherSuites();
        }
        @Override public java.net.Socket createSocket()
                throws java.io.IOException {
            return new PinnedSocket(pinned);
        }
        @Override public java.net.Socket createSocket(String host,
                int port) throws java.io.IOException {
            java.net.Socket socket = new PinnedSocket(pinned);
            socket.connect(new java.net.InetSocketAddress(pinned, 443));
            return delegate.createSocket(socket, host, port, true);
        }
        @Override public java.net.Socket createSocket(String host,
                int port, java.net.InetAddress localHost, int localPort)
                throws java.io.IOException {
            return createSocket(host, port);
        }
        @Override public java.net.Socket createSocket(
                java.net.InetAddress host, int port)
                throws java.io.IOException {
            java.net.Socket socket = new PinnedSocket(pinned);
            socket.connect(new java.net.InetSocketAddress(pinned, 443));
            return delegate.createSocket(socket,
                    host.getHostAddress(), port, true);
        }
        @Override public java.net.Socket createSocket(
                java.net.InetAddress host, int port,
                java.net.InetAddress localHost, int localPort)
                throws java.io.IOException {
            return createSocket(host, port);
        }
        @Override public java.net.Socket createSocket(
                java.net.Socket socket, String host, int port,
                boolean autoClose) throws java.io.IOException {
            return delegate.createSocket(socket, host, port, autoClose);
        }
    }
    private static final class PinnedSocket extends java.net.Socket {
        private final java.net.InetAddress pinned;
        PinnedSocket(java.net.InetAddress pinned) {
            this.pinned = pinned;
        }
        @Override public void connect(java.net.SocketAddress endpoint)
                throws java.io.IOException {
            super.connect(new java.net.InetSocketAddress(pinned, 443));
        }
        @Override public void connect(java.net.SocketAddress endpoint,
                int timeout) throws java.io.IOException {
            super.connect(new java.net.InetSocketAddress(pinned, 443),
                    timeout);
        }
    }
}
