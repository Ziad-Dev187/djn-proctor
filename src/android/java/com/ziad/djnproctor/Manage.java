package com.ziad.djnproctor;

import android.app.AlertDialog;
import android.app.TimePickerDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import android.provider.Settings;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.TimeZone;

/** Areas, templates, schedule, reports and settings screens. */
final class Manage {
    private Manage() {}

    /** Single-flight guard for background work (export, import,
     *  advice, install hashing): a second tap never stacks threads. */
    static final java.util.concurrent.atomic.AtomicBoolean BUSY =
            new java.util.concurrent.atomic.AtomicBoolean(false);
    /** Ownership token for BUSY: an export holds BUSY from
     *  generation through the picker until the SAF write actually
     *  completes, and only its own token may release it. Import
     *  during that write sees BUSY and is refused. */
    private static final java.util.concurrent.atomic.AtomicLong
            BUSY_SEQ = new java.util.concurrent.atomic.AtomicLong();
    private static final java.util.concurrent.atomic.AtomicLong
            BUSY_OWNER = new java.util.concurrent.atomic.AtomicLong();
    private static volatile String busyKind;
    static long acquireBusy() { return acquireBusy("work"); }
    static long acquireBusy(String kind) {
        if (!BUSY.compareAndSet(false, true)) return 0;
        long token = BUSY_SEQ.incrementAndGet();
        BUSY_OWNER.set(token);
        busyKind = kind;
        return token;
    }
    /** Retag the held BUSY (import verification -> apply). */
    static void setBusyKind(long token, String kind) {
        if (token != 0 && BUSY_OWNER.get() == token) busyKind = kind;
    }
    static String busyKind() { return BUSY.get() ? busyKind : null; }
    static void releaseBusy(long token) {
        if (token != 0 && BUSY_OWNER.compareAndSet(token, 0)) {
            busyKind = null;
            BUSY.set(false);
        }
    }
    /** Background work must not touch a finished activity: no dialogs,
     *  no SAF launch, no import applied after the screen is gone. */
    static boolean alive(MainActivity a) {
        return a != null && !a.isFinishing() && !a.isDestroyed();
    }
    private static boolean listsLocked(MainActivity a) {
        return a.store.doc.liveSession() != null;
    }
    /** Running = active/paused/break. Check-in is before the session:
     *  system-settings links must stay open there so the blocking
     *  service can be enabled before starting. */
    private static boolean sessionRunning(MainActivity a) {
        Model.Session live = a.store.doc.liveSession();
        return live != null && !"checkin".equals(live.state);
    }
    private static boolean recordLiveAttempt(MainActivity a, String what) {
        synchronized (Store.docLock()) {
            Model.Event ev = Logic.appendEvent(a.store.doc, "manual_edit",
                    null, "live_attempt=" + what,
                    System.currentTimeMillis());
            if (ev == null) return false;
            if (!a.saveCheckedNoRollback()) {
                Logic.removeEventForRollback(a.store.doc, ev);
                a.store.doc.invalidateIndexes();
                return false;
            }
            return true;
        }
    }
    private static void secureDialog(AlertDialog dialog) {
        Ui.registerDialog(dialog.getContext(), dialog);
        if (dialog.getWindow() != null) {
            dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
        dialog.show();
        if (dialog.getWindow() != null
                && dialog.getWindow().getDecorView() != null) {
            View decor = dialog.getWindow().getDecorView();
            decor.setLayoutDirection(L.ar
                    ? View.LAYOUT_DIRECTION_RTL
                    : View.LAYOUT_DIRECTION_LTR);
            decor.setTextDirection(L.ar
                    ? View.TEXT_DIRECTION_RTL
                    : View.TEXT_DIRECTION_LTR);
        }
    }
    // Manage lists page at 50 cards: a 1000-entry list never builds
    // 1000 cards on the UI thread; "show more" widens the page.
    private static final int LIST_PAGE = 50;
    private static int areasShown = LIST_PAGE;
    private static int templatesShown = LIST_PAGE;
    private static int rulesShown = LIST_PAGE;
    /** Pagination resets on navigation / data replacement, so a
     *  widened list never stays widened across tabs or imports. */
    static void resetPagination() {
        areasShown = LIST_PAGE;
        templatesShown = LIST_PAGE;
        rulesShown = LIST_PAGE;
    }
    private static final java.util.concurrent.atomic.AtomicBoolean
            REPORTS_RUNNING =
            new java.util.concurrent.atomic.AtomicBoolean(false);
    /** Generation token per Reports entry: a computation
     *  renders only while its token is still the latest, so
     *  a stale report can never draw over a newer entry. An
     *  entry that finds a computation running asks for one
     *  rerun with fresh data instead of stacking a second. */
    private static final java.util.concurrent.atomic.AtomicLong
            REPORTS_GENERATION =
            new java.util.concurrent.atomic.AtomicLong(0);
    private static volatile long reportsRerunForGeneration = -1;
    private static volatile MainActivity reportsRerunActivity;
    private static void showMore(final MainActivity a, int shown,
                                 int total, final int which) {
        if (total <= shown) return;
        Button more = Ui.button(a, L.s(
                "إظهار المزيد (" + shown + " من " + total + ")",
                "Show more (" + shown + " of " + total + ")"), false);
        more.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (which == 0) areasShown += LIST_PAGE;
                else if (which == 1) templatesShown += LIST_PAGE;
                else rulesShown += LIST_PAGE;
                a.refresh();
            }
        });
        a.content.addView(more);
    }

    private static void lockedNote(MainActivity a) {
        if (listsLocked(a)) {
            LinearLayout c = Ui.card(a, null);
            c.addView(Ui.body(a, L.s(
                    "القوائم مقفلة أثناء الجلسة الجارية. التعديل متاح بعد إغلاق المحضر.",
                    "Lists are locked during the running session. Editing opens again after the record closes.")));
            a.content.addView(c);
        }
    }

    // ------------------------------------------------------------ areas
    static void areas(final MainActivity a) {
        lockedNote(a);
        LinearLayout intro = Ui.card(a, L.s("المجالات", "Areas"));
        intro.addView(Ui.muted(a, L.s(
                "المجال هو مادة أو مشروع، بقوائم حظر وسماح خاصة به. الهاتف يمر دائمًا حتى لو أُدرج في المحظور، وأبواب النظام الافتراضية (الإعدادات والمثبّت ومتحكم الصلاحيات) تبقى محظورة حتى لو أُدرجت في المسموح.",
                "An area is a subject or project with its own block and allow lists. The phone always passes even if listed as blocked, and the default system doors (Settings, installer, permission controller) stay blocked even if listed as allowed.")));
        a.content.addView(intro);
        int areaIndex = 0;
        for (final Model.Area area : a.store.areasSnapshot()) {
            if (areaIndex++ >= areasShown) break;
            LinearLayout c = Ui.card(a, area.name + (area.archived
                    ? L.s(" (مؤرشف)", " (archived)") : ""));
            if (!area.goal.isEmpty()) c.addView(Ui.muted(a, L.s("الهدف العام: ", "Overall goal: ") + area.goal));
            c.addView(Ui.muted(a, L.s("محظور: ", "Blocked: ")
                    + (area.blockedApps.isEmpty() ? L.s("لا شيء", "none") : a.joinApps(area.blockedApps))));
            c.addView(Ui.muted(a, L.s("مسموح دائمًا: ", "Always allowed: ")
                    + (area.allowedApps.isEmpty() ? L.s("الهاتف فقط", "the phone only") : a.joinApps(area.allowedApps))));
            if (!area.blockedSites.isEmpty()) {
                c.addView(Ui.muted(a, L.s("مواقع محظورة بالقائمة: ", "Sites on the block list: ")
                        + a.join(area.blockedSites)));
            }
            LinearLayout row = Ui.row(a);
            Button edit = Ui.smallButton(a, L.s("تعديل", "Edit"));
            edit.setEnabled(!listsLocked(a));
            edit.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { areaDialog(a, area); }
            });
            row.addView(edit);
            Button archive = Ui.smallButton(a, area.archived
                    ? L.s("إلغاء الأرشفة", "Unarchive") : L.s("أرشفة", "Archive"));
            archive.setEnabled(!listsLocked(a));
            archive.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    Model.Session live = a.store.doc.liveSession();
                    if (live != null && area.id.equals(live.areaId)) {
                        recordLiveAttempt(a, "archive_live_area");
                        a.toast(L.s("لا أرشفة لمجال الجلسة الحية.",
                                "The live session's area cannot be archived."));
                        return;
                    }
                    if (!area.archived) {
                        String refusal = Logic.archiveAreaRefusal(
                                a.store.doc, area.id,
                                System.currentTimeMillis());
                        if ("live_session_locked".equals(refusal)) {
                            a.toast(L.s("لا أرشفة لمجال الجلسة الحية.",
                                    "The live session's area cannot be archived."));
                            return;
                        }
                        if ("area_has_upcoming".equals(refusal)) {
                            a.toast(L.s("للمجال قاعدة مفعّلة أو جلسة قادمة؛ عطّل القاعدة وألغِ الجلسة أو انتظرها قبل الأرشفة.",
                                    "This area has an enabled rule or an upcoming session; disable the rule and cancel or wait for the session before archiving."));
                            return;
                        }
                    }
                    area.archived = !area.archived;
                    a.saveChecked();
                    a.refresh();
                }
            });
            row.addView(archive);
            c.addView(row);
            a.content.addView(c);
        }
        showMore(a, Math.min(areasShown, a.store.doc.areas.size()),
                a.store.doc.areas.size(), 0);
        Button add = Ui.button(a, L.s("مجال جديد", "New area"), true);
        add.setEnabled(!listsLocked(a));
        add.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { areaDialog(a, null); }
        });
        a.content.addView(add);
    }

    static void areaDialog(final MainActivity a, final Model.Area existing) {
        final Model.Area area = existing != null ? existing : new Model.Area();
        final String draftPrefix = "draft:area:"
                + (existing == null ? "new" : existing.id) + ":";
        LinearLayout form = Ui.column(a);
        form.setPadding(Ui.dp(a, 20), Ui.dp(a, 8), Ui.dp(a, 20), Ui.dp(a, 8));
        final EditText name = Ui.input(a, L.s("اسم المجال", "Area name"), area.name, false);
        final EditText goal = Ui.input(a, L.s("الهدف العام", "Overall goal"), area.goal, false);
        Ui.limit(name, 5000);
        Ui.limit(goal, 100_000);
        name.setTag(draftPrefix + "name");
        goal.setTag(draftPrefix + "goal");
        form.addView(name);
        form.addView(goal);
        final List<String> blocked = new ArrayList<String>(area.blockedApps);
        final List<String> allowed = new ArrayList<String>(area.allowedApps);
        final TextView blockedLabel = Ui.muted(a, "");
        final TextView allowedLabel = Ui.muted(a, "");
        Runnable updateLabels = new Runnable() {
            @Override public void run() {
                blockedLabel.setText(L.s("تطبيقات محظورة: ", "Blocked apps: ")
                        + (blocked.isEmpty() ? L.s("لا شيء", "none") : a.joinApps(blocked)));
                allowedLabel.setText(L.s("تطبيقات مسموحة دائمًا: ", "Always allowed: ")
                        + (allowed.isEmpty() ? L.s("الهاتف فقط", "the phone only") : a.joinApps(allowed)));
            }
        };
        updateLabels.run();
        form.addView(blockedLabel);
        Button pickBlocked = Ui.smallButton(a, L.s("اختر التطبيقات المحظورة", "Pick blocked apps"));
        pickBlocked.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                appPicker(a, blocked, updateLabels);
            }
        });
        form.addView(pickBlocked);
        form.addView(allowedLabel);
        Button pickAllowed = Ui.smallButton(a, L.s("اختر التطبيقات المسموحة", "Pick allowed apps"));
        pickAllowed.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                appPicker(a, allowed, updateLabels);
            }
        });
        form.addView(pickAllowed);
        final EditText blockedSites = Ui.input(a,
                L.s("مواقع محظورة، سطر لكل موقع (youtube.com)",
                        "Blocked sites, one per line (youtube.com)"),
                joinLines(area.blockedSites), true);
        final EditText allowedSites = Ui.input(a,
                L.s("مواقع مسموحة، سطر لكل موقع", "Allowed sites, one per line"),
                joinLines(area.allowedSites), true);
        blockedSites.setTag(draftPrefix + "blocked-sites");
        allowedSites.setTag(draftPrefix + "allowed-sites");
        form.addView(blockedSites);
        form.addView(allowedSites);
        form.addView(Ui.muted(a, L.s(
                "على أندرويد تُحظر التطبيقات فعليًا؛ قوائم المواقع تُحفظ وتُعرض في تسجيل الحضور، ولإغلاق موقع احظر تطبيق المتصفح.",
                "On Android apps are blocked in fact; site lists are kept and shown at check-in, and to close a site you block the browser app.")));
        a.bindDialogDrafts(form);
        Ui.showSecureForm(new AlertDialog.Builder(a)
                .setTitle(existing == null ? L.s("مجال جديد", "New area")
                        : L.s("تعديل المجال", "Edit area"))
                .setView(a.scrollWrap(form))
                .setPositiveButton(L.s("احفظ", "Save"), null)
                    .setNegativeButton(L.s("إلغاء", "Cancel"), null), form, new Ui.FormAction() {
                        @Override public boolean onPositive(AlertDialog dialog) {
                        if (listsLocked(a)) {
                            recordLiveAttempt(a, "edit_area_during_session");
                            a.toast(L.s("القوائم مقفلة أثناء الجلسة الحية.",
                                    "Lists are locked during a live session."));
                            return false;
                        }
                        Model.Session live = a.store.doc.liveSession();
                        if (existing != null && live != null
                                && existing.id.equals(live.areaId)) {
                            recordLiveAttempt(a, "edit_live_area");
                            a.toast(L.s("قوائم مجال الجلسة الحية مقفلة.",
                                    "The live session's area lists are locked."));
                            return false;
                        }
                        String n = Logic.trimText(name.getText().toString());
                        String goalText = Logic.trimText(goal.getText().toString());
                        if (Logic.hasBuiltinPrefix(n)) {
                            a.toast(L.s("اسم المجال لا يبدأ بـ builtin:؛ لم يُحفظ شيء.",
                                    "An area name must not start with builtin:; nothing was saved."));
                            return false;
                        }
                        String invalidSite = Logic.firstInvalidSiteLine(
                                blockedSites.getText().toString());
                        if (invalidSite == null) {
                            invalidSite = Logic.firstInvalidSiteLine(
                                    allowedSites.getText().toString());
                        }
                        if (invalidSite != null) {
                            a.toast(L.s("موقع غير صالح: \u00ab" + invalidSite
                                            + "\u00bb؛ لم يُحفظ شيء.",
                                    "Invalid site: \"" + invalidSite
                                            + "\"; nothing was saved."));
                            return false;
                        }
                        if (n.isEmpty() || n.length() > 5000
                                || goalText.length() > 100_000
                                || !Logic.hasVisibleText(n)
                                || !Logic.hasLetterOrDigit(n)
                                || Logic.hasBidiControls(n)
                                || Logic.hasNameControl(n)
                                || Logic.hasBidiControls(goalText)) {
                            a.toast(L.s("اسم المجال مطلوب ومرئي وبلا محارف اتجاه خفية، وبحد أقصى ٥٠٠٠ حرف؛ والهدف بلا محارف اتجاه خفية.",
                                    "An area name is required, visible, with no hidden direction controls, at most 5000 characters; the goal must carry no hidden direction controls."));
                            return false;
                        }
                        if (existing == null && !Logic.canCreateArea(a.store.doc)) {
                            a.toast(L.s("بلغ السجل حد المجالات أو حد النمو الآمن؛ لم يُنشأ المجال. صدّر نسخة احتياطية أولًا.",
                                    "The record reached the area cap or safe growth limit; no area was created. Export a backup first."));
                            return false;
                        }
                        List<String> newBlockedSites =
                                parseSites(blockedSites.getText().toString());
                        List<String> newAllowedSites =
                                parseSites(allowedSites.getText().toString());
                        // Name, goal and all four lists in one
                        // growth gate: enlarging a list is growth.
                        if (!Logic.largeAreaEditAllowed(a.store.doc,
                                existing == null ? "" : existing.name, n,
                                existing == null ? "" : existing.goal,
                                goalText,
                                existing == null
                                        ? java.util.Collections
                                                .<String>emptyList()
                                        : existing.blockedApps, blocked,
                                existing == null
                                        ? java.util.Collections
                                                .<String>emptyList()
                                        : existing.allowedApps, allowed,
                                existing == null
                                        ? java.util.Collections
                                                .<String>emptyList()
                                        : existing.blockedSites,
                                newBlockedSites,
                                existing == null
                                        ? java.util.Collections
                                                .<String>emptyList()
                                        : existing.allowedSites,
                                newAllowedSites)) {
                            a.toast(L.s("بلغ السجل حد الحجم الآمن؛ لم يُحفظ التكبير. قصّر النص أو صدّر نسخة احتياطية.",
                                    "The record reached its safe-size limit; the enlargement was not saved. Shorten the text or export a backup."));
                            return false;
                        }
                        Model.Area probe = new Model.Area();
                        probe.blockedApps = blocked;
                        probe.allowedApps = allowed;
                        probe.blockedSites = newBlockedSites;
                        probe.allowedSites = newAllowedSites;
                        String overlap = Logic.areaListOverlap(probe);
                        if (overlap != null) {
                            a.toast(L.s("تعارض في القوائم: \u00ab" + overlap
                                            + "\u00bb محظور ومسموح معًا. أزله من إحدى القائمتين؛ لم يُحفظ شيء.",
                                    "List conflict: \"" + overlap
                                            + "\" is both blocked and allowed. Remove it from one list; nothing was saved."));
                            return false;
                        }
                        if (blocked.size() > Logic.MAX_LIST_ENTRIES
                                || allowed.size() > Logic.MAX_LIST_ENTRIES
                                || newBlockedSites.size() > Logic.MAX_LIST_ENTRIES
                                || newAllowedSites.size() > Logic.MAX_LIST_ENTRIES) {
                            a.toast(L.s("إحدى القوائم تجاوزت حد ١٠٠٠ مدخل؛ لم يُحفظ شيء.",
                                    "One list exceeds the 1,000-entry limit; nothing was saved."));
                            return false;
                        }
                        synchronized (Store.docLock()) {
                            if (existing != null
                                    && a.store.doc.area(existing.id)
                                            != existing) {
                                a.toast(L.s("تغيّرت البيانات؛ لم يُحفظ شيء.",
                                        "The data changed; nothing was saved."));
                                return false;
                            }
                            String oldName = area.name, oldGoal = area.goal;
                            java.util.List<String> oldBlocked =
                                    area.blockedApps, oldAllowed =
                                    area.allowedApps, oldBS =
                                    area.blockedSites, oldAS =
                                    area.allowedSites;
                            long oldCreated = area.createdAt;
                            area.name = n;
                            area.goal = goalText;
                            area.blockedApps = blocked;
                            area.allowedApps = allowed;
                            area.blockedSites = newBlockedSites;
                            area.allowedSites = newAllowedSites;
                            if (existing == null) {
                                area.createdAt =
                                        System.currentTimeMillis();
                                a.store.doc.areas.add(area);
                            }
                            if (!a.saveCheckedNoRollback()) {
                                if (existing == null) {
                                    a.store.doc.areas.remove(area);
                                }
                                area.name = oldName; area.goal = oldGoal;
                                area.blockedApps = oldBlocked;
                                area.allowedApps = oldAllowed;
                                area.blockedSites = oldBS;
                                area.allowedSites = oldAS;
                                area.createdAt = oldCreated;
                                return false;
                            }
                        }
                        a.clearDraftPrefix(draftPrefix);
                        a.refresh();
                        return true;
                        }
                    });

    }

    private static String joinLines(List<String> items) {
        StringBuilder b = new StringBuilder();
        for (String i : items) {
            if (b.length() > 0) b.append('\n');
            b.append(i);
        }
        return b.toString();
    }
    private static List<String> parseSites(String text) {
        return Logic.parseSites(text);
    }

    private static void appPicker(final MainActivity a,
                                  final List<String> selected,
                                  final Runnable onDone) {
        a.toast(L.s("يُحمّل التطبيقات…", "Loading apps…"));
        new Thread(new Runnable() {
            @Override public void run() {
                final List<String[]> apps = installedApps(a);
                a.runOnUiThread(new Runnable() {
                    @Override public void run() {
                        if (!alive(a)) return;
                        // Temporary copy: Done commits, Cancel/back
                        // discards and the original list is intact.
                        final List<String> temp =
                                new ArrayList<String>(selected);
                        java.util.Map<String, Integer> labelCounts =
                                new java.util.HashMap<String, Integer>();
                        for (String[] app : apps) {
                            String key = Ui.clean(app[1])
                                    .toLowerCase(java.util.Locale.ROOT);
                            Integer n = labelCounts.get(key);
                            labelCounts.put(key, n == null ? 1 : n + 1);
                        }
                        String[] labels = new String[apps.size()];
                        boolean[] checked = new boolean[apps.size()];
                        for (int i = 0; i < apps.size(); i++) {
                            String clean = Ui.clean(apps.get(i)[1]);
                            boolean dup = labelCounts.get(clean
                                    .toLowerCase(
                                            java.util.Locale.ROOT)) > 1;
                            labels[i] = Logic.appPickerLabel(clean,
                                    apps.get(i)[0], dup);
                            checked[i] = temp.contains(apps.get(i)[0]);
                        }
                        Ui.showSecure(new AlertDialog.Builder(a)
                                .setTitle(L.s("اختر التطبيقات", "Pick apps"))
                                .setMultiChoiceItems(labels, checked,
                                        new DialogInterface
                                                .OnMultiChoiceClickListener() {
                                            @Override public void onClick(
                                                    DialogInterface d,
                                                    int which,
                                                    boolean isChecked) {
                                                String pkg =
                                                        apps.get(which)[0];
                                                if (isChecked) {
                                                    if (!temp.contains(pkg)) {
                                                        if (temp.size() >= Logic.MAX_LIST_ENTRIES) {
                                                            a.toast(L.s("بلغت القائمة حد ١٠٠٠ تطبيق؛ لم يُضف المزيد.",
                                                                    "The list reached the 1,000-app limit; nothing more was added."));
                                                            if (d instanceof AlertDialog) {
                                                                ((AlertDialog) d).getListView().setItemChecked(which, false);
                                                            }
                                                            return;
                                                        }
                                                        temp.add(pkg);
                                                    }
                                                } else temp.remove(pkg);
                                            }
                                        })
                                .setPositiveButton(L.s("تم", "Done"),
                                        new DialogInterface.OnClickListener() {
                                            @Override public void onClick(
                                                    DialogInterface d, int w) {
                                                selected.clear();
                                                selected.addAll(temp);
                                                onDone.run();
                                            }
                                        })
                                .setNegativeButton(L.s("إلغاء", "Cancel"), null)
                                );
                    }
                });
            }
        }).start();
    }

    private static List<String[]> installedApps(MainActivity a) {
        Intent main = new Intent(Intent.ACTION_MAIN);
        main.addCategory(Intent.CATEGORY_LAUNCHER);
        PackageManager pm = a.getPackageManager();
        List<ResolveInfo> infos = pm.queryIntentActivities(main, 0);
        List<String[]> out = new ArrayList<String[]>();
        java.util.Set<String> seen = new java.util.HashSet<String>();
        for (ResolveInfo ri : infos) {
            String pkg = ri.activityInfo.packageName;
            if (pkg.equals(a.getPackageName()) || seen.contains(pkg)) continue;
            seen.add(pkg);
            out.add(new String[]{pkg, ri.loadLabel(pm).toString()});
        }
        Collections.sort(out, new Comparator<String[]>() {
            @Override public int compare(String[] x, String[] y) {
                return x[1].compareToIgnoreCase(y[1]);
            }
        });
        return out;
    }

    // ------------------------------------------------------------ templates
    static void templates(final MainActivity a) {
        lockedNote(a);
        int templateIndex = 0;
        for (final Model.Template t : a.store.templatesSnapshot()) {
            if (templateIndex++ >= templatesShown) break;
            LinearLayout c = Ui.card(a, L.templateName(t)
                    + (t.builtin ? L.s(" (مدمج)", " (built-in)") : ""));
            c.addView(Ui.muted(a, L.kindName(t.kind) + " · " + L.strictnessName(t.strictness)
                    + L.s(" · تركيز ", " · focus ") + t.focusMinutes
                    + L.s(" دقيقة · استراحة ", " min · break ") + t.breakMinutes
                    + L.s(" دقيقة × ", " min × ") + t.breaksAllowed
                    + L.s(" · إيقافات ", " · pauses ") + t.pausesAllowed
                    + L.s(" بحد ", " up to ") + t.pauseMaxMinutes + L.s(" دقائق", " min")));
            LinearLayout row = Ui.row(a);
            Button edit = Ui.smallButton(a, t.builtin
                    ? L.s("نسخ كقالب مخصص", "Copy as custom")
                    : L.s("تعديل", "Edit"));
            edit.setEnabled(!listsLocked(a));
            edit.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { templateDialog(a, t); }
            });
            row.addView(edit);
            if (!t.builtin) {
                Button del = Ui.smallButton(a, L.s("حذف", "Delete"));
                del.setEnabled(!listsLocked(a));
                del.setOnClickListener(new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        a.confirmDialog(L.s("حذف القالب", "Delete template"),
                                L.s("الجلسات القديمة تحتفظ بمحاضرها. يُحذف القالب؟",
                                        "Old sessions keep their records. Delete the template?"),
                                new Runnable() {
                                    @Override public void run() {
                                        Model.Session live = a.store.doc.liveSession();
                                        if (live != null && t.id.equals(live.templateId)) {
                                            recordLiveAttempt(a, "delete_live_template");
                                            a.toast(L.s("لا حذف لقالب الجلسة الحية.",
                                                    "The live session's template cannot be deleted."));
                                            return;
                                        }
                                        for (Model.Session x : a.store.sessionsSnapshot()) {
                                            if (t.id.equals(x.templateId)) {
                                                a.toast(L.s("القالب مستخدم في جلسات محفوظة؛ لا يُحذف حتى لا تنقطع محاضرها.",
                                                        "This template is used by saved sessions; it cannot be deleted without orphaning their records."));
                                                return;
                                            }
                                        }
                                        for (Model.ScheduleRule r : a.store.rulesSnapshot()) {
                                            if (t.id.equals(r.templateId)) {
                                                a.toast(L.s("القالب مستخدم في قاعدة جدولة؛ غيّر القاعدة أو احذفها أولًا.",
                                                        "This template is used by a schedule rule; change or delete the rule first."));
                                                return;
                                            }
                                        }
                                        a.store.doc.templates.remove(t);
                                        a.saveChecked();
                                        a.refresh();
                                    }
                                });
                    }
                });
                row.addView(del);
            }
            c.addView(row);
            a.content.addView(c);
        }
        showMore(a, Math.min(templatesShown,
                a.store.doc.templates.size()),
                a.store.doc.templates.size(), 1);
        Button add = Ui.button(a, L.s("قالب جديد", "New template"), true);
        add.setEnabled(!listsLocked(a));
        add.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { templateDialog(a, null); }
        });
        a.content.addView(add);
    }

    private static void templateDialog(final MainActivity a, final Model.Template existingIn) {
        // Built-in templates are never edited in place: editing one
        // makes a custom copy, so the standard values (and every
        // backup) stay canonical and no edit is silently reset.
        final boolean copyBuiltin = existingIn != null && existingIn.builtin;
        final Model.Template existing = copyBuiltin ? null : existingIn;
        final Model.Template t = new Model.Template();
        if (existingIn != null) {
            t.name = copyBuiltin ? L.templateName(existingIn) : existingIn.name;
            t.kind = copyBuiltin ? "custom" : existingIn.kind;
            t.focusMinutes = existingIn.focusMinutes;
            t.breakMinutes = existingIn.breakMinutes;
            t.breaksAllowed = existingIn.breaksAllowed;
            t.pausesAllowed = existingIn.pausesAllowed;
            t.pauseMaxMinutes = existingIn.pauseMaxMinutes;
            t.strictness = existingIn.strictness;
            t.builtin = false;
            if (!copyBuiltin) t.id = existingIn.id;
        }
        final String draftPrefix = "draft:tpl:"
                + (existingIn == null ? "new"
                        : (copyBuiltin ? "copy:" : "") + existingIn.id)
                + ":";
        LinearLayout form = Ui.column(a);
        form.setPadding(Ui.dp(a, 20), Ui.dp(a, 8), Ui.dp(a, 20), Ui.dp(a, 8));
        final EditText name = Ui.input(a, L.s("اسم القالب", "Template name"),
                t.name, false);
        Ui.limit(name, 5000);
        name.setTag(draftPrefix + "name");
        form.addView(name);
        final String[] kinds = {"exam", "deep", "review", "work", "code", "read", "custom"};
        List<String> kindLabels = new ArrayList<String>();
        for (String k : kinds) kindLabels.add(L.kindName(k));
        final Spinner kindSpin = a.spinner(kindLabels,
                L.s("اختيار نوع القالب", "Choose the template kind"));
        kindSpin.setTag(draftPrefix + "kind");
        a.registerSpinnerValues(kindSpin, java.util.Arrays.asList(kinds));
        for (int i = 0; i < kinds.length; i++) if (kinds[i].equals(t.kind)) kindSpin.setSelection(i);
        form.addView(Ui.muted(a, L.s("النوع", "Kind")));
        form.addView(kindSpin);
        final String[] stricts = {"standard", "strict", "exam"};
        List<String> strictLabels = new ArrayList<String>();
        for (String s : stricts) strictLabels.add(L.strictnessName(s));
        final Spinner strictSpin = a.spinner(strictLabels,
                L.s("اختيار الصرامة", "Choose the strictness"));
        strictSpin.setTag(draftPrefix + "strict");
        a.registerSpinnerValues(strictSpin, java.util.Arrays.asList(stricts));
        for (int i = 0; i < stricts.length; i++) {
            if (stricts[i].equals(t.strictness)) strictSpin.setSelection(i);
        }
        form.addView(Ui.muted(a, L.s("الصرامة", "Strictness")));
        form.addView(strictSpin);
        final EditText focus = numInput(a, L.s("دقائق التركيز في الكتلة", "Focus minutes per block"), t.focusMinutes);
        final EditText brk = numInput(a, L.s("دقائق الاستراحة", "Break minutes"), t.breakMinutes);
        final EditText breaks = numInput(a, L.s("عدد الاستراحات المسموحة", "Breaks allowed"), t.breaksAllowed);
        final EditText pauses = numInput(a, L.s("عدد الإيقافات المؤقتة", "Pauses allowed"), t.pausesAllowed);
        final EditText pauseMax = numInput(a, L.s("حد الإيقاف بالدقائق", "Pause limit in minutes"), t.pauseMaxMinutes);
        focus.setTag(draftPrefix + "focus"); brk.setTag(draftPrefix + "break");
        breaks.setTag(draftPrefix + "breaks"); pauses.setTag(draftPrefix + "pauses");
        pauseMax.setTag(draftPrefix + "pause-max");
        form.addView(focus); form.addView(brk); form.addView(breaks);
        form.addView(pauses); form.addView(pauseMax);
        a.bindDialogDrafts(form);
        Ui.showSecureForm(new AlertDialog.Builder(a)
                .setTitle(existing == null ? L.s("قالب جديد", "New template")
                        : L.s("تعديل القالب", "Edit template"))
                .setView(a.scrollWrap(form))
                .setPositiveButton(L.s("احفظ", "Save"), null)
                    .setNegativeButton(L.s("إلغاء", "Cancel"), null), form, new Ui.FormAction() {
                        @Override public boolean onPositive(AlertDialog dialog) {
                        if (listsLocked(a)) {
                            recordLiveAttempt(a, "edit_template_during_session");
                            a.toast(L.s("القوائم مقفلة أثناء الجلسة الحية.",
                                    "Lists are locked during a live session."));
                            return false;
                        }
                        String n = Logic.trimText(name.getText().toString());
                        if (n.isEmpty()) {
                            a.toast(L.s("اسم القالب مطلوب.", "A template name is required."));
                            return false;
                        }
                        Model.Session live = a.store.doc.liveSession();
                        if (existing != null && live != null
                                && existing.id.equals(live.templateId)) {
                            recordLiveAttempt(a, "edit_live_template");
                            a.toast(L.s("قالب الجلسة الحية مقفل.",
                                    "The live session's template is locked."));
                            return false;
                        }
                        String kind = a.selectedSpinnerValue(kindSpin);
                        String strict = a.selectedSpinnerValue(strictSpin);
                        if (kind == null || strict == null) {
                            a.toast(L.s("اختيار غير صالح؛ لم يُحفظ شيء.",
                                    "Invalid selection; nothing was saved."));
                            return false;
                        }
                        int focusV = clampNum(focus, 1, 1440, t.focusMinutes);
                        int brkV = clampNum(brk, 0, 720, t.breakMinutes);
                        int breaksV = clampNum(breaks, 0, 50, t.breaksAllowed);
                        int pausesV = clampNum(pauses, 0, 50, t.pausesAllowed);
                        int pauseMaxV = clampNum(pauseMax, 0, 720, t.pauseMaxMinutes);
                        String err = Logic.validateTemplateValues(n, kind, focusV,
                                brkV, breaksV, pausesV, pauseMaxV, strict);
                        if (err != null) {
                            a.toast(L.s("قيم القالب غير صالحة: " + err,
                                    "Template values are invalid: " + err));
                            return false;
                        }
                        if (existing == null
                                && !Logic.canCreateTemplate(a.store.doc)) {
                            a.toast(L.s("بلغ السجل حد القوالب أو حد النمو الآمن؛ لم يُنشأ القالب. صدّر نسخة احتياطية أولًا.",
                                    "The record reached the template cap or safe growth limit; no template was created. Export a backup first."));
                            return false;
                        }
                        if (!Logic.largeFieldEditAllowed(a.store.doc,
                                existing == null ? "" : existing.name, n)) {
                            a.toast(L.s("بلغ السجل حد الحجم الآمن؛ لم يُحفظ اسم القالب الكبير. قصّره أو صدّر نسخة احتياطية.",
                                    "The record reached its safe-size limit; the large template name was not saved. Shorten it or export a backup."));
                            return false;
                        }
                        synchronized (Store.docLock()) {
                            if (existing != null
                                    && a.store.doc.template(existing.id)
                                            != existing) {
                                a.toast(L.s("تغيّرت البيانات؛ لم يُحفظ شيء.",
                                        "The data changed; nothing was saved."));
                                return false;
                            }
                            Model.Template target =
                                    existing == null ? t : existing;
                            String oldName = target.name, oldKind =
                                    target.kind, oldStrict =
                                    target.strictness;
                            int oldFocus = target.focusMinutes, oldBrk =
                                    target.breakMinutes, oldBreaks =
                                    target.breaksAllowed, oldPauses =
                                    target.pausesAllowed, oldPauseMax =
                                    target.pauseMaxMinutes;
                            target.name = n; target.kind = kind;
                            target.strictness = strict;
                            target.focusMinutes = focusV;
                            target.breakMinutes = brkV;
                            target.breaksAllowed = breaksV;
                            target.pausesAllowed = pausesV;
                            target.pauseMaxMinutes = pauseMaxV;
                            if (existing == null) {
                                a.store.doc.templates.add(t);
                            }
                            if (!a.saveCheckedNoRollback()) {
                                if (existing == null) {
                                    a.store.doc.templates.remove(t);
                                }
                                target.name = oldName;
                                target.kind = oldKind;
                                target.strictness = oldStrict;
                                target.focusMinutes = oldFocus;
                                target.breakMinutes = oldBrk;
                                target.breaksAllowed = oldBreaks;
                                target.pausesAllowed = oldPauses;
                                target.pauseMaxMinutes = oldPauseMax;
                                return false;
                            }
                        }
                        a.clearDraftPrefix(draftPrefix);
                        a.refresh();
                        return true;
                        }
                    });

    }

    private static EditText numInput(MainActivity a, String label, int value) {
        EditText e = Ui.input(a, label, Integer.toString(value), false);
        e.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        e.setContentDescription(label);
        return e;
    }
    private static int clampNum(EditText e, int lo, int hi, int def) {
        try {
            int v = Integer.parseInt(Logic.trimText(e.getText().toString()));
            return Math.max(lo, Math.min(hi, v));
        } catch (Exception ex) { return def; }
    }

    // ------------------------------------------------------------ schedule
    static void schedule(final MainActivity a) {
        lockedNote(a);
        LinearLayout intro = Ui.card(a, L.s("الجدول الأسبوعي", "Weekly schedule"));
        intro.addView(Ui.muted(a, L.s(
                "القاعدة تولّد جلسات الأيام السبعة القادمة. النداء قبل عشر دقائق، وعند الموعد، وبعد خمس وخمس عشرة دقيقة تأخر؛ وعند ثلاثين تُسجّل فائتة.",
                "A rule generates sessions for the coming seven days. Calls come ten minutes before, at the hour, and at five and fifteen minutes late; at thirty it is recorded missed.")));
        a.content.addView(intro);
        int ruleIndex = 0;
        for (final Model.ScheduleRule r : a.store.rulesSnapshot()) {
            if (ruleIndex++ >= rulesShown) break;
            Model.Area area = a.store.doc.area(r.areaId);
            LinearLayout c = Ui.card(a, (area != null ? area.name : "—") + " · "
                    + L.templateName(a.store.doc.template(r.templateId)));
            StringBuilder days = new StringBuilder();
            java.util.List<Integer> weekdaysCopy;
            synchronized (Store.docLock()) {
                weekdaysCopy = r.weekdays == null
                        ? new ArrayList<Integer>()
                        : new ArrayList<Integer>(r.weekdays);
            }
            for (Integer d : weekdaysCopy) {
                if (days.length() > 0) days.append(L.s("، ", ", "));
                days.append(L.weekdayName(d));
            }
            c.addView(Ui.muted(a, days + " · "
                    + String.format(java.util.Locale.US, "%02d:%02d",
                            r.startMinuteOfDay / 60, r.startMinuteOfDay % 60)
                    + (r.enabled ? "" : L.s(" · موقوفة", " · disabled"))));
            if (!r.goalText.isEmpty()) c.addView(Ui.muted(a, r.goalText));
            LinearLayout row = Ui.row(a);
            Button toggle = Ui.smallButton(a, r.enabled ? L.s("إيقاف", "Disable")
                    : L.s("تفعيل", "Enable"));
            toggle.setEnabled(!listsLocked(a));
            toggle.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (listsLocked(a)) {
                        a.toast(L.s("القوائم مقفلة أثناء الجلسة الحية.",
                                "Lists are locked during a live session."));
                        return;
                    }
                    if (!r.enabled) {
                        Model.Area ruleArea = a.store.doc.area(r.areaId);
                        if (ruleArea == null || ruleArea.archived) {
                            a.toast(L.s("مجال القاعدة مؤرشف؛ لا تفعيل ولا جلسات على مجال مؤرشف.",
                                    "The rule's area is archived; no enabling and no sessions on an archived area."));
                            return;
                        }
                    }
                    r.enabled = !r.enabled;
                    dropFutureRuleSessions(a, r);
                    try {
                        Logic.generateScheduled(a.store.doc,
                                System.currentTimeMillis(),
                                TimeZone.getDefault());
                    } catch (IllegalArgumentException
                            clockOutOfRange) {
                        a.toast(L.s("ساعة الجهاز خارج النطاق المدعوم؛ لم تُولّد جلسات مجدولة.",
                                "The device clock is outside the supported range; no scheduled sessions were generated."));
                    }
                    a.saveChecked();
                    Engine.scheduleAll(a, a.store);
                    a.refresh();
                }
            });
            row.addView(toggle);
            Button edit = Ui.smallButton(a, L.s("تعديل", "Edit"));
            edit.setEnabled(!listsLocked(a));
            edit.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { ruleDialog(a, r); }
            });
            row.addView(edit);
            Button del = Ui.smallButton(a, L.s("حذف", "Delete"));
            del.setEnabled(!listsLocked(a));
            del.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    a.confirmDialog(L.s("حذف القاعدة", "Delete rule"),
                            L.s("الجلسات المولّدة سابقًا تبقى في محاضرها. تُحذف القاعدة؟",
                                    "Already generated sessions stay in their records. Delete the rule?"),
                            new Runnable() {
                                @Override public void run() {
                                    if (listsLocked(a)) {
                                        a.toast(L.s("القوائم مقفلة أثناء الجلسة الحية.",
                                                "Lists are locked during a live session."));
                                        return;
                                    }
                                    // Deleting a rule cancels its future
                                    // sessions, their alarms, and detaches
                                    // scheduleRuleId (dropFutureRuleSessions).
                                    for (String id : Logic.deleteRule(
                                            a.store.doc, r.id,
                                            System.currentTimeMillis(),
                                            TimeZone.getDefault())) {
                                        Engine.cancelAlarms(a, id);
                                    }
                                    a.saveChecked();
                                    Engine.scheduleAll(a, a.store);
                                    a.refresh();
                                }
                            });
                }
            });
            row.addView(del);
            c.addView(row);
            a.content.addView(c);
        }
        showMore(a, Math.min(rulesShown, a.store.doc.rules.size()),
                a.store.doc.rules.size(), 2);
        Button add = Ui.button(a, L.s("قاعدة جديدة", "New rule"), true);
        add.setEnabled(!listsLocked(a) && !a.store.doc.areas.isEmpty());
        add.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { ruleDialog(a, null); }
        });
        a.content.addView(add);
        if (a.store.doc.areas.isEmpty()) {
            a.content.addView(Ui.muted(a, L.s("أنشئ مجالًا أولًا.", "Create an area first.")));
        }
    }

    private static void ruleDialog(final MainActivity a, final Model.ScheduleRule existing) {
        final Model.ScheduleRule r = existing != null ? existing : new Model.ScheduleRule();
        final String draftPrefix = "draft:rule:"
                + (existing == null ? "new" : existing.id) + ":";
        LinearLayout form = Ui.column(a);
        form.setPadding(Ui.dp(a, 20), Ui.dp(a, 8), Ui.dp(a, 20), Ui.dp(a, 8));
        final List<Model.Area> areas = a.activeAreas();
        // The rule's current area stays selectable even if archived,
        // so saving never silently reassigns the rule to another area.
        if (existing != null) {
            Model.Area current = a.store.doc.area(existing.areaId);
            if (current != null && !areas.contains(current)) areas.add(current);
        }
        List<String> areaLabels = new ArrayList<String>();
        for (Model.Area x : areas) {
            areaLabels.add(x.name + (x.archived
                    ? L.s(" (مؤرشف)", " (archived)") : ""));
        }
        final Spinner areaSpin = a.spinner(areaLabels,
                L.s("اختيار مجال القاعدة", "Choose the rule area"));
        java.util.List<String> ruleAreaIds = new ArrayList<String>();
        for (Model.Area x : areas) ruleAreaIds.add(x.id);
        a.registerSpinnerValues(areaSpin, ruleAreaIds);
        areaSpin.setTag(draftPrefix + "area");
        for (int i = 0; i < areas.size(); i++) {
            if (areas.get(i).id.equals(r.areaId)) areaSpin.setSelection(i);
        }
        form.addView(Ui.muted(a, L.s("المجال", "Area")));
        form.addView(areaSpin);
        final Spinner tplSpin = a.spinner(a.templateNames(),
                L.s("اختيار قالب القاعدة", "Choose the rule template"));
        java.util.List<String> ruleTplIds = new ArrayList<String>();
        java.util.List<Model.Template> ruleTemplates =
                a.store.templatesSnapshot();
        for (Model.Template x : ruleTemplates) {
            ruleTplIds.add(x.id);
        }
        a.registerSpinnerValues(tplSpin, ruleTplIds);
        tplSpin.setTag(draftPrefix + "tpl");
        for (int i = 0; i < ruleTemplates.size(); i++) {
            if (ruleTemplates.get(i).id.equals(r.templateId)) tplSpin.setSelection(i);
        }
        form.addView(Ui.muted(a, L.s("القالب", "Template")));
        form.addView(tplSpin);
        final CheckBox[] dayChecks = new CheckBox[7];
        for (int d = 1; d <= 7; d++) {
            dayChecks[d - 1] = a.check(L.weekdayName(d));
            dayChecks[d - 1].setTag(draftPrefix + "day-" + d);
            dayChecks[d - 1].setChecked(r.weekdays.contains(d));
            form.addView(dayChecks[d - 1]);
        }
        final int[] minute = {r.startMinuteOfDay};
        String savedMinute = a.draftTextValue(draftPrefix + "time");
        if (savedMinute != null) {
            try {
                int v = Integer.parseInt(savedMinute);
                if (v >= 0 && v < 1440) minute[0] = v;
            } catch (Exception ignored) { }
        }
        final Button pick = Ui.smallButton(a, L.s("وقت البدء: ", "Start time: ")
                + String.format(java.util.Locale.US, "%02d:%02d", minute[0] / 60, minute[0] % 60));
        pick.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                Ui.showTimePicker(a, minute[0],
                        new TimePickerDialog.OnTimeSetListener() {
                    @Override public void onTimeSet(android.widget.TimePicker view, int h, int m) {
                        minute[0] = h * 60 + m;
                        a.putDraftText(draftPrefix + "time",
                                String.valueOf(minute[0]));
                        pick.setText(L.s("وقت البدء: ", "Start time: ")
                                + String.format(java.util.Locale.US, "%02d:%02d", h, m));
                    }
                });
            }
        });
        form.addView(pick);
        final EditText goal = Ui.input(a, L.s("هدف الجلسة المعتاد", "Usual session goal"),
                r.goalText, false);
        Ui.limit(goal, 100_000);
        goal.setTag(draftPrefix + "goal");
        form.addView(goal);
        a.bindDialogDrafts(form);
        Ui.showSecureForm(new AlertDialog.Builder(a)
                .setTitle(existing == null ? L.s("قاعدة جديدة", "New rule")
                        : L.s("تعديل القاعدة", "Edit rule"))
                .setView(a.scrollWrap(form))
                .setPositiveButton(L.s("احفظ", "Save"), null)
                    .setNegativeButton(L.s("إلغاء", "Cancel"), null), form, new Ui.FormAction() {
                        @Override public boolean onPositive(AlertDialog dialog) {
                        if (listsLocked(a)) {
                            a.toast(L.s("القوائم مقفلة أثناء الجلسة الحية.",
                                    "Lists are locked during a live session."));
                            return false;
                        }
                        // Validate everything into locals first: a
                        // refused save mutates nothing.
                        String goalText = Logic.trimText(
                                goal.getText().toString());
                        if (goalText.isEmpty()
                                || !Logic.hasVisibleText(goalText)
                                || Logic.hasBidiControls(goalText)) {
                            a.toast(L.s("هدف الجلسة المعتاد إلزامي ومرئي وبلا محارف اتجاه خفية؛ لا قاعدة بلا هدف مكتوب.",
                                    "The usual session goal is required, visible, with no hidden direction controls; no rule without a written goal."));
                            return false;
                        }
                        if (existing == null && !Logic.canCreateRule(a.store.doc)) {
                            a.toast(L.s("بلغ السجل حد القواعد أو حد النمو الآمن؛ لم تُنشأ القاعدة. صدّر نسخة احتياطية أولًا.",
                                    "The record reached the rule cap or safe growth limit; no rule was created. Export a backup first."));
                            return false;
                        }
                        if (!Logic.largeFieldEditAllowed(a.store.doc,
                                existing == null ? "" : existing.goalText,
                                goalText)) {
                            a.toast(L.s("بلغ السجل حد الحجم الآمن؛ لم يُحفظ هدف القاعدة الكبير. قصّره أو صدّر نسخة احتياطية.",
                                    "The record reached its safe-size limit; the large rule goal was not saved. Shorten it or export a backup."));
                            return false;
                        }
                        Model.Area chosenArea = a.store.doc.area(
                                a.selectedSpinnerValue(areaSpin));
                        Model.Template chosenTpl = a.store.doc.template(
                                a.selectedSpinnerValue(tplSpin));
                        if (chosenArea == null || chosenTpl == null) {
                            a.toast(L.s("اختيار غير صالح؛ لم يُحفظ شيء.",
                                    "Invalid selection; nothing was saved."));
                            return false;
                        }
                        if (chosenArea.archived) {
                            a.toast(L.s("المجال مؤرشف؛ لا قاعدة ولا جلسات على مجال مؤرشف. اختر مجالًا نشطًا.",
                                    "That area is archived; no rule and no sessions on an archived area. Choose an active area."));
                            return false;
                        }
                        List<Integer> chosenDays = new ArrayList<Integer>();
                        for (int day = 1; day <= 7; day++) {
                            if (dayChecks[day - 1].isChecked()) {
                                chosenDays.add(day);
                            }
                        }
                        if (chosenDays.isEmpty()) {
                            a.toast(L.s("اختر يومًا واحدًا على الأقل.",
                                    "Choose at least one weekday."));
                            return false;
                        }
                        synchronized (Store.docLock()) {
                            if (existing != null) {
                                boolean found = false;
                                for (Model.ScheduleRule x
                                        : a.store.doc.rules) {
                                    if (x == existing) found = true;
                                }
                                if (!found
                                        || a.store.doc.area(chosenArea.id)
                                                != chosenArea
                                        || a.store.doc.template(chosenTpl.id)
                                                != chosenTpl) {
                                    a.toast(L.s("تغيّرت البيانات؛ لم يُحفظ شيء.",
                                            "The data changed; nothing was saved."));
                                    return false;
                                }
                            }
                            String oldArea = r.areaId, oldTpl =
                                    r.templateId, oldGoal = r.goalText;
                            java.util.List<Integer> oldDays =
                                    new ArrayList<Integer>(r.weekdays);
                            int oldMinute = r.startMinuteOfDay;
                            boolean oldEnabled = r.enabled;
                            r.areaId = chosenArea.id;
                            r.templateId = chosenTpl.id;
                            r.weekdays.clear();
                            r.weekdays.addAll(chosenDays);
                            r.startMinuteOfDay = minute[0];
                            r.goalText = goalText;
                            // Editing never force-enables a disabled rule.
                            if (existing == null) r.enabled = true;
                            if (existing == null) a.store.doc.rules.add(r);
                            else dropFutureRuleSessions(a, r);
                            try {
                                Logic.generateScheduled(a.store.doc,
                                        System.currentTimeMillis(),
                                        TimeZone.getDefault());
                            } catch (IllegalArgumentException
                                    clockOutOfRange) {
                                a.toast(L.s("ساعة الجهاز خارج النطاق المدعوم؛ لم تُولّد جلسات مجدولة.",
                                        "The device clock is outside the supported range; no scheduled sessions were generated."));
                            }
                            if (!a.saveCheckedNoRollback()) {
                                // Generated/cancelled sessions are
                                // rolled back from disk whole.
                                a.store.reload();
                                return false;
                            }
                        }
                        a.clearDraftPrefix(draftPrefix);
                        Engine.scheduleAll(a, a.store);
                        ProctorWidget.updateAll(a);
                        a.refresh();
                        return true;
                        }
                    });

    }

    /** Future not-yet-started sessions generated by a rule are
     *  cancelled with a record and detached when the rule changes,
     *  so their events never orphan and the changed rule can
     *  generate replacements; started/closed records are untouched.
     *  A session the user cancels by hand keeps its rule link, which
     *  is what stops regeneration of that day. */
    private static void dropFutureRuleSessions(MainActivity a, Model.ScheduleRule r) {
        // Future sessions and today's due unstarted one.
        for (String id : Logic.cancelRuleSessions(a.store.doc, r.id,
                System.currentTimeMillis(), TimeZone.getDefault())) {
            Engine.cancelAlarms(a, id);
        }
    }
    private static int nfcLength(String text) {
        // Runes (code points), not UTF-16 units: six emoji are
        // six characters, never twelve.
        return Logic.passphraseRunes(text.toCharArray());
    }

    // ------------------------------------------------------------ reports
    static void reports(final MainActivity a) {
        // Cap-size report/pattern work runs off the UI thread on
        // an atomic snapshot; only rendering returns to the UI.
        // Singleflight: a second entry never stacks a second
        // computation, and a failure shows a message instead of
        // hanging on the loading card.
        LinearLayout loading = Ui.card(a, L.s("التقارير", "Reports"));
        loading.addView(Ui.muted(a, L.s("يُحسب التقرير…",
                "Computing the report…")));
        a.content.addView(loading);
        final long generation =
                REPORTS_GENERATION.incrementAndGet();
        if (!REPORTS_RUNNING.compareAndSet(false, true)) {
            reportsRerunForGeneration = generation;
            reportsRerunActivity = a;
            return;
        }
        final long now = System.currentTimeMillis();
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    Model.Doc snapshot = a.store.snapshotDoc();
                    Logic.EventIndex idx =
                            Logic.updateEventIndex(null, snapshot);
                    Logic.Patterns patterns = Logic.patterns(snapshot,
                            now, TimeZone.getDefault());
                    final Model.Doc snap = snapshot;
                    final Logic.EventIndex reportIdx = idx;
                    final Logic.Patterns computed = patterns;
                    a.runOnUiThread(new Runnable() {
                        @Override public void run() {
                            if (!alive(a) || !"reports".equals(a.tab)
                                    || !"tabs".equals(a.screen)
                                    || generation
                                        != REPORTS_GENERATION.get()) {
                                return;
                            }
                            a.content.removeAllViews();
                            renderReports(a, snap, reportIdx, computed,
                                    now);
                        }
                    });
                } catch (final Throwable failure) {
                    a.runOnUiThread(new Runnable() {
                        @Override public void run() {
                            if (!alive(a) || !"reports".equals(a.tab)
                                    || !"tabs".equals(a.screen)
                                    || generation
                                        != REPORTS_GENERATION.get()) {
                                return;
                            }
                            a.content.removeAllViews();
                            LinearLayout card = Ui.card(a,
                                    L.s("التقارير", "Reports"));
                            card.addView(Ui.body(a, L.s(
                                    "تعذّر حساب التقرير. بياناتك لم تُلمس؛ أعد فتح التقارير للمحاولة مجددًا.",
                                    "The report could not be computed. Your data was not touched; reopen Reports to try again.")));
                            a.content.addView(card);
                        }
                    });
                } finally {
                    REPORTS_RUNNING.set(false);
                    final long rerunFor =
                            reportsRerunForGeneration;
                    final MainActivity rerun =
                            reportsRerunActivity;
                    reportsRerunForGeneration = -1;
                    reportsRerunActivity = null;
                    if (rerun != null && rerunFor > generation) {
                        rerun.runOnUiThread(new Runnable() {
                            @Override public void run() {
                                // A newer entry already started
                                // its own computation: this rerun
                                // would only duplicate it.
                                if (REPORTS_GENERATION.get()
                                        != rerunFor) return;
                                if (alive(rerun)
                                        && "reports".equals(rerun.tab)
                                        && "tabs".equals(
                                                rerun.screen)) {
                                    rerun.refresh();
                                }
                            }
                        });
                    }
                }
            }
        }).start();
    }
    private static void renderReports(final MainActivity a,
            Model.Doc snapshot, Logic.EventIndex reportIdx,
            Logic.Patterns computedPatterns, long now) {
        long today = Engine.startOfDay(now);
        LinearLayout nightly = Ui.card(a, L.s("تقرير اليوم (الليلي)", "Today's report (nightly)"));
        nightly.addView(Ui.body(a, a.reportLine(
                Logic.report(reportIdx, snapshot, today,
                        Logic.addCalendarDays(today, 1, TimeZone.getDefault())))));
        nightly.addView(Ui.muted(a, L.s(
                "يظهر تلقائيًا في صفحة اليوم بعد التاسعة مساءً، ومتاح هنا في أي وقت.",
                "Shown automatically on the Today page after 21:00, and available here any time.")));
        a.content.addView(nightly);

        // Calendar week, Monday to Sunday, by calendar arithmetic so
        // daylight-saving shifts cannot move a day boundary.
        long[] weekBounds = Logic.weekBoundsMs(now, TimeZone.getDefault());
        long weekStart = weekBounds[0];
        long weekEnd = weekBounds[1];
        LinearLayout weekly = Ui.card(a, L.s("لوحة الأسبوع", "Weekly board"));
        weekly.addView(Ui.body(a, a.reportLine(
                Logic.report(reportIdx, snapshot, weekStart, weekEnd))));
        // per-day lines
        for (int d = 0; d < 7; d++) {
            long from = Logic.addCalendarDays(weekStart, d,
                    TimeZone.getDefault());
            Logic.Report rep = Logic.report(reportIdx, snapshot, from,
                    Logic.addCalendarDays(from, 1, TimeZone.getDefault()));
            weekly.addView(Ui.muted(a, L.weekdayName(d + 1) + ": "
                    + L.s("مخطط ", "planned ") + rep.planned
                    + L.s(" · اكتمل ", " · completed ") + rep.completed
                    + L.s(" · تركيز ", " · focus ") + rep.focusMinutes
                    + L.s(" دقيقة", " min")));
        }
        a.content.addView(weekly);

        Logic.Patterns p = computedPatterns;
        LinearLayout patterns = Ui.card(a, L.s("أنماط من سجلك", "Patterns from your record"));
        boolean any = false;
        if (p.mostAttemptedApp != null) {
            any = true;
            patterns.addView(Ui.body(a, L.s("أكثر تطبيق حاولت فتحه: ", "Most attempted app: ")
                    + a.appLabel(p.mostAttemptedApp) + " (" + p.mostAttemptedCount
                    + L.s(" محاولة)", " attempts)")));
            patterns.addView(Ui.muted(a, L.s(
                    "اقتراح عملي: أبعده عن الشاشة الرئيسية أيام الجلسات، أو انقله لمجال آخر بقواعد أخف.",
                    "Practical suggestion: move it off the home screen on session days, or into another area with lighter rules.")));
        }
        if (p.worstHour >= 0 && p.worstHourFailures > 0) {
            any = true;
            patterns.addView(Ui.body(a, L.s("ساعة أكثر الإخفاقات: ", "Hour with most failures: ")
                    + String.format(java.util.Locale.US, "%02d:00", p.worstHour)
                    + " (" + p.worstHourFailures + L.s(" جلسة)", " sessions)")));
            patterns.addView(Ui.muted(a, L.s(
                    "اقتراح عملي: جرّب نقل جلسات تلك الساعة ساعةً أبكر أو أقصر بقالب مراجعة.",
                    "Practical suggestion: try moving that hour's sessions one hour earlier, or shorten them with the review template.")));
        }
        if (p.topExitCategory != null) {
            any = true;
            patterns.addView(Ui.body(a, L.s("أكثر فئات طلب الخروج: ", "Most repeated exit category: ")
                    + L.categoryName(p.topExitCategory) + " (" + p.topExitCount + ")"));
            patterns.addView(Ui.muted(a, L.s(
                    "اقتراح عملي: عالج السبب المتكرر قبل الجلسة في قائمة الأدوات الجاهزة.",
                    "Practical suggestion: settle the repeated cause before the session, in your tools-ready check.")));
        }
        if (p.breakLateFirstHalf >= 0) {
            any = true;
            patterns.addView(Ui.body(a, L.s("تأخر العودة من الاستراحة: كان ",
                    "Break-return lateness: was ")
                    + String.format(java.util.Locale.US, "%.1f", p.breakLateFirstHalf)
                    + L.s(" دقيقة في المتوسط، وأصبح ", " min on average, now ")
                    + String.format(java.util.Locale.US, "%.1f", p.breakLateSecondHalf)
                    + L.s(" دقيقة.", " min.")));
            patterns.addView(Ui.muted(a, p.breakLateSecondHalf <= p.breakLateFirstHalf
                    ? L.s("الاتجاه يتحسن. ثبّت ما تفعله عند نداء العودة.",
                          "The trend is improving. Keep whatever you do at the return call.")
                    : L.s("الاتجاه يتراجع. جرّب استراحة أقصر أو مكانًا أقرب لمقعدك.",
                          "The trend is slipping. Try a shorter break or a spot nearer your seat.")));
        }
        if (!any) {
            patterns.addView(Ui.muted(a, L.s(
                    "لا أنماط بعد. أكمل جلسات وسيتكلم السجل.",
                    "No patterns yet. Complete sessions and the record will speak.")));
        }
        final boolean aiLinked = a.store.doc.settings.aiProvider != null && a.store.hasAiKey()
                && Ai.consentValid(a.store);
        if (aiLinked) {
            Button advice = Ui.button(a, L.s(
                    "نصيحة جدولة من الذكاء الاصطناعي — " + Ai.destinationUrl(a.store)
                            + " (مجاميع فقط)",
                    "Schedule advice from AI — " + Ai.destinationUrl(a.store)
                            + " (aggregates only)"), false);
            advice.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { aiAdvice(a); }
            });
            patterns.addView(advice);
            patterns.addView(Ui.muted(a, L.s(
                    "تُرسل مجاميع فقط: تقرير الأسبوع التقويمي (الاثنين إلى الأحد: مخطط/مكتمل/منقطع/فائت ودقائق تركيز ومحاولات تشتت ومتوسطا التركيز والنزاهة) وأنماط آخر ثلاثين يومًا (عدد محاولات أكثر تطبيق وساعة أكثر الإخفاقات وعددها وأكثر فئات طلب الخروج وعددها ومتوسطا تأخر الاستراحة). بلا أهداف ولا نصوص أسباب ولا أسماء تطبيقات. النصيحة استشارية ولا تُطبق تلقائيًا أبدًا.",
                    "Only aggregates are sent: the calendar-week report (Monday to Sunday: planned/completed/broken/missed, focus minutes, distraction attempts, average focus and integrity) and last-30-days patterns (most-attempted-app count, worst failure hour and its count, top exit category and its count, and break-late averages). No goals, no reason texts, no app names. Advice is advisory and never applied automatically.")));
        }
        a.content.addView(patterns);

        LinearLayout export = Ui.card(a, L.s("التصدير", "Export"));
        export.addView(exportRow(a, L.s("اليوم", "Today"), today,
                Logic.addCalendarDays(today, 1, TimeZone.getDefault())));
        export.addView(exportRow(a, L.s("الأسبوع", "Week"), weekStart, weekEnd));
        a.content.addView(export);
    }

    private static boolean refuseReportExportDuringSession(MainActivity a) {
        if (a.store.doc.liveSession() == null) return false;
        // The document picker is a blocked system door during a live
        // session; refuse plainly instead of trapping the user in a
        // picker the blocker answers with the focus screen.
        recordLiveAttempt(a, "report_export_during_session");
        a.toast(L.s("لا تصدير تقارير أثناء جلسة حية؛ منتقي المستندات محظور أثناء الجلسة. أغلق الجلسة ثم صدّر.",
                "No report export during a live session; the document picker is blocked during the session. Close the session, then export."));
        return true;
    }
    private static View exportRow(final MainActivity a, String label,
                                  final long from, final long to) {
        LinearLayout row = Ui.row(a);
        TextView l = Ui.body(a, label);
        l.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(l);
        Button csv = Ui.smallButton(a, "CSV");
        csv.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                exportCsv(a, from, to);
            }
        });
        row.addView(csv);
        Button pdf = Ui.smallButton(a, "PDF");
        pdf.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                exportPdf(a, from, to, L.s("محضر المراقب", "Proctor record"),
                        "djn-proctor.pdf");
            }
        });
        row.addView(pdf);
        return row;
    }

    /** CSV generated off the UI thread from a snapshot taken there;
     *  BUSY is held through the picker until the SAF write actually
     *  completes, so import cannot run during the write. */
    static void exportCsv(final MainActivity a, final long from, final long to) {
        if (refuseReportExportDuringSession(a)) return;
        final long busyToken = acquireBusy();
        if (busyToken == 0) {
            a.toast(L.s("عمل آخر جارٍ؛ انتظر نتيجته.",
                    "Other work is running; wait for its result."));
            return;
        }
        a.toast(L.s("يُنشأ CSV…", "Creating CSV…"));
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    Model.Doc snapshot = a.store.snapshotDoc();
                    if (Logic.csvEstimateBytes(snapshot, from, to)
                            > Logic.MAX_BACKUP_BYTES) {
                        throw new IllegalStateException("csv too large");
                    }
                    byte[] withBom = Exporter.csvBytes(snapshot, from, to);
                    snapshot = null;
                    if (withBom.length > Logic.MAX_BACKUP_BYTES) {
                        throw new IllegalStateException("csv too large");
                    }
                    final long generation = a.setPendingExport(withBom, "text/csv", busyToken);
                    if (generation < 0) throw new IllegalStateException("export already pending");
                    a.runOnUiThread(new Runnable() {
                        @Override public void run() {
                            try {
                                if (!alive(a)
                                        || a.store.doc.liveSession() != null) {
                                    a.clearPendingExport(generation);
                                    releaseBusy(busyToken);
                                    if (alive(a)) {
                                        a.toast(L.s("بدأت جلسة حية؛ لم يُفتح منتقي المستندات ولم يُصدّر شيء.",
                                                "A live session started; the document picker was not opened and nothing was exported."));
                                    }
                                    return;
                                }
                                Intent i = new Intent(
                                        Intent.ACTION_CREATE_DOCUMENT);
                                i.addCategory(Intent.CATEGORY_OPENABLE);
                                i.setType("text/csv");
                                i.putExtra(Intent.EXTRA_TITLE, "djn-proctor.csv");
                                a.notePickerOpen(generation);
                                a.startActivityForResult(i,
                                        MainActivity.REQ_CREATE);
                                // BUSY stays held until the write
                                // completes or the picker cancels.
                            } catch (Exception e) {
                                a.notePickerClosed();
                                a.toast(L.s("تعذّر فتح منتقي المستندات؛ بقي التصدير معلّقًا للاستئناف أو الإلغاء.",
                                        "The document picker could not open; the export stays pending for resume or cancel."));
                                a.refresh();
                            }
                        }
                    });
                } catch (final Throwable e) {
                    a.runOnUiThread(new Runnable() {
                        @Override public void run() {
                            try {
                                if (alive(a)) {
                                    a.toast(L.s("تعذّر إنشاء CSV.",
                                            "Could not create the CSV."));
                                }
                            } finally {
                                releaseBusy(busyToken);
                            }
                        }
                    });
                }
            }
        }).start();
    }

    static void exportPdf(final MainActivity a, final long from, final long to,
                          final String heading, final String filename) {
        if (refuseReportExportDuringSession(a)) return;
        final long busyToken = acquireBusy();
        if (busyToken == 0) {
            a.toast(L.s("عمل آخر جارٍ؛ انتظر نتيجته.",
                    "Other work is running; wait for its result."));
            return;
        }
        final long chainBroken = a.store.chainBrokenSeq;
        final boolean chainVerifying = a.store.chainVerifying;
        final String chainState = Logic.chainState(chainVerifying,
                chainBroken);
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    Model.Doc snapshot = a.store.snapshotDoc();
                    if (Logic.pdfEstimateBytes(snapshot, from, to)
                            > Logic.MAX_BACKUP_BYTES) {
                        throw new IllegalStateException("pdf too large");
                    }
                    final byte[] bytes = Exporter.pdf(snapshot, chainBroken,
                            chainState, from, to, heading);
                    snapshot = null;
                    if (bytes.length > Logic.MAX_BACKUP_BYTES) {
                        throw new IllegalStateException("pdf too large");
                    }
                    final long generation = a.setPendingExport(bytes, "application/pdf", busyToken);
                    if (generation < 0) throw new IllegalStateException("export already pending");
                    a.runOnUiThread(new Runnable() {
                        @Override public void run() {
                            try {
                                if (!alive(a)
                                        || a.store.doc.liveSession() != null) {
                                    a.clearPendingExport(generation);
                                    releaseBusy(busyToken);
                                    if (alive(a)) {
                                        a.toast(L.s("بدأت جلسة حية؛ لم يُفتح منتقي المستندات ولم يُصدّر شيء.",
                                                "A live session started; the document picker was not opened and nothing was exported."));
                                    }
                                    return;
                                }
                                if (chainVerifying) {
                                    a.toast(L.s("فحص سلسلة النزاهة ما زال جاريًا؛ قد لا يعكس PDF نتيجة الفحص النهائية.",
                                            "Integrity chain verification is still running; the PDF may not reflect its final result."));
                                }
                                Intent i = new Intent(
                                        Intent.ACTION_CREATE_DOCUMENT);
                                i.addCategory(Intent.CATEGORY_OPENABLE);
                                i.setType("application/pdf");
                                i.putExtra(Intent.EXTRA_TITLE, filename);
                                a.notePickerOpen(generation);
                                a.startActivityForResult(i,
                                        MainActivity.REQ_CREATE);
                                // BUSY stays held until the write
                                // completes or the picker cancels.
                            } catch (Exception e) {
                                a.notePickerClosed();
                                a.toast(L.s("تعذّر فتح منتقي المستندات؛ بقي التصدير معلّقًا للاستئناف أو الإلغاء.",
                                        "The document picker could not open; the export stays pending for resume or cancel."));
                                a.refresh();
                            }
                        }
                    });
                } catch (final Throwable e) {
                    a.runOnUiThread(new Runnable() {
                        @Override public void run() {
                            try {
                                if (alive(a)) {
                                    a.toast(L.s("تعذّر إنشاء PDF.",
                                            "Could not create the PDF."));
                                }
                            } finally {
                                releaseBusy(busyToken);
                            }
                        }
                    });
                }
            }
        }).start();
    }

    private static void aiAdvice(final MainActivity a) {
        final long busyToken = acquireBusy();
        if (busyToken == 0) {
            a.toast(L.s("عمل آخر جارٍ؛ انتظر نتيجته.",
                    "Other work is running; wait for its result."));
            return;
        }
        // Snapshot taken in the worker: report/patterns aggregates
        // are computed there, never on the UI thread.
        final Ai.Snapshot snap = Ai.snapshot(a.store);
        final long now = System.currentTimeMillis();
        a.toast(L.s("يُطلب الرأي…", "Asking for advice…"));
        new Thread(new Runnable() {
            @Override public void run() {
                Ai.Result r;
                try {
                    Model.Doc snapshot = a.store.snapshotDoc();
                    // The report is the calendar week
                    // (Monday to Sunday); the patterns cover
                    // the last 30 days. The payload labels
                    // each period as what it is.
                    long[] weekBounds = Logic.weekBoundsMs(now,
                            TimeZone.getDefault());
                    Logic.Report week = Logic.report(snapshot,
                            weekBounds[0], weekBounds[1]);
                    Logic.Patterns p = Logic.patterns(snapshot, now,
                            TimeZone.getDefault());
                    String aggregates =
                            Logic.adviceAggregates(week, p);
                    if (!Ai.snapshotMatches(a.store, snap)) {
                        r = new Ai.Result();
                        r.ok = false;
                        r.error = "link changed";
                    } else {
                        r = Ai.patternAdvice(snap, aggregates);
                    }
                } catch (Throwable e) {
                    r = new Ai.Result();
                    r.ok = false;
                    r.error = e.getClass().getSimpleName();
                }
                final Ai.Result result = r;
                try {
                a.runOnUiThread(new Runnable() {
                    @Override public void run() {
                        try {
                            if (!alive(a)) return;
                            TextView body = Ui.body(a, result.ok ? result.text
                                    : L.s("تعذّر الوصول للمزوّد. لم يُطبق شيء.",
                                          "The provider could not be reached. Nothing was applied."));
                            android.widget.ScrollView scroll =
                                    new android.widget.ScrollView(a);
                            scroll.addView(body);
                            Ui.showSecure(new AlertDialog.Builder(a)
                                    .setTitle(L.s("نصيحة استشارية", "Advisory suggestions"))
                                    .setView(scroll)
                                    .setPositiveButton(L.s("فهمت", "Understood"), null)
                                    );
                        } finally {
                            releaseBusy(busyToken);
                        }
                    }
                });
                } catch (Throwable postFailed) {
                    releaseBusy(busyToken);
                }
            }
        }).start();
    }

    // ------------------------------------------------------------ settings
    static void settings(final MainActivity a) {
        final Model.Settings st = a.store.doc.settings;
        LinearLayout lang = Ui.card(a, L.s("اللغة", "Language"));
        final String[] langValues = {"system", "ar", "en"};
        String[] langLabels = {L.s("لغة النظام", "System language"), "العربية", "English"};
        RadioGroup langGroup = new RadioGroup(a);
        for (int i = 0; i < langValues.length; i++) {
            RadioButton r = a.radio(langLabels[i], langValues[i].equals(st.language));
            final String value = langValues[i];
            r.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    boolean changed = !value.equals(st.language);
                    st.language = value;
                    Model.Session liveLang = a.store.doc.liveSession();
                    if (changed && liveLang != null) {
                        Logic.appendEventDedup(a.store.doc, "manual_edit",
                                liveLang.id,
                                "live_attempt=change_language_during_session",
                                System.currentTimeMillis(), 5 * Logic.MIN);
                    }
                    a.saveChecked();
                    a.store.applyLanguage();
                    Notify.ensureChannels(a);
                    a.buildShell();
                    a.refresh();
                }
            });
            langGroup.addView(r);
        }
        lang.addView(langGroup);
        a.content.addView(lang);

        LinearLayout alerts = Ui.card(a, L.s("النداءات", "Alerts"));
        alerts.addView(switchRow(a, L.s("صوت النداء", "Alert sound"), st.alertsSound,
                new Switch.OnCheckedChangeListener() {
                    @Override public void onCheckedChanged(android.widget.CompoundButton b,
                                                         boolean on) {
                        boolean changed = on != st.alertsSound;
                        st.alertsSound = on;
                        Model.Session liveAlert = a.store.doc.liveSession();
                        if (changed && liveAlert != null) {
                            Logic.appendEventDedup(a.store.doc,
                                    "manual_edit", liveAlert.id,
                                    "live_attempt=change_alerts_during_session",
                                    System.currentTimeMillis(),
                                    5 * Logic.MIN);
                        }
                        a.saveChecked();
                    }
                }));
        alerts.addView(switchRow(a, L.s("تصعيد النداء عند التأخر (اهتزاز أقوى)",
                "Escalate late calls (stronger vibration)"), st.alertsEscalate,
                new Switch.OnCheckedChangeListener() {
                    @Override public void onCheckedChanged(android.widget.CompoundButton b,
                                                         boolean on) {
                        boolean changed = on != st.alertsEscalate;
                        st.alertsEscalate = on;
                        Model.Session liveAlert = a.store.doc.liveSession();
                        if (changed && liveAlert != null) {
                            Logic.appendEventDedup(a.store.doc,
                                    "manual_edit", liveAlert.id,
                                    "live_attempt=change_alerts_during_session",
                                    System.currentTimeMillis(),
                                    5 * Logic.MIN);
                        }
                        a.saveChecked();
                    }
                }));
        alerts.addView(switchRow(a, L.s("عدم الإزعاج أثناء الجلسة",
                "Do Not Disturb during sessions"), st.dndDuringSession,
                new Switch.OnCheckedChangeListener() {
                    @Override public void onCheckedChanged(android.widget.CompoundButton b,
                                                         boolean on) {
                        if (a.store.doc.liveSession() != null
                                && on != st.dndDuringSession) {
                            recordLiveAttempt(a, "change_dnd_during_session");
                            b.setChecked(st.dndDuringSession);
                            a.toast(L.s("إعدادات الحظر مقفلة أثناء الجلسة الحية.",
                                    "Blocker settings are locked during a live session."));
                            return;
                        }
                        st.dndDuringSession = on; a.saveChecked();
                    }
                }));
        a.content.addView(alerts);

        permissionsCard(a);
        aiCard(a);
        backupCard(a);
        updateCard(a);

        LinearLayout about = Ui.card(a, L.s("عن المراقب وحدوده الصادقة",
                "About the Proctor and its honest limits"));
        about.addView(Ui.muted(a, L.s(
                "بياناتك مشفرة على جهازك بمفتاح في Android Keystore، وسجل النزاهة مربوط ببصمات SHA-256 متسلسلة تُفحص عند الفتح: "
                        + ("broken".equals(Logic.chainState(
                                    a.store.chainVerifying,
                                    a.store.chainBrokenSeq))
                                ? "السلسلة مكسورة عند الحدث " + a.store.chainBrokenSeq + "."
                                : "verifying".equals(Logic.chainState(
                                    a.store.chainVerifying,
                                    a.store.chainBrokenSeq))
                                ? "فحص السلسلة جارٍ الآن ولم تثبت سلامتها بعد."
                                : "السلسلة سليمة (" + a.store.doc.events.size() + " حدثًا).")
                        + "\n\nالحد الصادق: صاحب جهاز بصلاحيات جذر يستطيع هزيمة أي حاجب. السجل يجعل العبث ظاهرًا، ولا يدّعي جعله مستحيلًا. لا يسجّل المراقب محتوى الشاشة ولا الرسائل ولا الملفات ولا الموقع؛ محاولة التشتت تُسجّل بالوقت واسم التطبيق فقط.",
                "Your data is encrypted on your device with a key in Android Keystore, and the integrity log is chained with SHA-256 hashes verified on open: "
                        + ("broken".equals(Logic.chainState(
                                    a.store.chainVerifying,
                                    a.store.chainBrokenSeq))
                                ? "chain broken at event " + a.store.chainBrokenSeq + "."
                                : "verifying".equals(Logic.chainState(
                                    a.store.chainVerifying,
                                    a.store.chainBrokenSeq))
                                ? "chain verification is still running; intactness is not yet proven."
                                : "chain intact (" + a.store.doc.events.size() + " events).")
                        + (a.store.anchorMismatch
                                ? L.s(" مرساة النزاهة لا تطابق السجل (" + a.store.anchorProblem + ").",
                                        " The integrity anchor does not match the log (" + a.store.anchorProblem + ").")
                                : L.s(" مرساة النزاهة مطابقة.", " The integrity anchor matches."))
                        + "\n\nThe honest limit: a device owner with root can defeat any blocker. The log makes tampering visible; it does not claim to make it impossible. The Proctor never records screen content, messages, files, or location; a distraction attempt is recorded with time and app name only.")));
        Button notices = Ui.smallButton(a, L.s(
                "الترخيص وإشعارات الطرف الثالث",
                "Licence and third-party notices"));
        notices.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showNotices(a); }
        });
        about.addView(notices);
        a.content.addView(about);
    }

    private static void showNotices(final MainActivity a) {
        a.toast(L.s("يُحمّل النص الكامل…", "Loading the full text…"));
        new Thread(new Runnable() {
            @Override public void run() {
                StringBuilder text = new StringBuilder();
                int[] ids = {R.raw.license, R.raw.notice,
                        R.raw.third_party_notices};
                String[] heads = {"LICENSE", "NOTICE", "THIRD-PARTY-NOTICES"};
                for (int i = 0; i < ids.length; i++) {
                    text.append("===== ").append(heads[i]).append(" =====\n\n");
                    try {
                        java.io.InputStream in =
                                a.getResources().openRawResource(ids[i]);
                        try {
                            java.io.ByteArrayOutputStream out =
                                    new java.io.ByteArrayOutputStream();
                            byte[] buf = new byte[8192];
                            int n;
                            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                            text.append(new String(out.toByteArray(),
                                    StandardCharsets.UTF_8));
                        } finally { in.close(); }
                    } catch (Exception e) {
                        text.append("(unavailable)");
                    }
                    text.append("\n\n");
                }
                final String full = text.toString();
                a.runOnUiThread(new Runnable() {
                    @Override public void run() {
                        if (!alive(a)) return;
                        TextView body = Ui.bodyLong(a, full);
                        body.setTextDirection(View.TEXT_DIRECTION_LTR);
                        android.widget.ScrollView scroll =
                                new android.widget.ScrollView(a);
                        scroll.addView(body);
                        Ui.showSecure(new AlertDialog.Builder(a)
                                .setTitle(L.s("الترخيص وإشعارات الطرف الثالث",
                                        "Licence and third-party notices"))
                                .setView(scroll)
                                .setPositiveButton(L.s("إغلاق", "Close"), null));
                    }
                });
            }
        }).start();
    }

    private static View switchRow(MainActivity a, String label, boolean value,
                                  Switch.OnCheckedChangeListener listener) {
        LinearLayout row = Ui.row(a);
        TextView l = Ui.body(a, label);
        l.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(l);
        Switch sw = new Switch(a);
        sw.setChecked(value);
        sw.setOnCheckedChangeListener(listener);
        sw.setContentDescription(label);
        row.addView(sw);
        row.setPadding(0, Ui.dp(a, 4), 0, Ui.dp(a, 4));
        return row;
    }

    private static void permissionsCard(final MainActivity a) {
        LinearLayout c = Ui.card(a, L.s("الصلاحيات", "Permissions"));
        c.addView(permRow(a,
                L.s("خدمة الحظر (إمكانية الوصول)", "Blocking service (accessibility)"),
                Perms.accessibilityOn(a),
                new View.OnClickListener() {
                    @Override public void onClick(View v) { explainAccessibility(a); }
                }));
        c.addView(permRow(a, L.s("عدم الإزعاج (الإعداد ",
                        "Do Not Disturb (setting ")
                + (a.store.doc.settings.dndDuringSession
                        ? L.s("مفعّل", "on") : L.s("مطفأ", "off"))
                + L.s("، الوصول ", ", access ")
                + (Perms.dndAccess(a) ? L.s("ممنوح)", "granted)")
                        : L.s("غير ممنوح)", "not granted)")),
                Perms.dndAccess(a) && a.store.doc.settings.dndDuringSession,
                new View.OnClickListener() {
                    @Override public void onClick(View v) { explainDnd(a); }
                }));
        c.addView(permRow(a, L.s("الإشعارات", "Notifications"),
                Perms.notificationsOn(a),
                new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (Perms.notificationsOn(a)) {
                            explain(a, L.s("الإشعارات", "Notifications"),
                                    L.s("الإشعارات ممنوحة. النداءات تظهر قبل الجلسة وعند التأخر وانتهاء الاستراحة، وخصوصيتها محفوظة على شاشة القفل.",
                                            "Notifications are granted. Calls appear before a session, when late, and at break end, kept private on the lock screen."),
                                    Perms.appSettings(a));
                        } else {
                            a.askNotifications();
                        }
                    }
                }));
        c.addView(permRow(a, L.s("المنبهات الدقيقة", "Exact alarms"),
                Perms.exactAlarms(a),
                new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        explain(a, L.s("المنبهات الدقيقة", "Exact alarms"),
                                L.s("تُستخدم للنداء في موعده بالضبط: قبل الجلسة وعند التأخر وانتهاء الاستراحة. بدونها قد يتأخر النداء دقائق بحسب توفير البطارية.",
                                        "Used to call at the exact minute: before a session, when late, and at break end. Without it calls may slip by minutes under battery saving."),
                                Perms.exactAlarmSettings(a));
                    }
                }));
        c.addView(permRow(a, L.s("استثناء البطارية", "Battery exemption"),
                Perms.batteryUnrestricted(a),
                new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        explain(a, L.s("استثناء البطارية", "Battery exemption"),
                                L.s("بعض الهواتف تقتل التطبيقات في الخلفية فتتأخر النداءات وتنقطع المتابعة. الاستثناء يبقي المراقب حيًا أثناء الجلسة. بدونه قد تظهر فجوات تتبع في المحضر.",
                                        "Some phones kill background apps, delaying calls and breaking tracking. The exemption keeps the Proctor alive during a session. Without it, tracking gaps may appear in the record."),
                                Perms.batterySettings(a));
                    }
                }));
        // stronger lock: the row shows the real admin state, and the
        // stored flag is synced to it.
        boolean admin = Perms.deviceAdminOn(a);
        if (a.store.doc.settings.strongerLock != admin) {
            a.store.doc.settings.strongerLock = admin;
            a.saveChecked();
        }
        c.addView(Ui.divider(a));
        c.addView(Ui.body(a, (admin ? "✓ " : "— ")
                + L.s("القفل الأقوى (مسؤول الجهاز)", "Stronger lock (device admin)")));
        c.addView(Ui.muted(a, L.s(
                "اختياري: يمنع إلغاء تثبيت المراقب حتى توقفه بنفسك من إعدادات النظام خارج الجلسات. لا يمنح المراقب أي سلطة أخرى على جهازك: لا مسح، لا قفل شاشة، لا تتبع.",
                "Optional: prevents uninstalling Djn Proctor until you turn it off yourself in system Settings, outside sessions. It grants the Proctor no other power over your device: no wipe, no screen lock, no tracking.")));
        if (!admin) {
            Button enable = Ui.smallButton(a, L.s("فعّل القفل الأقوى", "Enable stronger lock"));
            enable.setEnabled(!sessionRunning(a));
            enable.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (sessionRunning(a)) {
                        recordLiveAttempt(a, "system_settings_during_session");
                        a.toast(L.s("روابط إعدادات النظام مقفلة أثناء جلسة حية.",
                                "System-settings links are locked during a live session."));
                        return;
                    }
                    a.confirmDialog(L.s("تحذير قبل التفعيل", "Warning before enabling"),
                            L.s("بعد التفعيل لن تستطيع إلغاء تثبيت المراقب حتى توقف مسؤول الجهاز من إعدادات النظام. هذا مقصود: لا خروج سهل وقت الضعف. هل أنت متأكد؟",
                                    "After enabling, you cannot uninstall Djn Proctor until you turn off device admin in system Settings. That is the point: no easy exit in a weak moment. Are you sure?"),
                            new Runnable() {
                                @Override public void run() {
                                    a.startActivity(Perms.deviceAdminSettings(a));
                                }
                            });
                }
            });
            c.addView(enable);
        } else {
            boolean live = listsLocked(a);
            Button disable = Ui.smallButton(a, live
                    ? L.s("إيقاف القفل متاح بعد الجلسة", "Lock removal opens after the session")
                    : L.s("أوقف القفل الأقوى", "Turn off stronger lock"));
            disable.setEnabled(!live);
            disable.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    android.app.admin.DevicePolicyManager dpm =
                            (android.app.admin.DevicePolicyManager)
                                    a.getSystemService(android.content.Context.DEVICE_POLICY_SERVICE);
                    if (dpm != null) {
                        // onDisabled records the event if a session is
                        // live and clears the setting.
                        dpm.removeActiveAdmin(new android.content.ComponentName(
                                a, ProctorAdminReceiver.class));
                    }
                    if (!Perms.deviceAdminOn(a)) {
                        a.store.doc.settings.strongerLock = false;
                        a.saveChecked();
                    }
                    a.refresh();
                }
            });
            c.addView(disable);
        }
        a.content.addView(c);
    }

    private static View permRow(MainActivity a, String label, boolean on,
                                View.OnClickListener explain) {
        LinearLayout row = Ui.row(a);
        TextView l = Ui.body(a, (on ? "✓ " : "✗ ") + label);
        l.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(l);
        Button b = Ui.smallButton(a, on ? L.s("مراجعة", "Review") : L.s("اشرح وفعّل", "Explain and enable"));
        b.setOnClickListener(explain);
        row.addView(b);
        return row;
    }

    static void explain(final MainActivity a, String title, String body,
                        final Intent settingsIntent) {
        Ui.showSecure(new AlertDialog.Builder(a)
                .setTitle(title)
                .setMessage(body)
                .setPositiveButton(L.s("افتح إعدادات النظام", "Open system settings"),
                        new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface d, int w) {
                                if (sessionRunning(a)) {
                                    recordLiveAttempt(a,
                                            "system_settings_during_session");
                                    a.toast(L.s("روابط إعدادات النظام مقفلة أثناء جلسة حية.",
                                            "System-settings links are locked during a live session."));
                                    return;
                                }
                                try { a.startActivity(settingsIntent); }
                                catch (Exception e) {
                                    a.startActivity(Perms.appSettings(a));
                                }
                            }
                        })
                .setNegativeButton(L.s("ليس الآن", "Not now"), null)
                );
    }

    static void explainAccessibility(MainActivity a) {
        explain(a, L.s("خدمة الحظر — إمكانية الوصول", "Blocking service — accessibility"),
                L.s("بهذه الصلاحية يستطيع المراقب استرجاع معلومات النوافذ المرئية أثناء الجلسة، لكن الكود يقرأ فقط حزمة كل نافذة وصنفها ونوعها وحدودها وحالتها (مركّزة/نشطة) ليعرف التطبيق في المقدمة أو الشاشة المقسومة أو صورة داخل صورة، ويميّز الهاتف والمكالمة الواردة ولوحة الصوت وقفل الشاشة عن الإعدادات السريعة وستارة الإشعارات. لا يقرأ نصوص الشاشة ولا أوصاف المحتوى ولا العقد الفرعية ولا الرسائل ولا الملفات ولا الموقع، وحدوده: مساحة ثانية أو ملف عمل أو تطبيق مستنسخ أو شاشة ثانية قد لا تظهر له، وعندها تُعدّ الخدمة عمياء فيُمنع البدء ويُسجّل العمى أثناء الجلسة، ويسجّل محاولة التشتت بالوقت واسم التطبيق فقط. إن رفضتها فلن تبدأ أي جلسة أصلًا: خدمة الحظر شرط بدء، لا خيار جانبي. تفعيلها من إعدادات النظام: إمكانية الوصول ← التطبيقات المثبتة ← المراقب.",
                        "With this permission the Proctor can retrieve visible-window information during a session, but the code reads only each window's package, class, type, bounds and focused/active state to know the app in the foreground, split-screen or picture-in-picture, and to tell the phone, incoming calls, the volume panel and keyguard apart from Quick Settings and the notification shade. It never reads screen text, content descriptions, child nodes, messages, files or location. Its limits: a second space, work profile, cloned app or secondary display may be invisible to it; then the service counts as blind, starting is refused, and blindness during a session is recorded. and records a distraction attempt with time and app name only. If you refuse, no session can start at all: the blocking service is a condition of starting, not a side option. Enable it in system Settings: Accessibility \u2192 Installed apps \u2192 Djn Proctor."),
                Perms.accessibilitySettings());
    }

    static void explainDnd(MainActivity a) {
        explain(a, L.s("عدم الإزعاج", "Do Not Disturb"),
                L.s("بهذه الصلاحية يفعّل المراقب وضع عدم الإزعاج عند بدء الجلسة ويعيد وضعك السابق كما كان عند إغلاقها، فلا تقطع الإشعارات تركيزك. مكالمات الطوارئ والهاتف تمر دائمًا بحسب إعدادات نظامك. إن رفضتها تصل الإشعارات كالمعتاد أثناء الجلسة.",
                        "With this permission the Proctor turns Do Not Disturb on when a session starts and restores your previous filter exactly when it closes, so notifications do not cut your focus. Emergency calls and the phone still pass according to your system settings. If you refuse, notifications arrive as usual during sessions."),
                Perms.dndSettings());
    }

    // ------------------------------------------------------------ AI link
    private static void aiCard(final MainActivity a) {
        LinearLayout c = Ui.card(a, L.s("ربط ذكاء اصطناعي (اختياري)",
                "AI provider link (optional)"));
        String provider = a.store.doc.settings.aiProvider;
        if (provider != null && a.store.hasAiKey()) {
            c.addView(Ui.body(a, L.s("مرتبط: ", "Linked: ") + Ai.providerName(provider)
                    + " · " + (a.store.doc.settings.aiModel == null
                            ? Ai.defaultModel(provider) : a.store.doc.settings.aiModel)));
            if (Ai.OPENAI.equals(provider)
                    && a.store.doc.settings.aiBaseUrl != null) {
                c.addView(Ui.muted(a, L.s("العنوان الأساسي المخصص: ",
                        "Custom base URL: ") + a.store.doc.settings.aiBaseUrl));
            }
            c.addView(Ui.muted(a, L.s(
                    "المفتاح محفوظ ملفوفًا بـ Android Keystore، ولا يظهر في أي تصدير أو نسخة احتياطية أو سجل. الذكاء الاصطناعي لا يوافق على خروج إلا إذا كانت الدرجة المحلية 20 فأكثر، ويستطيع الرفض دائمًا، وعند أي فشل يبقى القرار المحلي.",
                    "The key is stored wrapped by Android Keystore and appears in no export, backup, or log. The AI may approve an exit only when the local score is at least 20, may always reject, and on any failure the local decision stands.")));
            Button unlink = Ui.smallButton(a, L.s("فك الربط وحذف المفتاح", "Unlink and delete the key"));
            unlink.setEnabled(a.store.doc.liveSession() == null);
            unlink.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (a.store.doc.liveSession() != null) {
                        recordLiveAttempt(a, "ai_unlink_during_session");
                        a.toast(L.s("لا فك ربط ولا حذف مفتاح أثناء جلسة حية.",
                                "No unlinking or key deletion during a live session."));
                        return;
                    }
                    // BUSY plus the AI send lock: unlink never
                    // interleaves with a send, and nothing is sent
                    // after unlink completes.
                    final long busyToken = acquireBusy();
                    if (busyToken == 0) {
                        a.toast(L.s("عملية أخرى جارية؛ انتظر ثم أعد المحاولة.",
                                "Another operation is running; wait and retry."));
                        return;
                    }
                    try {
                    synchronized (Ai.SEND_LOCK) {
                    synchronized (Store.docLock()) {
                    // Key deleted first: if that fails nothing else
                    // changes; if the save then fails, the safe
                    // direction (no key) already stands.
                    if (!a.store.deleteAiKey()) {
                        a.toast(L.s("تعذّر حذف ملف المفتاح؛ لم يُفك الربط. أعد المحاولة.",
                                "The key file could not be deleted; nothing was unlinked. Try again."));
                        return;
                    }
                    String oldProvider = a.store.doc.settings.aiProvider;
                    String oldModel = a.store.doc.settings.aiModel;
                    String oldBase = a.store.doc.settings.aiBaseUrl;
                    long oldConsent = a.store.doc.settings.aiConsentAt;
                    String oldConsentProvider =
                            a.store.doc.settings.aiConsentProvider;
                    String oldConsentBase =
                            a.store.doc.settings.aiConsentBaseUrl;
                    String oldConsentModel =
                            a.store.doc.settings.aiConsentModel;
                    String oldConsentDest =
                            a.store.doc.settings.aiConsentDestination;
                    int oldConsentVer =
                            a.store.doc.settings.aiConsentPayloadVersion;
                    a.store.doc.settings.aiProvider = null;
                    a.store.doc.settings.aiModel = null;
                    a.store.doc.settings.aiBaseUrl = null;
                    Logic.clearAiConsent(a.store.doc.settings);
                    Model.Event ev = Logic.appendEvent(a.store.doc,
                            "ai_unlinked", null, "", System.currentTimeMillis());
                    if (!a.saveChecked()) {
                        a.store.doc.settings.aiProvider = oldProvider;
                        a.store.doc.settings.aiModel = oldModel;
                        a.store.doc.settings.aiBaseUrl = oldBase;
                        a.store.doc.settings.aiConsentAt = oldConsent;
                        a.store.doc.settings.aiConsentProvider =
                                oldConsentProvider;
                        a.store.doc.settings.aiConsentBaseUrl =
                                oldConsentBase;
                        a.store.doc.settings.aiConsentModel =
                                oldConsentModel;
                        a.store.doc.settings.aiConsentDestination =
                                oldConsentDest;
                        a.store.doc.settings.aiConsentPayloadVersion =
                                oldConsentVer;
                        Logic.removeEventForRollback(a.store.doc, ev);
                    }
                    }
                    }
                    } finally {
                        releaseBusy(busyToken);
                    }
                    a.refresh();
                }
            });
            c.addView(unlink);
        } else {
            c.addView(Ui.muted(a, L.s(
                    "غير مرتبط. المحرك المحلي الحتمي يعمل وحده كاملًا. الربط بمفتاحك الخاص اختياري تمامًا.",
                    "Not linked. The deterministic local engine works fully on its own. Linking your own key is entirely optional.")));
            Button link = Ui.smallButton(a, L.s("اربط مزوّدًا بمفتاحي", "Link a provider with my key"));
            link.setEnabled(a.store.doc.liveSession() == null);
            link.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (a.store.doc.liveSession() != null) {
                        recordLiveAttempt(a, "ai_link_during_session");
                        a.toast(L.s("لا ربط لمزوّد ذكاء اصطناعي أثناء جلسة حية.",
                                "No AI provider linking during a live session."));
                        return;
                    }
                    aiLinkDialog(a);
                }
            });
            c.addView(link);
            // An orphaned/unbound key file stays deletable even
            // with no provider linked.
            if (Logic.showAiKeyDelete(a.store.hasAiKey(),
                    a.store.aiKeyOrphaned || a.store.aiKeyPresent())) {
                c.addView(Ui.body(a, L.s(
                        "يوجد مفتاح ذكاء اصطناعي يتيم محفوظ على الجهاز بلا ربط صالح.",
                        "An orphaned AI key is stored on this device with no valid link.")));
                Button delOrphan = Ui.smallButton(a, L.s(
                        "حذف المفتاح اليتيم", "Delete the orphaned key"));
                delOrphan.setEnabled(a.store.doc.liveSession() == null);
                delOrphan.setOnClickListener(new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (a.store.doc.liveSession() != null) return;
                        final long busyToken = acquireBusy();
                        if (busyToken == 0) {
                            a.toast(L.s("عملية أخرى جارية؛ انتظر ثم أعد المحاولة.",
                                    "Another operation is running; wait and retry."));
                            return;
                        }
                        try {
                            synchronized (Ai.SEND_LOCK) {
                                if (a.store.deleteAiKey()) {
                                    a.store.aiKeyOrphaned = false;
                                    Logic.clearAiConsent(
                                            a.store.doc.settings);
                                    a.saveChecked();
                                } else {
                                    a.toast(L.s("تعذّر حذف ملف المفتاح؛ أعد المحاولة.",
                                            "The key file could not be deleted; try again."));
                                }
                            }
                        } finally {
                            releaseBusy(busyToken);
                        }
                        a.refresh();
                    }
                });
                c.addView(delOrphan);
            }
        }
        a.content.addView(c);
    }

    private static void aiLinkDialog(final MainActivity a) {
        if (a.store.doc.liveSession() != null) {
            recordLiveAttempt(a, "ai_link_during_session");
            a.toast(L.s("لا ربط لمزوّد ذكاء اصطناعي أثناء جلسة حية.",
                    "No AI provider linking during a live session."));
            return;
        }
        LinearLayout form = Ui.column(a);
        form.setPadding(Ui.dp(a, 20), Ui.dp(a, 8), Ui.dp(a, 20), Ui.dp(a, 8));
        form.addView(Ui.body(a, L.s(
                "ما الذي يُرسل بالضبط؟ عند فحص طلب خروج تختار عرضه على الذكاء الاصطناعي: إجاباتك الخمس وأرقام سياق الجلسة (المدة والمتبقي وسجل سبعة أيام). عند طلب نصيحة جدولة: مجاميع فقط (تقرير الأسبوع التقويمي الاثنين إلى الأحد: مخطط/مكتمل/منقطع/فائت، دقائق تركيز، محاولات تشتت، متوسطا التركيز والنزاهة؛ وأنماط آخر ثلاثين يومًا: عدد محاولات أكثر تطبيق، ساعة أكثر الإخفاقات وعددها، أكثر فئات طلب الخروج وعددها، متوسطا تأخر الاستراحة) بلا أهداف ولا نصوص أسباب ولا أسماء تطبيقات. لا يُرسل شيء قبل موافقتك هنا، ولا يُرسل شيء تلقائيًا أبدًا. الاتصال HTTPS فقط، والمفتاح يُحفظ ملفوفًا بـ Android Keystore ولا يدخل أي تصدير أو نسخة احتياطية. فك الربط يحذف المفتاح.",
                "Exactly what is sent? When you choose to put an exit request to the AI: your five answers and session context numbers (length, remaining, seven-day record). When you ask for schedule advice: aggregates only (calendar-week report, Monday to Sunday: planned/completed/broken/missed, focus minutes, distraction attempts, average focus and integrity; last-30-days patterns: most-attempted-app count, worst failure hour and its count, top exit category and its count, break-late averages), with no goals, no reason texts and no app names. Nothing is sent before your consent here, and nothing is ever sent automatically. HTTPS only; the key is stored wrapped by Android Keystore and enters no export or backup. Unlinking deletes the key.")));
        final String[] providers = {Ai.OPENAI, Ai.ANTHROPIC, Ai.GEMINI};
        List<String> labels = new ArrayList<String>();
        for (String p : providers) labels.add(Ai.providerName(p));
        final Spinner providerSpin = a.spinner(labels,
                L.s("اختيار مزوّد الذكاء الاصطناعي", "Choose the AI provider"));
        providerSpin.setTag("draft:ai:new:provider");
        a.registerSpinnerValues(providerSpin, java.util.Arrays.asList(providers));
        form.addView(Ui.muted(a, L.s("المزوّد", "Provider")));
        form.addView(providerSpin);
        final EditText model = Ui.input(a, L.s("النموذج (فارغ = الافتراضي)",
                "Model (empty = default)"), "", false);
        Ui.limit(model, 200);
        model.setTag("draft:ai:new:model");
        form.addView(model);
        final EditText base = Ui.input(a, L.s(
                "عنوان الأساس للمتوافق مع OpenAI (فارغ = الرسمي، https فقط)",
                "Base URL for OpenAI-compatible (empty = official, https only)"), "", false);
        Ui.limit(base, 2000);
        base.setTag("draft:ai:new:base");
        form.addView(base);
        final EditText key = Ui.input(a, L.s("مفتاح API الخاص بك", "Your API key"), "", false);
        Ui.limit(key, 512);
        key.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        form.addView(key);
        final TextView destination = Ui.muted(a, "");
        form.addView(destination);
        final CheckBox consent = a.check(L.s(
                "أوافق على إرسال ما وُصف أعلاه إلى العنوان المذكور أعلاه عند طلبي فقط.",
                "I consent to sending what is described above to the address named above, only when I ask."));
        form.addView(consent);
        final Runnable updateDestination = new Runnable() {
            @Override public void run() {
                // Any change to provider, model or base URL voids the
                // ticked consent: it was given for the exact final
                // URL shown before the change, not the new one.
                consent.setChecked(false);
                String provider = a.selectedSpinnerValue(providerSpin);
                if (provider == null) provider = providers[0];
                String custom = Logic.trimText(base.getText().toString());
                base.setEnabled(Ai.OPENAI.equals(provider));
                String m = Logic.trimText(model.getText().toString());
                if (m.isEmpty()) m = Ai.defaultModel(provider);
                String dest = Ai.destinationUrl(provider,
                        Ai.OPENAI.equals(provider) && !custom.isEmpty()
                                ? custom : null, m);
                destination.setText(dest.isEmpty()
                        ? L.s("العنوان الحالي غير صالح؛ لن يُربط شيء حتى يصح.",
                                "The current address is invalid; nothing will link until it is valid.")
                        : L.s("الرابط النهائي بالضبط: ",
                                "Exact final URL: ") + dest);
            }
        };
        providerSpin.setOnItemSelectedListener(
                new android.widget.AdapterView.OnItemSelectedListener() {
                    @Override public void onItemSelected(
                            android.widget.AdapterView<?> parent, View view,
                            int pos, long id) { updateDestination.run(); }
                    @Override public void onNothingSelected(
                            android.widget.AdapterView<?> parent) { }
                });
        model.addTextChangedListener(new android.text.TextWatcher() {
            @Override public void beforeTextChanged(CharSequence cs, int st, int c, int af) { }
            @Override public void onTextChanged(CharSequence cs, int st, int b, int c) {
                updateDestination.run();
            }
            @Override public void afterTextChanged(android.text.Editable e) { }
        });
        base.addTextChangedListener(new android.text.TextWatcher() {
            @Override public void beforeTextChanged(CharSequence cs, int st, int c, int af) { }
            @Override public void onTextChanged(CharSequence cs, int st, int b, int c) {
                updateDestination.run();
            }
            @Override public void afterTextChanged(android.text.Editable e) { }
        });
        updateDestination.run();
        a.bindDialogDrafts(form);
        AlertDialog dialog = Ui.showSecureForm(new AlertDialog.Builder(a)
                .setTitle(L.s("ربط مزوّد ذكاء اصطناعي", "Link an AI provider"))
                .setView(a.scrollWrap(form))
                .setPositiveButton(L.s("اربط", "Link"), null)
                    .setNegativeButton(L.s("إلغاء", "Cancel"), null), form, new Ui.FormAction() {
                        @Override public boolean onPositive(AlertDialog dialog) {
                        if (a.store.doc.liveSession() != null) {
                            recordLiveAttempt(a, "ai_link_during_session");
                            a.toast(L.s("لا ربط أثناء جلسة حية.",
                                    "No linking during a live session."));
                            return false;
                        }
                        if (!consent.isChecked()) {
                            a.toast(L.s("الموافقة الصريحة مطلوبة قبل الربط.",
                                    "Explicit consent is required before linking."));
                            return false;
                        }
                        String k = Logic.trimText(key.getText().toString());
                        if (!Logic.isValidAiKey(k)) {
                            a.toast(L.s("المفتاح مطلوب، بلا مسافات أو أسطر، وبطول معقول.",
                                    "A key is required, with no spaces or line breaks, of sane length."));
                            return false;
                        }
                        String modelText = Logic.trimText(model.getText().toString());
                        if (!modelText.isEmpty()
                                && !Logic.isValidAiModel(modelText)) {
                            a.toast(L.s("اسم النموذج غير صالح: بلا مسافات أو أسطر، حتى 200 حرف.",
                                    "The model name is invalid: no spaces or line breaks, at most 200 characters."));
                            return false;
                        }
                        String baseText = Logic.trimText(base.getText().toString());
                        String provider = a.selectedSpinnerValue(providerSpin);
                if (provider == null) provider = providers[0];
                        if (!Ai.OPENAI.equals(provider) && !baseText.isEmpty()) {
                            a.toast(L.s("العنوان الأساسي المخصص للمتوافق مع OpenAI فقط.",
                                    "A custom base URL applies to OpenAI-compatible only."));
                            return false;
                        }
                        // The destination label already showed the
                        // canonical form; save exactly that form, no
                        // silent normalisation after consent.
                        String baseUrl = baseText.isEmpty() ? ""
                                : Logic.canonicalAiBaseUrl(baseText);
                        if (baseUrl == null) {
                            a.toast(L.s("العنوان الأساسي يجب أن يكون رابط HTTPS صالحًا بمضيف عام ومنفذ صالح ومسار مطبّع، بلا بيانات اعتماد أو استعلام.",
                                    "The base URL must be a valid HTTPS URL with a public host, valid port and normalised path, with no credentials or query."));
                            return false;
                        }
                        String effModel = modelText.isEmpty()
                                ? Ai.defaultModel(provider) : modelText;
                        String boundBase = Ai.OPENAI.equals(provider)
                                && !baseUrl.isEmpty() ? baseUrl : null;
                        final long busyToken = acquireBusy();
                        if (busyToken == 0) {
                            a.toast(L.s("عملية أخرى جارية؛ انتظر ثم أعد المحاولة.",
                                    "Another operation is running; wait and retry."));
                            return false;
                        }
                        boolean linked = false;
                        try {
                        synchronized (Ai.SEND_LOCK) {
                        synchronized (Store.docLock()) {
                        if (a.store.doc.liveSession() != null) {
                            a.toast(L.s("لا ربط أثناء جلسة حية.",
                                    "No linking during a live session."));
                            return false;
                        }
                        if (!a.store.setAiKey(k, provider, boundBase,
                                effModel)) {
                            a.toast(L.s("تعذّر حفظ المفتاح بأمان. لم يُربط شيء.",
                                    "Could not store the key safely. Nothing was linked."));
                            return false;
                        }
                        String oldProvider = a.store.doc.settings.aiProvider;
                        String oldModel = a.store.doc.settings.aiModel;
                        String oldBase = a.store.doc.settings.aiBaseUrl;
                        long oldConsent = a.store.doc.settings.aiConsentAt;
                        String oldConsentProvider =
                                a.store.doc.settings.aiConsentProvider;
                        String oldConsentBase =
                                a.store.doc.settings.aiConsentBaseUrl;
                        String oldConsentModel =
                                a.store.doc.settings.aiConsentModel;
                        String oldConsentDest =
                                a.store.doc.settings.aiConsentDestination;
                        int oldConsentVer =
                                a.store.doc.settings.aiConsentPayloadVersion;
                        a.store.doc.settings.aiProvider = provider;
                        String m = Logic.trimText(model.getText().toString());
                        a.store.doc.settings.aiModel = m.isEmpty() ? null : m;
                        a.store.doc.settings.aiBaseUrl =
                                Ai.OPENAI.equals(provider) && !baseUrl.isEmpty()
                                        ? baseUrl : null;
                        a.store.doc.settings.aiConsentAt = System.currentTimeMillis();
                        a.store.doc.settings.aiConsentProvider = provider;
                        a.store.doc.settings.aiConsentBaseUrl =
                                a.store.doc.settings.aiBaseUrl;
                        a.store.doc.settings.aiConsentModel =
                                m.isEmpty() ? Ai.defaultModel(provider) : m;
                        a.store.doc.settings.aiConsentDestination =
                                Ai.rawDestinationUrl(provider,
                                        a.store.doc.settings.aiBaseUrl,
                                        a.store.doc.settings.aiConsentModel);
                        a.store.doc.settings.aiConsentPayloadVersion =
                                Logic.AI_PAYLOAD_VERSION;
                        Model.Event ev = Logic.appendEvent(a.store.doc,
                                "ai_linked", null, "provider=" + provider,
                                System.currentTimeMillis());
                        key.setText("");
                        linked = a.saveCheckedNoRollback();
                        if (!linked) {
                            // Full rollback: no stored key, no settings,
                            // no event behind an unrecorded link.
                            if (!a.store.deleteAiKey()) {
                                a.toast(L.s("تعذّر الحفظ وتعذّر حذف المفتاح؛ فك الربط يدويًا.",
                                        "Save failed and the key could not be deleted; unlink manually."));
                            }
                            a.store.doc.settings.aiProvider = oldProvider;
                            a.store.doc.settings.aiModel = oldModel;
                            a.store.doc.settings.aiBaseUrl = oldBase;
                            a.store.doc.settings.aiConsentAt = oldConsent;
                            a.store.doc.settings.aiConsentProvider =
                                    oldConsentProvider;
                            a.store.doc.settings.aiConsentBaseUrl =
                                    oldConsentBase;
                            a.store.doc.settings.aiConsentModel =
                                    oldConsentModel;
                            a.store.doc.settings.aiConsentDestination =
                                    oldConsentDest;
                            a.store.doc.settings.aiConsentPayloadVersion =
                                    oldConsentVer;
                            Logic.removeEventForRollback(a.store.doc, ev);
                        }
                        }
                        }
                        } finally {
                            releaseBusy(busyToken);
                        }
                        if (!linked) return false;
                        a.clearDraftPrefix("draft:ai:new:");
                        a.refresh();
                        return true;
                        }
                    });

    }

    // ------------------------------------------------------------ backup
    private static void backupCard(final MainActivity a) {
        LinearLayout c = Ui.card(a, L.s("النسخة الاحتياطية المشفرة", "Encrypted backup"));
        c.addView(Ui.muted(a, L.s(
                "ملف ‎.djnproctor‎ مشفر بكلمة سر تختارها (PBKDF2 بستمائة ألف دورة + AES-256-GCM). مفاتيح الذكاء الاصطناعي لا تدخل النسخة أبدًا. الاستيراد يتحقق من سلامة الملف قبل لمس بياناتك الحالية.",
                "A .djnproctor file encrypted with a passphrase you choose (PBKDF2, 600,000 iterations + AES-256-GCM). AI keys never enter the backup. Import verifies the file before touching your current data.")));
        Button export = Ui.smallButton(a, L.s("تصدير نسخة مشفرة", "Export encrypted backup"));
        export.setEnabled(a.store.doc.liveSession() == null);
        export.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (a.store.doc.liveSession() != null) {
                    recordLiveAttempt(a, "backup_export_during_session");
                    a.toast(L.s("لا تصدير نسخة أثناء جلسة حية.",
                            "No backup export during a live session."));
                    return;
                }
                backupExportDialog(a);
            }
        });
        c.addView(export);
        Button imp = Ui.smallButton(a, L.s("استيراد نسخة", "Import a backup"));
        imp.setEnabled(a.store.doc.liveSession() == null || a.store.readOnlyCorrupt);
        imp.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { startImport(a); }
        });
        c.addView(imp);
        a.content.addView(c);
    }

    static void startImport(MainActivity a) {
        if (a.pendingExportBlocksImport()) {
            a.toast(L.s("تصدير معلّق جارٍ؛ لا استيراد حتى ينتهي.",
                    "An export is pending; no import until it finishes."));
            return;
        }
        if (a.store.doc.liveSession() != null && !a.store.readOnlyCorrupt) {
            recordLiveAttempt(a, "import_during_session");
            a.toast(L.s("لا استيراد أثناء جلسة حية.",
                    "No import during a live session."));
            return;
        }
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        a.startActivityForResult(i, MainActivity.REQ_OPEN);
    }

    /** In-memory tag binding a warning acknowledgement to this
     *  exact passphrase; editing it re-warns. Never persisted. */
    private static String passphraseTag(String p) {
        try {
            byte[] h = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(p.getBytes("UTF-8"));
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < 8; i++) b.append(String.format(
                    java.util.Locale.ROOT, "%02x", h[i]));
            return b.toString();
        } catch (Exception e) {
            return String.valueOf(p.hashCode());
        }
    }
    /** Exact warning naming only the issues actually present. */
    private static String passphraseWarningText(String codes) {
        java.util.List<String> ar = new java.util.ArrayList<String>();
        java.util.List<String> en = new java.util.ArrayList<String>();
        if (codes.contains("edge_space")) {
            ar.add("مسافة في البداية أو النهاية");
            en.add("a space at the start or end");
        }
        if (codes.contains(",space") || codes.startsWith("space")) {
            ar.add("مسافة غير عادية (غير ASCII)");
            en.add("a non-ASCII space");
        }
        if (codes.contains("bidi")) {
            ar.add("محارف اتجاه خفية");
            en.add("hidden direction controls");
        }
        if (codes.contains("nul")) {
            ar.add("محرف صفري");
            en.add("a NUL character");
        }
        if (codes.contains("control")) {
            ar.add("محارف تحكم");
            en.add("control characters");
        }
        if (codes.contains("nfc")) {
            ar.add("صيغة Unicode تتغير بالتطبيع NFC");
            en.add("a Unicode form that changes under NFC normalisation");
        }
        if (codes.contains("lone_surrogate")) {
            ar.add("محرف Unicode غير مكتمل");
            en.add("an unpaired Unicode surrogate");
        }
        if (codes.contains("invisible")) {
            ar.add("محارف خفية");
            en.add("invisible format characters");
        }
        if (codes.contains("noncharacter")) {
            ar.add("محرف Unicode غير صالح (noncharacter)");
            en.add("a Unicode noncharacter");
        }
        if (codes.contains("combining_start")) {
            ar.add("علامة تركيبية في البداية");
            en.add("a combining mark at the start");
        }
        StringBuilder a = new StringBuilder();
        StringBuilder e = new StringBuilder();
        for (int i = 0; i < ar.size(); i++) {
            if (i > 0) { a.append("، "); e.append(", "); }
            a.append(ar.get(i)); e.append(en.get(i));
        }
        return L.s("تحتوي كلمة السر على: " + a
                        + ". قد يصعب كتابتها لاحقًا بالضبط، ولن تُغيّر تلقائيًا. تابع كما هي أو ارجع للتعديل.",
                "The passphrase contains: " + e
                        + ". Typing it exactly later may be hard; it will not be changed automatically. Continue as-is or go back and edit.");
    }
    private static void backupExportDialog(final MainActivity a) {
        if (a.store.doc.liveSession() != null) {
            recordLiveAttempt(a, "backup_export_during_session");
            a.toast(L.s("لا تصدير نسخة أثناء جلسة حية.",
                    "No backup export during a live session."));
            return;
        }
        LinearLayout form = Ui.column(a);
        form.setPadding(Ui.dp(a, 20), Ui.dp(a, 8), Ui.dp(a, 20), Ui.dp(a, 8));
        final EditText pass = Ui.input(a, L.s("كلمة سر النسخة (12 حرفًا على الأقل)",
                "Backup passphrase (at least 12 characters)"), "", false);
        pass.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        final EditText pass2 = Ui.input(a, L.s("أعد كلمة السر", "Repeat the passphrase"), "", false);
        pass2.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        form.addView(pass);
        form.addView(pass2);
        form.addView(Ui.muted(a, L.s(
                "إن نسيتها فلا سبيل لفتح النسخة؛ لا خادم ولا استرجاع.",
                "If you forget it the backup cannot be opened; there is no server and no recovery.")));
        AlertDialog dialog = Ui.showSecureForm(new AlertDialog.Builder(a)
                .setTitle(L.s("تصدير نسخة مشفرة", "Export encrypted backup"))
                .setView(form)
                .setPositiveButton(L.s("شفّر وصدّر", "Encrypt and export"), null)
                .setNegativeButton(L.s("إلغاء", "Cancel"), null),
                new Ui.FormAction() {
                    @Override public boolean onPositive(AlertDialog dialog) {
                                String p1 = pass.getText().toString();
                                String p2 = pass2.getText().toString();
                                if (nfcLength(p1) < 12
                                        || nfcLength(p1) > Logic.MAX_PASSPHRASE_CHARS) {
                                    a.toast(L.s("كلمة السر بين 12 و256 حرفًا.",
                                            "Passphrase must be 12..256 characters."));
                                    return false;
                                }
                                if (a.store.doc.liveSession() != null) {
                                    a.toast(L.s("لا تصدير أثناء جلسة حية.",
                                            "No export during a live session."));
                                    return false;
                                }
                                if (!p1.equals(p2)) {
                                    a.toast(L.s("كلمتا السر لا تتطابقان.",
                                            "The passphrases do not match."));
                                    return false;
                                }
                                String passWarn = Logic.passphraseWarnings(p1);
                                String warnTag = passWarn + "|"
                                        + passphraseTag(p1);
                                if (!passWarn.isEmpty()
                                        && !warnTag.equals(
                                                pass.getTag())) {
                                    pass.setTag(warnTag);
                                    final String warnText =
                                            passphraseWarningText(passWarn);
                                    Ui.showSecure(new AlertDialog.Builder(a)
                                            .setTitle(L.s("تنبيه كلمة السر",
                                                    "Passphrase warning"))
                                            .setMessage(warnText)
                                            .setPositiveButton(L.s("تابع كما هي", "Continue as-is"),
                                                    new DialogInterface.OnClickListener() {
                                                        @Override public void onClick(DialogInterface d2, int w2) {
                                                            // Continue runs the
                                                            // export directly;
                                                            // the form closes
                                                            // only on success.
                                                            if (startBackupExport(a, pass, pass2,
                                                                    pass.getText().toString())) {
                                                                dialog.dismiss();
                                                            }
                                                        }
                                                    })
                                            .setNegativeButton(L.s("رجوع للتعديل", "Back to edit"), null)
                                            );
                                    return false;
                                }
                                return startBackupExport(a, pass, pass2, p1);
                    }
                });
    }

/** Starts the encrypted export; false keeps the form open. */
    private static boolean startBackupExport(final MainActivity a,
            final EditText pass, final EditText pass2,
            String p1) {
final long busyToken = acquireBusy("export");
if (busyToken == 0) {
    a.toast(L.s("عمل آخر جارٍ؛ انتظر نتيجته.",
            "Other work is running; wait for its result."));
    return false;
}
final char[] chars = p1.toCharArray();
pass.setText("");
pass2.setText("");
a.toast(L.s("يُشفّر…", "Encrypting…"));
new Thread(new Runnable() {
    @Override public void run() {
        try {
            Model.Doc[] holder = new Model.Doc[] {
                    a.store.snapshotDoc() };
            final byte[] bytes = Logic.backupExportDocOwned(
                    holder, chars, new SecureRandom());
            // Pending file written here,
            // off the UI thread; BUSY is
            // held until the picker is
            // actually launched.
            final long generation =
                    a.setPendingExport(bytes, "backup", busyToken);
            if (generation < 0) throw new IllegalStateException("export already pending");
            a.runOnUiThread(new Runnable() {
                @Override public void run() {
                    try {
                        if (!alive(a)
                                || a.store.doc.liveSession() != null) {
                            a.clearPendingExport(generation);
                            releaseBusy(busyToken);
                            if (alive(a)) {
                                a.toast(L.s("بدأت جلسة حية؛ لم يُفتح منتقي المستندات ولم يُصدّر شيء.",
                                        "A live session started; the document picker was not opened and nothing was exported."));
                            }
                            return;
                        }
                        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                        i.addCategory(Intent.CATEGORY_OPENABLE);
                        i.setType("application/octet-stream");
                        i.putExtra(Intent.EXTRA_TITLE,
                                "djn-proctor-backup.djnproctor");
                        a.notePickerOpen(generation);
                        a.startActivityForResult(i,
                                MainActivity.REQ_CREATE);
                        // BUSY held until
                        // the write ends.
                    } catch (Exception e) {
                        a.clearPendingExport(generation);
                        releaseBusy(busyToken);
                    }
                }
            });
        } catch (final Logic.BackupSchemaException e) {
            a.runOnUiThread(new Runnable() {
                @Override public void run() {
                    try {
                        if (!alive(a)) return;
                        a.toast(L.s("رفض التصدير: البيانات لا تطابق مخطط النسخة الموحد ("
                                        + Logic.truncateForMessage(e.getMessage(), 160) + "). لم يُكتب ملف.",
                                "Export refused: the data does not match the unified backup schema ("
                                        + Logic.truncateForMessage(e.getMessage(), 160) + "). No file was written."));
                    } finally {
                        releaseBusy(busyToken);
                    }
                }
            });
        } catch (Throwable e) {
            a.runOnUiThread(new Runnable() {
                @Override public void run() {
                    try {
                        if (alive(a)) a.toast(L.s("تعذّر التشفير.",
                                "Encryption failed."));
                    } finally {
                        releaseBusy(busyToken);
                    }
                }
            });
        } finally {
            java.util.Arrays.fill(chars, '\0');
        }
    }
}).start();
return true;
    }

    static void importBackup(final MainActivity a, final Uri uri) {
        LinearLayout form = Ui.column(a);
        form.setPadding(Ui.dp(a, 20), Ui.dp(a, 8), Ui.dp(a, 20), Ui.dp(a, 8));
        form.addView(Ui.muted(a, L.s(
                "سيُتحقق من النسخة وكلمة سرها أولًا. إن صحّت، تحل محل بياناتك الحالية كلها (وتبقى نسخة محلية من الحالية احتياطًا).",
                "The backup and its passphrase are verified first. If they check out, it replaces all your current data (a local copy of the current data is kept as fallback).")));
        final EditText pass = Ui.input(a, L.s("كلمة سر النسخة", "Backup passphrase"), "", false);
        pass.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        form.addView(pass);
        AlertDialog dialog = Ui.showSecureForm(new AlertDialog.Builder(a)
                .setTitle(L.s("استيراد نسخة", "Import a backup"))
                .setView(form)
                .setPositiveButton(L.s("تحقق واستورد", "Verify and import"),
                        null)
                            .setNegativeButton(L.s("إلغاء", "Cancel"), null), new Ui.FormAction() {
                                @Override public void onCancel(AlertDialog dialog) {
                                MainActivity.releaseUriGrant(a, uri);
                            }
                                @Override public boolean onPositive(AlertDialog dialog) {
                                if (a.store.doc.liveSession() != null
                                        && !a.store.readOnlyCorrupt) {
                                    recordLiveAttempt(a, "import_during_session");
                                    a.toast(L.s("لا استيراد أثناء جلسة حية.",
                                            "No import during a live session."));
                                    return false;
                                }
                                // Legacy opening: short in runes
                                // but at least 12 UTF-16 units
                                // after NFC still opens; the raw
                                // field length never decides.
                                boolean passLenOk =
                                        Logic.passphraseImportLengthOk(
                                                pass.getText().toString()
                                                        .toCharArray());
                                if (!passLenOk) {
                                    a.toast(L.s("كلمة سر النسخة بين 12 و256 حرفًا.",
                                            "The backup passphrase is 12..256 characters."));
                                    return false;
                                }
                                final long busyToken = acquireBusy("import_verify");
                                if (busyToken == 0) {
                                    a.toast(L.s("عمل آخر جارٍ؛ انتظر نتيجته.",
                                            "Other work is running; wait for its result."));
                                    return false;
                                }
                                final char[] chars = pass.getText().toString().toCharArray();
                                pass.setText("");
                                a.toast(L.s("يُتحقق…", "Verifying…"));
                                new Thread(new Runnable() {
                                    @Override public void run() {
                                        String error = null;
                                        Model.Doc imported = null;
                                        try {
                                            byte[] file;
                                            try {
                                                file = a.readUri(uri,
                                                        Logic.MAX_BACKUP_BYTES);
                                            } finally {
                                                MainActivity.releaseUriGrant(
                                                        a, uri);
                                            }
                                            imported = Logic.backupImportDoc(file, chars);
                                        } catch (Model.UnsupportedVersionException e) {
                                            error = L.s(
                                                    "هذه النسخة من إصدار أحدث غير مدعوم هنا (" + Logic.truncateForMessage(e.getMessage(), 120) + "). حدّث التطبيق أولًا؛ بياناتك الحالية لم تُلمس.",
                                                    "This backup is from a newer, unsupported version (" + Logic.truncateForMessage(e.getMessage(), 120) + "). Update the app first; your current data was not touched.");
                                        } catch (OutOfMemoryError e) {
                                            error = L.s(
                                                    "رفض الاستيراد: الملف أكبر مما تتحمله ذاكرة الجهاز الآن. أغلق التطبيقات الأخرى وحرّر ذاكرة ثم حاول مجددًا؛ هذه ليست مشكلة كلمة سر ولا عبث بالملف، وبياناتك الحالية لم تُلمس.",
                                                    "Import refused: the file is larger than the device memory available right now. Close other apps, free memory and try again; this is not a passphrase or tampering problem, and your current data was not touched.");
                                        } catch (Logic.BackupSchemaException e) {
                                            error = L.s(
                                                    "رفض الاستيراد: الملف لا يطابق مخطط النسخة الموحد ("
                                                            + Logic.truncateForMessage(e.getMessage(), 160) + "). بياناتك الحالية لم تُلمس.",
                                                    "Import refused: the file does not match the unified backup schema ("
                                                            + Logic.truncateForMessage(e.getMessage(), 160) + "). Your current data was not touched.");
                                        } catch (Throwable e) {
                                            error = L.s(
                                                    "رفض الاستيراد: كلمة سر خاطئة أو ملف معبث به. بياناتك الحالية لم تُلمس.",
                                                    "Import refused: wrong passphrase or tampered file. Your current data was not touched.");
                                        } finally {
                                            java.util.Arrays.fill(chars, '\0');
                                            // BUSY stays held until the
                                            // import is applied on the UI
                                            // thread (or refused there):
                                            // releasing it here would let
                                            // other work stack over the
                                            // apply step.
                                        }
                                        final String err = error;
                                        final Model.Doc doc = imported;
                                        // Apply (replaceDoc included)
                                        // on this background thread;
                                        // only toast/navigation go
                                        // to the UI thread.
                                        try {
                                                if (err != null) {
                                                    a.runOnUiThread(new Runnable() {
                                                        @Override public void run() {
                                                            if (alive(a)) a.toast(err);
                                                        }
                                                    });
                                                    return;
                                                }
                                                // Live/pending/ids,
                                                // replace and
                                                // scheduleAll under
                                                // the document lock:
                                                // no modifier can slip
                                                // between the checks
                                                // and the swap.
                                                setBusyKind(busyToken, "import_apply");
                                                synchronized (Ai.SEND_LOCK) {
                                                synchronized (Store.docLock()) {
                                                if (a.pendingExportBlocksImport()) {
                                                    a.runOnUiThread(new Runnable() {
                                                        @Override public void run() {
                                                            if (alive(a)) a.toast(L.s("تصدير معلّق جارٍ؛ لم يُستورد شيء.",
                                                                    "An export is pending; nothing was imported."));
                                                        }
                                                    });
                                                    return;
                                                }
                                                    // Live state re-checked at
                                                    // the moment of applying,
                                                    // not only at dialog open.
                                                    if (a.store.doc.liveSession() != null
                                                            && !a.store.readOnlyCorrupt) {
                                                        a.runOnUiThread(new Runnable() {
                                                            @Override public void run() {
                                                                if (alive(a)) a.toast(L.s("بدأت جلسة حية أثناء التحقق؛ لم يُستورد شيء.",
                                                                        "A live session started during verification; nothing was imported."));
                                                            }
                                                        });
                                                        return;
                                                    }
                                                    // AI keys never travel in backups; an
                                                    // imported doc must not resurrect a link.
                                                    doc.settings.aiProvider = null;
                                                    doc.settings.aiModel = null;
                                                    doc.settings.aiBaseUrl = null;
                                                    Logic.clearAiConsent(doc.settings);
                                                    doc.settings.strongerLock = false;
                                                    // Device state survives import:
                                                    // a pending DND restore and
                                                    // the accessibility evidence
                                                    // belong to this device.
                                                    doc.pendingDndRestoreFilter =
                                                            a.store.doc.pendingDndRestoreFilter;
                                                    doc.pendingDndAppliedFilter =
                                                            a.store.doc.pendingDndAppliedFilter;
                                                    doc.pendingDndRestoreAt =
                                                            a.store.doc.pendingDndRestoreAt;
                                                    doc.accessibilityWasOn =
                                                            Perms.accessibilityOn(a);
                                                    // At the event cap the
                                                    // import still lands (the
                                                    // cap is never crossed);
                                                    // only the data_imported
                                                    // line is lost, and the
                                                    // result message says so.
                                                    Model.Event importedEvent =
                                                            Logic.appendEvent(doc,
                                                                    "data_imported", null,
                                                                    "", Logic.dataImportedAt(doc,
                                                                            System.currentTimeMillis()));
                                                    java.util.Set<String> newIds =
                                                            new java.util.HashSet<String>();
                                                    for (Model.Session x : doc.sessions) {
                                                        newIds.add(x.id);
                                                    }
                                                    java.util.List<String> oldIds =
                                                            new ArrayList<String>();
                                                    for (Model.Session old
                                                            : a.store.doc.sessions) {
                                                        oldIds.add(old.id);
                                                    }
                                                    // replaceDoc deletes the AI
                                                    // key only after the import
                                                    // save has succeeded.
                                                    int replaced = a.store.replaceDoc(doc, true);
                                                    boolean generatedUnsaved = false;
                                                    boolean generationClockOutOfRange = false;
                                                    if (replaced != 0) {
                                                        for (String oldId : oldIds) {
                                                            if (!newIds.contains(oldId)) {
                                                                Engine.cancelAlarms(a, oldId);
                                                            }
                                                        }
                                                        // Imported rules mint
                                                        // their coming sessions
                                                        // now, under the same
                                                        // lock, so no upcoming
                                                        // session or alarm waits
                                                        // for a later tick whose
                                                        // day/fingerprint cache
                                                        // may already match.
                                                        try {
                                                            int generated = Logic.generateScheduled(
                                                                    a.store.doc,
                                                                    System.currentTimeMillis(),
                                                                    TimeZone.getDefault());
                                                            if (generated > 0
                                                                    && !a.store.save()) {
                                                                generatedUnsaved = true;
                                                            }
                                                        } catch (IllegalArgumentException clockOutOfRange) {
                                                            generationClockOutOfRange = true;
                                                        } catch (Throwable generationFailed) {
                                                            generatedUnsaved = true;
                                                        }
                                                        Engine.scheduleAll(a, a.store);
                                                        ProctorWidget.updateAll(a);
                                                        String msg = replaced == 2
                                                                ? L.s("استُوردت النسخة، لكن تعذّر حذف مفتاح الذكاء الاصطناعي القديم. لا ربط قائمًا؛ أعد حذف المفتاح بفك الربط من الإعدادات.",
                                                                        "Backup imported, but the old AI key could not be deleted. No link is active; delete the key by unlinking in Settings.")
                                                                : L.s("استُوردت النسخة. أعد ربط الذكاء الاصطناعي إن أردت؛ مفاتيحه لا تسافر في النسخ.",
                                                                        "Backup imported. Re-link AI if you wish; its keys do not travel in backups.");
                                                        if (generationClockOutOfRange) {
                                                            msg += L.s(" ساعة الجهاز خارج النطاق المدعوم؛ لم تُولّد جلسات مجدولة.",
                                                                    " The device clock is outside the supported range; no scheduled sessions were generated.");
                                                        }
                                                        if (generatedUnsaved) {
                                                            msg += L.s(" جلسات القواعد القادمة وُلّدت وجُدولت، لكن حفظها على الجهاز تعذّر الآن؛ ستبقى في الذاكرة وتُحفظ عند أول حفظ ناجح.",
                                                                    " Upcoming rule sessions were generated and scheduled, but saving them to the device failed for now; they stay in memory and persist at the first successful save.");
                                                        }
                                                        if (importedEvent == null) {
                                                            msg += L.s(" سجل الأحداث عند حدّه، فلم يُسجّل سطر الاستيراد.",
                                                                    " The event log is at its limit, so the import line was not recorded.");
                                                        }
                                                        final String doneMsg = msg;
                                                        a.runOnUiThread(new Runnable() {
                                                            @Override public void run() {
                                                                if (!alive(a)) return;
                                                                a.toast(doneMsg);
                                                                a.tab = "today";
                                                                a.go("tabs", null);
                                                            }
                                                        });
                                                    } else {
                                                        a.runOnUiThread(new Runnable() {
                                                            @Override public void run() {
                                                                if (alive(a)) a.toast(L.s("تعذّر حفظ الاستيراد؛ بياناتك الحالية ومفتاح الذكاء الاصطناعي لم يُلمسا.",
                                                                        "The import could not be saved; your current data and AI key were not touched."));
                                                            }
                                                        });
                                                    }
                                                }
                                                }
                                        } catch (Throwable applyFailed) {
                                            a.runOnUiThread(new Runnable() {
                                                @Override public void run() {
                                                    if (alive(a)) a.toast(L.s("تعذّر تطبيق الاستيراد؛ راجع مساحة الجهاز وحاول مجددًا.",
                                                            "The import could not be applied; check device storage and try again."));
                                                }
                                            });
                                        } finally {
                                            releaseBusy(busyToken);
                                        }
                                    }
                                }).start();
                                return true;
                                }
                            });

    }

    // ------------------------------------------------------------ updates
    private static void updateCard(final MainActivity a) {
        LinearLayout c = Ui.card(a, L.s("التحديثات", "Updates"));
        c.addView(Ui.muted(a, L.s(
                "يتحقق من إصدارات GitHub، ولا يعرض تثبيتًا إلا بعد مطابقة بصمة SHA-256 المنشورة. عند أي اختلاف يُحذف الملف ويُرفض التحديث.",
                "Checks GitHub releases and offers an install only after the published SHA-256 matches. On any mismatch the file is deleted and the update refused.")));
        Button check = Ui.smallButton(a, L.s("تحقق من التحديثات", "Check for updates"));
        check.setEnabled(a.store.doc.liveSession() == null);
        check.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (a.store.doc.liveSession() != null) {
                    recordLiveAttempt(a, "update_during_session");
                    a.toast(L.s("لا بدء تحديث أثناء جلسة حية.",
                            "No update starts during a live session."));
                    return;
                }
                a.toast(L.s("يُتحقق…", "Checking…"));
                new Thread(new Runnable() {
                    @Override public void run() {
                        final UpdateCheck.Outcome out = UpdateCheck.check(a);
                        a.runOnUiThread(new Runnable() {
                            @Override public void run() {
                                if (!alive(a)) return;
                                if (out.apk == null) { a.toast(out.message); return; }
                                Ui.showSecure(new AlertDialog.Builder(a)
                                        .setTitle(L.s("تحديث جاهز", "Update ready"))
                                        .setMessage(out.message + "\n" + L.s(
                                                "التثبيت يمر بمثبّت النظام وتأكيدك. إن طلب النظام إذن «السماح بتثبيت تطبيقات من هذا التطبيق»، فهذا الإذن يبقى ممنوحًا حتى تلغيه من إعدادات النظام ويسمح لهذا التطبيق ببدء تثبيتات لاحقة؛ وكل تثبيت يحتاج تأكيدك في مثبّت النظام.",
                                                "Installation goes through the system installer and your confirmation. If the system asks for the \u201callow installs from this app\u201d permission, it stays granted until you revoke it in system Settings and lets this app start later installs; every install still needs your confirmation in the system installer."))
                                        .setPositiveButton(L.s("ثبّت", "Install"),
                                                new DialogInterface.OnClickListener() {
                                                    @Override public void onClick(DialogInterface d, int w) {
                                                        if (a.store.doc.liveSession() != null) {
                                                            recordLiveAttempt(a, "update_during_session");
                                                            a.toast(L.s("لا بدء تحديث أثناء جلسة حية.",
                                                                    "No update starts during a live session."));
                                                            return;
                                                        }
                                                        if (!UpdateCheck.canInstall(a)) {
                                                            Intent i = new Intent(
                                                                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                                                    Uri.parse("package:" + a.getPackageName()));
                                                            a.startActivity(i);
                                                            a.toast(L.s("اسمح بالتثبيت ثم عد واضغط تحقق مجددًا.",
                                                                    "Allow installs, then come back and check again."));
                                                            return;
                                                        }
                                                        final long busyToken = acquireBusy();
                                                        if (busyToken == 0) return;
                                                        new Thread(new Runnable() {
                                                            @Override public void run() {
                                                                final boolean ok;
                                                                try {
                                                                    ok = UpdateCheck.installUnderBusy(
                                                                            a, out.apk,
                                                                            out.expectedHash);
                                                                } finally {
                                                                    releaseBusy(busyToken);
                                                                }
                                                                a.runOnUiThread(new Runnable() {
                                                                    @Override public void run() {
                                                                        if (!alive(a) || ok) return;
                                                                        a.toast(L.s(
                                                                                "رفض التحديث قبل التثبيت: بصمة الملف أو توقيعه أو نسخته لم تعد مطابقة، أو تعذّرت قراءته. لم يُثبّت شيء؛ تحقق مجددًا لتنزيل نسخة نظيفة.",
                                                                                "Update refused before install: the file hash, signature or version no longer matches, or it could not be read. Nothing was installed; check again to download a clean copy."));
                                                                    }
                                                                });
                                                            }
                                                        }).start();
                                                    }
                                                })
                                        .setNegativeButton(L.s("ليس الآن", "Not now"), null)
                                        );
                            }
                        });
                    }
                }).start();
            }
        });
        c.addView(check);
        a.content.addView(c);
    }
}
