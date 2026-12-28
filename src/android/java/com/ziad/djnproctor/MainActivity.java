package com.ziad.djnproctor;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.TimePickerDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.ArrayAdapter;
import android.widget.TextView;
import android.widget.Toast;

import java.io.InputStream;
import java.io.OutputStream;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.TimeZone;

public class MainActivity extends Activity {
    Store store;
    LinearLayout content;
    String tab = "today";       // today areas templates schedule reports settings
    String screen = "tabs";     // tabs session checkin exit outcome record
    String focusSessionId;      // session shown in session/checkin/outcome/record
    TextView timerView;
    String shownState;
    int tickCount;
    private final Handler handler = new Handler(Looper.getMainLooper());

    static final int REQ_CREATE = 41, REQ_OPEN = 42, REQ_NOTIF = 43;
    // Static: the picker can recreate the activity, and the
    // generation must still name the same pending export.
    private static final Object PENDING_LOCK = new Object();
    private static byte[] pendingExport;
    private static String pendingExportEvent;
    private static long pendingExportCreatedAt;
    private static long pendingExportGeneration;
    private static long pendingExportSeq;
    private static boolean pendingExportWriting;
    private static boolean pendingExportWritten;
    private static boolean pendingPickerOpen;
    private static long pendingPickerGeneration = -1;
    private static long pendingBusyToken;
    private static boolean pendingFileMayExist = true;
    private static boolean pendingLoading;
    private static long pendingLoadToken;
    private static long pendingLoadSeq;
    private static boolean pendingClearing;
    private static long pendingClearGeneration;
    private static boolean pendingIoInFlight;
    private static String pendingExportId;
    private static volatile java.io.File pendingFilesDir;
    // Non-secret drafts + scroll, captured before every rebuild so
    // stale-screen refreshes and process recreation lose no input.
    // Never passphrases, AI keys, exit codes or pending bytes.
    ScrollView mainScroll;
    private int savedScrollY;
    private String lastSignature;
    private final java.util.Map<String, String> draftText =
            new java.util.LinkedHashMap<String, String>(64, 0.75f, true);
    private final java.util.Set<String> suppressedDraftPrefixes =
            new java.util.HashSet<String>();
    private boolean draftOverflowWarned;
    private boolean draftEvictWarned;
    private final java.util.Map<String, String> draftOrder =
            new java.util.LinkedHashMap<String, String>(64, 0.75f, true);
    private final java.util.Map<String, Long> draftGenerations =
            new java.util.HashMap<String, Long>();
    private final java.util.Map<View, String> watchedDraftViews =
            new java.util.WeakHashMap<View, String>();
    private final java.util.Map<String, Boolean> draftCheck =
            new java.util.LinkedHashMap<String, Boolean>(64, 0.75f, true);
    private final java.util.Map<String, Integer> draftRadio =
            new java.util.LinkedHashMap<String, Integer>(64, 0.75f, true);
    private final java.util.Map<String, String> draftSpinner =
            new java.util.LinkedHashMap<String, String>(64, 0.75f, true);
    private final java.util.Map<Spinner, List<String>> spinnerValues =
            new java.util.WeakHashMap<Spinner, List<String>>();
    static final int MAX_DRAFT_ENTRIES = 64;
    static final int MAX_DRAFT_TEXT_CHARS = 100000;
    static final int MAX_DRAFT_TOTAL_CHARS = 400000;
    static final int MAX_DRAFT_BUNDLE_CHARS = 200000;
    private Runnable checkinGate;
    private static volatile String lastPendingExportState;
    private final java.util.concurrent.ExecutorService engineThread =
            java.util.concurrent.Executors.newSingleThreadExecutor();
    private volatile boolean engineBusy;
    private Logic.EventIndex cachedIndex;
    private int cachedIndexEvents = -1;
    private int cachedIndexExits = -1;
    private String cachedIndexHash;
    boolean exitSubmitting;

    private final Runnable ticker = new Runnable() {
        @Override public void run() {
            tickCount++;
            final long now = System.currentTimeMillis();
            // Pending export expiry is enforced during process
            // life, not only at create/claim.
            if (expirePendingExportIfNeeded(now)) {
                toast(pendingExportGoneMessage());
                refresh();
            }
            // Checkpoint/advance/tick (full-document saves among
            // them) run on a background thread; only the refresh
            // returns to the UI. One pass at a time.
            if (!engineBusy && store.doc.liveSession() != null) {
                engineBusy = true;
                final boolean doTick = tickCount % 30 == 0;
                engineThread.execute(new Runnable() {
                    @Override public void run() {
                        boolean changed = false;
                        try {
                            Engine.checkpoint(MainActivity.this,
                                    store, now, false);
                            changed = Engine.advance(
                                    MainActivity.this, store, now);
                            if (doTick) {
                                Engine.tick(MainActivity.this,
                                        store, now);
                            }
                        } finally {
                            engineBusy = false;
                        }
                        final boolean wasChanged = changed;
                        handler.post(new Runnable() {
                            @Override public void run() {
                                if (isFinishing() || isDestroyed()) {
                                    return;
                                }
                                Model.Session live =
                                        store.doc.liveSession();
                                String sig = screenSignature(live,
                                        System.currentTimeMillis());
                                if (wasChanged
                                        || !sig.equals(lastSignature)) {
                                    refresh();
                                } else if (timerView != null
                                        && live != null
                                        && "session".equals(screen)) {
                                    timerView.setText(timerText(live,
                                            System.currentTimeMillis()));
                                }
                            }
                        });
                    }
                });
            } else if (store.doc.liveSession() == null) {
                String sig = screenSignature(null, now);
                if (!sig.equals(lastSignature)
                        && ("checkin".equals(screen)
                            || "exit".equals(screen)
                            || "outcome".equals(screen))) {
                    refresh();
                }
            }
            handler.postDelayed(this, 1000);
        }
    };

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        // Every screen is secure from the start, before any content.
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        store = Store.get(this);
        pendingFilesDir = getFilesDir();
        Notify.ensureChannels(this);
        restorePendingBusyAsync();
        // A persisted update grant must not outlive its expiry
        // just because the process died before the revoke fired.
        UpdateCheck.revokeExpiredGrant(this);
        long now = System.currentTimeMillis();
        try {
            Logic.generateScheduled(store.doc, now,
                    TimeZone.getDefault());
        } catch (IllegalArgumentException clockOutOfRange) {
            // Device clock outside the supported range: start
            // without generation and say so, never crash.
            toast(L.s("ساعة الجهاز خارج النطاق المدعوم؛ لم تُولّد جلسات مجدولة.",
                    "The device clock is outside the supported range; no scheduled sessions were generated."));
        }
        Engine.tick(this, store, now);
        Engine.scheduleAll(this, store);
        boolean emergencySaveFailed = handleEmergencyIntent(getIntent());
        if (!emergencySaveFailed && saved != null) {
            // Non-secret instance state only: tab/screen/session,
            // scroll and drafts. No passphrases, keys, codes or
            // pending-export bytes ever enter the bundle.
            tab = saved.getString("tab", tab);
            screen = saved.getString("screen", screen);
            focusSessionId = saved.getString("focusSessionId",
                    focusSessionId);
            savedScrollY = saved.getInt("scrollY", 0);
            restoreDraftBundle(saved);
            if (focusSessionId != null
                    && store.doc.session(focusSessionId) == null) {
                screen = "tabs";
                focusSessionId = null;
            }
        }
        buildShell();
        refresh();
        if (emergencySaveFailed) emergencySaveFailedToast();
        handler.postDelayed(ticker, 1000);
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        boolean emergencySaveFailed = handleEmergencyIntent(intent);
        long now = System.currentTimeMillis();
        Engine.tick(this, store, now);
        Engine.scheduleAll(this, store);
        buildShell();
        refresh();
        if (emergencySaveFailed) emergencySaveFailedToast();
    }

    @Override protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        captureDrafts(content);
        out.putString("tab", tab);
        out.putString("screen", screen);
        out.putString("focusSessionId", focusSessionId);
        out.putInt("scrollY",
                mainScroll != null ? mainScroll.getScrollY()
                        : savedScrollY);
        writeDraftBundle(out);
    }

    @Override public void onConfigurationChanged(
            android.content.res.Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        // Locale, font scale, density, layout direction and
        // uiMode are handled here instead of recreating the
        // activity, so an open dialog (and its typed form)
        // is never dropped by a configuration change. The
        // shell rebuilds in the new configuration; drafts
        // are captured by buildShell before replacement.
        if (store != null) {
            store.applyLanguage();
            buildShell();
            refresh();
            Ui.refreshDialogsForConfig(this);
        }
    }

    @Override protected void onResume() {
        super.onResume();
        synchronized (PENDING_LOCK) { pendingPickerOpen = false; }
        long now = System.currentTimeMillis();
        Engine.tick(this, store, now);
        Engine.scheduleAll(this, store);
        ProctorWidget.updateAll(this);
        expirePendingExportIfNeeded(now);
        // Draft-preserving refresh: input screens update too.
        refresh();
    }

    @Override protected void onDestroy() {
        handler.removeCallbacksAndMessages(null);
        Ui.dismissDialogs(this);
        engineThread.shutdownNow();
        checkinGate = null;
        super.onDestroy();
    }
    private static boolean validDraftKey(String k) {
        if (k == null || k.length() > 180
                || !k.startsWith("draft:")) return false;
        for (int i = 6; i < k.length(); i++) {
            char c = k.charAt(i);
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == ':' || c == '-'
                    || c == '_')) return false;
        }
        return true;
    }
    private static String capDraftText(String v) {
        if (v == null) return "";
        if (v.length() <= MAX_DRAFT_TEXT_CHARS) return v;
        return v.substring(0,
                Logic.graphemeSafeEnd(v, MAX_DRAFT_TEXT_CHARS));
    }
    boolean draftSuppressed(String k) {
        return Logic.draftKeySuppressed(suppressedDraftPrefixes, k);
    }
    private static String draftPrefix(String k) {
        int last = k.lastIndexOf(':');
        return last > 6 ? k.substring(0, last + 1) : k;
    }
    private long draftGeneration(String k) {
        // Prefix-matched: a cleared dash prefix (draft:exit-)
        // generations every key under it, colon segments and
        // all (draft:exit-reason:<id>).
        return Logic.draftGenerationFor(draftGenerations, k);
    }
    private void touchDraft(String k, String type) {
        draftOrder.put(k, type);
        evictDrafts();
    }
    private void evictDrafts() {
        while (draftText.size() + draftCheck.size() + draftRadio.size()
                + draftSpinner.size() > MAX_DRAFT_ENTRIES
                && !draftOrder.isEmpty()) {
            java.util.Map.Entry<String, String> eldest =
                    draftOrder.entrySet().iterator().next();
            String key = eldest.getKey();
            draftOrder.remove(key);
            draftText.remove(key);
            draftCheck.remove(key);
            draftRadio.remove(key);
            draftSpinner.remove(key);
            if (!draftEvictWarned) {
                draftEvictWarned = true;
                toast(L.s("تجاوزت المسودات 64 حقلًا؛ حُذفت الأقدم وبقيت الأحدث.",
                        "Drafts exceeded 64 fields; the oldest was dropped and the newest kept."));
            }
        }
    }
    void putDraftText(String k, String v) {
        putDraftText(k, v, draftGeneration(k));
    }
    void putDraftText(String k, String v, long generation) {
        if (!validDraftKey(k) || draftSuppressed(k)
                || generation != draftGeneration(k)) return;
        draftText.put(k, capDraftText(v));
        touchDraft(k, "text");
        trimDraftTotal();
    }
    void putDraftCheck(String k, boolean v, long generation) {
        if (!validDraftKey(k) || draftSuppressed(k)
                || generation != draftGeneration(k)) return;
        draftCheck.put(k, v);
        touchDraft(k, "check");
    }
    void putDraftRadio(String k, int v, long generation) {
        if (!validDraftKey(k) || draftSuppressed(k)
                || generation != draftGeneration(k)) return;
        draftRadio.put(k, v);
        touchDraft(k, "radio");
    }
    void putDraftSpinner(String k, String v, long generation) {
        if (!validDraftKey(k) || draftSuppressed(k)
                || generation != draftGeneration(k)) return;
        draftSpinner.put(k, v);
        touchDraft(k, "spinner");
    }
    private void trimDraftTotal() {
        int total = 0;
        for (String v : draftText.values()) total += v.length();
        if (total <= MAX_DRAFT_TOTAL_CHARS) return;
        // Never silently truncate/evict a live field: keep the
        // in-memory draft whole and warn once that process-death
        // restoration is bounded by the saved-state bundle.
        if (!draftOverflowWarned) {
            draftOverflowWarned = true;
            toast(L.s("مسودة طويلة جدًا: تبقى كاملة أثناء عمل التطبيق، لكن استعادتها بعد إغلاق النظام قد تكون جزئية.",
                    "Very long draft: it stays whole while the app runs, but restoration after the system kills the app may be partial."));
        }
    }
    String draftTextValue(String k) { return draftText.get(k); }
    private boolean draftRoom(String k, java.util.Map<?, ?> map) {
        return validDraftKey(k);
    }
    void clearDraftPrefix(String prefix) {
        suppressedDraftPrefixes.add(prefix);
        draftGenerations.put(prefix, draftGeneration(prefix) + 1);
        java.util.Iterator<String> oit = draftOrder.keySet().iterator();
        while (oit.hasNext()) if (oit.next().startsWith(prefix)) oit.remove();
        java.util.Iterator<String> it;
        it = draftText.keySet().iterator();
        while (it.hasNext()) if (it.next().startsWith(prefix)) it.remove();
        it = draftCheck.keySet().iterator();
        while (it.hasNext()) if (it.next().startsWith(prefix)) it.remove();
        it = draftRadio.keySet().iterator();
        while (it.hasNext()) if (it.next().startsWith(prefix)) it.remove();
        it = draftSpinner.keySet().iterator();
        while (it.hasNext()) if (it.next().startsWith(prefix)) it.remove();
    }
    private void restoreDraftBundle(Bundle saved) {
        try {
            Bundle dt = saved.getBundle("draftText");
            Bundle dc = saved.getBundle("draftCheck");
            Bundle dr = saved.getBundle("draftRadio");
            Bundle ds = saved.getBundle("draftSpinner");
            String[] order = saved.getStringArray("draftOrder");
            // Oldest-to-newest, deduplicated; bundle keys missing
            // from the order list are oldest, never dropped.
            java.util.List<String> keys = new ArrayList<String>();
            java.util.Set<String> seen =
                    new java.util.HashSet<String>();
            Bundle[] bundles = {dt, dc, dr, ds};
            if (order != null) {
                java.util.Set<String> inOrder =
                        new java.util.HashSet<String>();
                for (String k : order) {
                    if (validDraftKey(k)) inOrder.add(k);
                }
                for (Bundle b : bundles) {
                    if (b == null) continue;
                    for (String k : b.keySet()) {
                        if (validDraftKey(k) && !inOrder.contains(k)
                                && seen.add(k)) keys.add(k);
                    }
                }
                for (String k : order) {
                    if (validDraftKey(k) && seen.add(k)) keys.add(k);
                }
            } else {
                for (Bundle b : bundles) {
                    if (b == null) continue;
                    for (String k : b.keySet()) {
                        if (validDraftKey(k) && seen.add(k)) {
                            keys.add(k);
                        }
                    }
                }
            }
            // Select newest-first under the entry and char caps
            // before putting anything, so a crafted bundle cannot
            // thrash eviction or restore past the bundle bound.
            java.util.List<String> selected =
                    new ArrayList<String>();
            int total = 0;
            for (int i = keys.size() - 1; i >= 0
                    && selected.size() < MAX_DRAFT_ENTRIES; i--) {
                String k = keys.get(i);
                Object v = dt == null ? null : dt.get(k);
                if (v instanceof String) {
                    int len = Math.min(((String) v).length(),
                            MAX_DRAFT_TEXT_CHARS);
                    if (total + len > MAX_DRAFT_BUNDLE_CHARS) {
                        continue;
                    }
                    total += len;
                    selected.add(k);
                } else if ((dc != null
                            && dc.get(k) instanceof Boolean)
                        || (dr != null
                            && dr.get(k) instanceof Integer)
                        || (ds != null
                            && ds.get(k) instanceof String
                            && ((String) ds.get(k)).length()
                                    <= 180)) {
                    selected.add(k);
                }
            }
            java.util.Collections.reverse(selected);
            for (String k : selected) {
                if (dt != null && dt.get(k) instanceof String) {
                    putDraftText(k, (String) dt.get(k));
                } else if (dc != null && dc.get(k) instanceof Boolean) {
                    putDraftCheck(k, (Boolean) dc.get(k),
                            draftGeneration(k));
                } else if (dr != null && dr.get(k) instanceof Integer) {
                    putDraftRadio(k, (Integer) dr.get(k),
                            draftGeneration(k));
                } else if (ds != null && ds.get(k) instanceof String
                        && ((String) ds.get(k)).length() <= 180) {
                    putDraftSpinner(k, (String) ds.get(k),
                            draftGeneration(k));
                }
            }
        } catch (Throwable ignored) {
            draftText.clear(); draftCheck.clear();
            draftRadio.clear(); draftSpinner.clear();
            draftOrder.clear();
        }
    }
    private void writeDraftBundle(Bundle out) {
        Bundle dt = new Bundle(), dc = new Bundle();
        Bundle dr = new Bundle(), ds = new Bundle();
        // Snapshot entries without get(): the access-order maps
        // must not be reordered by writing the bundle (a get per
        // key, newest-first, reversed the eviction order).
        java.util.Map<String, String> texts =
                new java.util.HashMap<String, String>();
        for (java.util.Map.Entry<String, String> e
                : draftText.entrySet()) texts.put(e.getKey(), e.getValue());
        java.util.Map<String, Boolean> checks =
                new java.util.HashMap<String, Boolean>();
        for (java.util.Map.Entry<String, Boolean> e
                : draftCheck.entrySet()) checks.put(e.getKey(), e.getValue());
        java.util.Map<String, Integer> radios =
                new java.util.HashMap<String, Integer>();
        for (java.util.Map.Entry<String, Integer> e
                : draftRadio.entrySet()) radios.put(e.getKey(), e.getValue());
        java.util.Map<String, String> spinners =
                new java.util.HashMap<String, String>();
        for (java.util.Map.Entry<String, String> e
                : draftSpinner.entrySet()) {
            spinners.put(e.getKey(), e.getValue());
        }
        java.util.List<java.util.Map.Entry<String, String>> entries =
                new ArrayList<java.util.Map.Entry<String, String>>(
                        draftOrder.entrySet());
        java.util.List<String> selected = new ArrayList<String>();
        int total = 0;
        // Newest first under both entry and char caps.
        for (int i = entries.size() - 1; i >= 0
                && selected.size() < MAX_DRAFT_ENTRIES; i--) {
            String k = entries.get(i).getKey();
            if (!validDraftKey(k)) continue;
            String type = entries.get(i).getValue();
            if ("text".equals(type) && texts.containsKey(k)) {
                String v = capDraftText(texts.get(k));
                if (total + v.length() > MAX_DRAFT_BUNDLE_CHARS) {
                    if (!draftEvictWarned) {
                        draftEvictWarned = true;
                        toast(L.s("مسودات كثيرة/طويلة: حُفظت الأحدث فقط لاستعادتها بعد إغلاق النظام.",
                                "Many/long drafts: only the newest were kept for restoration after the system kills the app."));
                    }
                    continue;
                }
                dt.putString(k, v); total += v.length();
                selected.add(k);
            } else if ("check".equals(type)
                    && checks.containsKey(k)) {
                dc.putBoolean(k, checks.get(k));
                selected.add(k);
            } else if ("radio".equals(type)
                    && radios.containsKey(k)) {
                dr.putInt(k, radios.get(k));
                selected.add(k);
            } else if ("spinner".equals(type)
                    && spinners.containsKey(k)
                    && spinners.get(k) != null
                    && spinners.get(k).length() <= 180) {
                ds.putString(k, spinners.get(k));
                selected.add(k);
            }
        }
        java.util.Collections.reverse(selected);
        out.putBundle("draftText", dt);
        out.putBundle("draftCheck", dc);
        out.putBundle("draftRadio", dr);
        out.putBundle("draftSpinner", ds);
        out.putStringArray("draftOrder",
                selected.toArray(new String[0]));
    }
    void registerSpinnerValues(Spinner sp, List<String> values) {
        spinnerValues.put(sp, new ArrayList<String>(values));
    }
    String selectedSpinnerValue(Spinner sp) {
        List<String> values = spinnerValues.get(sp);
        int pos = sp.getSelectedItemPosition();
        return values != null && pos >= 0 && pos < values.size()
                ? values.get(pos) : null;
    }
    boolean selectSpinnerValue(Spinner sp, String value) {
        List<String> values = spinnerValues.get(sp);
        if (values == null || value == null) return false;
        int pos = values.indexOf(value);
        if (pos < 0) return false;
        sp.setSelection(pos);
        return true;
    }

    // One-time in-process note from the blocking service:
    // this activity is exported, so intent extras claiming
    // an emergency exit are never trusted -- any app could
    // send them. Only the service in this process can leave
    // the note, and it is consumed exactly once.
    private static volatile Boolean emergencyNoteSaveFailed;
    static void noteEmergencyDone(boolean saveFailed) {
        emergencyNoteSaveFailed = Boolean.valueOf(saveFailed);
    }
    private boolean handleEmergencyIntent(Intent intent) {
        Boolean saveFailed = emergencyNoteSaveFailed;
        if (saveFailed == null) return false;
        emergencyNoteSaveFailed = null;
        Model.Session last = lastClosed();
        if (last != null) { focusSessionId = last.id; screen = "record"; }
        return saveFailed.booleanValue();
    }
    private void emergencySaveFailedToast() {
        toast(L.s("خرجت بالطوارئ، لكن تعذّر حفظ إغلاق الجلسة. الخروج قائم؛ لا يُدّعى أن المحضر حُفظ. راجع مساحة الجهاز.",
                "You left by emergency, but closing the session could not be saved. The exit stands; the record is not claimed saved. Check device storage."));
    }

    private Model.Session lastClosed() {
        Model.Session best = null;
        for (Model.Session s : store.sessionsSnapshot()) {
            if (s.isClosed() && (best == null || s.endedAt > best.endedAt)) best = s;
        }
        return best;
    }

    /** Event index cached by log tail: reports, record and session
     *  screens reuse it instead of re-indexing up to 100,000 events
     *  on every build. Any appended event changes the tail hash. */
    Logic.EventIndex eventIndex() {
        // Stored index in the store, updated by tail appends.
        return store.eventIndex();
    }

    // ------------------------------------------------------------ shell
    void buildShell() {
        // The shell replacement discards the old content
        // view: capture its non-secret drafts and scroll
        // first, exactly as refresh does, or a tab/language/
        // configuration rebuild loses typed input.
        if (content != null) captureDrafts(content);
        if (mainScroll != null) {
            savedScrollY = mainScroll.getScrollY();
        }
        LinearLayout root = Ui.column(this);
        root.setBackgroundColor(Ui.BG);
        LinearLayout header = Ui.row(this);
        header.setPadding(Ui.dp(this, 18), Ui.dp(this, 16), Ui.dp(this, 18), Ui.dp(this, 4));
        TextView seal = Ui.text(this, "◷", Ui.GOLD, 30);
        header.addView(seal);
        LinearLayout titles = Ui.column(this);
        titles.setPadding(Ui.dp(this, 10), 0, Ui.dp(this, 10), 0);
        TextView name = Ui.text(this, "Djn Proctor", Ui.TEXT, 21);
        name.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        titles.addView(name);
        titles.addView(Ui.muted(this, L.s("المراقب — قاعة التركيز", "The Proctor — focus hall")));
        header.addView(titles);
        root.addView(header);

        ScrollView scroll = new ScrollView(this);
        mainScroll = scroll;
        scroll.setFillViewport(true);
        content = Ui.column(this);
        content.setPadding(Ui.dp(this, 16), Ui.dp(this, 8), Ui.dp(this, 16), Ui.dp(this, 24));
        scroll.addView(content);
        root.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        LinearLayout nav = Ui.row(this);
        nav.setBackgroundColor(Ui.PANEL);
        nav.setPadding(Ui.dp(this, 4), Ui.dp(this, 6), Ui.dp(this, 4), Ui.dp(this, 10));
        String[][] tabs = {
            {"today", L.s("اليوم", "Today")},
            {"areas", L.s("المجالات", "Areas")},
            {"templates", L.s("القوالب", "Templates")},
            {"schedule", L.s("الجدول", "Schedule")},
            {"reports", L.s("التقارير", "Reports")},
            {"settings", L.s("الإعدادات", "Settings")},
        };
        for (final String[] t : tabs) {
            Button b = new Button(this);
            b.setText(t[1]);
            b.setAllCaps(false);
            b.setTextSize(12.5f);
            b.setMinHeight(Ui.dp(this, 48));
            b.setTextColor(t[0].equals(tab) && "tabs".equals(screen) ? Ui.GOLD : Ui.MUTED);
            b.setBackgroundColor(android.graphics.Color.TRANSPARENT);
            b.setLayoutParams(new LinearLayout.LayoutParams(0,
                    ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            b.setContentDescription(t[1]);
            b.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (!t[0].equals(tab)) Manage.resetPagination();
                    tab = t[0];
                    screen = "tabs";
                    buildShell();
                    refresh();
                }
            });
            nav.addView(b);
        }
        root.addView(nav);
        setContentView(root);
    }

    void refresh() {
        try {
            refreshLocked();
        } finally {
            // Suppression guards one capture pass only; an early
            // return (read-only, anchor gate) must never leave
            // it stuck against every later draft.
            suppressedDraftPrefixes.clear();
        }
    }
    private void refreshLocked() {
        if (content == null) return;
        captureDrafts(content);
        if (mainScroll != null) savedScrollY = mainScroll.getScrollY();
        content.removeAllViews();
        timerView = null;
        shownState = null;
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        if (store.readOnlyUnsupported) { unsupportedScreen(); return; }
        if (store.readOnlyCorrupt) { corruptScreen(); return; }
        if (store.anchorGate) {
            // Genesis anchor over a non-empty record: a gate, not
            // a banner. Acknowledge or import before anything else.
            anchorBanner();
            Button imp = Ui.button(this, L.s("استيراد نسخة احتياطية",
                    "Import a backup"), true);
            imp.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    Manage.startImport(MainActivity.this);
                }
            });
            content.addView(imp);
            return;
        }
        if (store.keystoreInvalidated && !store.readOnlyCorrupt) {
            LinearLayout warn = Ui.card(this, L.s(
                    "أُبطل مفتاح Keystore — الجلسة الحية باقية في الذاكرة",
                    "Keystore key invalidated — live session kept in memory"));
            warn.addView(Ui.body(this, L.s(
                    "يمكنك إغلاق الجلسة أو الخروج الطارئ الآن، لكن الحفظ على الجهاز قد يفشل حتى تختار الاستيراد أو البدء الجديد بعد الإغلاق. لم تُحجر ملفاتك.",
                    "You can close the session or use emergency exit now, but saving to the device may fail until you choose import or start-fresh after closing. Your files were not quarantined.")));
            content.addView(warn);
        }
        if ("session".equals(screen)) sessionScreen();
        else if ("checkin".equals(screen)) checkinScreen();
        else if ("exit".equals(screen)) exitScreen();
        else if ("outcome".equals(screen)) outcomeScreen();
        else if ("record".equals(screen)) recordScreen();
        else if ("areas".equals(tab)) Manage.areas(this);
        else if ("templates".equals(tab)) Manage.templates(this);
        else if ("schedule".equals(tab)) Manage.schedule(this);
        else if ("reports".equals(tab)) Manage.reports(this);
        else if ("settings".equals(tab)) Manage.settings(this);
        else todayScreen();
        pendingExportBanner();
        restoreDrafts(content);
        // Restoring a checkbox with setChecked fires no click:
        // the check-in gate is re-run explicitly so the start
        // button always matches the restored declaration.
        if (checkinGate != null) checkinGate.run();
        suppressedDraftPrefixes.clear();
        lastSignature = screenSignature(store.doc.liveSession(),
                System.currentTimeMillis());
        if (mainScroll != null && savedScrollY > 0) {
            final int y = savedScrollY;
            mainScroll.post(new Runnable() {
                @Override public void run() {
                    if (mainScroll != null) mainScroll.scrollTo(0, y);
                }
            });
        }
    }

    /** Light stale-screen signature: state, time-up, cooldown
     *  bucket/expiry, accessibility, heartbeat, pending export. */
    String screenSignature(Model.Session live, long now) {
        StringBuilder b = new StringBuilder();
        b.append(screen).append('|').append(tab).append('|')
                .append(focusSessionId);
        if (live != null) {
            b.append('|').append(live.id).append('|').append(live.state)
                    .append('|').append(Engine.timeUp(live) ? 1 : 0);
            long cd = Engine.cooldownRemainingMs(this, live);
            b.append('|').append(cd <= 0 ? 0 : (cd / 10000L) + 1);
        }
        b.append('|').append(Perms.accessibilityOn(this) ? 1 : 0)
                .append('|')
                .append(ProctorAccessibilityService.heartbeatState())
                .append('|').append(hasPendingExportFile() ? 1 : 0)
                .append('|').append(pendingPickerOpen ? 1 : 0);
        return b.toString();
    }
    private void captureDrafts(View v) {
        if (v == null) return;
        Object tag = v.getTag();
        if (tag instanceof String
                && ((String) tag).startsWith("draft:")) {
            String key = (String) tag;
            if (draftSuppressed(key)) {
                // cleared below by recursion guard
            } else if (v instanceof EditText) {
                putDraftText(key,
                        ((EditText) v).getText().toString());
            } else if (v instanceof CheckBox) {
                putDraftCheck(key, ((CheckBox) v).isChecked(),
                        draftGeneration(key));
            } else if (v instanceof RadioGroup) {
                putDraftRadio(key,
                        ((RadioGroup) v).getCheckedRadioButtonId(),
                        draftGeneration(key));
            } else if (v instanceof Spinner) {
                String value = selectedSpinnerValue((Spinner) v);
                if (value != null) {
                    putDraftSpinner(key, value, draftGeneration(key));
                }
            }
        }
        if (v instanceof ViewGroup) {
            ViewGroup g = (ViewGroup) v;
            for (int i = 0; i < g.getChildCount(); i++) {
                captureDrafts(g.getChildAt(i));
            }
        }
    }
    /** Dialog drafts: restore tagged fields from the draft maps
     *  and keep capturing them live, so recreation or a reopened
     *  dialog loses no non-secret input. Passphrases, AI keys
     *  and exit codes are never tagged, so never captured. */
    void bindDialogDrafts(View form) {
        // Draft form is bound per dialog by the showSecureForm
        // overload that receives this form; no global last form.
        String prefix = draftPrefixOf(form);
        if (prefix != null) {
            java.util.Iterator<String> it =
                    suppressedDraftPrefixes.iterator();
            while (it.hasNext()) {
                String suppressed = it.next();
                if (prefix.startsWith(suppressed)
                        || suppressed.startsWith(prefix)) {
                    it.remove();
                }
            }
        }
        restoreDrafts(form);
        watchDrafts(form);
    }
    String draftPrefixOf(View v) {
        if (v == null) return null;
        Object tag = v.getTag();
        if (tag instanceof String
                && ((String) tag).startsWith("draft:")) {
            String key = (String) tag;
            int last = key.lastIndexOf(':');
            return last > 6 ? key.substring(0, last + 1) : key;
        }
        if (v instanceof ViewGroup) {
            ViewGroup g = (ViewGroup) v;
            for (int i = 0; i < g.getChildCount(); i++) {
                String found = draftPrefixOf(g.getChildAt(i));
                if (found != null) return found;
            }
        }
        return null;
    }
    Ui.FormAction cancelClearsDrafts(final View form,
                                     final Ui.FormAction action) {
        return new Ui.FormAction() {
            @Override public boolean onPositive(AlertDialog dialog) {
                return action.onPositive(dialog);
            }
            @Override public void onCancel(AlertDialog dialog) {
                String prefix = draftPrefixOf(form);
                if (prefix != null) clearDraftPrefix(prefix);
                action.onCancel(dialog);
            }
        };
    }
    private void watchDrafts(final View v) {
        if (v == null) return;
        Object tag = v.getTag();
        if (tag instanceof String
                && ((String) tag).startsWith("draft:")
                && !draftSuppressed((String) tag)) {
            final String key = (String) tag;
            if (key.equals(watchedDraftViews.get(v))) {
                // Re-bind: existing listeners (ours and the
                // caller's) stay exactly as they are.
                if (v instanceof ViewGroup) {
                    ViewGroup g = (ViewGroup) v;
                    for (int i = 0; i < g.getChildCount(); i++) {
                        watchDrafts(g.getChildAt(i));
                    }
                }
                return;
            }
            watchedDraftViews.put(v, key);
            final long generation = draftGeneration(key);
            if (v instanceof EditText) {
                ((EditText) v).addTextChangedListener(
                        new android.text.TextWatcher() {
                    @Override public void beforeTextChanged(
                            CharSequence x, int a, int b, int c) { }
                    @Override public void onTextChanged(
                            CharSequence x, int a, int b, int c) {
                        putDraftText(key, x.toString(), generation);
                    }
                    @Override public void afterTextChanged(
                            android.text.Editable x) { }
                });
            } else if (v instanceof Spinner) {
                final Spinner sp = (Spinner) v;
                final android.widget.AdapterView
                        .OnItemSelectedListener previous =
                        sp.getOnItemSelectedListener();
                sp.setOnItemSelectedListener(
                        new android.widget.AdapterView
                                .OnItemSelectedListener() {
                    @Override public void onItemSelected(
                            android.widget.AdapterView<?> p,
                            View view, int pos, long id) {
                        String value = selectedSpinnerValue(sp);
                        if (value != null) {
                            putDraftSpinner(key, value, generation);
                        }
                        if (previous != null) {
                            previous.onItemSelected(p, view, pos, id);
                        }
                    }
                    @Override public void onNothingSelected(
                            android.widget.AdapterView<?> p) {
                        if (previous != null) {
                            previous.onNothingSelected(p);
                        }
                    }
                });
            } else if (v instanceof CheckBox) {
                final CheckBox cb = (CheckBox) v;
                cb.setOnCheckedChangeListener(
                        new android.widget.CompoundButton
                                .OnCheckedChangeListener() {
                    @Override public void onCheckedChanged(
                            android.widget.CompoundButton b,
                            boolean checked) {
                        putDraftCheck(key, checked, generation);
                    }
                });
            } else if (v instanceof RadioGroup) {
                ((RadioGroup) v).setOnCheckedChangeListener(
                        new RadioGroup.OnCheckedChangeListener() {
                    @Override public void onCheckedChanged(
                            RadioGroup g, int id) {
                        putDraftRadio(key, id, generation);
                    }
                });
            }
        }
        if (v instanceof ViewGroup) {
            ViewGroup g = (ViewGroup) v;
            for (int i = 0; i < g.getChildCount(); i++) {
                watchDrafts(g.getChildAt(i));
            }
        }
    }
    private void restoreDrafts(View v) {
        if (v == null) return;
        Object tag = v.getTag();
        if (tag instanceof String
                && ((String) tag).startsWith("draft:")) {
            String key = (String) tag;
            if (v instanceof EditText && draftText.containsKey(key)) {
                ((EditText) v).setText(draftText.get(key));
            } else if (v instanceof CheckBox
                    && draftCheck.containsKey(key)) {
                ((CheckBox) v).setChecked(draftCheck.get(key));
            } else if (v instanceof RadioGroup
                    && draftRadio.containsKey(key)) {
                int id = draftRadio.get(key);
                View child = id > 0 ? ((RadioGroup) v).findViewById(id)
                        : null;
                if (child instanceof RadioButton && child.isEnabled()) {
                    ((RadioGroup) v).check(id);
                }
            } else if (v instanceof Spinner
                    && draftSpinner.containsKey(key)) {
                selectSpinnerValue((Spinner) v, draftSpinner.get(key));
            }
        }
        if (v instanceof ViewGroup) {
            ViewGroup g = (ViewGroup) v;
            for (int i = 0; i < g.getChildCount(); i++) {
                restoreDrafts(g.getChildAt(i));
            }
        }
    }
    void go(String newScreen, String sessionId) {
        screen = newScreen;
        if (sessionId != null) focusSessionId = sessionId;
        buildShell();
        refresh();
    }

    void toast(String msg) {
        Toast.makeText(this, Ui.clean(msg), Toast.LENGTH_LONG).show();
    }

    /** Saves and tells the user plainly when it failed, so no transition
     *  is ever announced as done when it was not persisted. */
    boolean saveChecked() {
        synchronized (Store.docLock()) {
            if (store.save()) return true;
            store.reload();
        }
        toast(L.s("تعذّر حفظ البيانات. لم يُعلن نجاح ما لم يُحفظ، وعادت الشاشة إلى المحفوظ؛ راجع مساحة الجهاز وحاول مجددًا.",
                "Could not save the data. Nothing unsaved is announced as done, and the screen is back to what is saved; check device storage and try again."));
        return false;
    }
    /** For paths with their own precise manual rollback (code
     *  attempt burn, AI link/unlink): no reload, the caller
     *  restores exactly what it changed. */
    boolean saveCheckedNoRollback() {
        synchronized (Store.docLock()) {
            if (store.save()) return true;
        }
        toast(L.s("تعذّر حفظ البيانات. لم يُعلن نجاح ما لم يُحفظ؛ راجع مساحة الجهاز وحاول مجددًا.",
                "Could not save the data. Nothing unsaved is announced as done; check device storage and try again."));
        return false;
    }
    void saveFailedToast() {
        toast(L.s("تعذّر حفظ البيانات. الانتقال لم يُحفظ؛ راجع مساحة الجهاز وحاول مجددًا.",
                "Could not save the data. The transition was not persisted; check device storage and try again."));
    }

    /** Data from a newer app version: not corruption. Nothing was
     *  quarantined or overwritten; updating the app is the way back. */
    private void unsupportedScreen() {
        LinearLayout c = Ui.card(this, L.s("بيانات من إصدار أحدث — وضع القراءة فقط",
                "Data from a newer version — read-only"));
        c.addView(Ui.body(this, L.s(
                "بياناتك على الجهاز كتبها إصدار أحدث من المراقب لا يفهمه هذا الإصدار ("
                        + store.unsupportedDetail + "). لم تُحجر ولم يُكتب فوقها شيء ولم تُستبدل بنسخة أقدم. حدّث التطبيق لفتحها؛ لا شيء مطلوب منك هنا غير التحديث.",
                "Your on-device data was written by a newer version of Djn Proctor that this version cannot read ("
                        + store.unsupportedDetail + "). Nothing was quarantined, overwritten, or replaced with an older copy. Update the app to open it; nothing else is required of you here.")));
        content.addView(c);
    }

    /** Both data copies corrupt (or data missing against the anchor):
     *  quarantined untouched, read-only, explicit choice required. */
    private void corruptScreen() {
        LinearLayout c = Ui.card(this, L.s("البيانات تالفة — وضع القراءة فقط",
                "Data corrupt — read-only"));
        c.addView(Ui.body(this, store.keystoreTransient
                ? L.s("تعذّر الوصول مؤقتًا إلى Android Keystore، فلم تُقرأ البيانات ولم تُحجر ولم يُكتب فوقها شيء. هذا ليس تلفًا مثبتًا. أعد فتح التطبيق أو أعد تشغيل الجهاز ثم حاول مجددًا؛ الاستيراد والبدء الجديد متوقفان حتى يعود Keystore.",
                        "Android Keystore is temporarily unreachable, so the data was not read, quarantined, or overwritten. This is not proven corruption. Reopen the app or restart the device and try again; import and start-fresh stay paused until Keystore returns.")
                : "precommit_journal_corrupt".equals(store.loadError)
                ? L.s("دفتر عملية الاستبدال المعلّقة تالف أو تعذّرت قراءته، فتوقف الاستخدام العادي. الملفات الجانبية المعلّقة بقيت كما هي: لم تُبعث ولم تُحذف. اختر صراحة استيراد نسخة احتياطية أو البدء الجديد؛ عندها فقط يُحجر الدفتر والملفات الجانبية مع بقية الملفات.",
                        "The pending replacement journal is corrupt or unreadable, so normal use is paused. The pending aside files were kept exactly as they are: not revived and not deleted. Explicitly choose import or start-fresh; only then are the journal and aside files quarantined with the other files.")
                : "tombstone_base_ahead".equals(store.loadError)
                ? L.s("وُجد شاهد إغلاق/قرار أحدث من نسخة البيانات الاحتياطية التي فُتحت، فلم يُمحَ الشاهد ولم تُبعث الجلسة الحية من النسخة القديمة. اختر صراحة استيراد نسخة احتياطية أو البدء الجديد؛ عندها فقط يُحجر الشاهد مع بقية الملفات.",
                        "A close/decision witness newer than the backup data copy was found, so the witness was not erased and the live session was not revived from the old copy. Explicitly choose import or start-fresh; only then is the witness quarantined with the other files.")
                : store.keystoreInvalidated
                ? L.s("أُبطل مفتاح Android Keystore نهائيًا (غالبًا بعد تغيير قفل الشاشة أو إعدادات الأمان)، فلا يمكن فتح الملفات المشفرة. لم تُحجر الملفات ولم يُكتب فوقها شيء. إن اخترت صراحة الاستيراد أو البدء الجديد، تُحجر كل الملفات الملفوفة كما هي أولًا ثم يُصنع مفتاح جديد.",
                        "The Android Keystore key was permanently invalidated (usually after a lock-screen or security change), so the encrypted files cannot be opened. Nothing was quarantined or overwritten. If you explicitly choose import or start-fresh, every wrapped file is quarantined untouched first, then a new key is minted.")
                : store.keystoreKeyMissing
                ? L.s("مفتاح Android Keystore الذي يلف بياناتك مفقود، فلا يمكن فتح الملفات المشفرة. لم يُكتب فوق شيء بعد. إن اخترت صراحة الاستيراد أو البدء الجديد، تُحجر كل الملفات الملفوفة كما هي أولًا (البيانات ونسختها والمرساة ومفتاح الذكاء والملفات المعلّقة)، ثم يُصنع مفتاح جديد وينجح اختيارك. إن تعذّر حجر أي ملف توقف كل شيء وبقيت الأدلة مكانها.",
                        "The Android Keystore key wrapping your data is missing, so the encrypted files cannot be opened. Nothing has been written over yet. If you explicitly choose import or start-fresh, every wrapped file is quarantined untouched first (data, its backup, the anchor, the AI key and pending files), then a new key is minted and your choice succeeds. If any file cannot be quarantined, everything stops and the evidence stays in place.")
                : store.quarantineFailed
                ? L.s("تعذّرت قراءة ملفي البيانات، وتعذّر أيضًا نقل التالف منهما إلى الحجر، فبقي في مكانه ولن يُكتب فوقه. البدء الجديد والاستيراد متوقفان حتى لا تُمحى الأدلة؛ حرّر مساحة على الجهاز ثم أعد فتح التطبيق.",
                        "Both data files were unreadable, and moving the corrupt file into quarantine also failed, so it remains in place and will not be overwritten. Start-fresh and import are paused so the evidence is not erased; free device space, then reopen the app.")
                : L.s("تعذّرت قراءة ملفي البيانات، فحُجرا كما هما بأسماء مؤرخة ولم يُكتب فوقهما شيء. اختر صراحة: استيراد نسخة احتياطية، أو بدء جديد مع بقاء الملفات المحجورة.",
                        "Both data files were unreadable, so they were quarantined untouched under dated names and nothing was written over them. Choose explicitly: import a backup, or start fresh while the quarantined files remain.")));
        if (store.aiKeyOrphaned) {
            c.addView(Ui.body(this, L.s(
                    "تنبيه: تعذّر حذف مفتاح الذكاء الاصطناعي القديم بعد الاستيراد أو البدء الجديد. الربط نفسه غير قائم، لكن المفتاح باقٍ على الجهاز؛ فك الربط أو أعد المحاولة من الإعدادات.",
                    "Notice: the old AI key could not be deleted after import or start-fresh. No link is active, but the key remains on the device; unlink or retry from Settings.")));
        }
        if (!store.quarantinedFiles.isEmpty()) {
            c.addView(Ui.muted(this, L.s("الملفات المحجورة: ", "Quarantined files: ")
                    + join(store.quarantinedFiles)));
        }
        Button imp = Ui.button(this, L.s("استيراد نسخة احتياطية", "Import a backup"), true);
        imp.setEnabled(!store.keystoreTransient);
        imp.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { Manage.startImport(MainActivity.this); }
        });
        c.addView(imp);
        Button fresh = Ui.dangerButton(this, L.s(
                "بدء جديد (تبقى الملفات المحجورة)", "Start fresh (quarantined files remain)"));
        fresh.setEnabled(!store.keystoreTransient);
        fresh.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                confirmDialog(L.s("بدء جديد", "Start fresh"),
                        L.s("ستبدأ بمحضر فارغ. الملفات التالفة المحجورة تبقى على الجهاز كما هي. هل أنت متأكد؟",
                                "You will start with an empty record. The quarantined corrupt files stay on the device untouched. Are you sure?"),
                        new Runnable() {
                            @Override public void run() {
                                if (store.resolveCorruptStartFresh()) {
                                    if (store.aiKeyOrphaned) {
                                        toast(L.s("بدأت جديدًا، لكن تعذّر حذف مفتاح الذكاء الاصطناعي القديم. الربط غير قائم؛ أعد حذف المفتاح من الإعدادات.",
                                                "Started fresh, but the old AI key could not be deleted. No link is active; retry deleting the key from Settings."));
                                    }
                                    tab = "today"; go("tabs", null);
                                } else {
                                    toast(L.s("تعذّر البدء الجديد.", "Could not start fresh."));
                                }
                            }
                        });
            }
        });
        c.addView(fresh);
        content.addView(c);
    }

    private void anchorBanner() {
        if (!store.anchorMismatch) return;
        LinearLayout c = Ui.card(this, L.s("مرساة النزاهة لا تطابق السجل",
                "Integrity anchor does not match the log"));
        c.addView(Ui.body(this, L.s(
                "آخر بصمة وعدد أحداث محفوظان في سجل منفصل ملفوف بـ Keystore لا يطابقان ملف البيانات الحالي ("
                        + store.anchorProblem + "). قد يعني هذا اقتطاع ذيل السجل أو الرجوع لنسخة أقدم. لم تُحدّث المرساة بصمت.",
                "The last hash and event count kept in a separate Keystore-wrapped record do not match the current data file ("
                        + store.anchorProblem + "). This can mean the log tail was truncated or the file was rolled back. The anchor was not silently updated.")));
        if (store.chainVerifying) {
            c.addView(Ui.muted(this, L.s(
                    "يُتحقق من سلسلة النزاهة في الخلفية الآن؛ الإقرار وختم المرساة متوقفان حتى ينتهي الفحص. لا شيء مطلوب منك.",
                    "The integrity chain is being verified in the background; acknowledgement and anchor sealing wait until it finishes. Nothing is required of you.")));
        }
        Button ack = Ui.button(this, L.s(
                "أقرّ بالحالة الحالية وأعد تثبيت المرساة (يُسجّل)",
                "Acknowledge the current state and re-anchor (recorded)"), false);
        ack.setEnabled(!store.chainVerifying);
        ack.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                confirmDialog(L.s("إقرار بمرساة النزاهة", "Acknowledge integrity anchor"),
                        Logic.ackSealWithoutLogLine(
                                store.doc.events.size(),
                                store.doc.liveSession() != null)
                            ? L.s("السجل ممتلئ فلا مكان لسطر إقرار؛ ستُثبّت المرساة على الحالة الحالية بعد فحص السلسلة. هل أنت متأكد؟",
                                "The log is full, so no acknowledgement line fits; the anchor will be set to the current state after the chain is verified. Are you sure?")
                            : L.s("سيُسجّل إقرارك في السجل وتُثبّت المرساة على الحالة الحالية. هل أنت متأكد؟",
                                "Your acknowledgement will be entered in the log and the anchor set to the current state. Are you sure?"),
                        new Runnable() {
                            @Override public void run() {
                                // Chain verification and the save run
                                // off the UI thread; only the result
                                // is posted back.
                                ack.setEnabled(false);
                                Thread t = new Thread(new Runnable() {
                                    @Override public void run() {
                                        final boolean ok =
                                                store.acknowledgeAnchor(
                                                        System.currentTimeMillis());
                                        runOnUiThread(new Runnable() {
                                            @Override public void run() {
                                                if (!ok) saveFailedToast();
                                                refresh();
                                            }
                                        });
                                    }
                                }, "anchor-ack");
                                t.setDaemon(true);
                                t.start();
                            }
                        });
            }
        });
        c.addView(ack);
        content.addView(c);
    }

    // ------------------------------------------------------------ today
    private void todayScreen() {
        long now = System.currentTimeMillis();
        anchorBanner();
        if (store.anchorStale) {
            LinearLayout c = Ui.card(this, L.s("مرساة النزاهة بانتظار إعادة الكتابة",
                    "Integrity anchor awaiting rewrite"));
            c.addView(Ui.body(this, L.s(
                    "حُفظت البيانات، لكن إعادة كتابة مرساة النزاهة لم تنجح بعد. ستُعاد محاولتها عند الحفظ أو الفتح التالي؛ لا شيء مطلوب منك.",
                    "The data was saved, but rewriting the integrity anchor has not succeeded yet. It is retried on the next save or open; nothing is required of you.")));
            content.addView(c);
        }
        if (store.chainVerifying) {
            LinearLayout c = Ui.card(this, L.s("فحص سلسلة النزاهة جارٍ",
                    "Integrity chain verification running"));
            c.addView(Ui.body(this, L.s(
                    "سجلّك كبير، فيُفحص في الخلفية. لن تُختم المرساة ولن يُقبل إقرار بها حتى ينتهي الفحص؛ لا شيء مطلوب منك.",
                    "Your record is large, so it is verified in the background. The anchor is not sealed and no acknowledgement is accepted until verification finishes; nothing is required of you.")));
            content.addView(c);
        }
        if (store.aiKeyOrphaned) {
            LinearLayout c = Ui.card(this, L.s("مفتاح ذكاء اصطناعي لم يُحذف",
                    "AI key not deleted"));
            c.addView(Ui.body(this, L.s(
                    "الاستيراد أو البدء الجديد نجح، لكن حذف مفتاح الذكاء الاصطناعي القديم فشل. لا ربط قائمًا، والمفتاح باقٍ على الجهاز؛ أعد حذفه بفك الربط من الإعدادات.",
                    "Import or start-fresh succeeded, but deleting the old AI key failed. No link is active and the key remains on the device; delete it by unlinking in Settings.")));
            content.addView(c);
        }
        if (store.tombstoneFailureUnrecorded) {
            LinearLayout c = Ui.card(this, L.s(
                    "شاهد إغلاق تالف لم يُسجّل بعد",
                    "Corrupt close witness not yet recorded"));
            c.addView(Ui.body(this, L.s(
                    "وُجد ملف شاهد إغلاق تالف، لكن سجل الأحداث عند حدّه فلم يُكتب سطر الفشل بعد. الملف محفوظ ولم يُحذف، وسيُسجّل الفشل عند أول حفظ يجد مكانًا في السجل. لا شيء مطلوب منك الآن.",
                    "A corrupt close-witness file was found, but the event log is at its limit so the failure line has not been written yet. The file is kept, not deleted, and the failure will be recorded at the first save with room in the log. Nothing is required of you now.")));
            content.addView(c);
        }
        if (store.durabilityWarning) {
            LinearLayout c = Ui.card(this, L.s("تحذير متانة الحفظ",
                    "Save durability warning"));
            c.addView(Ui.body(this, L.s(
                    "حُفظت البيانات، لكن مزامنة مجلد الملفات لم تنجح؛ انقطاع طاقة مفاجئ قد يفقد آخر حفظ. لا شيء مطلوب منك الآن.",
                    "The data was saved, but syncing the files directory failed; a sudden power loss could lose the last save. Nothing is required of you now.")));
            content.addView(c);
        }
        if (Notify.channelsMuted(this)) {
            LinearLayout c = Ui.card(this, L.s("قنوات الإشعار مخفّضة",
                    "Notification channels lowered"));
            c.addView(Ui.body(this, L.s(
                    "أهمية قناة إشعارات المراقب مخفّضة في إعدادات النظام، فقد لا تسمع النداءات. ارفع أهميتها من إعدادات التطبيق.",
                    "The Proctor notification channel importance is lowered in system Settings, so calls may be silent. Raise it in the app settings.")));
            content.addView(c);
        }
        String growth = Logic.docGrowthState(store.doc);
        if (!"ok".equals(growth)) {
            LinearLayout c = Ui.card(this, L.s("حجم السجل يقترب من حدّه",
                    "Record size approaching its limit"));
            c.addView(Ui.body(this, "blocked".equals(growth)
                    ? L.s("بلغ السجل حد النمو الآمن: لن تُنشأ جلسات جديدة حتى تصدّر نسخة احتياطية. إغلاق الجلسة الحية والتصدير يعملان دائمًا، ولن يُقفل عليك شيء.",
                            "The record reached its safe growth limit: no new sessions will be created until you export a backup. Closing a live session and exporting always work; nothing locks you out.")
                    : L.s("سجلك كبير. صدّر نسخة احتياطية قريبًا؛ عند حد النمو تتوقف الجلسات الجديدة فقط، ويبقى الإغلاق والتصدير متاحين دائمًا.",
                            "Your record is large. Export a backup soon; at the growth limit only new sessions stop, while closing and exporting always remain available.")));
            content.addView(c);
        }
        if (store.lastSaveFailed) {
            LinearLayout c = Ui.card(this, L.s("تعذّر الحفظ", "Save failed"));
            c.addView(Ui.body(this, L.s(
                    "آخر محاولة حفظ لم تنجح. ما تراه قد لا يكون محفوظًا على الجهاز بعد.",
                    "The last save did not succeed. What you see may not be persisted on the device yet.")));
            content.addView(c);
        }
        if (store.recoveredFromBackup) {
            LinearLayout c = Ui.card(this, L.s("استُعيدت البيانات من النسخة الاحتياطية",
                    "Data restored from the backup copy"));
            c.addView(Ui.body(this, L.s(
                    "الملف الرئيسي كان تالفًا، فاستُخدمت النسخة الاحتياطية المحلية. راجع جلساتك الأخيرة.",
                    "The main file was corrupt, so the local backup copy was used. Check your recent sessions.")));
            content.addView(c);
        }
        if (store.chainBrokenSeq >= 0) {
            LinearLayout c = Ui.card(this, L.s("سلسلة النزاهة مكسورة",
                    "Integrity chain broken"));
            c.addView(Ui.body(this, L.s(
                    "سجل النزاهة لا يطابق بصماته عند الحدث رقم " + store.chainBrokenSeq
                            + ". لم يُصلح شيء بصمت؛ هذا ما وُجد كما هو.",
                    "The integrity log does not match its hashes at event "
                            + store.chainBrokenSeq + ". Nothing was silently repaired.")));
            content.addView(c);
        }
        if (store.doc.areas.isEmpty()) {
            LinearLayout c = Ui.card(this, L.s("أهلًا بك في القاعة", "Welcome to the hall"));
            c.addView(Ui.body(this, L.s(
                    "المراقب أداة تركيز صارمة تثبتها لنفسك: تُعلن القواعد قبل الجلسة، وتحظر ما اخترته، وتسجّل ما حدث فعلًا، وتفحص طلبات الخروج المبكر بدل زر خروج، وتغلق كل جلسة بمحضر مكتوب. لا يسجّل محتوى الشاشة ولا الرسائل ولا الملفات ولا الموقع. مكالمات الطوارئ لا تنتظر أبدًا.",
                    "Djn Proctor is a strict focus tool you install for yourself: it announces the rules before a session, blocks what you chose, records what actually happened, examines early-exit requests instead of offering an exit button, and closes every session with a written record. It never records screen content, messages, files, or location. Emergency calls never wait.")));
            Button b = Ui.button(this, L.s("أنشئ أول مجال", "Create your first area"), true);
            b.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    tab = "areas"; buildShell(); refresh();
                    Manage.areaDialog(MainActivity.this, null);
                }
            });
            c.addView(b);
            content.addView(c);
        }

        Model.Session live = store.doc.liveSession();
        if (live != null) {
            LinearLayout c = Ui.card(this, L.s("جلسة جارية", "Session in progress"));
            Model.Area area = store.doc.area(live.areaId);
            c.addView(Ui.body(this, (area != null ? area.name : "") + " — " + live.goalText));
            c.addView(Ui.gold(this, L.stateName(live.state) + " · "
                    + L.s("المتبقي ", "remaining ")
                    + Engine.fmtDuration(Engine.focusRemainingMs(live))));
            Button b = Ui.button(this, L.s("ادخل القاعة", "Enter the hall"), true);
            final String id = live.id;
            b.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { go("session", id); }
            });
            c.addView(b);
            content.addView(c);
        }

        // nightly report card after 21:00
        Calendar cal = Calendar.getInstance();
        if (cal.get(Calendar.HOUR_OF_DAY) >= 21) {
            long from = Engine.startOfDay(now);
            Logic.Report rep = Logic.report(eventIndex(), store.doc, from,
                    Logic.addCalendarDays(from, 1, TimeZone.getDefault()));
            if (rep.planned > 0) {
                LinearLayout c = Ui.card(this, L.s("تقرير الليلة", "Nightly report"));
                c.addView(Ui.body(this, reportLine(rep)));
                content.addView(c);
            }
        }

        LinearLayout today = Ui.card(this, L.s("جلسات اليوم", "Today's sessions"));
        long from = Engine.startOfDay(now);
        long tomorrow = Logic.addCalendarDays(from, 1, TimeZone.getDefault());
        List<Model.Session> list = new ArrayList<Model.Session>();
        for (Model.Session s : store.sessionsSnapshot()) {
            if (s.plannedStart >= from && s.plannedStart < tomorrow) list.add(s);
        }
        sortByPlanned(list);
        if (list.isEmpty()) {
            today.addView(Ui.muted(this, L.s(
                    "لا جلسات اليوم. أنشئ جلسة الآن أو ضع قاعدة في الجدول.",
                    "No sessions today. Create one now or set a schedule rule.")));
        }
        int todayShown = 0;
        for (Model.Session s : list) {
            if (todayShown++ >= 50) {
                today.addView(Ui.muted(this, L.s(
                        "وعناصر أخرى لم تُعرض هنا.",
                        "And more items not shown here.")));
                break;
            }
            today.addView(sessionRow(s));
        }
        Button add = Ui.button(this, L.s("جلسة جديدة", "New session"), true);
        add.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { newSessionDialog(); }
        });
        today.addView(add);
        content.addView(today);

        LinearLayout upcoming = Ui.card(this, L.s("القادم", "Coming up"));
        List<Model.Session> next = new ArrayList<Model.Session>();
        for (Model.Session s : store.sessionsSnapshot()) {
            if ("scheduled".equals(s.state) && s.plannedStart >= tomorrow) next.add(s);
        }
        sortByPlanned(next);
        if (next.isEmpty()) {
            upcoming.addView(Ui.muted(this, L.s("لا شيء مجدول بعد اليوم.",
                    "Nothing scheduled beyond today.")));
        }
        int shown = 0;
        for (Model.Session s : next) {
            if (shown++ >= 7) break;
            upcoming.addView(sessionRow(s));
        }
        content.addView(upcoming);

        LinearLayout recent = Ui.card(this, L.s("محاضر أخيرة", "Recent records"));
        List<Model.Session> closed = new ArrayList<Model.Session>();
        for (Model.Session s : store.sessionsSnapshot()) if (s.isClosed()) closed.add(s);
        Collections.sort(closed, new Comparator<Model.Session>() {
            @Override public int compare(Model.Session a, Model.Session b) {
                return Long.compare(b.plannedStart, a.plannedStart);
            }
        });
        if (closed.isEmpty()) {
            recent.addView(Ui.muted(this, L.s("لا محاضر بعد. أول جلسة ستكتب أول سطر.",
                    "No records yet. The first session writes the first line.")));
        }
        shown = 0;
        for (Model.Session s : closed) {
            if (shown++ >= 7) break;
            recent.addView(sessionRow(s));
        }
        content.addView(recent);
    }

    String reportLine(Logic.Report rep) {
        StringBuilder b = new StringBuilder();
        b.append(L.s("مخطط ", "Planned ")).append(rep.planned)
         .append(L.s(" · اكتمل ", " · completed ")).append(rep.completed)
         .append(L.s(" · انقطع ", " · broken ")).append(rep.broken)
         .append(L.s(" · فات ", " · missed ")).append(rep.missed)
         .append(L.s(" · تركيز ", " · focus ")).append(rep.focusMinutes)
         .append(L.s(" دقيقة · محاولات ", " min · attempts ")).append(rep.attempts);
        if (rep.avgFocus >= 0) {
            b.append(L.s(" · متوسط التركيز ", " · avg focus "))
             .append(Math.round(rep.avgFocus));
        }
        if (rep.avgIntegrity >= 0) {
            b.append(L.s(" · متوسط النزاهة ", " · avg integrity "))
             .append(Math.round(rep.avgIntegrity));
        }
        return b.toString();
    }

    void sortByPlanned(List<Model.Session> list) {
        Collections.sort(list, new Comparator<Model.Session>() {
            @Override public int compare(Model.Session a, Model.Session b) {
                return Long.compare(a.plannedStart, b.plannedStart);
            }
        });
    }

    View sessionRow(final Model.Session s) {
        LinearLayout item = Ui.column(this);
        item.setBackground(Ui.rounded(this, Ui.PANEL2, Ui.BORDER, 12));
        item.setPadding(Ui.dp(this, 12), Ui.dp(this, 10), Ui.dp(this, 12), Ui.dp(this, 10));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, Ui.dp(this, 4), 0, Ui.dp(this, 4));
        item.setLayoutParams(lp);
        Model.Area area = store.doc.area(s.areaId);
        item.addView(Ui.body(this, Engine.fmtClock(s.plannedStart) + " · "
                + (area != null ? area.name : L.s("مجال محذوف", "Deleted area"))
                + " · " + L.templateName(store.doc.template(s.templateId))));
        item.addView(Ui.muted(this, s.goalText));
        String state = L.stateName(s.state);
        if (s.focusScore != null) {
            state += L.s(" · تركيز ", " · focus ") + s.focusScore
                    + L.s(" · نزاهة ", " · integrity ") + s.integrityScore;
        }
        item.addView(Ui.gold(this, state));
        item.setContentDescription(Ui.clean(state + " " + s.goalText));
        item.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (s.isClosed()) go("record", s.id);
                else if (s.isLive() && !"checkin".equals(s.state)) go("session", s.id);
                else go("checkin", s.id);
            }
        });
        return item;
    }

    // ------------------------------------------------------ new session
    void newSessionDialog() {
        if (store.doc.areas.isEmpty()) {
            toast(L.s("أنشئ مجالًا أولًا.", "Create an area first."));
            tab = "areas"; buildShell(); refresh();
            return;
        }
        if (store.doc.liveSession() != null) {
            toast(L.s("هناك جلسة جارية. أغلقها أولًا.", "A session is running. Close it first."));
            return;
        }
        if (activeAreas().isEmpty()) {
            toast(L.s("كل المجالات مؤرشفة؛ ألغِ أرشفة مجال أو أنشئ مجالًا جديدًا. لا جلسة على مجال مؤرشف.",
                    "Every area is archived; unarchive one or create a new area. No session runs on an archived area."));
            return;
        }
        if (!Logic.canCreateSession(store.doc)) {
            toast(L.s("بلغ السجل حد الجلسات أو حد النمو الآمن؛ صدّر نسخة احتياطية أولًا. إغلاق جلسة حية والتصدير يبقيان متاحين.",
                    "The record reached the session cap or safe growth limit; export a backup first. Closing a live session and exporting remain available."));
            return;
        }
        LinearLayout form = Ui.column(this);
        form.setPadding(Ui.dp(this, 20), Ui.dp(this, 8), Ui.dp(this, 20), Ui.dp(this, 8));
        final List<Model.Area> nsAreas = activeAreas();
        List<String> nsAreaIds = new ArrayList<String>();
        for (Model.Area x : nsAreas) nsAreaIds.add(x.id);
        List<String> nsTplIds = new ArrayList<String>();
        for (Model.Template x : store.templatesSnapshot()) nsTplIds.add(x.id);
        final Spinner areaSpin = spinner(areaNames(),
                L.s("اختيار المجال", "Choose the area"));
        registerSpinnerValues(areaSpin, nsAreaIds);
        areaSpin.setTag("draft:ns:new:area");
        final Spinner tplSpin = spinner(templateNames(),
                L.s("اختيار القالب", "Choose the template"));
        registerSpinnerValues(tplSpin, nsTplIds);
        tplSpin.setTag("draft:ns:new:tpl");
        form.addView(Ui.muted(this, L.s("المجال", "Area")));
        form.addView(areaSpin);
        form.addView(Ui.muted(this, L.s("القالب", "Template")));
        form.addView(tplSpin);
        final EditText goal = Ui.input(this,
                L.s("هدف قابل للقياس: ماذا ستُنهي؟", "Measurable goal: what will you finish?"),
                "", false);
        Ui.limit(goal, 100_000);
        goal.setTag("draft:ns:new:goal");
        form.addView(goal);
        final EditText minutes = Ui.input(this,
                L.s("مدة التركيز بالدقائق (فارغ = مدة القالب)",
                    "Focus minutes (empty = template length)"), "", false);
        minutes.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        minutes.setTag("draft:ns:new:minutes");
        form.addView(minutes);
        final RadioGroup when = new RadioGroup(this);
        when.setTag("draft:ns:new:when");
        RadioButton nowBtn = radio(L.s("الآن", "Now"), true);
        nowBtn.setId(1401);
        RadioButton laterBtn = radio(L.s("لاحقًا اليوم", "Later today"), false);
        laterBtn.setId(1402);
        when.addView(nowBtn);
        when.addView(laterBtn);
        form.addView(when);
        final int[] startMinute = {-1};
        String savedStart = draftTextValue("draft:ns:new:time");
        if (savedStart != null) {
            try {
                int v = Integer.parseInt(savedStart);
                if (v >= 0 && v < 1440) startMinute[0] = v;
            } catch (Exception ignored) { }
        }
        final Button pickTime = Ui.smallButton(this, startMinute[0] >= 0
                ? L.s("وقت البدء: ", "Start time: ")
                        + String.format(java.util.Locale.US, "%02d:%02d",
                                startMinute[0] / 60, startMinute[0] % 60)
                : L.s("اختر وقت البدء", "Pick start time"));
        pickTime.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                Calendar c = Calendar.getInstance();
                int initial = startMinute[0] >= 0
                        ? startMinute[0]
                        : c.get(Calendar.HOUR_OF_DAY) * 60
                                + c.get(Calendar.MINUTE);
                Ui.showTimePicker(MainActivity.this, initial,
                        new TimePickerDialog.OnTimeSetListener() {
                            @Override public void onTimeSet(android.widget.TimePicker view,
                                                          int h, int m) {
                                startMinute[0] = h * 60 + m;
                                putDraftText("draft:ns:new:time",
                                        String.valueOf(startMinute[0]));
                                pickTime.setText(L.s(
                                        "وقت البدء: ", "Start time: ")
                                        + String.format(
                                                java.util.Locale.US,
                                                "%02d:%02d", h, m));
                                laterBtn.setChecked(true);
                            }
                        });
            }
        });
        form.addView(pickTime);
        bindDialogDrafts(form);
        Ui.showSecureForm(new AlertDialog.Builder(this)
                .setTitle(L.s("جلسة جديدة", "New session"))
                .setView(scrollWrap(form))
                .setPositiveButton(L.s("أنشئ", "Create"), null)
                    .setNegativeButton(L.s("إلغاء", "Cancel"), null), form, new Ui.FormAction() {
                        @Override public boolean onPositive(AlertDialog dialog) {
                        Model.Area area = store.doc.area(
                                selectedSpinnerValue(areaSpin));
                        Model.Template tpl = store.doc.template(
                                selectedSpinnerValue(tplSpin));
                        if (area == null || area.archived || tpl == null) {
                            toast(L.s("اختيار غير صالح؛ لم تُنشأ الجلسة.",
                                    "Invalid selection; no session was created."));
                            return false;
                        }
                        String g = Logic.trimText(goal.getText().toString());
                        if (g.isEmpty()) g = Logic.trimText(area.goal);
                        if (g.length() > 100_000) {
                            toast(L.s("الهدف طويل جدًا.", "The goal is too long."));
                            return false;
                        }
                        if (g.isEmpty() || !Logic.hasVisibleText(g)
                                || Logic.hasBidiControls(g)) {
                            toast(L.s("الهدف القابل للقياس إلزامي ومرئي وبلا محارف اتجاه خفية؛ لا جلسة بلا هدف مكتوب.",
                                    "A measurable, visible goal with no hidden direction controls is required; no session without a written goal."));
                            return false;
                        }
                        if (!Logic.canCreateSession(store.doc)
                                || !Logic.largeFieldEditAllowed(store.doc, "", g)) {
                            toast(L.s("بلغ السجل حد الجلسات أو الحجم الآمن؛ لم تُنشأ الجلسة. صدّر نسخة احتياطية أولًا.",
                                    "The record reached the session or safe-size limit; no session was created. Export a backup first."));
                            return false;
                        }
                        int mins = tpl.focusMinutes;
                        String minsText = Logic.trimText(minutes.getText().toString());
                        if (!minsText.isEmpty()) {
                            try { mins = Math.max(1, Math.min(1440, Integer.parseInt(minsText))); }
                            catch (NumberFormatException ignored) { }
                        }
                        long now = System.currentTimeMillis();
                        long planned = now;
                        if (laterBtn.isChecked() && startMinute[0] >= 0) {
                            planned = Logic.wallTimeMs(
                                    Logic.dayStartMs(now,
                                            TimeZone.getDefault()),
                                    startMinute[0], TimeZone.getDefault());
                            if (planned < now) planned = now;
                        }
                        Model.Session s = new Model.Session();
                        s.areaId = area.id;
                        s.templateId = tpl.id;
                        s.goalText = g;
                        s.plannedStart = planned;
                        s.plannedMinutes = mins;
                        synchronized (Store.docLock()) {
                            if (store.doc.area(area.id) != area
                                    || store.doc.template(tpl.id) != tpl
                                    || store.doc.liveSession() != null
                                    || !Logic.canCreateSession(store.doc)
                                    || !Logic.canAppendEvent(store.doc,
                                            "session_scheduled",
                                            "source=manual")) {
                                toast(L.s("تغيّرت البيانات أو بلغ السجل حدّه؛ لم تُنشأ الجلسة.",
                                        "The data changed or the record reached its limit; no session was created."));
                                return false;
                            }
                            store.doc.sessions.add(s);
                            Model.Event ev = Logic.appendEvent(store.doc,
                                    "session_scheduled", s.id,
                                    "source=manual", now);
                            if (ev == null || !saveChecked()) {
                                store.doc.sessions.remove(s);
                                if (ev != null) Logic.removeEventForRollback(store.doc, ev);
                                refresh(); return false;
                            }
                        }
                        clearDraftPrefix("draft:ns:new:");
                        Engine.scheduleAll(MainActivity.this, store);
                        ProctorWidget.updateAll(MainActivity.this);
                        if (planned <= now + Logic.MIN) go("checkin", s.id);
                        else { tab = "today"; go("tabs", null); }
                        return true;
                        }
                    });

    }

    List<Model.Area> activeAreas() {
        List<Model.Area> out = new ArrayList<Model.Area>();
        for (Model.Area a : store.areasSnapshot()) if (!a.archived) out.add(a);
        return out;
    }
    List<String> areaNames() {
        List<String> out = new ArrayList<String>();
        for (Model.Area a : activeAreas()) out.add(a.name);
        return out;
    }
    List<String> templateNames() {
        List<String> out = new ArrayList<String>();
        for (Model.Template t : store.templatesSnapshot()) {
            out.add(L.templateName(t) + " (" + t.focusMinutes + "/" + t.breakMinutes + ")");
        }
        return out;
    }
    Spinner spinner(List<String> items) {
        return spinner(items, null);
    }
    Spinner spinner(List<String> items, String purpose) {
        Spinner sp = new Spinner(this);
        List<String> cleanItems = new ArrayList<String>();
        for (String item : items) cleanItems.add(Ui.clean(item));
        ArrayAdapter<String> ad = new ArrayAdapter<String>(this,
                android.R.layout.simple_spinner_item, cleanItems);
        ad.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        sp.setAdapter(ad);
        sp.setMinimumHeight(Ui.dp(this, 48));
        sp.setMinimumWidth(Ui.dp(this, 48));
        // A screen reader hears what this choice is for, not
        // only the current value.
        sp.setContentDescription(purpose != null ? Ui.clean(purpose)
                : L.s("اختيار من قائمة", "Choose from a list"));
        if (purpose != null) sp.setPrompt(Ui.clean(purpose));
        return sp;
    }
    RadioButton radio(String label, boolean checked) {
        RadioButton r = new RadioButton(this);
        r.setText(Ui.clean(label));
        r.setTextColor(Ui.TEXT);
        r.setChecked(checked);
        r.setMinHeight(Ui.dp(this, 48));
        r.setMinWidth(Ui.dp(this, 48));
        return r;
    }
    CheckBox check(String label) {
        CheckBox c = new CheckBox(this);
        c.setText(Ui.clean(label));
        c.setTextColor(Ui.TEXT);
        c.setMinHeight(Ui.dp(this, 48));
        c.setMinWidth(Ui.dp(this, 48));
        return c;
    }
    ScrollView scrollWrap(View inner) {
        ScrollView sv = new ScrollView(this);
        sv.addView(inner);
        return sv;
    }

    // ------------------------------------------------------------ check-in
    private void checkinScreen() {
        final Model.Session s = store.doc.session(focusSessionId);
        if (s == null) { go("tabs", null); return; }
        Engine.advance(this, store, System.currentTimeMillis());
        if (s.isClosed()) { go("record", s.id); return; }
        if ("scheduled".equals(s.state)
                && !Engine.startCheckin(this, store, s, System.currentTimeMillis())) {
            Model.Session other = store.doc.otherLiveSession(s.id);
            LinearLayout c = Ui.card(this, L.s("تسجيل الحضور مرفوض", "Check-in refused"));
            long nowMs = System.currentTimeMillis();
            c.addView(Ui.body(this, other != null
                    ? L.s("هناك جلسة حية واحدة بالفعل. أغلقها أولًا؛ لا تسجيل حضور ثانٍ.",
                            "One live session already exists. Close it first; no second check-in.")
                    : s.plannedStart - nowMs > 30 * Logic.MIN
                    ? L.s("مبكر جدًا: لا يبدأ تسجيل الحضور قبل الموعد بأكثر من ثلاثين دقيقة.",
                            "Too early: check-in does not open more than thirty minutes before the planned start.")
                    : !Logic.canAppendEvent(store.doc, "checkin_started")
                    ? L.s("بلغ سجل الأحداث حدّه مع احتياطي الإغلاق؛ لا تسجيل حضور جديد حتى تصدّر نسخة. إغلاق جلسة حية والتصدير يبقيان متاحين.",
                            "The event log reached its limit with the close reserve held back; no new check-in until you export a backup. Closing a live session and exporting remain available.")
                    : L.s("انتهت مهلة تسجيل الحضور أو الحالة لا تسمح به.",
                            "The check-in window has expired or the state does not allow it.")));
            if (other != null) {
                Button goLive = Ui.button(this, L.s("إلى الجلسة الحية", "To the live session"), true);
                goLive.setOnClickListener(new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        go("checkin".equals(other.state) ? "checkin" : "session", other.id);
                    }
                });
                c.addView(goLive);
                Button emergency = Ui.dangerButton(this,
                        L.s("طوارئ — سلامة أو صحة", "Emergency — safety or health"));
                emergency.setOnClickListener(new View.OnClickListener() {
                    @Override public void onClick(View v) { emergencyDialog(other); }
                });
                c.addView(emergency);
            }
            if ("scheduled".equals(s.state)) {
                Button cancelFuture = Ui.dangerButton(this, L.s(
                        "إلغاء هذه الجلسة المستقبلية بسجل",
                        "Cancel this future session with a record"));
                cancelFuture.setOnClickListener(new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        confirmDialog(L.s("إلغاء الجلسة", "Cancel session"),
                                L.s("سيُسجّل الإلغاء في المحضر وتُلغى منبهاتها. هل أنت متأكد؟",
                                        "The cancellation will be recorded and its alarms cancelled. Are you sure?"),
                                new Runnable() {
                                    @Override public void run() {
                                        if (Engine.closeSession(
                                                MainActivity.this, store, s,
                                                "cancelled", "session_cancelled",
                                                System.currentTimeMillis())) {
                                            Engine.cancelAlarms(
                                                    MainActivity.this, s.id);
                                            go("record", s.id);
                                        } else {
                                            toast(L.s("رفض المحرك الإلغاء في هذه الحالة.",
                                                    "The engine refused cancellation in this state."));
                                            refresh();
                                        }
                                    }
                                });
                    }
                });
                c.addView(cancelFuture);
            }
            content.addView(c);
            return;
        }
        if (!"checkin".equals(s.state)) { go("session", s.id); return; }
        Model.Area area = store.doc.area(s.areaId);
        Model.Template tpl = store.doc.template(s.templateId);
        LinearLayout c = Ui.card(this, L.s("تسجيل الحضور", "Check-in"));
        c.addView(Ui.body(this, L.s(
                "قبل أن تبدأ، تُعلن القواعد: المجال «" + (area != null ? area.name : "")
                        + "»، الهدف «" + s.goalText + "»، المدة " + s.plannedMinutes
                        + " دقيقة تركيز بقالب " + L.templateName(tpl)
                        + ". أثناء الجلسة تُقفل القوائم، وتُسجّل محاولات التشتت، ولا خروج مبكر إلا بفحص طلب أو طوارئ.",
                "Before you begin, the rules are announced: area \""
                        + (area != null ? area.name : "") + "\", goal \"" + s.goalText
                        + "\", " + s.plannedMinutes + " focus minutes, template "
                        + L.templateName(tpl)
                        + ". During the session the lists lock, distraction attempts are recorded, and there is no early exit except an examined request or an emergency.")));
        content.addView(c);

        LinearLayout lists = Ui.card(this, L.s("ما سيُحظر وما سيمر", "What will be blocked, what will pass"));
        if (area != null) {
            lists.addView(Ui.muted(this, L.s("تطبيقات محظورة: ", "Blocked apps: ")
                    + (area.blockedApps.isEmpty() ? L.s("لا شيء", "none")
                            : joinApps(area.blockedApps))));
            lists.addView(Ui.muted(this, L.s(
                    "تُحظر افتراضيًا أثناء الجلسة: إعدادات النظام والمثبّت ومتحكم الصلاحيات، حتى لو أُدرجت في المسموح. الهاتف والطوارئ يمران دائمًا، حتى لو أُدرج الهاتف في المحظور.",
                    "Blocked by default during the session: system Settings, the installer and the permission controller, even if listed as allowed. The phone and emergency calls always pass, even if the phone is listed as blocked.")));
            lists.addView(Ui.muted(this, L.s("تطبيقات مسموحة دائمًا: ", "Always allowed: ")
                    + (area.allowedApps.isEmpty() ? L.s("الهاتف فقط", "the phone only")
                            : joinApps(area.allowedApps) + L.s(" + الهاتف", " + the phone"))));
            if (!area.blockedSites.isEmpty()) {
                lists.addView(Ui.muted(this, L.s(
                        "مواقع على قائمة المجال: " + join(area.blockedSites)
                                + ". على أندرويد لا تُحظر المواقع نفسها؛ احظر تطبيق المتصفح إن أردت إغلاقها.",
                        "Sites on the area list: " + join(area.blockedSites)
                                + ". On Android the sites themselves are not blocked; block the browser app to close them.")));
            }
        }
        content.addView(lists);

        LinearLayout perms = Ui.card(this, L.s("التحقق من الصلاحيات", "Permission check"));
        boolean accOn = Perms.accessibilityOn(this);
        perms.addView(Ui.body(this, (accOn ? "✓ " : "✗ ")
                + L.s("خدمة الحظر (إمكانية الوصول)", "Blocking service (accessibility)")));
        boolean heartbeatFresh = ProctorAccessibilityService.heartbeatFresh();
        perms.addView(Ui.live(Ui.body(this, (heartbeatFresh ? "✓ " : "✗ ")
                + L.s("خدمة الحظر تستجيب الآن (نبض حي)", "Blocking service answering now (live heartbeat)"))));
        perms.addView(Ui.muted(this, L.s(
                "حدود الحظر بصراحة: النوافذ في مساحة ثانية أو ملف عمل أو تطبيق مستنسخ أو على شاشة ثانية قد لا تصل إلى الخدمة أصلًا؛ عندها تكون الخدمة «عمياء» ولا تبدأ الجلسة، وإن حدث أثناءها سُجّل فقدان متابعة في المحضر.",
                "Blocking limits, plainly: windows in a second space, a work profile, a cloned app or on a secondary display may never reach the service; then the service is blind and the session will not start, and if it happens mid-session a monitoring loss is recorded.")));
        if (accOn && !heartbeatFresh) {
            boolean blind = ProctorAccessibilityService.heartbeatBlind();
            boolean failing = "failing".equals(
                    ProctorAccessibilityService.heartbeatState());
            perms.addView(Ui.live(Ui.muted(this, blind
                    ? L.s("خدمة الحظر متصلة لكنها لا ترى أي نافذة مرئية الآن (مساحة ثانية أو ملف عمل أو تطبيق مستنسخ أو شاشة ثانية). لن تبدأ الجلسة حتى ترى نافذة فعلية؛ عد إلى المساحة الرئيسية.",
                            "The blocking service is connected but sees no visible window now (second space, work profile, cloned app or secondary display). The session will not start until it sees a real window; return to the main space.")
                    : failing
                    ? L.s("خدمة الحظر تفشل في التقييم مرارًا ("
                                    + ProctorAccessibilityService.evalFailures()
                                    + " مرات متتالية)؛ لن تبدأ الجلسة حتى ينجح تقييم فعلي. أعد تفعيلها من إعدادات إمكانية الوصول.",
                            "The blocking service keeps failing evaluation ("
                                    + ProctorAccessibilityService.evalFailures()
                                    + " times in a row); the session will not start until a real evaluation succeeds. Re-enable it in Accessibility settings.")
                    : L.s("الخدمة مفعّلة في الإعدادات لكنها لا تستجيب؛ لن تبدأ الجلسة حتى يعود نبضها. أعد تفعيلها من إعدادات إمكانية الوصول إن بقيت صامتة.",
                            "The service is enabled in Settings but not answering; the session will not start until its heartbeat returns. Re-enable it in Accessibility settings if it stays silent."))));
        }
        if (!accOn) {
            perms.addView(Ui.muted(this, L.s(
                    "بدونها لن تبدأ الجلسة أصلًا: خدمة الحظر شرط بدء.",
                    "Without it the session will not start at all: the blocking service is a condition of starting.")));
            Button b = Ui.smallButton(this, L.s("اشرح وفعّل", "Explain and enable"));
            b.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { Manage.explainAccessibility(MainActivity.this); }
            });
            perms.addView(b);
        }
        boolean dnd = Perms.dndAccess(this);
        perms.addView(Ui.body(this, (dnd ? "✓ " : "— ")
                + L.s("عدم الإزعاج أثناء الجلسة (الإعداد ", "Do Not Disturb during the session (setting ")
                + (store.doc.settings.dndDuringSession
                        ? L.s("مفعّل", "on") : L.s("مطفأ", "off")) + ")"));
        if (!dnd && store.doc.settings.dndDuringSession) {
            perms.addView(Ui.muted(this, L.s(
                    "اختياري: بدونه تصل الإشعارات كالمعتاد.",
                    "Optional: without it notifications arrive as usual.")));
            Button b = Ui.smallButton(this, L.s("اشرح وفعّل", "Explain and enable"));
            b.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { Manage.explainDnd(MainActivity.this); }
            });
            perms.addView(b);
        }
        boolean notif = Perms.notificationsOn(this);
        perms.addView(Ui.body(this, (notif ? "✓ " : "✗ ")
                + L.s("إشعارات التذكير والنداء", "Reminder notifications")));
        if (!notif) {
            Button b = Ui.smallButton(this, L.s("اسمح بالإشعارات", "Allow notifications"));
            b.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { askNotifications(); }
            });
            perms.addView(b);
        }
        boolean exact = Perms.exactAlarms(this);
        perms.addView(Ui.body(this, (exact ? "✓ " : "— ")
                + L.s("المنبهات الدقيقة للنداء في موعده", "Exact alarms for on-time calls")));
        content.addView(perms);

        LinearLayout confirm = Ui.card(this, L.s("إقرار", "Declaration"));
        final EditText goalEdit = Ui.input(this,
                L.s("الهدف القابل للقياس", "Measurable goal"), s.goalText, false);
        goalEdit.setTag("draft:checkin-goal:" + s.id);
        Ui.limit(goalEdit, 100_000);
        confirm.addView(goalEdit);
        final CheckBox goalOk = check(L.s(
                "الهدف واضح وقابل للقياس، وأعرف بمَ سأحكم على إتمامه.",
                "The goal is clear and measurable; I know how I will judge it done."));
        final CheckBox toolsOk = check(L.s(
                "أدواتي جاهزة: ماء، مواد، وشاحن إن لزم.",
                "My tools are ready: water, materials, charger if needed."));
        goalOk.setTag("draft:checkin-goalok:" + s.id);
        toolsOk.setTag("draft:checkin-toolsok:" + s.id);
        confirm.addView(goalOk);
        confirm.addView(toolsOk);
        final Button start = Ui.button(this, L.s("ابدأ الجلسة — تُقفل القاعة",
                "Begin the session — the hall locks"), true);
        start.setEnabled(false);
        start.setAlpha(0.5f);
        final Runnable gateRun = new Runnable() {
            @Override public void run() {
                boolean ok = goalOk.isChecked() && toolsOk.isChecked()
                        && Logic.hasVisibleText(goalEdit.getText().toString());
                start.setEnabled(ok);
                start.setAlpha(ok ? 1f : 0.5f);
            }
        };
        checkinGate = gateRun;
        View.OnClickListener gate = new View.OnClickListener() {
            @Override public void onClick(View v) { gateRun.run(); }
        };
        goalOk.setOnClickListener(gate);
        toolsOk.setOnClickListener(gate);
        goalEdit.addTextChangedListener(new android.text.TextWatcher() {
            @Override public void beforeTextChanged(CharSequence x, int a, int b, int c) { }
            @Override public void onTextChanged(CharSequence x, int a, int b, int c) { gateRun.run(); }
            @Override public void afterTextChanged(android.text.Editable x) { }
        });
        start.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                String g = Logic.trimText(goalEdit.getText().toString());
                if (g.isEmpty() || !Logic.hasVisibleText(g)
                        || Logic.hasBidiControls(g)) {
                    toast(L.s("الهدف القابل للقياس إلزامي ومرئي وبلا محارف اتجاه خفية.",
                            "A measurable, visible goal with no hidden direction controls is required."));
                    return;
                }
                if (!Logic.largeFieldEditAllowed(store.doc, s.goalText, g)) {
                    toast(L.s("بلغ السجل حد الحجم الآمن؛ لم يُكبّر الهدف ولم تبدأ الجلسة. قصّر الهدف أو صدّر نسخة احتياطية.",
                            "The record reached its safe-size limit; the goal was not enlarged and the session did not start. Shorten the goal or export a backup."));
                    return;
                }
                long nowMs = System.currentTimeMillis();
                String refusal = Engine.startRefusal(
                        MainActivity.this, store, s, nowMs, g);
                if (refusal != null) {
                    toast(startRefusalText(refusal, s));
                    refresh();
                    return;
                }
                if (Engine.startSession(MainActivity.this, store, s, nowMs, g)) {
                    clearDraftPrefix("draft:checkin-");
                    go("session", s.id);
                } else if (store.lastSaveFailed) {
                    saveFailedToast();
                    refresh();
                } else {
                    toast(startRefusalText(Engine.startRefusal(
                            MainActivity.this, store, s,
                            System.currentTimeMillis(), g), s));
                    refresh();
                }
            }
        });
        confirm.addView(start);
        Button back = Ui.button(this, L.s(
                "ليس بعد — عودة (يبقى تسجيل الحضور مفتوحًا حتى +30 دقيقة)",
                "Not yet — back (check-in stays open until +30 minutes)"), false);
        back.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                tab = "today"; go("tabs", null);
            }
        });
        confirm.addView(back);
        Button emergency = Ui.dangerButton(this,
                L.s("طوارئ — سلامة أو صحة", "Emergency — safety or health"));
        emergency.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { emergencyDialog(s); }
        });
        confirm.addView(emergency);
        confirm.addView(Ui.muted(this, L.s(
                "الطوارئ لا تنتظر فحصًا ولا كلمة سر، حتى من شاشة تسجيل الحضور.",
                "An emergency waits for no examination and no code, even from check-in.")));
        Button cancel = Ui.dangerButton(this, L.s("إلغاء الجلسة بسجل", "Cancel the session with a record"));
        cancel.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                confirmDialog(L.s("إلغاء الجلسة", "Cancel session"),
                        L.s("سيُسجّل الإلغاء في المحضر. هل أنت متأكد؟",
                                "The cancellation will be recorded. Are you sure?"),
                        new Runnable() {
                            @Override public void run() {
                                if (Engine.closeSession(MainActivity.this, store, s,
                                        "cancelled", "session_cancelled",
                                        System.currentTimeMillis())) {
                                    go("record", s.id);
                                } else if (store.lastSaveFailed) {
                                    saveFailedToast();
                                    refresh();
                                } else {
                                    toast(L.s("رفض المحرك الإلغاء في هذه الحالة.",
                                            "The engine refused cancellation in this state."));
                                    refresh();
                                }
                            }
                        });
            }
        });
        confirm.addView(cancel);
        content.addView(confirm);
    }

    private String startRefusalText(String refusal, Model.Session s) {
        if ("other_live".equals(refusal)) return L.s(
                "رفض البدء: هناك جلسة حية أخرى. أغلقها أولًا.",
                "Start refused: another live session exists. Close it first.");
        if ("area".equals(refusal)) return L.s(
                "رفض البدء: مجال الجلسة مفقود أو مؤرشف.",
                "Start refused: the session area is missing or archived.");
        if ("template".equals(refusal)) return L.s(
                "رفض البدء: قالب الجلسة مفقود. اختر قالبًا موجودًا أو أنشئ قالبًا جديدًا قبل البدء.",
                "Start refused: the session template is missing. Choose an existing template or create a new one before starting.");
        if ("goal".equals(refusal)) return L.s(
                "رفض البدء: الهدف فارغ أو غير مرئي.",
                "Start refused: the goal is empty or invisible.");
        if ("too_early".equals(refusal)) return L.s(
                "رفض البدء: مبكر جدًا، لا تبدأ الجلسة قبل موعدها بأكثر من ثلاثين دقيقة.",
                "Start refused: too early; a session does not start more than thirty minutes before its planned start.");
        if ("checkin_expired".equals(refusal)) return L.s(
                "رفض البدء: انتهت مهلة تسجيل الحضور.",
                "Start refused: the check-in window has expired.");
        if ("lists_conflict".equals(refusal)) {
            Model.Area area = store.doc.area(s.areaId);
            String overlap = area == null ? null : Logic.areaListOverlap(area);
            return L.s("رفض البدء: تعارض في قوائم المجال"
                            + (overlap == null ? "" : " («" + overlap + "» محظور ومسموح معًا)")
                            + ". أصلح القوائم قبل البدء.",
                    "Start refused: area lists conflict"
                            + (overlap == null ? "" : " (\"" + overlap + "\" is both blocked and allowed)")
                            + ". Fix the lists before starting.");
        }
        if ("record_full".equals(refusal)) return L.s(
                "رفض البدء: بلغ السجل حد الأحداث أو الحجم الآمن مع احتياطي الإغلاق. صدّر نسخة احتياطية؛ الإغلاق والتصدير يبقيان متاحين.",
                "Start refused: the record reached the event or safe-size limit with the close reserve held back. Export a backup; closing and exporting remain available.");
        if ("accessibility_off".equals(refusal)) return L.s(
                "رفض البدء: خدمة الحظر مطفأة، ولو كانت قائمة الحظر فارغة، لأن أبواب النظام الافتراضية تُحظر في كل جلسة حية. فعّل خدمة الحظر أولًا حتى لا يُكتب محضر نظيف فوق قاعة مفتوحة.",
                "Start refused: the blocking service is off, even with an empty block list, because the default system doors are blocked in every live session. Enable the blocking service first, so no clean record is written over an open hall.");
        if ("busy".equals(refusal)) return L.s(
                "رفض البدء: استيراد يُطبّق الآن ويستبدل البيانات. انتظر لحظات ثم ابدأ؛ العمليات الطويلة الأخرى لا تحجب البدء.",
                "Start refused: an import is being applied and replacing the data right now. Wait a moment, then start; other long operations do not block starting.");
        if ("heartbeat_blind".equals(refusal)) return L.s(
                "رفض البدء: خدمة الحظر متصلة لكنها لا ترى أي نافذة مرئية (مساحة ثانية أو ملف عمل أو تطبيق مستنسخ أو شاشة ثانية). عد إلى المساحة الرئيسية حتى ترى الخدمة نافذة فعلية.",
                "Start refused: the blocking service is connected but sees no visible window (second space, work profile, cloned app or secondary display). Return to the main space until the service sees a real window.");
        if ("heartbeat_stale".equals(refusal)) return L.s(
                "رفض البدء: خدمة الحظر مفعّلة في الإعدادات لكنها لا تستجيب الآن (لا نبض حي). أعد تفعيلها من إعدادات إمكانية الوصول ثم عد.",
                "Start refused: the blocking service is enabled in Settings but is not answering now (no live heartbeat). Re-enable it in Accessibility settings, then return.");
        return L.s("رفض المحرك بدء الجلسة في هذه الحالة.",
                "The engine refused to start in this state.");
    }

    void askNotifications() {
        Model.Session liveNow = store.doc.liveSession();
        if (liveNow != null && !"checkin".equals(liveNow.state)) {
            toast(L.s("روابط إعدادات النظام مقفلة أثناء جلسة حية.",
                    "System-settings links are locked during a live session."));
            return;
        }
        if (Build.VERSION.SDK_INT >= 33 && !Perms.notificationsOn(this)) {
            Ui.showSecure(new AlertDialog.Builder(this)
                    .setTitle(L.s("إشعارات المراقب", "Proctor notifications"))
                    .setMessage(L.s(
                            "تُستخدم الإشعارات للنداء قبل الجلسة، وعند التأخر، وعند انتهاء الاستراحة والجلسة. بدونها لن يصلك أي نداء. لا إعلانات ولا رسائل أخرى.",
                            "Notifications call you before a session, when you are late, and when a break or the session ends. Without them no call reaches you. No ads, nothing else."))
                    .setPositiveButton(L.s("اسمح", "Allow"), new DialogInterface.OnClickListener() {
                        @Override public void onClick(DialogInterface d, int w) {
                            requestPermissions(new String[]{
                                    android.Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
                        }
                    })
                    .setNegativeButton(L.s("ليس الآن", "Not now"), null)
                    );
        }
    }

    @Override public void onRequestPermissionsResult(int code, String[] perms, int[] results) {
        super.onRequestPermissionsResult(code, perms, results);
        refresh();
    }

    String join(List<String> items) {
        StringBuilder b = new StringBuilder();
        int shown = 0;
        for (String i : items) {
            if (shown++ >= 50) { b.append(L.s("، …", ", …")); break; }
            if (b.length() > 0) b.append(L.s("، ", ", "));
            b.append(i);
        }
        return b.toString();
    }
    private final java.util.Map<String, String> appLabelCache =
            new java.util.LinkedHashMap<String, String>(64, 0.75f, true) {
                @Override protected boolean removeEldestEntry(
                        java.util.Map.Entry<String, String> e) {
                    return size() > 128;
                }
            };
    String joinApps(List<String> pkgs) {
        // Resolve labels for the shown prefix only: a 1,000-entry
        // list must not resolve 1,000 packages to display fifty.
        List<String> names = new ArrayList<String>();
        int shown = Math.min(50, pkgs.size());
        for (int i = 0; i < shown; i++) names.add(appLabel(pkgs.get(i)));
        String joined = join(names);
        if (pkgs.size() > shown) {
            joined += L.s("، … (+" + (pkgs.size() - shown) + " أخرى)",
                    ", … (+" + (pkgs.size() - shown) + " more)");
        }
        return joined;
    }
    String appLabel(String pkg) {
        String cached = appLabelCache.get(pkg);
        if (cached != null) return cached;
        String label;
        try {
            PackageManager pm = getPackageManager();
            label = Ui.clean(pm.getApplicationLabel(
                    pm.getApplicationInfo(pkg, 0)).toString());
        } catch (Exception e) {
            label = pkg;
        }
        appLabelCache.put(pkg, label);
        return label;
    }

    void confirmDialog(String title, String message, final Runnable onOk) {
        Ui.showSecure(new AlertDialog.Builder(this)
                .setTitle(Ui.clean(title))
                .setMessage(Ui.clean(message))
                .setPositiveButton(L.s("نعم، متأكد", "Yes, I am sure"),
                        new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface d, int w) { onOk.run(); }
                        })
                .setNegativeButton(L.s("تراجع", "Go back"), null));
    }

    // ------------------------------------------------------------ session
    String timerText(Model.Session s, long now) {
        if ("break".equals(s.state)) {
            Model.Template t = store.doc.template(s.templateId);
            long allowed = (t != null ? t.breakMinutes : 0) * Logic.MIN;
            long left = allowed - Engine.stateElapsedMs(s);
            if (left >= 0) return Engine.fmtDuration(left);
            return "+" + Engine.fmtDuration(-left);
        }
        if ("paused".equals(s.state)) {
            return Engine.fmtDuration(Engine.stateElapsedMs(s));
        }
        return Engine.fmtDuration(Engine.focusRemainingMs(s));
    }

    private void sessionScreen() {
        final Model.Session s = store.doc.session(focusSessionId);
        if (s == null || s.isClosed()) {
            if (s != null) { go("record", s.id); return; }
            go("tabs", null); return;
        }
        if ("checkin".equals(s.state) || "scheduled".equals(s.state)) {
            go("checkin", s.id); return;
        }
        shownState = s.state;
        long now = System.currentTimeMillis();
        Model.Area area = store.doc.area(s.areaId);
        Model.Template tpl = store.doc.template(s.templateId);

        LinearLayout c = Ui.card(this, null);
        c.setGravity(Gravity.CENTER_HORIZONTAL);
        TextView state = Ui.live(Ui.gold(this, L.stateName(s.state) + " · "
                + (area != null ? area.name : "") + " · " + L.templateName(tpl)));
        state.setGravity(Gravity.CENTER);
        c.addView(state);
        timerView = Ui.text(this, timerText(s, now), Ui.TEXT, 56);
        timerView.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        timerView.setGravity(Gravity.CENTER);
        timerView.setContentDescription(L.s("الوقت المتبقي", "Time remaining"));
        c.addView(timerView);
        String caption;
        if ("break".equals(s.state)) {
            caption = L.s("استراحة مؤقتة. العودة في موعدها؛ التأخر يُسجّل.",
                    "Timed break. Return on time; lateness is recorded.");
        } else if ("paused".equals(s.state)) {
            caption = L.s("إيقاف مؤقت لسبب: " + L.pauseReasonName(s.pauseReason)
                            + " — الحد " + (tpl != null ? tpl.pauseMaxMinutes : 0) + " دقائق.",
                    "Paused for: " + L.pauseReasonName(s.pauseReason)
                            + " — limit " + (tpl != null ? tpl.pauseMaxMinutes : 0) + " minutes.");
        } else if (Engine.timeUp(s)) {
            caption = L.s("اكتمل الوقت. ضع القلم وسجّل النتيجة.",
                    "Time is complete. Pens down; record the outcome.");
        } else {
            caption = L.s("القاعة مقفلة والقوائم مقفلة حتى نهاية الجلسة.",
                    "The hall is locked and the lists are locked until the session ends.");
        }
        TextView cap = Ui.muted(this, caption);
        cap.setGravity(Gravity.CENTER);
        c.addView(cap);
        c.addView(Ui.divider(this));
        Ui.addRow(c, this, L.s("الهدف", "Goal"), s.goalText);
        Ui.addRow(c, this, L.s("تركيز منجز", "Focus done"),
                Logic.focusMinutesRounded(Engine.focusElapsedMs(s))
                        + " / " + s.plannedMinutes
                        + L.s(" دقيقة", " min"));
        Ui.addRow(c, this, L.s("محاولات تشتت", "Distraction attempts"),
                Integer.toString(eventIndex().of(s.id).count("distraction_attempt")));
        Ui.addRow(c, this, L.s("إيقافات مؤقتة", "Pauses"),
                s.pauseCount + " / " + (tpl != null ? tpl.pausesAllowed : 0));
        Ui.addRow(c, this, L.s("استراحات", "Breaks"),
                s.breaksUsed + " / " + (tpl != null ? tpl.breaksAllowed : 0));
        if (!Perms.accessibilityOn(this)) {
            c.addView(Ui.muted(this, L.s(
                    "تنبيه: خدمة الحظر متوقفة، فلا حظر الآن. فُقدانها أثناء الجلسة مسجّل في المحضر.",
                    "Notice: the blocking service is off, so nothing is blocked now. Its loss during the session is recorded.")));
        }
        content.addView(c);
        Model.ExitRequest approvedReq = approvedExitRequest(s);
        if (approvedReq != null) approvedCodeCard(s, approvedReq);

        LinearLayout actions = Ui.card(this, null);
        if ("active".equals(s.state) && Engine.timeUp(s)) {
            Button done = Ui.button(this, L.s("سجّل النتيجة وأغلق المحضر",
                    "Record the outcome and close the record"), true);
            done.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { go("outcome", s.id); }
            });
            actions.addView(done);
        }
        if ("break".equals(s.state)) {
            Button back = Ui.button(this, L.s("عدت — استأنف التركيز",
                    "I am back — resume focus"), true);
            back.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (!Engine.returnFromBreak(MainActivity.this, store, s,
                            System.currentTimeMillis())
                            && store.lastSaveFailed) saveFailedToast();
                    refresh();
                }
            });
            actions.addView(back);
        }
        if ("paused".equals(s.state)) {
            Button resume = Ui.button(this, L.s("استأنف الجلسة", "Resume the session"), true);
            resume.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (!Engine.resumeFromPause(MainActivity.this, store, s,
                            System.currentTimeMillis())
                            && store.lastSaveFailed) saveFailedToast();
                    refresh();
                }
            });
            actions.addView(resume);
        }
        if ("active".equals(s.state) && tpl != null && s.pauseCount < tpl.pausesAllowed
                && !"exam".equals(tpl.strictness) && !"exam".equals(tpl.kind)
                && !Engine.timeUp(s)) {
            Button pause = Ui.button(this, L.s("إيقاف مؤقت قصير ("
                    + (tpl.pausesAllowed - s.pauseCount) + " متبقٍ)",
                    "Short pause (" + (tpl.pausesAllowed - s.pauseCount) + " left)"), false);
            pause.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { pauseDialog(s); }
            });
            actions.addView(pause);
        }
        if (!Engine.timeUp(s) || !"active".equals(s.state)) {
            final long cooldownLeft = Engine.cooldownRemainingMs(this, s);
            Button exit = Ui.button(this, cooldownLeft > 0
                    ? L.s("طلب الخروج المبكر — انتظر " + Engine.fmtDuration(cooldownLeft),
                          "Request early exit — wait " + Engine.fmtDuration(cooldownLeft))
                    : L.s("طلب الخروج المبكر", "Request early exit"), false);
            exit.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    long n = System.currentTimeMillis();
                    if (Engine.cooldownRemainingMs(MainActivity.this, s) > 0) {
                        recordCooldownRetry(s);
                        return;
                    }
                    go("exit", s.id);
                }
            });
            actions.addView(exit);
            actions.addView(Ui.muted(this, L.s(
                    "لا زر خروج. الطلب يُفحص بأسباب مكتوبة، والقرار معلّل.",
                    "There is no exit button. The request is examined on written reasons, and the decision is explained.")));
        }
        Button emergency = Ui.dangerButton(this,
                L.s("طوارئ — سلامة أو صحة", "Emergency — safety or health"));
        emergency.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { emergencyDialog(s); }
        });
        actions.addView(emergency);
        actions.addView(Ui.muted(this, L.s(
                "الطوارئ لا تنتظر فحصًا ولا كلمة سر. الهاتف ومكالمات الطوارئ لا تُحظر أبدًا.",
                "An emergency waits for no examination and no code. The phone and emergency calls are never blocked.")));
        content.addView(actions);
    }

    private void pauseDialog(final Model.Session s) {
        final String[] reasons = {"water", "bathroom", "prayer", "stretch", "other"};
        String[] labels = new String[reasons.length];
        for (int i = 0; i < reasons.length; i++) labels[i] = L.pauseReasonName(reasons[i]);
        Model.Template tpl = store.doc.template(s.templateId);
        Ui.showSecure(new AlertDialog.Builder(this)
                .setTitle(L.s("سبب الإيقاف المؤقت", "Reason for the pause"))
                .setMessage(L.s("الحد " + (tpl != null ? tpl.pauseMaxMinutes : 0)
                                + " دقائق. ما زاد يُسجّل ويُخصم.",
                        "Limit " + (tpl != null ? tpl.pauseMaxMinutes : 0)
                                + " minutes. Excess is recorded and deducted."))
                .setItems(labels, new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) {
                        if (!Engine.pause(MainActivity.this, store, s,
                                reasons[which], System.currentTimeMillis())
                                && store.lastSaveFailed) saveFailedToast();
                        refresh();
                    }
                })
                .setNegativeButton(L.s("تراجع", "Go back"), null)
                );
    }

    void emergencyDialog(final Model.Session s) {
        LinearLayout form = Ui.column(this);
        form.setPadding(Ui.dp(this, 20), Ui.dp(this, 8), Ui.dp(this, 20), Ui.dp(this, 8));
        form.addView(Ui.body(this, L.s(
                "إن كان هناك خطر أو حاجة صحية عاجلة، اخرج الآن واتصل بالطوارئ. ستُغلق الجلسة منقطعة ويُسجّل الخروج الطارئ، بلا أي لوم.",
                "If there is danger or an urgent health need, leave now and call emergency services. The session closes as broken and the emergency exit is recorded, with no blame.")));
        Button call = Ui.button(this, L.s("افتح الهاتف", "Open the phone"), false);
        call.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivity(new Intent(Intent.ACTION_DIAL));
            }
        });
        form.addView(call);
        Ui.showSecure(new AlertDialog.Builder(this)
                .setTitle(L.s("طوارئ — سلامة أو صحة", "Emergency — safety or health"))
                .setView(form)
                .setPositiveButton(L.s("اخرج الآن", "Leave now"),
                        new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface d, int w) {
                                exitSubmitting = false;
                                ProctorAccessibilityService.hideOverlayNow();
                                if (Engine.emergency(MainActivity.this, store, s,
                                        System.currentTimeMillis())) {
                                    go("record", s.id);
                                } else if (store.lastSaveFailed && s.isClosed()) {
                                    // Safety first: the exit stands even
                                    // when persisting it failed.
                                    saveFailedToast();
                                    go("record", s.id);
                                } else {
                                    toast(L.s("لا جلسة حية لإغلاقها بالطوارئ.",
                                            "No live session to close by emergency."));
                                    refresh();
                                }
                            }
                        })
                .setNegativeButton(L.s("أنا بخير، أكمل", "I am fine, continue"), null)
                );
    }

    // ------------------------------------------------------------ exit gate

    /** The standing approved exit request for this session, if
     *  any: approval survives process death and recreation, and
     *  its code can be entered or reissued from here instead of
     *  stacking a new request over it. */
    private boolean sessionInDoc(Model.Session s) {
        return s != null && store.doc.session(s.id) == s;
    }
    private boolean reqInDoc(Model.ExitRequest r) {
        if (r == null) return false;
        for (Model.ExitRequest x : store.exitsSnapshot()) if (x == r) return true;
        return false;
    }
    private void recordCooldownRetry(Model.Session s) {
        synchronized (Store.docLock()) {
            if (!sessionInDoc(s) || !s.isLive()) { refresh(); return; }
            Model.Event ev = Logic.appendEvent(store.doc,
                    "exit_requested", s.id, "kind=cooldown_retry",
                    System.currentTimeMillis());
            if (ev == null) {
                toast(L.s("فترة الانتظار لم تنتهِ بعد. بلغ السجل حدّه فلم تُسجّل إعادة الطلب.",
                        "The cooldown has not ended. The log is at its limit, so the retry was not recorded."));
                refresh(); return;
            }
            if (!saveCheckedNoRollback()) {
                Logic.removeEventForRollback(store.doc, ev);
                store.doc.invalidateIndexes();
                toast(L.s("فترة الانتظار لم تنتهِ بعد. تعذّر الحفظ فلم تُسجّل إعادة الطلب.",
                        "The cooldown has not ended. Saving failed, so the retry was not recorded."));
                refresh(); return;
            }
        }
        toast(L.s("فترة الانتظار لم تنتهِ بعد. سُجّلت إعادة الطلب داخلها.",
                "The cooldown has not ended. Retrying inside it has been recorded."));
        refresh();
    }
    private Model.ExitRequest approvedExitRequest(Model.Session s) {
        Model.ExitRequest best = null;
        for (Model.ExitRequest r : store.exitsSnapshot()) {
            if (!Logic.normalizeGuidId(s.id).equals(
                    Logic.normalizeGuidId(r.sessionId))) continue;
            if (!"approved".equals(r.decision)
                    || r.codeUsedAt != 0) continue;
            if (best == null || r.at >= best.at) best = r;
        }
        return best;
    }
    private void approvedCodeCard(final Model.Session s,
                                  final Model.ExitRequest req) {
        LinearLayout c = Ui.card(this, L.s("طلب خروج مقبول قائم",
                "Standing approved exit request"));
        long now = System.currentTimeMillis();
        boolean expired = Logic.codeExpired(req, now,
                Engine.monoNow(), Engine.bootCount(this));
        long cooldownLeft = Engine.cooldownRemainingMs(this, s);
        c.addView(Ui.live(Ui.body(this, expired
                ? L.s("قُبل طلب خروجك لكن كلمة السر انتهت أو لم تعد صالحة. أعد إصدار كلمة جديدة؛ القديمة تبطل فورًا.",
                        "Your exit request was approved but the code has expired or is no longer valid. Reissue a new code; the old one is void at once.")
                : L.s("قُبل طلب خروجك وكلمة السر قائمة حتى "
                                + Engine.fmtClock(req.codeExpiresAt)
                                + ". إن حفظتها أدخلها هنا؛ وإن ضاعت منك أعد إصدار كلمة جديدة تبطل القديمة.",
                        "Your exit request was approved and the code stands until "
                                + Engine.fmtClock(req.codeExpiresAt)
                                + ". Enter it here if you kept it; if it is lost, reissue a new code that voids the old one."))));
        final EditText codeInput = Ui.input(this,
                L.s("كلمة سر الخروج", "Exit code"), "", false);
        codeInput.setGravity(Gravity.CENTER);
        c.addView(codeInput);
        Button enter = Ui.button(this, L.s("أنهِ الجلسة بالكلمة",
                "End the session with the code"), true);
        enter.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                attemptExitCode(s, req, codeInput, null);
            }
        });
        enter.setEnabled(cooldownLeft <= 0);
        c.addView(enter);
        Button reissue = Ui.button(this, L.s("إعادة إصدار كلمة جديدة",
                "Reissue a new code"), false);
        reissue.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                reissueExitCode(s, req);
            }
        });
        reissue.setEnabled(cooldownLeft <= 0);
        c.addView(reissue);
        if (cooldownLeft > 0) {
            c.addView(Ui.muted(this, L.s(
                    "فترة انتظار قائمة: لا إدخال ولا إعادة إصدار حتى تنتهي ("
                            + Engine.fmtDuration(cooldownLeft) + ").",
                    "A cooldown stands: no entry and no reissue until it ends ("
                            + Engine.fmtDuration(cooldownLeft) + ").")));
        }
        Button emergency = Ui.dangerButton(this,
                L.s("طوارئ — سلامة أو صحة", "Emergency — safety or health"));
        emergency.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { emergencyDialog(s); }
        });
        c.addView(emergency);
        content.addView(c);
    }
    /** Reissue: the new hash/expiry are saved before the code is
     *  shown; a failed save restores the old hash exactly, so no
     *  shown code is ever unpersisted and no old code is voided
     *  without a record. */
    private void reissueExitCode(final Model.Session s,
                                 final Model.ExitRequest req) {
        String code;
        synchronized (Store.docLock()) {
            if (!sessionInDoc(s) || !reqInDoc(req) || !s.isLive()
                    || !"approved".equals(req.decision)
                    || req.codeUsedAt != 0) { refresh(); return; }
            if (Engine.cooldownRemainingMs(this, s) > 0) {
                toast(L.s("فترة الانتظار لم تنتهِ؛ لا إعادة إصدار داخلها.",
                        "The cooldown has not ended; no reissue inside it."));
                refresh(); return;
            }
            String detail = "kind=code_reissued;req=" + req.id;
            if (!Logic.canAppendEvent(store.doc, "exit_requested", detail)) {
                toast(L.s("بلغ السجل حدّه؛ لم تُعد إصدار الكلمة ولم تُصفّر المحاولات.",
                        "The log is at its limit; the code was not reissued and attempts were not reset."));
                refresh(); return;
            }
            long now = System.currentTimeMillis();
            String prevHash = req.codeHash;
            long prevExpires = req.codeExpiresAt;
            long prevMono = req.codeExpiresMono;
            int prevBoot = req.codeExpiresBootCount;
            boolean prevSeen = req.codeExpiredSeen;
            String prevExitId = s.exitRequestId;
            int prevAttempts = req.codeAttempts;
            code = Logic.newExitCode(new SecureRandom());
            req.codeHash = Logic.hashExitCode(code);
            req.codeExpiresAt = now + 3 * Logic.MIN;
            req.codeExpiresMono = Engine.monoNow() + 3 * Logic.MIN;
            req.codeExpiresBootCount = Engine.bootCount(this);
            req.codeExpiredSeen = false;
            req.codeAttempts = 0;
            s.exitRequestId = req.id;
            Model.Event ev = Logic.appendEvent(store.doc,
                    "exit_requested", s.id, detail, now);
            if (ev == null || !saveCheckedNoRollback()) {
                req.codeHash = prevHash;
                req.codeExpiresAt = prevExpires;
                req.codeExpiresMono = prevMono;
                req.codeExpiresBootCount = prevBoot;
                req.codeExpiredSeen = prevSeen;
                req.codeAttempts = prevAttempts;
                s.exitRequestId = prevExitId;
                if (ev != null) {
                    Logic.removeEventForRollback(store.doc, ev);
                    store.doc.invalidateIndexes();
                }
                refresh(); return;
            }
            store.clearPendingState();
        }
        Logic.ExitDecision d = new Logic.ExitDecision();
        d.approved = true;
        d.score = req.score;
        List<String> lines = new ArrayList<String>();
        lines.add(L.s("أُعيد إصدار كلمة السر؛ القديمة باطلة وصُفّرت المحاولات.",
                "The code was reissued; the old one is void and attempts were reset."));
        showExitDecision(s, req, d, lines, code);
    }
    /** One code attempt, shared by the decision dialog and the
     *  standing-approval card. A save failure is tombstoned or
     *  rolled back whole; the burn never stands in memory only. */
    private void attemptExitCode(final Model.Session s,
                                 final Model.ExitRequest req,
                                 final EditText codeInput,
                                 final AlertDialog dialog) {
        String result;
        synchronized (Store.docLock()) {
            if (!sessionInDoc(s) || !reqInDoc(req) || !s.isLive()
                    || !"approved".equals(req.decision)) {
                if (dialog != null) dialog.dismiss();
                refresh(); return;
            }
            if (Engine.cooldownRemainingMs(this, s) > 0) {
                toast(L.s("فترة الانتظار قائمة؛ لم تُحرق محاولة.",
                        "A cooldown stands; no attempt was burned."));
                refresh(); return;
            }
            // Reserve the marker slot before burning an attempt:
            // attempts never rise without an exportable record.
            String probe = "kind=code_attempt;req=" + req.id
                    + ";result=wrong_code;attempt="
                    + Math.min(Logic.MAX_CODE_ATTEMPTS,
                            req.codeAttempts + 1);
            if (!Logic.canAppendEvent(store.doc, "exit_requested", probe)) {
                toast(L.s("بلغ السجل حدّه؛ لم تُحرق محاولة كلمة السر.",
                        "The log is at its limit; no code attempt was burned."));
                refresh(); return;
            }
            long now = System.currentTimeMillis();
            int prevAttempts = req.codeAttempts;
            String prevHash = req.codeHash;
            long prevUsedAt = req.codeUsedAt;
            boolean prevExpiredSeen = req.codeExpiredSeen;
            result = Logic.verifyAndConsumeCode(req,
                    codeInput.getText().toString(), now,
                    Engine.monoNow(), Engine.bootCount(this));
            Model.Event ev = Logic.appendEvent(store.doc,
                    "exit_requested", s.id,
                    "kind=code_attempt;req=" + req.id + ";result=" + result
                            + ";attempt=" + req.codeAttempts, now);
            if (ev == null) {
                req.codeAttempts = prevAttempts;
                req.codeHash = prevHash;
                req.codeUsedAt = prevUsedAt;
                req.codeExpiredSeen = prevExpiredSeen;
                toast(L.s("بلغ السجل حدّه؛ لم تُحرق المحاولة ولم تُسجّل.",
                        "The log is at its limit; the attempt was neither burned nor recorded."));
                refresh(); return;
            }
            if ("ok".equals(result)) {
                // One persisted transition: consumption and close
                // land together (close tombstone + save), so death
                // cannot strand a live session with a spent code.
                boolean closed = Engine.closeSession(this, store, s,
                        "broken", "session_broken", now);
                if (closed || s.isClosed()) {
                    if (dialog != null) dialog.dismiss();
                    go("record", s.id);
                    return;
                }
                // Close refused while still live: fall through to
                // saving the attempt alone.
            }
            if (!saveCheckedNoRollback()) {
                if (!store.writePendingState(s, req)) {
                    req.codeAttempts = prevAttempts;
                    req.codeHash = prevHash;
                    req.codeUsedAt = prevUsedAt;
                    req.codeExpiredSeen = prevExpiredSeen;
                    Logic.removeEventForRollback(store.doc, ev);
                    store.doc.invalidateIndexes();
                    toast(L.s("تعذّر حفظ محاولة كلمة السر؛ لم تُحرق ولم تُسجّل. راجع مساحة الجهاز وحاول مجددًا.",
                            "The code attempt could not be saved; it was neither burned nor recorded. Check device storage and try again."));
                }
                if (dialog != null) dialog.dismiss();
                go("session", s.id);
                return;
            }
            store.clearPendingState();
        }
        long now = System.currentTimeMillis();
        if ("ok".equals(result)) {
            if (dialog != null) dialog.dismiss();
            if (Engine.closeSession(this, store, s,
                    "broken", "session_broken", now)) {
                go("record", s.id);
            } else {
                go("session", s.id);
            }
        } else if ("expired".equals(result)
                || "no_expiry".equals(result)) {
            // no_expiry stays the logged result (historical, as on
            // Windows); the user reads the expired message.
            if (dialog != null) dialog.dismiss();
            toast(L.s("انتهت صلاحية كلمة السر. قدّم طلبًا جديدًا.",
                    "The code expired. Submit a new request."));
            go("session", s.id);
        } else if ("wrong_code".equals(result)
                && req.codeAttempts < Logic.MAX_CODE_ATTEMPTS) {
            codeInput.setText("");
            codeInput.requestFocus();
            toast(L.s("كلمة السر غير صحيحة. المحاولات المتبقية: "
                            + (Logic.MAX_CODE_ATTEMPTS - req.codeAttempts)
                            + ". سُجّلت المحاولة.",
                    "The code is wrong. Attempts left: "
                            + (Logic.MAX_CODE_ATTEMPTS - req.codeAttempts)
                            + ". The attempt has been recorded."));
            if (dialog == null) refresh();
        } else {
            if (dialog != null) dialog.dismiss();
            toast(L.s("كلمة السر غير صالحة أو انتهت أو استُنفدت محاولاتها. الجلسة مستمرة وسُجّلت المحاولة؛ أعد الإصدار إن كان القبول قائمًا.",
                    "The code is invalid, expired, or out of attempts. The session continues and the attempt has been recorded; reissue if the approval still stands."));
            go("session", s.id);
        }
    }

    private void exitScreen() {
        final Model.Session s = store.doc.session(focusSessionId);
        if (s == null || s.isClosed()) { go("tabs", null); return; }
        final Model.ExitRequest approved = approvedExitRequest(s);
        if (approved != null) {
            approvedCodeCard(s, approved);
            return;
        }
        final Model.ExitRequest pending = pendingExitRequest(s.id);
        if (pending != null) {
            LinearLayout c = Ui.card(this, L.s("طلب خروج قيد الفحص",
                    "Exit request under examination"));
            c.addView(Ui.body(this, exitSubmitting
                    ? L.s("الطلب محفوظ في المحضر ويُفحص الآن. لا طلب ثانٍ أثناء الفحص.",
                            "The request is saved in the record and being examined. No second request during examination.")
                    : L.s("وُجد طلب محفوظ لم يصدر قراره (ربما قُتل التطبيق أثناء فحص الذكاء الاصطناعي). أكمل القرار محليًا؛ لا يُفقد الطلب ولا يُقدّم طلب جديد فوقه.",
                            "A saved request without a decision was found (the app may have been killed during AI examination). Complete the decision locally; the request is not lost and no new one stacks over it.")));
            if (!exitSubmitting) {
                Button complete = Ui.button(this, L.s("إتمام القرار محليًا",
                        "Complete the decision locally"), true);
                complete.setOnClickListener(new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (exitSubmitting) return;
                        exitSubmitting = true;
                        complete.setEnabled(false);
                        decideExitLocal(s, pending, L.s(
                                "أُكمل القرار محليًا بعد انقطاع الفحص.",
                                "The decision was completed locally after the examination was interrupted."));
                    }
                });
                c.addView(complete);
            }
            Button emergency = Ui.dangerButton(this,
                    L.s("طوارئ — سلامة أو صحة", "Emergency — safety or health"));
            emergency.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { emergencyDialog(s); }
            });
            c.addView(emergency);
            content.addView(c);
            return;
        }
        long now = System.currentTimeMillis();
        LinearLayout c = Ui.card(this, L.s("طلب الخروج المبكر", "Early-exit request"));
        c.addView(Ui.body(this, L.s(
                "أجب بصدق وبالتفصيل. القرار حتمي بقواعد معلنة: تُقبل الطلبات عند 45 نقطة فأكثر، وتُعرض عليك كل العوامل التي حرّكت الدرجة. الرفض يبدأ فترة انتظار عشر دقائق، وعشرين بعد الرفض الثاني في الجلسة.",
                "Answer honestly and in detail. The decision is deterministic under published rules: requests are approved at 45 points or more, and every factor that moved the score is shown to you. Rejection starts a ten-minute cooldown, twenty after the second rejection in a session.")));
        c.addView(Ui.muted(this, L.s("المتبقي من الجلسة: ", "Session remaining: ")
                + Engine.fmtDuration(Engine.focusRemainingMs(s))));
        content.addView(c);

        LinearLayout form = Ui.card(this, null);
        form.addView(Ui.muted(this, L.s("1) فئة السبب", "1) Reason category")));
        final String[] cats = {"health", "family", "work_urgent", "technical", "other"};
        final RadioGroup catGroup = new RadioGroup(this);
        for (int i = 0; i < cats.length; i++) {
            RadioButton r = radio(L.categoryName(cats[i]), i == cats.length - 1);
            r.setId(1000 + i);
            catGroup.addView(r);
        }
        catGroup.setTag("draft:exit-cat:" + s.id);
        form.addView(catGroup);
        form.addView(Ui.muted(this, L.s(
                "2) ماذا يحدث إن انتظر هذا حتى نهاية الجلسة؟ (20 حرفًا على الأقل)",
                "2) What happens if this waits until the session ends? (at least 20 characters)")));
        final EditText consequence = Ui.input(this, L.s(
                "ضرر محدد، موعد، شخص بعينه…", "A specific harm, deadline, person…"), "", true);
        consequence.setTag("draft:exit-consequence:" + s.id);
        Ui.limit(consequence, Logic.MAX_ANSWER_CHARS);
        form.addView(consequence);
        form.addView(Ui.muted(this, L.s(
                "3) هل يستطيع غيرك تولّيه، أو يُنجز في أقل من دقيقتين دون مغادرة؟",
                "3) Can someone else handle it, or can it be done in under two minutes without leaving?")));
        final RadioGroup delegateGroup = new RadioGroup(this);
        RadioButton delYes = radio(L.s("نعم", "Yes"), false);
        delYes.setId(1101);
        RadioButton delNo = radio(L.s("لا", "No"), true);
        delNo.setId(1102);
        delegateGroup.addView(delYes);
        delegateGroup.addView(delNo);
        delegateGroup.setTag("draft:exit-delegate:" + s.id);
        form.addView(delegateGroup);
        final EditText delegateHow = Ui.input(this,
                L.s("من سيتولاه أو كيف يُنجز؟", "Who would handle it, or how?"), "", false);
        delegateHow.setTag("draft:exit-delegatehow:" + s.id);
        Ui.limit(delegateHow, Logic.MAX_ANSWER_CHARS);
        form.addView(delegateHow);
        form.addView(Ui.muted(this, L.s("4) متى علمت بالأمر؟", "4) When did you learn about it?")));
        final RadioGroup knewGroup = new RadioGroup(this);
        RadioButton knewBefore = radio(L.s("قبل الجلسة", "Before the session"), false);
        knewBefore.setId(1201);
        RadioButton knewDuring = radio(L.s("أثناء الجلسة", "During the session"), true);
        knewDuring.setId(1202);
        knewGroup.addView(knewBefore);
        knewGroup.addView(knewDuring);
        knewGroup.setTag("draft:exit-knew:" + s.id);
        form.addView(knewGroup);
        final EditText learnedAgo = Ui.input(this,
                L.s("قبل كم دقيقة علمت؟", "How many minutes ago did you learn?"), "", false);
        learnedAgo.setTag("draft:exit-learned:" + s.id);
        learnedAgo.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        form.addView(learnedAgo);
        form.addView(Ui.muted(this, L.s(
                "5) السبب كاملًا بنصك (40 حرفًا على الأقل)",
                "5) The full reason in your own words (at least 40 characters)")));
        final EditText reason = Ui.input(this, L.s("اكتب السبب كاملًا…",
                "Write the full reason…"), "", true);
        reason.setTag("draft:exit-reason:" + s.id);
        Ui.limit(reason, Logic.MAX_ANSWER_CHARS);
        form.addView(reason);

        final boolean aiLinked = store.doc.settings.aiProvider != null && store.hasAiKey()
                && Ai.consentValid(store);
        final String aiHost = aiLinked ? Ai.destinationUrl(store) : "";
        final CheckBox useAi = check(L.s(
                "اعرض الطلب أيضًا على مزوّد الذكاء الاصطناعي المرتبط ("
                        + (aiLinked ? Ai.providerName(store.doc.settings.aiProvider) : "")
                        + " — " + aiHost
                        + "). يُرسل نص إجاباتك وأرقام سياق الجلسة فقط إلى هذا الرابط.",
                "Also put the request to the linked AI provider ("
                        + (aiLinked ? Ai.providerName(store.doc.settings.aiProvider) : "")
                        + " — " + aiHost
                        + "). Only your answers and session context numbers are sent, to that URL."));
        useAi.setTag("draft:exit-useai:" + s.id);
        if (aiLinked) form.addView(useAi);

        final Button submit = Ui.button(this, L.s("قدّم الطلب للفحص", "Submit for examination"), true);
        submit.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (exitSubmitting) return;
                if (pendingExitRequest(s.id) != null) {
                    // One pending request only, ever: a second
                    // submission cannot stack behind the first.
                    refresh();
                    return;
                }
                String cons = Logic.trimText(consequence.getText().toString());
                String rsn = Logic.trimText(reason.getText().toString());
                if (Logic.normalizedLength(cons) < 20) {
                    toast(L.s("أجب عن السؤال الثاني بعشرين حرفًا على الأقل.",
                            "Answer question two in at least twenty characters."));
                    return;
                }
                if (Logic.normalizedLength(rsn) < 40) {
                    toast(L.s("اكتب السبب كاملًا بأربعين حرفًا على الأقل.",
                            "Write the full reason in at least forty characters."));
                    return;
                }
                if (Engine.cooldownRemainingMs(MainActivity.this, s) > 0) {
                    recordCooldownRetry(s);
                    return;
                }
                if (!Logic.canCreateExit(store.doc)) {
                    toast(L.s("بلغ السجل حد طلبات الخروج أو الأحداث مع احتياطي الإغلاق؛ لم يُنشأ طلب جديد. الطوارئ والإغلاق يبقيان متاحين دائمًا.",
                            "The record reached the exit-request or event limit with the close reserve held back; no new request was created. Emergency and closing always remain available."));
                    return;
                }
                int catIdx = catGroup.getCheckedRadioButtonId() - 1000;
                if (catIdx < 0 || catIdx >= cats.length) catIdx = cats.length - 1;
                Model.ExitRequest req = new Model.ExitRequest();
                req.sessionId = s.id;
                req.at = System.currentTimeMillis();
                req.category = cats[catIdx];
                req.consequence = Logic.capAnswer(cons);
                req.canDelegate = delegateGroup.getCheckedRadioButtonId() == 1101;
                req.delegateHow = Logic.capAnswer(delegateHow.getText().toString());
                req.knewBefore = knewGroup.getCheckedRadioButtonId() == 1201;
                String ago = Logic.trimText(learnedAgo.getText().toString());
                req.learnedMinutesAgo = ago.isEmpty() ? -1 : parseInt(ago, -1);
                req.reasonText = Logic.capAnswer(rsn);
                req.decision = "pending";
                // Saved with its exit_requested event before any AI call,
                // so process death cannot erase the request.
                synchronized (Store.docLock()) {
                    if (!sessionInDoc(s) || !s.isLive()
                            || pendingExitRequest(s.id) != null
                            || approvedExitRequest(s) != null
                            || Engine.cooldownRemainingMs(
                                    MainActivity.this, s) > 0
                            || !Logic.canCreateExit(store.doc)
                            || !Logic.canAppendEvent(store.doc,
                                    "exit_requested",
                                    "category=" + req.category)) {
                        toast(L.s("تغيّرت الحالة أو بلغ السجل حدّه؛ لم يُنشأ طلب جديد.",
                                "The state changed or the record reached its limit; no new request was created."));
                        refresh(); return;
                    }
                    store.doc.exits.add(req);
                    Model.Event submitted = Logic.appendEvent(store.doc,
                            "exit_requested", s.id,
                            "category=" + req.category, req.at);
                    if (submitted == null || !saveCheckedNoRollback()) {
                        store.doc.exits.remove(req);
                        if (submitted != null) {
                            Logic.removeEventForRollback(store.doc, submitted);
                            store.doc.invalidateIndexes();
                        }
                        return;
                    }
                }
                clearDraftPrefix("draft:exit-");
                exitSubmitting = true;
                submit.setEnabled(false);
                submit.setAlpha(0.5f);
                if (aiLinked && useAi.isChecked()) {
                    toast(L.s("يُفحص الطلب…", "Examining the request…"));
                    decideExitWithAi(s, req);
                } else {
                    decideExitLocal(s, req, null);
                }
            }
        });
        form.addView(submit);
        Button back = Ui.button(this, L.s("عد إلى مقعدك", "Return to your seat"), false);
        back.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { go("session", s.id); }
        });
        form.addView(back);
        Button emergency = Ui.dangerButton(this,
                L.s("طوارئ — سلامة أو صحة", "Emergency — safety or health"));
        emergency.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { emergencyDialog(s); }
        });
        form.addView(emergency);
        content.addView(form);
    }

    int parseInt(String text, int def) {
        try { return Integer.parseInt(text); } catch (Exception e) { return def; }
    }

    private Model.ExitRequest pendingExitRequest(String sessionId) {
        for (Model.ExitRequest r : store.exitsSnapshot()) {
            if (sessionId.equals(r.sessionId) && "pending".equals(r.decision)) return r;
        }
        return null;
    }
    private boolean exitSessionStillLive(Model.Session s, Model.ExitRequest req) {
        return sessionInDoc(s) && reqInDoc(req) && s.isLive()
                && !"checkin".equals(s.state)
                && "pending".equals(req.decision);
    }
    private void abandonPendingExit(Model.Session s, Model.ExitRequest req, String note) {
        exitSubmitting = false;
        synchronized (Store.docLock()) {
            if (sessionInDoc(s) && reqInDoc(req)
                    && "pending".equals(req.decision)) {
                String prevDecision = req.decision;
                String prevBy = req.decidedBy;
                String prevExitId = s.exitRequestId;
                int prevReasons = req.reasons.size();
                req.decision = "rejected";
                req.decidedBy = "local";
                if (req.id.equals(s.exitRequestId)) s.exitRequestId = null;
                if (note != null && !req.reasons.contains(note)) {
                    req.reasons.add(note);
                }
                Model.Event ev = Logic.appendEvent(store.doc,
                        "exit_rejected", s.id, "reason=session_closed",
                        System.currentTimeMillis());
                if (ev == null || !saveCheckedNoRollback()) {
                    if (!store.writePendingState(s, req)) {
                        // Keep the rejection in memory: reviving it
                        // as pending would be the unsafe direction.
                        if (ev != null) {
                            Logic.removeEventForRollback(store.doc, ev);
                            store.doc.invalidateIndexes();
                        }
                    }
                } else {
                    store.clearPendingState();
                }
            }
        }
        Model.Session current = s == null ? null
                : store.doc.session(s.id);
        if (current != null && current.isClosed()) go("record", current.id);
        else if (current != null) go("session", current.id);
        else go("tabs", null);
    }

    private void decideExitLocal(final Model.Session s, final Model.ExitRequest req,
                                 final String aiNote) {
        if (!exitSessionStillLive(s, req)) {
            abandonPendingExit(s, req, L.s(
                    "أُغلقت الجلسة قبل صدور القرار، فلم يصدر كود خروج.",
                    "The session closed before the decision, so no exit code was issued."));
            return;
        }
        long now = System.currentTimeMillis();
        Logic.ExitInput in = new Logic.ExitInput();
        in.category = req.category;
        in.consequence = req.consequence;
        in.canDelegate = req.canDelegate;
        in.delegateHow = req.delegateHow;
        in.knewBefore = req.knewBefore;
        in.reasonText = req.reasonText;
        Logic.ExitContext ctx = Logic.exitContext(store.doc, req.category,
                Engine.minutesLeft(s), now);
        Logic.ExitDecision d = Logic.evaluateExit(in, ctx);
        finishExitDecision(s, req, d, "local", aiNote, null);
    }

    private void decideExitWithAi(final Model.Session s, final Model.ExitRequest req) {
        final String provider = store.doc.settings.aiProvider;
        final long now = System.currentTimeMillis();
        Logic.ExitInput in = new Logic.ExitInput();
        in.category = req.category;
        in.consequence = req.consequence;
        in.canDelegate = req.canDelegate;
        in.delegateHow = req.delegateHow;
        in.knewBefore = req.knewBefore;
        in.reasonText = req.reasonText;
        final Logic.ExitContext ctx = Logic.exitContext(store.doc, req.category,
                Engine.minutesLeft(s), now);
        final Logic.ExitDecision local = Logic.evaluateExit(in, ctx);
        final Ai.Snapshot snap = Ai.snapshot(store);
        final Model.Doc capturedDoc = store.doc;
        final int minutesLeft = Engine.minutesLeft(s);
        new Thread(new Runnable() {
            @Override public void run() {
                final Ai.Result ai = Ai.evaluateExit(snap, req, ctx, local.score,
                        minutesLeft, s.plannedMinutes);
                handler.post(new Runnable() {
                    @Override public void run() {
                        if (isFinishing() || isDestroyed()) {
                            // Leave the saved pending request for the
                            // next open; never decide into a dead screen.
                            exitSubmitting = false;
                            return;
                        }
                        if (store.doc != capturedDoc
                                || !sessionInDoc(s) || !reqInDoc(req)) {
                            exitSubmitting = false;
                            toast(L.s("تغيّرت البيانات أثناء الفحص؛ لم يُطبّق القرار على البيانات الجديدة.",
                                    "The data changed during examination; the decision was not applied to the new data."));
                            refresh(); return;
                        }
                        if (!exitSessionStillLive(s, req)) {
                            abandonPendingExit(s, req, L.s(
                                    "وصل قرار الذكاء الاصطناعي بعد إغلاق الجلسة، فلم يُطبّق ولم يصدر كود.",
                                    "The AI decision arrived after the session closed, so it was not applied and no code was issued."));
                            return;
                        }
                        if (!ai.ok) {
                            decideExitLocal(s, req, L.s(
                                    "تعذّر الوصول لمزوّد الذكاء الاصطناعي، فبقي قرار المحرك المحلي.",
                                    "The AI provider could not be reached, so the local decision stands."));
                            return;
                        }
                        if (ai.approved && local.score < Logic.AI_MIN_LOCAL) {
                            // AI cannot override a clearly weak local case.
                            Logic.ExitDecision d = local;
                            finishExitDecision(s, req, d, "local", L.s(
                                    "وافق الذكاء الاصطناعي، لكن الدرجة المحلية "
                                            + local.score + " دون حد 20، فلا يستطيع تجاوزها.",
                                    "The AI approved, but the local score " + local.score
                                            + " is below 20, so it cannot override."), null);
                            return;
                        }
                        Logic.ExitDecision d = new Logic.ExitDecision();
                        d.score = local.score;
                        d.approved = ai.approved;
                        d.factors.addAll(local.factors);
                        finishExitDecision(s, req, d, "ai:" + provider, L.s(
                                "قرار الذكاء الاصطناعي: "
                                        + (ai.approved ? "قبول" : "رفض")
                                        + " (درجته " + ai.score + ")، والدرجة المحلية "
                                        + local.score + ".",
                                "AI decision: " + (ai.approved ? "approved" : "rejected")
                                        + " (its score " + ai.score + "), local score "
                                        + local.score + "."), ai.reasons);
                    }
                });
            }
        }).start();
    }

    private void finishExitDecision(final Model.Session s, final Model.ExitRequest req,
                                    Logic.ExitDecision d, String decidedBy, String note,
                                    java.util.List<String> aiReasons) {
        String code = null;
        java.util.List<String> factorLines = new ArrayList<String>();
        synchronized (Store.docLock()) {
            if (!exitSessionStillLive(s, req)) {
                abandonPendingExit(s, req, L.s(
                        "أُغلقت الجلسة قبل صدور القرار، فلم يصدر كود خروج.",
                        "The session closed before the decision, so no exit code was issued."));
                return;
            }
            String eventType = d.approved ? "exit_approved" : "exit_rejected";
            String detail = "score=" + d.score + ";by=" + decidedBy;
            if (!Logic.canAppendEvent(store.doc, eventType, detail)) {
                exitSubmitting = false;
                toast(L.s("بلغ السجل حدّه؛ لم يُسجّل القرار وبقي الطلب قيد الفحص. الطوارئ متاحة دائمًا.",
                        "The log is at its limit; the decision was not recorded and the request stays pending. Emergency always remains available."));
                refresh(); return;
            }
            exitSubmitting = false;
            long now = System.currentTimeMillis();
            int prevScore = req.score;
            String prevDecision = req.decision;
            String prevDecidedBy = req.decidedBy;
            java.util.List<String> prevReasons =
                    new ArrayList<String>(req.reasons);
            String prevExitRequestId = s.exitRequestId;
            String prevCodeHash = req.codeHash;
            long prevCodeExpiresAt = req.codeExpiresAt;
            long prevCodeExpiresMono = req.codeExpiresMono;
            int prevCodeExpiresBoot = req.codeExpiresBootCount;
            boolean prevCodeExpiredSeen = req.codeExpiredSeen;
            int prevCodeAttempts = req.codeAttempts;
            long prevCodeUsedAt = req.codeUsedAt;
            int prevRejections = s.exitRejections;
            long prevCooldownUntil = s.exitCooldownUntil;
            long prevCooldownMono = s.exitCooldownMonoUntil;
            int prevCooldownBoot = s.exitCooldownBootCount;
            req.score = Logic.storedExitScore(d.score, d.approved);
            req.decision = d.approved ? "approved" : "rejected";
            req.decidedBy = decidedBy;
            for (Logic.Factor f : d.factors) {
                factorLines.add(L.factorText(f.code, f.delta));
            }
            if (note != null) factorLines.add(note);
            if (aiReasons != null) {
                for (String line : aiReasons) {
                    String clean = Logic.truncateClean(
                            Logic.cleanStrictText(line), 300);
                    if (clean != null && !clean.isEmpty()
                            && !factorLines.contains(clean)) {
                        factorLines.add(clean);
                    }
                }
            }
            for (String line : factorLines) {
                if (!req.reasons.contains(line)
                        && req.reasons.size() < 64) {
                    req.reasons.add(line);
                }
            }
            s.exitRequestId = d.approved ? req.id : null;
            if (d.approved) {
                code = Logic.newExitCode(new SecureRandom());
                req.codeHash = Logic.hashExitCode(code);
                req.codeExpiresAt = now + 3 * Logic.MIN;
                req.codeExpiresMono = Engine.monoNow() + 3 * Logic.MIN;
                req.codeExpiresBootCount = Engine.bootCount(this);
                req.codeExpiredSeen = false;
                req.codeAttempts = 0;
                s.exitCooldownUntil = 0;
                s.exitCooldownMonoUntil = 0;
                s.exitCooldownBootCount = 0;
            } else {
                s.exitRejections++;
                s.exitCooldownUntil = now
                        + Logic.cooldownMinutes(s.exitRejections) * Logic.MIN;
                s.exitCooldownMonoUntil = Engine.monoNow()
                        + Logic.cooldownMinutes(s.exitRejections) * Logic.MIN;
                s.exitCooldownBootCount = Engine.bootCount(this);
            }
            Model.Event ev = Logic.appendEvent(store.doc, eventType,
                    s.id, detail, now);
            if (ev == null) {
                // No decision without its record: full rollback.
                req.score = prevScore;
                req.decision = prevDecision;
                req.decidedBy = prevDecidedBy;
                req.reasons.clear(); req.reasons.addAll(prevReasons);
                s.exitRequestId = prevExitRequestId;
                req.codeHash = prevCodeHash;
                req.codeExpiresAt = prevCodeExpiresAt;
                req.codeExpiresMono = prevCodeExpiresMono;
                req.codeExpiresBootCount = prevCodeExpiresBoot;
                req.codeExpiredSeen = prevCodeExpiredSeen;
                req.codeAttempts = prevCodeAttempts;
                req.codeUsedAt = prevCodeUsedAt;
                s.exitRejections = prevRejections;
                s.exitCooldownUntil = prevCooldownUntil;
                s.exitCooldownMonoUntil = prevCooldownMono;
                s.exitCooldownBootCount = prevCooldownBoot;
                code = null;
                toast(L.s("بلغ السجل حدّه؛ لم يُسجّل القرار وبقي الطلب قيد الفحص.",
                        "The log is at its limit; the decision was not recorded and the request stays pending."));
                refresh(); return;
            }
            boolean tombstoned = store.writePendingState(s, req);
            if (!store.save()) {
                if (d.approved) {
                    // An unpersisted approval becomes a persisted
                    // rejection/cooldown, never a shown code and
                    // never a pending request revived without one.
                    req.decision = "rejected";
                    req.decidedBy = "local";
                    req.codeHash = null;
                    req.codeExpiresAt = 0;
                    req.codeExpiresMono = 0;
                    req.codeExpiredSeen = true;
                    s.exitRequestId = null;
                    s.exitRejections++;
                    long cool = Logic.cooldownMinutes(
                            Math.max(1, s.exitRejections)) * Logic.MIN;
                    s.exitCooldownUntil = now + cool;
                    s.exitCooldownMonoUntil = Engine.monoNow() + cool;
                    s.exitCooldownBootCount = Engine.bootCount(this);
                    Logic.removeEventForRollback(store.doc, ev);
                    Model.Event rej = Logic.appendEvent(store.doc,
                            "exit_rejected", s.id,
                            "score=" + d.score + ";by=local", now);
                    boolean tomb2 = store.writePendingState(s, req);
                    if (!store.save() && !tomb2 && rej != null) {
                        // Both writes failed: keep rejection and
                        // cooldown in memory; do not claim saved.
                        Logic.removeEventForRollback(store.doc, rej);
                        store.doc.invalidateIndexes();
                    }
                } else if (!tombstoned) {
                    // Retry tombstone once; rejection/cooldown stay
                    // in memory either way.
                    store.writePendingState(s, req);
                }
                saveFailedToast();
                refresh();
                return;
            }
            store.clearPendingState();
        }
        showExitDecision(s, req, d, factorLines, code);
    }

    private void showExitDecision(final Model.Session s, final Model.ExitRequest req,
                                  Logic.ExitDecision d, List<String> factorLines,
                                  final String code) {
        LinearLayout form = Ui.column(this);
        form.setPadding(Ui.dp(this, 20), Ui.dp(this, 8), Ui.dp(this, 20), Ui.dp(this, 8));
        form.addView(Ui.body(this, d.approved
                ? L.s("قُبل الطلب. الدرجة " + d.score + " من حد القبول 45.",
                      "The request is approved. Score " + d.score + " against the threshold of 45.")
                : L.s("رُفض الطلب. الدرجة " + d.score + " من حد القبول 45. عد إلى مقعدك؛ فترة الانتظار "
                        + Logic.cooldownMinutes(s.exitRejections) + " دقائق قبل طلب جديد.",
                      "The request is rejected. Score " + d.score + " against the threshold of 45. Return to your seat; the cooldown is "
                        + Logic.cooldownMinutes(s.exitRejections) + " minutes before a new request.")));
        form.addView(Ui.divider(this));
        for (String line : factorLines) form.addView(Ui.muted(this, "• " + line));
        final EditText codeInput;
        if (d.approved && code != null) {
            form.addView(Ui.divider(this));
            form.addView(Ui.body(this, L.s(
                    "كلمة سر الخروج لمرة واحدة، صالحة ثلاث دقائق، وتظهر الآن فقط:",
                    "One-time exit code, valid three minutes, shown only now:")));
            TextView codeView = Ui.text(this, code, Ui.GOLD, 34);
            codeView.setTypeface(android.graphics.Typeface.MONOSPACE);
            codeView.setGravity(Gravity.CENTER);
            form.addView(codeView);
            form.addView(Ui.muted(this, L.s(
                    "اكتبها هنا لإنهاء الجلسة منقطعة. تُحفظ بصمتها فقط، لا نصها.",
                    "Type it here to end the session as broken. Only its hash is stored, never the code.")));
            codeInput = Ui.input(this, L.s("كلمة السر", "Code"), "", false);
            codeInput.setGravity(Gravity.CENTER);
            form.addView(codeInput);
        } else {
            codeInput = null;
        }
        AlertDialog.Builder builder = new AlertDialog.Builder(this)
                .setTitle(d.approved ? L.s("قرار: قبول", "Decision: approved")
                        : L.s("قرار: رفض", "Decision: rejected"))
                .setView(scrollWrap(form))
                .setCancelable(false);
        if (d.approved) {
            builder.setPositiveButton(L.s("أنهِ الجلسة", "End the session"), null);
            builder.setNegativeButton(L.s("أكمل الجلسة رغم القبول", "Continue despite approval"),
                    new DialogInterface.OnClickListener() {
                        @Override public void onClick(DialogInterface dlg, int w) {
                            go("session", s.id);
                        }
                    });
        } else {
            builder.setPositiveButton(L.s("عد إلى مقعدك", "Return to your seat"),
                    new DialogInterface.OnClickListener() {
                        @Override public void onClick(DialogInterface dlg, int w) {
                            go("session", s.id);
                        }
                    });
        }
        final AlertDialog dialog = Ui.showSecure(builder);
        if (d.approved && codeInput != null) {
            dialog.getButton(DialogInterface.BUTTON_POSITIVE)
                    .setOnClickListener(new View.OnClickListener() {
                        @Override public void onClick(View v) {
                            attemptExitCode(s, req, codeInput, dialog);
                        }
                    });
        }
    }

    // ------------------------------------------------------------ outcome
    private void outcomeScreen() {
        final Model.Session s = store.doc.session(focusSessionId);
        if (s == null || s.isClosed()) { go("tabs", null); return; }
        LinearLayout c = Ui.card(this, L.s("النتيجة", "Outcome"));
        c.addView(Ui.body(this, L.s(
                "اكتمل وقت الجلسة. سجّل ما أُنجز فعلًا؛ المحضر يُكتب من أرقامك.",
                "Session time is complete. Record what was actually done; the record is written from your numbers.")));
        Ui.addRow(c, this, L.s("الهدف", "Goal"), s.goalText);
        content.addView(c);
        LinearLayout form = Ui.card(this, null);
        final EditText doneCount = Ui.input(this, L.s("كم أُنجز؟ (عدد)", "How much was done? (count)"), "", false);
        final EditText doneUnit = Ui.input(this, L.s("الوحدة: صفحة، مسألة، دقيقة…", "Unit: pages, problems, minutes…"), "", false);
        final EditText stuck = Ui.input(this, L.s("نقطة التعثر", "Stuck point"), "", true);
        final EditText note = Ui.input(this, L.s("ملاحظة", "Note"), "", true);
        doneCount.setTag("draft:outcome-count:" + s.id);
        doneUnit.setTag("draft:outcome-unit:" + s.id);
        stuck.setTag("draft:outcome-stuck:" + s.id);
        note.setTag("draft:outcome-note:" + s.id);
        Ui.limit(doneUnit, 5000);
        Ui.limit(stuck, 100_000);
        Ui.limit(note, 100_000);
        form.addView(doneCount);
        form.addView(doneUnit);
        form.addView(stuck);
        form.addView(note);
        doneCount.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        Button close = Ui.button(this, L.s("أغلق المحضر", "Close the record"), true);
        close.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                String dc = Logic.trimText(doneCount.getText().toString());
                if (!validDoneCount(dc)) {
                    toast(L.s("كم أُنجز يجب أن يكون عددًا صحيحًا غير سالب أو فارغًا.",
                            "How much was done must be a non-negative whole number or empty."));
                    return;
                }
                final String du = Logic.trimText(doneUnit.getText().toString());
                final String st = Logic.trimText(stuck.getText().toString());
                final String nt = Logic.trimText(note.getText().toString());
                boolean fieldsFit = Logic.largeFieldsEditAllowed(store.doc,
                        new String[]{s.doneUnit, s.stuckPoint, s.note},
                        new String[]{du, st, nt});
                if (!fieldsFit) {
                    // Closing is never trapped by a large field: the
                    // user may close with the previous outcome values
                    // and export, instead of being locked in.
                    confirmDialog(L.s("النتيجة أكبر من حد الحجم الآمن",
                                    "Outcome exceeds the safe-size limit"),
                            L.s("بلغ السجل حد الحجم الآمن، فلا تُحفظ هذه النصوص الكبيرة. أغلق المحضر بالقيم السابقة وصدّر نسخة، أو تراجع وقصّر النص.",
                                    "The record reached its safe-size limit, so these large texts cannot be saved. Close with the previous values and export, or go back and shorten the text."),
                            new Runnable() {
                                @Override public void run() {
                                    closeOutcome(s, dc, s.doneUnit,
                                            s.stuckPoint, s.note);
                                }
                            });
                    return;
                }
                closeOutcome(s, dc, du, st, nt);
            }
        });
        form.addView(close);
        content.addView(form);
    }

    private void closeOutcome(Model.Session s, String dc, String du,
                              String st, String nt) {
        s.doneCount = dc;
        s.doneUnit = du;
        s.stuckPoint = st;
        s.note = nt;
        if (Engine.closeSession(MainActivity.this, store, s,
                "completed", "session_completed", System.currentTimeMillis())) {
            clearDraftPrefix("draft:outcome-");
            go("record", s.id);
        } else if (store.lastSaveFailed) {
            saveFailedToast();
            refresh();
        } else {
            toast(L.s("رفض المحرك الإغلاق: وقت التركيز لم يكتمل بعد.",
                    "The engine refused to close: focus time is not complete yet."));
            go("session", s.id);
        }
    }

    static boolean validDoneCount(String dc) {
        if (dc == null || dc.trim().isEmpty()) return true;
        try {
            int v = Integer.parseInt(dc.trim());
            return v >= 0 && v <= 100_000;
        } catch (NumberFormatException e) { return false; }
    }

    // ------------------------------------------------------------ record
    private void recordScreen() {
        final Model.Session s = store.doc.session(focusSessionId);
        if (s == null) { go("tabs", null); return; }
        Model.Area area = store.doc.area(s.areaId);
        Model.Template tpl = store.doc.template(s.templateId);
        Logic.Scores sc = Logic.score(eventIndex(), s);
        LinearLayout c = Ui.card(this, L.s("محضر الجلسة", "Session record"));
        Ui.addRow(c, this, L.s("الحالة", "State"), L.stateName(s.state));
        Ui.addRow(c, this, L.s("المجال", "Area"), area != null ? area.name : "—");
        Ui.addRow(c, this, L.s("القالب", "Template"), L.templateName(tpl));
        Ui.addRow(c, this, L.s("الهدف", "Goal"), s.goalText);
        Ui.addRow(c, this, L.s("المخطط", "Planned"),
                Engine.fmtDateTime(s.plannedStart) + " · " + s.plannedMinutes
                        + L.s(" دقيقة", " min"));
        if (s.startedAt > 0) {
            Ui.addRow(c, this, L.s("البدء الفعلي", "Started"), Engine.fmtDateTime(s.startedAt)
                    + (s.lateStartMinutes > 0
                            ? L.s(" (متأخر ", " (late ") + s.lateStartMinutes
                                    + L.s(" دقيقة)", " min)") : ""));
        }
        if (s.endedAt > 0) {
            Ui.addRow(c, this, L.s("الانتهاء", "Ended"), Engine.fmtDateTime(s.endedAt));
        }
        Ui.addRow(c, this, L.s("تركيز منجز", "Focus done"),
                Logic.focusMinutesRounded(s.focusElapsedMs)
                        + L.s(" دقيقة", " min"));
        Ui.addRow(c, this, L.s("محاولات تشتت", "Distraction attempts"),
                Integer.toString(eventIndex().of(s.id).count("distraction_attempt")));
        Ui.addRow(c, this, L.s("إيقافات مؤقتة", "Pauses"),
                s.pauseCount + L.s(" (", " (") + s.pauseMinutesTotal + L.s(" دقيقة)", " min)"));
        Ui.addRow(c, this, L.s("استراحات", "Breaks"),
                s.breaksUsed + L.s(" (", " (") + s.breakMinutesTotal + L.s(" دقيقة)", " min)"));
        if (!s.doneCount.isEmpty()) {
            Ui.addRow(c, this, L.s("أُنجز", "Done"), s.doneCount + " " + s.doneUnit);
        }
        if (!s.stuckPoint.isEmpty()) {
            Ui.addRow(c, this, L.s("نقطة التعثر", "Stuck point"), s.stuckPoint);
        }
        if (!s.note.isEmpty()) Ui.addRow(c, this, L.s("ملاحظة", "Note"), s.note);
        if (s.outcomeEdited) {
            c.addView(Ui.muted(this, L.s("عُدّلت النتيجة يدويًا بعد الإغلاق؛ التعديل ظاهر هنا وفي سجل النزاهة.",
                    "The outcome was edited by hand after closing; the edit is visible here and in the integrity log.")));
        }
        content.addView(c);

        LinearLayout scores = Ui.card(this, L.s("الدرجات وخصوماتها", "Scores and their deductions"));
        scores.addView(Ui.gold(this, L.s("التركيز: ", "Focus: ") + sc.focus + " / 100"));
        if (sc.focusDeductions.isEmpty()) {
            scores.addView(Ui.muted(this, L.s("بلا خصومات.", "No deductions.")));
        }
        for (Logic.Deduction d : sc.focusDeductions) {
            scores.addView(Ui.muted(this, "• " + L.deductionText(d)));
        }
        scores.addView(Ui.gold(this, L.s("النزاهة: ", "Integrity: ") + sc.integrity + " / 100"));
        if (sc.integrityDeductions.isEmpty()) {
            scores.addView(Ui.muted(this, L.s("بلا خصومات.", "No deductions.")));
        }
        for (Logic.Deduction d : sc.integrityDeductions) {
            scores.addView(Ui.muted(this, "• " + L.deductionText(d)));
        }
        scores.addView(Ui.divider(this));
        scores.addView(Ui.body(this, closingLine(s, sc)));
        content.addView(scores);

        // exit requests for this session
        List<Model.ExitRequest> reqs = new ArrayList<Model.ExitRequest>();
        for (Model.ExitRequest r : store.exitsSnapshot()) {
            if (s.id.equals(r.sessionId)) reqs.add(r);
        }
        if (!reqs.isEmpty()) {
            LinearLayout xc = Ui.card(this, L.s("طلبات الخروج", "Exit requests"));
            for (Model.ExitRequest r : reqs) {
                xc.addView(Ui.body(this, Engine.fmtDateTime(r.at) + " · "
                        + L.categoryName(r.category) + " · "
                        + ("approved".equals(r.decision) ? L.s("قُبل", "approved")
                                : L.s("رُفض", "rejected"))
                        + L.s(" · درجة ", " · score ") + r.score
                        + L.s(" · بقرار ", " · by ") + r.decidedBy));
                java.util.List<String> reasonsCopy;
                synchronized (Store.docLock()) {
                    reasonsCopy = new ArrayList<String>(r.reasons);
                }
                for (String reason : reasonsCopy) {
                    xc.addView(Ui.muted(this, "• " + reason));
                }
            }
            content.addView(xc);
        }

        LinearLayout events = Ui.card(this, L.s("سجل الأحداث", "Event log"));
        java.util.List<Model.Event> sessionEvents =
                new ArrayList<Model.Event>();
        for (Model.Event e : store.eventsSnapshot()) {
            if (s.id.equals(e.sessionId)) sessionEvents.add(e);
        }
        boolean any = !sessionEvents.isEmpty();
        int fromIdx = Math.max(0, sessionEvents.size() - 200);
        if (fromIdx > 0) {
            events.addView(Ui.muted(this, L.s(
                    "يُعرض آخر 200 من " + sessionEvents.size()
                            + " حدثًا؛ الأقدم في السجل الكامل.",
                    "Showing the last 200 of " + sessionEvents.size()
                            + " events; older entries are in the full log.")));
        }
        for (int i = fromIdx; i < sessionEvents.size(); i++) {
            Model.Event e = sessionEvents.get(i);
            events.addView(Ui.muted(this, Engine.fmtDateTime(e.at) + " · "
                    + L.eventName(e.type)
                    + (e.detail != null && !e.detail.isEmpty()
                            ? " · " + e.detail : "")));
        }
        if (!any) events.addView(Ui.muted(this, L.s("لا أحداث.", "No events.")));
        content.addView(events);

        LinearLayout actions = Ui.card(this, null);
        if ("missed".equals(s.state)) {
            boolean alreadyRecovered = Logic.hasRecovered(store.doc, s.id);
            if (!alreadyRecovered) {
                Button resched = Ui.button(this, L.s("موعد تعويض (مرة واحدة)", "Recovery slot (once)"), true);
                resched.setOnClickListener(new View.OnClickListener() {
                    @Override public void onClick(View v) { rescheduleDialog(s); }
                });
                actions.addView(resched);
            } else {
                actions.addView(Ui.muted(this, L.s(
                        "استُخدم موعد التعويض الوحيد لهذه الجلسة.",
                        "The single recovery slot for this session has been used.")));
            }
            Button cancel = Ui.button(this, L.s("إلغاء بسجل", "Cancel with a record"), false);
            cancel.setVisibility(alreadyRecovered ? View.GONE : View.VISIBLE);
            cancel.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (!Engine.closeSession(MainActivity.this, store, s,
                            "cancelled", "session_cancelled", System.currentTimeMillis())) {
                        if (store.lastSaveFailed) saveFailedToast();
                        else toast(L.s("رفض المحرك الإلغاء في هذه الحالة.",
                                "The engine refused cancellation in this state."));
                    }
                    refresh();
                }
            });
            actions.addView(cancel);
        }
        if (s.isClosed() && !"cancelled".equals(s.state)) {
            Button edit = Ui.button(this, L.s("تعديل النتيجة (يُسجّل)", "Edit outcome (recorded)"), false);
            edit.setEnabled(store.doc.liveSession() == null);
            edit.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (store.doc.liveSession() != null) {
                        toast(L.s("تعديل محضر مغلق مقفل أثناء جلسة حية.",
                                "Editing a closed record is locked during a live session."));
                        return;
                    }
                    editOutcomeDialog(s);
                }
            });
            actions.addView(edit);
        }
        // No single-record export: records export by day or week only.
        Button back = Ui.button(this, L.s("عودة", "Back"), false);
        back.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { tab = "today"; go("tabs", null); }
        });
        actions.addView(back);
        content.addView(actions);
    }

    private String closingLine(Model.Session s, Logic.Scores sc) {
        if ("completed".equals(s.state)) {
            if (sc.focus >= 90) return L.s(
                    "جلسة نظيفة. هكذا تُدار القاعات. — المراقب",
                    "A clean session. This is how halls are run. — The Proctor");
            if (sc.focus >= 70) return L.s(
                    "اكتملت الجلسة، والمحضر يبيّن أين تسرّب الوقت. — المراقب",
                    "The session completed, and the record shows where time leaked. — The Proctor");
            return L.s("اكتملت بصعوبة. راجع الخصومات قبل الجلسة القادمة. — المراقب",
                    "Completed with difficulty. Review the deductions before the next session. — The Proctor");
        }
        if ("broken".equals(s.state)) return L.s(
                "انقطعت الجلسة وسُجّل سببها. المحضر لا يلوم؛ يصف. — المراقب",
                "The session broke and its reason is recorded. The record does not blame; it describes. — The Proctor");
        if ("missed".equals(s.state)) return L.s(
                "فات الموعد. اختر موعد تعويض أو ألغِ بسجل؛ لا تتركه معلّقًا. — المراقب",
                "The hour was missed. Choose a recovery slot or cancel with a record; do not leave it hanging. — The Proctor");
        if ("cancelled".equals(s.state)) return L.s(
                "أُلغيت الجلسة بسجل ظاهر. — المراقب",
                "The session was cancelled with a visible record. — The Proctor");
        return L.s("المحضر قيد الكتابة. — المراقب", "The record is being written. — The Proctor");
    }

    private void rescheduleDialog(final Model.Session s) {
        LinearLayout form = Ui.column(this);
        form.setPadding(Ui.dp(this, 20), Ui.dp(this, 8), Ui.dp(this, 20), Ui.dp(this, 8));
        form.addView(Ui.body(this, L.s(
                "موعد تعويض واحد في يوم الجلسة الأصلية أو اليوم التالي فقط، ومرة واحدة بلا سلسلة. لا تُكدّس أكثر من جلستي تعويض في اليوم الواحد.",
                "One recovery slot on the original session's day or the next day only, once, never chained. No more than two recovered sessions stack in one day.")));
        final RadioGroup dayGroup = new RadioGroup(this);
        dayGroup.setTag("draft:rs:" + s.id + ":day");
        long nowMs = System.currentTimeMillis();
        long todayStart = Logic.dayStartMs(nowMs, TimeZone.getDefault());
        long tomorrowStart = Logic.addCalendarDays(todayStart, 1,
                TimeZone.getDefault());
        boolean todayOk = Logic.rescheduleDayAllowed(s.plannedStart,
                todayStart, nowMs, TimeZone.getDefault());
        boolean tomorrowOk = Logic.rescheduleDayAllowed(s.plannedStart,
                tomorrowStart, nowMs, TimeZone.getDefault());
        RadioButton today = radio(L.s("اليوم ", "Today ")
                + Engine.fmtDateTime(todayStart).substring(0, 10), todayOk);
        today.setId(1301);
        RadioButton tomorrow = radio(L.s("غدًا ", "Tomorrow ")
                + Engine.fmtDateTime(tomorrowStart).substring(0, 10),
                !todayOk && tomorrowOk);
        tomorrow.setId(1302);
        if (!todayOk) { today.setEnabled(false); today.setAlpha(0.5f); }
        if (!tomorrowOk) {
            tomorrow.setEnabled(false);
            tomorrow.setAlpha(0.5f);
        }
        if (!todayOk && !tomorrowOk) {
            form.addView(Ui.body(this, L.s(
                    "انتهت نافذة التعويض: التعويض في يوم الجلسة الأصلية أو اليوم التالي فقط، وكلاهما خارج النطاق الآن.",
                    "The recovery window has closed: recovery is only on the original day or the next day, and both are out of range now.")));
        }
        dayGroup.addView(today);
        dayGroup.addView(tomorrow);
        form.addView(dayGroup);
        final int[] minute = {18 * 60};
        String savedMinute = draftTextValue(
                "draft:rs:" + s.id + ":time");
        if (savedMinute != null) {
            try {
                int v = Integer.parseInt(savedMinute);
                if (v >= 0 && v < 1440) minute[0] = v;
            } catch (Exception ignored) { }
        }
        final Button pick = Ui.smallButton(this, L.s("وقت البدء: ", "Start time: ")
                + String.format(java.util.Locale.US, "%02d:%02d",
                        minute[0] / 60, minute[0] % 60));
        pick.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                Ui.showTimePicker(MainActivity.this, minute[0],
                        new TimePickerDialog.OnTimeSetListener() {
                            @Override public void onTimeSet(android.widget.TimePicker view,
                                                          int h, int m) {
                                minute[0] = h * 60 + m;
                                putDraftText("draft:rs:" + s.id + ":time",
                                        String.valueOf(minute[0]));
                                pick.setText(L.s("وقت البدء: ", "Start time: ")
                                        + String.format(java.util.Locale.US, "%02d:%02d", h, m));
                            }
                        });
            }
        });
        form.addView(pick);
        bindDialogDrafts(form);
        Ui.showSecureForm(new AlertDialog.Builder(this)
                .setTitle(L.s("موعد تعويض", "Recovery slot"))
                .setView(form)
                .setPositiveButton(L.s("جدول التعويض", "Schedule recovery"),
                        null)
                .setNegativeButton(L.s("تراجع", "Go back"), null),
                form, new Ui.FormAction() {
                    @Override public boolean onPositive(AlertDialog dialog) {
                                long now = System.currentTimeMillis();
                                long dayStart = Logic.dayStartMs(now,
                                        TimeZone.getDefault());
                                if (dayGroup.getCheckedRadioButtonId() == 1302) {
                                    dayStart = Logic.addCalendarDays(dayStart,
                                            1, TimeZone.getDefault());
                                }
                                long planned = Logic.wallTimeMs(dayStart,
                                        minute[0], TimeZone.getDefault());
                                String err = Logic.rescheduleError(store.doc, s, planned,
                                        now, TimeZone.getDefault());
                                if (err != null) {
                                    toast(rescheduleErrorText(err));
                                    return false;
                                }
                                if (Engine.reschedule(MainActivity.this, store, s,
                                        planned, now) == null) {
                                    if (store.lastSaveFailed) saveFailedToast();
                                    else toast(L.s("رفض المحرك إعادة الجدولة.",
                                            "The engine refused the reschedule."));
                                    return false;
                                }
                                clearDraftPrefix("draft:rs:" + s.id + ":");
                                toast(L.s("جُدول التعويض.", "Recovery scheduled."));
                                tab = "today"; go("tabs", null);
                                return true;
                    }
                });

    }

    private String rescheduleErrorText(String err) {
        if ("already_rescheduled".equals(err)) return L.s(
                "استُخدم موعد التعويض الوحيد لهذه الجلسة.",
                "The single recovery slot for this session has been used.");
        if ("recovered_limit_reached".equals(err)) return L.s(
                "بلغت حد جلستي تعويض في ذلك اليوم.",
                "Two recovered sessions already sit on that day.");
        if ("target_in_past".equals(err)) return L.s(
                "الموعد في الماضي. اختر وقتًا قادمًا اليوم أو غدًا.",
                "That time is past. Choose a coming hour today or tomorrow.");
        if ("goal_required".equals(err)) return L.s(
                "هدف الجلسة فارغ؛ لا إعادة جدولة بلا هدف مكتوب.",
                "The session goal is empty; no reschedule without a written goal.");
        return L.s("إعادة الجدولة مسموحة مرة واحدة ليوم الجلسة الأصلية أو اليوم التالي فقط.",
                "Rescheduling is allowed once, to the original session's day or the next day only.");
    }

    private void editOutcomeDialog(final Model.Session s) {
        if (store.doc.liveSession() != null) {
            toast(L.s("تعديل محضر مغلق مقفل أثناء جلسة حية.",
                    "Editing a closed record is locked during a live session."));
            return;
        }
        LinearLayout form = Ui.column(this);
        form.setPadding(Ui.dp(this, 20), Ui.dp(this, 8), Ui.dp(this, 20), Ui.dp(this, 8));
        form.addView(Ui.muted(this, L.s(
                "تعديل محضر مغلق يُسجّل في سجل النزاهة ويخصم 10 من درجة النزاهة، ويبقى ظاهرًا في المحضر.",
                "Editing a closed record is entered in the integrity log, deducts 10 from integrity, and stays visible in the record.")));
        final EditText doneCount = Ui.input(this, L.s("كم أُنجز؟", "How much was done?"), s.doneCount, false);
        final EditText doneUnit = Ui.input(this, L.s("الوحدة", "Unit"), s.doneUnit, false);
        final EditText stuck = Ui.input(this, L.s("نقطة التعثر", "Stuck point"), s.stuckPoint, true);
        final EditText note = Ui.input(this, L.s("ملاحظة", "Note"), s.note, true);
        Ui.limit(doneUnit, 5000);
        Ui.limit(stuck, 100_000);
        Ui.limit(note, 100_000);
        doneCount.setTag("draft:eo:" + s.id + ":count");
        doneUnit.setTag("draft:eo:" + s.id + ":unit");
        stuck.setTag("draft:eo:" + s.id + ":stuck");
        note.setTag("draft:eo:" + s.id + ":note");
        form.addView(doneCount);
        form.addView(doneUnit);
        form.addView(stuck);
        form.addView(note);
        bindDialogDrafts(form);
        Ui.showSecureForm(new AlertDialog.Builder(this)
                .setTitle(L.s("تعديل النتيجة", "Edit outcome"))
                .setView(scrollWrap(form))
                .setPositiveButton(L.s("احفظ التعديل", "Save the edit"),
                        null)
                            .setNegativeButton(L.s("تراجع", "Go back"), null), form, new Ui.FormAction() {
                                @Override public boolean onPositive(AlertDialog dialog) {
                                if (store.doc.liveSession() != null) {
                                    toast(L.s("تعديل محضر مغلق مقفل أثناء جلسة حية.",
                                            "Editing a closed record is locked during a live session."));
                                    return false;
                                }
                                String dc = Logic.trimText(doneCount.getText().toString());
                                if (!validDoneCount(dc)) {
                                    toast(L.s("كم أُنجز يجب أن يكون عددًا صحيحًا غير سالب أو فارغًا.",
                                            "How much was done must be a non-negative whole number or empty."));
                                    return false;
                                }
                                String du = Logic.trimText(doneUnit.getText().toString());
                                String st = Logic.trimText(stuck.getText().toString());
                                String nt = Logic.trimText(note.getText().toString());
                                if (!Logic.largeFieldsEditAllowed(store.doc,
                                        new String[]{s.doneUnit,
                                                s.stuckPoint, s.note},
                                        new String[]{du, st, nt})) {
                                    toast(L.s("بلغ السجل حد الحجم الآمن؛ لم يُحفظ التعديل الكبير. قصّر النص أو صدّر نسخة احتياطية.",
                                            "The record reached its safe-size limit; the large edit was not saved. Shorten the text or export a backup."));
                                    return false;
                                }
                                synchronized (Store.docLock()) {
                                    if (store.doc.session(s.id) != s
                                            || store.doc.liveSession() != null
                                            || !Logic.canAppendEvent(
                                                    store.doc, "manual_edit",
                                                    "kind=outcome")) {
                                        toast(L.s("تغيّرت البيانات أو بلغ السجل حدّه؛ لم يُحفظ التعديل.",
                                                "The data changed or the record reached its limit; the edit was not saved."));
                                        return false;
                                    }
                                    String oldDc = s.doneCount, oldDu = s.doneUnit;
                                    String oldSt = s.stuckPoint, oldNt = s.note;
                                    boolean oldEdited = s.outcomeEdited;
                                    Integer oldFocus = s.focusScore;
                                    Integer oldIntegrity = s.integrityScore;
                                    Logic.EventIndex idx = eventIndex();
                                    int manualBefore = idx.of(s.id)
                                            .count("manual_edit");
                                    s.doneCount = dc; s.doneUnit = du;
                                    s.stuckPoint = st; s.note = nt;
                                    s.outcomeEdited = true;
                                    Model.Event ev = Logic.appendEvent(
                                            store.doc, "manual_edit", s.id,
                                            "kind=outcome",
                                            System.currentTimeMillis());
                                    if (ev == null) {
                                        s.doneCount = oldDc; s.doneUnit = oldDu;
                                        s.stuckPoint = oldSt; s.note = oldNt;
                                        s.outcomeEdited = oldEdited;
                                        return false;
                                    }
                                    Logic.Scores sc = Logic.score(
                                            Logic.updateEventIndex(idx,
                                                    store.doc), s);
                                    if (manualBefore < 10) {
                                        sc.integrity = Math.max(0,
                                                sc.integrity - 10);
                                    }
                                    s.focusScore = sc.focus;
                                    s.integrityScore = sc.integrity;
                                    if (!saveCheckedNoRollback()) {
                                        s.doneCount = oldDc; s.doneUnit = oldDu;
                                        s.stuckPoint = oldSt; s.note = oldNt;
                                        s.outcomeEdited = oldEdited;
                                        s.focusScore = oldFocus;
                                        s.integrityScore = oldIntegrity;
                                        Logic.removeEventForRollback(store.doc, ev);
                                        store.doc.invalidateIndexes();
                                        return false;
                                    }
                                }
                                clearDraftPrefix("draft:eo:" + s.id + ":");
                                refresh();
                                return true;
                                }
                            });

    }

    // ------------------------------------------------------------ SAF
    /** Pending export survives process death during the document
     *  picker: bytes + event kind live in one atomic private file
     *  until the picker returns, instead of only in this activity's
     *  memory. Header: event|createdMillis|length, then the bytes.
     *  Lifetime is one hour with a small future clock skew tolerated;
     *  anything older, further in the future, malformed or over the
     *  backup ceiling is dropped, never written. All file and SAF
     *  I/O runs off the UI thread; callers of setPendingExport are
     *  background threads, and onActivityResult writes in one too. */
    /** Returns the generation naming this pending export, or -1
     *  when another export is already pending or writing: a second
     *  export never overwrites the first one's bytes. */
    private java.io.File pendingFile() {
        return new java.io.File(getFilesDir(), "pending-export.bin");
    }
    private static String newPendingExportId() {
        byte[] b = new byte[16];
        new SecureRandom().nextBytes(b);
        b[6] = (byte) ((b[6] & 0x0f) | 0x40);
        b[8] = (byte) ((b[8] & 0x3f) | 0x80);
        String h = Logic.hexOf(b);
        return h.substring(0, 8) + "-" + h.substring(8, 12) + "-"
                + h.substring(12, 16) + "-" + h.substring(16, 20)
                + "-" + h.substring(20);
    }
    static void resetPendingExportState() {
        long token;
        synchronized (PENDING_LOCK) {
            token = pendingBusyToken;
            if (pendingExport != null) {
                java.util.Arrays.fill(pendingExport, (byte) 0);
            }
            pendingExport = null;
            pendingExportEvent = null;
            pendingExportCreatedAt = 0;
            pendingExportGeneration = 0;
            pendingExportSeq++;
            pendingExportWritten = false;
            pendingExportWriting = false;
            pendingPickerOpen = false;
            pendingBusyToken = 0;
            pendingExportId = null;
            pendingFileMayExist = false;
            pendingLoading = false;
            pendingLoadToken = 0;
            pendingIoInFlight = false;
            pendingClearing = true;
            pendingClearGeneration++;
        }
        final long clearGen = pendingClearGeneration;
        Manage.releaseBusy(token);
        // Store already removed the files on import/start-fresh;
        // this only sweeps debris and never a newer pending file.
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    synchronized (PENDING_LOCK) {
                        if (clearGen != pendingClearGeneration
                                || pendingExportGeneration != 0
                                || pendingFileMayExist) return;
                        deletePendingFilesIo();
                    }
                } finally {
                    synchronized (PENDING_LOCK) {
                        if (clearGen == pendingClearGeneration) {
                            pendingClearing = false;
                        }
                    }
                }
            }
        }, "pending-reset").start();
    }
    private static void deletePendingFilesIo() {
        try {
            java.io.File dir = pendingFilesDir;
            if (dir == null) return;
            java.io.File[] files = dir.listFiles();
            if (files != null) {
                for (java.io.File f : files) {
                    String n = f.getName();
                    if (n.equals("pending-export.bin")
                            || n.equals("pending-export.meta")
                            || (n.startsWith("pending-export.")
                                && n.endsWith(".tmp"))) f.delete();
                }
            }
            Store.syncDir(dir);
        } catch (Throwable ignored) { }
    }
    /** Clears the writing flag for exactly this claim: a
     *  newer claim's flag is never touched. */
    private static void releasePendingWriting(long generation) {
        synchronized (PENDING_LOCK) {
            if (generation != 0
                    && generation == pendingExportGeneration) {
                pendingExportWriting = false;
            }
        }
    }
    /** Conditional clear: only the pending export whose
     *  generation and creation time were observed at the
     *  decision is cleared; generation 0 means the decision
     *  observed no in-memory pending export, and a newer one
     *  appearing since is never deleted by this call. */
    private void clearPendingStateAndFilesAsync(long generation,
            long expectedCreatedAt, boolean terminal) {
        long token;
        synchronized (PENDING_LOCK) {
            if (!Logic.pendingClearAllowed(generation,
                    pendingExportGeneration, expectedCreatedAt,
                    pendingExportCreatedAt,
                    pendingExport != null)) return;
            if (pendingExport != null) {
                java.util.Arrays.fill(pendingExport, (byte) 0);
            }
            token = pendingBusyToken;
            pendingExport = null;
            pendingExportEvent = null;
            pendingExportCreatedAt = 0;
            pendingExportGeneration = 0;
            pendingExportWritten = false;
            pendingExportWriting = false;
            pendingPickerOpen = false;
            pendingBusyToken = 0;
            pendingExportId = null;
            pendingFileMayExist = false;
            pendingLoading = false;
            pendingLoadToken = 0;
            pendingIoInFlight = false;
            pendingClearing = true;
            pendingClearGeneration++;
        }
        final long clearGen = pendingClearGeneration;
        Manage.releaseBusy(token);
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    synchronized (PENDING_LOCK) {
                        if (clearGen != pendingClearGeneration
                                || pendingExportGeneration != 0
                                || pendingFileMayExist) return;
                        deletePendingFilesIo();
                    }
                } finally {
                    synchronized (PENDING_LOCK) {
                        if (clearGen == pendingClearGeneration) {
                            pendingClearing = false;
                        }
                    }
                }
            }
        }, "pending-clear").start();
    }
    private boolean writePendingFileIo(long generation, String event,
            long createdAt, byte[] bytes, boolean written) {
        String exportId;
        synchronized (PENDING_LOCK) { exportId = pendingExportId; }
        return writePendingFileIo(generation, event, createdAt, bytes,
                written, exportId);
    }
    private boolean writePendingFileIo(long generation, String event,
            long createdAt, byte[] bytes, boolean written,
            String exportId) {
        java.io.File tmp = new java.io.File(getFilesDir(),
                "pending-export." + Long.toHexString(System.nanoTime())
                        + ".tmp");
        try {
            String header = "v3|" + event + "|" + createdAt + "|"
                    + bytes.length + "|" + generation + "|"
                    + (written ? "1" : "0") + "|" + exportId;
            byte[] head = (header + "\n").getBytes(
                    java.nio.charset.StandardCharsets.UTF_8);
            byte[] wrapped = store.wrapPendingSegments(head, bytes);
            try {
                java.io.FileOutputStream out =
                        new java.io.FileOutputStream(tmp);
                try {
                    out.write(wrapped);
                    out.getFD().sync();
                } finally { out.close(); }
            } finally {
                java.util.Arrays.fill(wrapped, (byte) 0);
            }
            synchronized (PENDING_LOCK) {
                if (generation != pendingExportGeneration) {
                    tmp.delete();
                    return false;
                }
                java.io.File f = pendingFile();
                if (!tmp.renameTo(f)) {
                    tmp.delete();
                    return false;
                }
            }
            Store.syncDir(getFilesDir());
            new java.io.File(getFilesDir(),
                    "pending-export.meta").delete();
            return true;
        } catch (Throwable e) {
            tmp.delete();
            return false;
        }
    }
    long setPendingExport(byte[] bytes, String event, long busyToken) {
        if (bytes == null || bytes.length == 0
                || bytes.length > Logic.MAX_BACKUP_BYTES
                || !("backup".equals(event) || "text/csv".equals(event)
                        || "application/pdf".equals(event))) {
            return -1;
        }
        // Background caller: an authenticated pending file from a
        // killed process is still pending and is never overwritten.
        if (loadPendingExport()) return -1;
        long generation;
        long createdAt = System.currentTimeMillis();
        String exportId = newPendingExportId();
        synchronized (PENDING_LOCK) {
            if (pendingExportWriting || pendingLoading
                    || pendingClearing || pendingIoInFlight
                    || pendingExportGeneration != 0
                    || pendingFileMayExist) return -1;
            generation = ++pendingExportSeq;
            pendingExportGeneration = generation;
            pendingExport = bytes;
            pendingExportEvent = event;
            pendingExportCreatedAt = createdAt;
            pendingExportWritten = false;
            pendingPickerOpen = false;
            pendingBusyToken = busyToken;
            pendingExportId = exportId;
            pendingFileMayExist = true;
            pendingIoInFlight = true;
        }
        boolean ok = writePendingFileIo(generation, event, createdAt,
                bytes, false);
        synchronized (PENDING_LOCK) {
            pendingIoInFlight = false;
            if (!ok || generation != pendingExportGeneration) {
                if (generation == pendingExportGeneration) {
                    pendingExport = null;
                    pendingExportEvent = null;
                    pendingExportCreatedAt = 0;
                    pendingExportGeneration = 0;
                    pendingBusyToken = 0;
                    pendingExportId = null;
                    pendingFileMayExist = false;
                }
                return -1;
            }
        }
        if (!ok) deletePendingFilesIo();
        return generation;
    }
    private void restorePendingBusyAsync() {
        synchronized (PENDING_LOCK) {
            if (pendingBusyToken != 0 || pendingLoading
                    || pendingExportGeneration != 0) return;
        }
        new Thread(new Runnable() {
            @Override public void run() {
                // Crash debris only; expiry/authenticity come from
                // the wrapped v3 header, never mtime or plaintext.
                try {
                    // Crash debris only, and only while no
                    // pending writer is in flight: the check
                    // and the delete hold the same lock the
                    // writer claims its generation under, so
                    // a live pending temp is never deleted
                    // from under its write.
                    synchronized (PENDING_LOCK) {
                        if (!pendingIoInFlight
                                && !pendingExportWriting
                                && pendingExportGeneration == 0) {
                            java.io.File[] files =
                                    getFilesDir().listFiles();
                            if (files != null) {
                                for (java.io.File f : files) {
                                    String n = f.getName();
                                    if (n.startsWith(
                                                "pending-export.")
                                            && n.endsWith(".tmp")) {
                                        f.delete();
                                    }
                                }
                            }
                        }
                    }
                } catch (Throwable ignored) { }
                if (loadPendingExport()) {
                    synchronized (PENDING_LOCK) {
                        if (pendingBusyToken == 0) {
                            long token = Manage.acquireBusy("export");
                            if (token != 0) pendingBusyToken = token;
                        }
                    }
                }
                handler.post(new Runnable() {
                    @Override public void run() {
                        if (!isFinishing() && !isDestroyed()) refresh();
                    }
                });
            }
        }, "pending-restore").start();
    }
    /** Import gate: a pending export blocks, except on the
     *  Keystore-loss recovery path where the pending file
     *  can never be decrypted and the import/start-fresh
     *  choice quarantines it. */
    boolean pendingExportBlocksImport() {
        boolean recovery = store != null && store.keystoreKeyMissing
                && (store.readOnlyCorrupt
                        || store.pendingExportUndecryptable);
        return Logic.pendingExportBlocksImport(
                hasPendingExportFile(), recovery);
    }
    boolean hasPendingExportFile() {
        synchronized (PENDING_LOCK) {
            return pendingExport != null || pendingExportWriting
                    || pendingLoading || pendingIoInFlight
                    || pendingExportGeneration != 0
                    || pendingFileMayExist;
        }
    }
    static void releaseUriGrant(android.content.Context ctx, Uri uri) {
        if (uri == null) return;
        try {
            ctx.revokeUriPermission(uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION
                            | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        } catch (Exception ignored) { }
        try {
            ctx.getContentResolver().releasePersistableUriPermission(uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION
                            | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        } catch (Exception ignored) { }
    }
    static final class PendingClaim {
        byte[] bytes;
        String event;
        long generation;
        long busyToken;
        long createdAt;
        boolean alreadyWritten;
        String exportId;
        boolean markFailed;
    }
    private PendingClaim claimPendingExport() {
        return claimPendingExport(-1);
    }
    private PendingClaim claimPendingExport(
            long expectedGeneration) {
        if (!loadPendingExport()) return null;
        synchronized (PENDING_LOCK) {
            if (expectedGeneration >= 0
                    && pendingExportGeneration
                            != expectedGeneration) return null;
            if (pendingExportWriting || pendingLoading
                    || pendingClearing || pendingIoInFlight
                    || pendingExport == null) return null;
            if (pendingBusyToken == 0) {
                long token = Manage.acquireBusy("export");
                if (token == 0) return null;
                pendingBusyToken = token;
            }
            PendingClaim claim = new PendingClaim();
            claim.bytes = pendingExport;
            claim.event = pendingExportEvent;
            claim.generation = pendingExportGeneration;
            claim.busyToken = pendingBusyToken;
            claim.createdAt = pendingExportCreatedAt;
            claim.alreadyWritten = pendingExportWritten;
            claim.exportId = pendingExportId;
            pendingExportWriting = true;
            return claim;
        }
    }
    long currentPendingGeneration() {
        synchronized (PENDING_LOCK) { return pendingExportGeneration; }
    }
    long currentPendingBusyToken() {
        synchronized (PENDING_LOCK) { return pendingBusyToken; }
    }
    String pendingExportGoneMessage() {
        String state = lastPendingExportState;
        if ("future".equals(state)) return L.s(
                "حُذف التصدير المعلّق لأن وقته في المستقبل (ساعة الجهاز تغيّرت)؛ أعد التصدير.",
                "The pending export was deleted because its time is in the future (the device clock changed); export again.");
        if ("invalid".equals(state)) return L.s(
                "حُذف التصدير المعلّق لأن ملفه غير صالح الشكل؛ أعد التصدير.",
                "The pending export was deleted because its file shape is invalid; export again.");
        if ("keystore".equals(state)) return L.s(
                "التصدير المعلّق محفوظ ولم يُحذف؛ أُبطل مفتاح Keystore، وسيبقى الملف حتى تختار الاستيراد أو البدء الجديد.",
                "The pending export is kept, not deleted; the Keystore key was invalidated, and the file stays until you choose import or start-fresh.");
        if ("retry".equals(state)) return L.s(
                "التصدير المعلّق محفوظ ولم يُحذف؛ تعذّرت قراءته مؤقتًا. أعد المحاولة.",
                "The pending export is kept, not deleted; it could not be read temporarily. Retry.");
        if ("unreadable".equals(state)) return L.s(
                "حُذف التصدير المعلّق لأن محتواه تعذّرت قراءته أو فكّه؛ أعد التصدير.",
                "The pending export was deleted because its content could not be read or unwrapped; export again.");
        return L.s("انتهت مهلة التصدير المعلّق (ساعة) وحُذف؛ أعد التصدير إن أردت.",
                "The pending export expired (one hour) and was deleted; export again if you wish.");
    }
    /** Background only. The whole header lives inside the wrap;
     *  nothing outside it is trusted for BUSY, expiry or resume. */
    private boolean loadPendingExport() {
        long now = System.currentTimeMillis();
        boolean doLoad = false;
        long loadToken = 0;
        long expiredGeneration = 0;
        long expiredCreatedAt = 0;
        synchronized (PENDING_LOCK) {
            if (pendingExport != null) {
                if (Logic.pendingExportValid(pendingExportCreatedAt,
                        now, pendingExport.length)) return true;
                expiredGeneration = pendingExportGeneration;
                expiredCreatedAt = pendingExportCreatedAt;
                lastPendingExportState = Logic.pendingExportState(true,
                        pendingExportCreatedAt, now, true);
            } else if (!pendingFileMayExist
                    && pendingExportGeneration == 0) {
                return false;
            } else if (pendingLoading || pendingClearing
                    || pendingIoInFlight) {
                return pendingExportGeneration != 0;
            } else {
                pendingLoading = true;
                pendingLoadToken = ++pendingLoadSeq;
                loadToken = pendingLoadToken;
                doLoad = true;
            }
        }
        if (doLoad) return loadPendingExportFile(now, loadToken);
        clearPendingStateAndFilesAsync(expiredGeneration,
                expiredCreatedAt, true);
        return false;
    }
    private boolean loadPendingExportFile(long now, long loadToken) {
        long observedGeneration;
        long observedCreatedAt;
        synchronized (PENDING_LOCK) {
            observedGeneration = pendingExportGeneration;
            observedCreatedAt = pendingExportCreatedAt;
        }
        byte[] plain = null;
        String failure = "invalid";
        long createdGuess = 0;
        try {
            java.io.File f = pendingFile();
            if (!f.isFile()) {
                synchronized (PENDING_LOCK) {
                    if (loadToken == pendingLoadToken) {
                        pendingLoading = false;
                        pendingLoadToken = 0;
                        pendingFileMayExist = false;
                    }
                }
                return false;
            }
            if (f.length() <= 0
                    || f.length() > Logic.MAX_BACKUP_BYTES + 4096L) {
                failure = "invalid";
                throw new IllegalStateException("pending size");
            }
            byte[] wrapped = Store.readAll(f);
            try { plain = store.unwrapPending(wrapped); }
            finally {
                java.util.Arrays.fill(wrapped, (byte) 0);
                wrapped = null;
            }
            int nl = -1;
            for (int i = 0; i < Math.min(plain.length, 512); i++) {
                if (plain[i] == '\n') { nl = i; break; }
            }
            if (nl <= 0) throw new IllegalStateException("pending header");
            String header = new String(plain, 0, nl,
                    java.nio.charset.StandardCharsets.UTF_8);
            String[] parts = header.split("\\|", -1);
            if (parts.length == 6 || parts.length == 7) {
                try { createdGuess = Long.parseLong(parts[2]); }
                catch (Exception ignored) { }
            }
            if (!Logic.pendingExportHeaderValid(header, plain.length,
                    now)) {
                failure = Logic.pendingExportState(false, createdGuess,
                        now, false);
                throw new IllegalStateException("pending invalid");
            }
            long length = Long.parseLong(parts[3]);
            byte[] payload = java.util.Arrays.copyOfRange(plain,
                    nl + 1, plain.length);
            if (payload.length != length) {
                failure = "unreadable";
                throw new IllegalStateException("pending length");
            }
            long headerCreatedAt = Long.parseLong(parts[2]);
            long installNow = System.currentTimeMillis();
            boolean install;
            synchronized (PENDING_LOCK) {
                install = Logic.pendingInstallAllowed(loadToken,
                        pendingLoadToken, observedGeneration,
                        pendingExportGeneration, observedCreatedAt,
                        pendingExportCreatedAt,
                        pendingExport != null, headerCreatedAt,
                        installNow, payload.length);
                if (loadToken == pendingLoadToken) {
                    pendingLoading = false;
                    pendingLoadToken = 0;
                }
                if (!install) {
                    // Stale load (a reset/newer pending stands)
                    // or expired during the unwrap: never
                    // overwrite the newer state. A newer valid
                    // pending still answers true to the caller.
                    java.util.Arrays.fill(payload, (byte) 0);
                    if (pendingExport != null
                            && Logic.pendingExportValid(
                                    pendingExportCreatedAt,
                                    installNow,
                                    pendingExport.length)) {
                        return true;
                    }
                    if (loadToken == pendingLoadToken
                            || observedGeneration
                                    == pendingExportGeneration) {
                        lastPendingExportState =
                                Logic.pendingExportState(true,
                                        headerCreatedAt, installNow,
                                        true);
                    }
                    return false;
                }
                pendingExport = payload;
                pendingExportEvent = parts[1];
                pendingExportCreatedAt = Long.parseLong(parts[2]);
                pendingExportGeneration = Long.parseLong(parts[4]);
                if (pendingExportGeneration > pendingExportSeq) {
                    pendingExportSeq = pendingExportGeneration;
                }
                pendingExportWritten =
                        Logic.pendingExportWritten(header);
                pendingExportId = parts.length == 7 ? parts[6]
                        : stablePendingExportId(
                                pendingExportGeneration,
                                pendingExportCreatedAt,
                                pendingExportEvent);
                pendingFileMayExist = true;
            }
            return true;
        } catch (Store.KeystoreInvalidatedException e) {
            // Permanent invalidation: the pending export stays
            // exactly where it is until the user chooses import
            // or start-fresh; deleting it here would destroy it
            // before that choice.
            synchronized (PENDING_LOCK) {
                if (loadToken == pendingLoadToken) {
                    lastPendingExportState = "keystore";
                    pendingLoading = false;
                    pendingLoadToken = 0;
                    pendingFileMayExist = true;
                }
            }
            return false;
        } catch (Store.KeystoreTransientException e) {
            synchronized (PENDING_LOCK) {
                if (loadToken == pendingLoadToken) {
                    lastPendingExportState = "retry";
                    pendingLoading = false;
                    pendingLoadToken = 0;
                    pendingFileMayExist = true;
                }
            }
            return false;
        } catch (OutOfMemoryError e) {
            synchronized (PENDING_LOCK) {
                if (loadToken == pendingLoadToken) {
                    lastPendingExportState = "retry";
                    pendingLoading = false;
                    pendingLoadToken = 0;
                    pendingFileMayExist = true;
                }
            }
            return false;
        } catch (Throwable e) {
            boolean ownLoad;
            synchronized (PENDING_LOCK) {
                ownLoad = loadToken == pendingLoadToken;
                if (ownLoad) {
                    lastPendingExportState = failure;
                    pendingLoading = false;
                    pendingLoadToken = 0;
                }
            }
            if (ownLoad) {
                clearPendingStateAndFilesAsync(observedGeneration,
                        observedCreatedAt, true);
            }
            return false;
        } finally {
            if (plain != null) java.util.Arrays.fill(plain, (byte) 0);
        }
    }
    private static String stablePendingExportId(long generation,
            long createdAt, String event) {
        String h = Logic.sha256Hex("pending|" + generation + "|"
                + createdAt + "|" + event);
        return h.substring(0, 8) + "-" + h.substring(8, 12)
                + "-4" + h.substring(13, 16) + "-8"
                + h.substring(17, 20) + "-" + h.substring(20, 32);
    }
    boolean clearPendingExport(long generation) {
        long createdAt;
        synchronized (PENDING_LOCK) {
            if (generation == 0
                    || generation != pendingExportGeneration
                    || pendingExportWriting || pendingIoInFlight) {
                return false;
            }
            createdAt = pendingExportCreatedAt;
        }
        clearPendingStateAndFilesAsync(generation, createdAt,
                false);
        return true;
    }
    private boolean finishPendingExport(long generation) {
        long createdAt;
        synchronized (PENDING_LOCK) {
            if (generation == 0
                    || generation != pendingExportGeneration) {
                return false;
            }
            pendingExportWriting = false;
            createdAt = pendingExportCreatedAt;
        }
        clearPendingStateAndFilesAsync(generation, createdAt,
                true);
        return true;
    }
    boolean expirePendingExportIfNeeded(long now) {
        long expiredGeneration = 0;
        long expiredCreatedAt = 0;
        synchronized (PENDING_LOCK) {
            if (pendingExportWriting || pendingIoInFlight) return false;
            if (pendingExport != null
                    || pendingExportGeneration != 0) {
                if (pendingExportCreatedAt > 0
                        && Logic.pendingExportValid(
                                pendingExportCreatedAt, now,
                                pendingExport == null ? 1
                                        : pendingExport.length)) {
                    return false;
                }
                expiredGeneration = pendingExportGeneration;
                expiredCreatedAt = pendingExportCreatedAt;
                lastPendingExportState = Logic.pendingExportState(true,
                        pendingExportCreatedAt, now, true);
            } else if (pendingFileMayExist && !pendingLoading
                    && !pendingClearing) {
                // Validate off the UI thread; expiry is announced
                // after the authenticated header is read.
                restorePendingBusyAsync();
                return false;
            } else {
                return false;
            }
        }
        clearPendingStateAndFilesAsync(expiredGeneration,
                expiredCreatedAt, true);
        return true;
    }
    private boolean markPendingWritten(long generation) {
        String event; long createdAt; byte[] bytes;
        synchronized (PENDING_LOCK) {
            if (generation != pendingExportGeneration
                    || pendingExport == null) return false;
            if (pendingExportWritten) return true;
            event = pendingExportEvent;
            createdAt = pendingExportCreatedAt;
            bytes = pendingExport;
            pendingIoInFlight = true;
        }
        boolean ok = writePendingFileIo(generation, event, createdAt,
                bytes, true);
        synchronized (PENDING_LOCK) {
            pendingIoInFlight = false;
            if (ok && generation == pendingExportGeneration) {
                pendingExportWritten = true;
                return true;
            }
        }
        return false;
    }
    private boolean recordExportEvent(PendingClaim claim) {
        String format = "text/csv".equals(claim.event) ? "csv"
                : "application/pdf".equals(claim.event) ? "pdf"
                : "backup";
        String detail = "format=" + format + ";id=" + claim.exportId;
        synchronized (Store.docLock()) {
            if (Logic.hasExportEventSince(store.doc, claim.event,
                    claim.createdAt, claim.exportId)) {
                return true;
            }
            Model.Event ev = Logic.appendEvent(store.doc,
                    "data_exported", null, detail,
                    System.currentTimeMillis());
            if (ev == null) return true; // log cap: file stands
            if (store.save()) return true;
            Logic.removeEventForRollback(store.doc, ev);
            store.doc.invalidateIndexes();
            return false;
        }
    }
    void notePickerOpen() {
        notePickerOpen(currentPendingGeneration());
    }
    void notePickerOpen(long generation) {
        synchronized (PENDING_LOCK) {
            pendingPickerOpen = true;
            pendingPickerGeneration = generation;
        }
    }
    void notePickerClosed() {
        synchronized (PENDING_LOCK) {
            pendingPickerOpen = false;
            pendingPickerGeneration = -1;
        }
    }
    /** Explicit resume/cancel when a pending export is stranded
     *  (picker result lost / activity recreated). */
    void pendingExportBanner() {
        boolean show;
        boolean written;
        synchronized (PENDING_LOCK) {
            show = !pendingPickerOpen && !pendingExportWriting
                    && !pendingClearing
                    && (pendingExport != null
                        || pendingExportGeneration != 0
                        || pendingFileMayExist);
            written = pendingExportWritten;
        }
        if (!show || content == null) return;
        LinearLayout c = Ui.card(this, L.s("تصدير معلّق",
                "Pending export"));
        c.addView(Ui.body(this, written
                ? L.s("كُتب ملف التصدير لكن تسجيله في المحضر لم يكتمل. الاستئناف يسجّله فقط ولا يعيد الكتابة.",
                        "The export file was written but recording it did not finish. Resume only records it; it does not rewrite.")
                : L.s("يوجد تصدير معلّق لم يُكتب بعد. استأنفه لاختيار موضع الحفظ، أو ألغه صراحة.",
                        "A pending export has not been written yet. Resume it to pick a save location, or cancel it explicitly.")));
        Button resume = Ui.button(this, L.s("استئناف التصدير",
                "Resume export"), true);
        resume.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                // Authenticated load/validation off the UI thread.
                new Thread(new Runnable() {
                    @Override public void run() {
                        boolean loaded = loadPendingExport();
                        String ev = null;
                        boolean wasWritten = false;
                        synchronized (PENDING_LOCK) {
                            ev = pendingExportEvent;
                            wasWritten = pendingExportWritten;
                        }
                        if (!loaded) {
                            runOnUiThread(new Runnable() {
                                @Override public void run() {
                                    toast(pendingExportGoneMessage());
                                    refresh();
                                }
                            });
                            return;
                        }
                        if (wasWritten) {
                            PendingClaim claim = claimPendingExport();
                            boolean ok = false;
                            try {
                                ok = claim != null
                                        && recordExportEvent(claim);
                                if (ok) {
                                    finishPendingExport(
                                            claim.generation);
                                }
                            } catch (Throwable claimFailed) {
                                ok = false;
                            } finally {
                                if (claim != null) {
                                    releasePendingWriting(
                                            claim.generation);
                                }
                            }
                            final boolean done = ok;
                            runOnUiThread(new Runnable() {
                                @Override public void run() {
                                    toast(done
                                            ? L.s("سُجّل التصدير.", "Export recorded.")
                                            : L.s("تعذّر تسجيل التصدير بعد؛ بقي معلّقًا للمحاولة مجددًا.",
                                                    "The export still could not be recorded; it stays pending to retry."));
                                    refresh();
                                }
                            });
                            return;
                        }
                        final String event = ev;
                        runOnUiThread(new Runnable() {
                            @Override public void run() {
                                if (isFinishing() || isDestroyed()) return;
                                Intent i = new Intent(
                                        Intent.ACTION_CREATE_DOCUMENT);
                                i.addCategory(Intent.CATEGORY_OPENABLE);
                                i.setType("backup".equals(event)
                                        ? "application/octet-stream"
                                        : event == null ? "*/*" : event);
                                i.putExtra(Intent.EXTRA_TITLE,
                                        "backup".equals(event)
                                                ? "djn-proctor-backup.djnproctor"
                                                : "text/csv".equals(event)
                                                ? "djn-proctor.csv"
                                                : "djn-proctor.pdf");
                                notePickerOpen();
                                try {
                                    startActivityForResult(i, REQ_CREATE);
                                } catch (Exception launchFailed) {
                                    synchronized (PENDING_LOCK) {
                                        pendingPickerOpen = false;
                                    }
                                    toast(L.s("تعذّر فتح منتقي المستندات؛ بقي التصدير معلّقًا للاستئناف أو الإلغاء.",
                                            "The document picker could not open; the export stays pending for resume or cancel."));
                                    refresh();
                                }
                            }
                        });
                    }
                }, "pending-resume").start();
            }
        });
        c.addView(resume);
        Button cancel = Ui.dangerButton(this, L.s("إلغاء التصدير المعلّق",
                "Cancel pending export"));
        cancel.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                new Thread(new Runnable() {
                    @Override public void run() {
                        boolean loaded = loadPendingExport();
                        boolean cleared = loaded && clearPendingExport(
                                currentPendingGeneration());
                        runOnUiThread(new Runnable() {
                            @Override public void run() {
                                if (cleared) {
                                    toast(L.s("أُلغي التصدير المعلّق وحُذف.",
                                            "Pending export cancelled and deleted."));
                                }
                                refresh();
                            }
                        });
                    }
                }, "pending-cancel").start();
            }
        });
        c.addView(cancel);
        content.addView(c, 0);
    }
    /** Pre-existing size of the picked document, -1 unknown. */
    private long documentSize(Uri uri) {
        android.database.Cursor c = null;
        try {
            c = getContentResolver().query(uri,
                    new String[]{android.provider.OpenableColumns.SIZE},
                    null, null, null);
            if (c != null && c.moveToFirst()) {
                int i = c.getColumnIndex(
                        android.provider.OpenableColumns.SIZE);
                if (i >= 0 && !c.isNull(i)) return c.getLong(i);
            }
        } catch (Exception ignored) { }
        finally { if (c != null) c.close(); }
        return -1;
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == REQ_CREATE) {
            final long pickerGeneration;
            synchronized (PENDING_LOCK) {
                pendingPickerOpen = false;
                pickerGeneration = pendingPickerGeneration;
                pendingPickerGeneration = -1;
            }
            if (result != RESULT_OK || data == null || data.getData() == null) {
                new Thread(new Runnable() {
                    @Override public void run() {
                        if (pickerGeneration >= 0
                                && loadPendingExport()) {
                            clearPendingExport(pickerGeneration);
                        }
                    }
                }, "pending-picker-cancel").start();
                toast(L.s("أُلغي التصدير؛ لم يُكتب ملف.",
                        "Export cancelled; no file was written."));
                refresh();
                return;
            }
            final Uri uri = data.getData();
            toast(L.s("يُكتب الملف…", "Writing the file…"));
            // SAF write off the UI thread: a slow provider must not
            // freeze the hall, and the pending file is read there too.
            new Thread(new Runnable() {
                @Override public void run() {
                    PendingClaim claim = pickerGeneration >= 0
                            ? claimPendingExport(pickerGeneration)
                            : null;
                    boolean pickerOk = false;
                    boolean pickerHadData = claim != null;
                    boolean pickerRefused = false;
                    boolean pickerCloseWarn = false;
                    boolean pickerRecorded = false;
                    boolean pickerMarkFailed = false;
                    try {
                    boolean loaded = claim != null;
                    final byte[] bytes = loaded ? claim.bytes : null;
                    final String event = loaded ? claim.event : null;
                    final long generation = loaded ? claim.generation : 0;
                    final long busyToken = loaded ? claim.busyToken : 0;
                    boolean written = loaded && claim.alreadyWritten;
                    boolean closeFailed = false;
                    boolean refusedExisting = false;
                    long preSize = -1;
                    if (loaded && bytes != null && !claim.alreadyWritten) {
                        // Replacement is refused before opening:
                        // "wt" would truncate a pre-existing file,
                        // and claiming afterwards that it was not
                        // deleted would be false. A pre-existing
                        // empty file is indistinguishable from a
                        // newly created one, so nothing picked is
                        // ever deleted here.
                        preSize = documentSize(uri);
                        if (Logic.safReplacementRefused(preSize)) {
                            refusedExisting = true;
                        } else {
                            OutputStream out = null;
                            try {
                                out = getContentResolver()
                                        .openOutputStream(uri, "wt");
                                if (out == null) {
                                    throw new IllegalStateException(
                                            "no stream");
                                }
                                int off = 0;
                                while (off < bytes.length) {
                                    int n = Math.min(65536,
                                            bytes.length - off);
                                    out.write(bytes, off, n);
                                    off += n;
                                }
                                out.flush();
                                written = true;
                            } catch (Exception e) {
                                written = false;
                            } finally {
                                if (out != null) {
                                    try { out.close(); }
                                    catch (Exception e) {
                                        // Close failure is a
                                        // write failure: pending
                                        // stays for resume/cancel
                                        // and nothing is recorded
                                        // as exported. The picked
                                        // document is never deleted.
                                        if (written) closeFailed = true;
                                        written = false;
                                    }
                                }
                            }
                            if (closeFailed
                                    && documentSize(uri)
                                            == bytes.length) {
                                // The document holds exactly
                                // the bytes written; only the
                                // close reported an error, so
                                // the export stands with a
                                // warning instead of stranding
                                // as unwritten.
                                written = true;
                            }
                            if (written) {
                                long finalSize = documentSize(uri);
                                if (finalSize >= 0
                                        && finalSize != bytes.length) {
                                    // Empty/truncated second
                                    // document: not a success.
                                    written = false;
                                }
                            }
                        }
                    }
                    final boolean refused = refusedExisting;
                    final boolean closeWarn = closeFailed;
                    releaseUriGrant(MainActivity.this, uri);
                    final boolean ok = written;
                    final boolean hadData = loaded;
                    // Idempotent finish in the background, whatever
                    // the activity state: mark written, record the
                    // event once under the doc lock, only then
                    // clear pending + BUSY. A save failure keeps
                    // the written pending export for resume.
                    boolean recorded = false;
                    boolean markFailed = false;
                    if (ok && claim != null) {
                        markFailed = !claim.alreadyWritten
                                && !markPendingWritten(generation);
                        claim.markFailed = markFailed;
                        recorded = recordExportEvent(claim);
                        if (recorded) {
                            finishPendingExport(generation);
                        } else {
                            synchronized (PENDING_LOCK) {
                                pendingExportWriting = false;
                            }
                        }
                    } else if (claim != null && !refusedExisting
                            && hadData) {
                        // Write failed: keep pending for explicit
                        // resume/cancel instead of stranding BUSY.
                        synchronized (PENDING_LOCK) {
                            pendingExportWriting = false;
                        }
                    } else if (claim != null && refusedExisting) {
                        synchronized (PENDING_LOCK) {
                            pendingExportWriting = false;
                        }
                    }
                    pickerOk = ok;
                    pickerHadData = hadData;
                    pickerRefused = refused;
                    pickerCloseWarn = closeWarn;
                    pickerRecorded = recorded;
                    pickerMarkFailed = markFailed;
                    } catch (Throwable claimFailed) {
                        // Writing flag released in finally; the
                        // pending export stays for resume/cancel.
                    } finally {
                        if (claim != null) {
                            releasePendingWriting(claim.generation);
                        }
                    }
                    final boolean ok = pickerOk;
                    final boolean hadData = pickerHadData;
                    final boolean refused = pickerRefused;
                    final boolean closeWarn = pickerCloseWarn;
                    final boolean wasRecorded = pickerRecorded;
                    final boolean wasMarkFailed = pickerMarkFailed;
                    runOnUiThread(new Runnable() {
                        @Override public void run() {
                            if (isFinishing() || isDestroyed()) return;
                            if (ok && wasRecorded) {
                                toast(closeWarn
                                        ? L.s("كُتب الملف كاملًا، لكن إغلاقه أبلغ عن خطأ؛ تحقق منه قبل الاعتماد عليه.",
                                                "The file was written in full, but closing it reported an error; verify it before relying on it.")
                                        : L.s("تم التصدير.", "Exported."));
                            } else if (ok) {
                                toast(wasMarkFailed
                                        ? L.s("كُتب الملف، لكن تعذّر تسجيله وتعذّر وسمه كمكتوب؛ الاستئناف قد يطلب اختيار موضع جديد، فلا تكتب فوق الملف نفسه.",
                                                "The file was written, but recording it and marking it written both failed; resume may ask for a new location, so do not write over the same file.")
                                        : L.s("كُتب الملف، لكن تعذّر تسجيله في المحضر؛ بقي معلّقًا، استأنفه للتسجيل فقط.",
                                                "The file was written, but recording it failed; it stays pending, resume to record only."));
                            } else if (!hadData) {
                                toast(L.s("ضاعت بيانات التصدير أو انتهت مهلتها قبل الكتابة؛ لم يُحذف المستند المختار. أعد التصدير.",
                                        "The export data was lost or expired before writing; the picked document was not deleted. Export again."));
                            } else if (refused) {
                                toast(L.s("رفض الاستبدال: الملف المختار موجود وفيه بيانات، فلم يُفتح ولم يُقتطع. استأنف التصدير المعلّق واختر اسمًا جديدًا.",
                                        "Replacement refused: the picked file already holds data, so it was not opened or truncated. Resume the pending export and pick a new name."));
                            } else {
                                toast(L.s("تعذّر التصدير؛ بقي معلّقًا للاستئناف أو الإلغاء الصريح، وقد يكون المستند جزئيًا إن بدأت الكتابة.",
                                        "Export failed; it stays pending for explicit resume or cancel, and the document may be partial if writing had begun."));
                            }
                            refresh();
                        }
                    });
                }
            }).start();
            return;
        } else if (request == REQ_OPEN) {
            if (result != RESULT_OK || data == null || data.getData() == null) return;
            Manage.importBackup(this, data.getData());
        }
        refresh();
    }

    /** Reads a picked document with a hard cap and no memory
     *  doubling: the provider's declared size, when present and in
     *  range, sizes the single allocation; a lying or oversized
     *  declaration is refused by Logic.readBounded. */
    byte[] readUri(Uri uri, int maxBytes) throws Exception {
        long declared = -1;
        android.database.Cursor cursor = null;
        try {
            cursor = getContentResolver().query(uri,
                    new String[]{android.provider.OpenableColumns.SIZE},
                    null, null, null);
            if (cursor != null && cursor.moveToFirst()) {
                int col = cursor.getColumnIndex(
                        android.provider.OpenableColumns.SIZE);
                if (col >= 0 && !cursor.isNull(col)) {
                    declared = cursor.getLong(col);
                }
            }
        } catch (Exception ignored) {
            declared = -1;
        } finally {
            if (cursor != null) cursor.close();
        }
        InputStream in = getContentResolver().openInputStream(uri);
        if (in == null) throw new IllegalStateException("no stream");
        try {
            return Logic.readBounded(in, maxBytes, declared);
        } finally { in.close(); }
    }
}
