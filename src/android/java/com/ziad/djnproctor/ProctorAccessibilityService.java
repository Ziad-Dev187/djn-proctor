package com.ziad.djnproctor;

import android.accessibilityservice.AccessibilityService;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Handler;
import android.os.Looper;
import android.graphics.PixelFormat;
import android.os.Build;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityEvent;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.HashSet;
import java.util.Set;

/** Blocking service. During a live session it reads only the
 *  package, class and type of visible windows, so a blocked app in
 *  split-screen/PiP/freeform is seen and system doors (dialer,
 *  incoming call, volume, keyguard) are told apart from doors to
 *  disabling the blocker (Quick Settings, notification shade).
 *  It never reads screen text, content descriptions, child nodes,
 *  messages or files. Allowed apps and the dialer always pass. */
public class ProctorAccessibilityService extends AccessibilityService {
    private WindowManager wm;
    private View overlay;
    private String overlayForPackage;
    private String lastAttemptPackage;
    private long lastAttemptAt;
    private String foregroundPackage;
    private BroadcastReceiver screenReceiver;
    private java.util.Set<String> dialerCache;
    private long dialerCacheAt;
    private final java.util.Map<String, Boolean> systemPackageCache =
            new java.util.HashMap<String, Boolean>();
    private long systemPackageCacheAt;
    private final java.util.Map<String, Long> lastAttemptByPackage =
            new java.util.LinkedHashMap<String, Long>(64, 0.75f, true) {
                @Override protected boolean removeEldestEntry(
                        java.util.Map.Entry<String, Long> e) {
                    return size() > 256;
                }
            };
    private String dedupSessionId;
    private String blindRecordedSessionId;
    private long blindRecordedAt;
    private String attemptCountSession;
    private int attemptCountCache;
    private int attemptCountEvents = -1;
    private long attemptCountFingerprint;
    private boolean sightedEvaluation;
    // Emergency arming lives in the service, keyed to the session:
    // recreating the overlay (another blocked window, a door coming
    // and going) must not silently disarm a deliberate first tap.
    private boolean emergencyArmed;
    private String emergencyArmedSessionId;
    private String overlayFailureSessionId;
    private long overlayFailureAt;
    private long onlyIgnoredSinceMono;
    private String onlyIgnoredSessionId;
    static final long ONLY_IGNORED_EXPIRY_MS = 60_000L;

    /** Live-connection heartbeat: set on connect, refreshed by the
     *  periodic re-evaluation and every window event, cleared on
     *  unbind/destroy. Starting a session requires a fresh beat,
     *  not merely the enabled-services setting. */
    private static volatile ProctorAccessibilityService current;
    private static volatile long lastHeartbeatMono;
    private static volatile boolean connected;
    private static volatile int consecutiveEvalFailures;
    /** Connected but seeing no visible window: a second space,
     *  work profile, cloned app or secondary display the window
     *  list does not name. Blind never counts as fresh. */
    private static volatile boolean blind;
    static boolean heartbeatBlind() { return blind && connected; }
    static boolean heartbeatFresh() {
        return "fresh".equals(heartbeatState());
    }
    static String heartbeatState() {
        return Logic.heartbeatState(connected, lastHeartbeatMono,
                android.os.SystemClock.elapsedRealtime(),
                consecutiveEvalFailures, blind);
    }
    static int evalFailures() { return consecutiveEvalFailures; }
    /** Only a successful real evaluation beats; a failure counts
     *  and never refreshes the heartbeat. */
    private void beat() {
        if (current != this) return;
        connected = true;
        consecutiveEvalFailures = 0;
        lastHeartbeatMono = android.os.SystemClock.elapsedRealtime();
    }
    private void evalFailed() {
        if (current != this) return;
        connected = true;
        consecutiveEvalFailures++;
    }
    private static void clearHeartbeat() {
        connected = false;
        lastHeartbeatMono = 0;
        consecutiveEvalFailures = 0;
        blind = false;
    }
    /** A beat is earned only by a sighted evaluation. */
    private void beatIfSighted() {
        if (Logic.heartbeatBeatAllowed(Engine.screenOn(this),
                blind, sightedEvaluation)) beat();
    }
    private final Handler handler = new Handler(Looper.getMainLooper());
    // Re-evaluates blocking while a break runs over its limit, so the
    // focus screen returns even if the user never switches apps.
    private final Runnable reevaluate = new Runnable() {
        @Override public void run() {
            if (current != ProctorAccessibilityService.this) return;
            // Periodic re-evaluation is not a new approach: it must
            // never inflate the attempt count for a package that simply
            // stayed in the foreground. Every visible window is
            // checked (split-screen, PiP, freeform), not only the
            // single foreground package.
            try {
                evaluateVisibleWindows(false);
                beatIfSighted();
            } catch (Throwable ignored) {
                evalFailed();
            } finally {
                handler.postDelayed(this, 15_000L);
            }
        }
    };

    @Override public void onInterrupt() {
        // No spoken feedback to interrupt; blocking state is unchanged.
    }

    @Override public void onAccessibilityEvent(AccessibilityEvent event) {
        if (current != this) return;
        if (event == null) return; // a null event proves nothing
        int type = event.getEventType();
        if (type != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED
                && type != AccessibilityEvent.TYPE_WINDOWS_CHANGED) {
            return;
        }
        boolean changed = false;
        CharSequence pkg = event.getPackageName();
        if (type == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED
                && pkg != null && pkg.length() > 0) {
            changed = !pkg.toString().equals(foregroundPackage);
            foregroundPackage = pkg.toString();
        }
        // One decision over every visible window: a passing window
        // event can never hide the blocker while a blocked window
        // (split-screen/PiP/freeform) is still visible.
        try {
            evaluateVisibleWindows(changed);
            beatIfSighted();
        } catch (Throwable t) {
            evalFailed();
        }
    }

    @Override protected void onServiceConnected() {
        current = this;
        wm = (WindowManager) getSystemService(WINDOW_SERVICE);
        Store store = Store.get(this);
        Engine.checkpoint(this, store, System.currentTimeMillis(), false);
        // Seed attempt dedup per package from the log so a process
        // restart does not recount any recent approach.
        synchronized (Store.docLock()) {
            Model.Session liveSeed = store.doc.liveSession();
            dedupSessionId = liveSeed != null
                    ? Logic.normalizeGuidId(liveSeed.id) : null;
            lastAttemptByPackage.clear();
            lastAttemptByPackage.putAll(Logic.seedAttemptDedup(
                    store.doc.events,
                    liveSeed != null ? liveSeed.id : null,
                    System.currentTimeMillis()));
            lastAttemptPackage = null;
            lastAttemptAt = 0;
            for (java.util.Map.Entry<String, Long> en
                    : lastAttemptByPackage.entrySet()) {
                if (en.getValue() > lastAttemptAt) {
                    lastAttemptAt = en.getValue();
                    lastAttemptPackage = en.getKey();
                }
            }
            store.doc.accessibilityWasOn = true;
            store.save();
        }
        Engine.blockerReevaluate = new Runnable() {
            @Override public void run() {
                handler.post(new Runnable() {
                    @Override public void run() {
                        if (current
                                != ProctorAccessibilityService.this) {
                            return;
                        }
                        try {
                            evaluateVisibleWindows(false);
                            beatIfSighted();
                        } catch (Throwable t) { evalFailed(); }
                    }
                });
            }
        };
        // Evaluate whatever is already in the foreground, if the
        // platform will name it without content access. Only the
        // package name is read, never screen content.
        android.view.accessibility.AccessibilityNodeInfo root = null;
        try {
            root = getRootInActiveWindow();
            if (root != null && root.getPackageName() != null) {
                foregroundPackage = root.getPackageName().toString();
            }
        } catch (Throwable ignored) {
        } finally {
            if (root != null) {
                try { root.recycle(); } catch (Throwable ignored) { }
            }
        }
        if (screenReceiver == null) {
            screenReceiver = new BroadcastReceiver() {
                @Override public void onReceive(Context ctx, Intent intent) {
                    if (current
                            != ProctorAccessibilityService.this) return;
                    Store st = Store.get(ctx);
                    long now = System.currentTimeMillis();
                    if (Intent.ACTION_SCREEN_OFF.equals(intent.getAction())) {
                        Engine.onScreenOff(ctx, st, now);
                        blind = false;
                        sightedEvaluation = false;
                    } else if (Intent.ACTION_SCREEN_ON.equals(intent.getAction())) {
                        Engine.onScreenOn(ctx, st, now);
                        try {
                            evaluateVisibleWindows(false);
                            beatIfSighted();
                        } catch (Throwable t) { evalFailed(); }
                    }
                }
            };
            IntentFilter filter = new IntentFilter();
            filter.addAction(Intent.ACTION_SCREEN_OFF);
            filter.addAction(Intent.ACTION_SCREEN_ON);
            registerReceiver(screenReceiver, filter);
        }
        handler.removeCallbacks(reevaluate);
        handler.postDelayed(reevaluate, 15_000L);
        try {
            evaluateVisibleWindows(false);
            beatIfSighted();
        } catch (Throwable t) {
            evalFailed();
        }
    }
    @Override public boolean onUnbind(Intent intent) {
        recordAccessibilityLoss();
        // Stop everything this instance started: the periodic
        // re-evaluation, the screen receiver and the overlay.
        // Instance cleanup is always safe; shared static state
        // is cleared only when this instance is still current,
        // so an old instance cannot switch off a new service.
        handler.removeCallbacks(reevaluate);
        if (screenReceiver != null) {
            try { unregisterReceiver(screenReceiver); }
            catch (Throwable ignored) { }
            screenReceiver = null;
        }
        hideOverlay();
        foregroundPackage = null;
        if (current == this) {
            current = null;
            clearHeartbeat();
            Engine.blockerReevaluate = null;
        }
        return super.onUnbind(intent);
    }
    /** Loss is recorded at unbind/destroy itself, so re-enabling
     *  before the next tick cannot erase it from the record. */
    private void recordAccessibilityLoss() {
        if (current != this) return;
        try {
            Store store = Store.get(this);
            Model.Session s;
            Model.Event ev;
            boolean saved;
            synchronized (Store.docLock()) {
                s = store.doc.liveSession();
                if (s == null || !("active".equals(s.state)
                        || "paused".equals(s.state)
                        || "break".equals(s.state))) return;
                long now = System.currentTimeMillis();
                ev = Logic.appendEventDedup(store.doc,
                        "permission_lost", s.id, "kind=accessibility",
                        now, 5 * Logic.MIN);
                store.doc.accessibilityWasOn = false;
                saved = store.save();
            }
            if (ev != null && saved) {
                Notify.showFor(this, s.id, 23, Notify.CH_SESSION,
                        L.s("المراقب — سُجّل فقدان صلاحية",
                                "Djn Proctor — permission loss recorded"),
                        L.s("توقفت خدمة الحظر أثناء الجلسة. سُجّل ذلك في المحضر.",
                            "The blocking service stopped during the session. This has been recorded."),
                        true);
            }
        } catch (Throwable ignored) { }
    }

    private static final class WindowInfo {
        final int type;
        final String pkg;
        final String className;
        final boolean fullscreen;
        final boolean focused;
        WindowInfo(int type, String pkg, String className) {
            this(type, pkg, className, false, false);
        }
        WindowInfo(int type, String pkg, String className,
                   boolean fullscreen, boolean focused) {
            this.type = type;
            this.pkg = pkg;
            this.className = className;
            this.fullscreen = fullscreen;
            this.focused = focused;
        }
    }

    /** Every visible interactive window as package/class/type only.
     *  A blocked app in split-screen/PiP/freeform is seen even when
     *  another app holds the foreground. Roots and window infos are
     *  recycled; no text or child node is ever touched. */
    private java.util.List<WindowInfo> visibleWindows() {
        java.util.List<WindowInfo> out = new java.util.ArrayList<WindowInfo>();
        try {
            java.util.List<android.view.accessibility.AccessibilityWindowInfo>
                    windows = getWindows();
            if (windows != null) {
                for (android.view.accessibility.AccessibilityWindowInfo w
                        : windows) {
                    android.view.accessibility.AccessibilityNodeInfo root = null;
                    try {
                        root = w.getRoot();
                        if (root != null && root.getPackageName() != null) {
                            CharSequence cls = root.getClassName();
                            android.graphics.Rect bounds =
                                    new android.graphics.Rect();
                            try { w.getBoundsInScreen(bounds); }
                            catch (Throwable ignored) { }
                            android.util.DisplayMetrics dm =
                                    getResources().getDisplayMetrics();
                            boolean fullscreen = dm.widthPixels > 0
                                    && dm.heightPixels > 0
                                    && bounds.width() >= dm.widthPixels * 0.95
                                    && bounds.height()
                                            >= dm.heightPixels * 0.95;
                            boolean focused = false;
                            try {
                                focused = w.isFocused() || w.isActive();
                            } catch (Throwable ignored) { }
                            out.add(new WindowInfo(w.getType(),
                                    root.getPackageName().toString(),
                                    cls == null ? "" : cls.toString(),
                                    fullscreen, focused));
                        }
                    } catch (Throwable ignored) {
                    } finally {
                        if (root != null) {
                            try { root.recycle(); } catch (Throwable ignored) { }
                        }
                        try { w.recycle(); } catch (Throwable ignored) { }
                    }
                }
            }
        } catch (Throwable ignored) { }
        if (out.isEmpty()) {
            // No visible window: the stale foreground package is
            // dropped, never dressed up as a window we can see.
            // The caller marks the heartbeat blind instead.
            foregroundPackage = null;
        }
        return out;
    }
    private boolean evaluateVisibleWindows(boolean foregroundChanged) {
        sightedEvaluation = false;
        if (current != this) return false;
        if (!Engine.screenOn(this)) {
            blind = false;
            return false;
        }
        java.util.List<WindowInfo> windows = visibleWindows();
        if (windows.isEmpty()) {
            blind = true;
            recordBlindIfLive();
            return false;
        }
        boolean result = evaluateWindows(windows,
                foregroundChanged ? foregroundPackage : null);
        sightedEvaluation = true;
        if (blind) recordBlindIfLive();
        return result;
    }
    /** Blind during a live session is a monitoring loss: recorded
     *  once per session per five minutes, never spammed by the
     *  15-second re-evaluation. */
    private void recordBlindIfLive() {
        try {
            Store store = Store.get(this);
            Model.Session s;
            Model.Event ev;
            boolean saved = false;
            synchronized (Store.docLock()) {
                s = store.doc.liveSession();
                if (s == null
                        || !Logic.defaultBlockingActive(s.state)) {
                    return;
                }
                long now = System.currentTimeMillis();
                if (s.id.equals(blindRecordedSessionId)
                        && now - blindRecordedAt < 5 * Logic.MIN) {
                    return;
                }
                boolean duplicate = Logic.isRecentDuplicateEvent(
                        store.doc, "permission_lost", s.id,
                        "kind=accessibility", now, 5 * Logic.MIN);
                ev = Logic.appendEventDedup(store.doc,
                        "permission_lost", s.id, "kind=accessibility",
                        now, 5 * Logic.MIN);
                if (ev != null) saved = store.save();
                if ((ev != null && saved) || duplicate) {
                    blindRecordedSessionId = s.id;
                    blindRecordedAt = now;
                }
            }
            if (ev != null && saved) {
                Notify.showFor(this, s.id, 23, Notify.CH_SESSION,
                        L.s("المراقب — خدمة الحظر لا ترى أي نافذة",
                                "Djn Proctor — blocking service sees no window"),
                        L.s("لا نافذة مرئية تصل إليها الخدمة (مساحة ثانية أو ملف عمل أو تطبيق مستنسخ أو شاشة ثانية). سُجّل ذلك في المحضر.",
                            "No visible window reaches the service (second space, work profile, cloned app or secondary display). This has been recorded."),
                        true);
            }
        } catch (Throwable ignored) { }
    }
    private boolean evaluate(String pkg, boolean foregroundChanged) {
        return evaluate(pkg, foregroundChanged, "");
    }
    private boolean evaluate(String pkg, boolean foregroundChanged,
                             String className) {
        java.util.List<WindowInfo> one = new java.util.ArrayList<WindowInfo>();
        one.add(new WindowInfo(1, pkg, className));
        return evaluateWindows(one, foregroundChanged ? pkg : null);
    }
    /** One decision over all visible windows: a passing window can
     *  never hide the blocker while a blocked window is visible, an
     *  IME/overlay/system dialog cannot hide it either, and a real
     *  door (dialer, incoming call, volume, keyguard) hides it only
     *  while the door itself is visible. Quick Settings and the
     *  notification shade are blocked doors to disabling the service. */
    private boolean evaluateWindows(java.util.List<WindowInfo> windows,
                                    String changedPackage) {
        synchronized (Store.docLock()) {
            return evaluateWindowsLocked(windows, changedPackage);
        }
    }
    private boolean evaluateWindowsLocked(
            java.util.List<WindowInfo> windows, String changedPackage) {
        Store store = Store.get(this);
        Model.Session s = store.doc.liveSession();
        long now = System.currentTimeMillis();
        if (s != null && now - store.doc.lastHeartbeat > 60_000L
                && ("active".equals(s.state) || "paused".equals(s.state)
                    || "break".equals(s.state))) {
            Engine.checkpoint(this, store, now, true);
        }
        if (s != null && Logic.defaultBlockingActive(s.state)
                && Engine.enforceDnd(this, store, s, now)) {
            store.save();
        }
        Model.Template tpl = s != null ? store.doc.template(s.templateId) : null;
        long breakLimitMs = (tpl != null ? tpl.breakMinutes : 0) * Logic.MIN;
        long pauseLimitMs = (tpl != null ? tpl.pauseMaxMinutes : 0) * Logic.MIN;
        if (s == null || !Logic.defaultBlockingActive(s.state)) {
            boolean judgeable = false;
            for (WindowInfo w : windows) {
                if (w.type == 1 && w.pkg != null) judgeable = true;
            }
            blind = !judgeable;
            onlyIgnoredSinceMono = 0;
            onlyIgnoredSessionId = null;
            clearEmergencyArm();
            hideOverlay();
            return false;
        }
        if (emergencyArmed && !s.id.equals(emergencyArmedSessionId)) {
            clearEmergencyArm();
        }
        // Attempt dedup is bound to the live session: when the
        // session changes under a still-connected service, the
        // old session's dedup is dropped and reseeded from the
        // new session's own attempts only.
        String liveKey = Logic.normalizeGuidId(s.id);
        if (!liveKey.equals(dedupSessionId)) {
            dedupSessionId = liveKey;
            lastAttemptByPackage.clear();
            lastAttemptByPackage.putAll(Logic.seedAttemptDedup(
                    store.doc.events, s.id, now));
            lastAttemptPackage = null;
            lastAttemptAt = 0;
            for (java.util.Map.Entry<String, Long> en
                    : lastAttemptByPackage.entrySet()) {
                if (en.getValue() > lastAttemptAt) {
                    lastAttemptAt = en.getValue();
                    lastAttemptPackage = en.getKey();
                }
            }
        }
        Model.Area area = store.doc.area(s.areaId);
        boolean userListActive = Logic.userListBlockingActive(s.state,
                Engine.stateElapsedMs(s), pauseLimitMs, breakLimitMs);
        java.util.List<String> blockedPackages =
                new java.util.ArrayList<String>();
        java.util.List<Integer> decisions =
                new java.util.ArrayList<Integer>();
        for (WindowInfo w : windows) {
            boolean defaultBlocked = Logic.isDefaultBlockedPackage(w.pkg);
            boolean userBlocked = area != null
                    && area.blockedApps.contains(w.pkg) && userListActive;
            boolean allowed = area != null
                    && area.allowedApps.contains(w.pkg);
            boolean systemPackage = isSystemPackage(w.pkg);
            boolean emergencyCall = Logic.isEmergencyCallWindow(
                    w.pkg, w.className, w.type, w.fullscreen, w.focused,
                    systemPackage);
            int decision = Logic.windowDecision(w.type, w.pkg, w.className,
                    getPackageName(), dialerPackages().contains(w.pkg),
                    defaultBlocked, userBlocked, allowed, emergencyCall,
                    w.fullscreen || w.focused, systemPackage);
            decisions.add(decision);
            if (decision == Logic.WINDOW_BLOCK
                    && !blockedPackages.contains(w.pkg)) {
                blockedPackages.add(w.pkg);
            }
        }
        int aggregate = Logic.aggregateWindowDecision(decisions);
        if (Logic.onlyIgnoredDecisions(decisions)
                && overlay != null) {
            // Only SystemUI bars, the IME and our own overlay are
            // listed (the blocked app's window is momentarily
            // unlisted behind the keyboard): keep the focus
            // screen briefly, but the assumption expires. After
            // the expiry the service is blind (heartbeat not
            // fresh) while the overlay stays up, instead of
            // silently trusting an unlisted window forever.
            long mono = android.os.SystemClock.elapsedRealtime();
            if (!liveKey.equals(onlyIgnoredSessionId)
                    || onlyIgnoredSinceMono == 0) {
                onlyIgnoredSessionId = liveKey;
                onlyIgnoredSinceMono = mono;
            }
            blind = mono - onlyIgnoredSinceMono
                    >= ONLY_IGNORED_EXPIRY_MS;
            return true;
        }
        onlyIgnoredSinceMono = 0;
        onlyIgnoredSessionId = null;
        blind = aggregate == Logic.WINDOW_IGNORE;
        if (aggregate == Logic.WINDOW_DOOR
                || aggregate == Logic.WINDOW_EMERGENCY_DOOR) {
            // The phone, an incoming call, the volume panel and the
            // keyguard are never impeded when no blocked window is
            // visible beside them; a visible blocked window (split,
            // PiP, Quick Settings) wins over the door, and only an
            // actual full-screen emergency call wins over that.
            // Arming survives the door.
            hideOverlay();
            return false;
        }
        if (blockedPackages.isEmpty()) {
            clearEmergencyArm();
            hideOverlay();
            return false;
        }
        // Record once per approach (a foreground change, or the long
        // dedup window), then answer with the focus screen. Periodic
        // re-evaluation never inflates the count.
        boolean recordedAny = false;
        boolean recordFailed = false;
        for (String pkg : blockedPackages) {
            Long lastForPkg = lastAttemptByPackage.get(pkg);
            if (Logic.shouldRecordAttempt(pkg.equals(changedPackage), pkg,
                    lastForPkg != null ? pkg : lastAttemptPackage,
                    lastForPkg != null ? lastForPkg.longValue() : lastAttemptAt,
                    now)) {
                if (!recordedAny && !recordFailed) {
                    Engine.checkpoint(this, store, now, false);
                }
                Model.Event ev = Logic.appendEvent(store.doc,
                        "distraction_attempt", s.id, "app=" + pkg, now);
                if (ev == null) {
                    // Cap: dedup is not armed and the overlay must
                    // not claim the attempt was recorded.
                    recordFailed = true;
                    continue;
                }
                lastAttemptPackage = pkg;
                lastAttemptAt = now;
                lastAttemptByPackage.put(pkg, now);
                recordedAny = true;
            }
        }
        if (recordedAny && !store.save()) {
            // The attempt record did not land: roll memory back
            // to disk and clear dedup so the approach can record
            // again instead of being suppressed by a lost event.
            recordFailed = true;
            store.reload();
            lastAttemptByPackage.clear();
            lastAttemptPackage = null;
            lastAttemptAt = 0;
            attemptCountEvents = -1;
            attemptCountFingerprint = 0;
        }
        if (overlay == null) {
            showOverlay(store, s, blockedPackages.get(0),
                    !recordFailed);
        } else {
            // Already up for a blocked window: never recreate it (and
            // never reset emergency arming) just because the set of
            // blocked windows changed.
            overlayForPackage = blockedPackages.get(0);
        }
        return true;
    }
    private void clearEmergencyArm() {
        emergencyArmed = false;
        emergencyArmedSessionId = null;
    }

    /** Actual system-package fact for the window decision: a
     *  user-installed package claiming a dialer, incall or
     *  SystemUI name must not inherit its door. System flag
     *  (including an updated system app) or a platform
     *  signature counts; unknown packages count as ordinary.
     *  Cached briefly so window events do not repeat IPC. */
    private boolean isSystemPackage(String pkg) {
        if (pkg == null) return false;
        long nowMs = System.currentTimeMillis();
        synchronized (systemPackageCache) {
            if (nowMs - systemPackageCacheAt > 5 * Logic.MIN) {
                systemPackageCache.clear();
                systemPackageCacheAt = nowMs;
            }
            Boolean hit = systemPackageCache.get(pkg);
            if (hit != null) return hit.booleanValue();
        }
        boolean system = false;
        try {
            android.content.pm.PackageManager pm =
                    getPackageManager();
            android.content.pm.ApplicationInfo info =
                    pm.getApplicationInfo(pkg, 0);
            system = Logic.isSystemPackageFlags(info.flags
                    & (android.content.pm.ApplicationInfo.FLAG_SYSTEM
                        | android.content.pm.ApplicationInfo
                                .FLAG_UPDATED_SYSTEM_APP));
            if (!system) {
                system = Logic.isPlatformSignatureMatch(
                        pm.checkSignatures(pkg, "android"));
            }
        } catch (Exception ignored) {
            system = false;
        }
        synchronized (systemPackageCache) {
            if (systemPackageCache.size() > 512) {
                systemPackageCache.clear();
            }
            systemPackageCache.put(pkg, Boolean.valueOf(system));
        }
        return system;
    }

    private Set<String> dialerPackages() {
        long nowMs = System.currentTimeMillis();
        if (dialerCache != null && nowMs - dialerCacheAt < 5 * Logic.MIN) {
            return dialerCache;
        }
        Set<String> out = new HashSet<String>(
                Logic.TRUSTED_CALL_PACKAGES);
        try {
            Intent dial = new Intent(Intent.ACTION_DIAL);
            android.content.pm.ResolveInfo ri = getPackageManager()
                    .resolveActivity(dial, 0);
            if (ri != null && ri.activityInfo != null) {
                String pkg = ri.activityInfo.packageName;
                String cls = ri.activityInfo.name == null ? ""
                        : ri.activityInfo.name.toLowerCase(
                                java.util.Locale.ROOT);
                if (pkg != null
                        && !"com.android.intentresolver".equals(pkg)
                        && !"android".equals(pkg)
                        && !pkg.toLowerCase(java.util.Locale.ROOT)
                                .contains("intentresolver")
                        && !cls.contains("resolveractivity")
                        && !cls.contains("chooseractivity")) {
                    out.add(pkg);
                }
            }
        } catch (Exception ignored) { }
        dialerCache = out;
        dialerCacheAt = nowMs;
        return out;
    }

    private void showOverlay(final Store store, final Model.Session s,
            String pkg, boolean recorded) {
        hideOverlay();
        if (wm == null) wm = (WindowManager) getSystemService(WINDOW_SERVICE);
        long now = System.currentTimeMillis();
        LinearLayout root = Ui.column(this);
        root.setBackgroundColor(Ui.BG);
        root.setPadding(Ui.dp(this, 28), Ui.dp(this, 48), Ui.dp(this, 28), Ui.dp(this, 28));
        root.setGravity(Gravity.CENTER_HORIZONTAL);

        TextView seal = Ui.text(this, "◷", Ui.GOLD, 54);
        seal.setGravity(Gravity.CENTER);
        root.addView(seal);
        TextView name = Ui.title(this, "Djn Proctor — " + L.s("المراقب", "The Proctor"));
        name.setGravity(Gravity.CENTER);
        root.addView(name);
        TextView msg = Ui.body(this, recorded ? L.s(
                "هذه القاعة مغلقة حتى نهاية الجلسة. التطبيق الذي فتحته محظور أثناء الجلسة، وسُجّلت المحاولة في المحضر.",
                "This hall is closed until the session ends. The app you opened is blocked during the session, and the attempt has been recorded.")
                : L.s("هذه القاعة مغلقة حتى نهاية الجلسة. التطبيق الذي فتحته محظور أثناء الجلسة. تعذّر تسجيل هذه المحاولة في المحضر.",
                        "This hall is closed until the session ends. The app you opened is blocked during the session. This attempt could not be recorded."));
        msg.setGravity(Gravity.CENTER);
        root.addView(msg);
        root.addView(Ui.divider(this));
        Model.Area area = store.doc.area(s.areaId);
        root.addView(Ui.muted(this, L.s("المجال: ", "Area: ")
                + (area != null ? area.name : "")));
        root.addView(Ui.muted(this, L.s("الهدف: ", "Goal: ") + s.goalText));
        root.addView(Ui.gold(this, L.s("المتبقي: ", "Remaining: ")
                + Engine.fmtDuration(Engine.focusRemainingMs(s))));
        root.addView(Ui.muted(this, L.s("محاولات مسجلة: ", "Attempts recorded: ")
                + attemptCount(store, s.id)));

        Button back = Ui.button(this, L.s("العودة إلى الجلسة", "Return to the session"), true);
        back.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                Intent i = new Intent(ProctorAccessibilityService.this, MainActivity.class);
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                        | Intent.FLAG_ACTIVITY_CLEAR_TOP);
                startActivity(i);
            }
        });
        final Button phone = Ui.button(this,
                L.s("افتح الهاتف", "Open the phone"), false);
        final TextView phoneNote = Ui.muted(this, "");
        phone.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                try {
                    Intent dial = new Intent(Intent.ACTION_DIAL);
                    dial.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    startActivity(dial);
                    clearEmergencyArm();
                } catch (Exception e) {
                    phoneNote.setText(L.s(
                            "لا تطبيق هاتف متاح على هذا الجهاز؛ استخدم زر الطوارئ أدناه أو أزرار الجهاز.",
                            "No dialer is available on this device; use the emergency button below or the device keys."));
                }
            }
        });
        final Button emergency = Ui.dangerButton(this,
                emergencyArmed && s.id.equals(emergencyArmedSessionId)
                        ? L.s("متأكد؟ اضغط مجددًا لإنهاء الجلسة كطوارئ",
                                "Sure? Tap again to end the session as an emergency")
                        : L.s("طوارئ — سلامة أو صحة", "Emergency — safety or health"));
        emergency.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (!emergencyArmed
                        || !s.id.equals(emergencyArmedSessionId)) {
                    // One explicit confirmation, as the spec requires:
                    // the first tap only arms the button. The armed
                    // state is the service's, so overlay recreation
                    // for this session does not reset it.
                    emergencyArmed = true;
                    emergencyArmedSessionId = s.id;
                    emergency.setText(L.s(
                            "متأكد؟ اضغط مجددًا لإنهاء الجلسة كطوارئ",
                            "Sure? Tap again to end the session as an emergency"));
                    return;
                }
                // Emergency hides the overlay first, then records
                // by the fastest safe path; scoring/indexing never
                // stands between the tap and the exit.
                clearEmergencyArm();
                hideOverlay();
                Store st = Store.get(ProctorAccessibilityService.this);
                Model.Session live = st.doc.liveSession();
                boolean saved = true;
                if (live != null) {
                    // Safety first: the exit stands even when saving
                    // it fails, and the failure is reported, never
                    // announced as a saved record.
                    saved = Engine.emergency(
                            ProctorAccessibilityService.this, st, live,
                            System.currentTimeMillis());
                }
                clearEmergencyArm();
                hideOverlay();
                Intent i = new Intent(ProctorAccessibilityService.this, MainActivity.class);
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                        | Intent.FLAG_ACTIVITY_CLEAR_TOP);
                MainActivity.noteEmergencyDone(!saved);
                startActivity(i);
            }
        });
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(Ui.BG);
        scroll.addView(root);
        // Return, phone and emergency all stay in a fixed bar
        // outside the ScrollView: visible and tappable without
        // scrolling, however long the goal text above them is.
        LinearLayout outer = Ui.column(this);
        outer.setBackgroundColor(Ui.BG);
        outer.addView(scroll, new LinearLayout.LayoutParams(
                android.view.ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        LinearLayout emergencyBar = Ui.column(this);
        emergencyBar.setBackgroundColor(Ui.BG);
        emergencyBar.setPadding(Ui.dp(this, 28), Ui.dp(this, 8),
                Ui.dp(this, 28), Ui.dp(this, 24));
        emergencyBar.addView(back);
        emergencyBar.addView(phone);
        emergencyBar.addView(phoneNote);
        emergencyBar.addView(emergency);
        TextView emergencyNote = Ui.muted(this, L.s(
                "الهاتف ومكالمات الطوارئ لا تُحظر أبدًا.",
                "The phone and emergency calls are never blocked."));
        emergencyNote.setGravity(Gravity.CENTER);
        emergencyBar.addView(emergencyNote);
        outer.addView(emergencyBar);

        WindowManager.LayoutParams lp = new WindowManager.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.MATCH_PARENT,
                Build.VERSION.SDK_INT >= 26
                        ? WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY
                        : WindowManager.LayoutParams.TYPE_PHONE,
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN
                        | WindowManager.LayoutParams.FLAG_SECURE,
                PixelFormat.OPAQUE);
        lp.gravity = Gravity.CENTER;
        try {
            wm.addView(outer, lp);
            overlay = outer;
            overlayForPackage = pkg;
        } catch (Exception e) {
            overlay = null;
            overlayForPackage = null;
            // A failed focus screen is a recorded permission loss
            // with a notification, never a silent open hall. Deduped
            // per session so the 15-second retry cannot spam either.
            long failNow = System.currentTimeMillis();
            if (!s.id.equals(overlayFailureSessionId)
                    || failNow - overlayFailureAt >= 5 * Logic.MIN) {
                overlayFailureSessionId = s.id;
                overlayFailureAt = failNow;
                Model.Event ev = Logic.appendEventDedup(store.doc,
                        "permission_lost", s.id, "kind=overlay_failed",
                        failNow, 5 * Logic.MIN);
                store.save();
                if (ev != null) {
                    Notify.showFor(this, s.id, 24, Notify.CH_SESSION,
                            L.s("المراقب — تعذّرت شاشة الحظر",
                                    "Djn Proctor — blocking screen failed"),
                            L.s("تعذّر عرض شاشة التركيز فوق التطبيق المحظور. سُجّل ذلك في المحضر؛ عد إلى الجلسة.",
                                    "The focus screen could not be shown over the blocked app. This has been recorded; return to the session."),
                            true);
                }
            }
        }
    }

    private int attemptCount(Store store, String sessionId) {
        synchronized (Store.docLock()) {
            int size = store.doc.events.size();
            String key = Logic.normalizeGuidId(sessionId);
            boolean cacheValid = key.equals(attemptCountSession)
                    && attemptCountEvents >= 0
                    && attemptCountEvents <= size
                    && attemptCountFingerprint != 0
                    && attemptCountFingerprint
                            == Logic.attemptCacheFingerprint(
                                    store.doc, attemptCountEvents);
            if (!cacheValid) {
                attemptCountSession = key;
                attemptCountEvents = 0;
                attemptCountCache = 0;
            }
            // Tail-only update: never rescan the whole log
            // per overlay, but a same-size replacement or
            // rollback changes the fingerprint and recounts.
            for (int i = attemptCountEvents; i < size; i++) {
                Model.Event e = store.doc.events.get(i);
                if (key.equals(Logic.normalizeGuidId(e.sessionId))
                        && "distraction_attempt".equals(e.type)) {
                    attemptCountCache++;
                }
            }
            attemptCountEvents = size;
            attemptCountFingerprint =
                    Logic.attemptCacheFingerprint(store.doc, size);
            return attemptCountCache;
        }
    }
    /** Emergency entry points outside the service hide the
     *  overlay before recording, never after. */
    static void hideOverlayNow() {
        ProctorAccessibilityService svc = current;
        if (svc != null) {
            svc.clearEmergencyArm();
            svc.hideOverlay();
        }
    }
    private void hideOverlay() {
        if (overlay != null && wm != null) {
            try { wm.removeView(overlay); } catch (Exception ignored) { }
        }
        overlay = null;
        overlayForPackage = null;
    }

    @Override public void onDestroy() {
        recordAccessibilityLoss();
        // Identity-safe: an old instance destroying after a new
        // one connected must not clear the new heartbeat/callback.
        if (current == this) {
            current = null;
            clearHeartbeat();
            Engine.blockerReevaluate = null;
        }
        hideOverlay();
        foregroundPackage = null;
        handler.removeCallbacks(reevaluate);
        if (screenReceiver != null) {
            try { unregisterReceiver(screenReceiver); } catch (Exception ignored) { }
            screenReceiver = null;
        }
        super.onDestroy();
    }
}
