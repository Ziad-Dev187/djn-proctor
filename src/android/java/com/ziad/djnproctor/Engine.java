package com.ziad.djnproctor;

import android.app.AlarmManager;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.PowerManager;
import android.net.Uri;
import android.os.SystemClock;
import android.provider.Settings;

import java.util.Calendar;
import java.util.TimeZone;

/** Session lifecycle engine shared by the activity, the accessibility
 *  service, alarms and receivers.
 *
 *  Focus, pause and break time accumulate on the monotonic
 *  elapsedRealtime clock only while this process is monitoring, and are
 *  banked into the document at checkpoints. Advancing the wall clock
 *  does not complete a session; killing the process does not count the
 *  unmonitored interval (only up to the last persisted checkpoint);
 *  a reboot counts nothing beyond the banked total. Wall time is for
 *  scheduling, late-start and display. Transition guards live here,
 *  not only in the UI. */
final class Engine {
    private Engine() {}

    // Read from UI, service, alarm and widget threads and
    // written under the document lock: volatile so the
    // first-checkpoint decision is visible everywhere.
    private static volatile boolean processInitialized;
    private static final long PROCESS_STARTED_MONO =
            SystemClock.elapsedRealtime();
    private static long lastDndApplyAttemptMono = -30_000L;
    // Set by the screen on/off broadcasts the blocking service registers;
    // PowerManager is the fallback when no broadcast has been seen.
    private static volatile Boolean screenInteractiveOverride;
    /** Set by the accessibility service while connected, so state
     *  transitions can re-evaluate the foreground app immediately
     *  instead of waiting for the next window event. */
    static volatile Runnable blockerReevaluate;
    static void requestBlockerReevaluate() {
        Runnable r = blockerReevaluate;
        if (r != null) {
            try { r.run(); } catch (Throwable ignored) { }
        }
    }
    private static final java.util.Set<String> alarmsCancelled =
            java.util.Collections.synchronizedSet(
                    java.util.Collections.newSetFromMap(
                            new java.util.LinkedHashMap<String, Boolean>(
                                    64, 0.75f, true) {
                                @Override protected boolean
                                        removeEldestEntry(
                                                java.util.Map.Entry<String,
                                                        Boolean> e) {
                                    return size() > 30000;
                                }
                            }));
    /** Scheduled alarm times by session|kind, so scheduleAll only
     *  touches alarms whose time actually changed. */
    private static final java.util.Map<String, String> alarmCache =
            java.util.Collections.synchronizedMap(
                    new java.util.LinkedHashMap<String, String>(
                            64, 0.75f, false) {
                        @Override protected boolean removeEldestEntry(
                                java.util.Map.Entry<String, String> e) {
                            return size() > 30000;
                        }
                    });
    /** Exact-alarm permission granted/revoked: every alarm is
     *  rescheduled even when its time is unchanged. */
    private static final java.util.Set<String> lastDesiredAlarms =
            new java.util.HashSet<String>();
    /** AlarmManager IPC runs under this lock, never docLock:
     *  a plan is built from the document under docLock, then
     *  executed outside it. Every plan carries a sequence
     *  assigned under docLock; execution refuses any plan
     *  older than the last executed one or than an
     *  exact-permission barrier, so a slow older plan can
     *  never revive a cancelled alarm or restore an old tick. */
    private static final Object ALARM_IPC_LOCK = new Object();
    private static boolean alarmScheduleQueued;
    private static long alarmPlanSeq;
    private static long alarmPlanLastExecutedSeq;
    // Written under docLock, read and cleared under the IPC
    // lock: volatile so the barrier and the pending cache
    // clear are visible across the two locks.
    private static volatile long alarmPlanBarrierSeq;
    private static volatile boolean alarmCacheClearPending;
    static void onExactAlarmPermissionChanged(Context ctx, Store store) {
        // The cache is cleared inside the IPC lock by the first
        // plan built after this barrier, never unlocked here:
        // an older plan still in flight is refused by sequence
        // and cannot repopulate the cache with the old
        // exactness after the clear.
        synchronized (Store.docLock()) {
            alarmPlanBarrierSeq = ++alarmPlanSeq;
            alarmCacheClearPending = true;
        }
        scheduleAll(ctx, store);
    }

    static boolean screenOn(Context ctx) {
        if (screenInteractiveOverride != null) {
            return screenInteractiveOverride.booleanValue();
        }
        try {
            PowerManager pm = (PowerManager)
                    ctx.getSystemService(Context.POWER_SERVICE);
            return pm == null || pm.isInteractive();
        } catch (Exception e) {
            return true;
        }
    }
    /** Screen went off: bank monitored focus up to this moment, then
     *  stop accumulating until the screen returns. */
    static void onScreenOff(Context ctx, Store store, long wallNow) {
        // Bank up to this moment with the screen explicitly
        // on for this checkpoint, then mark it dark. The
        // decision travels as a parameter, never by flipping
        // the shared override where another thread could
        // read the wrong value mid-checkpoint.
        checkpointInternal(ctx, store, wallNow, true, 0, "",
                Boolean.TRUE);
        screenInteractiveOverride = Boolean.FALSE;
    }
    /** Screen back on: re-anchor so the dark interval never counts. */
    static void onScreenOn(Context ctx, Store store, long wallNow) {
        synchronized (Store.docLock()) {
        screenInteractiveOverride = Boolean.TRUE;
        Model.Session s = store.doc.liveSession();
        if (s != null && s.isLive() && !"checkin".equals(s.state)) {
            long mono = monoNow();
            if ("paused".equals(s.state) || "break".equals(s.state)) {
                // Pause/break duration keeps running in the dark:
                // bank it before re-anchoring, never erase it. An
                // unknown boot count (0) banks nothing: it cannot
                // prove this monotonic anchor is from this boot.
                int boot = bootCount(ctx);
                Logic.bankMonitored(s, mono, boot, Logic.bootRelation(
                        s.anchorBootCount, boot,
                        s.anchorElapsedRealtime, mono), false, wallNow);
            }
            s.anchorElapsedRealtime = mono;
            s.lastMonitoredElapsedRealtime = mono;
            s.anchorBootCount = bootCount(ctx);
        }
        store.doc.lastHeartbeat = wallNow;
        store.doc.lastHeartbeatElapsedRealtime = monoNow();
        store.save();
        }
    }

    static long monoNow() { return SystemClock.elapsedRealtime(); }
    static int bootCount(Context ctx) {
        try {
            return Settings.Global.getInt(ctx.getContentResolver(),
                    Settings.Global.BOOT_COUNT, 0);
        } catch (Exception e) {
            return 0;
        }
    }

    // ------------------------------------------------------------ timing
    static long focusElapsedMs(Model.Session s) {
        Boolean override = screenInteractiveOverride;
        boolean initialized = processInitialized;
        if ("active".equals(s.state)
                && Boolean.FALSE.equals(override)) {
            return s.focusElapsedMs; // dark time is not focus
        }
        return Logic.focusElapsedMs(s, monoNow(), initialized);
    }
    static long focusRemainingMs(Model.Session s) {
        return Math.max(0, s.plannedMinutes * Logic.MIN - focusElapsedMs(s));
    }
    static int minutesLeft(Model.Session s) {
        return (int) Math.ceil(focusRemainingMs(s) / (double) Logic.MIN);
    }
    static boolean timeUp(Model.Session s) {
        return focusElapsedMs(s) >= s.plannedMinutes * Logic.MIN;
    }
    static long stateElapsedMs(Model.Session s) {
        boolean initialized = processInitialized;
        return Logic.stateElapsedMs(s, monoNow(), initialized);
    }
    static long blockElapsedMs(Model.Session s) {
        long ms = s.blockFocusMs;
        Boolean override = screenInteractiveOverride;
        boolean initialized = processInitialized;
        if ("active".equals(s.state)
                && !Boolean.FALSE.equals(override)) {
            ms += Logic.monitoredDeltaMs(s.anchorElapsedRealtime,
                    s.lastMonitoredElapsedRealtime, monoNow(), true,
                    !initialized);
        }
        return ms;
    }

    // --------------------------------------------------------- checkpoint
    static boolean checkpoint(Context ctx, Store store, long wallNow, boolean save) {
        return checkpointInternal(ctx, store, wallNow, save, 0, "");
    }
    static boolean onClockChanged(Context ctx, Store store, long wallNow, String detail) {
        return checkpointInternal(ctx, store, wallNow, true, 1, detail);
    }
    static boolean onDeviceRestarted(Context ctx, Store store, long wallNow) {
        return checkpointInternal(ctx, store, wallNow, true, 2, "");
    }

    private static boolean checkpointInternal(
            Context ctx, Store store, long wallNow, boolean save,
            int explicit, String detail) {
        return checkpointInternal(ctx, store, wallNow, save,
                explicit, detail, null);
    }
    private static boolean checkpointInternal(
            Context ctx, Store store, long wallNow, boolean save,
            int explicit, String detail, Boolean screenOnDecision) {
        synchronized (Store.docLock()) {
            return checkpointInternalLocked(ctx, store, wallNow, save,
                    explicit, detail, screenOnDecision);
        }
    }
    private static boolean checkpointInternalLocked(
            Context ctx, Store store, long wallNow, boolean save,
            int explicit, String detail,
            Boolean screenOnDecision) {
        long mono = monoNow();
        int boot = bootCount(ctx);
        boolean firstInProcess = !processInitialized;
        processInitialized = true;
        boolean changed = false;
        Model.Session s = store.doc.liveSession();
        long lastWall = store.doc.lastHeartbeat;
        long lastMono = store.doc.lastHeartbeatElapsedRealtime;
        if (s != null && ("active".equals(s.state) || "paused".equals(s.state)
                || "break".equals(s.state))) {
            String bootRelation = Logic.bootRelation(
                    s.anchorBootCount, boot, s.anchorElapsedRealtime, mono);
            boolean sameBoot = "same".equals(bootRelation);
            // bootCount == 0 is unknown, not a restart and not the
            // same boot: pause/break time is not banked on it, and
            // no device_restarted line is minted from a guess. A
            // monotonic regression is restart evidence on its own.
            boolean restarted = explicit == 2
                    || "restarted".equals(bootRelation);
            boolean processRestarted = firstInProcess || restarted;
            long lastMonitored = s.lastMonitoredElapsedRealtime;
            boolean screenOn = screenOnDecision != null
                    ? screenOnDecision.booleanValue()
                    : screenOn(ctx);
            if (!Logic.shouldBankFocus(s.state, screenOn, processRestarted)) {
                // Screen off: discard the dark interval, re-anchor here.
                s.anchorElapsedRealtime = mono;
                s.lastMonitoredElapsedRealtime = mono;
                s.anchorBootCount = boot;
            } else {
                if (restarted && ("paused".equals(s.state)
                        || "break".equals(s.state)) && s.stateSince > 0) {
                    // After a reboot the monotonic anchor is gone; the
                    // pause/break duration is estimated from when the
                    // state began (not only the last heartbeat, which
                    // repeated checkpoints would erode), capped at a
                    // day so a clock jump cannot fabricate unbounded
                    // lateness, and never below what is already banked.
                    long wallTotal = Math.max(0,
                            Math.min(Logic.DAY, wallNow - s.stateSince));
                    s.stateElapsedMs = Math.max(s.stateElapsedMs, wallTotal);
                    s.stateSince = wallNow - s.stateElapsedMs;
                }
                Logic.bankMonitored(s, mono, boot, bootRelation,
                        processRestarted, wallNow);
            }
            if (restarted) {
                // The restart explains the interval: record it once and
                // do not also deduct a tracking gap for the same event.
                if (s.restartRecordedBootCount != boot
                        || s.restartRecordedBootCount == 0) {
                    if (Logic.appendEvent(store.doc,
                            "device_restarted", s.id, "", wallNow)
                            != null) {
                        s.restartRecordedBootCount = boot;
                    }
                    changed = true;
                }
            } else if (firstInProcess) {
                // Repeated OEM kills: sub-threshold gaps accumulate
                // in a persisted allowance instead of vanishing;
                // crossing the threshold records the whole loss.
                long gapSeconds = Logic.unmonitoredGapSeconds(lastMonitored, mono, true);
                long[] gap = Logic.cumulativeGap(
                        s.gapAllowanceSeconds, gapSeconds);
                s.gapAllowanceSeconds = gap[1];
                if (gap[0] > 0 && Logic.appendEvent(store.doc,
                        "tracking_gap", s.id, "seconds=" + gap[0],
                        wallNow) == null) {
                    // Cap: keep the allowance so the gap is not
                    // claimed recorded and can land later.
                    s.gapAllowanceSeconds = gap[0] + gap[1];
                }
                if (gapSeconds > 0) changed = true;
                long discrepancy = Logic.clockDiscrepancySeconds(
                        lastWall, lastMono, wallNow, mono);
                if (explicit == 1 || discrepancy > 120) {
                    if (appendClockChanged(store, s, detail, wallNow, discrepancy)) {
                        changed = true;
                    }
                }
            } else if (explicit == 1) {
                long discrepancy = Logic.clockDiscrepancySeconds(
                        lastWall, lastMono, wallNow, mono);
                if (appendClockChanged(store, s, detail, wallNow, discrepancy)) {
                    changed = true;
                }
            }
        } else if (explicit == 1 && s != null && "checkin".equals(s.state)) {
            long discrepancy = Logic.clockDiscrepancySeconds(
                    lastWall, lastMono, wallNow, mono);
            if (appendClockChanged(store, s, detail, wallNow, discrepancy)) {
                changed = true;
            }
        }
        store.doc.lastHeartbeat = wallNow;
        store.doc.lastHeartbeatElapsedRealtime = mono;
        if (boot != 0) store.doc.lastBootCount = boot;
        if (restorePendingDnd(ctx, store, wallNow)) changed = true;
        if (save || changed) store.save();
        return changed;
    }

    /** Records clock_changed unless this broadcast is a consecutive
     *  duplicate with no real clock movement behind it. */
    private static boolean appendClockChanged(Store store, Model.Session s,
                                              String detail, long wallNow,
                                              long discrepancySeconds) {
        String clean = detail == null || detail.isEmpty() ? "kind=time"
                : detail.startsWith("kind=") ? detail : "kind=" + detail;
        if (!Logic.shouldRecordClockChanged(clean, discrepancySeconds)) {
            return false;
        }
        if (Logic.isDuplicateClockEvent(store.doc, s.id, clean, wallNow,
                discrepancySeconds)) {
            return false;
        }
        return Logic.appendEvent(store.doc, "clock_changed", s.id,
                clean, wallNow) != null;
    }

    /** Save, or roll memory back to disk: a failed save never
     *  leaves a transition standing in memory that the record
     *  on disk does not have. Closing/emergency are the safety
     *  exception and never use this: leaving stands. */
    static boolean saveOrRollback(Store store) {
        if (store.save()) return true;
        store.reload();
        return false;
    }

    // --------------------------------------------------------- transitions
    static boolean startCheckin(Context ctx, Store store, Model.Session s, long now) {
        // Long operations (picker/AI/update/import verification)
        // never block starting; only the short import-apply swap
        // does, and the document lock + identity check below stop
        // a session from a replaced document starting.
        if (Logic.busyBlocksStart(Manage.busyKind())) return false;
        synchronized (Store.docLock()) {
            return startCheckinLocked(ctx, store, s, now);
        }
    }
    private static boolean startCheckinLocked(Context ctx, Store store,
                                              Model.Session s, long now) {
        if (store.anchorGate) return false;
        advance(ctx, store, now);
        if (s == null || store.doc.session(s.id) != s) return false;
        if (!"scheduled".equals(s.state)) return false;
        if (!Logic.canTransition(s.state, "checkin")) return false;
        if (store.doc.otherLiveSession(s.id) != null) return false;
        if (Logic.checkinExpired(s, now)) return false;
        if (s.plannedStart - now > 30 * Logic.MIN) return false; // too early
        Model.Area checkinArea = store.doc.area(s.areaId);
        if (checkinArea == null || checkinArea.archived) return false;
        if (store.doc.template(s.templateId) == null) return false;
        if (!Logic.canAppendEvent(store.doc, "checkin_started")) return false;
        s.state = "checkin";
        s.stateSince = now;
        s.stateElapsedMs = 0;
        s.anchorElapsedRealtime = monoNow();
        s.lastMonitoredElapsedRealtime = s.anchorElapsedRealtime;
        s.anchorBootCount = bootCount(ctx);
        Logic.appendEvent(store.doc, "checkin_started", s.id, "", now);
        boolean saved = saveOrRollback(store);
        scheduleAll(ctx, store);
        ProctorWidget.updateAll(ctx);
        return saved;
    }

    /** Why starting is refused, or null when it may proceed. The UI
     *  names this exact reason; a generic refusal that blames the
     *  wrong cause is a lie the record cannot afford. */
    static String startRefusal(Context ctx, Store store, Model.Session s,
                               long now, String goalText) {
        if (s == null || !"checkin".equals(s.state)
                || !Logic.canTransition(s.state, "active")) return "state";
        if (Perms.accessibilityOn(ctx)
                && ProctorAccessibilityService.heartbeatBlind()) {
            return "heartbeat_blind";
        }
        Model.Area area = store.doc.area(s.areaId);
        return Logic.startRefusalReason(
                store.doc.otherLiveSession(s.id) != null,
                area != null && !area.archived,
                store.doc.template(s.templateId) != null,
                goalText != null && !Logic.trimText(goalText).isEmpty(),
                s.plannedStart - now > 30 * Logic.MIN,
                Logic.checkinExpired(s, now),
                area != null && Logic.areaListOverlap(area) != null,
                !Logic.canStartSession(store.doc),
                Perms.accessibilityOn(ctx),
                ProctorAccessibilityService.heartbeatFresh(),
                Logic.busyBlocksStart(Manage.busyKind()));
    }

    static boolean startSession(Context ctx, Store store, Model.Session s, long now) {
        return startSession(ctx, store, s, now,
                s == null ? null : s.goalText);
    }
    static boolean startSession(Context ctx, Store store, Model.Session s,
                                long now, String goalText) {
        synchronized (Store.docLock()) {
            return startSessionLocked(ctx, store, s, now, goalText);
        }
    }
    private static boolean startSessionLocked(Context ctx, Store store,
                                              Model.Session s, long now,
                                              String goalText) {
        advance(ctx, store, now);
        if (s == null || store.doc.session(s.id) != s) return false;
        if (startRefusal(ctx, store, s, now, goalText) != null) {
            // No session without the blocking service answering, even
            // with an empty user list: the default system doors are
            // blocked during every live session. Refuse instead of
            // writing a clean-looking record over an open hall.
            return false;
        }
        // Goal applied only after every refusal check passed.
        if (goalText != null) s.goalText = goalText;
        long effNow = Logic.effectiveEventTime(store.doc, now);
        s.state = "active";
        s.startedAt = effNow;
        s.stateSince = effNow;
        s.focusElapsedMs = 0;
        s.blockFocusMs = 0;
        s.stateElapsedMs = 0;
        // Pause/break counters start at zero, including for an imported
        // check-in session whose file claimed otherwise.
        s.breakMinutesTotal = 0;
        s.pauseCount = 0;
        s.pauseMinutesTotal = 0;
        s.breaksUsed = 0;
        s.breakLateMinutes = 0;
        s.pauseOverrunMinutes = 0;
        s.gapAllowanceSeconds = 0;
        s.pauseReason = "";
        s.anchorElapsedRealtime = monoNow();
        s.lastMonitoredElapsedRealtime = s.anchorElapsedRealtime;
        s.anchorBootCount = bootCount(ctx);
        s.lateStartMinutes = (int) Math.max(0, (now - s.plannedStart) / Logic.MIN);
        store.doc.lastHeartbeat = now;
        store.doc.lastHeartbeatElapsedRealtime = s.anchorElapsedRealtime;
        store.doc.accessibilityWasOn = Perms.accessibilityOn(ctx);
        Logic.appendEvent(store.doc, "session_started", s.id,
                "late=" + s.lateStartMinutes, effNow);
        Logic.appendEvent(store.doc, "session_locked", s.id, "", effNow);
        int capRestore = store.doc.pendingDndRestoreFilter;
        int capApplied = store.doc.pendingDndAppliedFilter;
        long capRestoreAt = store.doc.pendingDndRestoreAt;
        boolean dndChanged = applyDnd(ctx, store, s, now);
        int capPrior = s.dndPriorFilter;
        boolean saved = saveOrRollback(store);
        if (!saved && dndChanged) {
            // saveOrRollback replaced the document: restore the
            // system filter and pending intent from captured
            // values, never from the stale session object.
            store.doc.pendingDndRestoreFilter = capRestore;
            store.doc.pendingDndAppliedFilter = capApplied;
            store.doc.pendingDndRestoreAt = capRestoreAt;
            store.save();
            if (Logic.isValidDndFilter(capPrior)
                    && Perms.dndAccess(ctx)) {
                try {
                    NotificationManager nm = (NotificationManager)
                            ctx.getSystemService(
                                    Context.NOTIFICATION_SERVICE);
                    if (nm != null) nm.setInterruptionFilter(capPrior);
                } catch (Throwable ignored) { }
            }
        }
        scheduleAll(ctx, store);
        ProctorWidget.updateAll(ctx);
        requestBlockerReevaluate();
        return saved;
    }

    static boolean pause(Context ctx, Store store, Model.Session s, String reason, long now) {
        synchronized (Store.docLock()) {
            return pauseLocked(ctx, store, s, reason, now);
        }
    }
    private static boolean pauseLocked(Context ctx, Store store, Model.Session s, String reason, long now) {
        if (s == null || store.doc.session(s.id) != s) return false;
        checkpoint(ctx, store, now, false);
        Model.Template t = store.doc.template(s.templateId);
        if (t == null || !"active".equals(s.state)
                || !Logic.canTransition(s.state, "paused")
                || s.pauseCount >= t.pausesAllowed
                || "exam".equals(t.strictness)
                || "exam".equals(t.kind)) return false;
        String cleanReason = reason;
        if (!java.util.Arrays.asList("water", "bathroom", "prayer", "stretch", "other")
                .contains(cleanReason)) cleanReason = "other";
        s.state = "paused";
        s.stateSince = now;
        s.stateElapsedMs = 0;
        s.anchorElapsedRealtime = monoNow();
        s.lastMonitoredElapsedRealtime = s.anchorElapsedRealtime;
        s.pauseCount++;
        s.pauseReason = cleanReason;
        Logic.appendEvent(store.doc, "pause_started", s.id, "reason=" + cleanReason, now);
        boolean saved = saveOrRollback(store);
        scheduleAll(ctx, store);
        requestBlockerReevaluate();
        return saved;
    }

    static boolean resumeFromPause(Context ctx, Store store, Model.Session s, long now) {
        synchronized (Store.docLock()) {
            return resumeFromPauseLocked(ctx, store, s, now);
        }
    }
    private static boolean resumeFromPauseLocked(Context ctx, Store store, Model.Session s, long now) {
        if (s == null || store.doc.session(s.id) != s) return false;
        checkpoint(ctx, store, now, false);
        if (!"paused".equals(s.state) || !Logic.canTransition(s.state, "active")) {
            return false;
        }
        Model.Template t = store.doc.template(s.templateId);
        int[] totals = Logic.pauseTotals(s.stateElapsedMs,
                t != null ? t.pauseMaxMinutes : 5);
        int pausedMin = totals[0];
        int over = totals[1];
        s.pauseMinutesTotal = Logic.cappedCounterAdd(s.pauseMinutesTotal, pausedMin);
        if (over > 0) s.pauseOverrunMinutes = Logic.cappedCounterAdd(s.pauseOverrunMinutes, over);
        s.state = "active";
        s.stateSince = now;
        s.stateElapsedMs = 0;
        s.anchorElapsedRealtime = monoNow();
        s.lastMonitoredElapsedRealtime = s.anchorElapsedRealtime;
        Logic.appendEvent(store.doc, "pause_ended", s.id,
                "minutes=" + pausedMin + (over > 0 ? ";over=" + over : ""), now);
        boolean saved = saveOrRollback(store);
        scheduleAll(ctx, store);
        requestBlockerReevaluate();
        return saved;
    }

    static boolean returnFromBreak(Context ctx, Store store, Model.Session s, long now) {
        synchronized (Store.docLock()) {
            return returnFromBreakLocked(ctx, store, s, now);
        }
    }
    private static boolean returnFromBreakLocked(Context ctx, Store store, Model.Session s, long now) {
        if (s == null || store.doc.session(s.id) != s) return false;
        checkpoint(ctx, store, now, false);
        if (!"break".equals(s.state) || !Logic.canTransition(s.state, "active")) {
            return false;
        }
        Model.Template t = store.doc.template(s.templateId);
        int[] totals = Logic.breakTotals(s.stateElapsedMs,
                t != null ? t.breakMinutes : 0);
        int breakMin = totals[0];
        int late = totals[1];
        s.breakMinutesTotal = Logic.cappedCounterAdd(s.breakMinutesTotal, breakMin);
        if (late > 0) {
            s.breakLateMinutes = Logic.cappedCounterAdd(s.breakLateMinutes, late);
            Logic.appendEvent(store.doc, "break_return_late", s.id,
                    "minutes=" + late, now);
        }
        s.state = "active";
        s.stateSince = now;
        s.stateElapsedMs = 0;
        s.blockFocusMs = 0;
        s.anchorElapsedRealtime = monoNow();
        s.lastMonitoredElapsedRealtime = s.anchorElapsedRealtime;
        Logic.appendEvent(store.doc, "break_ended", s.id, "minutes=" + breakMin, now);
        boolean saved = saveOrRollback(store);
        scheduleAll(ctx, store);
        ProctorWidget.updateAll(ctx);
        requestBlockerReevaluate();
        return saved;
    }

    /** Time-driven transitions. Block end with focus remaining -> timed
     *  break (never after the final block). Scheduled or check-in at
     *  plannedStart + 30 -> missed. */
    static boolean advance(Context ctx, Store store, long now) {
        synchronized (Store.docLock()) {
            return advanceLocked(ctx, store, now);
        }
    }
    private static boolean advanceLocked(Context ctx, Store store,
                                         long now) {
        checkpoint(ctx, store, now, false);
        Model.Session s = store.doc.liveSession();
        boolean changed = false;
        // Notifications are collected and shown only after the
        // transitions they announce have been saved, in one batch.
        final java.util.List<Runnable> pendingNotify =
                new java.util.ArrayList<Runnable>();
        if (s != null && "active".equals(s.state)) {
            Model.Template t = store.doc.template(s.templateId);
            boolean totalDone = timeUp(s);
            if (!totalDone && t != null && t.breakMinutes > 0
                    && s.breaksUsed < t.breaksAllowed
                    && Logic.canTransition(s.state, "break")
                    && s.blockFocusMs >= t.focusMinutes * Logic.MIN) {
                String prevState = s.state;
                long prevSince = s.stateSince;
                long prevElapsed = s.stateElapsedMs;
                s.state = "break";
                s.stateSince = now;
                s.stateElapsedMs = 0;
                s.anchorElapsedRealtime = monoNow();
                s.lastMonitoredElapsedRealtime = s.anchorElapsedRealtime;
                s.breaksUsed++;
                if (Logic.appendEvent(store.doc, "break_started", s.id,
                        "block=" + s.breaksUsed, now) == null) {
                    s.state = prevState;
                    s.stateSince = prevSince;
                    s.stateElapsedMs = prevElapsed;
                    s.breaksUsed--;
                } else {
                final Model.Session breakSession = s;
                final int breakMins = t.breakMinutes;
                pendingNotify.add(new Runnable() {
                    @Override public void run() {
                        Notify.showFor(ctx, breakSession.id, 21,
                                Notify.CH_SESSION,
                                L.s("المراقب — استراحة", "Djn Proctor — break"),
                                L.s("انتهت كتلة التركيز. استراحة " + breakMins
                                        + " دقائق، ثم العودة في موعدها.",
                                    "Focus block complete. Break for " + breakMins
                                        + " minutes, then return on time."),
                                false);
                    }
                });
                changed = true;
                }
            }
        }
        // One event index for every session scored in this pass,
        // updated by tail appends only. The whole batch saves
        // once at the end (never a full-document save every 100
        // transitions); notifications run only after that save,
        // and a failed save rolls the batch back to disk.
        Logic.EventIndex idx = null;
        for (Model.Session x : store.doc.sessions) {
            if (Logic.checkinExpired(x, now)
                    && Logic.canTransition(x.state, "missed")) {
                x.state = "missed";
                x.endedAt = x.plannedStart + 30 * Logic.MIN;
                x.stateSince = now;
                Logic.appendEvent(store.doc, "session_missed", x.id, "", now);
                if (idx == null) idx = store.eventIndex();
                else idx = Logic.updateEventIndex(idx, store.doc);
                Logic.Scores sc = Logic.score(idx, x);
                x.focusScore = sc.focus;
                x.integrityScore = sc.integrity;
                changed = true;
                final Model.Session missedSession = x;
                pendingNotify.add(new Runnable() {
                    @Override public void run() {
                        Notify.showFor(ctx, missedSession.id, 22,
                                Notify.CH_REMIND,
                                L.s("المراقب — فاتت جلسة", "Djn Proctor — session missed"),
                                L.s("لم تبدأ الجلسة خلال ثلاثين دقيقة من موعدها. افتح المحضر لاختيار موعد تعويض أو الإلغاء بسجل.",
                                    "The session did not start within thirty minutes of its hour. Open the record to choose a recovery slot or cancel with a record."),
                                true);
                    }
                });
            }
        }
        if (changed) {
            if (!saveOrRollback(store)) {
                scheduleAll(ctx, store);
                ProctorWidget.updateAll(ctx);
                requestBlockerReevaluate();
                return false;
            }
            for (Runnable r : pendingNotify) r.run();
            scheduleAll(ctx, store);
            ProctorWidget.updateAll(ctx);
            requestBlockerReevaluate();
        }
        return changed;
    }

    static boolean closeSession(Context ctx, Store store, Model.Session s,
                                String endState, String eventType, long now) {
        synchronized (Store.docLock()) {
            return closeSessionLocked(ctx, store, s, endState, eventType, now);
        }
    }
    private static boolean closeSessionLocked(Context ctx, Store store, Model.Session s,
                                String endState, String eventType, long now) {
        if (s == null || store.doc.session(s.id) != s) return false;
        checkpoint(ctx, store, now, false);
        if (!Logic.canTransition(s.state, endState)) return false;
        if ("completed".equals(endState) && !timeUp(s)) return false;
        if ("missed".equals(s.state) && "cancelled".equals(endState)
                && Logic.hasRecovered(store.doc, s.id)) return false;
        // Closing from inside a pause or break carries its totals and
        // overrun/lateness into the record before the session closes.
        Model.Template tpl = store.doc.template(s.templateId);
        if ("paused".equals(s.state)) {
            int[] totals = Logic.pauseTotals(s.stateElapsedMs,
                    tpl != null ? tpl.pauseMaxMinutes : 5);
            s.pauseMinutesTotal = Logic.cappedCounterAdd(s.pauseMinutesTotal, totals[0]);
            if (totals[1] > 0) s.pauseOverrunMinutes = Logic.cappedCounterAdd(s.pauseOverrunMinutes, totals[1]);
            Logic.appendEvent(store.doc, "pause_ended", s.id,
                    "minutes=" + totals[0]
                            + (totals[1] > 0 ? ";over=" + totals[1] : ""), now);
            s.stateElapsedMs = 0;
        } else if ("break".equals(s.state)) {
            int[] totals = Logic.breakTotals(s.stateElapsedMs,
                    tpl != null ? tpl.breakMinutes : 0);
            s.breakMinutesTotal = Logic.cappedCounterAdd(s.breakMinutesTotal, totals[0]);
            if (totals[1] > 0) {
                s.breakLateMinutes = Logic.cappedCounterAdd(s.breakLateMinutes, totals[1]);
                Logic.appendEvent(store.doc, "break_return_late", s.id,
                        "minutes=" + totals[1], now);
            }
            Logic.appendEvent(store.doc, "break_ended", s.id,
                    "minutes=" + totals[0], now);
            s.stateElapsedMs = 0;
        }
        boolean wasMissed = "missed".equals(s.state);
        s.state = endState;
        // A missed session ended at planned+30 even when it is later
        // cancelled with a record. Otherwise endedAt is the
        // effective event time, so it matches the end event even
        // after the wall clock ran backwards.
        long effNow = Logic.effectiveEventTime(store.doc, now);
        s.endedAt = wasMissed && "cancelled".equals(endState)
                ? s.plannedStart + 30 * Logic.MIN : effNow;
        if (s.startedAt > 0 && s.endedAt < s.startedAt) {
            s.endedAt = s.startedAt;
        }
        s.stateSince = now;
        Logic.appendEvent(store.doc, eventType, s.id, "",
                wasMissed && "cancelled".equals(endState) ? now : effNow);
        if ("cancelled".equals(endState) && !wasMissed && s.startedAt == 0) {
            // Cancelled before it ever ran: unscored, never 100.
            s.focusScore = null;
            s.integrityScore = null;
        } else {
            Logic.Scores sc = Logic.score(store.doc, s);
            s.focusScore = sc.focus;
            s.integrityScore = sc.integrity;
        }
        // Tombstone first, synced, before DND restore or any exit
        // announcement: save failure + process kill cannot revive
        // this session. A tombstone write failure (disk full)
        // never blocks leaving.
        if (s.dndApplied && Logic.isValidDndFilter(s.dndPriorFilter)) {
            store.doc.pendingDndRestoreFilter = s.dndPriorFilter;
            store.doc.pendingDndAppliedFilter =
                    Logic.isValidDndFilter(s.dndAppliedFilter)
                            ? s.dndAppliedFilter
                            : NotificationManager
                                    .INTERRUPTION_FILTER_PRIORITY;
            store.doc.pendingDndRestoreAt = now;
        }
        boolean tombstoned = store.writePendingState(s, null);
        restoreDnd(ctx, store, s, now);
        boolean saved = store.save();
        if (saved) {
            store.clearPendingState();
        } else if (!tombstoned) {
            // Compound failure: retry the tombstone once. The
            // session stays closed in memory either way and the
            // caller sees saved=false with isClosed() true; it is
            // never silently returned to live.
            store.writePendingState(s, null);
        }
        scheduleAll(ctx, store);
        ProctorWidget.updateAll(ctx);
        requestBlockerReevaluate();
        return saved;
    }

    static boolean emergency(Context ctx, Store store, Model.Session s, long now) {
        synchronized (Store.docLock()) {
            return emergencyLocked(ctx, store, s, now);
        }
    }
    private static boolean emergencyLocked(Context ctx, Store store, Model.Session s, long now) {
        if (s == null || store.doc.session(s.id) != s
                || !Logic.canTransition(s.state, "broken")) return false;
        s.emergencyBypass = true;
        Logic.appendEvent(store.doc, "emergency_bypass", s.id, "", now);
        return closeSession(ctx, store, s, "broken", "session_broken", now);
    }

    static Model.Session reschedule(Context ctx, Store store, Model.Session original,
                                    long targetStart, long now) {
        synchronized (Store.docLock()) {
            return rescheduleLocked(ctx, store, original, targetStart, now);
        }
    }
    private static Model.Session rescheduleLocked(Context ctx, Store store, Model.Session original,
                                    long targetStart, long now) {
        if (original == null
                || store.doc.session(original.id) != original) {
            return null;
        }
        Model.Session r = Logic.applyReschedule(store.doc, original, targetStart,
                now, TimeZone.getDefault());
        if (r == null) return null;
        if (!saveOrRollback(store)) return null;
        scheduleAll(ctx, store);
        ProctorWidget.updateAll(ctx);
        return r;
    }

    // ---------------------------------------------------------------- DND
    /** Applies the session filter. UNKNOWN is a read failure, never
     *  a state to save or restore: with no valid prior filter the
     *  attempt waits and retries (throttled) instead of recording
     *  UNKNOWN as the user's pre-session state. The pending restore
     *  stays in place for the whole session; it is the commitment
     *  to put the prior filter back, cleared only by the restore
     *  decision at close or later. Returns true when state changed. */
    static boolean applyDnd(Context ctx, Store store, Model.Session s,
                            long now) {
        synchronized (Store.docLock()) {
            return applyDndLocked(ctx, store, s, now);
        }
    }
    private static boolean applyDndLocked(Context ctx, Store store, Model.Session s,
                            long now) {
        if (s == null || store.doc.session(s.id) != s) return false;
        if (!store.doc.settings.dndDuringSession || s.dndApplied) return false;
        NotificationManager nm = (NotificationManager)
                ctx.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null || !nm.isNotificationPolicyAccessGranted()) return false;
        long mono = monoNow();
        if (mono - lastDndApplyAttemptMono < 30_000L) return false;
        int savedRestore = store.doc.pendingDndRestoreFilter;
        int savedApplied = store.doc.pendingDndAppliedFilter;
        long savedRestoreAt = store.doc.pendingDndRestoreAt;
        int savedPrior = s.dndPriorFilter;
        int savedAppliedFilter = s.dndAppliedFilter;
        long savedAppliedAt = s.dndAppliedAt;
        try {
            int current = nm.getCurrentInterruptionFilter();
            int pending = store.doc.pendingDndRestoreFilter;
            int prior;
            if (Logic.isValidDndFilter(pending)
                    && store.doc.pendingDndRestoreAt > 0) {
                // A restore left due by an earlier session: decide it
                // against the current filter before adopting it as
                // this session's prior state, so a manual change
                // since then is never overridden at this close.
                String decision = Logic.dndRestoreDecision(pending,
                        store.doc.pendingDndAppliedFilter,
                        store.doc.pendingDndRestoreAt, now, current);
                if ("wait".equals(decision)) return false;
                if ("clear".equals(decision)) {
                    clearPendingDnd(store);
                    if (!Logic.isValidDndFilter(current)) return false;
                    prior = current;
                } else {
                    prior = pending;
                }
            } else if (Logic.isValidDndFilter(pending)) {
                // Crash before close (dueAt 0): the pending filter is
                // the true pre-session state even if the session
                // filter is still stuck on.
                prior = pending;
            } else if (Logic.isValidDndFilter(current)) {
                prior = current;
            } else {
                return false; // UNKNOWN and nothing valid pending: wait
            }
            store.doc.pendingDndRestoreFilter = prior;
            store.doc.pendingDndAppliedFilter =
                    NotificationManager.INTERRUPTION_FILTER_PRIORITY;
            store.doc.pendingDndRestoreAt = 0;
            s.dndPriorFilter = prior;
            s.dndAppliedFilter =
                    NotificationManager.INTERRUPTION_FILTER_PRIORITY;
            s.dndAppliedAt = now;
            s.dndApplied = true;
            s.dndPermissionLostRecorded = false;
            // Intent is persisted before the system filter changes;
            // a crash in between leaves a pending restore, not a
            // stuck filter with no record of the prior state.
            if (!store.save()) {
                restoreDndIntent(store, s, savedRestore, savedApplied,
                        savedRestoreAt, savedPrior, savedAppliedFilter,
                        savedAppliedAt);
                return false;
            }
            nm.setInterruptionFilter(
                    NotificationManager.INTERRUPTION_FILTER_PRIORITY);
            lastDndApplyAttemptMono = monoNow();
            return true;
        } catch (SecurityException e) {
            // The intent returns exactly as it was; a refused
            // filter change leaves no pending restore behind.
            restoreDndIntent(store, s, savedRestore, savedApplied,
                    savedRestoreAt, savedPrior, savedAppliedFilter,
                    savedAppliedAt);
            store.save();
            return false;
        }
    }

    private static void restoreDndIntent(Store store, Model.Session s,
            int restore, int applied, long restoreAt, int prior,
            int appliedFilter, long appliedAt) {
        store.doc.pendingDndRestoreFilter = restore;
        store.doc.pendingDndAppliedFilter = applied;
        store.doc.pendingDndRestoreAt = restoreAt;
        s.dndPriorFilter = prior;
        s.dndAppliedFilter = appliedFilter;
        s.dndAppliedAt = appliedAt;
        s.dndApplied = false;
    }
    private static void clearPendingDnd(Store store) {
        store.doc.pendingDndRestoreFilter = -1;
        store.doc.pendingDndAppliedFilter = -1;
        store.doc.pendingDndRestoreAt = 0;
    }

    /** Restores the pre-session filter even if the user turned DND off
     *  during the session or toggled the setting off. The due
     *  timestamp is persisted before the attempt; the decision then
     *  checks the current filter, so a later manual change is never
     *  overridden and a stale pending record is cleared, not imposed.
     *  If policy access is gone, the restore stays pending. */
    static void restoreDnd(Context ctx, Store store, Model.Session s,
                           long now) {
        synchronized (Store.docLock()) {
            restoreDndLocked(ctx, store, s, now);
        }
    }
    private static void restoreDndLocked(Context ctx, Store store, Model.Session s,
                           long now) {
        if (s == null || store.doc.session(s.id) != s
                || !s.dndApplied) return;
        int prior = s.dndPriorFilter;
        if (!Logic.isValidDndFilter(prior)) {
            if (store.doc.pendingDndRestoreAt == 0) clearPendingDnd(store);
            if (store.save()) s.dndApplied = false;
            return;
        }
        // Pending intent first, saved; dndApplied clears only
        // after that save, so failure/kill cannot lose it.
        store.doc.pendingDndRestoreFilter = prior;
        store.doc.pendingDndAppliedFilter =
                Logic.isValidDndFilter(s.dndAppliedFilter)
                        ? s.dndAppliedFilter
                        : NotificationManager.INTERRUPTION_FILTER_PRIORITY;
        store.doc.pendingDndRestoreAt = now;
        if (!store.save()) return;
        s.dndApplied = false;
        restorePendingDnd(ctx, store, now);
        store.save();
    }

    private static boolean restorePendingDnd(Context ctx, Store store,
                                             long now) {
        int pending = store.doc.pendingDndRestoreFilter;
        if (pending < 0) return false;
        Model.Session live = store.doc.liveSession();
        // Never inside a session that applied its own DND; a check-in
        // (or scheduled) session has not, so the pending restore from
        // an earlier session can and must land now.
        if (live != null && live.dndApplied) return false;
        NotificationManager nm = (NotificationManager)
                ctx.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return false;
        int current;
        try {
            current = nm.getCurrentInterruptionFilter();
        } catch (SecurityException e) {
            return false;
        }
        String decision = Logic.dndRestoreDecision(pending,
                store.doc.pendingDndAppliedFilter,
                store.doc.pendingDndRestoreAt, now, current);
        if ("wait".equals(decision)) return false;
        if ("clear".equals(decision)) {
            clearPendingDnd(store);
            return true;
        }
        if (!nm.isNotificationPolicyAccessGranted()) return false;
        try {
            nm.setInterruptionFilter(pending);
            clearPendingDnd(store);
            return true;
        } catch (SecurityException e) {
            return false;
        }
    }

    /** Re-asserts the session DND filter and records tampering: if the
     *  filter was changed under a live session, that is entered in the
     *  log and the session filter is put back. An UNKNOWN read is not
     *  tampering and records nothing. */
    static boolean enforceDnd(Context ctx, Store store, Model.Session s, long now) {
        synchronized (Store.docLock()) {
            return enforceDndLocked(ctx, store, s, now);
        }
    }
    private static boolean enforceDndLocked(Context ctx, Store store, Model.Session s, long now) {
        if (s == null || store.doc.session(s.id) != s
                || !s.dndApplied || !Perms.dndAccess(ctx)) return false;
        NotificationManager nm = (NotificationManager)
                ctx.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return false;
        int want = Logic.isValidDndFilter(s.dndAppliedFilter)
                ? s.dndAppliedFilter
                : NotificationManager.INTERRUPTION_FILTER_PRIORITY;
        boolean recorded = false;
        try {
            int current = nm.getCurrentInterruptionFilter();
            if (!Logic.isValidDndFilter(current) || current == want) {
                return false;
            }
            if (now - s.dndTamperRecordedAt >= 5 * Logic.MIN) {
                recorded = Logic.appendEventDedup(store.doc,
                        "permission_lost", s.id, "kind=dnd_filter_changed",
                        now, 5 * Logic.MIN) != null;
                if (recorded) s.dndTamperRecordedAt = now;
            }
            nm.setInterruptionFilter(want);
            return recorded;
        } catch (SecurityException e) {
            return recorded;
        }
    }
    static long cooldownRemainingMs(Context ctx, Model.Session s) {
        return Logic.cooldownRemainingMs(s, System.currentTimeMillis(),
                monoNow(), bootCount(ctx));
    }

    // ------------------------------------------- heartbeat / integrity tick
    private static long lastTickSaveMono;
    private static long lastGenerateDay = Long.MIN_VALUE;
    private static int lastGenerateFingerprint;
    static void tick(Context ctx, Store store, long now) {
        synchronized (Store.docLock()) {
            tickLocked(ctx, store, now);
        }
    }
    private static void tickLocked(Context ctx, Store store, long now) {
        final java.util.List<Runnable> tickNotify =
                new java.util.ArrayList<Runnable>();
        long today = Logic.dayStartMs(now, TimeZone.getDefault());
        int fingerprint = rulesFingerprint(store.doc);
        boolean changed = false;
        if (today != lastGenerateDay
                || fingerprint != lastGenerateFingerprint) {
            lastGenerateDay = today;
            lastGenerateFingerprint = fingerprint;
            try {
                changed = Logic.generateScheduled(store.doc, now,
                        TimeZone.getDefault()) > 0;
            } catch (IllegalArgumentException clockOutOfRange) {
                // Clock outside the supported range: skip
                // generation, checkpoint/live handling continue.
                changed = false;
            }
            scheduleAll(ctx, store);
        }
        if (checkpoint(ctx, store, now, false)) changed = true;
        Model.Session s = store.doc.liveSession();
        if (s != null && ("active".equals(s.state) || "paused".equals(s.state)
                || "break".equals(s.state))) {
            boolean accOn = Perms.accessibilityOn(ctx);
            if (store.doc.accessibilityWasOn && !accOn) {
                Model.Event ev = Logic.appendEventDedup(store.doc,
                        "permission_lost", s.id, "kind=accessibility", now,
                        5 * Logic.MIN);
                if (ev != null) {
                    changed = true;
                    final Model.Session notifySession = s;
                    tickNotify.add(new Runnable() {
                        @Override public void run() {
                    Notify.showFor(ctx, notifySession.id, 23, Notify.CH_SESSION,
                            L.s("المراقب — سُجّل فقدان صلاحية", "Djn Proctor — permission loss recorded"),
                            L.s("توقفت خدمة الحظر أثناء الجلسة. سُجّل ذلك في المحضر.",
                                "The blocking service stopped during the session. This has been recorded."),
                            true);
                        }
                    });
                }
            } else if (accOn
                    && !ProctorAccessibilityService.heartbeatFresh()
                    && monoNow() - PROCESS_STARTED_MONO > 90_000L) {
                // Enabled in Settings but not answering: the heartbeat
                // is checked during the session, not only at start.
                // The process-age grace keeps a fresh alarm-started
                // process from recording a bind lag as a loss.
                Model.Event ev = Logic.appendEventDedup(store.doc,
                        "permission_lost", s.id, "kind=accessibility", now,
                        5 * Logic.MIN);
                if (ev != null) {
                    changed = true;
                    final Model.Session notifySession2 = s;
                    tickNotify.add(new Runnable() {
                        @Override public void run() {
                    Notify.showFor(ctx, notifySession2.id, 23, Notify.CH_SESSION,
                            L.s("المراقب — خدمة الحظر لا تستجيب", "Djn Proctor — blocking service not answering"),
                            L.s("خدمة الحظر مفعّلة في الإعدادات لكنها لا تستجيب أثناء الجلسة. سُجّل ذلك في المحضر.",
                                "The blocking service is enabled in Settings but is not answering during the session. This has been recorded."),
                            true);
                        }
                    });
                }
            }
            if (store.doc.accessibilityWasOn != accOn) changed = true;
            store.doc.accessibilityWasOn = accOn;
            if (!s.dndApplied && store.doc.settings.dndDuringSession
                    && Perms.dndAccess(ctx)) {
                // Access granted mid-session (or the filter read
                // UNKNOWN at start): apply now, throttled inside.
                if (applyDnd(ctx, store, s, now)) changed = true;
            }
            if (s.dndApplied && !Perms.dndAccess(ctx)
                    && !s.dndPermissionLostRecorded) {
                // Keep dndApplied: closing must still restore the
                // pre-session filter (or leave it pending).
                Model.Event dndEv = Logic.appendEventDedup(store.doc,
                        "permission_lost", s.id, "kind=dnd", now,
                        5 * Logic.MIN);
                // The flag is set only after the event is
                // actually recorded.
                if (dndEv != null) {
                    s.dndPermissionLostRecorded = true;
                    changed = true;
                }
            }
            if (s.dndApplied && Perms.dndAccess(ctx)) {
                s.dndPermissionLostRecorded = false;
                if (enforceDnd(ctx, store, s, now)) changed = true;
            }
            // Observe cooldown expiry and clear it, so turning the
            // clock back afterwards cannot revive an expired cooldown.
            if ((s.exitCooldownUntil > 0 || s.exitCooldownMonoUntil > 0)
                    && cooldownRemainingMs(ctx, s) <= 0) {
                s.exitCooldownUntil = 0;
                s.exitCooldownMonoUntil = 0;
                s.exitCooldownBootCount = 0;
                changed = true;
            }
            // Observe code expiry so turning the clock back afterwards
            // cannot revive an expired exit code.
            for (Model.ExitRequest r : store.doc.exits) {
                if (s.id.equals(r.sessionId) && r.codeHash != null
                        && !r.codeExpiredSeen
                        && Logic.codeExpired(r, now, monoNow(), bootCount(ctx))) {
                    r.codeExpiredSeen = true;
                    changed = true;
                }
            }
        }
        if (advance(ctx, store, now)) changed = true;
        // A changed tick saves now; the once-a-minute heartbeat
        // checkpoint folds into the coalesced background save so
        // a full-document write never stalls the UI thread.
        long mono = monoNow();
        if (changed) {
            if (store.save()) {
                lastTickSaveMono = mono;
                for (Runnable r : tickNotify) r.run();
            }
        } else if (mono - lastTickSaveMono >= Logic.MIN) {
            lastTickSaveMono = mono;
            store.requestSaveCoalesced();
        }
    }

    private static int rulesFingerprint(Model.Doc doc) {
        java.util.Map<String, Model.Area> areas =
                new java.util.HashMap<String, Model.Area>();
        for (Model.Area a : doc.areas) areas.put(a.id, a);
        java.util.Map<String, Model.Template> templates =
                new java.util.HashMap<String, Model.Template>();
        for (Model.Template t : doc.templates) templates.put(t.id, t);
        int h = doc.rules.size();
        for (Model.ScheduleRule r : doc.rules) {
            h = h * 31 + (r.id == null ? 0 : r.id.hashCode());
            h = h * 31 + (r.areaId == null ? 0 : r.areaId.hashCode());
            h = h * 31 + (r.templateId == null
                    ? 0 : r.templateId.hashCode());
            h = h * 31 + (r.enabled ? 1 : 0);
            h = h * 31 + r.startMinuteOfDay;
            h = h * 31 + (r.weekdays == null ? 0 : r.weekdays.hashCode());
            h = h * 31 + (r.goalText == null ? 0 : r.goalText.hashCode());
            Model.Area a = areas.get(r.areaId);
            h = h * 31 + (a != null && !a.archived ? 1 : 0);
            Model.Template t = templates.get(r.templateId);
            if (t != null) {
                h = h * 31 + t.focusMinutes;
                h = h * 31 + t.breakMinutes;
                h = h * 31 + t.breaksAllowed;
                h = h * 31 + t.pausesAllowed;
                h = h * 31 + t.pauseMaxMinutes;
                h = h * 31 + (t.kind == null ? 0 : t.kind.hashCode());
                h = h * 31 + (t.strictness == null
                        ? 0 : t.strictness.hashCode());
                h = h * 31 + (t.name == null ? 0 : t.name.hashCode());
            }
        }
        return h;
    }
    // --------------------------------------------------------------- alarms
    static final String EXTRA_KIND = "kind";
    static final String EXTRA_SESSION = "session";
    static final int K_REMIND_10 = 1, K_REMIND_0 = 2, K_LATE_5 = 3, K_LATE_15 = 4,
            K_MISSED = 5, K_TICK = 6, K_BLOCK_END = 7, K_BREAK_END = 8,
            K_PAUSE_END = 9, K_TIME_UP = 10;

    /** Direct-cancel stamps by session, guarded by the
     *  deferredCancels lock: a plan built before the stamp
     *  never sets that session's alarms again (see
     *  Logic.alarmPlanSessionCancelled), so a slow older
     *  plan cannot revive a directly cancelled session
     *  while other sessions' alarms stand. */
    private static final java.util.Map<String, Long>
            alarmCancelSeq = new java.util.HashMap<String, Long>();
    static void cancelAlarms(final Context ctx,
            final String sessionId) {
        if (sessionId == null) return;
        // Stamp under docLock, where plan sequences are
        // assigned: every plan built before this cancel
        // carries a smaller sequence and is refused for
        // this session at execution, whenever it runs.
        long cancelSeq;
        if (Thread.holdsLock(Store.docLock())) {
            cancelSeq = ++alarmPlanSeq;
        } else {
            synchronized (Store.docLock()) {
                cancelSeq = ++alarmPlanSeq;
            }
        }
        synchronized (deferredCancels) {
            alarmCancelSeq.put(sessionId, cancelSeq);
        }
        long generation = bumpAlarmGeneration(sessionId);
        synchronized (deferredCancels) {
            deferredCancels.remove(sessionId);
        }
        if (Thread.holdsLock(Store.docLock())) {
            // Import/session code cancelling under docLock must
            // not do AlarmManager IPC there, and must not spawn
            // a thread per session either: every such cancel
            // joins the one bounded drain queue.
            enqueueDeferredCancel(ctx, sessionId, generation);
            return;
        }
        synchronized (ALARM_IPC_LOCK) {
            cancelAlarmsLocked(ctx, sessionId);
        }
    }
    private static void cancelAlarmsLocked(Context ctx, String sessionId) {
        if (sessionId == null) return;
        AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
        if (am == null) return;
        alarmsCancelled.add(sessionId);
        for (int kind = K_REMIND_10; kind <= K_TIME_UP; kind++) {
            alarmCache.remove(sessionId + "|" + kind);
        }
        for (int kind = K_REMIND_10; kind <= K_TIME_UP; kind++) {
            Intent i = new Intent(ctx, AlarmReceiver.class);
            // Unique data URI: PendingIntent identity ignores extras,
            // so a hash collision must not merge two sessions' alarms.
            i.setData(Uri.parse("djnproctor://alarm/" + kind + "/"
                    + Uri.encode(sessionId)));
            i.putExtra(EXTRA_KIND, kind);
            i.putExtra(EXTRA_SESSION, sessionId);
            PendingIntent pi = PendingIntent.getBroadcast(ctx,
                    Notify.idFor(sessionId, kind), i,
                    PendingIntent.FLAG_NO_CREATE | PendingIntent.FLAG_IMMUTABLE);
            if (pi != null) {
                am.cancel(pi);
                pi.cancel();
            }
        }
    }

    private static final java.util.Map<String, Long> deferredCancels =
            new java.util.LinkedHashMap<String, Long>();
    private static final java.util.Map<String, Long> alarmGenerations =
            new java.util.HashMap<String, Long>();
    private static long alarmGenerationSeq;
    private static long bumpAlarmGeneration(String sessionId) {
        synchronized (deferredCancels) {
            long g = ++alarmGenerationSeq;
            alarmGenerations.put(sessionId, g);
            return g;
        }
    }
    private static boolean deferredCancelRunning;
    /** Closed-session alarm cancels are bulk-deferred: at most a
     *  small batch runs inline, the rest drain on a background
     *  thread, so a restart/import over thousands of closed
     *  sessions never storms AlarmManager on the calling thread.
     *  No cancel is dropped: the queue holds every id. */
    private static void deferCancelAlarms(final Context ctx,
                                          String sessionId) {
        long generation;
        synchronized (deferredCancels) {
            Long cur = alarmGenerations.get(sessionId);
            generation = cur == null ? 0L : cur.longValue();
        }
        enqueueDeferredCancel(ctx, sessionId, generation);
    }
    /** One queue, one drain thread: distinct session ids are
     *  queued however many arrive; no caller ever runs IPC
     *  inline to make room and no thread is spawned per
     *  session. */
    private static void enqueueDeferredCancel(final Context ctx,
            String sessionId, long generation) {
        synchronized (deferredCancels) {
            deferredCancels.put(sessionId, generation);
            if (deferredCancelRunning) return;
            deferredCancelRunning = true;
        }
        final Context app = ctx.getApplicationContext();
        Thread t = new Thread(new Runnable() {
            @Override public void run() {
                while (true) {
                    String next;
                    long generation;
                    synchronized (deferredCancels) {
                        if (deferredCancels.isEmpty()) {
                            deferredCancelRunning = false;
                            return;
                        }
                        java.util.Map.Entry<String, Long> e =
                                deferredCancels.entrySet()
                                        .iterator().next();
                        next = e.getKey();
                        generation = e.getValue().longValue();
                        deferredCancels.remove(next);
                    }
                    // IPC runs under ALARM_IPC_LOCK alone: the
                    // queue lock is released first, then the
                    // generation is rechecked briefly inside
                    // the IPC lock so a session revived before
                    // this cancel reaches AlarmManager is
                    // skipped, and a revival during the IPC
                    // waits and re-sets its alarms after it.
                    synchronized (ALARM_IPC_LOCK) {
                        boolean current;
                        synchronized (deferredCancels) {
                            Long cur =
                                    alarmGenerations.get(next);
                            current = cur == null
                                    || cur.longValue()
                                            == generation;
                        }
                        if (current) {
                            try {
                                cancelAlarmsLocked(app, next);
                            } catch (Throwable ignored) { }
                        }
                    }
                }
            }
        }, "alarm-cancel-drain");
        t.setDaemon(true);
        t.start();
    }

    static void scheduleAll(final Context ctx,
            final Store store) {
        if (Thread.holdsLock(Store.docLock())) {
            synchronized (ALARM_IPC_LOCK) {
                if (alarmScheduleQueued) return;
                alarmScheduleQueued = true;
            }
            final Context app = ctx.getApplicationContext();
            Thread t = new Thread(new Runnable() {
                @Override public void run() {
                    try {
                        // Re-plan from the latest document once
                        // the caller's docLock section has ended.
                        synchronized (ALARM_IPC_LOCK) {
                            alarmScheduleQueued = false;
                        }
                        scheduleAll(app, store);
                    } catch (Throwable ignored) { }
                }
            }, "alarm-schedule");
            t.setDaemon(true);
            t.start();
            return;
        }
        AlarmPlanExecution plan;
        synchronized (Store.docLock()) {
            plan = buildAlarmPlanLocked(ctx, store);
        }
        synchronized (ALARM_IPC_LOCK) {
            executeAlarmPlan(ctx, plan);
        }
    }
    private static final class AlarmPlanExecution {
        long seq;
        long now;
        java.util.Map<String, Long> desired;
        java.util.Map<String, String> desiredSession;
        java.util.List<String> inlineCancelIds;
        java.util.List<String> stale;
    }
    private static void executeAlarmPlan(Context ctx,
            AlarmPlanExecution plan) {
        // Caller holds ALARM_IPC_LOCK.
        if (!Logic.alarmPlanShouldExecute(plan.seq,
                alarmPlanLastExecutedSeq, alarmPlanBarrierSeq)) {
            return;
        }
        alarmPlanLastExecutedSeq = plan.seq;
        // Cancel stamps at or below this plan are spent:
        // older plans are refused by sequence already, and
        // newer plans postdate the cancel.
        synchronized (deferredCancels) {
            java.util.Iterator<java.util.Map.Entry<String, Long>>
                    it = alarmCancelSeq.entrySet().iterator();
            while (it.hasNext()) {
                if (it.next().getValue().longValue() <= plan.seq) {
                    it.remove();
                }
            }
        }
        if (alarmCacheClearPending) {
            alarmCache.clear();
            alarmCacheClearPending = false;
        }
        for (String id : plan.inlineCancelIds) {
            cancelAlarmsLocked(ctx, id);
        }
        AlarmManager am = (AlarmManager)
                ctx.getSystemService(Context.ALARM_SERVICE);
        boolean exact = Build.VERSION.SDK_INT < 31
                || (am != null && am.canScheduleExactAlarms());
        for (java.util.Map.Entry<String, Long> e
                : plan.desired.entrySet()) {
            String key = e.getKey();
            int sep = key.lastIndexOf('|');
            int kind = Integer.parseInt(key.substring(sep + 1));
            String sessionId = plan.desiredSession.get(key);
            long cancelSeq;
            synchronized (deferredCancels) {
                Long stamp = alarmCancelSeq.get(sessionId);
                cancelSeq = stamp == null ? 0L : stamp.longValue();
            }
            if (Logic.alarmPlanSessionCancelled(plan.seq,
                    cancelSeq)) {
                continue;
            }
            alarm(ctx, sessionId, kind,
                    e.getValue(), plan.now, exact);
        }
        for (String key : plan.stale) {
            int sep = key.lastIndexOf('|');
            if (sep <= 0) continue;
            String sid = key.substring(0, sep);
            int kind;
            try {
                kind = Integer.parseInt(key.substring(sep + 1));
            } catch (NumberFormatException ex) { continue; }
            cancelAlarm(ctx, sid, kind);
        }
    }
    private static AlarmPlanExecution buildAlarmPlanLocked(
            Context ctx, Store store) {
        long now = System.currentTimeMillis();
        // Full reconciliation: build the desired alarm set from
        // current state/plannedStart, set those, and cancel every
        // cached alarm that is no longer desired (state change,
        // plannedStart change, import with the same id). Past
        // desired times cancel instead of lingering.
        // Bounded desired set: at most the nearest scheduled
        // sessions carry alarms (one boundary tick wakes for the
        // rest), so tens of thousands of scheduled sessions can
        // never thrash AlarmManager or this reconciliation.
        int presize = 2048;
        java.util.Map<String, Long> desired =
                new java.util.HashMap<String, Long>(presize);
        java.util.Map<String, String> desiredSession =
                new java.util.HashMap<String, String>(presize);
        int inlineCancels = 0;
        java.util.List<String> inlineCancelIds =
                new java.util.ArrayList<String>();
        if (!alarmsCancelled.isEmpty()) {
            java.util.Set<String> closedIds =
                    new java.util.HashSet<String>();
            for (Model.Session s : store.doc.sessions) {
                if (s.isClosed()) closedIds.add(s.id);
            }
            synchronized (alarmsCancelled) {
                alarmsCancelled.retainAll(closedIds);
            }
        }
        // Past scheduled sessions never consume the alarm cap.
        Logic.AlarmPlan alarmPlan = Logic.alarmPlan(
                store.doc.sessions, now);
        java.util.Set<String> alarmSessions =
                alarmPlan.sessionIds;
        String boundarySessionId = alarmPlan.boundarySessionId;
        for (Model.Session s : store.doc.sessions) {
            if (s.isClosed()) {
                if (!alarmsCancelled.contains(s.id)) {
                    // Every closed session, however old: a stale
                    // alarm from before process death is cancelled,
                    // bulk-deferred past a small inline batch.
                    if (inlineCancels < 20) {
                        inlineCancels++;
                        inlineCancelIds.add(s.id);
                    } else {
                        alarmsCancelled.add(s.id);
                        deferCancelAlarms(ctx, s.id);
                    }
                }
                continue;
            }
            alarmsCancelled.remove(s.id);
            synchronized (deferredCancels) {
                if (deferredCancels.remove(s.id) != null) {
                    // Revived under a pending deferred cancel:
                    // bump so the drain can never cancel the new
                    // alarms. No pending cancel, no map churn.
                    bumpAlarmGeneration(s.id);
                }
            }
            if ("scheduled".equals(s.state)) {
                if (!alarmSessions.contains(s.id)) {
                    if (s.id != null
                            && s.id.equals(boundarySessionId)) {
                        // One boundary wake for every future
                        // session past the window/cap, re-entering
                        // scheduleAll before its reminder is due.
                        want(desired, desiredSession, s, K_TICK,
                                alarmPlan.boundaryTick);
                    }
                    continue;
                }
                want(desired, desiredSession, s, K_REMIND_10,
                        s.plannedStart - 10 * Logic.MIN);
                want(desired, desiredSession, s, K_REMIND_0,
                        s.plannedStart);
                want(desired, desiredSession, s, K_LATE_5,
                        s.plannedStart + 5 * Logic.MIN);
                want(desired, desiredSession, s, K_LATE_15,
                        s.plannedStart + 15 * Logic.MIN);
                want(desired, desiredSession, s, K_MISSED,
                        s.plannedStart + 30 * Logic.MIN);
            } else if ("checkin".equals(s.state)) {
                want(desired, desiredSession, s, K_MISSED,
                        s.plannedStart + 30 * Logic.MIN);
                want(desired, desiredSession, s, K_TICK, now + Logic.MIN);
            } else if (s.isLive()) {
                Model.Template t = store.doc.template(s.templateId);
                if ("active".equals(s.state) && t != null) {
                    long blockLeft = t.focusMinutes * Logic.MIN
                            - blockElapsedMs(s);
                    if (t.breakMinutes > 0
                            && s.breaksUsed < t.breaksAllowed) {
                        want(desired, desiredSession, s, K_BLOCK_END,
                                now + Math.max(1000, blockLeft));
                    }
                    want(desired, desiredSession, s, K_TIME_UP,
                            now + Math.max(1000, focusRemainingMs(s)));
                }
                if ("break".equals(s.state) && t != null) {
                    long left = t.breakMinutes * Logic.MIN
                            - stateElapsedMs(s);
                    want(desired, desiredSession, s, K_BREAK_END,
                            now + Math.max(1000, left));
                }
                if ("paused".equals(s.state) && t != null) {
                    long left = t.pauseMaxMinutes * Logic.MIN
                            - stateElapsedMs(s);
                    want(desired, desiredSession, s, K_PAUSE_END,
                            now + Math.max(1000, left));
                }
                want(desired, desiredSession, s, K_TICK,
                        now + Logic.MIN);
            }
        }
        java.util.List<String> stale =
                new java.util.ArrayList<String>();
        java.util.Set<String> tracked =
                new java.util.HashSet<String>(lastDesiredAlarms);
        synchronized (alarmCache) {
            tracked.addAll(alarmCache.keySet());
        }
        for (String key : tracked) {
            if (!desired.containsKey(key)) stale.add(key);
        }
        lastDesiredAlarms.clear();
        lastDesiredAlarms.addAll(desired.keySet());
        synchronized (deferredCancels) {
            if (alarmGenerations.size()
                    > store.doc.sessions.size() + 1024) {
                java.util.Set<String> present =
                        new java.util.HashSet<String>();
                for (Model.Session sess : store.doc.sessions) {
                    present.add(sess.id);
                }
                alarmGenerations.keySet().retainAll(present);
                deferredCancels.keySet().retainAll(present);
            }
        }
        AlarmPlanExecution plan = new AlarmPlanExecution();
        plan.seq = ++alarmPlanSeq;
        plan.now = now;
        plan.desired = desired;
        plan.desiredSession = desiredSession;
        plan.inlineCancelIds = inlineCancelIds;
        plan.stale = stale;
        return plan;
    }
    private static void want(java.util.Map<String, Long> desired,
                             java.util.Map<String, String> sessions,
                             Model.Session s, int kind, long at) {
        String key = s.id + "|" + kind;
        desired.put(key, at);
        sessions.put(key, s.id);
    }
    static void cancelAlarm(Context ctx, String sessionId, int kind) {
        alarmCache.remove(sessionId + "|" + kind);
        AlarmManager am = (AlarmManager)
                ctx.getSystemService(Context.ALARM_SERVICE);
        if (am == null || sessionId == null) return;
        Intent i = new Intent(ctx, AlarmReceiver.class);
        i.setData(Uri.parse("djnproctor://alarm/" + kind + "/"
                + Uri.encode(sessionId)));
        i.putExtra(EXTRA_KIND, kind);
        i.putExtra(EXTRA_SESSION, sessionId);
        PendingIntent pi = PendingIntent.getBroadcast(ctx,
                Notify.idFor(sessionId, kind), i,
                PendingIntent.FLAG_NO_CREATE
                        | PendingIntent.FLAG_IMMUTABLE);
        if (pi != null) {
            am.cancel(pi);
            pi.cancel();
        }
    }

    private static void alarm(Context ctx, String sessionId, int kind,
                              long at, long now, boolean exact) {
        if (at <= now) { cancelAlarm(ctx, sessionId, kind); return; }
        AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
        if (am == null) return;
        String key = sessionId + "|" + kind;
        String cached = alarmCache.get(key);
        if (cached != null) {
            int sep = cached.indexOf('|');
            long cachedAt = Long.parseLong(cached.substring(0, sep));
            boolean cachedExact = "1".equals(cached.substring(sep + 1));
            // Unchanged time and exact capability: leave it. A
            // tick cached beyond the next minute (wall clock set
            // back) is rescheduled, never waited out.
            if (Logic.alarmCacheUsable(kind == K_TICK, cachedAt,
                    at, now, cachedExact == exact)) return;
        }
        Intent i = new Intent(ctx, AlarmReceiver.class);
        i.setData(Uri.parse("djnproctor://alarm/" + kind + "/"
                + Uri.encode(sessionId)));
        i.putExtra(EXTRA_KIND, kind);
        i.putExtra(EXTRA_SESSION, sessionId);
        PendingIntent pi = PendingIntent.getBroadcast(ctx,
                Notify.idFor(sessionId, kind), i,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        boolean actualExact = exact;
        try {
            if (!exact) {
                am.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, at, pi);
            } else {
                am.setExactAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, at, pi);
            }
        } catch (SecurityException e) {
            try {
                am.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, at, pi);
                actualExact = false;
            } catch (Throwable failed) {
                alarmCache.remove(key);
                return;
            }
        } catch (Throwable failed) {
            alarmCache.remove(key);
            return;
        }
        // Cache the kind that actually stands, so a later exact
        // permission grant retries exact instead of reusing inexact.
        alarmCache.put(key, at + "|" + (actualExact ? "1" : "0"));
    }

    static String fmtClock(long ms) {
        Calendar c = Calendar.getInstance();
        c.setTimeInMillis(ms);
        return String.format(java.util.Locale.US, "%02d:%02d",
                c.get(Calendar.HOUR_OF_DAY), c.get(Calendar.MINUTE));
    }
    static String fmtDateTime(long ms) {
        Calendar c = Calendar.getInstance();
        c.setTimeInMillis(ms);
        return String.format(java.util.Locale.US, "%04d-%02d-%02d %02d:%02d",
                c.get(Calendar.YEAR), c.get(Calendar.MONTH) + 1,
                c.get(Calendar.DAY_OF_MONTH), c.get(Calendar.HOUR_OF_DAY),
                c.get(Calendar.MINUTE));
    }
    static String fmtDuration(long ms) {
        long sec = Math.max(0, ms / 1000);
        long h = sec / 3600, m = (sec % 3600) / 60, s = sec % 60;
        if (h > 0) return String.format(java.util.Locale.US, "%d:%02d:%02d", h, m, s);
        return String.format(java.util.Locale.US, "%02d:%02d", m, s);
    }
    static String fmtDateTimeSeconds(long ms) {
        Calendar c = Calendar.getInstance();
        c.setTimeInMillis(ms);
        return String.format(java.util.Locale.US,
                "%04d-%02d-%02d %02d:%02d:%02d",
                c.get(Calendar.YEAR), c.get(Calendar.MONTH) + 1,
                c.get(Calendar.DAY_OF_MONTH), c.get(Calendar.HOUR_OF_DAY),
                c.get(Calendar.MINUTE), c.get(Calendar.SECOND));
    }
    static long startOfDay(long ms) {
        return Logic.dayStartMs(ms, TimeZone.getDefault());
    }
}
