package com.ziad.djnproctor;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** Deterministic core rules from docs/SPEC.md. Pure Java, JVM-tested:
 *  exit-gate evaluator, scoring, integrity chain, encrypted backup,
 *  schedule generation, reports and patterns. No hidden maths: every
 *  score ships with the list of factors that produced it. */
final class Logic {
    private Logic() {}

    static final long MIN = 60_000L;
    static final long DAY = 24 * 60 * MIN;

    // ---------------------------------------------------------- growth
    /** Growth policy, explicit so a long record never locks its owner
     *  out: the parser opens up to Json.MAX_CHARS; saves are refused
     *  well before that; new sessions/rules stop being generated at
     *  the block estimate, with a warning from the warn estimate.
     *  Closing a live session and exporting always stay possible. */
    // Unified cross-platform caps: sessions/exits 30,000, events
    // 100,000, backup file 64 MiB (MAX_BACKUP_BYTES), passphrase
    // 12..256, timestamps up to 2100-01-01 (MAX_TIMESTAMP).
    static final long DOC_WARN_BYTES = 24L * 1024 * 1024;
    static final long DOC_BLOCK_BYTES = 40L * 1024 * 1024;
    // Local ceiling sits above the 64 MiB backup cap: the local
    // format carries more per-record fields than the backup, so
    // an all-caps document the app itself exported must still
    // save and reload locally. Default-valued session/exit
    // fields are omitted from the local form, which keeps the
    // all-caps composite well under this ceiling; the ceiling
    // itself and the 80 MiB read/parse bound also admit local
    // files written before that omission. Anything larger is
    // refused by replaceDoc's estimate before data is replaced.
    static final long DOC_MAX_SAVE_BYTES = 78L * 1024 * 1024;
    // Legacy names kept for callers/tests; the values are byte budgets.
    static final long DOC_WARN_CHARS = DOC_WARN_BYTES;
    static final long DOC_BLOCK_CHARS = DOC_BLOCK_BYTES;
    static final long DOC_MAX_SAVE_CHARS = DOC_MAX_SAVE_BYTES;
    static final int MAX_SESSIONS = 30_000;
    static final int MAX_EVENTS = 100_000;
    static final int MAX_EXITS = 30_000;
    static final int MAX_AREAS = 1000;
    static final int MAX_TEMPLATES = 1000;
    static final int MAX_RULES = 1000;
    static final int MAX_LIST_ENTRIES = 1000;
    /** Events held back from non-essential recording so closing a
     *  live session (pause/break end, emergency, terminal event)
     *  always fits under the event cap. Reserve unified with
     *  Windows: ordinary events stop 16 short of the ceiling,
     *  essential ones 4 short, closing ones 1 short, and
     *  terminal/emergency events may use the final slot. */
    static final int EVENT_CLOSE_RESERVE = 16;
    static final int EVENT_ESSENTIAL_RESERVE = 4;
    static final int EVENT_CLOSING_RESERVE = 1;
    /** UTF-8 byte length without allocating the encoded form. Lone
     *  surrogates count as the replacement character the encoder
     *  would emit. */
    static long utf8Length(String x) {
        if (x == null) return 0;
        long n = 0;
        for (int i = 0; i < x.length(); i++) {
            char c = x.charAt(i);
            if (c < 0x80) n += 1;
            else if (c < 0x800) n += 2;
            else if (Character.isHighSurrogate(c)
                    && i + 1 < x.length()
                    && Character.isLowSurrogate(x.charAt(i + 1))) {
                n += 4; i++;
            } else if (Character.isSurrogate(c)) n += 3;
            else n += 3;
        }
        return n;
    }
    /** Bytes a string occupies inside JSON: UTF-8 plus escape growth
     *  (quote/backslash/control escapes) plus the surrounding quotes. */
    static long jsonStringBytes(String x) {
        if (x == null) return 4; // null
        return textCacheEntry(x)[1];
    }
    /** Chars a string occupies inside JSON (escape growth counted,
     *  surrounding quotes included): the presize measure, so a
     *  quote/backslash/control-heavy text never doubles its builder. */
    static long jsonEscapedChars(String x) {
        if (x == null) return 4;
        long n = 2;
        for (int i = 0; i < x.length(); i++) {
            char c = x.charAt(i);
            if (c == '"' || c == '\\' || c == '\n' || c == '\r'
                    || c == '\t' || c == '\b' || c == '\f') n += 2;
            else if (c < 0x20) n += 6;
            else n += 1;
        }
        return n;
    }
    static long listBytes(java.util.List<String> xs) {
        long n = 2;
        if (xs != null) {
            for (int i = 0; i < xs.size(); i++) {
                if (i > 0) n += 1; // comma between entries only
                n += jsonStringBytes(xs.get(i));
            }
        }
        return n;
    }
    private static long recordCommas(int size) {
        return size <= 1 ? 0 : size - 1L;
    }
    private static long numBytes(long v) {
        if (v == 0) return 1;
        if (v == Long.MIN_VALUE) return 20;
        long n = v < 0 ? 1 : 0;
        long x = v < 0 ? -v : v;
        while (x > 0) { n++; x /= 10; }
        return n;
    }
    private static long boolBytes(boolean v) { return v ? 4 : 5; }
    private static long optNumBytes(Integer v) {
        return v == null ? 4 : numBytes(v.longValue());
    }
    /** Actual-size estimate in bytes of the serialised document:
     *  exact key/punctuation overhead per record (counted from the
     *  Model writers), every number/boolean/null at its written
     *  width, every text field and list with JSON escaping and
     *  UTF-8 width. It neither rejects a legitimate document at
     *  the caps (the old generous overhead refused a backup the
     *  app itself had exported) nor accepts an explosive one. */
    static long estimateDocBytes(Model.Doc doc) {
        // Root keys/punctuation plus the six list brackets.
        long est = 263 + 51 + numBytes(doc.version)
                + numBytes(doc.lastHeartbeat)
                + numBytes(doc.lastHeartbeatElapsedRealtime)
                + numBytes(doc.lastBootCount)
                + numBytes(doc.pendingDndRestoreFilter)
                + numBytes(doc.pendingDndAppliedFilter)
                + numBytes(doc.pendingDndRestoreAt)
                + boolBytes(doc.accessibilityWasOn)
                + recordCommas(doc.areas.size())
                + recordCommas(doc.templates.size())
                + recordCommas(doc.rules.size())
                + recordCommas(doc.sessions.size())
                + recordCommas(doc.events.size())
                + recordCommas(doc.exits.size());
        for (Model.Area a : doc.areas) {
            est += 110 + jsonStringBytes(a.id) + jsonStringBytes(a.name)
                    + jsonStringBytes(a.goal)
                    + listBytes(a.blockedApps) + listBytes(a.allowedApps)
                    + listBytes(a.blockedSites) + listBytes(a.allowedSites)
                    + numBytes(a.createdAt) + boolBytes(a.archived);
        }
        for (Model.Template t : doc.templates) {
            est += 133 + jsonStringBytes(t.id) + jsonStringBytes(t.name)
                    + jsonStringBytes(t.kind)
                    + jsonStringBytes(t.strictness)
                    + numBytes(t.focusMinutes) + numBytes(t.breakMinutes)
                    + numBytes(t.breaksAllowed) + numBytes(t.pausesAllowed)
                    + numBytes(t.pauseMaxMinutes) + boolBytes(t.builtin);
        }
        for (Model.ScheduleRule r : doc.rules) {
            est += 86 + jsonStringBytes(r.id)
                    + jsonStringBytes(r.areaId)
                    + jsonStringBytes(r.templateId)
                    + jsonStringBytes(r.goalText)
                    + numBytes(r.startMinuteOfDay) + boolBytes(r.enabled)
                    + 2;
            if (r.weekdays != null) {
                for (int i = 0; i < r.weekdays.size(); i++) {
                    Integer d = r.weekdays.get(i);
                    if (i > 0) est += 1;
                    est += d == null ? 4 : numBytes(d.longValue());
                }
            }
        }
        for (Model.Session x : doc.sessions) {
            // Local form omits default-valued fields (see
            // Model.Session.writeJson); the estimate mirrors
            // that exactly: 110 fixed overhead for the always
            // written fields, key-plus-comma overhead only for
            // each non-default field actually written.
            est += 110 + jsonStringBytes(x.id)
                    + jsonStringBytes(x.areaId)
                    + jsonStringBytes(x.templateId)
                    + jsonStringBytes(x.state)
                    + jsonStringBytes(x.goalText)
                    + numBytes(x.plannedStart)
                    + numBytes(x.plannedMinutes)
                    + numBytes(x.startedAt) + numBytes(x.endedAt);
            if (x.scheduleRuleId != null) est += 18
                    + jsonStringBytes(x.scheduleRuleId);
            if (x.breakMinutesTotal != 0) est += 21
                    + numBytes(x.breakMinutesTotal);
            if (x.pauseCount != 0) est += 14
                    + numBytes(x.pauseCount);
            if (x.pauseMinutesTotal != 0) est += 21
                    + numBytes(x.pauseMinutesTotal);
            if (x.lateStartMinutes != 0) est += 20
                    + numBytes(x.lateStartMinutes);
            if (x.doneCount != null && !x.doneCount.isEmpty())
                est += 13 + jsonStringBytes(x.doneCount);
            if (x.doneUnit != null && !x.doneUnit.isEmpty())
                est += 12 + jsonStringBytes(x.doneUnit);
            if (x.stuckPoint != null && !x.stuckPoint.isEmpty())
                est += 14 + jsonStringBytes(x.stuckPoint);
            if (x.note != null && !x.note.isEmpty())
                est += 8 + jsonStringBytes(x.note);
            if (x.focusScore != null) est += 14
                    + optNumBytes(x.focusScore);
            if (x.integrityScore != null) est += 18
                    + optNumBytes(x.integrityScore);
            if (x.exitRequestId != null) est += 17
                    + jsonStringBytes(x.exitRequestId);
            if (x.rescheduledFromId != null) est += 21
                    + jsonStringBytes(x.rescheduledFromId);
            if (x.focusElapsedMs != 0) est += 18
                    + numBytes(x.focusElapsedMs);
            if (x.stateSince != 0) est += 14
                    + numBytes(x.stateSince);
            if (x.blockFocusMs != 0) est += 16
                    + numBytes(x.blockFocusMs);
            if (x.stateElapsedMs != 0) est += 18
                    + numBytes(x.stateElapsedMs);
            if (x.anchorElapsedRealtime != 0) est += 25
                    + numBytes(x.anchorElapsedRealtime);
            if (x.lastMonitoredElapsedRealtime != 0) est += 32
                    + numBytes(x.lastMonitoredElapsedRealtime);
            if (x.gapAllowanceSeconds != 0) est += 23
                    + numBytes(x.gapAllowanceSeconds);
            if (x.anchorBootCount != 0) est += 19
                    + numBytes(x.anchorBootCount);
            if (x.restartRecordedBootCount != 0) est += 28
                    + numBytes(x.restartRecordedBootCount);
            if (x.dndPriorFilter != -1) est += 18
                    + numBytes(x.dndPriorFilter);
            if (x.dndAppliedFilter != -1) est += 20
                    + numBytes(x.dndAppliedFilter);
            if (x.dndAppliedAt != 0) est += 16
                    + numBytes(x.dndAppliedAt);
            if (x.dndPermissionLostRecorded) est += 29
                    + boolBytes(true);
            if (x.dndTamperRecordedAt != 0) est += 23
                    + numBytes(x.dndTamperRecordedAt);
            if (x.breaksUsed != 0) est += 14
                    + numBytes(x.breaksUsed);
            if (x.breakLateMinutes != 0) est += 20
                    + numBytes(x.breakLateMinutes);
            if (x.pauseOverrunMinutes != 0) est += 23
                    + numBytes(x.pauseOverrunMinutes);
            if (x.pauseReason != null && !x.pauseReason.isEmpty())
                est += 15 + jsonStringBytes(x.pauseReason);
            if (x.exitRejections != 0) est += 18
                    + numBytes(x.exitRejections);
            if (x.exitCooldownUntil != 0) est += 21
                    + numBytes(x.exitCooldownUntil);
            if (x.exitCooldownMonoUntil != 0) est += 25
                    + numBytes(x.exitCooldownMonoUntil);
            if (x.exitCooldownBootCount != 0) est += 25
                    + numBytes(x.exitCooldownBootCount);
            if (x.outcomeEdited) est += 17 + boolBytes(true);
            if (x.recovered) est += 13 + boolBytes(true);
            if (x.dndApplied) est += 14 + boolBytes(true);
            if (x.emergencyBypass) est += 19 + boolBytes(true);
        }
        for (Model.Event e : doc.events) est += eventEstimateBytes(e);
        for (Model.ExitRequest r : doc.exits) {
            // Same omission rule as sessions: 50 fixed overhead,
            // conditional fields charged only when written.
            est += 50 + jsonStringBytes(r.id)
                    + jsonStringBytes(r.sessionId)
                    + jsonStringBytes(r.category)
                    + jsonStringBytes(r.decision)
                    + numBytes(r.at);
            if (r.consequence != null && !r.consequence.isEmpty())
                est += 15 + jsonStringBytes(r.consequence);
            if (r.canDelegate) est += 15 + boolBytes(true);
            if (r.delegateHow != null && !r.delegateHow.isEmpty())
                est += 15 + jsonStringBytes(r.delegateHow);
            if (r.knewBefore) est += 14 + boolBytes(true);
            if (r.learnedMinutesAgo != -1) est += 21
                    + numBytes(r.learnedMinutesAgo);
            if (r.reasonText != null && !r.reasonText.isEmpty())
                est += 14 + jsonStringBytes(r.reasonText);
            if (r.score != 0) est += 9 + numBytes(r.score);
            if (r.reasons != null && !r.reasons.isEmpty())
                est += 11 + listBytes(r.reasons);
            if (r.decidedBy != null && !"local".equals(r.decidedBy))
                est += 13 + jsonStringBytes(r.decidedBy);
            if (r.codeHash != null) est += 12
                    + jsonStringBytes(r.codeHash);
            if (r.codeExpiresAt != 0) est += 17
                    + numBytes(r.codeExpiresAt);
            if (r.codeUsedAt != 0) est += 14
                    + numBytes(r.codeUsedAt);
            if (r.codeExpiresMono != 0) est += 19
                    + numBytes(r.codeExpiresMono);
            if (r.codeExpiresBootCount != 0) est += 24
                    + numBytes(r.codeExpiresBootCount);
            if (r.codeExpiredSeen) est += 19 + boolBytes(true);
            if (r.codeAttempts != 0) est += 16
                    + numBytes(r.codeAttempts);
        }
        Model.Settings st = doc.settings;
        if (st != null) {
            est += 194 + jsonStringBytes(st.language)
                    + jsonStringBytes(st.aiProvider)
                    + jsonStringBytes(st.aiModel)
                    + jsonStringBytes(st.aiBaseUrl)
                    + jsonStringBytes(st.aiConsentProvider)
                    + jsonStringBytes(st.aiConsentBaseUrl)
                    + jsonStringBytes(st.aiConsentModel)
                    + jsonStringBytes(st.aiConsentDestination)
                    + numBytes(st.aiConsentPayloadVersion)
                    + boolBytes(st.alertsSound)
                    + boolBytes(st.alertsEscalate)
                    + numBytes(st.aiConsentAt)
                    + boolBytes(st.strongerLock)
                    + boolBytes(st.dndDuringSession);
        }
        return est;
    }
    private static long eventEstimateBytes(Model.Event e) {
        return 65 + numBytes(e.seq) + numBytes(e.at)
                + jsonStringBytes(e.type)
                + jsonStringBytes(e.sessionId)
                + jsonStringBytes(e.detail)
                + jsonStringBytes(e.prevHash)
                + jsonStringBytes(e.hash);
    }
    static long estimateDocChars(Model.Doc doc) {
        return estimateDocBytes(doc);
    }
    // Weak keys: an estimate must never retain a replaced document.
    private static final java.util.Map<Model.Doc, Object[]> ESTIMATE_CACHE =
            java.util.Collections.synchronizedMap(
                    new java.util.WeakHashMap<Model.Doc, Object[]>());
    private static final java.util.Map<String, long[]> TEXT_CACHE =
            new java.util.LinkedHashMap<String, long[]>(256, 0.75f, true);
    private static long textCacheChars;
    private static final int TEXT_CACHE_MAX_ENTRIES = 2048;
    private static final int TEXT_CACHE_MAX_CHARS = 262144;
    private static final int TEXT_CACHE_MAX_ENTRY_CHARS = 2048;
    private static long[] textCacheEntry(String x) {
        // Huge strings are hashed/measured but never retained as keys.
        boolean cacheable = x.length() <= TEXT_CACHE_MAX_ENTRY_CHARS;
        long[] hit = null;
        if (cacheable) {
            synchronized (TEXT_CACHE) { hit = TEXT_CACHE.get(x); }
        }
        if (hit != null) return hit;
        long h = 1469598103934665603L ^ x.length();
        long json = 2;
        for (int i = 0; i < x.length(); i++) {
            char c = x.charAt(i);
            h ^= c + 0x9e3779b97f4a7c15L + (h << 6) + (h >>> 2);
            h *= 0x100000001b3L;
            if (c == '"' || c == '\\' || c == '\n' || c == '\r'
                    || c == '\t' || c == '\b' || c == '\f') json += 2;
            else if (c < 0x20) json += 6;
            else if (c < 0x80) json += 1;
            else if (c < 0x800) json += 2;
            else if (Character.isHighSurrogate(c)
                    && i + 1 < x.length()
                    && Character.isLowSurrogate(x.charAt(i + 1))) {
                json += 4; i++;
                char c2 = x.charAt(i);
                h ^= c2 + 0x9e3779b97f4a7c15L + (h << 6) + (h >>> 2);
                h *= 0x100000001b3L;
            } else json += 3;
        }
        long[] entry = new long[]{h ^ (h >>> 29), json};
        if (cacheable) {
            synchronized (TEXT_CACHE) {
                long[] old = TEXT_CACHE.remove(x);
                if (old == null) textCacheChars += x.length();
                TEXT_CACHE.put(x, entry);
                while (TEXT_CACHE.size() > TEXT_CACHE_MAX_ENTRIES
                        || textCacheChars > TEXT_CACHE_MAX_CHARS) {
                    java.util.Iterator<String> it =
                            TEXT_CACHE.keySet().iterator();
                    if (!it.hasNext()) break;
                    String eldest = it.next();
                    it.remove();
                    textCacheChars -= eldest.length();
                }
            }
        }
        return entry;
    }
    /** Cached estimate for UI growth gates, validated by
     *  collection sizes, list and tail-record identity, settings
     *  identity, scalar widths, the document mutation generation
     *  and a content fingerprint over every record, so a
     *  same-size delete+add or a non-tail in-place edit never
     *  aliases the cached total. Event appends extend the
     *  cached total by the new tail only, verified by the
     *  cached tail record identity and the prefix fingerprint. */
    private static long estimateMix(long h, long v) {
        return (h ^ v) * 1000003L;
    }
    private static long estimateMixStr(long h, String x) {
        if (x == null) return estimateMix(h, 0x51ab3L);
        long[] entry = textCacheEntry(x);
        h = estimateMix(h, x.length());
        h = estimateMix(h, entry[0]);
        return estimateMix(h, entry[1]);
    }
    private static long estimateMixList(long h,
            java.util.List<String> xs) {
        h = estimateMix(h, xs == null ? -1 : xs.size());
        if (xs != null) {
            for (String x : xs) h = estimateMixStr(h, x);
        }
        return h;
    }
    /** Content fingerprint over every record the estimate
     *  walks (events only up to the cached prefix, so tail
     *  appends still extend): identity, text hashes and numeric
     *  values, so a same-size delete+add or an in-place edit of
     *  a non-tail record can never alias the cached estimate.
     *  String hash codes are cached by the strings themselves,
     *  so validation stays far cheaper than re-estimating. */
    private static long estimateFingerprint(Model.Doc doc,
                                            int eventLimit) {
        long h = 1469598103934665603L;
        for (Model.Area a : doc.areas) {
            h = estimateMix(h, System.identityHashCode(a));
            h = estimateMixStr(h, a.id);
            h = estimateMixStr(h, a.name);
            h = estimateMixStr(h, a.goal);
            h = estimateMixList(h, a.blockedApps);
            h = estimateMixList(h, a.allowedApps);
            h = estimateMixList(h, a.blockedSites);
            h = estimateMixList(h, a.allowedSites);
            h = estimateMix(h, a.createdAt);
            h = estimateMix(h, a.archived ? 1 : 0);
        }
        for (Model.Template t : doc.templates) {
            h = estimateMix(h, System.identityHashCode(t));
            h = estimateMixStr(h, t.id);
            h = estimateMixStr(h, t.name);
            h = estimateMixStr(h, t.kind);
            h = estimateMixStr(h, t.strictness);
            h = estimateMix(h, t.focusMinutes);
            h = estimateMix(h, t.breakMinutes);
            h = estimateMix(h, t.breaksAllowed);
            h = estimateMix(h, t.pausesAllowed);
            h = estimateMix(h, t.pauseMaxMinutes);
            h = estimateMix(h, t.builtin ? 1 : 0);
        }
        for (Model.ScheduleRule r : doc.rules) {
            h = estimateMix(h, System.identityHashCode(r));
            h = estimateMixStr(h, r.id);
            h = estimateMixStr(h, r.areaId);
            h = estimateMixStr(h, r.templateId);
            h = estimateMixStr(h, r.goalText);
            h = estimateMix(h, r.startMinuteOfDay);
            h = estimateMix(h, r.enabled ? 1 : 0);
            h = estimateMix(h,
                    r.weekdays == null ? -1 : r.weekdays.size());
            if (r.weekdays != null) {
                for (Integer d : r.weekdays) {
                    h = estimateMix(h, d == null ? -1 : d);
                }
            }
        }
        for (Model.Session x : doc.sessions) {
            h = estimateMix(h, System.identityHashCode(x));
            h = estimateMixStr(h, x.id);
            h = estimateMixStr(h, x.areaId);
            h = estimateMixStr(h, x.templateId);
            h = estimateMixStr(h, x.scheduleRuleId);
            h = estimateMixStr(h, x.state);
            h = estimateMixStr(h, x.goalText);
            h = estimateMixStr(h, x.doneCount);
            h = estimateMixStr(h, x.doneUnit);
            h = estimateMixStr(h, x.stuckPoint);
            h = estimateMixStr(h, x.note);
            h = estimateMixStr(h, x.exitRequestId);
            h = estimateMixStr(h, x.rescheduledFromId);
            h = estimateMixStr(h, x.pauseReason);
            h = estimateMix(h, x.focusScore == null
                    ? -1 : x.focusScore);
            h = estimateMix(h, x.integrityScore == null
                    ? -1 : x.integrityScore);
            h = estimateMix(h, x.plannedStart);
            h = estimateMix(h, x.plannedMinutes);
            h = estimateMix(h, x.startedAt);
            h = estimateMix(h, x.endedAt);
            h = estimateMix(h, x.focusElapsedMs);
            h = estimateMix(h, x.stateSince);
            h = estimateMix(h, x.blockFocusMs);
            h = estimateMix(h, x.stateElapsedMs);
            h = estimateMix(h, x.breaksUsed);
            h = estimateMix(h, x.pauseCount);
            h = estimateMix(h, x.exitRejections);
            h = estimateMix(h, x.exitCooldownUntil);
            h = estimateMix(h, x.breakMinutesTotal);
            h = estimateMix(h, x.pauseMinutesTotal);
            h = estimateMix(h, x.lateStartMinutes);
            h = estimateMix(h, x.anchorElapsedRealtime);
            h = estimateMix(h, x.lastMonitoredElapsedRealtime);
            h = estimateMix(h, x.gapAllowanceSeconds);
            h = estimateMix(h, x.anchorBootCount);
            h = estimateMix(h, x.restartRecordedBootCount);
            h = estimateMix(h, x.dndPriorFilter);
            h = estimateMix(h, x.dndAppliedFilter);
            h = estimateMix(h, x.dndAppliedAt);
            h = estimateMix(h, x.dndPermissionLostRecorded ? 1 : 0);
            h = estimateMix(h, x.dndTamperRecordedAt);
            h = estimateMix(h, x.breakLateMinutes);
            h = estimateMix(h, x.pauseOverrunMinutes);
            h = estimateMix(h, x.exitCooldownMonoUntil);
            h = estimateMix(h, x.exitCooldownBootCount);
            h = estimateMix(h, x.outcomeEdited ? 1 : 0);
            h = estimateMix(h, x.recovered ? 1 : 0);
            h = estimateMix(h, x.dndApplied ? 1 : 0);
            h = estimateMix(h, x.emergencyBypass ? 1 : 0);
        }
        int events = Math.min(eventLimit, doc.events.size());
        for (int i = 0; i < events; i++) {
            Model.Event e = doc.events.get(i);
            h = estimateMix(h, System.identityHashCode(e));
            h = estimateMix(h, e.seq);
            h = estimateMix(h, e.at);
            h = estimateMixStr(h, e.type);
            h = estimateMixStr(h, e.sessionId);
            h = estimateMixStr(h, e.detail);
            h = estimateMixStr(h, e.prevHash);
            h = estimateMixStr(h, e.hash);
        }
        for (Model.ExitRequest r : doc.exits) {
            h = estimateMix(h, System.identityHashCode(r));
            h = estimateMixStr(h, r.id);
            h = estimateMixStr(h, r.sessionId);
            h = estimateMixStr(h, r.category);
            h = estimateMixStr(h, r.consequence);
            h = estimateMixStr(h, r.delegateHow);
            h = estimateMixStr(h, r.reasonText);
            h = estimateMixStr(h, r.decision);
            h = estimateMixStr(h, r.decidedBy);
            h = estimateMixStr(h, r.codeHash);
            h = estimateMixList(h, r.reasons);
            h = estimateMix(h, r.at);
            h = estimateMix(h, r.canDelegate ? 1 : 0);
            h = estimateMix(h, r.knewBefore ? 1 : 0);
            h = estimateMix(h, r.learnedMinutesAgo);
            h = estimateMix(h, r.score);
            h = estimateMix(h, r.codeExpiresAt);
            h = estimateMix(h, r.codeUsedAt);
            h = estimateMix(h, r.codeExpiresMono);
            h = estimateMix(h, r.codeExpiresBootCount);
            h = estimateMix(h, r.codeExpiredSeen ? 1 : 0);
            h = estimateMix(h, r.codeAttempts);
        }
        Model.Settings st = doc.settings;
        if (st != null) {
            h = estimateMix(h, System.identityHashCode(st));
            h = estimateMixStr(h, st.language);
            h = estimateMixStr(h, st.aiProvider);
            h = estimateMixStr(h, st.aiModel);
            h = estimateMixStr(h, st.aiBaseUrl);
            h = estimateMixStr(h, st.aiConsentProvider);
            h = estimateMixStr(h, st.aiConsentBaseUrl);
            h = estimateMixStr(h, st.aiConsentModel);
            h = estimateMixStr(h, st.aiConsentDestination);
            h = estimateMix(h, st.aiConsentAt);
            h = estimateMix(h, st.aiConsentPayloadVersion);
            h = estimateMix(h, st.alertsSound ? 1 : 0);
            h = estimateMix(h, st.alertsEscalate ? 1 : 0);
            h = estimateMix(h, st.strongerLock ? 1 : 0);
            h = estimateMix(h, st.dndDuringSession ? 1 : 0);
        }
        return h;
    }
    private static long estimateDocScalars(Model.Doc doc) {
        long h = 1469598103934665603L;
        h = estimateMix(h, doc.version);
        h = estimateMix(h, doc.lastHeartbeat);
        h = estimateMix(h, doc.lastHeartbeatElapsedRealtime);
        h = estimateMix(h, doc.lastBootCount);
        h = estimateMix(h, doc.pendingDndRestoreFilter);
        h = estimateMix(h, doc.pendingDndAppliedFilter);
        h = estimateMix(h, doc.pendingDndRestoreAt);
        h = estimateMix(h, doc.accessibilityWasOn ? 1 : 0);
        return h;
    }
    private static Object[] estimateTuple(Model.Doc doc, long est) {
        return new Object[]{
            Long.valueOf(doc.mutationGeneration()),
            Integer.valueOf(doc.areas.size()),
            Integer.valueOf(doc.templates.size()),
            Integer.valueOf(doc.rules.size()),
            Integer.valueOf(doc.sessions.size()),
            Integer.valueOf(doc.events.size()),
            Integer.valueOf(doc.exits.size()),
            doc.areas, doc.templates, doc.rules, doc.sessions,
            doc.events, doc.exits, doc.settings,
            doc.areas.isEmpty() ? null
                    : doc.areas.get(doc.areas.size() - 1),
            doc.templates.isEmpty() ? null
                    : doc.templates.get(doc.templates.size() - 1),
            doc.rules.isEmpty() ? null
                    : doc.rules.get(doc.rules.size() - 1),
            doc.sessions.isEmpty() ? null
                    : doc.sessions.get(doc.sessions.size() - 1),
            doc.events.isEmpty() ? null
                    : doc.events.get(doc.events.size() - 1),
            doc.exits.isEmpty() ? null
                    : doc.exits.get(doc.exits.size() - 1),
            Long.valueOf(estimateDocScalars(doc)),
            Long.valueOf(est),
            Long.valueOf(estimateFingerprint(doc,
                    doc.events.size()))};
    }
    private static boolean estimateTupleMatches(Object[] hit,
            Model.Doc doc, boolean allowEventAppend) {
        if (hit == null || hit.length != 23) return false;
        if (((Long) hit[0]).longValue()
                != doc.mutationGeneration()) return false;
        int cachedEvents = ((Integer) hit[5]).intValue();
        if (((Integer) hit[1]).intValue() != doc.areas.size()
                || ((Integer) hit[2]).intValue() != doc.templates.size()
                || ((Integer) hit[3]).intValue() != doc.rules.size()
                || ((Integer) hit[4]).intValue() != doc.sessions.size()
                || ((Integer) hit[6]).intValue() != doc.exits.size()
                || hit[7] != doc.areas || hit[8] != doc.templates
                || hit[9] != doc.rules || hit[10] != doc.sessions
                || hit[11] != doc.events || hit[12] != doc.exits
                || hit[13] != doc.settings) return false;
        if (allowEventAppend
                ? cachedEvents > doc.events.size()
                : cachedEvents != doc.events.size()) return false;
        Object[] tails = {
            doc.areas.isEmpty() ? null
                    : doc.areas.get(doc.areas.size() - 1),
            doc.templates.isEmpty() ? null
                    : doc.templates.get(doc.templates.size() - 1),
            doc.rules.isEmpty() ? null
                    : doc.rules.get(doc.rules.size() - 1),
            doc.sessions.isEmpty() ? null
                    : doc.sessions.get(doc.sessions.size() - 1),
            cachedEvents == 0 ? null
                    : doc.events.get(cachedEvents - 1),
            doc.exits.isEmpty() ? null
                    : doc.exits.get(doc.exits.size() - 1)};
        for (int i = 0; i < tails.length; i++) {
            if (hit[14 + i] != tails[i]) return false;
        }
        long scalars = estimateDocScalars(doc);
        return ((Long) hit[20]).longValue() == scalars
                && ((Long) hit[22]).longValue()
                        == estimateFingerprint(doc, cachedEvents);
    }
    /** Prime the cache with an exact estimate computed for a save,
     *  so the next growth gate is an O(1) hit. */
    static void primeEstimateCache(Model.Doc doc, long est) {
        synchronized (Model.Doc.LOCK) {
            synchronized (ESTIMATE_CACHE) {
                ESTIMATE_CACHE.put(doc, estimateTuple(doc, est));
            }
        }
    }
    /** Rollback of an appended event: removal alone leaves the
     *  estimate cache primed for the pre-rollback document (a
     *  save primes it before the write that then fails), and a
     *  same-size re-append could alias the cached tuple. Every
     *  rollback removes through here, invalidating the tuple. */
    static void removeEventForRollback(Model.Doc doc,
                                       Model.Event event) {
        if (doc == null || event == null) return;
        synchronized (Model.Doc.LOCK) {
            doc.events.remove(event);
            doc.invalidateIndexes();
        }
    }
    static long estimateDocBytesCached(Model.Doc doc) {
      synchronized (Model.Doc.LOCK) {
        synchronized (ESTIMATE_CACHE) {
            Object[] hit = ESTIMATE_CACHE.get(doc);
            if (estimateTupleMatches(hit, doc, true)) {
                int cachedCount = ((Integer) hit[5]).intValue();
                long est = ((Long) hit[21]).longValue();
                if (cachedCount == doc.events.size()) return est;
                for (int i = cachedCount; i < doc.events.size(); i++) {
                    est += eventEstimateBytes(doc.events.get(i));
                    if (i > 0) est += 1;
                }
                ESTIMATE_CACHE.put(doc, estimateTuple(doc, est));
                return est;
            }
        }
        long est = estimateDocBytes(doc);
        synchronized (ESTIMATE_CACHE) {
            ESTIMATE_CACHE.put(doc, estimateTuple(doc, est));
        }
        return est;
      }
    }
    private static int len(String x) { return x == null ? 0 : x.length(); }
    /** "ok" | "warn" | "blocked" for creating new records. Blocked
     *  also when the close reserve is the only event headroom left,
     *  so a new session can never start without room to close. */
    static String docGrowthState(Model.Doc doc) {
        if (doc.sessions.size() >= MAX_SESSIONS
                || doc.events.size() >= MAX_EVENTS - EVENT_CLOSE_RESERVE
                || doc.exits.size() >= MAX_EXITS) return "blocked";
        long est = estimateDocBytesCached(doc);
        if (est >= DOC_BLOCK_BYTES) return "blocked";
        // Unified warning: 24 MiB, or within 10% of any collection
        // ceiling, whichever comes first.
        if (est >= DOC_WARN_BYTES
                || doc.sessions.size() >= MAX_SESSIONS * 9 / 10
                || doc.events.size() >= MAX_EVENTS * 9 / 10
                || doc.exits.size() >= MAX_EXITS * 9 / 10
                || doc.areas.size() >= MAX_AREAS * 9 / 10
                || doc.templates.size() >= MAX_TEMPLATES * 9 / 10
                || doc.rules.size() >= MAX_RULES * 9 / 10) return "warn";
        return "ok";
    }
    static boolean canGrow(Model.Doc doc) {
        return !"blocked".equals(docGrowthState(doc));
    }
    /** Creation growth is judged by the new record's own type cap
     *  plus the byte block estimate, unified with Windows: a full
     *  exit/event/session collection never locks out creating an
     *  unrelated area/template/rule. */
    private static boolean byteGrowthAllowed(Model.Doc doc,
                                             long addedBytes) {
        return estimateDocBytesCached(doc) + addedBytes
                < DOC_BLOCK_BYTES;
    }
    static boolean canCreateArea(Model.Doc doc) {
        return doc.areas.size() < MAX_AREAS
                && byteGrowthAllowed(doc, 2048);
    }
    static boolean canCreateTemplate(Model.Doc doc) {
        // Built-ins count toward the ceiling even when not yet
        // stored: at most 994 user templates beside the six
        // built-ins, so the document can never strand on export.
        java.util.Set<String> present = new HashSet<String>();
        for (Model.Template t : doc.templates) present.add(t.id);
        int missingBuiltins = 0;
        for (Model.Template std : Model.builtinTemplates()) {
            if (!present.contains(std.id)) missingBuiltins++;
        }
        return doc.templates.size() + missingBuiltins < MAX_TEMPLATES
                && byteGrowthAllowed(doc, 1024);
    }
    static boolean canCreateRule(Model.Doc doc) {
        return doc.rules.size() < MAX_RULES
                && byteGrowthAllowed(doc, 1024);
    }
    static boolean canCreateSession(Model.Doc doc) {
        // A new session also needs its scheduled event plus the
        // close reserve left intact.
        return doc.sessions.size() < MAX_SESSIONS
                && doc.events.size() < MAX_EVENTS - EVENT_CLOSE_RESERVE
                && byteGrowthAllowed(doc, 4096);
    }
    static boolean canCreateExit(Model.Doc doc) {
        // Exit/emergency are never locked out by the byte growth
        // gate; only their own caps and the event close reserve.
        return doc.exits.size() < MAX_EXITS
                && doc.events.size() < MAX_EVENTS - EVENT_CLOSE_RESERVE;
    }
    /** Gate for editing a large text field: shrinking always passes;
     *  growing passes only while the document is below the block
     *  estimate and the edit itself stays under the save ceiling. */
    static boolean largeFieldEditAllowed(Model.Doc doc, String oldText,
                                         String newText) {
        return largeFieldsEditAllowed(doc,
                new String[]{oldText}, new String[]{newText});
    }
    /** Several large fields judged in one pass over one cached
     *  estimate: the UI never re-estimates the whole document per
     *  field at the caps. */
    static boolean largeFieldsEditAllowed(Model.Doc doc,
                                          String[] oldTexts,
                                          String[] newTexts) {
        long delta = 0;
        int n = Math.min(oldTexts == null ? 0 : oldTexts.length,
                newTexts == null ? 0 : newTexts.length);
        for (int i = 0; i < n; i++) {
            delta += jsonStringBytes(newTexts[i])
                    - jsonStringBytes(oldTexts[i]);
        }
        if (delta <= 0) return true;
        long est = estimateDocBytesCached(doc);
        return est < DOC_BLOCK_BYTES && est + delta <= DOC_MAX_SAVE_BYTES;
    }
    /** Area edit gate over name/goal and all four lists in one
     *  pass: enlarging a list is growth exactly like enlarging a
     *  text field, shrinking always passes. */
    static boolean largeAreaEditAllowed(Model.Doc doc,
            String oldName, String newName, String oldGoal,
            String newGoal,
            java.util.List<String> oldBlockedApps,
            java.util.List<String> newBlockedApps,
            java.util.List<String> oldAllowedApps,
            java.util.List<String> newAllowedApps,
            java.util.List<String> oldBlockedSites,
            java.util.List<String> newBlockedSites,
            java.util.List<String> oldAllowedSites,
            java.util.List<String> newAllowedSites) {
        long delta = jsonStringBytes(newName) - jsonStringBytes(oldName)
                + jsonStringBytes(newGoal) - jsonStringBytes(oldGoal)
                + listBytes(newBlockedApps) - listBytes(oldBlockedApps)
                + listBytes(newAllowedApps) - listBytes(oldAllowedApps)
                + listBytes(newBlockedSites) - listBytes(oldBlockedSites)
                + listBytes(newAllowedSites) - listBytes(oldAllowedSites);
        if (delta <= 0) return true;
        long est = estimateDocBytesCached(doc);
        return est < DOC_BLOCK_BYTES && est + delta <= DOC_MAX_SAVE_BYTES;
    }
    /** Essential events are the ones closing a session needs; every
     *  other event stops at the close reserve so the cap is never
     *  crossed and closing always remains recordable. */
    static boolean isEssentialEvent(String type) {
        return "session_completed".equals(type)
                || "session_broken".equals(type)
                || "session_cancelled".equals(type)
                || "session_missed".equals(type)
                || "break_started".equals(type)
                || "pause_started".equals(type)
                || "pause_ended".equals(type)
                || "break_ended".equals(type)
                || "break_return_late".equals(type)
                || "emergency_bypass".equals(type)
                || "exit_approved".equals(type)
                || "exit_rejected".equals(type);
    }
    /** The last slots are protected for the emergency/close pair:
     *  non-essential events stop at the close reserve, other
     *  essential events stop four short of the cap, and only
     *  emergency_bypass and a terminal session event may use the
     *  final slots, so closing always remains recordable. */
    static final int EVENT_EMERGENCY_RESERVE = EVENT_ESSENTIAL_RESERVE;
    private static boolean isOrphanRunEvent(String type) {
        return "session_started".equals(type)
                || "checkin_started".equals(type)
                || "session_locked".equals(type)
                || "pause_started".equals(type)
                || "pause_ended".equals(type)
                || "break_started".equals(type)
                || "break_ended".equals(type)
                || "break_return_late".equals(type)
                || "distraction_attempt".equals(type)
                || "exit_requested".equals(type)
                || "exit_approved".equals(type)
                || "exit_rejected".equals(type)
                || "emergency_bypass".equals(type)
                || "tracking_gap".equals(type)
                || "device_restarted".equals(type);
    }
    static boolean isTerminalEvent(String type) {
        return "emergency_bypass".equals(type)
                || "session_completed".equals(type)
                || "session_broken".equals(type)
                || "session_missed".equals(type)
                || "session_cancelled".equals(type);
    }
    static boolean canAppendEvent(Model.Doc doc, String type) {
        return canAppendEvent(doc, type, null);
    }
    static boolean canAppendEvent(Model.Doc doc, String type,
                                  String detail) {
        int size = doc.events.size();
        if (size >= MAX_EVENTS) return false;
        // Reserve unified with Windows (see EVENT_CLOSE_RESERVE):
        // terminal/emergency may use the final slot (an emergency
        // record alone is a valid terminal record), closing events
        // and the anchor acknowledgement stop one short so the
        // terminal slot remains, essential events (pause/break
        // start, exit decision, code marker) stop four short, and
        // ordinary events stop at the 16-slot close reserve.
        if (isTerminalEvent(type)) return true;
        boolean anchorAck = "manual_edit".equals(type)
                && detail != null
                && detail.startsWith("anchor_acknowledged=");
        boolean codeMarker = "exit_requested".equals(type)
                && detail != null
                && (detail.startsWith("kind=code_attempt;")
                    || detail.startsWith("code_attempt;")
                    || detail.startsWith("kind=code_reissued;"));
        boolean closing = anchorAck
                || "pause_ended".equals(type)
                || "break_ended".equals(type)
                || "break_return_late".equals(type);
        boolean essential = codeMarker
                || "pause_started".equals(type)
                || "break_started".equals(type)
                || "exit_approved".equals(type)
                || "exit_rejected".equals(type);
        int limit = closing ? MAX_EVENTS - EVENT_CLOSING_RESERVE
                : essential ? MAX_EVENTS - EVENT_ESSENTIAL_RESERVE
                : MAX_EVENTS - EVENT_CLOSE_RESERVE;
        return size < limit;
    }
    /** Anchor acknowledgement when the log cannot take the ack
     *  line: only in the reserve zone (a live session's closing
     *  slots, or the cap itself) may the verified chain be
     *  sealed by the anchor rewrite alone; anywhere else a
     *  missing ack line refuses instead of sealing unrecorded. */
    static boolean ackSealWithoutLogLine(int eventCount,
                                         boolean liveSession) {
        // The acknowledgement itself fits down to one slot before
        // the ceiling (closing reserve); inside that final slot
        // it no longer fits, live session or not, so the anchor
        // seals without its log line instead of the ack becoming
        // impossible at exactly one short of the cap.
        return eventCount >= MAX_EVENTS - EVENT_CLOSING_RESERVE;
    }
    /** Unified trim: Unicode whitespace and every char <= 0x20, for
     *  goals and the exit code alike on both platforms. */
    static String trimText(String text) {
        if (text == null) return "";
        StringBuilder b = null;
        for (int i = 0; i < text.length();) {
            int cp = text.codePointAt(i);
            int w = Character.charCount(cp);
            if (cp >= 0xd800 && cp <= 0xdfff) {
                if (b == null) {
                    b = new StringBuilder(text.length());
                    b.append(text, 0, i);
                }
                b.append('\ufffd');
            } else if (isNoncharacterCp(cp) || isPrivateUseCp(cp)) {
                if (b == null) {
                    b = new StringBuilder(text.length());
                    b.append(text, 0, i);
                }
                b.append(' ');
            } else if (isFormatMark(cp)) {
                if (b == null) {
                    b = new StringBuilder(text.length());
                    b.append(text, 0, i);
                }
            } else if (b != null) b.append(text, i, i + w);
            i += w;
        }
        String t = b == null ? text : b.toString();
        int a = 0, z = t.length();
        while (a < z) {
            char c = t.charAt(a);
            if (c <= 0x20 || (c >= 0x7f && c <= 0x9f) || c == '\u2028' || c == '\u2029'
                    || Character.isWhitespace(c)
                    || Character.isSpaceChar(c)) a++;
            else break;
        }
        while (z > a) {
            char c = t.charAt(z - 1);
            if (c <= 0x20 || (c >= 0x7f && c <= 0x9f) || c == '\u2028' || c == '\u2029'
                    || Character.isWhitespace(c)
                    || Character.isSpaceChar(c)) z--;
            else break;
        }
        return t.substring(a, z);
    }
    /** A timezone change that did not move the epoch is not a clock
     *  offence: only a real wall/monotonic discrepancy deducts. */
    static boolean shouldRecordClockChanged(String detail,
                                            long discrepancySeconds) {
        if ("timezone".equals(detail) || "kind=timezone".equals(detail)) {
            return discrepancySeconds > 5;
        }
        return true;
    }
    /** Identical-event dedup check, indexed by time not by count:
     *  the scan runs back over every event inside the window (a
     *  duplicate buried under more than 100 newer events inside
     *  the window still counts), and stops once it is both past
     *  the window and past a small out-of-order allowance. */
    static boolean isRecentDuplicateEvent(Model.Doc doc, String type,
                                          String sessionId, String detail,
                                          long now, long windowMs) {
        String clean = sanitizeDetail(detail);
        String legacy = canonicalizeLegacyDetail(type, clean);
        if (legacy != null) clean = legacy;
        String wantSession = sessionId == null ? null
                : normalizeGuidId(sessionId.trim());
        int scanned = 0;
        for (int i = doc.events.size() - 1; i >= 0; i--, scanned++) {
            Model.Event e = doc.events.get(i);
            if (scanned >= 10000) break;
            if (scanned >= 100 && e.at <= now
                    && now - e.at >= windowMs) break;
            if (type.equals(e.type)
                    && (wantSession == null ? e.sessionId == null
                            : wantSession.equals(
                                    normalizeGuidId(e.sessionId)))
                    && clean.equals(e.detail)
                    && Math.abs(now - e.at) < windowMs) return true;
        }
        return false;
    }
    static Model.Event appendEventDedup(Model.Doc doc, String type,
                                        String sessionId, String detail,
                                        long now, long windowMs) {
        // One document lock for append/generate/index, so the
        // accessibility thread, alarms and the UI can never
        // interleave a half-written chain link.
        synchronized (Model.Doc.LOCK) {
            if (isRecentDuplicateEvent(doc, type, sessionId, detail,
                    now, windowMs)) {
                return null;
            }
            return appendEvent(doc, type, sessionId, detail, now);
        }
    }

    // ---------------------------------------------------------------- hash
    private static final char[] HEX = "0123456789abcdef".toCharArray();
    static String hexOf(byte[] d) {
        char[] out = new char[d.length * 2];
        for (int i = 0; i < d.length; i++) {
            int v = d[i] & 0xff;
            out[i * 2] = HEX[v >>> 4];
            out[i * 2 + 1] = HEX[v & 0x0f];
        }
        return new String(out);
    }
    static String sha256Hex(byte[] bytes) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return hexOf(md.digest(bytes));
        } catch (Exception e) { throw new IllegalStateException(e); }
    }
    static String sha256Hex(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return hexOf(md.digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    // ------------------------------------------------------- integrity log
    static final String GENESIS = "0000000000000000000000000000000000000000000000000000000000000000";

    static final java.util.Set<String> EVENT_TYPES = new HashSet<String>(
            java.util.Arrays.asList(
            "session_scheduled", "checkin_started", "session_started",
            "session_locked", "distraction_attempt", "pause_started",
            "pause_ended", "break_started", "break_ended", "break_return_late",
            "exit_requested", "exit_rejected", "exit_approved",
            "session_completed", "session_broken", "session_missed",
            "session_cancelled", "session_rescheduled", "permission_lost",
            "clock_changed", "device_restarted", "tracking_gap", "manual_edit",
            "data_exported", "data_imported", "ai_linked", "ai_unlinked",
            "emergency_bypass"));

    /** Core canonical detail: one short factual line, at most 120 chars. */
    /** Detail form written before bidi stripping: accepted when
     *  verifying an existing chain so old records are not declared
     *  corrupt; export rewrites them stripped and rechained. */
    static String legacySanitizeDetail(String detail) {
        String d = detail == null ? ""
                : detail.replace('\n', ' ').replace('\r', ' ').trim();
        return truncateClean(d, 120);
    }
    static String sanitizeDetail(String detail) {
        String d = trimText(stripBidiControls(detail == null ? "" : detail));
        if (d.length() <= 120) return d;
        // Never split a grapheme cluster at the cap.
        return d.substring(0, graphemeSafeEnd(d, 120));
    }
    /** Bidi overrides/isolates/marks and controls become spaces in any
     *  display or log text, so they cannot impersonate other text. */

    // ------------------------------------------------ Unicode 16 tables
    // Supplementary tables generated by comparing the Unicode
    // 16.0 UCD (the category/normalisation data .NET 10 ships)
    // against the older Unicode data in this runtime: only the
    // code points whose category, letter/digit status, simple
    // lowercase, decimal digit value or normalisation differs
    // are listed, so name validity and backup passphrases judge
    // new scripts (Vithkuqi, Kawi, U+08B5 and kin) exactly as
    // Windows does. On a runtime whose data is already newer
    // every entry restates the same answer.
    private static final int[] UNICODE16_TYPE_RANGES = {
        0x61d,0x61d,0x18,0x870,0x887,0x5,0x888,0x888,0x1b,0x889,0x88e,0x5,0x890,0x891,0x10,
        0x897,0x89f,0x6,0x8b5,0x8b5,0x5,0x8c8,0x8c8,0x5,0x8c9,0x8c9,0x4,0x8ca,0x8d2,0x6,
        0xc3c,0xc3c,0x6,0xc5d,0xc5d,0x5,0xcdd,0xcdd,0x5,0xcf3,0xcf3,0x8,0xece,0xece,0x6,
        0x170d,0x170d,0x5,0x1715,0x1715,0x8,0x171f,0x171f,0x5,0x1734,0x1734,0x8,0x180f,0x180f,0x6,
        0x1ac1,0x1ace,0x6,0x1b4c,0x1b4c,0x5,0x1b4e,0x1b4f,0x18,0x1b7d,0x1b7f,0x18,0x1c89,0x1c89,0x1,
        0x1c8a,0x1c8a,0x2,0x1dfa,0x1dfa,0x6,0x20c0,0x20c0,0x1a,0x2427,0x2429,0x1c,0x2c2f,0x2c2f,0x1,
        0x2c5f,0x2c5f,0x2,0x2e53,0x2e54,0x18,0x2e55,0x2e55,0x15,0x2e56,0x2e56,0x16,
        0x2e57,0x2e57,0x15,0x2e58,0x2e58,0x16,0x2e59,0x2e59,0x15,0x2e5a,0x2e5a,0x16,
        0x2e5b,0x2e5b,0x15,0x2e5c,0x2e5c,0x16,0x2e5d,0x2e5d,0x14,0x2ffc,0x2fff,0x1c,
        0x31e4,0x31e5,0x1c,0x31ef,0x31ef,0x1c,0x9ffd,0x9fff,0x5,0xa7c0,0xa7c0,0x1,0xa7c1,0xa7c1,0x2,
        0xa7cb,0xa7cc,0x1,0xa7cd,0xa7cd,0x2,0xa7d0,0xa7d0,0x1,0xa7d1,0xa7d1,0x2,0xa7d3,0xa7d3,0x2,
        0xa7d5,0xa7d5,0x2,0xa7d6,0xa7d6,0x1,0xa7d7,0xa7d7,0x2,0xa7d8,0xa7d8,0x1,0xa7d9,0xa7d9,0x2,
        0xa7da,0xa7da,0x1,0xa7db,0xa7db,0x2,0xa7dc,0xa7dc,0x1,0xa7f2,0xa7f4,0x4,0xfbc2,0xfbc2,0x1b,
        0xfd40,0xfd4f,0x1c,0xfdcf,0xfdcf,0x1c,0xfdfe,0xfdff,0x1c,0x10570,0x1057a,0x1,
        0x1057c,0x1058a,0x1,0x1058c,0x10592,0x1,0x10594,0x10595,0x1,0x10597,0x105a1,0x2,
        0x105a3,0x105b1,0x2,0x105b3,0x105b9,0x2,0x105bb,0x105bc,0x2,0x105c0,0x105f3,0x5,
        0x10780,0x10785,0x4,0x10787,0x107b0,0x4,0x107b2,0x107ba,0x4,0x10d40,0x10d49,0x9,
        0x10d4a,0x10d4d,0x5,0x10d4e,0x10d4e,0x4,0x10d4f,0x10d4f,0x5,0x10d50,0x10d65,0x1,
        0x10d69,0x10d6d,0x6,0x10d6e,0x10d6e,0x14,0x10d6f,0x10d6f,0x4,0x10d70,0x10d85,0x2,
        0x10d8e,0x10d8f,0x19,0x10ec2,0x10ec4,0x5,0x10efc,0x10eff,0x6,0x10f70,0x10f81,0x5,
        0x10f82,0x10f85,0x6,0x10f86,0x10f89,0x18,0x11070,0x11070,0x6,0x11071,0x11072,0x5,
        0x11073,0x11074,0x6,0x11075,0x11075,0x5,0x110c2,0x110c2,0x6,0x1123f,0x11240,0x5,
        0x11241,0x11241,0x6,0x11380,0x11389,0x5,0x1138b,0x1138b,0x5,0x1138e,0x1138e,0x5,
        0x11390,0x113b5,0x5,0x113b7,0x113b7,0x5,0x113b8,0x113ba,0x8,0x113bb,0x113c0,0x6,
        0x113c2,0x113c2,0x8,0x113c5,0x113c5,0x8,0x113c7,0x113ca,0x8,0x113cc,0x113cd,0x8,
        0x113ce,0x113ce,0x6,0x113cf,0x113cf,0x8,0x113d0,0x113d0,0x6,0x113d1,0x113d1,0x5,
        0x113d2,0x113d2,0x6,0x113d3,0x113d3,0x5,0x113d4,0x113d5,0x18,0x113d7,0x113d8,0x18,
        0x113e1,0x113e2,0x6,0x116b9,0x116b9,0x18,0x116d0,0x116e3,0x9,0x1171e,0x1171e,0x8,
        0x11740,0x11746,0x5,0x11ab0,0x11abf,0x5,0x11b00,0x11b09,0x18,0x11bc0,0x11be0,0x5,
        0x11be1,0x11be1,0x18,0x11bf0,0x11bf9,0x9,0x11f00,0x11f01,0x6,0x11f02,0x11f02,0x5,
        0x11f03,0x11f03,0x8,0x11f04,0x11f10,0x5,0x11f12,0x11f33,0x5,0x11f34,0x11f35,0x8,
        0x11f36,0x11f3a,0x6,0x11f3e,0x11f3f,0x8,0x11f40,0x11f40,0x6,0x11f41,0x11f41,0x8,
        0x11f42,0x11f42,0x6,0x11f43,0x11f4f,0x18,0x11f50,0x11f59,0x9,0x11f5a,0x11f5a,0x6,
        0x12f90,0x12ff0,0x5,0x12ff1,0x12ff2,0x18,0x1342f,0x1342f,0x5,0x13439,0x1343f,0x10,
        0x13440,0x13440,0x6,0x13441,0x13446,0x5,0x13447,0x13455,0x6,0x13460,0x143fa,0x5,
        0x16100,0x1611d,0x5,0x1611e,0x16129,0x6,0x1612a,0x1612c,0x8,0x1612d,0x1612f,0x6,
        0x16130,0x16139,0x9,0x16a70,0x16abe,0x5,0x16ac0,0x16ac9,0x9,0x16d40,0x16d42,0x4,
        0x16d43,0x16d6a,0x5,0x16d6b,0x16d6c,0x4,0x16d6d,0x16d6f,0x18,0x16d70,0x16d79,0x9,
        0x18cff,0x18cff,0x5,0x1aff0,0x1aff3,0x4,0x1aff5,0x1affb,0x4,0x1affd,0x1affe,0x4,
        0x1b11f,0x1b122,0x5,0x1b132,0x1b132,0x5,0x1b155,0x1b155,0x5,0x1cc00,0x1ccef,0x1c,
        0x1ccf0,0x1ccf9,0x9,0x1cd00,0x1ceb3,0x1c,0x1cf00,0x1cf2d,0x6,0x1cf30,0x1cf46,0x6,
        0x1cf50,0x1cfc3,0x1c,0x1d1e9,0x1d1ea,0x1c,0x1d2c0,0x1d2d3,0xb,0x1df00,0x1df09,0x2,
        0x1df0a,0x1df0a,0x5,0x1df0b,0x1df1e,0x2,0x1df25,0x1df2a,0x2,0x1e030,0x1e06d,0x4,
        0x1e08f,0x1e08f,0x6,0x1e290,0x1e2ad,0x5,0x1e2ae,0x1e2ae,0x6,0x1e4d0,0x1e4ea,0x5,
        0x1e4eb,0x1e4eb,0x4,0x1e4ec,0x1e4ef,0x6,0x1e4f0,0x1e4f9,0x9,0x1e5d0,0x1e5ed,0x5,
        0x1e5ee,0x1e5ef,0x6,0x1e5f0,0x1e5f0,0x5,0x1e5f1,0x1e5fa,0x9,0x1e5ff,0x1e5ff,0x18,
        0x1e7e0,0x1e7e6,0x5,0x1e7e8,0x1e7eb,0x5,0x1e7ed,0x1e7ee,0x5,0x1e7f0,0x1e7fe,0x5,
        0x1f6dc,0x1f6df,0x1c,0x1f774,0x1f776,0x1c,0x1f77b,0x1f77f,0x1c,0x1f7d9,0x1f7d9,0x1c,
        0x1f7f0,0x1f7f0,0x1c,0x1f8b2,0x1f8bb,0x1c,0x1f8c0,0x1f8c1,0x1c,0x1f979,0x1f979,0x1c,
        0x1f9cc,0x1f9cc,0x1c,0x1fa75,0x1fa77,0x1c,0x1fa7b,0x1fa7c,0x1c,0x1fa87,0x1fa89,0x1c,
        0x1fa8f,0x1fa8f,0x1c,0x1faa9,0x1faaf,0x1c,0x1fab7,0x1fabf,0x1c,0x1fac3,0x1fac6,0x1c,
        0x1face,0x1facf,0x1c,0x1fad7,0x1fadc,0x1c,0x1fadf,0x1fae9,0x1c,0x1faf0,0x1faf8,0x1c,
        0x1fbcb,0x1fbef,0x1c,0x2a6de,0x2a6df,0x5,0x2b735,0x2b739,0x5,0x2ebf0,0x2ee5d,0x5,
        0x31350,0x323af,0x5,
    };
    private static final int[] UNICODE16_LD_ADD = {
        0x870,0x887,0x889,0x88e,0x8b5,0x8b5,0x8c8,0x8c9,0xc5d,0xc5d,0xcdd,0xcdd,0x170d,0x170d,
        0x171f,0x171f,0x1b4c,0x1b4c,0x1c89,0x1c8a,0x2c2f,0x2c2f,0x2c5f,0x2c5f,0x9ffd,0x9fff,
        0xa7c0,0xa7c1,0xa7cb,0xa7cd,0xa7d0,0xa7d1,0xa7d3,0xa7d3,0xa7d5,0xa7dc,0xa7f2,0xa7f4,
        0x10570,0x1057a,0x1057c,0x1058a,0x1058c,0x10592,0x10594,0x10595,0x10597,0x105a1,
        0x105a3,0x105b1,0x105b3,0x105b9,0x105bb,0x105bc,0x105c0,0x105f3,0x10780,0x10785,
        0x10787,0x107b0,0x107b2,0x107ba,0x10d40,0x10d65,0x10d6f,0x10d85,0x10ec2,0x10ec4,
        0x10f70,0x10f81,0x11071,0x11072,0x11075,0x11075,0x1123f,0x11240,0x11380,0x11389,
        0x1138b,0x1138b,0x1138e,0x1138e,0x11390,0x113b5,0x113b7,0x113b7,0x113d1,0x113d1,
        0x113d3,0x113d3,0x116d0,0x116e3,0x11740,0x11746,0x11ab0,0x11abf,0x11bc0,0x11be0,
        0x11bf0,0x11bf9,0x11f02,0x11f02,0x11f04,0x11f10,0x11f12,0x11f33,0x11f50,0x11f59,
        0x12f90,0x12ff0,0x1342f,0x1342f,0x13441,0x13446,0x13460,0x143fa,0x16100,0x1611d,
        0x16130,0x16139,0x16a70,0x16abe,0x16ac0,0x16ac9,0x16d40,0x16d6c,0x16d70,0x16d79,
        0x18cff,0x18cff,0x1aff0,0x1aff3,0x1aff5,0x1affb,0x1affd,0x1affe,0x1b11f,0x1b122,
        0x1b132,0x1b132,0x1b155,0x1b155,0x1ccf0,0x1ccf9,0x1df00,0x1df1e,0x1df25,0x1df2a,
        0x1e030,0x1e06d,0x1e290,0x1e2ad,0x1e4d0,0x1e4eb,0x1e4f0,0x1e4f9,0x1e5d0,0x1e5ed,
        0x1e5f0,0x1e5fa,0x1e7e0,0x1e7e6,0x1e7e8,0x1e7eb,0x1e7ed,0x1e7ee,0x1e7f0,0x1e7fe,
        0x2a6de,0x2a6df,0x2b735,0x2b739,0x2ebf0,0x2ee5d,0x31350,0x323af,
    };
    private static final int[] UNICODE16_LD_REMOVE = {
        
    };
    private static final int[] UNICODE16_LOWER = {
        0x1c89,0x1c8a,0x2c2f,0x2c5f,0xa7c0,0xa7c1,0xa7cb,0x264,0xa7cc,0xa7cd,0xa7d0,0xa7d1,
        0xa7d6,0xa7d7,0xa7d8,0xa7d9,0xa7da,0xa7db,0xa7dc,0x19b,0x10570,0x10597,0x10571,0x10598,
        0x10572,0x10599,0x10573,0x1059a,0x10574,0x1059b,0x10575,0x1059c,0x10576,0x1059d,
        0x10577,0x1059e,0x10578,0x1059f,0x10579,0x105a0,0x1057a,0x105a1,0x1057c,0x105a3,
        0x1057d,0x105a4,0x1057e,0x105a5,0x1057f,0x105a6,0x10580,0x105a7,0x10581,0x105a8,
        0x10582,0x105a9,0x10583,0x105aa,0x10584,0x105ab,0x10585,0x105ac,0x10586,0x105ad,
        0x10587,0x105ae,0x10588,0x105af,0x10589,0x105b0,0x1058a,0x105b1,0x1058c,0x105b3,
        0x1058d,0x105b4,0x1058e,0x105b5,0x1058f,0x105b6,0x10590,0x105b7,0x10591,0x105b8,
        0x10592,0x105b9,0x10594,0x105bb,0x10595,0x105bc,0x10d50,0x10d70,0x10d51,0x10d71,
        0x10d52,0x10d72,0x10d53,0x10d73,0x10d54,0x10d74,0x10d55,0x10d75,0x10d56,0x10d76,
        0x10d57,0x10d77,0x10d58,0x10d78,0x10d59,0x10d79,0x10d5a,0x10d7a,0x10d5b,0x10d7b,
        0x10d5c,0x10d7c,0x10d5d,0x10d7d,0x10d5e,0x10d7e,0x10d5f,0x10d7f,0x10d60,0x10d80,
        0x10d61,0x10d81,0x10d62,0x10d82,0x10d63,0x10d83,0x10d64,0x10d84,0x10d65,0x10d85,
    };
    private static final int[] UNICODE16_DIGIT = {
        0x10d40,0x0,0x10d41,0x1,0x10d42,0x2,0x10d43,0x3,0x10d44,0x4,0x10d45,0x5,0x10d46,0x6,
        0x10d47,0x7,0x10d48,0x8,0x10d49,0x9,0x116d0,0x0,0x116d1,0x1,0x116d2,0x2,0x116d3,0x3,
        0x116d4,0x4,0x116d5,0x5,0x116d6,0x6,0x116d7,0x7,0x116d8,0x8,0x116d9,0x9,0x116da,0x0,
        0x116db,0x1,0x116dc,0x2,0x116dd,0x3,0x116de,0x4,0x116df,0x5,0x116e0,0x6,0x116e1,0x7,
        0x116e2,0x8,0x116e3,0x9,0x11bf0,0x0,0x11bf1,0x1,0x11bf2,0x2,0x11bf3,0x3,0x11bf4,0x4,
        0x11bf5,0x5,0x11bf6,0x6,0x11bf7,0x7,0x11bf8,0x8,0x11bf9,0x9,0x11f50,0x0,0x11f51,0x1,
        0x11f52,0x2,0x11f53,0x3,0x11f54,0x4,0x11f55,0x5,0x11f56,0x6,0x11f57,0x7,0x11f58,0x8,
        0x11f59,0x9,0x16130,0x0,0x16131,0x1,0x16132,0x2,0x16133,0x3,0x16134,0x4,0x16135,0x5,
        0x16136,0x6,0x16137,0x7,0x16138,0x8,0x16139,0x9,0x16ac0,0x0,0x16ac1,0x1,0x16ac2,0x2,
        0x16ac3,0x3,0x16ac4,0x4,0x16ac5,0x5,0x16ac6,0x6,0x16ac7,0x7,0x16ac8,0x8,0x16ac9,0x9,
        0x16d70,0x0,0x16d71,0x1,0x16d72,0x2,0x16d73,0x3,0x16d74,0x4,0x16d75,0x5,0x16d76,0x6,
        0x16d77,0x7,0x16d78,0x8,0x16d79,0x9,0x1ccf0,0x0,0x1ccf1,0x1,0x1ccf2,0x2,0x1ccf3,0x3,
        0x1ccf4,0x4,0x1ccf5,0x5,0x1ccf6,0x6,0x1ccf7,0x7,0x1ccf8,0x8,0x1ccf9,0x9,0x1e4f0,0x0,
        0x1e4f1,0x1,0x1e4f2,0x2,0x1e4f3,0x3,0x1e4f4,0x4,0x1e4f5,0x5,0x1e4f6,0x6,0x1e4f7,0x7,
        0x1e4f8,0x8,0x1e4f9,0x9,0x1e5f1,0x0,0x1e5f2,0x1,0x1e5f3,0x2,0x1e5f4,0x3,0x1e5f5,0x4,
        0x1e5f6,0x5,0x1e5f7,0x6,0x1e5f8,0x7,0x1e5f9,0x8,0x1e5fa,0x9,
    };
    private static final int[][] UNICODE16_NFC = {
        {0xf73,0xf73},
        {0xf75,0xf75},
        {0xf81,0xf81},
        // Canonical decompositions too: NFC first decomposes a
        // composite that itself follows its own first element
        // (1611E + 16123), so composition through the real
        // intermediate (16121 + 1611F) reaches 16126 exactly as
        // NFC(NFD(x)) does, never stranding the pair.
        {0x105c9,0x105d2,0x307},
        {0x105e4,0x105da,0x307},
        {0x11383,0x11382,0x113c9},
        {0x11385,0x11384,0x113bb},
        {0x1138e,0x1138b,0x113c2},
        {0x11391,0x11390,0x113c9},
        {0x113c5,0x113c2,0x113c2},
        {0x113c7,0x113c2,0x113b8},
        {0x113c8,0x113c2,0x113c9},
        {0x16121,0x1611e,0x1611e},
        {0x16122,0x1611e,0x16129},
        {0x16123,0x1611e,0x1611f},
        {0x16124,0x16129,0x1611f},
        {0x16125,0x1611e,0x16120},
        {0x16126,0x1611e,0x1611e,0x1611f},
        {0x16127,0x1611e,0x16129,0x1611f},
        {0x16128,0x1611e,0x1611e,0x16120},
        {0x16d68,0x16d67,0x16d67},
        {0x16d69,0x16d63,0x16d67},
        {0x16d6a,0x16d63,0x16d67,0x16d67},
    };
    private static final int[][] UNICODE16_NFD = {
        {0x105c9,0x105d2,0x307},
        {0x105e4,0x105da,0x307},
        {0x11383,0x11382,0x113c9},
        {0x11385,0x11384,0x113bb},
        {0x1138e,0x1138b,0x113c2},
        {0x11391,0x11390,0x113c9},
        {0x113c5,0x113c2,0x113c2},
        {0x113c7,0x113c2,0x113b8},
        {0x113c8,0x113c2,0x113c9},
        {0x16121,0x1611e,0x1611e},
        {0x16122,0x1611e,0x16129},
        {0x16123,0x1611e,0x1611f},
        {0x16124,0x16129,0x1611f},
        {0x16125,0x1611e,0x16120},
        {0x16126,0x1611e,0x1611e,0x1611f},
        {0x16127,0x1611e,0x16129,0x1611f},
        {0x16128,0x1611e,0x1611e,0x16120},
        {0x16d68,0x16d67,0x16d67},
        {0x16d69,0x16d63,0x16d67},
        {0x16d6a,0x16d63,0x16d67,0x16d67},
    };
    private static final int[][] UNICODE16_NFKC = {
        {0xf73,0xf73},
        {0xf75,0xf75},
        {0xf81,0xf81},
        {0xa7f2,0x43},
        {0xa7f3,0x46},
        {0xa7f4,0x51},
        {0x105c9,0x105d2,0x307},
        {0x105e4,0x105da,0x307},
        {0x10781,0x2d0},
        {0x10782,0x2d1},
        {0x10783,0xe6},
        {0x10784,0x299},
        {0x10785,0x253},
        {0x10787,0x2a3},
        {0x10788,0xab66},
        {0x10789,0x2a5},
        {0x1078a,0x2a4},
        {0x1078b,0x256},
        {0x1078c,0x257},
        {0x1078d,0x1d91},
        {0x1078e,0x258},
        {0x1078f,0x25e},
        {0x10790,0x2a9},
        {0x10791,0x264},
        {0x10792,0x262},
        {0x10793,0x260},
        {0x10794,0x29b},
        {0x10795,0x127},
        {0x10796,0x29c},
        {0x10797,0x267},
        {0x10798,0x284},
        {0x10799,0x2aa},
        {0x1079a,0x2ab},
        {0x1079b,0x26c},
        {0x1079c,0x1df04},
        {0x1079d,0xa78e},
        {0x1079e,0x26e},
        {0x1079f,0x1df05},
        {0x107a0,0x28e},
        {0x107a1,0x1df06},
        {0x107a2,0xf8},
        {0x107a3,0x276},
        {0x107a4,0x277},
        {0x107a5,0x71},
        {0x107a6,0x27a},
        {0x107a7,0x1df08},
        {0x107a8,0x27d},
        {0x107a9,0x27e},
        {0x107aa,0x280},
        {0x107ab,0x2a8},
        {0x107ac,0x2a6},
        {0x107ad,0xab67},
        {0x107ae,0x2a7},
        {0x107af,0x288},
        {0x107b0,0x2c71},
        {0x107b2,0x28f},
        {0x107b3,0x2a1},
        {0x107b4,0x2a2},
        {0x107b5,0x298},
        {0x107b6,0x1c0},
        {0x107b7,0x1c1},
        {0x107b8,0x1c2},
        {0x107b9,0x1df0a},
        {0x107ba,0x1df1e},
        {0x11383,0x11382,0x113c9},
        {0x11385,0x11384,0x113bb},
        {0x1138e,0x1138b,0x113c2},
        {0x11391,0x11390,0x113c9},
        {0x113c5,0x113c2,0x113c2},
        {0x113c7,0x113c2,0x113b8},
        {0x113c8,0x113c2,0x113c9},
        {0x16121,0x1611e,0x1611e},
        {0x16122,0x1611e,0x16129},
        {0x16123,0x1611e,0x1611f},
        {0x16124,0x16129,0x1611f},
        {0x16125,0x1611e,0x16120},
        {0x16126,0x1611e,0x1611e,0x1611f},
        {0x16127,0x1611e,0x16129,0x1611f},
        {0x16128,0x1611e,0x1611e,0x16120},
        {0x16d68,0x16d67,0x16d67},
        {0x16d69,0x16d63,0x16d67},
        {0x16d6a,0x16d63,0x16d67,0x16d67},
        {0x1ccd6,0x41},
        {0x1ccd7,0x42},
        {0x1ccd8,0x43},
        {0x1ccd9,0x44},
        {0x1ccda,0x45},
        {0x1ccdb,0x46},
        {0x1ccdc,0x47},
        {0x1ccdd,0x48},
        {0x1ccde,0x49},
        {0x1ccdf,0x4a},
        {0x1cce0,0x4b},
        {0x1cce1,0x4c},
        {0x1cce2,0x4d},
        {0x1cce3,0x4e},
        {0x1cce4,0x4f},
        {0x1cce5,0x50},
        {0x1cce6,0x51},
        {0x1cce7,0x52},
        {0x1cce8,0x53},
        {0x1cce9,0x54},
        {0x1ccea,0x55},
        {0x1cceb,0x56},
        {0x1ccec,0x57},
        {0x1cced,0x58},
        {0x1ccee,0x59},
        {0x1ccef,0x5a},
        {0x1ccf0,0x30},
        {0x1ccf1,0x31},
        {0x1ccf2,0x32},
        {0x1ccf3,0x33},
        {0x1ccf4,0x34},
        {0x1ccf5,0x35},
        {0x1ccf6,0x36},
        {0x1ccf7,0x37},
        {0x1ccf8,0x38},
        {0x1ccf9,0x39},
        {0x1e030,0x430},
        {0x1e031,0x431},
        {0x1e032,0x432},
        {0x1e033,0x433},
        {0x1e034,0x434},
        {0x1e035,0x435},
        {0x1e036,0x436},
        {0x1e037,0x437},
        {0x1e038,0x438},
        {0x1e039,0x43a},
        {0x1e03a,0x43b},
        {0x1e03b,0x43c},
        {0x1e03c,0x43e},
        {0x1e03d,0x43f},
        {0x1e03e,0x440},
        {0x1e03f,0x441},
        {0x1e040,0x442},
        {0x1e041,0x443},
        {0x1e042,0x444},
        {0x1e043,0x445},
        {0x1e044,0x446},
        {0x1e045,0x447},
        {0x1e046,0x448},
        {0x1e047,0x44b},
        {0x1e048,0x44d},
        {0x1e049,0x44e},
        {0x1e04a,0xa689},
        {0x1e04b,0x4d9},
        {0x1e04c,0x456},
        {0x1e04d,0x458},
        {0x1e04e,0x4e9},
        {0x1e04f,0x4af},
        {0x1e050,0x4cf},
        {0x1e051,0x430},
        {0x1e052,0x431},
        {0x1e053,0x432},
        {0x1e054,0x433},
        {0x1e055,0x434},
        {0x1e056,0x435},
        {0x1e057,0x436},
        {0x1e058,0x437},
        {0x1e059,0x438},
        {0x1e05a,0x43a},
        {0x1e05b,0x43b},
        {0x1e05c,0x43e},
        {0x1e05d,0x43f},
        {0x1e05e,0x441},
        {0x1e05f,0x443},
        {0x1e060,0x444},
        {0x1e061,0x445},
        {0x1e062,0x446},
        {0x1e063,0x447},
        {0x1e064,0x448},
        {0x1e065,0x44a},
        {0x1e066,0x44b},
        {0x1e067,0x491},
        {0x1e068,0x456},
        {0x1e069,0x455},
        {0x1e06a,0x45f},
        {0x1e06b,0x4ab},
        {0x1e06c,0xa651},
        {0x1e06d,0x4b1},
    };
    private static final int[][] UNICODE16_NFKD = {
        {0xa7f2,0x43},
        {0xa7f3,0x46},
        {0xa7f4,0x51},
        {0x105c9,0x105d2,0x307},
        {0x105e4,0x105da,0x307},
        {0x10781,0x2d0},
        {0x10782,0x2d1},
        {0x10783,0xe6},
        {0x10784,0x299},
        {0x10785,0x253},
        {0x10787,0x2a3},
        {0x10788,0xab66},
        {0x10789,0x2a5},
        {0x1078a,0x2a4},
        {0x1078b,0x256},
        {0x1078c,0x257},
        {0x1078d,0x1d91},
        {0x1078e,0x258},
        {0x1078f,0x25e},
        {0x10790,0x2a9},
        {0x10791,0x264},
        {0x10792,0x262},
        {0x10793,0x260},
        {0x10794,0x29b},
        {0x10795,0x127},
        {0x10796,0x29c},
        {0x10797,0x267},
        {0x10798,0x284},
        {0x10799,0x2aa},
        {0x1079a,0x2ab},
        {0x1079b,0x26c},
        {0x1079c,0x1df04},
        {0x1079d,0xa78e},
        {0x1079e,0x26e},
        {0x1079f,0x1df05},
        {0x107a0,0x28e},
        {0x107a1,0x1df06},
        {0x107a2,0xf8},
        {0x107a3,0x276},
        {0x107a4,0x277},
        {0x107a5,0x71},
        {0x107a6,0x27a},
        {0x107a7,0x1df08},
        {0x107a8,0x27d},
        {0x107a9,0x27e},
        {0x107aa,0x280},
        {0x107ab,0x2a8},
        {0x107ac,0x2a6},
        {0x107ad,0xab67},
        {0x107ae,0x2a7},
        {0x107af,0x288},
        {0x107b0,0x2c71},
        {0x107b2,0x28f},
        {0x107b3,0x2a1},
        {0x107b4,0x2a2},
        {0x107b5,0x298},
        {0x107b6,0x1c0},
        {0x107b7,0x1c1},
        {0x107b8,0x1c2},
        {0x107b9,0x1df0a},
        {0x107ba,0x1df1e},
        {0x11383,0x11382,0x113c9},
        {0x11385,0x11384,0x113bb},
        {0x1138e,0x1138b,0x113c2},
        {0x11391,0x11390,0x113c9},
        {0x113c5,0x113c2,0x113c2},
        {0x113c7,0x113c2,0x113b8},
        {0x113c8,0x113c2,0x113c9},
        {0x16121,0x1611e,0x1611e},
        {0x16122,0x1611e,0x16129},
        {0x16123,0x1611e,0x1611f},
        {0x16124,0x16129,0x1611f},
        {0x16125,0x1611e,0x16120},
        {0x16126,0x1611e,0x1611e,0x1611f},
        {0x16127,0x1611e,0x16129,0x1611f},
        {0x16128,0x1611e,0x1611e,0x16120},
        {0x16d68,0x16d67,0x16d67},
        {0x16d69,0x16d63,0x16d67},
        {0x16d6a,0x16d63,0x16d67,0x16d67},
        {0x1ccd6,0x41},
        {0x1ccd7,0x42},
        {0x1ccd8,0x43},
        {0x1ccd9,0x44},
        {0x1ccda,0x45},
        {0x1ccdb,0x46},
        {0x1ccdc,0x47},
        {0x1ccdd,0x48},
        {0x1ccde,0x49},
        {0x1ccdf,0x4a},
        {0x1cce0,0x4b},
        {0x1cce1,0x4c},
        {0x1cce2,0x4d},
        {0x1cce3,0x4e},
        {0x1cce4,0x4f},
        {0x1cce5,0x50},
        {0x1cce6,0x51},
        {0x1cce7,0x52},
        {0x1cce8,0x53},
        {0x1cce9,0x54},
        {0x1ccea,0x55},
        {0x1cceb,0x56},
        {0x1ccec,0x57},
        {0x1cced,0x58},
        {0x1ccee,0x59},
        {0x1ccef,0x5a},
        {0x1ccf0,0x30},
        {0x1ccf1,0x31},
        {0x1ccf2,0x32},
        {0x1ccf3,0x33},
        {0x1ccf4,0x34},
        {0x1ccf5,0x35},
        {0x1ccf6,0x36},
        {0x1ccf7,0x37},
        {0x1ccf8,0x38},
        {0x1ccf9,0x39},
        {0x1e030,0x430},
        {0x1e031,0x431},
        {0x1e032,0x432},
        {0x1e033,0x433},
        {0x1e034,0x434},
        {0x1e035,0x435},
        {0x1e036,0x436},
        {0x1e037,0x437},
        {0x1e038,0x438},
        {0x1e039,0x43a},
        {0x1e03a,0x43b},
        {0x1e03b,0x43c},
        {0x1e03c,0x43e},
        {0x1e03d,0x43f},
        {0x1e03e,0x440},
        {0x1e03f,0x441},
        {0x1e040,0x442},
        {0x1e041,0x443},
        {0x1e042,0x444},
        {0x1e043,0x445},
        {0x1e044,0x446},
        {0x1e045,0x447},
        {0x1e046,0x448},
        {0x1e047,0x44b},
        {0x1e048,0x44d},
        {0x1e049,0x44e},
        {0x1e04a,0xa689},
        {0x1e04b,0x4d9},
        {0x1e04c,0x456},
        {0x1e04d,0x458},
        {0x1e04e,0x4e9},
        {0x1e04f,0x4af},
        {0x1e050,0x4cf},
        {0x1e051,0x430},
        {0x1e052,0x431},
        {0x1e053,0x432},
        {0x1e054,0x433},
        {0x1e055,0x434},
        {0x1e056,0x435},
        {0x1e057,0x436},
        {0x1e058,0x437},
        {0x1e059,0x438},
        {0x1e05a,0x43a},
        {0x1e05b,0x43b},
        {0x1e05c,0x43e},
        {0x1e05d,0x43f},
        {0x1e05e,0x441},
        {0x1e05f,0x443},
        {0x1e060,0x444},
        {0x1e061,0x445},
        {0x1e062,0x446},
        {0x1e063,0x447},
        {0x1e064,0x448},
        {0x1e065,0x44a},
        {0x1e066,0x44b},
        {0x1e067,0x491},
        {0x1e068,0x456},
        {0x1e069,0x455},
        {0x1e06a,0x45f},
        {0x1e06b,0x4ab},
        {0x1e06c,0xa651},
        {0x1e06d,0x4b1},
    };
    private static final int[][] UNICODE16_COMPOSE_C = {
        {0x105d2,0x307,0x105c9},
        {0x105da,0x307,0x105e4},
        {0x11382,0x113c9,0x11383},
        {0x11384,0x113bb,0x11385},
        {0x1138b,0x113c2,0x1138e},
        {0x11390,0x113c9,0x11391},
        {0x113c2,0x113c2,0x113c5},
        {0x113c2,0x113b8,0x113c7},
        {0x113c2,0x113c9,0x113c8},
        {0x1611e,0x1611e,0x16121},
        {0x1611e,0x16129,0x16122},
        {0x1611e,0x1611f,0x16123},
        {0x16129,0x1611f,0x16124},
        {0x1611e,0x16120,0x16125},
        {0x1611e,0x1611e,0x1611f,0x16126},
        {0x1611e,0x16129,0x1611f,0x16127},
        {0x1611e,0x1611e,0x16120,0x16128},
        {0x16d67,0x16d67,0x16d68},
        {0x16d63,0x16d67,0x16d69},
        {0x16d63,0x16d67,0x16d67,0x16d6a},
    };
    private static final int[][] UNICODE16_COMPOSE_KC = {
        {0x105d2,0x307,0x105c9},
        {0x105da,0x307,0x105e4},
        {0x11382,0x113c9,0x11383},
        {0x11384,0x113bb,0x11385},
        {0x1138b,0x113c2,0x1138e},
        {0x11390,0x113c9,0x11391},
        {0x113c2,0x113c2,0x113c5},
        {0x113c2,0x113b8,0x113c7},
        {0x113c2,0x113c9,0x113c8},
        {0x1611e,0x1611e,0x16121},
        {0x1611e,0x16129,0x16122},
        {0x1611e,0x1611f,0x16123},
        {0x16129,0x1611f,0x16124},
        {0x1611e,0x16120,0x16125},
        {0x1611e,0x1611e,0x1611f,0x16126},
        {0x1611e,0x16129,0x1611f,0x16127},
        {0x1611e,0x1611e,0x16120,0x16128},
        {0x16d67,0x16d67,0x16d68},
        {0x16d63,0x16d67,0x16d69},
        {0x16d63,0x16d67,0x16d67,0x16d6a},
    };

    /** Unicode 16 general category (Character type constant) for
     *  code points this runtime's data predates; the runtime's
     *  own answer everywhere else. */
    static int unicode16Type(int cp) {
        int lo = 0, hi = UNICODE16_TYPE_RANGES.length / 3 - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            int start = UNICODE16_TYPE_RANGES[mid * 3];
            int end = UNICODE16_TYPE_RANGES[mid * 3 + 1];
            if (cp < start) hi = mid - 1;
            else if (cp > end) lo = mid + 1;
            else return UNICODE16_TYPE_RANGES[mid * 3 + 2];
        }
        return Character.getType(cp);
    }
    private static boolean inRanges(int[] ranges, int cp) {
        int lo = 0, hi = ranges.length / 2 - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            if (cp < ranges[mid * 2]) hi = mid - 1;
            else if (cp > ranges[mid * 2 + 1]) lo = mid + 1;
            else return true;
        }
        return false;
    }
    private static int pairLookup(int[] pairs, int cp, int fallback) {
        int lo = 0, hi = pairs.length / 2 - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            if (cp < pairs[mid * 2]) hi = mid - 1;
            else if (cp > pairs[mid * 2]) lo = mid + 1;
            else return pairs[mid * 2 + 1];
        }
        return fallback;
    }
    /** Simple lowercase with the Unicode 16 mappings this
     *  runtime predates (Vithkuqi capitals and kin). */
    /** Lone surrogates become U+FFFD, as on Windows; valid
     *  pairs stand. Applied by lower/normalise/site-key so a
     *  lone half never survives into an identity. */
    static String replaceLoneSurrogates(String text) {
        if (text == null) return null;
        StringBuilder b = null;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < text.length()
                        && Character.isLowSurrogate(text.charAt(i + 1))) {
                    if (b != null) {
                        b.append(c).append(text.charAt(i + 1));
                    }
                    i++;
                } else {
                    if (b == null) {
                        b = new StringBuilder(text.length());
                        b.append(text, 0, i);
                    }
                    b.append('\ufffd');
                }
            } else if (Character.isLowSurrogate(c)) {
                if (b == null) {
                    b = new StringBuilder(text.length());
                    b.append(text, 0, i);
                }
                b.append('\ufffd');
            } else if (b != null) b.append(c);
        }
        return b == null ? text : b.toString();
    }
    static String lowerUnified(String text) {
        if (text == null) return null;
        text = replaceLoneSurrogates(text);
        // Final sigma is judged by the unified rule below, not
        // by the runtime (which misses an astral cased letter
        // before the sigma: Sigma + U+10400 + Sigma ends in
        // final sigma). Capital sigma therefore lowers to the
        // medial form first and the rule rewrites it.
        String low = text.replace('\u03a3', '\u03c3')
                .toLowerCase(Locale.ROOT);
        StringBuilder b = null;
        for (int i = 0; i < low.length();) {
            int cp = low.codePointAt(i);
            int w = Character.charCount(cp);
            int mapped = pairLookup(UNICODE16_LOWER, cp, cp);
            if (mapped != cp) {
                if (b == null) {
                    b = new StringBuilder(low.length());
                    b.append(low, 0, i);
                }
                b.appendCodePoint(mapped);
            } else if (b != null) b.append(low, i, i + w);
            i += w;
        }
        String out = b == null ? low : b.toString();
        if (out.indexOf('\u03c3') < 0) return out;
        // Contextual final sigma, unified: preceded by a cased
        // letter (ignoring case-ignorable marks/format) and not
        // followed by one. Cased is Lu/Ll/Lt by the unified
        // category table, astral letters included.
        java.util.List<Integer> cps =
                new ArrayList<Integer>(out.length());
        for (int i = 0; i < out.length();) {
            int cp = out.codePointAt(i);
            cps.add(cp);
            i += Character.charCount(cp);
        }
        boolean changed = false;
        for (int i = 0; i < cps.size(); i++) {
            if (cps.get(i) != 0x3c3) continue;
            boolean before = false, after = false;
            for (int j = i - 1; j >= 0; j--) {
                int cp = cps.get(j);
                if (isCaseIgnorableCp(cp)) continue;
                before = isCasedCp(cp);
                break;
            }
            for (int j = i + 1; j < cps.size(); j++) {
                int cp = cps.get(j);
                if (isCaseIgnorableCp(cp)) continue;
                after = isCasedCp(cp);
                break;
            }
            if (before && !after) {
                cps.set(i, 0x3c2);
                changed = true;
            }
        }
        if (!changed) return out;
        StringBuilder sb = new StringBuilder(out.length());
        for (int cp : cps) sb.appendCodePoint(cp);
        return sb.toString();
    }
    private static boolean isCasedCp(int cp) {
        int type = unicode16Type(cp);
        return type == Character.UPPERCASE_LETTER
                || type == Character.LOWERCASE_LETTER
                || type == Character.TITLECASE_LETTER;
    }
    private static boolean isCaseIgnorableCp(int cp) {
        int type = unicode16Type(cp);
        return type == Character.NON_SPACING_MARK
                || type == Character.ENCLOSING_MARK
                || type == Character.FORMAT
                || cp == 0x27 || cp == 0x2019 || cp == 0x2bc;
    }
    static int digitUnified(int cp) {
        int table = pairLookup(UNICODE16_DIGIT, cp, -1);
        if (table >= 0) return table;
        if (unicode16Type(cp)
                != Character.DECIMAL_DIGIT_NUMBER) return -1;
        return Character.digit(cp, 10);
    }
    static boolean isNoncharacterCp(int cp) {
        return (cp & 0xfffe) == 0xfffe
                || (cp >= 0xfdd0 && cp <= 0xfdef);
    }
    static boolean isPrivateUseCp(int cp) {
        return (cp >= 0xe000 && cp <= 0xf8ff)
                || (cp >= 0xf0000 && cp <= 0xffffd)
                || (cp >= 0x100000 && cp <= 0x10fffd);
    }
    /** Name/goal controls unified on both platforms: private-use,
     *  the whole tag plane, and the Mongolian free variation
     *  selectors U+180B..U+180D and U+180F never carry a name's
     *  or a goal's identity. */
    static boolean isNameControlCp(int cp) {
        return isPrivateUseCp(cp)
                || (cp >= 0xe0000 && cp <= 0xe0fff)
                || (cp >= 0x180b && cp <= 0x180d) || cp == 0x180f;
    }
    static String stripNameControls(String text) {
        if (text == null) return null;
        StringBuilder b = null;
        for (int i = 0; i < text.length();) {
            int cp = text.codePointAt(i);
            int w = Character.charCount(cp);
            // Private-use and noncharacter characters separate
            // with a space in an exported name or goal, never
            // delete into glue; the tag plane and Mongolian
            // variation selectors still delete.
            boolean separate = isPrivateUseCp(cp)
                    || isNoncharacterCp(cp);
            if (separate || isNameControlCp(cp)) {
                if (b == null) {
                    b = new StringBuilder(text.length());
                    b.append(text, 0, i);
                }
                if (separate) b.append(' ');
            } else if (b != null) b.append(text, i, i + w);
            i += w;
        }
        return b == null ? text : b.toString();
    }
    /** Normalisation matching Unicode 16: code points whose
     *  mapping this runtime predates are substituted with their
     *  Unicode 16 form first, the runtime normalises the rest,
     *  and decomposed spellings of new primary composites are
     *  composed back for NFC/NFKC. Canonical reordering of a
     *  new combining mark against older marks follows the
     *  runtime's combining classes (the one residual). */
    static String normalizeUnified(String text,
                                   java.text.Normalizer.Form form) {
        if (text == null) return null;
        text = replaceLoneSurrogates(text);
        int[][] table = form == java.text.Normalizer.Form.NFC
                ? UNICODE16_NFC
                : form == java.text.Normalizer.Form.NFD
                ? UNICODE16_NFD
                : form == java.text.Normalizer.Form.NFKC
                ? UNICODE16_NFKC : UNICODE16_NFKD;
        StringBuilder b = null;
        for (int i = 0; i < text.length();) {
            int cp = text.codePointAt(i);
            int w = Character.charCount(cp);
            int[] mapped = null;
            int lo = 0, hi = table.length - 1;
            while (lo <= hi) {
                int mid = (lo + hi) >>> 1;
                if (cp < table[mid][0]) hi = mid - 1;
                else if (cp > table[mid][0]) lo = mid + 1;
                else { mapped = table[mid]; break; }
            }
            if (mapped != null) {
                if (b == null) {
                    b = new StringBuilder(text.length() + 8);
                    b.append(text, 0, i);
                }
                for (int k = 1; k < mapped.length; k++) {
                    b.appendCodePoint(mapped[k]);
                }
            } else if (b != null) b.append(text, i, i + w);
            i += w;
        }
        String out = java.text.Normalizer.normalize(
                b == null ? text : b.toString(), form);
        if (form == java.text.Normalizer.Form.NFC
                || form == java.text.Normalizer.Form.NFKC) {
            out = composeUnicode16(out, form
                    == java.text.Normalizer.Form.NFC
                    ? UNICODE16_COMPOSE_C : UNICODE16_COMPOSE_KC);
        }
        return out;
    }
    // Code points with 0 < ccc < 230 (UCD): the only intervening
    // marks that do not block composition with U+0307 (ccc 230).
    private static final int[] CCC_MID_RANGES = {
        0x316,0x319,0x31b,0x33c,0x347,0x349,0x34d,0x34e,0x353,0x356,
        0x359,0x35a,0x591,0x591,0x596,0x596,0x59a,0x59b,0x5a2,0x5a7,
        0x5aa,0x5aa,0x5ad,0x5ae,0x5b0,0x5bd,0x5bf,0x5bf,0x5c1,0x5c2,
        0x5c5,0x5c5,0x5c7,0x5c7,0x618,0x61a,0x64b,0x652,0x655,0x656,
        0x65c,0x65c,0x65f,0x65f,0x670,0x670,0x6e3,0x6e3,0x6ea,0x6ea,
        0x6ed,0x6ed,0x711,0x711,0x731,0x731,0x734,0x734,0x737,0x739,
        0x73b,0x73c,0x73e,0x73e,0x742,0x742,0x744,0x744,0x746,0x746,
        0x748,0x748,0x7f2,0x7f2,0x7fd,0x7fd,0x859,0x85b,0x899,0x89b,
        0x8cf,0x8d3,0x8e3,0x8e3,0x8e6,0x8e6,0x8e9,0x8e9,0x8ed,0x8f2,
        0x8f6,0x8f6,0x8f9,0x8fa,0x93c,0x93c,0x94d,0x94d,0x952,0x952,
        0x9bc,0x9bc,0x9cd,0x9cd,0xa3c,0xa3c,0xa4d,0xa4d,0xabc,0xabc,
        0xacd,0xacd,0xb3c,0xb3c,0xb4d,0xb4d,0xbcd,0xbcd,0xc3c,0xc3c,
        0xc4d,0xc4d,0xc55,0xc56,0xcbc,0xcbc,0xccd,0xccd,0xd3b,0xd3c,
        0xd4d,0xd4d,0xdca,0xdca,0xe38,0xe3a,0xe48,0xe4b,0xeb8,0xeba,
        0xec8,0xecb,0xf18,0xf19,0xf35,0xf35,0xf37,0xf37,0xf39,0xf39,
        0xf71,0xf72,0xf74,0xf74,0xf7a,0xf7d,0xf80,0xf80,0xf84,0xf84,
        0xfc6,0xfc6,0x1037,0x1037,0x1039,0x103a,0x108d,0x108d,0x1714,0x1715,
        0x1734,0x1734,0x17d2,0x17d2,0x18a9,0x18a9,0x1939,0x1939,
        0x193b,0x193b,0x1a18,0x1a18,0x1a60,0x1a60,0x1a7f,0x1a7f,
        0x1ab5,0x1aba,0x1abd,0x1abd,0x1abf,0x1ac0,0x1ac3,0x1ac4,
        0x1aca,0x1aca,0x1b34,0x1b34,0x1b44,0x1b44,0x1b6c,0x1b6c,
        0x1baa,0x1bab,0x1be6,0x1be6,0x1bf2,0x1bf3,0x1c37,0x1c37,
        0x1cd4,0x1cd9,0x1cdc,0x1cdf,0x1ce2,0x1ce8,0x1ced,0x1ced,
        0x1dc2,0x1dc2,0x1dca,0x1dca,0x1dce,0x1dd0,0x1df7,0x1dfa,
        0x1dfd,0x1dfd,0x1dff,0x1dff,0x20d2,0x20d3,0x20d8,0x20da,
        0x20e5,0x20e6,0x20e8,0x20e8,0x20ea,0x20ef,0x2d7f,0x2d7f,
        0x302a,0x302b,0x302d,0x302f,0x3099,0x309a,0xa806,0xa806,
        0xa82c,0xa82c,0xa8c4,0xa8c4,0xa92b,0xa92d,0xa953,0xa953,
        0xa9b3,0xa9b3,0xa9c0,0xa9c0,0xaab4,0xaab4,0xaaf6,0xaaf6,
        0xabed,0xabed,0xfb1e,0xfb1e,0xfe27,0xfe2d,0x101fd,0x101fd,
        0x102e0,0x102e0,0x10a0d,0x10a0d,0x10a39,0x10a3a,0x10a3f,0x10a3f,
        0x10ae6,0x10ae6,0x10efd,0x10eff,0x10f46,0x10f47,0x10f4b,0x10f4b,
        0x10f4d,0x10f50,0x10f83,0x10f83,0x10f85,0x10f85,0x11046,0x11046,
        0x11070,0x11070,0x1107f,0x1107f,0x110b9,0x110ba,0x11133,0x11134,
        0x11173,0x11173,0x111c0,0x111c0,0x111ca,0x111ca,0x11235,0x11236,
        0x112e9,0x112ea,0x1133b,0x1133c,0x1134d,0x1134d,0x11442,0x11442,
        0x11446,0x11446,0x114c2,0x114c3,0x115bf,0x115c0,0x1163f,0x1163f,
        0x116b6,0x116b7,0x1172b,0x1172b,0x11839,0x1183a,0x1193d,0x1193e,
        0x11943,0x11943,0x119e0,0x119e0,0x11a34,0x11a34,0x11a47,0x11a47,
        0x11a99,0x11a99,0x11c3f,0x11c3f,0x11d42,0x11d42,0x11d44,0x11d45,
        0x11d97,0x11d97,0x11f41,0x11f42,0x16af0,0x16af4,0x16ff0,0x16ff1,
        0x1bc9e,0x1bc9e,0x1d165,0x1d169,0x1d16d,0x1d172,0x1d17b,0x1d182,
        0x1d18a,0x1d18b,0x1e4ee,0x1e4ee,0x1e8d0,0x1e8d6,0x1e94a,0x1e94a,
    };
    /** Combining class bucket for composition blocking: 0 for a
     *  starter, 1 for 0 < ccc < 230, 230 for ccc >= 230. The new
     *  Unicode 16 marks that compose here are all ccc 0; an
     *  unlisted non-spacing/enclosing mark buckets as blocking. */
    private static int cccBucket(int cp) {
        // These Mn candidates carry ccc 0: they are starters,
        // so they never compose over an intervening mark and
        // they block composition across themselves.
        if (cp == 0x113bb || cp == 0x1611f || cp == 0x16120) {
            return 0;
        }
        if (inRanges(CCC_MID_RANGES, cp)) return 1;
        int type = unicode16Type(cp);
        return type == Character.NON_SPACING_MARK
                || type == Character.ENCLOSING_MARK ? 230 : 0;
    }
    /** Canonical composition for the Unicode 16 primary
     *  composites this runtime predates, over runtime-normalised
     *  text: pair composition (the three-code-point decompositions
     *  compose through their real intermediate pair, e.g.
     *  16121+1611F -> 16126), with the blocking rule -- an
     *  intervening mark blocks unless its ccc is below the
     *  candidate's (105D2 + U+0327 + U+0307 -> 105C9 + U+0327). */
    private static String composeUnicode16(String text,
                                           int[][] compose) {
        java.util.Map<Long, Integer> pairs =
                new HashMap<Long, Integer>();
        // First elements are starters (ccc 0) even where the
        // category is Mn (e.g. U+1611E): without this, only a
        // leading triple composes and later ones stay decomposed.
        java.util.Set<Integer> starters =
                new java.util.HashSet<Integer>();
        for (int[] entry : compose) {
            starters.add(entry[0]);
            if (entry.length == 3) {
                pairs.put(((long) entry[0] << 32) | entry[1],
                        entry[2]);
            }
        }
        starters.add(0x16121); starters.add(0x16122);
        starters.add(0x16d69);
        // Intermediate pairs of the three-part decompositions.
        pairs.put(((long) 0x16121 << 32) | 0x1611f, 0x16126);
        pairs.put(((long) 0x16122 << 32) | 0x1611f, 0x16127);
        pairs.put(((long) 0x16121 << 32) | 0x16120, 0x16128);
        pairs.put(((long) 0x16d69 << 32) | 0x16d67, 0x16d6a);
        java.util.List<Integer> out =
                new ArrayList<Integer>(text.length());
        int starterPos = -1;
        int lastCcc = 0;
        boolean changed = false;
        for (int i = 0; i < text.length();) {
            int cp = text.codePointAt(i);
            i += Character.charCount(cp);
            int ccc = starters.contains(cp) ? 0 : cccBucket(cp);
            Integer composite = null;
            if (starterPos >= 0) {
                composite = pairs.get(
                        ((long) out.get(starterPos) << 32) | cp);
            }
            boolean adjacent = starterPos >= 0
                    && out.size() == starterPos + 1;
            if (composite != null && (adjacent
                    || (ccc == 230 && lastCcc == 1))) {
                out.set(starterPos, composite);
                changed = true;
                continue;
            }
            out.add(cp);
            if (ccc == 0) {
                starterPos = out.size() - 1;
                lastCcc = 0;
            } else {
                if (starterPos < 0) starterPos = out.size() - 1;
                lastCcc = ccc;
            }
        }
        if (!changed) return text;
        StringBuilder b = new StringBuilder(text.length());
        for (int cp : out) b.appendCodePoint(cp);
        return b.toString();
    }
    /** Full unified bidi/format mark set: overrides, isolates,
     *  embeddings, marks, zero-width and word-joiner family, soft
     *  hyphen, Mongolian vowel separator, BOM and noncharacters. */
    static boolean isFormatMark(char c) { return isFormatMark((int) c); }
    static boolean isFormatMark(int cp) {
        // The whole Unicode FORMAT (Cf) category, as on Windows,
        // plus the explicit list below for marks that are not Cf
        // (unassigned format controls, noncharacters, fillers).
        if (unicode16Type(cp) == Character.FORMAT) return true;
        if ((cp >= 0x180b && cp <= 0x180d) || cp == 0x180f) return true;
        return cp == 0x00ad || cp == 0x034f || cp == 0x061c
                || (cp >= 0x0600 && cp <= 0x0605)
                || cp == 0x06dd || cp == 0x070f
                || cp == 0x0890 || cp == 0x0891 || cp == 0x08e2
                || cp == 0x115f || cp == 0x1160 || cp == 0x17b4
                || cp == 0x17b5 || cp == 0x180e || cp == 0x2800
                || cp == 0x3164 || cp == 0xffa0
                || (cp >= 0xfff9 && cp <= 0xfffb)
                || (cp >= 0x200b && cp <= 0x200f)
                || (cp >= 0x202a && cp <= 0x202e)
                || (cp >= 0x2060 && cp <= 0x206f)
                || (cp >= 0xfe00 && cp <= 0xfe0f)
                || cp == 0xfeff || cp == 0xfffe || cp == 0xffff
                || cp == 0xe0001
                || (cp >= 0xe0020 && cp <= 0xe007f)
                || (cp >= 0xe0100 && cp <= 0xe01ef)
                || (cp >= 0x1d173 && cp <= 0x1d17a)
                || cp == 0x110bd || cp == 0x110cd
                || (cp >= 0x13430 && cp <= 0x1343f)
                || (cp >= 0x1bca0 && cp <= 0x1bca3)
                || (cp >= 0xfdd0 && cp <= 0xfdef)
                                || cp == 0xe0000
                || (cp >= 0xe0002 && cp <= 0xe001f)
                || (cp >= 0xe0080 && cp <= 0xe00ff)
                || (cp >= 0xe01f0 && cp <= 0xe0fff)
                || (cp > 0xffff && (cp & 0xfffe) == 0xfffe);
    }
    static String stripBidiControls(String text) {
        if (text == null) return "";
        StringBuilder b = new StringBuilder(text.length());
        for (int i = 0; i < text.length();) {
            int cp = text.codePointAt(i);
            int w = Character.charCount(cp);
            // A noncharacter separates, never joins: a<FDD0>b
            // cleans to "a b", not "ab".
            if (isNoncharacterCp(cp) || isPrivateUseCp(cp)) {
                b.append(' '); i += w; continue;
            }
            if (isFormatMark(cp)) { i += w; continue; }
            // A lone surrogate cleans to U+FFFD, never deleted.
            if (cp >= 0xd800 && cp <= 0xdfff) { b.append('\ufffd'); i += w; continue; }
            if (cp == '\r') {
                b.append(' '); i += w;
                if (i < text.length() && text.charAt(i) == '\n') i++;
                continue;
            }
            if (cp == '\n' || cp == '\t' || cp < 0x20
                    || (cp >= 0x7f && cp <= 0x9f)
                    || cp == 0x2028 || cp == 0x2029) b.append(' ');
            else b.appendCodePoint(cp);
            i += w;
        }
        return b.toString();
    }
    /** Exact Unicode 16 letter-or-digit: L* or Nd by the
     *  unified category table, never a block-range guess (a
     *  name of U+105F4, U+11B00 or U+1611E alone is not a
     *  visible name). */
    static boolean isLetterOrDigitCp(int cp) {
        int type = unicode16Type(cp);
        return type == Character.UPPERCASE_LETTER
                || type == Character.LOWERCASE_LETTER
                || type == Character.TITLECASE_LETTER
                || type == Character.MODIFIER_LETTER
                || type == Character.OTHER_LETTER
                || type == Character.DECIMAL_DIGIT_NUMBER;
    }
    static boolean hasLetterOrDigit(String text) {
        if (text == null) return false;
        for (int i = 0; i < text.length(); ) {
            int cp = text.codePointAt(i);
            if (!isFormatMark(cp) && isLetterOrDigitCp(cp)) return true;
            i += Character.charCount(cp);
        }
        return false;
    }
    /** GUID-shaped ids print lower-case whatever case they were
     *  referenced in; other ids keep their case exactly. */
    static String normalizeGuidId(String id) {
        if (id == null) return null;
        id = trimText(id);
        // The 32-hex N form is the same GUID as its dashed D
        // form: both print as lowercase D, so a duplicate across
        // the two spellings is one duplicate id.
        if (id != null && id.length() == 32 && isHex32(id)) {
            String low = id.toLowerCase(Locale.ROOT);
            return low.substring(0, 8) + "-" + low.substring(8, 12)
                    + "-" + low.substring(12, 16) + "-"
                    + low.substring(16, 20) + "-" + low.substring(20);
        }
        // Braced and parenthesised spellings of both the D and
        // N forms are the same GUID and print as lowercase D.
        if (id != null && (id.length() == 38 || id.length() == 34)
                && ((id.charAt(0) == '{'
                        && id.charAt(id.length() - 1) == '}')
                    || (id.charAt(0) == '('
                        && id.charAt(id.length() - 1) == ')'))) {
            String inner = id.substring(1, id.length() - 1);
            if (isGuidShape(inner)) id = inner;
            else if (inner.length() == 32 && isHex32(inner)) {
                return normalizeGuidId(inner);
            }
        }
        if (id == null || id.length() != 36) return id;
        for (int i = 0; i < 36; i++) {
            char c = id.charAt(i);
            if (i == 8 || i == 13 || i == 18 || i == 23) {
                if (c != '-') return id;
            } else if (!((c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F'))) return id;
        }
        return id.toLowerCase(Locale.ROOT);
    }
    private static boolean isHex32(String id) {
        for (int i = 0; i < 32; i++) {
            char c = id.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F'))) return false;
        }
        return true;
    }
    private static boolean isGuidShape(String id) {
        if (id == null || id.length() != 36) return false;
        for (int i = 0; i < 36; i++) {
            char c = id.charAt(i);
            if (i == 8 || i == 13 || i == 18 || i == 23) {
                if (c != '-') return false;
            } else if (!((c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F'))) return false;
        }
        return true;
    }
    static boolean hasBidiControls(String text) {
        if (text == null) return false;
        for (int i = 0; i < text.length();) {
            int cp = text.codePointAt(i);
            if (isFormatMark(cp)) return true;
            i += Character.charCount(cp);
        }
        return false;
    }
    static boolean hasLoneSurrogate(String text) {
        if (text == null) return false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= text.length()
                        || !Character.isLowSurrogate(text.charAt(i + 1))) {
                    return true;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) return true;
        }
        return false;
    }
    /** Unified strict stored text: no leading/trailing Unicode
     *  space (NBSP included), no ZWSP/ZWNJ/ZWJ or bidi/format mark
     *  anywhere, no unpaired surrogate. */
    static boolean strictTextViolation(String text) {
        return strictTextViolation(text, false);
    }
    /** Control characters are refused in stored text; a newline
     *  is allowed only in the multiline note fields. Tab, CR, DEL
     *  and the C1 range are refused everywhere. */
    static boolean strictTextViolation(String text,
                                       boolean allowNewline) {
        if (text == null) return false;
        if (hasLoneSurrogate(text)) return true;
        int n = text.length();
        if (n > 0) {
            char a = text.charAt(0), b = text.charAt(n - 1);
            if (a <= 0x20 || b <= 0x20 || Character.isWhitespace(a)
                    || Character.isWhitespace(b)
                    || Character.isSpaceChar(a)
                    || Character.isSpaceChar(b)) return true;
        }
        for (int i = 0; i < n;) {
            int cp = text.codePointAt(i);
            // Private-use never carries stored text identity.
            if (isPrivateUseCp(cp)) return true;
            if (isFormatMark(cp)) return true;
            if ((cp < 0x20 && !(allowNewline && cp == '\n'))
                    || (cp >= 0x7f && cp <= 0x9f)
                    || cp == 0x2028 || cp == 0x2029) return true;
            i += Character.charCount(cp);
        }
        return false;
    }
    /** Export repair for legacy local text: format marks removed,
     *  Unicode spaces trimmed at the edges, lone surrogates
     *  replaced, so an exported document always passes strict
     *  import on either platform. */
    private static boolean isTrimEdge(char c) {
        return c <= 0x20 || (c >= 0x7f && c <= 0x9f)
                || c == '\u2028' || c == '\u2029'
                || Character.isWhitespace(c)
                || Character.isSpaceChar(c);
    }
    static String cleanStrictText(String text) {
        return cleanStrictText(text, false);
    }
    static String cleanStrictText(String text, boolean allowNewline) {
        if (text == null) return null;
        // Already-strict text stands as itself: copying every
        // near-cap goal on export churns a second document's
        // worth of strings beside the live one and fragments
        // the heap the exact-size export buffer then needs.
        if (!text.isEmpty()
                && !isTrimEdge(text.charAt(0))
                && !isTrimEdge(text.charAt(text.length() - 1))) {
            boolean strict = true;
            for (int i = 0; i < text.length();) {
                int cp = text.codePointAt(i);
                i += Character.charCount(cp);
                if ((cp >= 0xd800 && cp <= 0xdfff)
                        || isNoncharacterCp(cp)
                        || isPrivateUseCp(cp) || isFormatMark(cp)
                        || cp == '\r'
                        || (cp < 0x20
                            && !(allowNewline && cp == '\n'))
                        || (cp >= 0x7f && cp <= 0x9f)
                        || cp == 0x2028 || cp == 0x2029) {
                    strict = false;
                    break;
                }
            }
            if (strict) return text;
        }
        String t = cleanLoneSurrogates(text);
        StringBuilder b = new StringBuilder(t.length());
        for (int i = 0; i < t.length();) {
            int cp = t.codePointAt(i);
            i += Character.charCount(cp);
            if (isNoncharacterCp(cp) || isPrivateUseCp(cp)) {
                b.append(' '); continue;
            }
            if (isFormatMark(cp)) continue;
            if (cp == '\r') {
                if (i < t.length() && t.charAt(i) == '\n') i++;
                if (allowNewline) b.append('\n');
                else b.append(' ');
            } else if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)
                    || cp == 0x2028 || cp == 0x2029) {
                if (allowNewline && cp == '\n') b.append('\n');
                else b.append(' ');
            } else b.appendCodePoint(cp);
        }
        String out = b.toString();
        if (!allowNewline) return trimText(out);
        // Multiline: trim the edges without eating inner newlines.
        int a = 0, z = out.length();
        while (a < z && ((out.charAt(a) <= 0x20 || (out.charAt(a) >= 0x7f && out.charAt(a) <= 0x9f))
                || Character.isWhitespace(out.charAt(a))
                || Character.isSpaceChar(out.charAt(a)))) a++;
        while (z > a && ((out.charAt(z - 1) <= 0x20 || (out.charAt(z - 1) >= 0x7f && out.charAt(z - 1) <= 0x9f))
                || Character.isWhitespace(out.charAt(z - 1))
                || Character.isSpaceChar(out.charAt(z - 1)))) z--;
        return out.substring(a, z);
    }
    /** Visible text: at least one letter or digit. A name made only
     *  of spaces, zero-width or format characters is invisible. */
    static boolean hasVisibleText(String text) {
        if (text == null) return false;
        for (int i = 0; i < text.length(); ) {
            int cp = text.codePointAt(i);
            // Code points, not chars: a mathematical letter such
            // as \uD835\uDC00 is a visible letter.
            if (!isFormatMark(cp)
                    && isLetterOrDigitCp(cp)) return true;
            i += Character.charCount(cp);
        }
        return false;
    }
    static boolean isCanonicalId(String id) {
        if (id == null || id.length() < 1 || id.length() > 128) {
            return false;
        }
        for (int i = 0; i < id.length(); i++) {
            char c = id.charAt(i);
            boolean alnum = (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9');
            if (!alnum && !(i > 0
                    && (c == '.' || c == '_' || c == '-'))) return false;
        }
        return true;
    }
    private static boolean detailIntValue(String v, long lo, long hi) {
        if (v == null || v.isEmpty()
                || (v.length() > 1 && v.charAt(0) == '0')) return false;
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        try {
            long n = Long.parseLong(v);
            return n >= lo && n <= hi;
        } catch (NumberFormatException e) { return false; }
    }
    /** Canonical event detail, unified: semicolon-separated segments
     *  only (never commas), no spaces, no bidi/control characters,
     *  no empty or duplicate-key segments, and the counter-bearing
     *  forms exact. Anything else is refused on import and on
     *  export, never silently rewritten (the one legacy comma form
     *  score=N,by=X is converted by export before this check). */
    static boolean isCanonicalDetail(String type, String detail) {
        if (type == null || detail == null || detail.length() > 120) {
            return false;
        }
        if (!detail.equals(sanitizeDetail(detail))
                || hasBidiControls(detail)) return false;
        boolean appDetail = "distraction_attempt".equals(type)
                && detail.startsWith("app=");
        if (!appDetail && (detail.indexOf(',') >= 0
                || detail.indexOf(' ') >= 0)) return false;
        if (detail.indexOf('|') >= 0
                || detail.indexOf('\\') >= 0) return false;
        String d = detail;
        if ("session_started".equals(type)) {
            return d.startsWith("late=")
                    && detailIntValue(d.substring(5), 0, 100000);
        }
        if ("pause_started".equals(type)) {
            return d.startsWith("reason=")
                    && java.util.Arrays.asList("water", "bathroom", "prayer",
                            "stretch", "other").contains(d.substring(7));
        }
        if ("pause_ended".equals(type)) {
            String[] parts = d.split(";", -1);
            if (parts.length < 1 || parts.length > 2) return false;
            if (!parts[0].startsWith("minutes=")
                    || !detailIntValue(parts[0].substring(8), 0, 100000)) {
                return false;
            }
            return parts.length == 1 || (parts[1].startsWith("over=")
                    && detailIntValue(parts[1].substring(5), 1, 100000));
        }
        if ("break_started".equals(type)) {
            return d.startsWith("block=")
                    && detailIntValue(d.substring(6), 1, 100000);
        }
        if ("break_ended".equals(type) || "break_return_late".equals(type)) {
            return d.startsWith("minutes=")
                    && detailIntValue(d.substring(8), 0, 100000);
        }
        if ("tracking_gap".equals(type)) {
            return d.startsWith("seconds=")
                    && detailIntValue(d.substring(8), 0, MAX_GAP_SECONDS);
        }
        if ("distraction_attempt".equals(type)) {
            if ("kind=app_too_long".equals(d)
                    || "kind=site_too_long".equals(d)) return true;
            if (d.startsWith("app=")) {
                return isCanonicalAppEntry(d.substring(4));
            }
            if (d.startsWith("site=")) {
                String site = d.substring(5);
                return isValidSiteEntry(site) && site.equals(siteKey(site));
            }
            return false;
        }
        if ("exit_requested".equals(type)) {
            if ("kind=cooldown_retry".equals(d)) return true;
            if (d.startsWith("category=")) {
                return java.util.Arrays.asList("health", "family",
                        "work_urgent", "technical", "other")
                        .contains(d.substring(9));
            }
            String[] parts = d.split(";", -1);
            if (parts.length == 2
                    && "kind=code_reissued".equals(parts[0])) {
                return parts[1].startsWith("req=")
                        && isCanonicalId(parts[1].substring(4))
                        && parts[1].substring(4).equals(
                                normalizeGuidId(parts[1].substring(4)));
            }
            return parts.length == 4 && "kind=code_attempt".equals(parts[0])
                    && parts[1].startsWith("req=")
                    && isCanonicalId(parts[1].substring(4))
                    && parts[1].substring(4).equals(
                            normalizeGuidId(parts[1].substring(4)))
                    && parts[2].startsWith("result=")
                    && java.util.Arrays.asList("ok", "wrong_code",
                            "already_used", "no_expiry", "expired",
                            "attempts_exhausted", "not_approved",
                            "locked", "invalid")
                            .contains(parts[2].substring(7))
                    && parts[3].startsWith("attempt=")
                    && detailIntValue(parts[3].substring(8), 1, 100000);
        }
        if ("exit_approved".equals(type) || "exit_rejected".equals(type)) {
            if (("reason=session_closed".equals(d)
                    || "reason=pending_interrupted".equals(d))
                    && "exit_rejected".equals(type)) return true;
            String[] parts = d.split(";", -1);
            return parts.length == 2 && parts[0].startsWith("score=")
                    && detailIntValue(parts[0].substring(6), 0, 100)
                    && parts[1].startsWith("by=")
                    && java.util.Arrays.asList("local",
                            "ai:openai-compatible", "ai:anthropic",
                            "ai:gemini").contains(parts[1].substring(3));
        }
        if ("session_scheduled".equals(type)) {
            return d.startsWith("source=")
                    && java.util.Arrays.asList("manual", "rule", "recovery")
                            .contains(d.substring(7));
        }
        if ("session_rescheduled".equals(type)) {
            return d.startsWith("from=") && isCanonicalId(d.substring(5))
                    && d.substring(5).equals(normalizeGuidId(d.substring(5)));
        }
        if ("session_cancelled".equals(type)) {
            return d.isEmpty() || "reason=rule_changed".equals(d);
        }
        if ("permission_lost".equals(type)) {
            return d.startsWith("kind=")
                    && java.util.Arrays.asList("accessibility", "dnd",
                            "dnd_filter_changed", "device_admin",
                            "overlay_failed", "hosts_removed",
                            "hosts_block_failed", "hosts_not_applied")
                            .contains(d.substring(5));
        }
        if ("clock_changed".equals(type)) {
            return "kind=time".equals(d) || "kind=timezone".equals(d);
        }
        if ("manual_edit".equals(type)) {
            return "kind=outcome".equals(d) || "kind=fresh_start".equals(d)
                    || d.matches("live_attempt=[a-z0-9_]+")
                    || d.matches("anchor_acknowledged=[a-z0-9_]+");
        }
        if ("data_exported".equals(type)) {
            String[] parts = d.split(";", -1);
            if (parts.length < 1 || parts.length > 2
                    || !parts[0].startsWith("format=")
                    || !java.util.Arrays.asList("backup", "csv", "pdf")
                            .contains(parts[0].substring(7))) {
                return false;
            }
            return parts.length == 1
                    || (parts[1].startsWith("id=")
                        && isCanonicalId(parts[1].substring(3))
                        && parts[1].substring(3).equals(
                                normalizeGuidId(parts[1].substring(3))));
        }
        if ("ai_linked".equals(type)) {
            return d.startsWith("provider=")
                    && java.util.Arrays.asList("openai-compatible",
                            "anthropic", "gemini").contains(d.substring(9));
        }
        // checkin_started, session_locked, session_completed,
        // session_broken, session_missed, device_restarted,
        // emergency_bypass, data_imported, ai_unlinked: no detail.
        // An unknown type is never canonical, empty detail included.
        return d.isEmpty() && EVENT_TYPES.contains(type);
    }
    /** Legacy comma detail converted to canonical semicolon form on
     *  export; null when no conversion applies. */
    private static boolean isBlankLegacyDetail(String detail) {
        for (int i = 0; i < detail.length();) {
            int cp = detail.codePointAt(i);
            i += Character.charCount(cp);
            if (cp == 0x00ad || cp == 0x2028 || cp == 0x2029
                    || cp <= 0x20 || (cp >= 0x7f && cp <= 0x9f)
                    || Character.isWhitespace(cp)
                    || Character.isSpaceChar(cp)) continue;
            return false;
        }
        return true;
    }
    static String canonicalizeLegacyDetail(String type, String detail) {
        if (detail == null) return null;
        // Empty/whitespace/soft-hyphen-only legacy detail
        // converts to the type's neutral default, as on
        // Windows; a type whose neutral form is empty (or an
        // unknown type) converts to nothing.
        if (isBlankLegacyDetail(detail)) {
            String neutral = neutralDetailForAppend(type, "");
            return !neutral.isEmpty()
                    && isCanonicalDetail(type, neutral)
                    ? neutral : null;
        }
        // A detail whose sanitised form is already canonical
        // (manual_edit "kind=outcome " or with a trailing
        // U+FFFE) stands as itself -- no conversion.
        if (isCanonicalDetail(type, detail)) return null;
        if (isCanonicalDetail(type, sanitizeDetail(detail))) {
            return null;
        }
        if (detail.isEmpty() && ("pause_ended".equals(type)
                || "break_ended".equals(type)
                || "break_return_late".equals(type))) {
            return "minutes=0";
        }
        String candidate = canonicalizeLegacyDetailRaw(type, detail);
        if (candidate != null && isCanonicalDetail(type, candidate)) {
            return candidate;
        }
        if (candidate != null) {
            // A legacy spelling whose direct conversion is not
            // canonical (score over 100, minutes over the cap, an
            // upper-case GUID) goes through the wide conversion,
            // which clamps and folds; legacy output is canonical
            // always, or null.
            String wide = canonicalizeLegacyDetailWide(type,
                    sanitizeDetail(detail));
            return wide != null && isCanonicalDetail(type, wide)
                    ? wide : null;
        }
        return null;
    }
    private static String normalizeLegacyDetailSeparators(String d) {
        if (d == null) return "";
        return d.replace('\u061b', ';').replace('\uff1b', ';')
                .replace('\u0085', ';').replace('\u2028', ';')
                .replace('\u2029', ';').replace('\uff1d', '=')
                .replace('\u060c', ',').replace('\uff0c', ',');
    }
    private static String canonicalizeLegacyDetailRaw(String type,
                                                      String detail) {
        String d = sanitizeDetail(
                normalizeLegacyDetailSeparators(detail));
        if ("checkin_started".equals(type) && d.isEmpty()) return null;
        if (("exit_approved".equals(type) || "exit_rejected".equals(type))
                && d.matches("score=[0-9]+,by=[a-z:.-]+")) {
            return d.replace(',', ';');
        }
        if ("pause_ended".equals(type)
                && d.matches("minutes=[0-9]+;over=0")) {
            return d.substring(0, d.indexOf(';'));
        }
        // Bare-enum details written before the unified key=value
        // form convert losslessly; export (and appendEvent for any
        // legacy caller) rewrites them, import stays strict.
        if ("pause_started".equals(type)
                && java.util.Arrays.asList("water", "bathroom", "prayer",
                        "stretch", "other").contains(d)) {
            return "reason=" + d;
        }
        if ("session_scheduled".equals(type)
                && java.util.Arrays.asList("manual", "rule", "recovery")
                        .contains(d)) {
            return "source=" + d;
        }
        if ("session_cancelled".equals(type) && "rule_changed".equals(d)) {
            return "reason=rule_changed";
        }
        if ("permission_lost".equals(type)
                && java.util.Arrays.asList("accessibility", "dnd",
                        "dnd_filter_changed", "device_admin",
                        "overlay_failed", "hosts_removed",
                        "hosts_block_failed", "hosts_not_applied")
                        .contains(d)) {
            return "kind=" + d;
        }
        if ("manual_edit".equals(type) && "fresh_start".equals(d)) {
            return "kind=fresh_start";
        }
        if ("exit_rejected".equals(type)
                && ("pending_interrupted".equals(d)
                    || "pending-decision".equals(d)
                    || "pending_decision".equals(d)
                    || "reason=pending-decision".equals(d)
                    || "reason=pending_decision".equals(d))) {
            return "reason=pending_interrupted";
        }
        if ("clock_changed".equals(type)
                && ("time".equals(d) || "timezone".equals(d))) {
            return "kind=" + d;
        }
        if ("manual_edit".equals(type) && d.isEmpty()) {
            return "kind=outcome";
        }
        if ("data_exported".equals(type)) {
            if ("backup".equals(d)) return "format=backup";
            if ("text/csv".equals(d) || "csv".equals(d)) return "format=csv";
            if ("application/pdf".equals(d) || "pdf".equals(d)) {
                return "format=pdf";
            }
        }
        if ("ai_linked".equals(type)
                && java.util.Arrays.asList("openai-compatible",
                        "anthropic", "gemini").contains(d)) {
            return "provider=" + d;
        }
        if ("exit_requested".equals(type)) {
            if (java.util.Arrays.asList("health", "family",
                    "work_urgent", "technical", "other").contains(d)) {
                return "category=" + d;
            }
            if ("cooldown_retry".equals(d)) return "kind=cooldown_retry";
            if (d.startsWith("code_attempt;")) {
                return "kind=" + d;
            }
        }
        if ("exit_rejected".equals(type) && "session_closed".equals(d)) {
            return "reason=session_closed";
        }
        String wide = canonicalizeLegacyDetailWide(type, d);
        return wide != null && isCanonicalDetail(type, wide)
                ? wide : null;
    }
    /** Widest legacy detail forms (unified with Windows): comma
     *  and spaced segments, hyphen/case enum variants, extra
     *  trailing segments and filename forms convert to the one
     *  canonical detail; anything unrecognised stays null so
     *  export refuses rather than inventing a record. */
    private static String segAlias(
            java.util.Map<String, String> seg, String... keys) {
        for (String k : keys) {
            if (seg.containsKey(k)) return seg.get(k);
        }
        return null;
    }
    private static String canonicalizeLegacyDetailWide(String type,
                                                       String rawD) {
        String d = normalizeLegacyDetailSeparators(rawD);
        String low = d.toLowerCase(Locale.ROOT);
        String flat = low.replace('-', '_').replace(' ', '_');
        // Segment view over ; and , with spaces and key case folded.
        java.util.Map<String, String> seg =
                new HashMap<String, String>();
        java.util.Set<String> dupKeys = new HashSet<String>();
        for (String part : d.split("[;,]", -1)) {
            String t = part.trim();
            int eq = t.indexOf('=');
            if (eq > 0) {
                String k = t.substring(0, eq).trim()
                        .toLowerCase(Locale.ROOT).replace('-', '_');
                if (!seg.containsKey(k)) {
                    seg.put(k, t.substring(eq + 1).trim());
                } else dupKeys.add(k);
            }
        }
        if ("exit_approved".equals(type) || "exit_rejected".equals(type)) {
            if ("exit_rejected".equals(type)
                    && (flat.equals("pending_exit_interrupted")
                            || flat.equals("reason=pending_exit_interrupted")
                            || flat.equals("pending_decision")
                            || flat.equals("reason=pending_decision")
                            || flat.equals("reason=pending_interrupted"))) {
                return "reason=pending_interrupted";
            }
            if ("exit_rejected".equals(type)
                    && (flat.equals("session_closed")
                            || flat.equals("reason=session_closed"))) {
                return "reason=session_closed";
            }
            // A rejection reason wins over a score standing
            // beside it, as on Windows: the reason form is
            // the record, never a scored rejection.
            if ("exit_rejected".equals(type)
                    && seg.containsKey("reason")) {
                String reason = seg.get("reason")
                        .toLowerCase(Locale.ROOT)
                        .replace('-', '_').replace(' ', '_');
                if (reason.equals("session_closed")) {
                    return "reason=session_closed";
                }
                if (reason.equals("pending_interrupted")
                        || reason.equals("pending_decision")
                        || reason.equals(
                                "pending_exit_interrupted")) {
                    return "reason=pending_interrupted";
                }
            }
            Long score = detailNumber(seg.get("score"));
            String by = seg.get("by");
            if (score != null) {
                String b = by == null ? "local"
                        : by.toLowerCase(Locale.ROOT);
                if (!java.util.Arrays.asList("local",
                        "ai:openai-compatible", "ai:anthropic",
                        "ai:gemini").contains(b)) {
                    b = "local";
                }
                long clamped = Math.max(0, Math.min(100, score));
                return "score=" + clamped + ";by=" + b;
            }
            return null;
        }
        if ("pause_ended".equals(type)) {
            Long minutes = detailNumber(segAlias(seg,
                    "minutes", "mins", "minute"));
            if (minutes == null) {
                return d.isEmpty() ? "minutes=0" : null;
            }
            Long over = detailNumber(seg.containsKey("over")
                    ? seg.get("over") : seg.get("overrun"));
            long m = Math.max(0, Math.min(100000, minutes));
            long o = over == null ? 0
                    : Math.max(0, Math.min(100000, over));
            return "minutes=" + m + (o > 0 ? ";over=" + o : "");
        }
        if ("break_started".equals(type)) {
            if (d.isEmpty()) return "block=1";
            Long block = detailNumber(seg.get("block"));
            if (block != null) {
                return "block=" + Math.max(1, Math.min(100000, block));
            }
            return null;
        }
        if ("break_ended".equals(type)
                || "break_return_late".equals(type)) {
            Long minutes = detailNumber(segAlias(seg,
                    "minutes", "mins", "minute"));
            if (minutes == null) {
                return d.isEmpty() ? "minutes=0" : null;
            }
            return "minutes="
                    + Math.max(0, Math.min(100000, minutes));
        }
        if ("session_started".equals(type)) {
            Long late = detailNumber(segAlias(seg,
                    "late", "late_minutes", "lateminutes"));
            return late == null ? null : "late="
                    + Math.max(0, Math.min(100000, late));
        }
        if ("pause_started".equals(type)) {
            String first = d.split("[;,]", -1)[0].trim()
                    .toLowerCase(Locale.ROOT)
                    .replace('-', '_').replace(' ', '_');
            String reason = seg.containsKey("reason")
                    ? seg.get("reason").toLowerCase(Locale.ROOT)
                    : first;
            return java.util.Arrays.asList("water", "bathroom",
                    "prayer", "stretch", "other").contains(reason)
                    ? "reason=" + reason : null;
        }
        if ("session_scheduled".equals(type)) {
            String source = seg.containsKey("source")
                    ? seg.get("source").toLowerCase(Locale.ROOT)
                            .replace('-', '_') : flat;
            if (java.util.Arrays.asList("manual", "rule", "recovery")
                    .contains(source)) return "source=" + source;
            if (source.equals("scheduled") || source.equals("generated")
                    || source.equals("rule_generated")) {
                return "source=rule";
            }
            // A timestamp-like legacy detail (epoch or ISO date)
            // came from rule generation.
            boolean timestampLike = d.matches("[0-9]{10,}")
                    || d.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}.*");
            return timestampLike ? "source=rule" : null;
        }
        if ("session_cancelled".equals(type)) {
            if (seg.containsKey("reason")) {
                String v = seg.get("reason").toLowerCase(Locale.ROOT)
                        .replace('-', '_').replace(' ', '_');
                if (v.equals("rule_changed")) {
                    return "reason=rule_changed";
                }
                return v.isEmpty() || v.equals("during_checkin")
                        || v.equals("after_missed") ? "" : null;
            }
            if (flat.equals("during_checkin")
                    || flat.equals("after_missed")
                    || flat.equals("reason=during_checkin")
                    || flat.equals("reason=after_missed")
                    || flat.equals("cancelled")) return "";
            if (flat.equals("rule_changed")
                    || flat.equals("reason=rule_changed")) {
                return "reason=rule_changed";
            }
            return null;
        }
        if ("permission_lost".equals(type)) {
            String kind = seg.containsKey("kind")
                    ? seg.get("kind").toLowerCase(Locale.ROOT)
                            .replace('-', '_') : flat;
            if (kind.equals("hosts") || kind.equals("hosts_file")) {
                kind = "hosts_removed";
            } else if (kind.equals("accessibility_lost")) {
                kind = "accessibility";
            } else if (kind.equals("dnd_lost")) {
                kind = "dnd";
            } else if (kind.equals("overlay")) {
                kind = "overlay_failed";
            }
            return java.util.Arrays.asList("accessibility", "dnd",
                    "dnd_filter_changed", "device_admin",
                    "overlay_failed", "hosts_removed",
                    "hosts_block_failed", "hosts_not_applied")
                    .contains(kind) ? "kind=" + kind : null;
        }
        if ("clock_changed".equals(type)) {
            if (seg.containsKey("drift_sec") || seg.containsKey("drift")
                    || flat.equals("drift")
                    || flat.equals("kind=drift")) return "kind=time";
            String kind = seg.containsKey("kind")
                    ? seg.get("kind").toLowerCase(Locale.ROOT) : flat;
            if (kind.equals("tz") || kind.equals("time_zone")) {
                kind = "timezone";
            }
            return "time".equals(kind) || "timezone".equals(kind)
                    ? "kind=" + kind : null;
        }
        if ("tracking_gap".equals(type)) {
            if (dupKeys.contains("seconds") || dupKeys.contains("gap")
                    || dupKeys.contains("gap_seconds")) {
                return null;
            }
            // Mixed aliases: the first occurring alias wins,
            // as on Windows (gap=121;gap_seconds=5 is 121).
            Long seconds = null;
            for (String part : d.split("[;,]", -1)) {
                String t = part.trim();
                int eq = t.indexOf('=');
                if (eq <= 0) continue;
                String k = t.substring(0, eq).trim()
                        .toLowerCase(Locale.ROOT).replace('-', '_');
                if (k.equals("seconds") || k.equals("gap")
                        || k.equals("gap_seconds")) {
                    seconds = detailNumber(
                            t.substring(eq + 1).trim());
                    break;
                }
            }
            return seconds == null ? null : "seconds="
                    + Math.max(0, Math.min(MAX_GAP_SECONDS, seconds));
        }
        if ("device_restarted".equals(type)) {
            return seg.containsKey("seconds") || flat.equals("restarted")
                    || flat.equals("reboot") ? "" : null;
        }
        if ("distraction_attempt".equals(type)) {
            if (low.startsWith("app=")) {
                String pkg = d.substring(4);
                int semi = pkg.indexOf(';');
                if (semi >= 0) pkg = pkg.substring(0, semi);
                int comma = pkg.indexOf(',');
                // A comma inside a process name is part of it;
                // only an extra key=value segment is cut.
                if (comma >= 0 && pkg.substring(comma + 1)
                        .contains("=")) pkg = pkg.substring(0, comma);
                pkg = pkg.trim();
                if (pkg.length() > 116) return "kind=app_too_long";
                String app = canonicalizeAppEntry(pkg);
                // An app head that cannot canonicalise (too
                // long or invalid) records as app_too_long,
                // never as an unrecognised detail.
                return app != null && app.length() <= 116
                        ? "app=" + app : "kind=app_too_long";
            }
            if (low.startsWith("site=")) {
                String site = d.substring(5);
                int semi = site.indexOf(';');
                if (semi >= 0) site = site.substring(0, semi);
                int comma = site.indexOf(',');
                if (comma >= 0) site = site.substring(0, comma);
                String siteInput = site.trim();
                String siteCanon = canonicalSiteInput(siteInput);
                site = siteCanon != null ? siteCanon
                        : siteKey(siteInput);
                if (site.length() > 115) return "kind=site_too_long";
                // An invalid bare domain (www.com and kin)
                // records as site_too_long, as on Windows.
                return isValidSiteEntry(site) ? "site=" + site
                        : "kind=site_too_long";
            }
            // The bare too-long marker converts to its kind
            // form, as on Windows; it names no app or site.
            String bareKind = flat.startsWith("kind=")
                    ? flat.substring(5) : flat;
            if (bareKind.equals("app_too_long")
                    || bareKind.equals("site_too_long")) {
                return "kind=" + bareKind;
            }
            return null;
        }
        if ("exit_requested".equals(type)) {
            String category = seg.containsKey("category")
                    ? seg.get("category") : d;
            String cat = category.toLowerCase(Locale.ROOT)
                    .replace("-", "").replace("_", "").replace(" ", "");
            String mapped = null;
            if (cat.equals("health")) mapped = "health";
            else if (cat.equals("family")) mapped = "family";
            else if (cat.equals("workurgent")) mapped = "work_urgent";
            else if (cat.equals("technical")) mapped = "technical";
            else if (cat.equals("other")) mapped = "other";
            if (mapped != null
                    && (seg.containsKey("category")
                            || !d.contains("="))) {
                return "category=" + mapped;
            }
            if (flat.equals("cooldown_retry")
                    || flat.equals("kind=cooldown_retry")) {
                return "kind=cooldown_retry";
            }
            String kindSeg = seg.get("kind");
            if (kindSeg != null && "code_reissued".equals(
                    kindSeg.toLowerCase(Locale.ROOT)
                            .replace('-', '_'))) {
                String reqRaw = segAlias(seg, "req", "request",
                        "request_id");
                String req = reqRaw != null
                        ? normalizeGuidId(reqRaw.trim()) : null;
                return req != null && isCanonicalId(req)
                        ? "kind=code_reissued;req=" + req : null;
            }
            // Code-attempt marker with PascalCase/case variants.
            String kind = seg.get("kind");
            String kindFlat = kind == null ? ""
                    : kind.toLowerCase(Locale.ROOT)
                            .replace("-", "").replace("_", "");
            String reqValue = segAlias(seg, "req", "request",
                    "request_id");
            // The marker may be spelled codeattempt, or be
            // absent entirely when req and result stand.
            boolean marker = "codeattempt".equals(kindFlat)
                    || low.startsWith("code_attempt;")
                    || low.startsWith("code-attempt;")
                    || low.startsWith("codeattempt;")
                    || (kind == null && reqValue != null
                        && seg.containsKey("result"));
            if (marker && reqValue != null
                    && seg.containsKey("result")) {
                String result = seg.get("result")
                        .replace("-", "").replace("_", "")
                        .toLowerCase(Locale.ROOT);
                String mappedResult = null;
                if (result.equals("ok")) mappedResult = "ok";
                else if (result.equals("wrongcode")) {
                    mappedResult = "wrong_code";
                } else if (result.equals("alreadyused")) {
                    mappedResult = "already_used";
                } else if (result.equals("noexpiry")) {
                    mappedResult = "no_expiry";
                } else if (result.equals("expired")) {
                    mappedResult = "expired";
                } else if (result.equals("attemptsexhausted")) {
                    mappedResult = "attempts_exhausted";
                } else if (result.equals("notapproved")) {
                    mappedResult = "not_approved";
                } else if (result.equals("locked")) {
                    mappedResult = "locked";
                } else if (result.equals("invalid")) {
                    mappedResult = "invalid";
                }
                Long attempt = detailNumber(segAlias(seg,
                        "attempt", "attempts"));
                String req = normalizeGuidId(reqValue.trim());
                if (mappedResult != null && isCanonicalId(req)) {
                    return "kind=code_attempt;req=" + req
                            + ";result=" + mappedResult + ";attempt="
                            + Math.max(1, Math.min(100000,
                                    attempt == null ? 1 : attempt));
                }
            }
            return null;
        }
        if ("manual_edit".equals(type)) {
            if (flat.equals("outcome_note") || flat.equals("outcome")) {
                return "kind=outcome";
            }
            if (flat.equals("anchor_mismatch_acknowledged")) {
                return "anchor_acknowledged=mismatch";
            }
            if (flat.equals("started_fresh_after_quarantine")
                    || flat.equals("fresh_start_after_quarantine")) {
                return "kind=fresh_start";
            }
            if (flat.equals(
                    "exit_decision_discarded_session_closed")) {
                return "live_attempt=exit_decision_discarded";
            }
            if (low.startsWith("blocked-live:")
                    || low.startsWith("blocked_live:")) {
                String action = low.substring(13)
                        .replace('-', '_').replace(' ', '_');
                return action.matches("[a-z0-9_]+")
                        ? "live_attempt=" + action : null;
            }
            if (seg.containsKey("live_attempt")) {
                String action = seg.get("live_attempt")
                        .toLowerCase(Locale.ROOT)
                        .replace('-', '_').replace(' ', '_');
                return action.matches("[a-z0-9_]+")
                        ? "live_attempt=" + action : null;
            }
            if (seg.containsKey("anchor_acknowledged")) {
                String what = seg.get("anchor_acknowledged")
                        .toLowerCase(Locale.ROOT)
                        .replace('-', '_').replace(' ', '_');
                return what.matches("[a-z0-9_]+")
                        ? "anchor_acknowledged=" + what : null;
            }
            String kind = seg.containsKey("kind")
                    ? seg.get("kind").toLowerCase(Locale.ROOT)
                            .replace('-', '_') : flat;
            return "outcome".equals(kind) || "fresh_start".equals(kind)
                    ? "kind=" + kind : null;
        }
        if ("data_exported".equals(type)) {
            String format = seg.containsKey("format")
                    ? seg.get("format").toLowerCase(Locale.ROOT) : low;
            String mapped = null;
            if (format.endsWith(".csv") || format.equals("csv")) {
                mapped = "csv";
            } else if (format.endsWith(".pdf")
                    || format.equals("pdf")) {
                mapped = "pdf";
            } else if (format.endsWith(".djnproctor")
                    || format.equals("backup")) {
                mapped = "backup";
            }
            if (mapped == null) return null;
            String id = seg.containsKey("id")
                    ? normalizeGuidId(seg.get("id").trim()) : null;
            return "format=" + mapped + (id != null
                    && isCanonicalId(id) ? ";id=" + id : "");
        }
        if ("data_imported".equals(type)) {
            return flat.equals("backup_imported")
                    || flat.equals("imported") ? "" : null;
        }
        if ("ai_unlinked".equals(type)) {
            return flat.equals("link_failed_rolled_back")
                    || flat.equals("unlinked") ? "" : null;
        }
        if ("ai_linked".equals(type)) {
            String provider = seg.containsKey("provider")
                    ? seg.get("provider").toLowerCase(Locale.ROOT) : low;
            return java.util.Arrays.asList("openai-compatible",
                    "anthropic", "gemini").contains(provider)
                    ? "provider=" + provider : null;
        }
        if ("session_rescheduled".equals(type)) {
            String from = seg.get("from");
            if (from != null) {
                String id = normalizeGuidId(from.trim());
                return isCanonicalId(id) ? "from=" + id : null;
            }
            return null;
        }
        if (java.util.Arrays.asList("checkin_started",
                "session_locked", "session_completed",
                "session_broken", "session_missed",
                "emergency_bypass").contains(type)) {
            String bare = flat.replace(type + "_", "");
            return bare.isEmpty() || flat.equals(type)
                    || java.util.Arrays.asList("started", "locked",
                            "completed", "broken", "missed",
                            "emergency", "bypass").contains(flat)
                    ? "" : null;
        }
        return null;
    }
    private static String escapeCanonical(String v) {
        return (v == null ? "" : v).replace("\\", "\\\\").replace("|", "\\|");
    }
    /** A braced or parenthesised GUID inside a detail
     *  (req=/from=/id=) is the same id as its lowercase
     *  hyphenated form, exactly as in an id field: the
     *  canonical detail prints the normalised form. */
    static String normalizeDetailGuids(String type, String detail) {
        if (detail == null || detail.indexOf('=') < 0) return detail;
        String[] parts = detail.split(";", -1);
        boolean changed = false;
        for (int i = 0; i < parts.length; i++) {
            int eq = parts[i].indexOf('=');
            if (eq <= 0) continue;
            String key = parts[i].substring(0, eq);
            if (!"req".equals(key) && !"from".equals(key)
                    && !"id".equals(key)) continue;
            String value = parts[i].substring(eq + 1);
            String norm = normalizeGuidId(value);
            if (norm != null && !norm.equals(value)
                    && isGuidShape(norm)) {
                parts[i] = key + "=" + norm;
                changed = true;
            }
        }
        if (!changed) return detail;
        StringBuilder b = new StringBuilder(detail.length());
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) b.append(';');
            b.append(parts[i]);
        }
        return b.toString();
    }
    static String canonical(Model.Event e) {
        return e.seq + "|" + e.at + "|" + escapeCanonical(e.type) + "|"
                + escapeCanonical(normalizeGuidId(e.sessionId)) + "|"
                + escapeCanonical(normalizeDetailGuids(
                        e.type, e.detail));
    }

    /** Neutral canonical detail for an invalid append input, unified
     *  with Windows: numeric counters clamp to their canonical limit
     *  (a gap over seven days or a pause over 100000 minutes keeps
     *  its clamped deduction instead of vanishing), everything else
     *  falls back to the type's neutral key=value form. Empty only
     *  where empty is itself the canonical form for the type. */
    /** Segment map of a detail: first occurrence of each key wins,
     *  unknown/extra segments are ignored by the neutral form. */
    private static java.util.Map<String, String> detailSegments(
            String d) {
        java.util.Map<String, String> out =
                new java.util.HashMap<String, String>();
        if (d == null) return out;
        for (String part : d.split(";", -1)) {
            int eq = part.indexOf('=');
            if (eq > 0 && !out.containsKey(part.substring(0, eq))) {
                out.put(part.substring(0, eq), part.substring(eq + 1));
            }
        }
        return out;
    }
    /** Strict numeric lexeme for append clamping: digits with an
     *  optional leading '-'. "+30" is not a canonical number and
     *  records as the neutral default, never as 30. Saturates. */
    private static Long detailNumber(String v) {
        if (v == null || v.isEmpty()) return null;
        int i = v.charAt(0) == '-' ? 1 : 0;
        if (i == v.length()) return null;
        for (int j = i; j < v.length(); j++) {
            if (v.charAt(j) < '0' || v.charAt(j) > '9') return null;
        }
        long n = parseLongSaturating(v.substring(i));
        return i == 1 ? -n : n;
    }
    private static long clampedDetailNumber(
            java.util.Map<String, String> seg, String key,
            long fallback, long lo, long hi) {
        Long n = detailNumber(seg.get(key));
        if (n == null) return fallback;
        return Math.max(lo, Math.min(hi, n.longValue()));
    }
    private static String enumSegment(
            java.util.Map<String, String> seg, String key,
            String fallback, String... values) {
        String v = seg.get(key);
        return v != null && java.util.Arrays.asList(values).contains(v)
                ? v : fallback;
    }
    static String neutralDetailForAppend(String type, String clean) {
        String d = clean == null ? "" : clean;
        java.util.Map<String, String> seg = detailSegments(d);
        if ("session_started".equals(type)) {
            return "late=" + clampedDetailNumber(seg, "late", 0, 0, 100000);
        }
        if ("pause_started".equals(type)) {
            String first = d.split(";", -1)[0].trim();
            String bare = java.util.Arrays.asList("water",
                    "bathroom", "prayer", "stretch", "other")
                    .contains(first) ? first : "other";
            return "reason=" + enumSegment(seg, "reason", bare,
                    "water", "bathroom", "prayer", "stretch", "other");
        }
        if ("pause_ended".equals(type)) {
            long minutes = seg.containsKey("minutes")
                    ? clampedDetailNumber(seg, "minutes", 0, 0, 100000)
                    : clampedDetailNumber(seg, "mins", 0, 0, 100000);
            Long over = detailNumber(seg.get("over"));
            long overClamped = over == null ? 0
                    : Math.max(0, Math.min(100000, over.longValue()));
            return "minutes=" + minutes
                    + (overClamped > 0 ? ";over=" + overClamped : "");
        }
        if ("break_started".equals(type)) {
            return "block=" + clampedDetailNumber(seg, "block", 1, 1, 100000);
        }
        if ("break_ended".equals(type) || "break_return_late".equals(type)) {
            return "minutes=" + (seg.containsKey("minutes")
                    ? clampedDetailNumber(seg, "minutes", 0, 0, 100000)
                    : clampedDetailNumber(seg, "mins", 0, 0, 100000));
        }
        if ("tracking_gap".equals(type)) {
            int secondsKeys = 0;
            for (String part : d.split(";", -1)) {
                int eq = part.indexOf('=');
                if (eq > 0 && ("seconds".equals(part.substring(0, eq))
                        || "gap_seconds".equals(
                                part.substring(0, eq)))) {
                    secondsKeys++;
                }
            }
            if (secondsKeys > 1) return "seconds=0";
            // First occurring alias wins among mixed aliases.
            for (String part : d.split(";", -1)) {
                int eq = part.indexOf('=');
                if (eq <= 0) continue;
                String k = part.substring(0, eq);
                if (k.equals("seconds") || k.equals("gap")
                        || k.equals("gap_seconds")) {
                    return "seconds=" + clampedDetailNumber(seg, k,
                            0, 0, MAX_GAP_SECONDS);
                }
            }
            return "seconds=0";
        }
        if ("distraction_attempt".equals(type)) {
            return d.startsWith("site=") ? "kind=site_too_long"
                    : "kind=app_too_long";
        }
        if ("exit_requested".equals(type)) {
            if ("code_attempt".equals(seg.get("kind"))
                    && isCanonicalId(seg.get("req"))
                    && java.util.Arrays.asList("ok", "wrong_code",
                            "already_used", "no_expiry", "expired",
                            "attempts_exhausted", "not_approved",
                            "locked", "invalid")
                            .contains(seg.get("result"))) {
                long attempt = clampedDetailNumber(seg, "attempt", 1, 1,
                        100000);
                return "kind=code_attempt;req="
                        + normalizeGuidId(seg.get("req"))
                        + ";result=" + seg.get("result")
                        + ";attempt=" + attempt;
            }
            if ("cooldown_retry".equals(seg.get("kind"))) {
                return "kind=cooldown_retry";
            }
            if ("code_reissued".equals(seg.get("kind"))) {
                String req = normalizeGuidId(seg.get("req"));
                if (req != null && isCanonicalId(req)) {
                    return "kind=code_reissued;req=" + req;
                }
            }
            return "category=" + enumSegment(seg, "category", "other",
                    "health", "family", "work_urgent", "technical", "other");
        }
        if ("exit_approved".equals(type) || "exit_rejected".equals(type)) {
            if ("exit_rejected".equals(type)
                    && ("session_closed".equals(seg.get("reason"))
                            || "pending_interrupted".equals(
                                    seg.get("reason"))
                            || "pending-decision".equals(
                                    seg.get("reason"))
                            || "pending_decision".equals(
                                    seg.get("reason")))) {
                return "reason=" + ("session_closed".equals(
                        seg.get("reason")) ? "session_closed"
                        : "pending_interrupted");
            }
            long score = clampedDetailNumber(seg, "score", 0, 0, 100);
            String by = enumSegment(seg, "by", "local", "local",
                    "ai:openai-compatible", "ai:anthropic", "ai:gemini");
            return "score=" + score + ";by=" + by;
        }
        if ("session_scheduled".equals(type)) {
            return "source=" + enumSegment(seg, "source", "manual",
                    "manual", "rule", "recovery");
        }
        if ("session_rescheduled".equals(type)) {
            return "from=" + (isCanonicalId(seg.get("from"))
                    ? normalizeGuidId(seg.get("from")) : "recovered");
        }
        if ("session_cancelled".equals(type)) {
            return "rule_changed".equals(seg.get("reason"))
                    ? "reason=rule_changed" : "";
        }
        if ("permission_lost".equals(type)) {
            // A named kind survives extra/malformed segments;
            // hosts_removed in particular is never rewritten to a
            // different loss.
            return "kind=" + enumSegment(seg, "kind",
                    "hosts_block_failed", "accessibility", "dnd",
                    "dnd_filter_changed", "device_admin",
                    "overlay_failed", "hosts_removed",
                    "hosts_block_failed", "hosts_not_applied");
        }
        if ("clock_changed".equals(type)) {
            return "kind=" + enumSegment(seg, "kind", "time",
                    "time", "timezone");
        }
        if ("manual_edit".equals(type)) {
            String kind = seg.get("kind");
            if ("outcome".equals(kind) || "fresh_start".equals(kind)) {
                return "kind=" + kind;
            }
            if (seg.containsKey("live_attempt")
                    && seg.get("live_attempt").matches("[a-z0-9_]+")) {
                return "live_attempt=" + seg.get("live_attempt");
            }
            if (seg.containsKey("anchor_acknowledged")
                    && seg.get("anchor_acknowledged")
                            .matches("[a-z0-9_]+")) {
                return "anchor_acknowledged="
                        + seg.get("anchor_acknowledged");
            }
            return "kind=outcome";
        }
        if ("data_exported".equals(type)) {
            String id = normalizeGuidId(seg.get("id"));
            return "format=" + enumSegment(seg, "format", "backup",
                    "backup", "csv", "pdf")
                    + (id != null && isCanonicalId(id)
                            ? ";id=" + id : "");
        }
        if ("ai_linked".equals(type)) {
            return "provider=" + enumSegment(seg, "provider",
                    "openai-compatible", "openai-compatible",
                    "anthropic", "gemini");
        }
        return "";
    }
    private static long parseLongSaturating(String digits) {
        long n = 0;
        for (int i = 0; i < digits.length(); i++) {
            n = n * 10 + (digits.charAt(i) - '0');
            if (n > 1000000000L) return n;
        }
        return n;
    }
    /** The time a new event will carry: now, but never before the
     *  last event. Session start/end stamps use the same value so
     *  they always match their events. */
    static long effectiveEventTime(Model.Doc doc, long now) {
        long at = now;
        if (doc != null && !doc.events.isEmpty()) {
            at = Math.max(at,
                    doc.events.get(doc.events.size() - 1).at);
        }
        // Unified bound [0, 4102444800000]: a clock set past 2100
        // or before 1970 never writes an out-of-range event time,
        // and a legacy tail outside the bound is pulled back in.
        return Math.max(0L, Math.min(MAX_TIMESTAMP, at));
    }
    /** True when a data_exported line for this format already
     *  stands at/after the pending export was created, so finishing
     *  a written pending export is idempotent. */
    static boolean hasExportEventSince(Model.Doc doc, String event,
                                       long createdAt) {
        return hasExportEventSince(doc, event, createdAt, null);
    }
    static boolean hasExportEventSince(Model.Doc doc, String event,
                                       long createdAt, String exportId) {
        String format = "text/csv".equals(event) ? "csv"
                : "application/pdf".equals(event) ? "pdf" : "backup";
        String want = "format=" + format;
        String wantId = exportId == null ? null
                : want + ";id=" + exportId;
        for (int i = doc.events.size() - 1; i >= 0; i--) {
            Model.Event e = doc.events.get(i);
            if (!"data_exported".equals(e.type)) continue;
            if (wantId != null) {
                if (wantId.equals(e.detail)) return true;
            } else if (e.at >= createdAt && want.equals(e.detail)) {
                return true;
            }
        }
        return false;
    }
    static Model.Event appendEvent(Model.Doc doc, String type, String sessionId,
                                   String detail, long now) {
        synchronized (Model.Doc.LOCK) {
            return appendEventLocked(doc, type, sessionId, detail, now);
        }
    }
    private static Model.Event appendEventLocked(Model.Doc doc,
            String type, String sessionId, String detail, long now) {
        if (!EVENT_TYPES.contains(type)) {
            throw new IllegalArgumentException("unknown event type: " + type);
        }
        // The event cap is never crossed, live session included:
        // non-essential events stop at the close reserve, and at the
        // cap itself even an essential event is dropped rather than
        // exceeding it (closing the session itself still proceeds in
        // the caller; only the record line is lost, and the reserve
        // makes that unreachable for a session that started legally).
        if (!canAppendEvent(doc, type, detail)) return null;
        Model.Event e = new Model.Event();
        e.seq = doc.events.isEmpty() ? 1 : doc.events.get(doc.events.size() - 1).seq + 1;
        // Event times never run backwards, even after the wall
        // clock is set back: seq order and time order agree, which
        // strict import requires.
        e.at = effectiveEventTime(doc, now);
        e.type = type;
        e.sessionId = sessionId == null ? null
                : normalizeGuidId(sessionId.trim());
        String rawDetail = detail == null ? "" : trimText(detail)
                .replace('\uff1d', '=');
        String cleanDetail = sanitizeDetail(detail == null ? null
                : detail.replace('\uff1d', '='));
        String legacy = canonicalizeLegacyDetail(type, cleanDetail);
        if (legacy != null) cleanDetail = legacy;
        if ("distraction_attempt".equals(type)
                && rawDetail.length() <= 120) {
            // App segment wins over site segment whatever the
            // order, as on Windows; the legacy head-first form
            // must not let a leading site= claim the record.
            String appSeg = null;
            boolean hasSiteSeg = false;
            for (String part : rawDetail.split(";", -1)) {
                if (part.startsWith("app=") && appSeg == null) {
                    appSeg = part;
                }
                if (part.startsWith("site=")) hasSiteSeg = true;
            }
            if (appSeg != null && hasSiteSeg) {
                String pkg = appSeg.substring(4);
                if (pkg.length() > 116) {
                    cleanDetail = "kind=app_too_long";
                } else {
                    String app = canonicalizeAppEntry(pkg);
                    cleanDetail = app != null
                            && app.indexOf('\\') < 0
                            && app.length() <= 116
                            ? "app=" + app : "kind=app_too_long";
                }
            }
        }
        if ("distraction_attempt".equals(type)
                && rawDetail.length() > 120
                && (rawDetail.startsWith("app=")
                        || rawDetail.startsWith("site="))) {
            // Checked on the raw detail: sanitizeDetail truncates
            // to 120 first, and the truncated form can look like a
            // different valid package.
            cleanDetail = rawDetail.startsWith("app=")
                    ? "kind=app_too_long" : "kind=site_too_long";
        } else if (!isCanonicalDetail(type, cleanDetail)) {
            // New records are canonical by construction. A package
            // name in mixed case canonicalises losslessly; anything
            // else non-canonical is recorded without the detail
            // rather than crashing a session close or writing a
            // record export would have to refuse.
            String fixed = null;
            String appSegment = null, siteSegment = null;
            if ("distraction_attempt".equals(type)) {
                for (String seg : rawDetail.split(";", -1)) {
                    if (seg.startsWith("app=") && appSegment == null) {
                        appSegment = seg;
                    }
                    if (seg.startsWith("site=") && siteSegment == null) {
                        siteSegment = seg;
                    }
                }
            }
            if ("distraction_attempt".equals(type)
                    && appSegment != null) {
                // A package name is never silently truncated into a
                // different, valid-looking package: one that cannot
                // fit the 120-char canonical detail is recorded as
                // too long, by kind only. Extra segments after the
                // app value (attempt=...) are ignored, the app stays.
                String pkg = appSegment.substring(4);
                int semi = pkg.indexOf(';');
                if (semi >= 0) pkg = pkg.substring(0, semi);
                if (pkg.length() > 116) {
                    fixed = "kind=app_too_long";
                } else {
                    String app = canonicalizeAppEntry(pkg);
                    if (app != null && app.indexOf('\\') < 0
                            && app.length() <= 116) {
                        fixed = "app=" + app;
                    }
                }
            } else if ("distraction_attempt".equals(type)
                    && siteSegment != null) {
                String siteValue = siteSegment.substring(5);
                int semi = siteValue.indexOf(';');
                if (semi >= 0) siteValue = siteValue.substring(0, semi);
                String site = siteKey(siteValue.trim());
                if (site.length() <= 115 && isValidSiteEntry(site)) {
                    fixed = "site=" + site;
                } else if (rawDetail.length() > 120) {
                    fixed = "kind=site_too_long";
                }
            }
            cleanDetail = fixed != null ? fixed
                    : neutralDetailForAppend(type, cleanDetail);
        }
        e.detail = cleanDetail;
        e.prevHash = doc.events.isEmpty() ? GENESIS
                : doc.events.get(doc.events.size() - 1).hash;
        e.hash = sha256Hex(e.prevHash + "|" + canonical(e));
        doc.events.add(e);
        return e;
    }

    /** Fast sanitized-detail check, allocation-free: the detail is
     *  already in sanitizeDetail or legacySanitizeDetail form. */
    private static boolean detailSanitized(String d) {
        if (d == null || d.length() > 120) return false;
        int n = d.length();
        if (n > 0) {
            char a = d.charAt(0), b = d.charAt(n - 1);
            if (a <= 0x20 || b <= 0x20 || Character.isWhitespace(a)
                    || Character.isWhitespace(b)
                    || Character.isSpaceChar(a)
                    || Character.isSpaceChar(b)) return false;
        }
        for (int i = 0; i < n;) {
            int cp = d.codePointAt(i);
            i += Character.charCount(cp);
            if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)
                    || cp == 0x2028 || cp == 0x2029
                    || isFormatMark(cp)
                    || (cp >= 0xd800 && cp <= 0xdfff)) return false;
        }
        return true;
    }
    /** A stored event session id: absent, a canonical id, or a
     *  GUID in any of its spellings (either case, dashed,
     *  32-hex, braced or parenthesised -- one identity, joined
     *  and normalised). Spaced or free-text ids never verify,
     *  however their hash was computed. */
    private static boolean validEventSessionId(String id) {
        if (id == null) return true;
        return isCanonicalId(normalizeGuidId(id));
    }
    private static String eventHash(MessageDigest md, Model.Event e) {
        return eventHashWithSession(md, e, e.sessionId);
    }
    private static String eventHashWithSession(MessageDigest md,
            Model.Event e, String sessionId) {
        return eventHashWithSessionDetail(md, e, sessionId,
                normalizeDetailGuids(e.type, e.detail));
    }
    private static String eventHashWithSessionDetail(
            MessageDigest md, Model.Event e, String sessionId,
            String detail) {
        md.reset();
        md.update(e.prevHash.getBytes(StandardCharsets.UTF_8));
        md.update((byte) '|');
        String canon = e.seq + "|" + e.at + "|"
                + escapeCanonical(e.type) + "|"
                + escapeCanonical(normalizeGuidId(sessionId)) + "|"
                + escapeCanonical(detail);
        md.update(canon.getBytes(StandardCharsets.UTF_8));
        return hexOf(md.digest());
    }
    private static boolean eventHashMatches(MessageDigest md,
            Model.Event e) {
        if (e.hash == null) return false;
        if (eventHash(md, e).equals(e.hash)) return true;
        // A chain hashed over the raw braced/parenthesised
        // GUID detail spelling verifies as the same event;
        // import then stores the normalised detail.
        if (e.detail != null && !e.detail.equals(
                normalizeDetailGuids(e.type, e.detail))
                && eventHashWithSessionDetail(md, e, e.sessionId,
                        e.detail).equals(e.hash)) return true;
        // Legacy chains hashed the raw session id: GUID upper
        // case or surrounding spaces. Accept those spellings of
        // the same id, never a different id.
        if (e.sessionId != null) {
            String upper = e.sessionId.toUpperCase(Locale.ROOT);
            if (!upper.equals(e.sessionId)
                    && eventHashWithSession(md, e, upper)
                            .equals(e.hash)) return true;
            for (String variant : new String[]{" " + e.sessionId,
                    e.sessionId + " ",
                    " " + e.sessionId + " ",
                    " " + upper, upper + " ",
                    " " + upper + " "}) {
                // Raw legacy form: no GUID folding in the hash.
                md.reset();
                md.update(e.prevHash.getBytes(StandardCharsets.UTF_8));
                md.update((byte) '|');
                String canon = e.seq + "|" + e.at + "|"
                        + escapeCanonical(e.type) + "|"
                        + escapeCanonical(variant) + "|"
                        + escapeCanonical(e.detail);
                md.update(canon.getBytes(StandardCharsets.UTF_8));
                if (hexOf(md.digest()).equals(e.hash)) return true;
            }
            // Raw spelling without folding (the N form, or a
            // mixed-case D form hashed exactly as written).
            md.reset();
            md.update(e.prevHash.getBytes(StandardCharsets.UTF_8));
            md.update((byte) '|');
            String rawCanon = e.seq + "|" + e.at + "|"
                    + escapeCanonical(e.type) + "|"
                    + escapeCanonical(e.sessionId) + "|"
                    + escapeCanonical(e.detail);
            md.update(rawCanon.getBytes(StandardCharsets.UTF_8));
            if (hexOf(md.digest()).equals(e.hash)) return true;
            // Raw upper-case GUID without folding.
            md.reset();
            md.update(e.prevHash.getBytes(StandardCharsets.UTF_8));
            md.update((byte) '|');
            String canon = e.seq + "|" + e.at + "|"
                    + escapeCanonical(e.type) + "|"
                    + escapeCanonical(upper) + "|"
                    + escapeCanonical(e.detail);
            md.update(canon.getBytes(StandardCharsets.UTF_8));
            if (hexOf(md.digest()).equals(e.hash)) return true;
        }
        return false;
    }
    /** Returns the expected seq of the first broken event (always
     *  >= 1, so a forged seq=-1 can never alias the intact -1), or
     *  -1 when the chain is intact. One digest, table hex, no
     *  String.format and no per-event sanitize allocation. */
    static long verifyChain(List<Model.Event> events) {
        return verifyChainFrom(events, 0, GENESIS);
    }
    /** Export-only chain check: a legacy log whose event times
     *  run backwards (written before append clamped) still
     *  verifies here, so the export copy can clamp the times
     *  non-decreasing and re-chain, as SPEC promises. Import
     *  and local integrity stay strict. */
    private static long verifyChainExport(List<Model.Event> events) {
        return verifyChainFrom(events, 0, GENESIS, true);
    }

    /** Incremental chain verification from a previously verified
     *  prefix: checks only events[fromIndex..] against prevHash.
     *  Returns the expected seq of the first broken event, or -1
     *  when the segment is intact. */
    static long verifyChainFrom(List<Model.Event> events, int fromIndex,
                                String prevHash) {
        return verifyChainFrom(events, fromIndex, prevHash, false);
    }
    private static long verifyChainFrom(List<Model.Event> events,
                                        int fromIndex, String prevHash,
                                        boolean allowLegacyTimes) {
        if (events == null || prevHash == null || fromIndex < 0
                || fromIndex > events.size()) {
            return Math.max(1, fromIndex + 1L);
        }
        MessageDigest md;
        try {
            md = MessageDigest.getInstance("SHA-256");
        } catch (Exception e) { throw new IllegalStateException(e); }
        String prev = prevHash;
        long expectSeq = fromIndex + 1L;
        long prevAt = 0;
        for (int i = fromIndex; i < events.size(); i++) {
            Model.Event e = events.get(i);
            if (e == null || e.seq != expectSeq) return expectSeq;
            if (!EVENT_TYPES.contains(e.type)) return expectSeq;
            // Time is part of the record: in range and never
            // running backwards along the chain. The export
            // copy alone tolerates legacy backwards times and
            // clamps them (verifyChainExport).
            if (!allowLegacyTimes && (e.at < 0
                    || e.at > MAX_TIMESTAMP
                    || e.at < prevAt)) return expectSeq;
            if (!validEventSessionId(e.sessionId)) return expectSeq;
            // Detail must be canonical, or a historical legacy
            // spelling: one the export repair converts losslessly,
            // or one whose sanitised form is canonical/convertible
            // (written before bidi stripping, with edge spaces or
            // a trailing noncharacter). A sanitised but
            // non-canonical detail ("ok" on a terminal event,
            // duplicate keys, an unrecognised kind) is a broken
            // chain here, not a document that verifies locally
            // and then strands on export/import.
            if (e.detail == null || e.detail.length() > 4096
                    || (!isCanonicalDetail(e.type, e.detail)
                    && !isCanonicalDetail(e.type,
                            normalizeDetailGuids(e.type, e.detail))
                    && canonicalizeLegacyDetail(e.type, e.detail)
                            == null
                    && !isCanonicalDetail(e.type,
                            sanitizeDetail(e.detail))
                    && canonicalizeLegacyDetail(e.type,
                            sanitizeDetail(e.detail)) == null)) {
                return expectSeq;
            }
            if (!prev.equals(e.prevHash)) return expectSeq;
            if (!eventHashMatches(md, e)) return expectSeq;
            prev = e.hash;
            prevAt = e.at;
            expectSeq++;
        }
        return -1;
    }

    static String lastEventHash(Model.Doc doc) {
        return doc.events.isEmpty() ? GENESIS
                : doc.events.get(doc.events.size() - 1).hash;
    }
    /** Anchor comparison: tail truncation or rollback changes count/hash. */
    static boolean anchorMatches(Model.Doc doc, long anchorCount, String anchorHash) {
        return anchorHash != null && anchorCount == doc.events.size()
                && anchorHash.equals(lastEventHash(doc));
    }
    /** "match": anchor equals the log tail. "prefix": the anchor names an
     *  earlier point of this exact chain — a crash between writing the
     *  data file and rewriting the anchor; the caller accepts it and
     *  rewrites the anchor instead of freezing forever. Anything else
     *  (anchor ahead of the log, or a hash that is not on this chain) is
     *  "mismatch": truncation or rollback. */
    /** Any prefix lag is accepted when the prefix hash is on this
     *  chain, unified with Windows: the hash itself is the proof. */
    static String anchorStatus(Model.Doc doc, long anchorCount, String anchorHash) {
        if (anchorHash == null || anchorCount < 0) return "mismatch";
        if (anchorCount > doc.events.size()) return "mismatch";
        String atCount = anchorCount == 0 ? GENESIS
                : doc.events.get((int) anchorCount - 1).hash;
        if (!anchorHash.equals(atCount)) return "mismatch";
        // A genesis anchor over a non-empty document means the
        // anchor was reset behind the document's back: a mismatch
        // gate, never a quiet prefix rewrite.
        if (anchorCount == 0 && !doc.events.isEmpty()) return "mismatch";
        return anchorCount == doc.events.size() ? "match" : "prefix";
    }
    /** A repeated clock broadcast with no real clock movement behind it:
     *  same session and detail as the last event, moments later, and the
     *  wall/monotonic discrepancy shows the clock did not actually move. */
    static boolean isDuplicateClockEvent(Model.Doc doc, String sessionId,
                                         String detail, long now,
                                         long discrepancySeconds) {
        if (doc.events.isEmpty() || discrepancySeconds > 5) return false;
        Model.Event last = doc.events.get(doc.events.size() - 1);
        String clean = sanitizeDetail(detail);
        String legacy = canonicalizeLegacyDetail("clock_changed", clean);
        if (legacy != null) clean = legacy;
        return "clock_changed".equals(last.type)
                && (sessionId == null ? last.sessionId == null
                        : sessionId.equals(last.sessionId))
                && clean.equals(last.detail)
                && now >= last.at && now - last.at < 120_000L;
    }
    /** Deep snapshot, so background export threads never iterate
     *  the live document. Direct copy: no JSON round-trip cost at
     *  the caps and no strict-load failure on values export
     *  repairs. */
    static Model.Doc snapshotDoc(Model.Doc doc) {
        return Model.copyDoc(doc);
    }
    /** Error text shown to the user never carries a huge value copied
     *  out of an untrusted file. */
    static String truncateForMessage(String text, int max) {
        if (text == null) return "";
        if (text.length() <= max) return text;
        return text.substring(0, graphemeSafeEnd(text, max))
                + "\u2026";
    }
    /** One printable line: no line breaks or controls, truncated without
     *  splitting a surrogate pair. */
    static String pdfLine(String text, int max) {
        if (text == null) return "";
        StringBuilder b = new StringBuilder(text.length());
        for (int i = 0; i < text.length();) {
            int cp = text.codePointAt(i);
            i += Character.charCount(cp);
            if (cp == '\n' || cp == '\r' || cp == '\t' || cp < 0x20
                    || (cp >= 0x7f && cp <= 0x9f)
                    || cp == 0x2028 || cp == 0x2029
                    || isFormatMark(cp)) b.append(' ');
            else b.appendCodePoint(cp);
        }
        String line = b.toString().trim();
        if (line.length() <= max) return line;
        int end = graphemeSafeEnd(line, Math.max(0, max - 1));
        return line.substring(0, end) + "\u2026";
    }
    static long quarantineStampKey(String name, long fallbackModified) {
        if (name != null) {
            int at = name.indexOf(".corrupt-");
            if (at >= 0) {
                String rest = name.substring(at + 9);
                if (rest.length() >= 15
                        && rest.charAt(8) == '-') {
                    try {
                        java.text.SimpleDateFormat fmt =
                                new java.text.SimpleDateFormat(
                                        "yyyyMMdd-HHmmss",
                                        Locale.ROOT);
                        fmt.setLenient(false);
                        return fmt.parse(rest.substring(0, 15))
                                .getTime();
                    } catch (Exception ignored) { }
                }
            }
        }
        return fallbackModified;
    }
    static String quarantineName(String baseName, String stamp, int suffix) {
        String clean = baseName.replaceAll("[^A-Za-z0-9._-]", "_");
        // A quarantined aside must never look like a live
        // precommit aside again, or recovery would revive it.
        clean = clean.replace(".precommit-", ".precommit_");
        return clean + ".corrupt-" + stamp + (suffix <= 0 ? "" : "-" + suffix);
    }
    /** A live precommit aside: carries the marker and is not
     *  quarantined evidence. Quarantined names (old or new
     *  spelling) are never revived or swept as wrapped files. */
    static boolean isLivePrecommitName(String name) {
        return name != null && name.contains(".precommit-")
                && !name.contains(".corrupt-");
    }
    /** Conditional pending clear: only the exact generation and
     *  creation stamp observed when the decision was made may
     *  clear; a newer pending export is never deleted by an
     *  older unconditional clear. Generation 0 means the
     *  decision observed no in-memory pending export. */
    static boolean pendingClearAllowed(long expectedGeneration,
            long currentGeneration, long expectedCreatedAt,
            long currentCreatedAt, boolean hasPendingBytes) {
        if (expectedGeneration == 0) {
            return currentGeneration == 0 && !hasPendingBytes;
        }
        return expectedGeneration == currentGeneration
                && expectedCreatedAt == currentCreatedAt;
    }
    /** Alarm plans carry a sequence assigned under the document
     *  lock; only a plan newer than every executed plan and newer
     *  than any exact-permission barrier may touch AlarmManager,
     *  so a slow older plan never revives a cancelled alarm. */
    static boolean alarmPlanShouldExecute(long seq,
            long lastExecutedSeq, long barrierSeq) {
        return seq > lastExecutedSeq && seq > barrierSeq;
    }
    /** A direct cancel stamps the session with a sequence
     *  taken under the document lock, after every plan built
     *  before it: such a plan must not set that session's
     *  alarms again when it finally executes, while a plan
     *  built after the cancel (a revival, from the current
     *  document) stands. Other sessions are untouched. */
    static boolean alarmPlanSessionCancelled(long planSeq,
            long cancelSeq) {
        return cancelSeq > 0 && planSeq <= cancelSeq;
    }
    /** A pending export load installs only while its own load
     *  token is still current, the generation/creation observed
     *  at load start still stand, no newer bytes exist, and the
     *  payload is still inside its lifetime at install time. */
    static boolean pendingInstallAllowed(long loadToken,
            long currentLoadToken, long observedGeneration,
            long currentGeneration, long observedCreatedAt,
            long currentCreatedAt, boolean hasPendingBytes,
            long headerCreatedAt, long installNow,
            long payloadLength) {
        return loadToken != 0 && loadToken == currentLoadToken
                && observedGeneration == currentGeneration
                && observedCreatedAt == currentCreatedAt
                && !hasPendingBytes
                && pendingExportValid(headerCreatedAt, installNow,
                        payloadLength);
    }
    /** A heartbeat beat is earned only by an evaluation that
     *  actually saw windows with the screen on. */
    static boolean heartbeatBeatAllowed(boolean screenOn,
            boolean blind, boolean sightedEvaluation) {
        return screenOn && !blind && sightedEvaluation;
    }
    /** Update transport follows only the redirect statuses that
     *  name a replacement location; 300/304/305/306 and every
     *  other 3xx refuse even with a Location header. */
    static boolean updateRedirectAllowed(int code) {
        return code == 301 || code == 302 || code == 303
                || code == 307 || code == 308;
    }
    /** Numeric quarantine suffix after the dated stamp (0 when
     *  absent), so same-second pruning/display order by the
     *  suffix number, never lexicographically (-10 after -2). */
    static long quarantineSuffixKey(String name) {
        if (name == null) return 0;
        int from = 0;
        while (true) {
            int at = name.indexOf(".corrupt-", from);
            if (at < 0) return 0;
            String rest = name.substring(at + 9);
            if (rest.length() >= 15 && rest.charAt(8) == '-') {
                boolean stamp = true;
                for (int i = 0; i < 15; i++) {
                    char c = rest.charAt(i);
                    if (i != 8 && (c < '0' || c > '9')) stamp = false;
                }
                if (stamp) {
                    if (rest.length() == 15) return 0;
                    if (rest.charAt(15) != '-') return 0;
                    long v = 0;
                    for (int i = 16; i < rest.length(); i++) {
                        char c = rest.charAt(i);
                        if (c < '0' || c > '9') return 0;
                        v = Math.min(1_000_000_000L, v * 10 + (c - '0'));
                    }
                    return rest.length() > 16 ? v : 0;
                }
            }
            from = at + 1;
        }
    }
    /** Fingerprint of the event prefix an attempt-count cache
     *  was built over: document/list identity, mutation
     *  generation and sampled prefix events. A same-size
     *  replacement or rollback changes it; a plain append does
     *  not, so the tail-only cache stays valid. */
    static long attemptCacheFingerprint(Model.Doc doc, int prefix) {
        if (doc == null || doc.events == null || prefix < 0
                || prefix > doc.events.size()) return 0;
        long h = System.identityHashCode(doc) * 31L
                + System.identityHashCode(doc.events);
        h = h * 31 + doc.mutationGeneration();
        h = h * 31 + prefix;
        int[] spots = {0, prefix / 2, prefix - 1};
        for (int spot : spots) {
            if (spot < 0 || spot >= prefix) continue;
            Model.Event e = doc.events.get(spot);
            h = h * 31 + System.identityHashCode(e);
            h = h * 31 + (e == null ? 0 : (int) (e.seq * 31 + e.at));
            h = h * 31 + (e == null || e.hash == null ? 0
                    : e.hash.hashCode());
            h = h * 31 + (e == null || e.type == null ? 0
                    : e.type.hashCode());
            h = h * 31 + (e == null || e.sessionId == null ? 0
                    : e.sessionId.hashCode());
            h = h * 31 + (e == null || e.detail == null ? 0
                    : e.detail.hashCode());
        }
        return h == 0 ? 1 : h;
    }
    /** A failed reload keeps the live document; only a first
     *  load with nothing live falls back to a fresh document. */
    static Model.Doc docAfterFailedLoad(Model.Doc previous,
            Model.Doc fresh) {
        return previous != null ? previous : fresh;
    }
    /** The anchor acknowledgement already stands as the tail
     *  event: retrying after an anchor-write failure reuses it
     *  instead of appending a duplicate. */
    static boolean anchorAckAlreadyTail(Model.Doc doc,
            String problem) {
        if (doc == null || doc.events.isEmpty()) return false;
        Model.Event tail = doc.events.get(doc.events.size() - 1);
        // Any anchor acknowledgement at the tail counts, even
        // when the reported problem label changed between the
        // failed anchor write and the retry: appending a
        // second acknowledgement for the same tail state
        // would duplicate the record.
        return "manual_edit".equals(tail.type)
                && tail.detail != null
                && tail.detail.matches(
                        "anchor_acknowledged=[a-z0-9_]+");
    }
    /** DNS callback methods that may complete the wait: only
     *  the two outcome methods, never Object methods a proxy
     *  may be asked for while the lookup is in flight. */
    static boolean dnsCallbackCompletes(String method) {
        return "onAnswer".equals(method) || "onError".equals(method);
    }
    /** Install grant binding: the grant names one APK and the
     *  exact hash verified before install; serving re-checks
     *  both, so a swapped file is never handed out. */
    /** Install-grant expiry window: still in the future and
     *  no further out than a grant this app issues (plus a
     *  small clock-skew allowance). A far-future expiry is
     *  corrupt, never a longer grant. */
    static boolean grantExpiryValid(long expiry, long now,
                                    long maxAgeMs) {
        long remain = expiry - now;
        return remain > 0 && remain <= maxAgeMs + 5 * MIN;
    }
    /** DNS answers kept for dialling: enough for happy-eyeballs
     *  variety, bounded so a hostile answer set cannot make
     *  the caller iterate or retain thousands of addresses. */
    static final int MAX_DNS_ADDRESSES = 32;
    static boolean installBindingMatches(String grantName,
            String grantHash, String name, String hash) {
        return grantName != null && grantName.equals(name)
                && grantHash != null && hash != null
                && grantHash.equalsIgnoreCase(hash)
                && grantHash.matches("[0-9a-fA-F]{64}");
    }

    static int countEvents(Model.Doc doc, String sessionId, String type) {
        int n = 0;
        for (Model.Event e : doc.events) {
            if (type.equals(e.type) && sessionId != null
                    && normalizeGuidId(sessionId).equals(
                            normalizeGuidId(e.sessionId))) n++;
        }
        return n;
    }

    /** One pass over the event log, indexed by session. Batch paths
     *  (export, import validation, reports, CSV, PDF) build this once
     *  instead of rescanning every event for every session. */
    static final class SessionEvents {
        final Map<String, Integer> counts = new HashMap<String, Integer>();
        final List<Model.Event> gaps = new ArrayList<Model.Event>();
        final List<Long> restartTimes = new ArrayList<Long>();
        final List<Model.Event> restartEvents = new ArrayList<Model.Event>();
        int cooldownRetries;
        int timingRetries;
        long pauseMinutes, pauseOverrun, breakMinutes, breakLate;
        int startedCount;
        Integer lateStart; // from session_started detail, null if absent/bad
        boolean detailBad; // a counter-bearing detail without its number
        int count(String type) {
            Integer n = counts.get(type);
            return n == null ? 0 : n.intValue();
        }
    }
    static final class EventIndex {
        final Map<String, SessionEvents> bySession =
                new HashMap<String, SessionEvents>();
        // code_attempt markers by exit-request id: count and largest
        // attempt number, per request only, never session-wide.
        final Map<String, Integer> codeAttemptsByReq =
                new HashMap<String, Integer>();
        final Map<String, Integer> codeAttemptMaxByReq =
                new HashMap<String, Integer>();
        int indexedEvents;
        String indexedTailHash;
        // O(1) validation markers: the indexed tail record and
        // the exits tail/size the req-session map was built from.
        // Events are append-only by construction; a replaced or
        // shrunk log changes size or tail identity and rebuilds.
        Model.Event indexedTailEvent;
        String indexedTailType;
        String indexedTailDetail;
        String indexedTailSession;
        long indexedTailAt;
        int indexedExits = -1;
        Model.ExitRequest indexedExitTail;
        Map<String, String> indexedExitSessions =
                new HashMap<String, String>();
        SessionEvents of(String sessionId) {
            SessionEvents se = sessionId == null ? null
                    : bySession.get(normalizeGuidId(sessionId));
            return se != null ? se : EMPTY;
        }
        private static final SessionEvents EMPTY = new SessionEvents();
    }
    /** Detail integer for key=..., or null when absent/malformed. */
    static Integer detailInt(String detail, String... keys) {
        if (detail == null) return null;
        int pos = 0;
        while (pos <= detail.length()) {
            int semi = detail.indexOf(';', pos);
            if (semi < 0) semi = detail.length();
            int eq = detail.indexOf('=', pos);
            if (eq > pos && eq < semi) {
                String k = detail.substring(pos, eq);
                boolean want = false;
                for (String key : keys) if (key.equals(k)) want = true;
                if (want) {
                    String v = detail.substring(eq + 1, semi);
                    int i = v.startsWith("-") ? 1 : 0;
                    if (i >= v.length()) return null;
                    for (int j = i; j < v.length(); j++) {
                        char c = v.charAt(j);
                        if (c < '0' || c > '9') return null;
                    }
                    long n = parseClampedLong(v);
                    return (int) Math.max(-100_000,
                            Math.min(100_000, n));
                }
            }
            if (semi >= detail.length()) break;
            pos = semi + 1;
        }
        return null;
    }
    /** A code-attempt marker counts only in exact canonical form
     *  (or the legacy code_attempt; prefix): spaces around the
     *  attempt number, an invalid req id or an unknown result make
     *  the whole marker ignored, never partially parsed. */
    static boolean isCodeAttemptMarker(String detail) {
        if (detail == null) return false;
        String d = detail.startsWith("code_attempt;")
                ? "kind=" + detail : detail;
        return isCanonicalDetail("exit_requested", d)
                && d.startsWith("kind=code_attempt;");
    }
    private static Map<String, String> reqSessionMap(Model.Doc doc) {
        Map<String, String> map = new HashMap<String, String>();
        for (Model.ExitRequest r : doc.exits) {
            if (r.id != null) {
                map.put(normalizeGuidId(r.id),
                        normalizeGuidId(r.sessionId));
            }
        }
        return map;
    }
    static Model.Event copyEvent(Model.Event e) {
        if (e == null) return null;
        Model.Event c = new Model.Event();
        c.seq = e.seq; c.at = e.at; c.type = e.type;
        c.sessionId = e.sessionId; c.detail = e.detail;
        c.prevHash = e.prevHash; c.hash = e.hash;
        return c;
    }
    static EventIndex indexEvents(Model.Doc doc) {
        synchronized (Model.Doc.LOCK) { return indexEventsLocked(doc); }
    }
    private static EventIndex indexEventsLocked(Model.Doc doc) {
        EventIndex idx = new EventIndex();
        Map<String, String> reqSession = reqSessionMap(doc);
        idx.indexedExitSessions = new HashMap<String, String>(reqSession);
        for (Model.Event e : doc.events) {
            indexEvent(idx, reqSession, e);
        }
        recomputeTimingRetries(idx, doc);
        idx.indexedEvents = doc.events.size();
        idx.indexedTailHash = lastEventHash(doc);
        idx.indexedTailEvent = doc.events.isEmpty() ? null
                : doc.events.get(doc.events.size() - 1);
        if (idx.indexedTailEvent != null) {
            idx.indexedTailType = idx.indexedTailEvent.type;
            idx.indexedTailDetail = idx.indexedTailEvent.detail;
            idx.indexedTailSession = idx.indexedTailEvent.sessionId;
            idx.indexedTailAt = idx.indexedTailEvent.at;
        }
        idx.indexedExits = doc.exits.size();
        idx.indexedExitTail = doc.exits.isEmpty() ? null
                : doc.exits.get(doc.exits.size() - 1);
        return idx;
    }
    /** Stored-index update in O(new tail): appends only the new
     *  events when size and tail-record identity prove the indexed
     *  prefix is the same append-only log; timing retries (derived
     *  from exits, not events) recompute only when the exits tail
     *  or size changed. Anything else rebuilds. */
    static EventIndex updateEventIndex(EventIndex idx, Model.Doc doc) {
        synchronized (Model.Doc.LOCK) { return updateEventIndexLocked(idx, doc); }
    }
    private static EventIndex updateEventIndexLocked(EventIndex idx,
                                                     Model.Doc doc) {
        if (idx == null || idx.indexedEvents > doc.events.size()) {
            return indexEventsLocked(doc);
        }
        Model.Event prefixTail = idx.indexedEvents == 0 ? null
                : doc.events.get(idx.indexedEvents - 1);
        if (prefixTail != idx.indexedTailEvent) {
            return indexEventsLocked(doc);
        }
        if (prefixTail != null
                && (!java.util.Objects.equals(prefixTail.type,
                        idx.indexedTailType)
                    || !java.util.Objects.equals(prefixTail.detail,
                        idx.indexedTailDetail)
                    || !java.util.Objects.equals(prefixTail.sessionId,
                        idx.indexedTailSession)
                    || prefixTail.at != idx.indexedTailAt)) {
            return indexEventsLocked(doc);
        }
        String prefixHash = idx.indexedEvents == 0 ? GENESIS
                : prefixTail.hash;
        if (idx.indexedTailHash != null
                && !idx.indexedTailHash.equals(prefixHash)) {
            return indexEventsLocked(doc);
        }
        boolean exitsChanged = idx.indexedExits != doc.exits.size()
                || idx.indexedExitTail != (doc.exits.isEmpty() ? null
                        : doc.exits.get(doc.exits.size() - 1));
        if (idx.indexedEvents == doc.events.size() && !exitsChanged) {
            return idx;
        }
        Map<String, String> reqSession = null;
        for (int i = idx.indexedEvents; i < doc.events.size(); i++) {
            Model.Event e = doc.events.get(i);
            if (reqSession == null
                    && "exit_requested".equals(e.type)) {
                reqSession = reqSessionMap(doc);
            }
            indexEvent(idx, reqSession, e);
        }
        if (exitsChanged) {
            // A new exit rebinds earlier code-attempt markers
            // only when markers for its id were already counted
            // without it; only then is a rebuild exact.
            if (idx.indexedExits >= 0
                    && doc.exits.size() > idx.indexedExits
                    && !idx.codeAttemptsByReq.isEmpty()) {
                for (int i = idx.indexedExits;
                        i < doc.exits.size(); i++) {
                    Model.ExitRequest r = doc.exits.get(i);
                    if (r.id != null && idx.codeAttemptsByReq
                            .containsKey(normalizeGuidId(r.id))) {
                        return indexEventsLocked(doc);
                    }
                }
            }
            recomputeTimingRetries(idx, doc);
            idx.indexedExitSessions = reqSessionMap(doc);
            idx.indexedExits = doc.exits.size();
            idx.indexedExitTail = doc.exits.isEmpty() ? null
                    : doc.exits.get(doc.exits.size() - 1);
        }
        idx.indexedEvents = doc.events.size();
        idx.indexedTailHash = lastEventHash(doc);
        idx.indexedTailEvent = doc.events.isEmpty() ? null
                : doc.events.get(doc.events.size() - 1);
        if (idx.indexedTailEvent != null) {
            idx.indexedTailType = idx.indexedTailEvent.type;
            idx.indexedTailDetail = idx.indexedTailEvent.detail;
            idx.indexedTailSession = idx.indexedTailEvent.sessionId;
            idx.indexedTailAt = idx.indexedTailEvent.at;
        }
        return idx;
    }
    private static void indexEvent(EventIndex idx,
                                   Map<String, String> reqSession,
                                   Model.Event e) {
        {
            // A reissue marker resets that request's attempt
            // derivation; later attempt markers count from zero.
            if ("exit_requested".equals(e.type) && e.detail != null
                    && e.detail.startsWith("kind=code_reissued;req=")
                    && isCanonicalDetail("exit_requested", e.detail)) {
                String reqId = e.detail.substring(
                        "kind=code_reissued;req=".length());
                String want = reqSession == null ? null
                        : reqSession.get(normalizeGuidId(reqId));
                boolean sessionOk = want == null
                        || e.sessionId == null
                        || e.sessionId.isEmpty()
                        || normalizeGuidId(e.sessionId).equals(want);
                if (sessionOk) {
                    idx.codeAttemptsByReq.put(
                            normalizeGuidId(reqId), 0);
                    idx.codeAttemptMaxByReq.put(
                            normalizeGuidId(reqId), 0);
                }
            }
            // Markers count for their own request when the event
            // session is empty or equals that request's session.
            if ("exit_requested".equals(e.type) && e.detail != null
                    && isCodeAttemptMarker(e.detail)) {
                String rest = e.detail.substring(
                        e.detail.indexOf(";req=") + 5);
                int semi = rest.indexOf(';');
                String reqId = semi >= 0 ? rest.substring(0, semi) : rest;
                String want = reqSession == null ? null
                        : reqSession.get(normalizeGuidId(reqId));
                boolean sessionOk = want == null
                        || e.sessionId == null
                        || e.sessionId.isEmpty()
                        || normalizeGuidId(e.sessionId).equals(want);
                if (sessionOk && isCanonicalId(reqId)) {
                    Integer c = idx.codeAttemptsByReq.get(normalizeGuidId(reqId));
                    idx.codeAttemptsByReq.put(normalizeGuidId(reqId), c == null ? 1 : c + 1);
                    Integer attempt = detailInt(e.detail, "attempt");
                    int av = attempt == null ? 0
                            : Math.max(0, attempt.intValue());
                    Integer cur = idx.codeAttemptMaxByReq.get(normalizeGuidId(reqId));
                    if (cur == null || av > cur) {
                        idx.codeAttemptMaxByReq.put(normalizeGuidId(reqId), av);
                    }
                }
            }
            if (e.sessionId != null) {
                String key = normalizeGuidId(e.sessionId);
                SessionEvents se = idx.bySession.get(key);
                if (se == null) {
                    se = new SessionEvents();
                    idx.bySession.put(key, se);
                }
                Integer n = se.counts.get(e.type);
                se.counts.put(e.type, n == null ? 1 : n + 1);
                if ("tracking_gap".equals(e.type)) se.gaps.add(copyEvent(e));
                else if ("device_restarted".equals(e.type)) {
                    se.restartTimes.add(e.at);
                    se.restartEvents.add(copyEvent(e));
                } else if ("exit_requested".equals(e.type)) {
                    if ("cooldown_retry".equals(e.detail)
                            || "kind=cooldown_retry".equals(e.detail)) {
                        se.cooldownRetries++;
                    }
                } else if ("pause_ended".equals(e.type)) {
                    Integer mins = detailInt(e.detail, "minutes");
                    if (mins == null || mins < 0) se.detailBad = true;
                    else se.pauseMinutes += mins;
                    Integer over = detailInt(e.detail, "over", "overrun");
                    if (over != null && over > 0) se.pauseOverrun += over;
                } else if ("break_ended".equals(e.type)) {
                    Integer mins = detailInt(e.detail, "minutes");
                    if (mins == null || mins < 0) se.detailBad = true;
                    else se.breakMinutes += mins;
                } else if ("break_return_late".equals(e.type)) {
                    Integer mins = detailInt(e.detail, "minutes");
                    if (mins == null || mins < 0) se.detailBad = true;
                    else se.breakLate += mins;
                } else if ("session_started".equals(e.type)) {
                    se.startedCount++;
                    Integer late = detailInt(e.detail, "late");
                    se.lateStart = late == null ? 0
                            : Math.max(0, late.intValue());
                }
            }
        }
    }
    private static void recomputeTimingRetries(EventIndex idx,
                                               Model.Doc doc) {
        for (SessionEvents se : idx.bySession.values()) {
            java.util.Collections.sort(se.restartTimes);
            se.timingRetries = 0;
        }
        // Timing-form retries per session, grouped once: canonical
        // retries are max(marker, timing), never either alone.
        Map<String, List<Model.ExitRequest>> exitsBySession =
                new HashMap<String, List<Model.ExitRequest>>();
        for (Model.ExitRequest r : doc.exits) {
            if (r.sessionId == null) continue;
            String key = normalizeGuidId(r.sessionId);
            List<Model.ExitRequest> list = exitsBySession.get(key);
            if (list == null) {
                list = new ArrayList<Model.ExitRequest>();
                exitsBySession.put(key, list);
            }
            list.add(r);
        }
        for (Map.Entry<String, List<Model.ExitRequest>> e
                : exitsBySession.entrySet()) {
            SessionEvents se = idx.bySession.get(e.getKey());
            if (se == null) {
                se = new SessionEvents();
                idx.bySession.put(e.getKey(), se);
            }
            se.timingRetries = timingCooldownRetries(e.getValue(), e.getKey());
        }
    }

    // ------------------------------------------------------------- scoring
    static final class Deduction {
        final String code; final int amount; final int points; // points negative
        Deduction(String code, int amount, int points) {
            this.code = code; this.amount = amount; this.points = points;
        }
    }
    static final class Scores {
        int focus, integrity;
        final List<Deduction> focusDeductions = new ArrayList<Deduction>();
        final List<Deduction> integrityDeductions = new ArrayList<Deduction>();
    }

    /** Counters are clamped before any multiplication, so a corrupt or
     *  hostile counter can neither overflow nor deduct a positive amount. */
    static int clampCounter(int v) { return Math.max(0, Math.min(100_000, v)); }

    static Scores score(Model.Doc doc, Model.Session s) {
        // One pass for this session only: close/emergency never
        // build a full index over every session and exit.
        EventIndex idx = new EventIndex();
        for (Model.Event e : doc.events) {
            if (s.id != null && normalizeGuidId(s.id).equals(
                    normalizeGuidId(e.sessionId))) {
                indexEvent(idx, null, e);
            }
        }
        SessionEvents se = idx.of(s.id);
        if (se == EventIndex.EMPTY) {
            se = new SessionEvents();
            if (s.id != null) {
                idx.bySession.put(normalizeGuidId(s.id), se);
            }
        }
        java.util.Collections.sort(se.restartTimes);
        List<Model.ExitRequest> mine = new ArrayList<Model.ExitRequest>();
        for (Model.ExitRequest r : doc.exits) {
            if (s.id != null && normalizeGuidId(s.id).equals(
                    normalizeGuidId(r.sessionId))) mine.add(r);
        }
        se.timingRetries = timingCooldownRetries(mine, s.id);
        return score(idx, s);
    }
    static Scores score(EventIndex idx, Model.Session s) {
        return score(idx, s, true, -1);
    }
    /** windowed=false and retriesOverride>=0 exist only to recognise
     *  the other platform's / older builds' integrity form on import;
     *  the canonical score is windowed with marker retries. */
    static Scores score(EventIndex idx, Model.Session s, boolean windowed,
                        int retriesOverride) {
        SessionEvents se = idx.of(s.id);
        Scores out = new Scores();
        int focus = 100;
        int late = clampCounter(s.lateStartMinutes);
        if (late > 0) {
            int p = -Math.min(15, late);
            out.focusDeductions.add(new Deduction("late_start", late, p));
            focus += p;
        }
        int attempts = clampCounter(se.count("distraction_attempt"));
        if (attempts > 0) {
            int p = -Math.min(32, attempts * 4);
            out.focusDeductions.add(new Deduction(
                    "distraction_attempt", attempts, p));
            focus += p;
        }
        int pauseOver = clampCounter(s.pauseOverrunMinutes);
        if (pauseOver > 0) {
            int p = -Math.min(10, pauseOver * 2);
            out.focusDeductions.add(new Deduction("pause_overrun", pauseOver, p));
            focus += p;
        }
        int breakLate = clampCounter(s.breakLateMinutes);
        if (breakLate > 0) {
            int p = -Math.min(10, breakLate * 2);
            out.focusDeductions.add(new Deduction("break_return_late", breakLate, p));
            focus += p;
        }
        // Broken, missed and cancelled never score above 40 (SPEC:
        // session not completed). A cancelled record is never 100.
        if ("broken".equals(s.state) || "missed".equals(s.state)
                || "cancelled".equals(s.state)) {
            if (focus > 40) {
                out.focusDeductions.add(new Deduction("not_completed_cap", 1, 40 - focus));
                focus = 40;
            }
        }
        out.focus = Math.max(0, Math.min(100, focus));

        int integrity = 100;
        integrity += addIntegrity(se.count("permission_lost"), out,
                "permission_lost", -25, 100);
        integrity += addIntegrity(se.count("clock_changed"), out,
                "clock_changed", -25, 100);
        int gaps = clampCounter(countDeductibleGaps(se, s, windowed));
        if (gaps > 0) {
            int p = -Math.min(100, gaps * 15);
            out.integrityDeductions.add(new Deduction("tracking_gap", gaps, p));
            integrity += p;
        }
        integrity += addIntegrity(windowed ? countWindowedRestarts(se, s)
                : se.count("device_restarted"), out,
                "device_restarted", -10, 100);
        integrity += addIntegrity(se.count("manual_edit"), out,
                "manual_edit", -10, 100);
        int retries = clampCounter(retriesOverride >= 0 ? retriesOverride
                : Math.max(se.cooldownRetries, se.timingRetries));
        if (retries > 0) {
            int p = -Math.min(15, retries * 5);
            out.integrityDeductions.add(new Deduction("cooldown_retry", retries, p));
            integrity += p;
        }
        out.integrity = Math.max(0, Math.min(100, integrity));
        return out;
    }

    private static int addIntegrity(int count, Scores out,
                                    String type, int per, int cap) {
        int n = clampCounter(count);
        if (n == 0) return 0;
        int p = (int) Math.max(-Math.min(100, cap), (long) per * n);
        out.integrityDeductions.add(new Deduction(type, n, p));
        return p;
    }

    /** SPEC window for gap/restart deductions, the Windows
     *  formula exactly: [(startedAt or plannedStart) - 5min,
     *  end + 5min], both bounds inclusive. A session that never
     *  started is judged from its planned start. */
    /** Session window end before the +5 grace: a terminal
     *  session's usable endedAt (at or after plannedStart and,
     *  when set, startedAt) stands as the end; a stale endedAt
     *  or a session still open falls back to
     *  max(plannedStart, startedAt) plus the planned minutes
     *  clamped to 0..100000. Zero is the no-session sentinel
     *  (legacy callers with no record): no window bound. */
    static long sessionWindowEnd(Model.Session s) {
        boolean endedUsable = s.isClosed() && s.endedAt != 0
                && s.endedAt >= s.plannedStart
                && (s.startedAt == 0 || s.endedAt >= s.startedAt);
        if (endedUsable) return s.endedAt;
        long base = Math.max(s.plannedStart,
                s.startedAt != 0 ? s.startedAt : s.plannedStart);
        if (base == 0) return 0;
        return base + Math.max(0,
                Math.min(100_000, s.plannedMinutes)) * MIN;
    }
    static boolean inSessionWindow(Model.Session s, long at) {
        long start = s.startedAt != 0 ? s.startedAt : s.plannedStart;
        if (start != 0 && at < start - 5 * MIN) return false;
        long end = sessionWindowEnd(s);
        if (end != 0 && at > end + 5 * MIN) return false;
        return true;
    }
    static int countWindowedRestarts(SessionEvents se, Model.Session s) {
        int n = 0;
        for (Model.Event e : se.restartEvents) {
            if (inSessionWindow(s, e.at)) n++;
        }
        return n;
    }

    /** Gap length in seconds. Events carry seconds=N. */
    // One week of seconds, as on Windows: far beyond any real gap,
    // far below overflow.
    static final long MAX_GAP_SECONDS = 7L * 24 * 3600;
    static long parseGapSeconds(String detail) {
        if (detail == null || !detail.startsWith("seconds=")) return 0;
        String v = detail.substring(8);
        if (v.isEmpty() || (v.length() > 1 && v.charAt(0) == '0')) {
            return 0;
        }
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (c < '0' || c > '9') return 0;
        }
        // Strict canonical gap only, as on Windows: a detail
        // past one week is non-canonical and earns no
        // deduction (append clamps before storing, so a stored
        // event never carries one).
        if (v.length() > 6) return 0;
        long seconds = parseClampedLong(v);
        return seconds > MAX_GAP_SECONDS ? 0 : seconds;
    }
    static long parseClampedLong(String text) {
        boolean negative = text.startsWith("-");
        String digits = negative ? text.substring(1) : text;
        int z = 0;
        while (z + 1 < digits.length() && digits.charAt(z) == '0') z++;
        if (z > 0) digits = digits.substring(z);
        if (digits.length() > 12) return negative ? -MAX_GAP_SECONDS : MAX_GAP_SECONDS;
        long v = Long.parseLong(digits);
        return negative ? -v : v;
    }
    /** Only a gap strictly over two minutes, inside the session window
     *  [start-5min, end+5min], deducts. A gap explained by a device
     *  restart in [gapStart-5min, gapEnd+5min] is not deducted twice. */
    static int countDeductibleGaps(Model.Doc doc, String sessionId) {
        Model.Session s = doc.session(sessionId);
        SessionEvents se = indexEvents(doc).of(sessionId);
        if (s == null) {
            // No session record: window cannot be judged; count by the
            // restart-explanation rule alone (legacy callers/tests).
            s = new Model.Session();
            s.id = sessionId;
        }
        return countDeductibleGaps(se, s);
    }
    static int countDeductibleGaps(SessionEvents se, Model.Session s) {
        return countDeductibleGaps(se, s, true);
    }
    static int countDeductibleGaps(SessionEvents se, Model.Session s,
                                   boolean windowed) {
        // Session window [start-5min, end+5min]; a gap deducts when
        // its interval [at-seconds, at] overlaps that window, not
        // only when its end point lands inside it: a long gap that
        // began before the session and ran into it still counts,
        // and one that ended just after the window closed but
        // covered the session tail counts too.
        long winStart = Long.MIN_VALUE, winEnd = Long.MAX_VALUE;
        if (windowed) {
            long start = s.startedAt != 0 ? s.startedAt : s.plannedStart;
            if (start != 0) winStart = start - 5 * MIN;
            long end = sessionWindowEnd(s);
            if (end != 0) winEnd = end + 5 * MIN;
        }
        int gaps = 0;
        for (Model.Event e : se.gaps) {
            long seconds = parseGapSeconds(e.detail);
            if (seconds <= 120) continue;
            long gapStart = e.at - Math.min(seconds, MAX_GAP_SECONDS) * 1000L;
            if (e.at < winStart || gapStart > winEnd) continue;
            // A restart explains the gap only when it falls inside
            // [gapStart-5min, gapEnd+5min] intersected with the
            // session window. Binary search over the sorted restart
            // times: O(log n) per gap, never a linear scan.
            long lo = Math.max(gapStart - 5 * MIN, winStart);
            long hi = Math.min(e.at + 5 * MIN, winEnd);
            if (!restartExplains(se.restartTimes, lo, hi)) gaps++;
        }
        return gaps;
    }
    private static boolean restartExplains(List<Long> sortedTimes, long lo, long hi) {
        int i = java.util.Collections.binarySearch(sortedTimes, lo);
        if (i < 0) i = -i - 1;
        return i < sortedTimes.size() && sortedTimes.get(i) <= hi;
    }

    /** Retries that landed inside a running cooldown, by request time
     *  (the Windows form). Requests are judged in time order, never
     *  file order. */
    static int timingCooldownRetries(List<Model.ExitRequest> exits,
                                     String sessionId) {
        List<Model.ExitRequest> mine = new ArrayList<Model.ExitRequest>();
        String want = sessionId == null ? null
                : normalizeGuidId(sessionId.trim());
        for (Model.ExitRequest r : exits) {
            if (want != null && want.equals(
                    normalizeGuidId(r.sessionId))) mine.add(r);
        }
        java.util.Collections.sort(mine, new java.util.Comparator<Model.ExitRequest>() {
            @Override public int compare(Model.ExitRequest a, Model.ExitRequest b) {
                int c = Long.compare(a.at, b.at);
                return c != 0 ? c : String.valueOf(
                        normalizeGuidId(a.id)).compareTo(String.valueOf(
                                normalizeGuidId(b.id)));
            }
        });
        int retries = 0, rejections = 0;
        long cooldownUntil = Long.MIN_VALUE;
        for (Model.ExitRequest r : mine) {
            if (r.at < cooldownUntil) retries++;
            if ("rejected".equals(r.decision)) {
                rejections++;
                cooldownUntil = r.at + cooldownMinutes(rejections) * MIN;
            }
        }
        return retries;
    }

    // -------------------------------------------------------- exit evaluator
    static final class Factor {
        final String code; final int delta;
        Factor(String code, int delta) { this.code = code; this.delta = delta; }
    }
    static final class ExitInput {
        String category = "other";
        String consequence = "";
        boolean canDelegate;
        String delegateHow = "";
        boolean knewBefore;
        String reasonText = "";
    }
    static final class ExitContext {
        int sameCategoryRejected7d;
        int completed7d;
        int broken7d;
        int minutesLeft;
    }
    static final class ExitDecision {
        int score;
        boolean approved;
        final List<Factor> factors = new ArrayList<Factor>();
    }

    static final int APPROVE_AT = 45;
    static final int AI_MIN_LOCAL = 20;

    // Concrete harm / deadline / person keywords and vague phrases are
    // the Core sets verbatim (ExitEvaluator.cs). A bare number is not
    // concrete evidence; documented keyword evidence is required.
    private static final String[] CONCRETE_KEYWORDS = {
        "hospital", "doctor", "emergency", "accident", "injured", "sick", "pain",
        "deadline", "appointment", "meeting", "interview", "exam", "flight",
        "train", "bus", "pick up", "pickup", "school", "child", "children",
        "mother", "father", "wife", "husband", "son", "daughter", "family",
        "manager", "client", "boss", "court", "police", "fire", "flood",
        "leak", "broken pipe", "electricity", "medicine", "pharmacy", "urgent",
        "today", "tonight", "hour", "minutes", "waiting", "locked out",
        "مستشفى", "طبيب", "دكتور", "طوارئ", "حادث", "مصاب", "مريض", "ألم", "وجع",
        "موعد", "مواعيد", "اجتماع", "اجتماعات", "مقابلة", "امتحان", "طائرة", "قطار", "مدرسة", "طفل",
        "طبيبة", "أطباء", "مستشفيات", "والدة", "الأم", "الأب", "ساعات", "دقائق",
        "أطفال", "أمي", "أبي", "والدتي", "والدي", "زوجتي", "زوجي", "ابني", "ابنتي",
        "مدير", "عميل", "محكمة", "شرطة", "حريق", "تسريب", "كهرباء", "دواء",
        "صيدلية", "عاجل", "اليوم", "الليلة", "ساعة", "دقيقة", "ينتظر", "منتظر"
    };
    private static final String[] VAGUE_PHRASES = {
        "something", "stuff", "whatever", "maybe", "just because", "bored",
        "tired of this", "not in the mood", "حاجة", "مش عارف", "زهقت", "ملل",
        "مش قادر أكمل", "خلاص كده"
    };

    static final int MAX_ANSWER_CHARS = 2000;

    /** Normalizes answer text before keyword and repetition checks:
     *  lower-case, Arabic tatweel and vowel marks removed, Arabic-Indic
     *  digits folded to ASCII, emoji and symbols stripped. Padding an
     *  answer with emoji or stretched letters cannot fake substance. */
    static String normalizeAnswer(String text) {
        if (text == null) return "";
        // BOM/ZWSP at the start of an answer are removed before
        // evaluation, unified with Windows.
        int lead = 0;
        while (lead < text.length()
                && (text.charAt(lead) == '\ufeff'
                        || text.charAt(lead) == '\u200b')) lead++;
        if (lead > 0) text = text.substring(lead);
        StringBuilder noNon = new StringBuilder(text.length());
        for (int i = 0; i < text.length();) {
            int cp = text.codePointAt(i); i += Character.charCount(cp);
            // Noncharacters separate, never join: hos<FFFE>pital
            // is two fragments, not the keyword hospital.
            if ((cp & 0xfffe) == 0xfffe
                    || (cp >= 0xfdd0 && cp <= 0xfdef)) {
                noNon.append(' ');
                continue;
            }
            noNon.appendCodePoint(cp);
        }
        text = noNon.toString();
        // NFKC folds Arabic presentation forms and full-width letters
        // to their ordinary forms before any matching.
        // NFKC then NFD: a precomposed letter (h with dot below)
        // decomposes so its combining mark strips like a typed
        // h + combining mark; Arabic vowel marks strip below too.
        String low = lowerUnified(normalizeUnified(
                normalizeUnified(text, java.text.Normalizer.Form.NFKC),
                java.text.Normalizer.Form.NFD));
        StringBuilder b = new StringBuilder(low.length());
        for (int i = 0; i < low.length();) {
            int cp = low.codePointAt(i);
            i += Character.charCount(cp);
            if (isFormatMark(cp)) continue;
            if (cp > 0xffff) {
                // Supplementary letters keep their identity;
                // supplementary marks (non-spacing, spacing and
                // enclosing) drop like BMP marks, never split
                // the word they decorate. Astral decimal digits
                // fold to ASCII like Arabic-Indic digits.
                int type = unicode16Type(cp);
                int digit = digitUnified(cp);
                if (digit >= 0) {
                    b.append((char) ('0' + digit));
                } else if (type == Character.NON_SPACING_MARK
                        || type == Character.COMBINING_SPACING_MARK
                        || type == Character.ENCLOSING_MARK) {
                    continue;
                } else if (isLetterOrDigitCp(cp)) {
                    b.appendCodePoint(cp);
                } else {
                    b.append(' ');
                }
                continue;
            }
            char c = (char) cp;
            // Unified diacritic removal: U+064B..U+065F, U+0670,
            // U+08D3..U+08FF, plus tatweel and the older Qur'anic
            // marks U+06D6..U+06ED.
            if (c == '\u0640' || (c >= '\u064b' && c <= '\u065f')
                    || c == '\u0670' || (c >= '\u06d6' && c <= '\u06ed')
                    || (c >= '\u08d3' && c <= '\u08ff')) {
                continue;
            }
            // ZWJ/ZWNJ join, never separate: بالمستشفى written with a
            // ZWNJ is still one word and still matches مستشفى.
            if (c == '\u200c' || c == '\u200d') continue;
            // Combining marks never split a word: \u0130stanbul
            // lower-cases to i + U+0307 and must fold to istanbul,
            // and a decomposed accent folds to its base letter.
            if (unicode16Type(c)
                    == Character.NON_SPACING_MARK) continue;
            // Double-circled digits have no decomposition:
            // U+24F5..U+24FD fold to 1..9, U+24FE to 10.
            if (c >= '\u24f5' && c <= '\u24fd') {
                b.append((char) ('1' + c - '\u24f5'));
                continue;
            }
            if (c == '\u24fe') { b.append("10"); continue; }
            if (c >= '\u0660' && c <= '\u0669') c = (char) ('0' + c - '\u0660');
            else if (c >= '\u06f0' && c <= '\u06f9') c = (char) ('0' + c - '\u06f0');
            // Hamza seats and final-letter variants fold to one form
            // identically on both sides: أ/إ/آ/ٱ -> ا, ؤ -> و,
            // ئ/ى -> ي, ة -> ه. مستشفى and مستشفي are one word;
            // مدرسة and مدرسه are one word.
            if (c == '\u0623' || c == '\u0625' || c == '\u0622' || c == '\u0671') c = '\u0627';
            else if (c == '\u0624') c = '\u0648';
            else if (c == '\u0626' || c == '\u0649') c = '\u064a';
            else if (c == '\u0629') c = '\u0647';
            // Latin letters NFD does not decompose.
            else if (c == '\u00f8') c = 'o';
            else if (c == '\u0111' || c == '\u00f0') c = 'd';
            else if (c == '\u0142') c = 'l';
            else if (c == '\u00e6') { b.append("ae"); continue; }
            else if (c == '\u0153') { b.append("oe"); continue; }
            else if (c == '\u00df') { b.append("ss"); continue; }
            else if (c == '\u00fe') { b.append("th"); continue; }
            // Symbols and punctuation are separators, never glue:
            // "word/word" is two words, emoji make no length at all.
            if (!isLetterOrDigitCp(c)) {
                b.append(' ');
                continue;
            }
            b.append(c);
        }
        // Strip clitics from every word, keywords included (they pass
        // through here too), so بالمستشفى and مستشفى are the same
        // evidence on both platforms.
        StringBuilder out = new StringBuilder(b.length());
        for (String w : b.toString().split(" +")) {
            if (w.isEmpty()) continue;
            w = stripArabicClitics(w);
            if (out.length() > 0) out.append(' ');
            out.append(w);
        }
        return out.toString();
    }
    /** Strips Arabic clitics iteratively, at most four layers, so
     *  وبالمستشفى / وللطفل / فبالمستشفى fold to their stems and
     *  possessive forms fold to the noun: مدرستها -> مدرسه,
     *  أمك/أمي -> ام, أبونا/أبي -> اب, وجعها -> وجع,
     *  مستشفيات -> مستشف, اجتماعات -> اجتماع. Guards, unified:
     *  ال is never stripped when fewer than three letters would
     *  remain (ألم stays الم, والدي never collapses to دي, and دي
     *  or الدي alone is not evidence); a bare one-letter clitic
     *  strips only when at least three letters remain; final ه
     *  (from ة or real) is never stripped, so دقيقة never
     *  collapses to دقيق; final ي strips with a two-letter stem
     *  kept, identically for ي and folded ى. Keywords pass
     *  through the same rule, so both sides agree. */
    /** Short kinship/pain stems the generic clitic guards collapse
     *  or strand: والدتي/والدة -> والده (never دت), لأمي/أمي/الأم
     *  -> ام (never لام), والدي/فالوالدي/لوالدي -> والد,
     *  وألمك/ألمك/الألم -> الم. Only exact stem + possessive forms
     *  match, so أمام/علم/لامع/كتاب are untouched and دي/الدي
     *  alone never becomes evidence. */
    private static String knownArabicStem(String w) {
        // باب is a door, not ب + أب: it never yields اب evidence.
        if ("\u0628\u0627\u0628".equals(w)) return null;
        String core = w;
        // والدة/والدي: the leading و belongs to the stem, it is
        // not a clitic over ال (that collapse made دت).
        if (!core.startsWith("\u0648\u0627\u0644\u062f")) {
        for (int i = 0; i < 3; i++) {
            if (core.startsWith("\u0648\u0627\u0644\u062f")) break;
            if (core.startsWith("\u0644\u0644")
                    && isKnownCoreStart(core.substring(2))) {
                core = core.substring(2);
            } else if (core.startsWith("\u0627\u0644")
                    && isKnownCoreStart(core.substring(2))) {
                core = core.substring(2);
            } else if (core.length() > 1
                    && "\u0648\u0641\u0628\u0643\u0644"
                            .indexOf(core.charAt(0)) >= 0
                    && (core.startsWith("\u0627\u0644", 1)
                            || knownAfterClitics(core.substring(1)))) {
                core = core.substring(1);
            } else break;
        }
        }
        String[] possessive = {"\u0647\u0645\u0627", "\u0647\u0646",
                "\u0647\u0645", "\u0643\u0645\u0627", "\u0643\u0645",
                "\u0643\u0646", "\u0646\u0627", "\u0647\u0627",
                "\u0648\u0646\u0627", "\u0648\u0643", "\u064a",
                "\u0643", "\u0647", ""};
        // والدة / والدتي / والدتها: mother, distinct from والد.
        if (core.equals("\u0648\u0627\u0644\u062f\u0647")) {
            return "\u0648\u0627\u0644\u062f\u0647";
        }
        if (core.startsWith("\u0648\u0627\u0644\u062f\u062a")) {
            String rest = core.substring(5);
            for (String suf : possessive) {
                if (!suf.isEmpty() && rest.equals(suf)) {
                    return "\u0648\u0627\u0644\u062f\u0647";
                }
            }
            return null;
        }
        String[][] stems = {
            {"\u0648\u0627\u0644\u062f", "\u0648\u0627\u0644\u062f"},
            {"\u0627\u0645", "\u0627\u0645"},
            {"\u0627\u0628", "\u0627\u0628"},
            {"\u0627\u0644\u0645", "\u0627\u0644\u0645"}};
        for (String[] stem : stems) {
            if (!core.startsWith(stem[0])) continue;
            String rest = core.substring(stem[0].length());
            for (String suf : possessive) {
                if (rest.equals(suf)) return stem[1];
            }
            return null;
        }
        return null;
    }
    /** True when s is a known stem possibly behind more clitics:
     *  فلأم is ف + ل + أم, so the first clitic strips too and the
     *  result is ام, never لام. */
    private static boolean knownAfterClitics(String s) {
        String core = s;
        for (int i = 0; i < 3; i++) {
            if ("\u0628\u0627\u0628".equals(core)) return false;
            if (isKnownCoreStart(core)) return true;
            if (core.length() > 1
                    && "\u0648\u0641\u0628\u0643\u0644"
                            .indexOf(core.charAt(0)) >= 0) {
                core = core.substring(1);
            } else return false;
        }
        return isKnownCoreStart(core);
    }
    private static boolean isKnownCoreStart(String s) {
        return s.startsWith("\u0648\u0627\u0644\u062f")
                || s.startsWith("\u0627\u0645")
                || s.startsWith("\u0627\u0628")
                || s.startsWith("\u0627\u0644\u0645");
    }
    private static String stripArabicClitics(String w) {
        // Iterate to a fixed point: normalize is idempotent, so a
        // second pass over its own output changes nothing.
        String stem = w;
        for (int pass = 0; pass < 8; pass++) {
            String known = knownArabicStem(stem);
            String next = known != null ? known : stem;
            if (known == null) {
                for (int layer = 0; layer < 4; layer++) {
                    String step = stripOneCliticLayer(next);
                    if (step.equals(next)) break;
                    next = step;
                }
            }
            if (next.equals(stem)) return stem;
            stem = next;
        }
        return stem;
    }
    private static String stripOneCliticLayer(String stem) {
        // لل + stem: the article's alif is contracted away (للمستشفى,
        // للطفل). Remainder must keep at least three letters.
        if (stem.startsWith("\u0644\u0644") && stem.length() - 2 >= 3) {
            return stem.substring(2);
        }
        // و/ف/ب/ك/ل + ال + stem (وال/فال/بال/كال/لال), only when at
        // least three letters remain after ال: والدي would leave
        // دي, so it is left whole.
        if (stem.length() >= 4
                && "\u0648\u0641\u0628\u0643\u0644".indexOf(stem.charAt(0)) >= 0
                && stem.startsWith("\u0627\u0644", 1)) {
            if (stem.length() - 3 >= 3) return stem.substring(3);
            return stem; // never fall through to a bare-clitic strip
        }
        // ال + stem, same three-letter remainder guard: ألم (الم)
        // and الأم (الام) keep their article, الدي stays الدي.
        if (stem.startsWith("\u0627\u0644")) {
            if (stem.length() - 2 >= 3) return stem.substring(2);
            return stem;
        }
        // ة before a possessive pronoun is written ت: مدرستها,
        // مدرستي, طبيبتها fold back to the ة form (مدرسه, طبيبه)
        // instead of losing the noun. Longest pronoun first.
        String[] taPronouns = {"\u062a\u0647\u0645\u0627",
                "\u062a\u0647\u0646", "\u062a\u0647\u0645",
                "\u062a\u0643\u0645", "\u062a\u0643\u0646",
                "\u062a\u0646\u0627", "\u062a\u0647\u0627",
                "\u062a\u0643", "\u062a\u064a"};
        for (String suf : taPronouns) {
            if (stem.length() - suf.length() >= 2 && stem.endsWith(suf)) {
                return stem.substring(0, stem.length() - suf.length())
                        + "\u0647";
            }
        }
        // و inserted before a possessive pronoun after a short stem:
        // أبونا, أبوك, أخوها fold to اب, اخ.
        String[] wawPronouns = {"\u0648\u0647\u0645\u0627",
                "\u0648\u0647\u0646", "\u0648\u0647\u0645",
                "\u0648\u0643\u0645", "\u0648\u0643\u0646",
                "\u0648\u0646\u0627", "\u0648\u0647\u0627",
                "\u0648\u0643"};
        for (String suf : wawPronouns) {
            if (stem.length() - suf.length() >= 2 && stem.endsWith(suf)) {
                return stem.substring(0, stem.length() - suf.length());
            }
        }
        // Possessive pronoun suffix, longest first. A two-letter
        // stem is enough for the short kinship nouns (أمك -> ام);
        // final ه is never stripped (see above).
        String[] suffixes = {"\u0647\u0645\u0627", "\u0647\u0646",
                "\u0647\u0645", "\u0643\u0645", "\u0643\u0646",
                "\u0646\u0627", "\u0646\u064a", "\u0647\u0627",
                "\u0643"};
        for (String suf : suffixes) {
            if (stem.length() - suf.length() >= 2 && stem.endsWith(suf)) {
                return stem.substring(0, stem.length() - suf.length());
            }
        }
        // Sound feminine plural: مستشفيات, اجتماعات, ساعات fold to
        // the singular stem; at least three letters must remain so
        // بنات/ذات never collapse.
        if (stem.length() - 2 >= 3 && stem.endsWith("\u0627\u062a")) {
            return stem.substring(0, stem.length() - 2);
        }
        // Final ي, real or folded from ى, identically: أمي -> ام,
        // مستشفى/مستشفي -> مستشف, والدي -> والد. دي keeps its ي
        // (one-letter stem), so it is never evidence by itself.
        if (stem.length() - 1 >= 2 && stem.endsWith("\u064a")) {
            return stem.substring(0, stem.length() - 1);
        }
        // Bare one-letter clitic without the article (لطفل,
        // بمستشفى), only when a real stem of at least three
        // letters remains. ك is excluded here: كهرباء is a noun,
        // not ك + هرباء (كالمستشفى is handled by the ال rule).
        if (stem.length() - 1 >= 3
                && "\u0648\u0641\u0628\u0644".indexOf(stem.charAt(0)) >= 0
                && stem.charAt(1) >= '\u0627' && stem.charAt(1) <= '\u064a'
                && !stem.substring(1).startsWith("\u0627\u0644")) {
            return stem.substring(1);
        }
        return stem;
    }
    /** Length after normalization, spaces excluded: tatweel, emoji and
     *  symbols cannot manufacture the minimum answer length. */
    static int normalizedLength(String text) {
        String n = normalizeAnswer(text);
        int len = 0;
        for (int i = 0; i < n.length();) {
            int cp = n.codePointAt(i);
            if (cp != ' ') len++;
            i += Character.charCount(cp);
        }
        return len;
    }
    /** Lone surrogates become U+FFFD at input, so a split pair at
     *  a length cap or a pasted fragment never reaches storage,
     *  export or a hash in a form another platform rejects. */
    static String cleanLoneSurrogates(String text) {
        if (text == null) return null;
        StringBuilder b = null;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            boolean lone = false;
            if (Character.isHighSurrogate(c)) {
                lone = i + 1 >= text.length()
                        || !Character.isLowSurrogate(text.charAt(i + 1));
            } else if (Character.isLowSurrogate(c)) {
                lone = i == 0
                        || !Character.isHighSurrogate(text.charAt(i - 1));
            }
            if (lone) {
                if (b == null) {
                    b = new StringBuilder(text.length());
                    b.append(text, 0, i);
                }
                b.append('\ufffd');
            } else if (b != null) {
                b.append(c);
            }
        }
        return b == null ? text : b.toString();
    }
    /** Surrogate-safe truncation; a lone surrogate becomes
     *  U+FFFD, never half a pair and never silently deleted. */
    static String truncateClean(String text, int max) {
        if (text == null || max <= 0) return "";
        if (text.length() > max) {
            text = text.substring(0, graphemeSafeEnd(text, max));
        }
        StringBuilder out = new StringBuilder(Math.min(text.length(), max));
        for (int i = 0; i < text.length() && out.length() < max; i++) {
            char c = text.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < text.length()
                        && Character.isLowSurrogate(text.charAt(i + 1))) {
                    if (out.length() + 2 > max) break;
                    out.append(c).append(text.charAt(i + 1));
                    i++;
                }
                else if (out.length() < max) out.append('\ufffd');
            } else if (!Character.isLowSurrogate(c)) {
                out.append(c);
            } else if (out.length() < max) {
                out.append('\ufffd');
            }
        }
        return out.toString();
    }

    static String capAnswer(String text) {
        if (text == null) return "";
        // Bidi/format marks are cleaned before the cap is measured,
        // so they neither survive nor eat answer length.
        String t = cleanStrictText(stripBidiControls(text));
        if (t.length() <= MAX_ANSWER_CHARS) return t;
        return t.substring(0, graphemeSafeEnd(t, MAX_ANSWER_CHARS));
    }
    /** Word-boundary phrase match on normalized text. A keyword inside a
     *  longer word ("hospitality") does not count; the Arabic definite
     *  article prefix still counts ("المستشفى" matches "مستشفى"). */
    private static final String[] CONCRETE_SUFFIXES = {
        "inations", "ination", "ization", "isation", "izing",
        "ising", "ized", "ised", "ally", "ments", "ment", "ness",
        "ers", "ing", "est", "ies", "ied", "er", "ed", "es", "ly",
        "s", "d"
    };
    private static boolean concreteRightOk(String norm, int end,
                                           String phrase) {
        if (end >= norm.length()
                || !Character.isLetterOrDigit(norm.charAt(end))) {
            return true;
        }
        // English suffixes only (hospitalized, exams); hospitality
        // (ity) and other longer words still do not count. Arabic
        // phrases keep the strict boundary.
        boolean ascii = true;
        for (int i = 0; i < phrase.length(); i++) {
            if (phrase.charAt(i) > 127) { ascii = false; break; }
        }
        if (!ascii || phrase.indexOf(' ') >= 0) return false;
        for (String suf : CONCRETE_SUFFIXES) {
            if (("ies".equals(suf) || "ied".equals(suf))
                    && !phrase.endsWith("y")) continue;
            int e2 = end + suf.length();
            if (e2 <= norm.length()
                    && norm.regionMatches(end, suf, 0, suf.length())
                    && (e2 >= norm.length()
                            || !Character.isLetterOrDigit(
                                    norm.charAt(e2)))) {
                return true;
            }
        }
        return false;
    }
    static boolean containsPhrase(String normalizedText, String phrase) {
        String p = normalizeAnswer(phrase).trim();
        if (p.isEmpty()) return false;
        if (p.endsWith("y") && p.indexOf(' ') < 0) {
            String stem = p.substring(0, p.length() - 1);
            if (containsNormalized(normalizedText, stem + "ies")
                    || containsNormalized(normalizedText, stem + "ied")) {
                return true;
            }
        }
        int from = 0;
        while (true) {
            int at = normalizedText.indexOf(p, from);
            if (at < 0) return false;
            int end = at + p.length();
            boolean leftOk = at == 0
                    || !Character.isLetterOrDigit(normalizedText.charAt(at - 1));
            boolean rightOk = concreteRightOk(normalizedText, end, p);
            if (leftOk && rightOk) return true;
            from = at + 1;
        }
    }

    private static List<String> normalizedKeywords;
    private static List<String> normalizedVague;
    private static synchronized List<String> normalizedList(String[] raw,
                                                            boolean concrete) {
        List<String> cached = concrete ? normalizedKeywords : normalizedVague;
        if (cached != null) return cached;
        cached = new ArrayList<String>();
        for (String k : raw) {
            String n = normalizeAnswer(k).trim();
            if (!n.isEmpty() && !cached.contains(n)) cached.add(n);
        }
        if (concrete) normalizedKeywords = cached;
        else normalizedVague = cached;
        return cached;
    }
    private static boolean containsNormalized(String norm, String phrase) {
        // emergency -> emergencies: the y is replaced, so the
        // phrase itself is not a prefix of the inflected form.
        if (phrase.endsWith("y") && phrase.indexOf(' ') < 0) {
            String stem = phrase.substring(0, phrase.length() - 1);
            if (containsNormalized(norm, stem + "ies")
                    || containsNormalized(norm, stem + "ied")) {
                return true;
            }
        }
        int from = 0;
        while (true) {
            int at = norm.indexOf(phrase, from);
            if (at < 0) return false;
            int end = at + phrase.length();
            boolean leftOk = at == 0
                    || !Character.isLetterOrDigit(norm.charAt(at - 1));
            boolean rightOk = concreteRightOk(norm, end, phrase);
            if (leftOk && rightOk) return true;
            from = at + 1;
        }
    }
    static boolean mentionsConcrete(String text) {
        if (text == null) return false;
        String norm = normalizeAnswer(text);
        for (String k : normalizedList(CONCRETE_KEYWORDS, true)) {
            if (containsNormalized(norm, k)) return true;
        }
        return false;
    }
    static boolean isVague(String text) {
        if (text == null) return true;
        String norm = normalizeAnswer(text);
        boolean vague = false;
        for (String v : normalizedList(VAGUE_PHRASES, false)) {
            if (containsNormalized(norm, v)) { vague = true; break; }
        }
        if (!vague) return false;
        for (String k : normalizedList(CONCRETE_KEYWORDS, true)) {
            if (containsNormalized(norm, k)) return false;
        }
        return true;
    }

    /** Core rule: fewer than 40% distinct words; tiny texts with at most
     *  two distinct words are also mostly repeated. Counted on normalized
     *  text, so emoji, tatweel, diacritics and digit forms cannot hide
     *  repetition. */
    static boolean mostlyRepeated(String text) {
        if (text == null) return true;
        String[] words = normalizeAnswer(text)
                .split(" +");
        List<String> clean = new ArrayList<String>();
        for (String w : words) if (!w.isEmpty()) clean.add(w);
        if (clean.isEmpty()) return false;
        Set<String> uniq = new HashSet<String>(clean);
        if (clean.size() < 6) return uniq.size() <= 2;
        return (double) uniq.size() / clean.size() < 0.4;
    }

    static ExitDecision evaluateExit(ExitInput in, ExitContext ctx) {
        ExitDecision d = new ExitDecision();
        int score = 0;
        int cat = 0;
        if ("health".equals(in.category) || "family".equals(in.category)) cat = 25;
        else if ("work_urgent".equals(in.category)) cat = 15;
        else if ("technical".equals(in.category)) cat = 10;
        if (cat != 0) d.factors.add(new Factor("category_" + in.category, cat));
        score += cat;

        // Oversized text is penalized, never truncated into acceptance:
        // padding past the answer cap counts against the request.
        if ((in.consequence != null && in.consequence.length() > MAX_ANSWER_CHARS)
                || (in.reasonText != null
                        && in.reasonText.length() > MAX_ANSWER_CHARS)
                || (in.delegateHow != null
                        && in.delegateHow.length() > MAX_ANSWER_CHARS)) {
            d.factors.add(new Factor("oversized_text", -30));
            score -= 30;
        }
        String cons = capAnswer(in.consequence);
        if (normalizedLength(cons) < 20 || isVague(cons)) {
            d.factors.add(new Factor("consequence_vague", -15));
            score -= 15;
        } else if (mentionsConcrete(cons)) {
            d.factors.add(new Factor("consequence_concrete", 20));
            score += 20;
        } else {
            d.factors.add(new Factor("consequence_vague", -15));
            score -= 15;
        }

        if (in.canDelegate) {
            d.factors.add(new Factor("someone_else_can_handle", -30));
            score -= 30;
        }
        if (in.knewBefore) {
            d.factors.add(new Factor("knew_before_session", -25));
            score -= 25;
        }
        String reason = capAnswer(in.reasonText);
        if (normalizedLength(reason) < 40 || mostlyRepeated(reason)) {
            d.factors.add(new Factor("reason_too_thin", -20));
            score -= 20;
        }
        int sameCat = clampCounter(ctx.sameCategoryRejected7d);
        if (sameCat > 0) {
            int pts = -Math.min(30, sameCat * 10);
            d.factors.add(new Factor("repeated_category_rejections", pts));
            score += pts;
        }
        if (clampCounter(ctx.completed7d) >= 5) {
            d.factors.add(new Factor("recent_completions", 10));
            score += 10;
        }
        if (clampCounter(ctx.broken7d) >= 2) {
            d.factors.add(new Factor("recent_broken_sessions", -15));
            score -= 15;
        }
        if (ctx.minutesLeft < 10) {
            d.factors.add(new Factor("almost_finished", -20));
            score -= 20;
        }
        // Canonical: the returned score is clamped 0..100; approval
        // is judged on the same clamped value.
        d.score = Math.max(0, Math.min(100, score));
        d.approved = d.score >= APPROVE_AT;
        return d;
    }

    static ExitContext exitContext(Model.Doc doc, String category, int minutesLeft, long now) {
        ExitContext ctx = new ExitContext();
        ctx.minutesLeft = minutesLeft;
        long since = now - 7 * DAY;
        for (Model.ExitRequest r : doc.exits) {
            // Future-dated records never count toward the decision.
            if (r.at >= since && r.at <= now && category.equals(r.category)
                    && "rejected".equals(r.decision)) ctx.sameCategoryRejected7d++;
        }
        for (Model.Session s : doc.sessions) {
            if (s.plannedStart >= since && s.plannedStart <= now) {
                if ("completed".equals(s.state)) ctx.completed7d++;
                if ("broken".equals(s.state)) ctx.broken7d++;
            }
        }
        ctx.sameCategoryRejected7d = clampCounter(ctx.sameCategoryRejected7d);
        ctx.completed7d = clampCounter(ctx.completed7d);
        ctx.broken7d = clampCounter(ctx.broken7d);
        ctx.minutesLeft = Math.max(0, Math.min(100_000, minutesLeft));
        return ctx;
    }

    /** Cooldown after a rejection: 10 min, 20 after the second in a session. */
    static long cooldownMinutes(int rejectionsInSession) {
        if (rejectionsInSession <= 0) return 0;
        return rejectionsInSession == 1 ? 10 : 20;
    }

    /** Score as stored/exported: bounded 0..100, and an approved
     *  decision never carries a score below the approval threshold. */
    static int storedExitScore(int score, boolean approved) {
        int bounded = Math.max(0, Math.min(100, score));
        return approved ? Math.max(APPROVE_AT, bounded) : bounded;
    }
    /** Cooldown remaining, the SPEC formula on both
     *  platforms: min(1200000, max(wall, mono)), each leg
     *  its deadline minus now, floored at zero. No boot or
     *  set-stamp condition discards a leg, so moving either
     *  clock alone neither shortens the wait below the other
     *  remainder nor extends it past the cap. */
    /** "same": both boot counts known and equal. "restarted": both
     *  known and different, or the monotonic clock went backwards
     *  past the anchor (it resets at reboot). "unknown": a boot
     *  count of 0 proves nothing either way. */
    static String bootRelation(int anchorBootCount, int bootCount,
                               long anchorMono, long monoNow) {
        if (anchorBootCount != 0 && bootCount != 0) {
            return anchorBootCount == bootCount ? "same" : "restarted";
        }
        if (anchorMono > 0 && monoNow > 0 && monoNow < anchorMono) {
            return "restarted";
        }
        return "unknown";
    }
    static long cooldownRemainingMs(Model.Session s, long wallNow,
                                    long monoNow, int bootCount) {
        return Math.min(1_200_000L, Math.max(
                cooldownLeg(s.exitCooldownUntil, wallNow),
                cooldownLeg(s.exitCooldownMonoUntil, monoNow)));
    }
    private static long cooldownLeg(long until, long now) {
        if (until <= now) return 0L;
        // Saturating subtraction: an extreme pair is past
        // the cap, never a wrapped negative.
        if (now < 0 && until > Long.MAX_VALUE + now) {
            return 1_200_000L;
        }
        return Math.min(1_200_000L, until - now);
    }
    /** A code is expired when expiry was ever observed (persisted), the
     *  monotonic deadline passed on this boot, or the wall deadline
     *  passed. Turning the clock back never revives an observed expiry. */
    static boolean codeExpired(Model.ExitRequest req, long wallNow,
                               long monoNow, int bootCount) {
        if (req.codeExpiredSeen) return true;
        // A code lives three minutes; one issued before a reboot is
        // dead after it, whatever the wall clock now claims. Turning
        // the clock back across a restart cannot revive it.
        if (req.codeExpiresBootCount != 0 && bootCount != 0
                && bootCount != req.codeExpiresBootCount) {
            // Only a proven different boot kills the code. A zero
            // read is unknown: it must not kill a code issued with
            // a nonzero boot count; the bounded wall/monotonic
            // windows below decide instead.
            return true;
        }
        // A wall clock standing before the issue window (expiry
        // minus the three-minute life) was rolled back, or the
        // device rebooted into a rolled-back clock: the code does
        // not revive, whatever the monotonic reading claims.
        if (req.codeExpiresAt > 0
                && wallNow < req.codeExpiresAt - 3 * MIN - 10_000L) {
            return true;
        }
        if (req.codeExpiresMono > 0 && monoNow > 0) {
            if (monoNow > req.codeExpiresMono) return true;
            // Issued with a three-minute life: a monotonic reading
            // far before the expiry window means the monotonic
            // clock reset (reboot) since issue.
            if (req.codeExpiresMono - monoNow > 3 * MIN + 10_000L) {
                return true;
            }
        }
        return req.codeExpiresAt > 0 && wallNow > req.codeExpiresAt;
    }

    private static final String CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    static String newExitCode(SecureRandom rnd) {
        StringBuilder b = new StringBuilder(8);
        for (int i = 0; i < 8; i++) b.append(CODE_ALPHABET.charAt(rnd.nextInt(CODE_ALPHABET.length())));
        return b.toString();
    }
    static String cleanExitCode(String code) {
        if (code == null) return "";
        String t = trimText(code);
        StringBuilder b = new StringBuilder(t.length());
        for (int i = 0; i < t.length();) {
            int cp = t.codePointAt(i);
            i += Character.charCount(cp);
            if (isFormatMark(cp) || isPrivateUseCp(cp) || cp == 0xfffd
                    || cp <= 0x20
                    || (cp >= 0x7f && cp <= 0x9f)
                    || cp == 0x2028 || cp == 0x2029
                    || (cp >= 0xd800 && cp <= 0xdfff)
                    || Character.isWhitespace(cp)
                    || Character.isSpaceChar(cp)) continue;
            if (cp >= 0xff01 && cp <= 0xff5e) cp -= 0xfee0;
            else if (cp >= 0x24b6 && cp <= 0x24cf) {
                cp = 'A' + (cp - 0x24b6);
            } else if (cp >= 0x24d0 && cp <= 0x24e9) {
                cp = 'a' + (cp - 0x24d0);
            } else if (cp >= 0x2460 && cp <= 0x2468) {
                cp = '1' + (cp - 0x2460);
            } else if (cp == 0x24ea) cp = '0';
            // Mathematical alphanumeric blocks fold letter by
            // letter (never a ligature expansion): each astral
            // letter is the one ASCII letter it impersonates.
            else if (cp >= 0x1d400 && cp <= 0x1d7ff) {
                int folded = foldMathAlnum(cp);
                if (folded > 0) cp = folded;
            }
            b.appendCodePoint(cp);
        }
        return b.toString();
    }
    private static int foldMathAlnum(int cp) {
        // Bold, italic, bold-italic, script, fraktur, double-
        // struck, sans, sans-bold, sans-italic, sans-bold-
        // italic, monospace letter blocks, then digit blocks.
        int[] letterBases = {0x1d400, 0x1d434, 0x1d468, 0x1d49c,
                0x1d504, 0x1d538, 0x1d5a0, 0x1d5d4, 0x1d608,
                0x1d63c, 0x1d670};
        for (int base : letterBases) {
            if (cp >= base && cp < base + 26) {
                return 'A' + (cp - base);
            }
            if (cp >= base + 26 && cp < base + 52) {
                return 'a' + (cp - base - 26);
            }
        }
        int[] digitBases = {0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec,
                0x1d7f6};
        for (int base : digitBases) {
            if (cp >= base && cp < base + 10) {
                return '0' + (cp - base);
            }
        }
        return -1;
    }
    static String hashExitCode(String code) {
        // ASCII-only folding: String.toUpperCase expands ß to SS
        // and ﬀ to FF, which would let four ligatures hash as an
        // eight-letter code. Non-ASCII stays exactly as typed.
        String clean = cleanExitCode(code);
        StringBuilder b = new StringBuilder(clean.length());
        for (int i = 0; i < clean.length(); i++) {
            char c = clean.charAt(i);
            b.append(c >= 'a' && c <= 'z' ? (char) (c - 32) : c);
        }
        return sha256Hex(b.toString());
    }
    static final int MAX_CODE_ATTEMPTS = 5;
    /** Verify order, unified: not_approved (no hash), already_used,
     *  expired/no_expiry, locked, wrong_code. Higher-priority
     *  outcomes are never masked by the attempt lock. */
    static String verifyAndConsumeCode(Model.ExitRequest req, String entered, long now) {
        return verifyAndConsumeCode(req, entered, now, 0, 0);
    }
    static String verifyAndConsumeCode(Model.ExitRequest req, String entered,
                                       long now, long monoNow, int bootCount) {
        if (req == null || !"approved".equals(req.decision)) {
            return "not_approved";
        }
        if (req.codeHash == null) return "not_approved";
        if (!req.codeHash.matches("[0-9a-f]{64}")) return "invalid";
        boolean preLocked = req.codeAttempts >= MAX_CODE_ATTEMPTS;
        if (!preLocked) req.codeAttempts++;
        boolean lastAttempt = req.codeAttempts >= MAX_CODE_ATTEMPTS;
        if (req.codeUsedAt != 0) return "already_used";
        if (req.codeExpiresAt <= 0) {
            req.codeExpiredSeen = true;
            return "expired";
        }
        if (codeExpired(req, now, monoNow, bootCount)) {
            req.codeExpiredSeen = true;
            return "expired";
        }
        if (preLocked) return "locked";
        String enteredClean = cleanExitCode(entered);
        if (enteredClean.length() != 8 || req.codeHash == null) {
            if (req.codeHash == null) return "not_approved";
            return lastAttempt ? "locked" : "wrong_code";
        }
        byte[] expected = req.codeHash.getBytes(StandardCharsets.UTF_8);
        byte[] actual = hashExitCode(entered).getBytes(StandardCharsets.UTF_8);
        if (!MessageDigest.isEqual(expected, actual)) {
            return lastAttempt ? "locked" : "wrong_code";
        }
        req.codeUsedAt = req.codeExpiresAt > 0
                ? Math.min(now, req.codeExpiresAt) : now;
        return "ok";
    }

    // ------------------------------------------------------ encrypted backup
    // Portable backup schema is the Core schema literally: schemaVersion,
    // areas, templates, scheduleRules, sessions (with outcome), events,
    // exitRequests and settings (aiProvider openai-compatible|anthropic|
    // gemini). Unknown, missing or mistyped fields are rejected clearly;
    // nothing is partially or silently imported. Device-local runtime
    // (monotonic anchors, DND state, heartbeat) is not in the backup,
    // matching Windows app-state; it is reconstructed on import.
    // PBKDF2 import bounds unify on the strictest reasonable values:
    // Core allows 100,000..2,000,000 iterations and salt >= 8; Android
    // required salt >= 16. Both exporters write 600,000 and a 16-byte
    // salt, so import accepts 100,000..2,000,000 and salt 16..64 bytes.
    static final int PBKDF2_ITERATIONS = 600_000;
    static final int PBKDF2_MIN_ITERATIONS = 100_000;
    static final int PBKDF2_MAX_ITERATIONS = 2_000_000;
    static final int BACKUP_MIN_SALT_BYTES = 16;
    static final int BACKUP_MAX_SALT_BYTES = 64;
    static final int MIN_PASSPHRASE_CHARS = 12;
    static final int MAX_PASSPHRASE_CHARS = 256;
    static final int MAX_BACKUP_BYTES = 64 * 1024 * 1024;

    static final class BackupSchemaException extends IllegalArgumentException {
        BackupSchemaException(String message) { super(message); }
    }
    private static BackupSchemaException schema(String field) {
        return new BackupSchemaException("backup schema: " + field);
    }

    private static boolean hasLoneSurrogate(char[] text) {
        if (text == null) return false;
        for (int i = 0; i < text.length; i++) {
            char c = text[i];
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= text.length
                        || !Character.isLowSurrogate(text[i + 1])) {
                    return true;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) return true;
        }
        return false;
    }
    /** NFC form of a passphrase, or null when it carries a lone
     *  surrogate (rejected cleanly, never silently converted). */
    /** Passphrase length in runes (code points) after NFC. */
    static int passphraseRunes(char[] passphrase) {
        char[] nfc = nfcPassphrase(passphrase);
        if (nfc == null) return -1;
        int runes = Character.codePointCount(nfc, 0, nfc.length);
        java.util.Arrays.fill(nfc, (char) 0);
        return runes;
    }
    static boolean hasNoncharacter(char[] text) {
        if (text == null) return false;
        String t = new String(text);
        for (int i = 0; i < t.length();) {
            int cp = t.codePointAt(i);
            i += Character.charCount(cp);
            if ((cp & 0xfffe) == 0xfffe
                    || (cp >= 0xfdd0 && cp <= 0xfdef)) return true;
        }
        return false;
    }
    private static char[] nfcPassphrase(char[] passphrase) {
        if (passphrase == null || hasLoneSurrogate(passphrase)) return null;
        return normalizeUnified(new String(passphrase),
                java.text.Normalizer.Form.NFC).toCharArray();
    }
    /** Import length rule, unified: a legacy backup whose
     *  passphrase met the old UTF-16-unit count (short in runes
     *  but at least 12 units) still opens; creation is judged
     *  in runes only (passphraseRunes). */
    static boolean passphraseImportLengthOk(char[] passphrase) {
        char[] nfc = nfcPassphrase(passphrase);
        if (nfc == null) return false;
        int runes = Character.codePointCount(nfc, 0, nfc.length);
        boolean ok = (runes >= MIN_PASSPHRASE_CHARS
                && runes <= MAX_PASSPHRASE_CHARS)
                || (nfc.length >= MIN_PASSPHRASE_CHARS
                && nfc.length <= MAX_PASSPHRASE_CHARS);
        java.util.Arrays.fill(nfc, '\0');
        return ok;
    }
    static byte[] backupExportDoc(Model.Doc doc, char[] passphrase,
                                  SecureRandom rnd) throws Exception {
        return backupExportDoc(doc, passphrase, rnd, false);
    }
    static byte[] backupExportDocOwned(Model.Doc[] holder,
                                       char[] passphrase,
                                       SecureRandom rnd)
            throws Exception {
        // No local may keep the document alive through the
        // export: at composite caps the prepared document
        // must be collectable beside the buffer while the
        // strict verify parses, or the verify OOMs.
        return backupExportDoc(takeDoc(holder), passphrase, rnd,
                true);
    }
    private static Model.Doc takeDoc(Model.Doc[] holder) {
        if (holder == null) return null;
        Model.Doc doc = holder[0];
        holder[0] = null;
        return doc;
    }
    private static byte[] backupExportDoc(Model.Doc doc,
                                          char[] passphrase,
                                          SecureRandom rnd,
                                          boolean owned)
            throws Exception {
        char[] nfc = nfcPassphrase(passphrase);
        int runes = nfc == null ? -1
                : Character.codePointCount(nfc, 0, nfc.length);
        // Creation refuses noncharacters (U+FFFE and family):
        // they do not survive every platform's text handling,
        // so a backup sealed with one may never open elsewhere.
        // Import still opens legacy backups that carry them.
        if (hasNoncharacter(passphrase)) {
            if (nfc != null) java.util.Arrays.fill(nfc, (char)0);
            throw new BackupSchemaException(
                    "backup passphrase contains a noncharacter");
        }
        if (runes < MIN_PASSPHRASE_CHARS
                || runes > MAX_PASSPHRASE_CHARS) {
            if (nfc != null) java.util.Arrays.fill(nfc, (char)0);
            throw new BackupSchemaException(
                    "backup passphrase must be 12..256 characters");
        }
        try {
            // One buffer end to end: header, core JSON written
            // exact-presized behind it, AES-GCM in place, and
            // the self-verify decrypts in place, checks the
            // hash, and re-encrypts in place (same key, nonce
            // and AAD, so the ciphertext is byte-identical).
            // A near-cap CJK document beside the live document
            // therefore holds one 51 MiB array, never core +
            // ciphertext + round-trip copies.
            byte[] salt = new byte[16];
            byte[] nonce = new byte[12];
            rnd.nextBytes(salt);
            rnd.nextBytes(nonce);
            Map<String, Object> header = Json.map();
            header.put("format", "djnproctor-backup");
            header.put("version", 1);
            header.put("kdf", "PBKDF2-HMAC-SHA256");
            header.put("iterations", PBKDF2_ITERATIONS);
            header.put("salt", b64(salt));
            header.put("nonce", b64(nonce));
            byte[] headerBytes = Json.write(header)
                    .getBytes(StandardCharsets.UTF_8);
            Model.Doc prepared = exportableDoc(doc, owned);
            doc = null;
            long coreExact = coreBackupExactBytes(prepared);
            long total = headerBytes.length + 1L + coreExact + 16L;
            if (coreExact > MAX_BACKUP_BYTES - 4096
                    || total > MAX_BACKUP_BYTES) {
                throw new BackupSchemaException(
                        "backup file exceeds 64 MiB");
            }
            Json.Utf8Sink sink = new Json.Utf8Sink(total, true);
            for (byte hb : headerBytes) sink.appendRawByte(hb);
            sink.appendRawByte('\n');
            writePreparedCoreBackup(prepared, sink);
            prepared = null;
            // The prepared document is dead weight beside the
            // buffer during the strict verify below; at
            // composite caps its uncollected remains are the
            // difference between verifying and OOM, so ask
            // for collection before the parse peak.
            if (coreExact > 8L * 1024 * 1024) System.gc();
            // Tag space: filling it makes the sink exact, so
            // toBytes returns the buffer itself.
            for (int i = 0; i < 16; i++) sink.appendRawByte(0);
            byte[] out = sink.toBytes();
            int prefix = headerBytes.length + 1;
            int coreLen = (int) coreExact;
            // Strict self-verify of the exact core bytes, at
            // every size, before anything is sealed: the
            // sectional parse converts and releases one
            // section at a time, so even a composite-cap
            // export never holds the whole tree beside the
            // buffer. A document that would not re-import
            // refuses here instead of writing a corrupt file.
            parseCoreBackupBytes(out, prefix, coreLen);
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(out, prefix, coreLen);
            byte[] expectedHash = md.digest();
            byte[] key = deriveKey(nfc, salt, PBKDF2_ITERATIONS);
            try {
                gcmEncryptInPlace(key, nonce, headerBytes, out,
                        prefix, coreLen);
                // Self-verify in place: tag check, decrypt,
                // hash, re-encrypt (deterministic: the final
                // ciphertext is byte-identical).
                if (!gcmDecryptInPlace(key, nonce, headerBytes,
                        out, prefix, coreLen)) {
                    throw new BackupSchemaException(
                            "backup self-verify failed");
                }
                md.reset();
                md.update(out, prefix, coreLen);
                if (!MessageDigest.isEqual(expectedHash,
                        md.digest())) {
                    throw new BackupSchemaException(
                            "backup self-verify failed");
                }
                gcmEncryptInPlace(key, nonce, headerBytes, out,
                        prefix, coreLen);
            } finally {
                java.util.Arrays.fill(key, (byte) 0);
            }
            return out;
        } finally {
            java.util.Arrays.fill(nfc, (char)0);
        }
    }

    // AES-GCM in place over a slice of a larger buffer. The
    // platform Cipher refuses overlapping in-place GCM and
    // buffers a whole decrypt internally, which is exactly the
    // second near-cap copy the export must not hold; CTR XOR
    // plus GHASH here needs only block scratch. Import still
    // decrypts through the platform Cipher, so any error here
    // would fail the round-trip tests, not ship silently.
    private static byte[] aesBlock(Cipher ecb, byte[] in)
            throws Exception {
        return ecb.doFinal(in);
    }
    private static Cipher aesEcb(byte[] key) throws Exception {
        Cipher c = Cipher.getInstance("AES/ECB/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        return c;
    }
    private static void gcmCtrXor(Cipher ecb, byte[] nonce,
                                  byte[] buf, int off, int len)
            throws Exception {
        // Keystream in 64 KiB counter batches through the
        // platform AES, XORed in place.
        byte[] counters = new byte[65536];
        int pos = off;
        int end = off + len;
        long block = 2;
        while (pos < end) {
            int chunk = Math.min(counters.length, end - pos);
            int blocks = (chunk + 15) / 16;
            for (int b = 0; b < blocks; b++) {
                int at = b * 16;
                System.arraycopy(nonce, 0, counters, at, 12);
                long n = block + b;
                counters[at + 12] = (byte) (n >>> 24);
                counters[at + 13] = (byte) (n >>> 16);
                counters[at + 14] = (byte) (n >>> 8);
                counters[at + 15] = (byte) n;
            }
            byte[] stream = ecb.update(counters, 0, blocks * 16);
            for (int i = 0; i < chunk; i++) {
                buf[pos + i] ^= stream[i];
            }
            pos += chunk;
            block += blocks;
        }
    }
    private static long[] ghashMultiplyLongs(long xh, long xl,
                                             long hh, long hl) {
        long zh = 0, zl = 0, vh = hh, vl = hl;
        for (int i = 0; i < 128; i++) {
            long bit = i < 64 ? (xh >>> (63 - i)) & 1
                    : (xl >>> (127 - i)) & 1;
            if (bit != 0) { zh ^= vh; zl ^= vl; }
            boolean lsb = (vl & 1) != 0;
            vl = (vl >>> 1) | (vh << 63);
            vh = vh >>> 1;
            if (lsb) vh ^= 0xe100000000000000L;
        }
        return new long[]{zh, zl};
    }
    private static long packLong(byte[] b, int off, int avail) {
        long v = 0;
        for (int i = 0; i < 8; i++) {
            v = (v << 8) | (i < avail ? b[off + i] & 0xffL : 0);
        }
        return v;
    }
    private static byte[] gcmTag(Cipher ecb, byte[] nonce,
                                 byte[] aad, byte[] buf, int off,
                                 int len) throws Exception {
        byte[] hBytes = aesBlock(ecb, new byte[16]);
        long hh = packLong(hBytes, 0, 8);
        long hl = packLong(hBytes, 8, 8);
        // 4-bit Shoup table: table[pos][nibble] as hi/lo pairs.
        long[][][] table = new long[32][16][2];
        for (int pos = 0; pos < 32; pos++) {
            for (int bit = 0; bit < 4; bit++) {
                int i = pos * 4 + bit;
                long xh = i < 64 ? 1L << (63 - i) : 0;
                long xl = i < 64 ? 0 : 1L << (127 - i);
                long[] prod = ghashMultiplyLongs(xh, xl, hh, hl);
                int nibbleBit = 1 << (3 - bit);
                for (int n = 0; n < 16; n++) {
                    if ((n & nibbleBit) != 0) {
                        table[pos][n][0] ^= prod[0];
                        table[pos][n][1] ^= prod[1];
                    }
                }
            }
        }
        long sh = 0, sl = 0;
        // AAD then ciphertext blocks, zero padded, then lengths.
        for (int pass = 0; pass < 2; pass++) {
            byte[] data = pass == 0 ? aad : buf;
            int dataOff = pass == 0 ? 0 : off;
            int dataLen = pass == 0 ? aad.length : len;
            for (int p = 0; p < dataLen; p += 16) {
                int avail = Math.min(16, dataLen - p);
                sh ^= packLong(data, dataOff + p,
                        Math.min(8, avail));
                sl ^= packLong(data, dataOff + p + 8,
                        Math.max(0, avail - 8));
                long nh = 0, nl = 0;
                for (int pos = 0; pos < 32; pos++) {
                    long word = pos < 16 ? sh : sl;
                    int nibble = (int) (word >>> (60 - 4 * (pos & 15)))
                            & 15;
                    nh ^= table[pos][nibble][0];
                    nl ^= table[pos][nibble][1];
                }
                sh = nh; sl = nl;
            }
        }
        sh ^= (long) aad.length * 8L;
        sl ^= (long) len * 8L;
        long nh = 0, nl = 0;
        for (int pos = 0; pos < 32; pos++) {
            long word = pos < 16 ? sh : sl;
            int nibble = (int) (word >>> (60 - 4 * (pos & 15))) & 15;
            nh ^= table[pos][nibble][0];
            nl ^= table[pos][nibble][1];
        }
        sh = nh; sl = nl;
        byte[] j0 = new byte[16];
        System.arraycopy(nonce, 0, j0, 0, 12);
        j0[15] = 1;
        byte[] mask = aesBlock(ecb, j0);
        byte[] tag = new byte[16];
        for (int i = 0; i < 8; i++) {
            tag[i] = (byte) ((sh >>> (56 - 8 * i)) ^ mask[i]);
            tag[8 + i] = (byte) ((sl >>> (56 - 8 * i))
                    ^ mask[8 + i]);
        }
        return tag;
    }
    private static void gcmEncryptInPlace(byte[] key, byte[] nonce,
                                          byte[] aad, byte[] buf,
                                          int off, int len)
            throws Exception {
        Cipher ecb = aesEcb(key);
        gcmCtrXor(ecb, nonce, buf, off, len);
        byte[] tag = gcmTag(ecb, nonce, aad, buf, off, len);
        System.arraycopy(tag, 0, buf, off + len, 16);
    }
    private static boolean gcmDecryptInPlace(byte[] key,
                                             byte[] nonce,
                                             byte[] aad, byte[] buf,
                                             int off, int len)
            throws Exception {
        Cipher ecb = aesEcb(key);
        byte[] tag = gcmTag(ecb, nonce, aad, buf, off, len);
        byte[] stored = java.util.Arrays.copyOfRange(buf,
                off + len, off + len + 16);
        if (!MessageDigest.isEqual(tag, stored)) return false;
        gcmCtrXor(ecb, nonce, buf, off, len);
        return true;
    }
    /** Import decrypts in place in the caller's file array
     *  (ownership passes here; the array is zeroed over the
     *  plaintext slice afterwards), so a near-cap backup holds
     *  the file/plaintext once beside the parsed document,
     *  never file + plaintext + document. A failed passphrase
     *  form leaves the ciphertext untouched for the next form:
     *  the tag is verified before any byte is decrypted. */
    static Model.Doc backupImportDoc(byte[] file, char[] passphrase) throws Exception {
        int[] slice = backupImportInPlace(file, passphrase);
        try {
            return parseCoreBackupBytes(file, slice[0], slice[1]);
        } finally {
            java.util.Arrays.fill(file, slice[0],
                    slice[0] + slice[1], (byte) 0);
        }
    }

    private static byte[] backupExportBytes(byte[] plain,
                                            char[] passphrase,
                                            SecureRandom rnd) throws Exception {
        byte[] salt = new byte[16];
        byte[] nonce = new byte[12];
        rnd.nextBytes(salt);
        rnd.nextBytes(nonce);
        Map<String, Object> header = Json.map();
        header.put("format", "djnproctor-backup");
        header.put("version", 1);
        header.put("kdf", "PBKDF2-HMAC-SHA256");
        header.put("iterations", PBKDF2_ITERATIONS);
        header.put("salt", b64(salt));
        header.put("nonce", b64(nonce));
        byte[] headerBytes = Json.write(header).getBytes(StandardCharsets.UTF_8);
        byte[] key = deriveKey(passphrase, salt, PBKDF2_ITERATIONS);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, nonce));
            c.updateAAD(headerBytes);
            int ctLen = c.getOutputSize(plain.length);
            if ((long) headerBytes.length + 1L + ctLen
                    > MAX_BACKUP_BYTES) {
                throw new BackupSchemaException(
                        "backup file exceeds 64 MiB");
            }
            byte[] out = new byte[headerBytes.length + 1 + ctLen];
            System.arraycopy(headerBytes, 0, out, 0, headerBytes.length);
            out[headerBytes.length] = '\n';
            int written = c.doFinal(plain, 0, plain.length, out,
                    headerBytes.length + 1);
            if (written != ctLen) {
                throw new BackupSchemaException(
                        "backup self-verify failed");
            }
            return out;
        } finally {
            java.util.Arrays.fill(key, (byte) 0);
        }
    }

    /** Verifies authentication fully before returning anything; throws on
     *  wrong passphrase or any tampering. Caller must not touch current
     *  data until this returns and the schema has been parsed. */
    private static String backupImportJson(byte[] file, char[] passphrase) throws Exception {
        int[] slice = backupImportInPlace(file, passphrase);
        try {
            return strictUtf8(java.util.Arrays.copyOfRange(
                    file, slice[0], slice[0] + slice[1]));
        } finally {
            java.util.Arrays.fill(file, slice[0],
                    slice[0] + slice[1], (byte) 0);
        }
    }
    /** Returns {offset, length} of the plaintext slice inside
     *  file after in-place decryption. */
    private static int[] backupImportInPlace(byte[] file, char[] passphrase) throws Exception {
        boolean lengthOk = passphraseImportLengthOk(passphrase);
        if (!lengthOk) {
            throw new IllegalArgumentException(
                    "backup passphrase must be 12..256 characters");
        }
        if (file == null || file.length > MAX_BACKUP_BYTES) {
            throw new IllegalArgumentException("backup size");
        }
        int nl = -1;
        for (int i = 0; i < Math.min(file.length, 4097); i++) {
            if (file[i] == '\n') { nl = i; break; }
        }
        if (nl > 4096) {
            throw new IllegalArgumentException("backup header too large");
        }
        if (nl <= 0) throw new IllegalArgumentException("backup header missing");
        byte[] headerBytes = new byte[nl];
        System.arraycopy(file, 0, headerBytes, 0, nl);
        Object parsed = Json.parse(strictUtf8(headerBytes));
        if (!(parsed instanceof Map)) throw new IllegalArgumentException("backup header");
        Map<String, Object> header = Json.obj(parsed);
        if (!"djnproctor-backup".equals(reqString(header, "format", "header.format"))) {
            throw new IllegalArgumentException("not a Djn Proctor backup");
        }
        int headerVersion = reqInt(header, "version", "header.version");
        if (headerVersion > 1) {
            throw new Model.UnsupportedVersionException(
                    "unsupported backup version: " + headerVersion);
        }
        if (headerVersion != 1) {
            throw new IllegalArgumentException("backup version unsupported");
        }
        exactKeys(header, "header", "format", "version", "kdf", "iterations", "salt", "nonce");
        if (!"PBKDF2-HMAC-SHA256".equals(reqString(header, "kdf", "header.kdf"))) {
            throw new IllegalArgumentException("backup kdf unsupported");
        }
        int iterations = reqInt(header, "iterations", "header.iterations");
        if (iterations < PBKDF2_MIN_ITERATIONS || iterations > PBKDF2_MAX_ITERATIONS) {
            throw new IllegalArgumentException("backup iterations out of range");
        }
        byte[] salt = strictB64(reqString(header, "salt", "header.salt"));
        byte[] nonce = strictB64(reqString(header, "nonce", "header.nonce"));
        if (salt.length < BACKUP_MIN_SALT_BYTES || salt.length > BACKUP_MAX_SALT_BYTES
                || nonce.length != 12) {
            throw new IllegalArgumentException("backup params invalid");
        }
        if (file.length - nl - 1 < 16) throw new IllegalArgumentException("backup ciphertext short");
        // Import tries NFC first, then the raw form, then NFD,
        // so backups written before NFC normalisation still
        // open whichever form the user types today.
        char[] nfc = nfcPassphrase(passphrase);
        char[] nfd = null;
        int plainOff = nl + 1;
        int plainLen = file.length - nl - 1 - 16;
        try {
            if (decryptBackupInPlace(file, nl, headerBytes, salt,
                    nonce, iterations, nfc)) {
                return new int[]{plainOff, plainLen};
            }
            if (nfc != null && !java.util.Arrays.equals(nfc,
                    passphrase)
                    && decryptBackupInPlace(file, nl, headerBytes,
                            salt, nonce, iterations, passphrase)) {
                return new int[]{plainOff, plainLen};
            }
            nfd = normalizeUnified(new String(passphrase),
                    java.text.Normalizer.Form.NFD)
                    .toCharArray();
            if (!java.util.Arrays.equals(nfd, passphrase)
                    && !java.util.Arrays.equals(nfd, nfc)
                    && decryptBackupInPlace(file, nl, headerBytes,
                            salt, nonce, iterations, nfd)) {
                return new int[]{plainOff, plainLen};
            }
            throw new javax.crypto.AEADBadTagException(
                    "backup authentication failed");
        } finally {
            if (nfc != null) java.util.Arrays.fill(nfc, '\0');
            if (nfd != null) java.util.Arrays.fill(nfd, '\0');
        }
    }

    private static boolean decryptBackupInPlace(byte[] file, int nl,
                                        byte[] headerBytes, byte[] salt,
                                        byte[] nonce, int iterations,
                                        char[] passphrase) throws Exception {
        byte[] key = deriveKey(passphrase, salt, iterations);
        try {
            return gcmDecryptInPlace(key, nonce, headerBytes,
                    file, nl + 1, file.length - nl - 1 - 16);
        } finally {
            java.util.Arrays.fill(key, (byte) 0);
        }
    }
    static byte[] strictB64(String s) {
        try {
            byte[] out = unb64(s);
            if (!b64(out).equals(s)) {
                throw new IllegalArgumentException("backup base64");
            }
            return out;
        } catch (IllegalArgumentException e) {
            // One clean message; decoder internals never leak.
            throw new IllegalArgumentException("backup base64");
        }
    }
    /** Strict UTF-8: invalid sequences refuse, never replace.
     *  Hand-decoded with the same rules as Json.ByteParser:
     *  overlong forms, encoded surrogates, code points above
     *  U+10FFFF and truncated sequences all refuse. */
    static String strictUtf8(byte[] bytes) {
        if (bytes == null) {
            throw new IllegalArgumentException("backup utf-8");
        }
        char[] chars = new char[bytes.length];
        int n = 0;
        int i = 0;
        while (i < bytes.length) {
            int b0 = bytes[i] & 0xff;
            if (b0 < 0x80) {
                chars[n++] = (char) b0;
                i++;
                continue;
            }
            int cp, extra, min;
            if ((b0 & 0xe0) == 0xc0) {
                cp = b0 & 0x1f; extra = 1; min = 0x80;
            } else if ((b0 & 0xf0) == 0xe0) {
                cp = b0 & 0x0f; extra = 2; min = 0x800;
            } else if ((b0 & 0xf8) == 0xf0) {
                cp = b0 & 0x07; extra = 3; min = 0x10000;
            } else {
                throw new IllegalArgumentException("backup utf-8");
            }
            if (i + extra >= bytes.length) {
                throw new IllegalArgumentException("backup utf-8");
            }
            for (int k = 1; k <= extra; k++) {
                int bx = bytes[i + k] & 0xff;
                if ((bx & 0xc0) != 0x80) {
                    throw new IllegalArgumentException(
                            "backup utf-8");
                }
                cp = (cp << 6) | (bx & 0x3f);
            }
            i += extra + 1;
            if (cp < min || cp > 0x10ffff
                    || (cp >= 0xd800 && cp <= 0xdfff)) {
                throw new IllegalArgumentException("backup utf-8");
            }
            if (cp > 0xffff) {
                chars[n++] = Character.highSurrogate(cp);
                chars[n++] = Character.lowSurrogate(cp);
            } else {
                chars[n++] = (char) cp;
            }
        }
        return new String(chars, 0, n);
    }

    private static byte[] deriveKey(char[] passphrase, byte[] salt, int iterations) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, iterations, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
        } finally { spec.clearPassword(); }
    }

    static String b64(byte[] in) {
        return java.util.Base64.getEncoder().encodeToString(in);
    }
    static byte[] unb64(String s) {
        return java.util.Base64.getDecoder().decode(s);
    }

    // ---- strict Core-schema conversion --------------------------------
    private static void exactKeys(Map<String, Object> m, String field, String... keys) {
        Set<String> want = new HashSet<String>(java.util.Arrays.asList(keys));
        if (!m.keySet().equals(want)) {
            Set<String> extra = new java.util.TreeSet<String>(m.keySet());
            extra.removeAll(want);
            Set<String> missing = new java.util.TreeSet<String>(want);
            missing.removeAll(m.keySet());
            throw schema(field + " fields"
                    + (extra.isEmpty() ? "" : " unknown=" + extra)
                    + (missing.isEmpty() ? "" : " missing=" + missing));
        }
    }
    private static Map<String, Object> reqObject(Object v, String field) {
        if (!(v instanceof Map)) throw schema(field);
        return Json.obj(v);
    }
    private static List<Object> reqArray(Map<String, Object> m, String key, String field) {
        return reqArray(m, key, field, 100_000);
    }
    private static List<Object> reqArray(Map<String, Object> m, String key,
                                         String field, int max) {
        Object v = m.get(key);
        if (!(v instanceof List)) throw schema(field);
        List<Object> out = Json.arr(v);
        if (out.size() > max) throw schema(field + " too large");
        return out;
    }
    /** Unified timestamp bound: epoch ms within years 1970..2100. */
    static final long MAX_TIMESTAMP = 4_102_444_800_000L; // 2100-01-01 UTC, unified
    private static void timestampRange(long v, String field) {
        if (v < 0 || v > MAX_TIMESTAMP) throw schema(field);
    }
    private static String reqString(Map<String, Object> m, String key, String field) {
        return reqString(m, key, field, false);
    }
    private static String reqString(Map<String, Object> m, String key,
                                    String field, boolean allowNewline) {
        Object v = m.get(key);
        if (!(v instanceof String)) throw schema(field);
        String s = (String) v;
        if (s.length() > 100_000) throw schema(field + " too long");
        if (strictTextViolation(s, allowNewline)) {
            throw schema(field + " strict text");
        }
        return s;
    }
    private static String optString(Map<String, Object> m, String key, String field) {
        Object v = m.get(key);
        if (v == null) return null;
        if (!(v instanceof String)) throw schema(field);
        String s = (String) v;
        if (s.length() > 100_000) throw schema(field + " too long");
        if (strictTextViolation(s)) throw schema(field + " strict text");
        return s;
    }
    private static boolean reqBool(Map<String, Object> m, String key, String field) {
        Object v = m.get(key);
        if (!(v instanceof Boolean)) throw schema(field);
        return (Boolean) v;
    }
    private static long reqLong(Map<String, Object> m, String key, String field) {
        Object v = m.get(key);
        // A decimal or exponent lexeme (600000.0, 6e5) is not an integer
        // field, however round its value.
        if (!(v instanceof Json.Num) || !((Json.Num) v).integralLexeme) {
            throw schema(field);
        }
        double d = ((Number) v).doubleValue();
        if (d != Math.floor(d) || d < -9.0e15 || d > 9.0e15) throw schema(field);
        return (long) d;
    }
    private static Long optLong(Map<String, Object> m, String key, String field) {
        if (m.get(key) == null) return null;
        return reqLong(m, key, field);
    }
    private static int reqInt(Map<String, Object> m, String key, String field) {
        long v = reqLong(m, key, field);
        if (v < Integer.MIN_VALUE || v > Integer.MAX_VALUE) throw schema(field);
        return (int) v;
    }
    private static Integer optInt(Map<String, Object> m, String key, String field) {
        if (m.get(key) == null) return null;
        return reqInt(m, key, field);
    }
    private static List<String> reqStringList(Map<String, Object> m, String key, String field) {
        List<String> out = new ArrayList<String>();
        Set<String> seen = new HashSet<String>();
        for (Object o : reqArray(m, key, field, MAX_LIST_ENTRIES)) {
            if (!(o instanceof String) || ((String) o).isEmpty()
                    || ((String) o).length() > 1000
                    || strictTextViolation((String) o)) {
                throw schema(field);
            }
            if (!seen.add((String) o)) {
                throw schema(field + " duplicate entry");
            }
            out.add((String) o);
        }
        return out;
    }
    private static void range(long v, long lo, long hi, String field) {
        if (v < lo || v > hi) throw schema(field);
    }
    private static void oneOf(String v, String field, String... values) {
        for (String x : values) if (x.equals(v)) return;
        throw schema(field);
    }
    private static String reqId(Map<String, Object> m, String key, String field) {
        // A braced or parenthesised GUID joins as the same id:
        // normalise first, then judge the canonical form.
        String id = normalizeGuidId(reqString(m, key, field));
        if (!isCanonicalId(id)) throw schema(field);
        return id;
    }
    private static String optId(Map<String, Object> m, String key, String field) {
        String id = normalizeGuidId(optString(m, key, field));
        if (id != null && !isCanonicalId(id)) throw schema(field);
        return id;
    }
    private static void unique(Set<String> seen, String id, String field) {
        if (!seen.add(id)) throw schema(field + " duplicate id");
    }
    private static List<Object> objects(List<?> in) {
        List<Object> out = new ArrayList<Object>();
        out.addAll(in);
        return out;
    }

    /** Reserved built-in name prefix, any letter case: a user area
     *  or template may never claim it. Real built-ins carry
     *  builtin:<kind> internally and travel by core name. */
    static boolean hasBuiltinPrefix(String name) {
        return name != null && trimText(name).length() >= 8
                && trimText(name).substring(0, 8)
                        .equalsIgnoreCase("builtin:");
    }
    static boolean hasNameControl(String name) {
        if (name == null) return false;
        for (int i = 0; i < name.length();) {
            int cp = name.codePointAt(i);
            int type = unicode16Type(cp);
            // Tag characters, private-use and noncharacters are
            // name controls too: invisible or platform-defined
            // glyphs never carry a name's identity.
            if (type == Character.CONTROL || type == Character.FORMAT
                    || type == Character.LINE_SEPARATOR
                    || type == Character.PARAGRAPH_SEPARATOR
                    || type == Character.PRIVATE_USE
                    || isNameControlCp(cp)
                    || isFormatMark(cp)
                    || (cp >= 0xe0000 && cp <= 0xe0fff)
                    || (cp & 0xfffe) == 0xfffe
                    || (cp >= 0xd800 && cp <= 0xdfff)) return true;
            i += Character.charCount(cp);
        }
        return false;
    }
    /** A stored name is already trimmed: Unicode-space edges
     *  (NBSP, figure space, ideographic space) or a format-mark
     *  edge make it non-canonical, however visible the middle. */
    static boolean hasNameEdgeSpace(String name) {
        if (name == null || name.isEmpty()) return false;
        return !name.equals(trimText(name));
    }
    static List<String> validateTemplateValuesAll(String name, String kind,
            int focus, int brk, int breaks, int pauses, int pauseMax,
            String strictness) {
        List<String> errors = new ArrayList<String>();
        if (name == null || !hasVisibleText(name)
                || !hasLetterOrDigit(name)
                || hasBidiControls(name)
                || hasBuiltinPrefix(name)
                || hasNameControl(name)
                || hasNameEdgeSpace(name)) {
            errors.add("template_name_required");
        }
        if (!java.util.Arrays.asList("exam", "deep", "review", "work",
                "code", "read", "custom").contains(kind)) {
            errors.add("template_kind");
        }
        if (focus < 1 || focus > 1440) errors.add("focus_minutes_range");
        if (brk < 0 || brk > 720) errors.add("break_minutes_range");
        if (breaks < 0 || breaks > 50 || pauses < 0 || pauses > 50
                || pauseMax < 0 || pauseMax > 720) {
            errors.add("negative_limit");
        }
        if (brk == 0 && breaks > 0) errors.add("breaks_without_minutes");
        if (pauses > 0 && pauseMax == 0) errors.add("pauses_without_max");
        if (!java.util.Arrays.asList("standard", "strict", "exam")
                .contains(strictness)) {
            errors.add("strictness");
        }
        if (("exam".equals(strictness) || "exam".equals(kind))
                && (pauses > 0 || breaks > 0)) {
            errors.add("exam_template_no_pause_break");
        }
        if ("exam".equals(kind) && !"exam".equals(strictness)) {
            errors.add("exam_template_strictness");
        }
        long compound = (long) Math.max(0, focus)
                * (Math.max(0, breaks) + 1L)
                + (long) Math.max(0, brk) * Math.max(0, breaks)
                + (long) Math.max(0, pauseMax) * Math.max(0, pauses);
        if (compound > 10080L) {
            errors.add("template_composite_minutes");
        }
        if (name != null && name.length() > 5000) {
            errors.add("template_name_too_long");
        }
        return errors;
    }
    static String validateTemplateValues(String name, String kind, int focus, int brk,
                                         int breaks, int pauses, int pauseMax,
                                         String strictness) {
        List<String> errors = validateTemplateValuesAll(name, kind,
                focus, brk, breaks, pauses, pauseMax, strictness);
        if (errors.isEmpty()) return null;
        StringBuilder b = new StringBuilder();
        for (String e : errors) {
            if (b.length() > 0) b.append(',');
            b.append(e);
        }
        return b.toString();
    }
    static boolean isStandardBuiltinTemplateId(String id) {
        return builtinCoreName(id) != null;
    }
    static boolean hasReservedBuiltinTemplateId(String id) {
        if (id == null || isStandardBuiltinTemplateId(id)) return false;
        String low = id.toLowerCase(Locale.ROOT);
        return low.startsWith("builtin-") || low.startsWith("builtin:")
                || low.startsWith("builtin_");
    }

    private static String builtinCoreName(String id) {
        if ("builtin-exam".equals(id)) return "Exam simulation";
        if ("builtin-deep".equals(id)) return "مذاكرة عميقة";
        if ("builtin-review".equals(id)) return "Review";
        if ("builtin-work".equals(id)) return "Work";
        if ("builtin-code".equals(id)) return "Programming";
        if ("builtin-read".equals(id)) return "Reading";
        return null;
    }
    private static String builtinKindForId(String id) {
        return id != null && id.startsWith("builtin-") ? id.substring(8) : null;
    }

    /** Reasons as stored in a backup: sanitized, at most 50 x 300. */
    static List<String> sanitizeReasonsForBackup(List<String> reasons) {
        List<String> out = new ArrayList<String>();
        if (reasons == null) return out;
        for (String r : reasons) {
            if (out.size() >= 50) break;
            String mapped = "pending-decision".equals(r)
                    ? "pending_interrupted" : r;
            List<String> one = sanitizeAiReasons(
                    java.util.Collections.singletonList(mapped));
            for (String x : one) {
                if (!out.contains(x) && out.size() < 50) out.add(x);
            }
        }
        return out;
    }
    /** Import event time never runs behind the imported chain tail. */
    static long dataImportedAt(Model.Doc doc, long now) {
        long last = doc.events.isEmpty() ? 0
                : doc.events.get(doc.events.size() - 1).at;
        return Math.max(now, last);
    }

    /** A copy of the document made exportable without touching the
     *  live one. The UI no longer creates orphans, but records left
     *  by older builds must still back up: missing areas/templates
     *  become explicit recovered placeholders, a missing rule/exit
     *  link is detached, an edited built-in template becomes a
     *  custom template (edits preserved, never silently reset),
     *  counters and scores are derived from the event log, and
     *  event details are stripped of bidi/control characters with
     *  the chain recomputed. Import stays strict; only export
     *  repairs, and only on the copy. */
    private static String normExportId(String id) {
        return id == null ? null : normalizeGuidId(id.trim());
    }
    private static String freshExportId(Set<String> used) {
        String fresh = Model.newId();
        while (used.contains(fresh)) fresh = Model.newId();
        used.add(fresh);
        return fresh;
    }
    private static void rechainEvents(Model.Doc d) {
        String prev = GENESIS;
        for (Model.Event e : d.events) {
            e.prevHash = prev;
            e.hash = sha256Hex(prev + "|" + canonical(e));
            prev = e.hash;
        }
    }
    private static boolean convertNeutralEvent(Model.Doc d,
            String type, String sessionId, String detail, long at) {
        String[] neutral = {"data_exported", "data_imported",
            "ai_linked", "ai_unlinked", "session_scheduled",
            "session_locked", "checkin_started"};
        Model.Event best = null;
        int bestRank = Integer.MAX_VALUE;
        for (Model.Event e : d.events) {
            boolean isNeutral = false;
            for (String t : neutral) if (t.equals(e.type)) isNeutral = true;
            if (!isNeutral) continue;
            int rank = sessionId != null
                    && normalizeGuidId(sessionId).equals(
                            normalizeGuidId(e.sessionId)) ? 0
                    : e.sessionId == null ? 1 : 2;
            if (rank < bestRank) { bestRank = rank; best = e; }
        }
        if (best == null) return false;
        int atIndex = d.events.indexOf(best);
        best.type = type;
        best.sessionId = sessionId;
        best.detail = detail;
        // The converted line keeps the log's time order: its
        // stamp clamps between its neighbours, never breaking
        // the non-decreasing chain the import requires.
        long lo = atIndex > 0 ? d.events.get(atIndex - 1).at : 1;
        long hi = atIndex + 1 < d.events.size()
                ? d.events.get(atIndex + 1).at : MAX_TIMESTAMP;
        best.at = Math.max(lo, Math.min(hi, Math.max(1, at)));
        rechainEvents(d);
        return true;
    }
    /** Emergency line at the cap, in place: a neutral line, a
     *  distraction/manual line, or the session's own
     *  session_broken line converts where it stands. The slot
     *  whose neighbours bracket the session's endedAt is
     *  preferred and the converted line is stamped endedAt, so
     *  the exported file passes the strict emergency-time
     *  check with the chain order intact; any other slot is
     *  relocated by normalizeEmergencyEvents. */
    private static boolean convertEmergencySlot(Model.Doc d,
            Model.Session s) {
        String[][] tiers = {
            {"data_exported", "data_imported", "ai_linked",
             "ai_unlinked", "session_scheduled", "session_locked",
             "checkin_started"},
            {"distraction_attempt", "manual_edit"}};
        long target = Math.max(1, s.endedAt);
        for (int pass = 0; pass < 2; pass++) {
            for (String[] tier : tiers) {
                for (int i = 0; i < d.events.size(); i++) {
                    Model.Event e = d.events.get(i);
                    boolean inTier = false;
                    for (String t : tier) {
                        if (t.equals(e.type)) inTier = true;
                    }
                    if (!inTier) continue;
                    long lo = i > 0 ? d.events.get(i - 1).at : 0;
                    long hi = i + 1 < d.events.size()
                            ? d.events.get(i + 1).at
                            : MAX_TIMESTAMP;
                    boolean brackets = lo <= target && target <= hi;
                    if (pass == 0 && !brackets) continue;
                    e.type = "emergency_bypass";
                    e.sessionId = s.id;
                    e.detail = "";
                    if (brackets) e.at = target;
                    rechainEvents(d);
                    return true;
                }
            }
            for (int i = 0; i < d.events.size(); i++) {
                Model.Event e = d.events.get(i);
                if ("session_broken".equals(e.type)
                        && normalizeGuidId(s.id).equals(
                                normalizeGuidId(e.sessionId))) {
                    long lo = i > 0 ? d.events.get(i - 1).at : 0;
                    long hi = i + 1 < d.events.size()
                            ? d.events.get(i + 1).at
                            : MAX_TIMESTAMP;
                    if (pass == 0 && !(lo <= target
                            && target <= hi)) continue;
                    e.type = "emergency_bypass";
                    e.detail = "";
                    if (lo <= target && target <= hi) e.at = target;
                    rechainEvents(d);
                    return true;
                }
            }
        }
        return false;
    }
    /** Every emergency line is stamped its session's endedAt
     *  on the export copy, relocated to the endedAt position
     *  when its slot does not bracket it, renumbered and
     *  re-chained: the file strict import (and Windows)
     *  accepts, chain order non-decreasing throughout. */
    private static void normalizeEmergencyEvents(Model.Doc d) {
        Map<String, Model.Session> byId =
                new HashMap<String, Model.Session>();
        for (Model.Session s : d.sessions) {
            byId.put(normalizeGuidId(s.id), s);
        }
        boolean changed = false;
        for (int i = 0; i < d.events.size(); i++) {
            Model.Event e = d.events.get(i);
            if (!"emergency_bypass".equals(e.type)
                    || e.sessionId == null) continue;
            Model.Session owner = byId.get(
                    normalizeGuidId(e.sessionId));
            if (owner == null) continue;
            long target = owner.endedAt;
            if (target < 1) {
                target = Math.max(1, e.at);
                owner.endedAt = target;
            }
            if (e.at == target) continue;
            d.events.remove(i);
            int insert = d.events.size();
            for (int j = 0; j < d.events.size(); j++) {
                if (d.events.get(j).at > target) {
                    insert = j;
                    break;
                }
            }
            e.at = target;
            d.events.add(insert, e);
            changed = true;
            i = -1; // restart: positions moved
        }
        if (changed) {
            long seq = 1;
            for (Model.Event e : d.events) e.seq = seq++;
            rechainEvents(d);
            d.invalidateIndexes();
        }
    }
    static Model.Doc exportableDoc(Model.Doc doc) {
        return exportableDoc(doc, false);
    }
    private static Model.Doc exportableDoc(Model.Doc doc,
                                           boolean owned) {
        // Explicit caps for every collection, checked before
        // any repair work: an over-cap document refuses by
        // name instead of exporting a file strict import
        // would reject (or repairing at unbounded cost).
        if (doc != null) {
            if (doc.areas.size() > MAX_AREAS) {
                throw schema("areas cap");
            }
            if (doc.templates.size() > MAX_TEMPLATES) {
                throw schema("templates cap");
            }
            if (doc.rules.size() > MAX_RULES) {
                throw schema("scheduleRules cap");
            }
            if (doc.sessions.size() > MAX_SESSIONS) {
                throw schema("sessions cap");
            }
            if (doc.events.size() > MAX_EVENTS) {
                throw schema("events cap");
            }
            if (doc.exits.size() > MAX_EXITS) {
                throw schema("exitRequests cap");
            }
        }
        if (doc == null || verifyChainExport(doc.events) != -1) {
            throw schema("events integrity chain broken");
        }
        Model.Doc d = owned ? doc : snapshotDoc(doc);
        for (Model.Session s : d.sessions) {
            // Unified decision: any live session, check-in included,
            // refuses export on both platforms.
            if (isLiveState(s.state)) {
                throw schema("sessions live session cannot be exported; "
                        + "close it first");
            }
        }
        // Legacy local text is repaired to strict form on the copy
        // (Unicode-space edges trimmed, format marks removed), so
        // anything Android exports Windows imports and re-exports.
        for (Model.Area a : d.areas) {
            a.name = cleanStrictText(stripNameControls(a.name));
            a.goal = cleanStrictText(stripNameControls(a.goal));
        }
        for (Model.Template t : d.templates) {
            t.name = cleanStrictText(stripNameControls(t.name));
        }
        for (Model.ScheduleRule r : d.rules) {
            r.goalText = cleanStrictText(stripNameControls(r.goalText));
        }
        for (Model.Session x : d.sessions) {
            x.goalText = cleanStrictText(stripNameControls(x.goalText));
            x.doneCount = cleanStrictText(x.doneCount);
            x.doneUnit = cleanStrictText(x.doneUnit);
            x.stuckPoint = cleanStrictText(x.stuckPoint, true);
            x.note = cleanStrictText(x.note, true);
        }
        for (Model.ExitRequest r : d.exits) {
            r.consequence = truncateClean(
                    cleanStrictText(r.consequence, true), 100_000);
            r.delegateHow = truncateClean(
                    cleanStrictText(r.delegateHow), 100_000);
            r.reasonText = truncateClean(
                    cleanStrictText(r.reasonText, true), 100_000);
            if (r.reasons != null) {
                List<String> cleaned = new ArrayList<String>();
                for (String reason : r.reasons) {
                    String mapped = "pending-decision".equals(reason)
                            ? "pending_interrupted" : reason;
                    String c = truncateClean(
                            cleanStrictText(mapped), 300);
                    if (c != null && !c.isEmpty()
                            && !cleaned.contains(c)) cleaned.add(c);
                }
                r.reasons = cleaned;
            }
        }
        if (d.settings != null) {
            d.settings.aiModel = cleanStrictText(d.settings.aiModel);
            d.settings.aiBaseUrl = cleanStrictText(d.settings.aiBaseUrl);
            if (d.settings.aiModel != null
                    && d.settings.aiModel.isEmpty()) {
                d.settings.aiModel = null;
            }
            if (d.settings.aiBaseUrl != null
                    && d.settings.aiBaseUrl.isEmpty()) {
                d.settings.aiBaseUrl = null;
            }
        }
        // GUID references print lower-case in any letter case they
        // were stored or referenced in.
        for (Model.Area a : d.areas) a.id = normExportId(a.id);
        for (Model.Template t : d.templates) t.id = normExportId(t.id);
        for (Model.ScheduleRule r : d.rules) {
            r.id = normExportId(r.id);
            r.areaId = normExportId(r.areaId);
            r.templateId = normExportId(r.templateId);
        }
        for (Model.Session x : d.sessions) {
            x.id = normExportId(x.id);
            x.areaId = normExportId(x.areaId);
            x.templateId = normExportId(x.templateId);
            x.scheduleRuleId = normExportId(x.scheduleRuleId);
            x.exitRequestId = normExportId(x.exitRequestId);
            x.rescheduledFromId = normExportId(x.rescheduledFromId);
            if (x.scheduleRuleId != null && x.scheduleRuleId.isEmpty()) x.scheduleRuleId = null;
            if (x.exitRequestId != null && x.exitRequestId.isEmpty()) x.exitRequestId = null;
            if (x.rescheduledFromId != null && x.rescheduledFromId.isEmpty()) x.rescheduledFromId = null;
        }
        for (Model.ExitRequest r : d.exits) {
            r.id = normExportId(r.id);
            r.sessionId = normExportId(r.sessionId);
        }
        for (Model.Event e : d.events) {
            e.sessionId = normExportId(e.sessionId);
            if (e.sessionId != null && e.sessionId.isEmpty()) e.sessionId = null;
            if (e.detail != null && (e.detail.contains(";req=")
                    || e.detail.contains(";from=")
                    || e.detail.contains(";id="))) {
                // A braced or parenthesised GUID in a detail
                // reference joins and prints normalised, in
                // every position.
                java.util.regex.Matcher gm = java.util.regex.Pattern
                        .compile(";(req|from|id)=([^;]+)")
                        .matcher(e.detail);
                StringBuffer fixed = new StringBuffer();
                while (gm.find()) {
                    String low = normalizeGuidId(gm.group(2));
                    gm.appendReplacement(fixed,
                            java.util.regex.Matcher.quoteReplacement(
                                    ";" + gm.group(1) + "=" + low));
                }
                gm.appendTail(fixed);
                e.detail = fixed.toString();
            }
        }
        // Duplicate terminal events detach past the first, as
        // on Windows: the export never produces a file its own
        // import refuses for a doubled close. The copy rechains.
        {
            Set<String> seenTerminal = new HashSet<String>();
            boolean detached = false;
            for (Model.Event e : d.events) {
                if (e.sessionId == null) continue;
                if (!"session_completed".equals(e.type)
                        && !"session_broken".equals(e.type)
                        && !"session_missed".equals(e.type)
                        && !"session_cancelled".equals(e.type)
                        && !"emergency_bypass".equals(e.type)) {
                    continue;
                }
                if (!seenTerminal.add(e.sessionId + "|" + e.type)) {
                    e.sessionId = null;
                    detached = true;
                }
            }
            if (detached) {
                String prev = GENESIS;
                for (Model.Event e : d.events) {
                    e.prevHash = prev;
                    e.hash = sha256Hex(prev + "|" + canonical(e));
                    prev = e.hash;
                }
            }
        }
        // Nonstandard builtin-prefixed template ids rename to a
        // fresh GUID before canonical checks (builtin:foo is not
        // canonical), references re-pointed, so a local document
        // never strands on export/import.
        {
            Map<String, String> earlyRemap =
                    new HashMap<String, String>();
            Set<String> usedIds = new HashSet<String>();
            for (Model.Template t : d.templates) usedIds.add(t.id);
            for (Model.Template t : d.templates) {
                if (hasReservedBuiltinTemplateId(t.id)) {
                    String fresh = Model.newId();
                    while (usedIds.contains(fresh)) fresh = Model.newId();
                    usedIds.add(fresh);
                    earlyRemap.put(t.id, fresh);
                    t.id = fresh;
                    t.builtin = false;
                }
            }
            if (!earlyRemap.isEmpty()) {
                for (Model.ScheduleRule r : d.rules) {
                    String m = earlyRemap.get(r.templateId);
                    if (m != null) r.templateId = m;
                }
                for (Model.Session x : d.sessions) {
                    String m = earlyRemap.get(x.templateId);
                    if (m != null) x.templateId = m;
                }
            }
        }
        // An orphan built-in reference (a standard built-in whose
        // record is missing, or any reserved builtin spelling with
        // no record) redirects to builtin-deep and the canonical
        // deep template is restored, so the reference exports
        // instead of stranding on a reserved-id refusal.
        {
            Set<String> present = new HashSet<String>();
            for (Model.Template t : d.templates) present.add(t.id);
            boolean needDeep = false;
            for (Model.ScheduleRule r : d.rules) {
                if (!present.contains(r.templateId)
                        && (isStandardBuiltinTemplateId(r.templateId)
                            || hasReservedBuiltinTemplateId(
                                    r.templateId))) {
                    r.templateId = "builtin-deep";
                    needDeep = true;
                }
            }
            for (Model.Session x : d.sessions) {
                if (!present.contains(x.templateId)
                        && (isStandardBuiltinTemplateId(x.templateId)
                            || hasReservedBuiltinTemplateId(
                                    x.templateId))) {
                    x.templateId = "builtin-deep";
                    needDeep = true;
                }
            }
            if (needDeep && !present.contains("builtin-deep")) {
                if (d.templates.size() < MAX_TEMPLATES) {
                    for (Model.Template t : Model.builtinTemplates()) {
                        if ("builtin-deep".equals(t.id)) {
                            d.templates.add(t);
                            break;
                        }
                    }
                } else {
                    // At the cap, point at an existing template.
                    String fallback = d.templates.isEmpty()
                            ? "builtin-deep" : d.templates.get(0).id;
                    for (Model.Template t : d.templates) {
                        if (t.builtin) { fallback = t.id; break; }
                    }
                    for (Model.ScheduleRule r : d.rules) {
                        if ("builtin-deep".equals(r.templateId)
                                && !present.contains("builtin-deep")) {
                            r.templateId = fallback;
                        }
                    }
                    for (Model.Session x : d.sessions) {
                        if ("builtin-deep".equals(x.templateId)
                                && !present.contains("builtin-deep")) {
                            x.templateId = fallback;
                        }
                    }
                }
            }
        }
        // General local-id repair on the export copy: non-canonical
        // (inner-space) or duplicate ids rename to fresh GUIDs,
        // references and event detail req=/from= re-point, and the
        // copy rechains. Orphan non-canonical references get one
        // consistent fresh id so recovered records can attach.
        {
            boolean eventsChanged = false;
            // Areas
            Map<String, String> areaRemap = new HashMap<String, String>();
            Set<String> used = new HashSet<String>();
            for (Model.Area a : d.areas) {
                String old = a.id;
                if (!isCanonicalId(old) || used.contains(old)) {
                    String fresh = freshExportId(used);
                    if (!areaRemap.containsKey(old)) areaRemap.put(old, fresh);
                    a.id = fresh;
                } else {
                    used.add(old);
                    if (!areaRemap.containsKey(old)) areaRemap.put(old, old);
                }
            }
            for (Model.ScheduleRule r : d.rules) {
                String m = areaRemap.get(r.areaId);
                if (m != null) r.areaId = m;
                else if (!isCanonicalId(r.areaId)) {
                    String fresh = freshExportId(used);
                    areaRemap.put(r.areaId, fresh); r.areaId = fresh;
                }
            }
            for (Model.Session x : d.sessions) {
                String m = areaRemap.get(x.areaId);
                if (m != null) x.areaId = m;
                else if (!isCanonicalId(x.areaId)) {
                    String fresh = freshExportId(used);
                    areaRemap.put(x.areaId, fresh); x.areaId = fresh;
                }
            }
            // Templates (reserved already renamed above)
            Map<String, String> tplRemap = new HashMap<String, String>();
            used = new HashSet<String>();
            for (Model.Template t : d.templates) {
                String old = t.id;
                if (!isCanonicalId(old) || used.contains(old)) {
                    String fresh = freshExportId(used);
                    if (!tplRemap.containsKey(old)) tplRemap.put(old, fresh);
                    t.id = fresh; t.builtin = false;
                } else {
                    used.add(old);
                    if (!tplRemap.containsKey(old)) tplRemap.put(old, old);
                }
            }
            for (Model.ScheduleRule r : d.rules) {
                String m = tplRemap.get(r.templateId);
                if (m != null) r.templateId = m;
                else if (!isCanonicalId(r.templateId)) {
                    String fresh = freshExportId(used);
                    tplRemap.put(r.templateId, fresh); r.templateId = fresh;
                }
            }
            for (Model.Session x : d.sessions) {
                String m = tplRemap.get(x.templateId);
                if (m != null) x.templateId = m;
                else if (!isCanonicalId(x.templateId)) {
                    String fresh = freshExportId(used);
                    tplRemap.put(x.templateId, fresh); x.templateId = fresh;
                }
            }
            // Rules
            Map<String, String> ruleRemap = new HashMap<String, String>();
            used = new HashSet<String>();
            for (Model.ScheduleRule r : d.rules) {
                String old = r.id;
                if (!isCanonicalId(old) || used.contains(old)) {
                    String fresh = freshExportId(used);
                    if (!ruleRemap.containsKey(old)) ruleRemap.put(old, fresh);
                    r.id = fresh;
                } else {
                    used.add(old);
                    if (!ruleRemap.containsKey(old)) ruleRemap.put(old, old);
                }
            }
            for (Model.Session x : d.sessions) {
                if (x.scheduleRuleId != null) {
                    String m = ruleRemap.get(x.scheduleRuleId);
                    if (m != null) x.scheduleRuleId = m;
                    else if (!isCanonicalId(x.scheduleRuleId)) {
                        x.scheduleRuleId = null;
                    }
                }
            }
            // Sessions
            Map<String, String> sessRemap = new HashMap<String, String>();
            used = new HashSet<String>();
            for (Model.Session x : d.sessions) {
                String old = x.id;
                if (!isCanonicalId(old) || used.contains(old)) {
                    String fresh = freshExportId(used);
                    if (!sessRemap.containsKey(old)) sessRemap.put(old, fresh);
                    x.id = fresh;
                } else {
                    used.add(old);
                    if (!sessRemap.containsKey(old)) sessRemap.put(old, old);
                }
            }
            // Exits
            Map<String, String> exitRemap = new HashMap<String, String>();
            Set<String> usedExits = new HashSet<String>();
            for (Model.ExitRequest r : d.exits) {
                String old = r.id;
                if (!isCanonicalId(old) || usedExits.contains(old)) {
                    String fresh = freshExportId(usedExits);
                    if (!exitRemap.containsKey(old)) exitRemap.put(old, fresh);
                    r.id = fresh;
                } else {
                    usedExits.add(old);
                    if (!exitRemap.containsKey(old)) exitRemap.put(old, old);
                }
                String m = sessRemap.get(r.sessionId);
                if (m != null) r.sessionId = m;
                else if (!isCanonicalId(r.sessionId)) {
                    String fresh = freshExportId(used);
                    sessRemap.put(r.sessionId, fresh); r.sessionId = fresh;
                }
            }
            for (Model.Session x : d.sessions) {
                if (x.exitRequestId != null) {
                    String m = exitRemap.get(x.exitRequestId);
                    if (m != null) x.exitRequestId = m;
                    else if (!isCanonicalId(x.exitRequestId)) {
                        x.exitRequestId = null;
                    }
                }
                if (x.rescheduledFromId != null) {
                    String m = sessRemap.get(x.rescheduledFromId);
                    if (m != null) x.rescheduledFromId = m;
                    else if (!isCanonicalId(x.rescheduledFromId)) {
                        x.rescheduledFromId = null;
                    }
                }
            }
            for (Model.Event e : d.events) {
                if (e.sessionId != null) {
                    String m = sessRemap.get(e.sessionId);
                    if (m != null && !m.equals(e.sessionId)) {
                        e.sessionId = m; eventsChanged = true;
                    } else if (m == null && !isCanonicalId(e.sessionId)) {
                        String fresh = freshExportId(used);
                        sessRemap.put(e.sessionId, fresh);
                        e.sessionId = fresh; eventsChanged = true;
                    }
                }
                if (e.detail != null && (e.detail.contains("req=")
                        || e.detail.contains("from="))) {
                    String[] parts = e.detail.split(";", -1);
                    boolean changedDetail = false;
                    for (int i = 0; i < parts.length; i++) {
                        if (parts[i].startsWith("req=")) {
                            String v = normExportId(parts[i].substring(4));
                            String m = exitRemap.get(v);
                            if (m == null && !isCanonicalId(v)) {
                                m = freshExportId(usedExits);
                                exitRemap.put(v, m);
                            }
                            if (m != null && !m.equals(v)) {
                                parts[i] = "req=" + m;
                                changedDetail = true;
                            } else if (v != null && !v.equals(
                                    parts[i].substring(4))) {
                                parts[i] = "req=" + v;
                                changedDetail = true;
                            }
                        } else if (parts[i].startsWith("from=")) {
                            String v = normExportId(parts[i].substring(5));
                            String m = sessRemap.get(v);
                            if (m == null && !isCanonicalId(v)) {
                                m = freshExportId(used);
                                sessRemap.put(v, m);
                            }
                            if (m != null && !m.equals(v)) {
                                parts[i] = "from=" + m;
                                changedDetail = true;
                            } else if (v != null && !v.equals(
                                    parts[i].substring(5))) {
                                parts[i] = "from=" + v;
                                changedDetail = true;
                            }
                        }
                    }
                    if (changedDetail) {
                        StringBuilder joined = new StringBuilder();
                        for (int i = 0; i < parts.length; i++) {
                            if (i > 0) joined.append(';');
                            joined.append(parts[i]);
                        }
                        e.detail = joined.toString();
                        eventsChanged = true;
                    }
                }
            }
            if (eventsChanged) {
                String prev = GENESIS;
                for (Model.Event e : d.events) {
                    e.prevHash = prev;
                    e.hash = sha256Hex(prev + "|" + canonical(e));
                    prev = e.hash;
                }
            }
            d.invalidateIndexes();
        }
        // IDs and references must already be canonical; export
        // refuses with a report instead of inventing new identities.
        for (Model.Area a : d.areas) requireCanonicalId(a.id, "areas.id");
        for (Model.Template t : d.templates) {
            requireCanonicalId(t.id, "templates.id");
        }
        for (Model.ScheduleRule r : d.rules) {
            requireCanonicalId(r.id, "scheduleRules.id");
            requireCanonicalId(r.areaId, "scheduleRules.areaId");
            requireCanonicalId(r.templateId, "scheduleRules.templateId");
            requireVisibleNoBidi(r.goalText, "scheduleRules.goalText", true);
        }
        for (Model.Session x : d.sessions) {
            requireCanonicalId(x.id, "sessions.id");
            requireCanonicalId(x.areaId, "sessions.areaId");
            requireCanonicalId(x.templateId, "sessions.templateId");
            if (x.scheduleRuleId != null) {
                requireCanonicalId(x.scheduleRuleId, "sessions.scheduleRuleId");
            }
            if (x.exitRequestId != null) {
                requireCanonicalId(x.exitRequestId, "sessions.exitRequestId");
            }
            if (x.rescheduledFromId != null) {
                requireCanonicalId(x.rescheduledFromId,
                        "sessions.rescheduledFromId");
            }
            requireVisibleNoBidi(x.goalText, "sessions.goalText", true);
        }
        for (Model.ExitRequest r : d.exits) {
            requireCanonicalId(r.id, "exitRequests.id");
            requireCanonicalId(r.sessionId, "exitRequests.sessionId");
            requireCanonicalReasons(r.reasons);
        }
        // Event details: the one legacy comma form and pause over=0
        // convert; bidi or any other non-canonical detail refuses
        // the export with a report, never a silent strip/rechain.
        boolean rechain = false;
        long prevExportAt = Long.MIN_VALUE;
        java.util.Map<String, Model.Session> exportSessions =
                new HashMap<String, Model.Session>();
        for (Model.Session x : d.sessions) exportSessions.put(x.id, x);
        for (Model.Event e : d.events) {
            if (e.sessionId != null) {
                requireCanonicalId(e.sessionId, "events.sessionId");
            }
            // A private-use code point inside an app entry is
            // stripped at export, so the legacy conversion sees
            // the original detail before sanitising would turn
            // it into a separator space.
            String legacyFirst = canonicalizeLegacyDetail(e.type,
                    e.detail);
            if (legacyFirst != null) {
                e.detail = legacyFirst;
                rechain = true;
            }
            String sanitizedDetail = sanitizeDetail(e.detail);
            if (!sanitizedDetail.equals(e.detail)) {
                e.detail = sanitizedDetail;
                rechain = true;
            }
            String legacy = canonicalizeLegacyDetail(e.type, e.detail);
            if (legacy != null) { e.detail = legacy; rechain = true; }
            if (!isCanonicalDetail(e.type, e.detail)) {
                throw schema("events.detail non-canonical at seq " + e.seq);
            }
            long at = Math.max(0, Math.min(MAX_TIMESTAMP, e.at));
            // Legacy logs written before append clamped may run
            // backwards after a clock change: the export copy is
            // clamped non-decreasing and re-chained, so this build
            // never refuses its own old backup. The live record
            // is untouched.
            if (at < prevExportAt) at = prevExportAt;
            if (at != e.at) { e.at = at; rechain = true; }
            prevExportAt = e.at;
            Model.Session owner = e.sessionId == null ? null
                    : exportSessions.get(e.sessionId);
            if (owner != null) {
                if ("session_started".equals(e.type)
                        && owner.startedAt != e.at) {
                    owner.startedAt = e.at;
                }
                if (("session_completed".equals(e.type)
                        || "session_broken".equals(e.type))) {
                    if (owner.startedAt > e.at) {
                        e.at = owner.startedAt;
                        rechain = true;
                        prevExportAt = e.at;
                    }
                    owner.endedAt = e.at;
                }
            }
        }
        if (rechain) {
            String prev = GENESIS;
            for (Model.Event e : d.events) {
                e.prevHash = prev;
                e.hash = sha256Hex(prev + "|" + canonical(e));
                prev = e.hash;
            }
        }
        // Areas: explicit names, valid deduped lists, blocked wins.
        Map<String, Model.Area> areasById = new HashMap<String, Model.Area>();
        for (Model.Area a : d.areas) {
            if (a.name == null || !hasLetterOrDigit(a.name)
                    || hasBidiControls(a.name)
                    || hasBuiltinPrefix(a.name)) a.name = "Recovered area";
            requireVisibleNoBidi(a.name, "areas.name", false);
            a.name = truncateClean(a.name, 5000);
            if (a.goal == null) a.goal = "";
            if (hasBidiControls(a.goal)) throw schema("areas.goal bidi");
            a.goal = truncateClean(a.goal, 100_000);
            a.blockedApps = canonicalEntryList(a.blockedApps, true,
                    "areas.blockedApps");
            a.allowedApps = canonicalEntryList(a.allowedApps, true,
                    "areas.allowedApps");
            a.blockedSites = canonicalEntryList(a.blockedSites, false,
                    "areas.blockedSites");
            a.allowedSites = canonicalEntryList(a.allowedSites, false,
                    "areas.allowedSites");
            if (areaListOverlap(a) != null) {
                throw schema("areas lists overlap: "
                        + truncateForMessage(areaListOverlap(a), 80));
            }
            a.createdAt = Math.max(0, Math.min(MAX_TIMESTAMP, a.createdAt));
            areasById.put(a.id, a);
        }
        // Templates: canonical built-ins stay; edited built-ins become
        // custom templates under a fresh id, references re-pointed.
        Map<String, Model.Template> templatesById =
                new HashMap<String, Model.Template>();
        Map<String, String> templateRemap = new HashMap<String, String>();
        Set<String> templateIds = new HashSet<String>();
        for (Model.Template t : d.templates) templateIds.add(t.id);
        for (Model.Template t : d.templates) {
            String coreName = builtinCoreName(t.id);
            boolean canonical = false;
            if (coreName != null && t.builtin) {
                for (Model.Template std : Model.builtinTemplates()) {
                    if (std.id.equals(t.id)) {
                        canonical = t.focusMinutes == std.focusMinutes
                                && t.breakMinutes == std.breakMinutes
                                && t.breaksAllowed == std.breaksAllowed
                                && t.pausesAllowed == std.pausesAllowed
                                && t.pauseMaxMinutes == std.pauseMaxMinutes
                                && std.kind.equals(t.kind)
                                && std.strictness.equals(t.strictness)
                                && (std.name.equals(t.name)
                                        || coreName.equals(t.name)
                                        || ("builtin-deep".equals(t.id)
                                            && "Deep study"
                                                .equals(t.name)));
                        if (canonical) t.name = std.name;
                    }
                }
            }
            if (!canonical && (coreName != null || t.builtin)) {
                String fresh = Model.newId();
                while (templateIds.contains(fresh)) fresh = Model.newId();
                templateIds.add(fresh);
                templateRemap.put(t.id, fresh);
                if (hasBuiltinPrefix(t.name)) {
                    t.name = coreName != null ? coreName : "قالب محذوف";
                }
                t.id = fresh;
                t.kind = "custom";
                t.builtin = false;
            }
            repairTemplateValues(t, d.settings == null ? null
                            : d.settings.language);
            templatesById.put(t.id, t);
        }
        // Rules first (they decide whether a recovered area is live).
        if (d.areas.size() > MAX_AREAS) throw schema("areas cap");
        if (d.templates.size() > MAX_TEMPLATES) {
            throw schema("templates cap");
        }
        if (d.sessions.size() > MAX_SESSIONS) {
            throw schema("sessions cap");
        }
        Set<String> ruleIds = new HashSet<String>();
        for (Model.ScheduleRule r : d.rules) ruleIds.add(r.id);
        Set<String> ruleAreaIds = new HashSet<String>();
        for (Model.ScheduleRule r : d.rules) {
            String remapped = templateRemap.get(r.templateId);
            if (remapped != null) r.templateId = remapped;
            if (!areasById.containsKey(r.areaId)) {
                if (d.areas.size() < MAX_AREAS) {
                    Model.Area a = recoveredArea(r.areaId, false);
                    d.areas.add(a); areasById.put(a.id, a);
                } else {
                    // At the cap the reference redirects to an
                    // existing area; export never exceeds the cap.
                    r.areaId = redirectAreaId(d, areasById);
                }
            }
            ruleAreaIds.add(r.areaId);
            if (!templatesById.containsKey(r.templateId)) {
                if (d.templates.size() < MAX_TEMPLATES) {
                    Model.Template t = recoveredTemplate(r.templateId);
                    d.templates.add(t); templatesById.put(t.id, t);
                } else {
                    r.templateId = redirectTemplateId(d, templatesById);
                }
            }
            if (!hasVisibleText(r.goalText)) {
                r.goalText = "Recovered goal";
            }
            if (r.goalText.length() > 100_000) {
                r.goalText = truncateClean(r.goalText, 100_000);
            }
            List<Integer> days = new ArrayList<Integer>();
            if (r.weekdays != null) {
                for (Integer day : r.weekdays) {
                    if (day != null && day >= 1 && day <= 7
                            && !days.contains(day)) days.add(day);
                }
            }
            if (days.isEmpty()) { days.add(1); r.enabled = false; }
            java.util.Collections.sort(days); // export prints sorted
            r.weekdays = days;
            r.startMinuteOfDay = Math.max(0, Math.min(1439, r.startMinuteOfDay));
        }
        // Sessions referenced only by events/exits get a recovered
        // cancelled record so their history is never orphaned.
        Map<String, Model.Session> sessionsById =
                new HashMap<String, Model.Session>();
        for (Model.Session s : d.sessions) sessionsById.put(s.id, s);
        Map<String, Long> orphanAt = new HashMap<String, Long>();
        Map<String, String> orphanTerminal =
                new HashMap<String, String>();
        Map<String, Long> orphanTerminalAt =
                new HashMap<String, Long>();
        Map<String, Long> orphanRunLastAt =
                new HashMap<String, Long>();
        Map<String, List<Model.ExitRequest>> orphanExits =
                new HashMap<String, List<Model.ExitRequest>>();
        for (Model.Event e : d.events) {
            if (e.sessionId != null && !sessionsById.containsKey(e.sessionId)) {
                Long cur = orphanAt.get(e.sessionId);
                if (cur == null || e.at < cur) orphanAt.put(e.sessionId, e.at);
                if ("session_completed".equals(e.type)
                        || "session_broken".equals(e.type)
                        || "session_cancelled".equals(e.type)
                        || "session_missed".equals(e.type)) {
                    orphanTerminal.put(e.sessionId, e.type);
                    orphanTerminalAt.put(e.sessionId, e.at);
                }
                if (isOrphanRunEvent(e.type)) {
                    Long last = orphanRunLastAt.get(e.sessionId);
                    if (last == null || e.at > last) {
                        orphanRunLastAt.put(e.sessionId, e.at);
                    }
                }
            }
        }
        for (Model.ExitRequest r : d.exits) {
            if (r.sessionId != null && !sessionsById.containsKey(r.sessionId)) {
                Long cur = orphanAt.get(r.sessionId);
                if (cur == null || r.at < cur) orphanAt.put(r.sessionId, r.at);
                List<Model.ExitRequest> list = orphanExits.get(r.sessionId);
                if (list == null) {
                    list = new ArrayList<Model.ExitRequest>();
                    orphanExits.put(r.sessionId, list);
                }
                list.add(r);
            }
        }
        if (d.sessions.size() + orphanAt.size() > MAX_SESSIONS) {
            int room = Math.max(0, MAX_SESSIONS - d.sessions.size());
            // An orphan exit is never silently dropped at the cap:
            // if recovered sessions for exit orphans cannot all fit,
            // export refuses naming the first exit that cannot fit.
            List<Model.ExitRequest> exitOrphans =
                    new ArrayList<Model.ExitRequest>();
            for (List<Model.ExitRequest> list : orphanExits.values()) {
                exitOrphans.addAll(list);
            }
            java.util.Collections.sort(exitOrphans,
                    new java.util.Comparator<Model.ExitRequest>() {
                @Override public int compare(Model.ExitRequest a,
                                             Model.ExitRequest b) {
                    return a.id.compareTo(b.id);
                }
            });
            Set<String> exitSessions = new HashSet<String>();
            for (Model.ExitRequest r : exitOrphans) {
                if (!exitSessions.contains(r.sessionId)) {
                    if (exitSessions.size() >= room) {
                        throw schema("exitRequests orphan at sessions cap: "
                                + r.id + " session " + r.sessionId);
                    }
                    exitSessions.add(r.sessionId);
                }
            }
            Set<String> keep = new HashSet<String>(exitSessions);
            List<String> eventOnly = new ArrayList<String>();
            for (String id : orphanAt.keySet()) {
                if (!keep.contains(id)) eventOnly.add(id);
            }
            java.util.Collections.sort(eventOnly);
            for (String id : eventOnly) {
                if (keep.size() < room) keep.add(id);
            }
            boolean detached = false;
            for (Model.Event e : d.events) {
                if (e.sessionId != null && orphanAt.containsKey(e.sessionId)
                        && !keep.contains(e.sessionId)) {
                    e.sessionId = null;
                    detached = true;
                }
            }
            orphanAt.keySet().retainAll(keep);
            if (detached) {
                String prev = GENESIS;
                for (Model.Event e : d.events) {
                    e.prevHash = prev;
                    e.hash = sha256Hex(prev + "|" + canonical(e));
                    prev = e.hash;
                }
            }
        }
        for (Map.Entry<String, Long> e : orphanAt.entrySet()) {
            Model.Session s = new Model.Session();
            s.id = e.getKey();
            s.areaId = "recovered-area";
            s.templateId = "recovered-template";
            s.goalText = "Recovered record";
            s.plannedStart = Math.max(1, Math.min(MAX_TIMESTAMP, e.getValue()));
            s.plannedMinutes = 50;
            List<Model.ExitRequest> exits = orphanExits.get(s.id);
            String terminal = orphanTerminal.get(s.id);
            if (exits != null && !exits.isEmpty()) {
                // An exit proves the session ran: recovered broken,
                // never recovered cancelled carrying an exit.
                s.state = "broken";
                s.startedAt = s.plannedStart;
                long ended = s.plannedStart;
                for (Model.ExitRequest r : exits) {
                    ended = Math.max(ended,
                            Math.min(MAX_TIMESTAMP, r.at));
                }
                s.endedAt = ended;
            } else if ("session_completed".equals(terminal)
                    || "session_broken".equals(terminal)) {
                s.state = "session_completed".equals(terminal)
                        ? "completed" : "broken";
                s.startedAt = s.plannedStart;
                Long at = orphanTerminalAt.get(s.id);
                s.endedAt = Math.max(s.plannedStart,
                        at == null ? s.plannedStart
                                : Math.min(MAX_TIMESTAMP, at));
            } else if (orphanRunLastAt.containsKey(s.id)
                    && !"session_cancelled".equals(terminal)) {
                // A non-terminal run event (started, check-in,
                // pause, break, distraction, exit, gap) proves the
                // session ran: the compatible recovered record is
                // broken over the orphan event span, and the
                // terminal-event pass appends session_broken.
                s.state = "broken";
                s.startedAt = s.plannedStart;
                s.endedAt = Math.max(s.plannedStart, Math.min(
                        MAX_TIMESTAMP, orphanRunLastAt.get(s.id)));
            } else if ("session_missed".equals(terminal)) {
                s.state = "missed";
                s.endedAt = Math.min(MAX_TIMESTAMP,
                        s.plannedStart + 30 * MIN);
            } else {
                s.state = "cancelled";
                s.endedAt = s.plannedStart;
            }
            d.sessions.add(s);
            sessionsById.put(s.id, s);
        }
        if (!orphanAt.isEmpty()) {
            String areaId = "recovered-area";
            if (!areasById.containsKey(areaId)) {
                if (d.areas.size() < MAX_AREAS) {
                    Model.Area a = recoveredArea(areaId, true);
                    d.areas.add(a); areasById.put(a.id, a);
                } else areaId = redirectAreaId(d, areasById);
            }
            String templateId = "recovered-template";
            if (!templatesById.containsKey(templateId)) {
                if (d.templates.size() < MAX_TEMPLATES) {
                    Model.Template t = recoveredTemplate(templateId);
                    d.templates.add(t); templatesById.put(t.id, t);
                } else templateId = redirectTemplateId(d, templatesById);
            }
            for (String id : orphanAt.keySet()) {
                Model.Session s = sessionsById.get(id);
                if (s != null) {
                    s.areaId = areaId;
                    s.templateId = templateId;
                }
            }
        }
        // Exits: clamp and detach nothing; owner repair below.
        Map<String, Model.ExitRequest> exitsById =
                new HashMap<String, Model.ExitRequest>();
        for (Model.ExitRequest r : d.exits) {
            exitsById.put(r.id, r);
            r.at = Math.max(0, Math.min(MAX_TIMESTAMP, r.at));
            if (r.learnedMinutesAgo > 100_000) r.learnedMinutesAgo = 100_000;
            if (r.consequence == null) r.consequence = "";
            if (r.delegateHow == null) r.delegateHow = "";
            if (r.reasonText == null) r.reasonText = "";
        }
        EventIndex idx = indexEvents(d);
        for (Model.ExitRequest r : d.exits) {
            Model.Session owner = sessionsById.get(r.sessionId);
            if (owner != null && owner.startedAt == 0
                    && ("cancelled".equals(owner.state)
                            || "missed".equals(owner.state)
                            || "scheduled".equals(owner.state))) {
                if (isRecoveredSession(owner)
                        && idx.of(owner.id).count("session_cancelled") == 0) {
                    // Separate the exit from the recovered cancelled
                    // record: it ran, so it is broken and started.
                    owner.state = "broken";
                    owner.startedAt = Math.max(1, owner.plannedStart);
                    owner.endedAt = Math.max(owner.startedAt,
                            Math.min(MAX_TIMESTAMP, r.at));
                } else {
                    throw schema("exitRequests on unstarted session: "
                            + r.id + " session " + r.sessionId);
                }
            }
        }
        for (Model.Session s : d.sessions) {
            String remapped = templateRemap.get(s.templateId);
            if (remapped != null) s.templateId = remapped;
            if (!areasById.containsKey(s.areaId)) {
                if (d.areas.size() < MAX_AREAS) {
                    Model.Area a = recoveredArea(s.areaId,
                            !ruleAreaIds.contains(s.areaId));
                    d.areas.add(a); areasById.put(a.id, a);
                } else s.areaId = redirectAreaId(d, areasById);
            }
            if (!templatesById.containsKey(s.templateId)) {
                if (d.templates.size() < MAX_TEMPLATES) {
                    Model.Template t = recoveredTemplate(s.templateId);
                    d.templates.add(t); templatesById.put(t.id, t);
                } else s.templateId = redirectTemplateId(d, templatesById);
            }
            if (s.scheduleRuleId != null && !ruleIds.contains(s.scheduleRuleId)) {
                s.scheduleRuleId = null;
            }
            if (s.rescheduledFromId != null) {
                Model.Session origin = sessionsById.get(s.rescheduledFromId);
                if (origin == null || !"missed".equals(origin.state)
                        || origin.rescheduledFromId != null
                        || s.id.equals(origin.id)) {
                    s.rescheduledFromId = null;
                }
            }
            if (s.exitRequestId != null) {
                Model.ExitRequest owner = exitsById.get(s.exitRequestId);
                if (owner == null || !s.id.equals(owner.sessionId)
                        || !"approved".equals(owner.decision)) {
                    s.exitRequestId = null;
                }
            }
            if (!hasVisibleText(s.goalText)) {
                s.goalText = "Recovered goal";
            }
            if (s.goalText.length() > 100_000) {
                s.goalText = truncateClean(s.goalText, 100_000);
            }
            s.plannedStart = Math.max(1, Math.min(MAX_TIMESTAMP, s.plannedStart));
            s.plannedMinutes = Math.max(1, Math.min(1440, s.plannedMinutes));
            s.startedAt = Math.max(0, Math.min(MAX_TIMESTAMP, s.startedAt));
            s.endedAt = Math.max(0, Math.min(MAX_TIMESTAMP, s.endedAt));
            if ("missed".equals(s.state)) {
                s.endedAt = Math.min(MAX_TIMESTAMP, s.plannedStart + 30 * MIN);
            }
            // Old records with endedAt before startedAt repair by
            // clamping up, the same clamp applied at write time.
            if (s.startedAt > 0 && s.endedAt > 0
                    && s.endedAt < s.startedAt) {
                s.endedAt = s.startedAt;
            }
            if (s.doneUnit == null) s.doneUnit = "";
            s.doneUnit = truncateClean(s.doneUnit, 5000);
            if (s.stuckPoint == null) s.stuckPoint = "";
            if (s.stuckPoint.length() > 100_000) {
                s.stuckPoint = truncateClean(s.stuckPoint, 100_000);
            }
            if (s.note == null) s.note = "";
            s.note = truncateClean(s.note, 100_000);
            String dc = s.doneCount == null ? "" : s.doneCount.trim();
            if (!dc.isEmpty()) {
                boolean ok = dc.matches("[+-]?[0-9]+");
                long v = ok ? parseClampedLong(dc) : -1;
                if (ok && v > 100_000) {
                    // Saturates at the cap, no note, as on
                    // Windows.
                    s.doneCount = "100000";
                } else if (ok && v <= 0) {
                    // Signed numeric text clamps to zero, no
                    // note: only non-numeric text is preserved.
                    s.doneCount = "";
                } else if (ok) {
                    s.doneCount = Long.toString(v);
                } else if (!ok) {
                    // Preserve the typed text in the note instead of
                    // failing the whole backup over one outcome field.
                    String kept = "doneCount: " + dc;
                    s.note = s.note.isEmpty() ? kept : kept + " | " + s.note;
                    if (s.note.length() > 100_000) {
                        s.note = truncateClean(s.note, 100_000);
                    }
                    s.doneCount = "";
                }
            }
            // Counters derive from the event log, the single source.
            SessionEvents se = idx.of(s.id);
            s.pauseCount = se.count("pause_started");
            s.breaksUsed = se.count("break_started");
            s.pauseMinutesTotal = (int) Math.min(100000, se.pauseMinutes);
            s.breakMinutesTotal = (int) Math.min(100000, se.breakMinutes);
            s.pauseOverrunMinutes = (int) Math.min(100000, se.pauseOverrun);
            s.breakLateMinutes = (int) Math.min(100000, se.breakLate);
            s.lateStartMinutes = se.startedCount > 0 && se.lateStart != null
                    ? se.lateStart : 0;
            // Emergency flag and event are two witnesses of one
            // fact: either alone (flag set at the cap where the
            // bypass line could not fit, or the bypass line
            // written before a crash) repairs to both below.
            s.emergencyBypass = s.emergencyBypass
                    || se.count("emergency_bypass") > 0;
            s.outcomeEdited = se.count("manual_edit") > 0;
            if ("scheduled".equals(s.state)) {
                // A scheduled session carries no outcome yet.
                s.doneCount = ""; s.doneUnit = "";
                s.stuckPoint = ""; s.note = "";
                s.focusScore = null;
                s.integrityScore = null;
            } else if ("checkin".equals(s.state)) {
                s.focusScore = null;
                s.integrityScore = null;
            } else if ("cancelled".equals(s.state)) {
                s.focusScore = null;
                s.integrityScore = null;
            } else {
                Scores sc = score(idx, s);
                s.focusScore = sc.focus;
                s.integrityScore = sc.integrity;
            }
        }
        // A terminal record missing its terminal event (legacy
        // local state) gains it on the export copy, cancelled and
        // missed included; a foreign file without one is still
        // strict-rejected. At the event cap export refuses naming
        // the session instead of writing a file strict rejects.
        for (Model.Session s : d.sessions) {
            String terminal = "completed".equals(s.state)
                    ? "session_completed"
                    : "broken".equals(s.state) ? "session_broken"
                    : "cancelled".equals(s.state) ? "session_cancelled"
                    : "missed".equals(s.state) ? "session_missed" : null;
            // A broken session carrying the emergency flag needs
            // no session_broken line beside its bypass line: the
            // emergency record alone is a valid terminal record
            // (old Windows backups carry it alone), and at the
            // cap the one slot goes to the bypass line.
            if ("broken".equals(s.state) && s.emergencyBypass) {
                continue;
            }
            if (terminal != null
                    && idx.of(s.id).count(terminal) == 0) {
                if (!canAppendEvent(d, terminal)) {
                    if (!convertNeutralEvent(d, terminal, s.id, "",
                            Math.max(1, s.endedAt))) {
                        throw schema(
                                "events terminal missing at cap: session "
                                + s.id + " " + terminal);
                    }
                } else {
                    appendEvent(d, terminal, s.id, "",
                            Math.max(1, s.endedAt));
                }
                idx = updateEventIndex(idx, d);
            }
        }
        // Emergency repair: a broken session carrying the flag
        // without its bypass line gains it (append, or convert
        // a neutral line at the cap), so flag and event travel
        // together and strict import accepts the pair.
        for (Model.Session s : d.sessions) {
            if (!s.emergencyBypass || !"broken".equals(s.state)) {
                continue;
            }
            if (idx.of(s.id).count("emergency_bypass") > 0) {
                continue;
            }
            boolean added = canAppendEvent(d, "emergency_bypass")
                    && appendEvent(d, "emergency_bypass", s.id, "",
                            Math.max(1, s.endedAt)) != null;
            if (!added) {
                added = convertEmergencySlot(d, s);
            }
            if (!added) {
                throw schema("events emergency missing at cap: "
                        + "session " + s.id);
            }
            idx = updateEventIndex(idx, d);
        }
        // Start/end stamps follow their events after any cap
        // conversion moved a terminal line's stamp, so the
        // exported record passes the strict stamp check.
        {
            java.util.Map<String, Model.Session> byId =
                    new HashMap<String, Model.Session>();
            for (Model.Session s : d.sessions) {
                byId.put(normalizeGuidId(s.id), s);
            }
            for (Model.Event e : d.events) {
                if (e.sessionId == null) continue;
                Model.Session s = byId.get(
                        normalizeGuidId(e.sessionId));
                if (s == null) continue;
                if ("session_started".equals(e.type)) {
                    s.startedAt = e.at;
                }
                if ("session_completed".equals(e.type)
                        || "session_broken".equals(e.type)) {
                    s.endedAt = e.at;
                }
            }
        }
        normalizeEmergencyEvents(d);
        idx = updateEventIndex(idx, d);
        // Counters/scores derive from the final event log: a
        // cap conversion may have consumed a distraction or
        // manual-edit line after they were first derived.
        for (Model.Session s : d.sessions) {
            SessionEvents se = idx.of(s.id);
            s.pauseCount = se.count("pause_started");
            s.breaksUsed = se.count("break_started");
            s.pauseMinutesTotal = (int) Math.min(100000,
                    se.pauseMinutes);
            s.breakMinutesTotal = (int) Math.min(100000,
                    se.breakMinutes);
            s.pauseOverrunMinutes = (int) Math.min(100000,
                    se.pauseOverrun);
            s.breakLateMinutes = (int) Math.min(100000, se.breakLate);
            s.lateStartMinutes = se.startedCount > 0
                    && se.lateStart != null ? se.lateStart : 0;
            s.emergencyBypass = s.emergencyBypass
                    || se.count("emergency_bypass") > 0;
            s.outcomeEdited = se.count("manual_edit") > 0;
            if ("scheduled".equals(s.state)
                    || "checkin".equals(s.state)
                    || "cancelled".equals(s.state)) {
                s.focusScore = null;
                s.integrityScore = null;
            } else {
                Scores sc = score(idx, s);
                s.focusScore = sc.focus;
                s.integrityScore = sc.integrity;
            }
        }
        // Code attempts are derived from the markers, exactly.
        for (Model.ExitRequest r : d.exits) {
            r.codeAttempts = derivedCodeAttempts(idx, r);
        }
        Set<String> rejectedSessions = new HashSet<String>();
        for (Model.Event e : d.events) {
            if ("exit_rejected".equals(e.type) && e.sessionId != null) {
                rejectedSessions.add(normalizeGuidId(e.sessionId));
            }
        }
        for (Model.ExitRequest r : d.exits) {
            // Bogus enum values repair to the neutral member,
            // for every decision, so the exported file passes
            // the strict enum check instead of stranding.
            if (!"health".equals(r.category)
                    && !"family".equals(r.category)
                    && !"work_urgent".equals(r.category)
                    && !"technical".equals(r.category)
                    && !"other".equals(r.category)) {
                r.category = "other";
            }
            if (!"local".equals(r.decidedBy)
                    && !"ai:anthropic".equals(r.decidedBy)
                    && !"ai:openai-compatible".equals(r.decidedBy)
                    && !"ai:gemini".equals(r.decidedBy)) {
                r.decidedBy = "local";
            }
            if (!"approved".equals(r.decision)
                    && !"rejected".equals(r.decision)) {
                // A decision still pending at export prints as a
                // pending_interrupted rejection, never as pending.
                r.decision = "rejected";
                r.score = Math.max(0, Math.min(100, r.score));
                if (r.reasons == null) r.reasons = new ArrayList<String>();
                if (!"local".equals(r.decidedBy)
                        && !"ai:anthropic".equals(r.decidedBy)
                        && !"ai:openai-compatible".equals(r.decidedBy)
                        && !"ai:gemini".equals(r.decidedBy)) {
                    r.decidedBy = "local";
                }
                r.codeHash = null;
                r.codeExpiresAt = 0;
                r.codeUsedAt = 0;
                boolean recorded = r.sessionId != null
                        && rejectedSessions.contains(
                                normalizeGuidId(r.sessionId));
                if (!recorded) {
                    boolean added = false;
                    if (canAppendEvent(d, "exit_rejected")) {
                        added = appendEvent(d, "exit_rejected",
                                r.sessionId,
                                "reason=pending_interrupted",
                                Math.max(1, r.at)) != null;
                    }
                    if (!added) {
                        added = convertNeutralEvent(d, "exit_rejected",
                                r.sessionId,
                                "reason=pending_interrupted",
                                Math.max(1, r.at));
                    }
                    if (added) {
                        rejectedSessions.add(
                                normalizeGuidId(r.sessionId));
                        idx = updateEventIndex(idx, d);
                        r.codeAttempts = derivedCodeAttempts(idx, r);
                    }
                }
            }
            if ("rejected".equals(r.decision)
                    && (r.codeHash != null
                            || r.codeExpiresAt != 0)) {
                // A rejected request carries no live code;
                // that shape is refused explicitly rather
                // than silently rewritten. (A pending request
                // converted above already cleared its fields,
                // and a spent-code stamp alone is zeroed
                // below, as it always has been.)
                throw schema("exitRequests.codeHash");
            }
            if ("rejected".equals(r.decision)) {
                r.codeUsedAt = 0;
            }
            if (r.codeHash != null
                    && !isLowerHex64(r.codeHash)) {
                // A corrupt hash can never verify; clear it
                // with its expiry instead of exporting a file
                // strict import refuses.
                r.codeHash = null;
                r.codeExpiresAt = 0;
            }
            if (r.codeHash == null && r.codeUsedAt == 0) {
                // Expiry without a hash is a mismatch strict
                // import refuses; the pair travels together
                // or not at all.
                r.codeExpiresAt = 0;
            }
            if (r.codeUsedAt > 0 && r.codeExpiresAt > 0
                    && r.codeUsedAt > r.codeExpiresAt) {
                r.codeUsedAt = r.codeExpiresAt;
            }
            if ("approved".equals(r.decision) && r.codeUsedAt > 0) {
                // A spent code travels as codeUsedAt alone.
                r.codeHash = null;
                r.codeExpiresAt = 0;
            }
        }
        // Pending conversion above appends (or converts a
        // neutral line into) an exit_rejected event after the
        // counters and scores were derived, so derive them
        // once more from the final log: the stored scores
        // must match what strict import recomputes.
        idx = updateEventIndex(idx, d);
        for (Model.Session s : d.sessions) {
            SessionEvents se = idx.of(s.id);
            s.pauseCount = se.count("pause_started");
            s.breaksUsed = se.count("break_started");
            s.pauseMinutesTotal = (int) Math.min(100000,
                    se.pauseMinutes);
            s.breakMinutesTotal = (int) Math.min(100000,
                    se.breakMinutes);
            s.pauseOverrunMinutes = (int) Math.min(100000,
                    se.pauseOverrun);
            s.breakLateMinutes = (int) Math.min(100000, se.breakLate);
            s.lateStartMinutes = se.startedCount > 0
                    && se.lateStart != null ? se.lateStart : 0;
            s.emergencyBypass = s.emergencyBypass
                    || se.count("emergency_bypass") > 0;
            s.outcomeEdited = se.count("manual_edit") > 0;
            if ("scheduled".equals(s.state)) {
                s.startedAt = 0;
                s.endedAt = 0;
                s.focusScore = null;
                s.integrityScore = null;
            } else if ("checkin".equals(s.state)) {
                s.focusScore = null;
                s.integrityScore = null;
            } else if ("cancelled".equals(s.state)) {
                // A cancelled session never started; a stray
                // start stamp would make strict import refuse
                // the whole file.
                s.startedAt = 0;
                s.focusScore = null;
                s.integrityScore = null;
            } else {
                Scores sc = score(idx, s);
                s.focusScore = sc.focus;
                s.integrityScore = sc.integrity;
            }
        }
        for (Model.ExitRequest r : d.exits) {
            r.codeAttempts = derivedCodeAttempts(idx, r);
        }
        // Settings travel canonical or the export refuses with a
        // report; nothing is silently dropped. A legacy base URL
        // canonicalises losslessly (trailing slash, default port,
        // host case) and the canonical form is what travels.
        Model.Settings st = d.settings;
        boolean providerOk = st.aiProvider == null
                || "openai-compatible".equals(st.aiProvider)
                || "anthropic".equals(st.aiProvider)
                || "gemini".equals(st.aiProvider);
        if (!providerOk) {
            // A corrupt/orphan AI link strips on export instead of
            // stranding the whole backup.
            st.aiProvider = null;
            st.aiModel = null;
            st.aiBaseUrl = null;
        }
        if (st.aiModel != null && st.aiModel.isEmpty()) st.aiModel = null;
        if (st.aiModel != null && st.aiProvider == null) {
            st.aiModel = null; // orphan AI fields strip, never strand
        }
        if (st.aiModel != null && !isValidAiModel(st.aiModel)) {
            st.aiModel = null; // corrupt model strips, never strands
        }
        if (st.aiBaseUrl != null && st.aiBaseUrl.isEmpty()) {
            st.aiBaseUrl = null;
        }
        if (st.aiBaseUrl != null) {
            if (!"openai-compatible".equals(st.aiProvider)) {
                st.aiBaseUrl = null;
            } else {
                String canon = canonicalAiBaseUrl(st.aiBaseUrl);
                // An http/corrupt base strips on export; the
                // provider and model still travel.
                st.aiBaseUrl = canon;
            }
        }
        // Consent is bound to this device's destination/model and
        // never travels in a backup.
        clearAiConsent(st);
        return d;
    }
    private static String redirectAreaId(Model.Doc d,
                                         Map<String, Model.Area> byId) {
        if (byId.containsKey("recovered-area")) return "recovered-area";
        for (Model.Area a : d.areas) if (!a.archived) return a.id;
        return d.areas.isEmpty() ? "recovered-area" : d.areas.get(0).id;
    }
    private static String redirectTemplateId(
            Model.Doc d, Map<String, Model.Template> byId) {
        if (byId.containsKey("recovered-template")) {
            return "recovered-template";
        }
        for (Model.Template t : d.templates) {
            if (t.builtin) return t.id;
        }
        return d.templates.isEmpty() ? "recovered-template"
                : d.templates.get(0).id;
    }
    private static Model.Area recoveredArea(String id, boolean archived) {
        Model.Area a = new Model.Area();
        a.id = id;
        a.name = "Recovered area";
        a.goal = "";
        // Recovered areas are archived uniformly, whichever
        // orphan kind created them.
        a.archived = true;
        return a;
    }
    private static Model.Template recoveredTemplate(String id) {
        Model.Template t = new Model.Template();
        t.id = id;
        t.name = "قالب محذوف";
        t.kind = "custom";
        t.focusMinutes = 50;
        t.breakMinutes = 0; t.breaksAllowed = 0;
        t.pausesAllowed = 0; t.pauseMaxMinutes = 0;
        t.strictness = "standard";
        t.builtin = false;
        return t;
    }
    private static void requireCanonicalId(String id, String field) {
        if (!isCanonicalId(id)) {
            throw schema(field + " non-canonical: "
                    + truncateForMessage(String.valueOf(id), 80));
        }
    }
    private static void requireVisibleNoBidi(String text, String field,
                                             boolean allowEmptyLegacy) {
        if (text == null || text.trim().isEmpty()) {
            if (allowEmptyLegacy) return;
            throw schema(field);
        }
        if (!hasVisibleText(text) || hasBidiControls(text)) {
            throw schema(field + " invisible or bidi");
        }
    }
    private static void requireCanonicalReasons(List<String> reasons) {
        if (reasons == null) return;
        if (reasons.size() > 50) throw schema("exitRequests.reasons too many");
        Set<String> seen = new HashSet<String>();
        for (String r : reasons) {
            if (r == null || r.length() > 300 || !hasVisibleText(r)
                    || hasBidiControls(r)
                    || !r.equals(sanitizeAiReasons(
                            java.util.Collections.singletonList(r))
                            .isEmpty() ? null
                            : sanitizeAiReasons(
                                    java.util.Collections.singletonList(r))
                                    .get(0))) {
                throw schema("exitRequests.reasons non-canonical");
            }
            if (!seen.add(r)) {
                throw schema("exitRequests.reasons duplicate");
            }
        }
    }
    /** Export list form: every entry canonicalised losslessly or
     *  the export refuses naming the entry; duplicates after
     *  canonicalisation collapse to one. */
    private static List<String> canonicalEntryList(List<String> in,
                                                   boolean apps,
                                                   String field) {
        List<String> out = new ArrayList<String>();
        Set<String> seen = new HashSet<String>();
        if (in != null) {
            if (in.size() > MAX_LIST_ENTRIES) {
                throw schema(field + " too many entries");
            }
            for (String x : in) {
                String canon = apps ? canonicalizeAppEntry(x)
                        : (x == null ? null : siteKey(x));
                if (canon == null || (apps
                        ? !isCanonicalAppEntry(canon)
                        : !isValidSiteEntry(canon))) {
                    throw schema(field + " non-canonical entry: "
                            + truncateForMessage(String.valueOf(x), 80));
                }
                if (seen.add(canon)) out.add(canon);
            }
        }
        return out;
    }
    private static void repairTemplateValues(Model.Template t,
            String language) {
        if (t.name != null && t.name.length() > 5000) {
            t.name = "ar".equals(language)
                    ? "قالب محذوف" : "Deleted template";
        }
        if (t.name == null || !hasLetterOrDigit(t.name)
                || hasBidiControls(t.name)
                || (hasBuiltinPrefix(t.name)
                        && builtinCoreName(t.id) == null)) {
            t.name = "قالب محذوف";
        }
        t.name = truncateClean(t.name, 5000);
        if (!java.util.Arrays.asList("exam", "deep", "review", "work",
                "code", "read", "custom").contains(t.kind)) t.kind = "custom";
        t.focusMinutes = Math.max(1, Math.min(1440, t.focusMinutes));
        t.breakMinutes = Math.max(0, Math.min(720, t.breakMinutes));
        t.breaksAllowed = Math.max(0, Math.min(50, t.breaksAllowed));
        t.pausesAllowed = Math.max(0, Math.min(50, t.pausesAllowed));
        t.pauseMaxMinutes = Math.max(0, Math.min(720, t.pauseMaxMinutes));
        if (t.breakMinutes == 0) t.breaksAllowed = 0;
        if (t.pausesAllowed > 0 && t.pauseMaxMinutes == 0) t.pauseMaxMinutes = 1;
        if (!java.util.Arrays.asList("standard", "strict", "exam")
                .contains(t.strictness)) t.strictness = "standard";
        if ("exam".equals(t.kind)) t.strictness = "exam";
        if ("exam".equals(t.strictness)) {
            t.pausesAllowed = 0; t.breaksAllowed = 0;
        }
        while ((long) t.focusMinutes * (t.breaksAllowed + 1L)
                + (long) t.breakMinutes * t.breaksAllowed
                + (long) t.pauseMaxMinutes * t.pausesAllowed > 10080L) {
            if (t.pausesAllowed > 0) t.pausesAllowed--;
            else if (t.breaksAllowed > 0) t.breaksAllowed--;
            else break;
        }
    }
    /** One derivation, unified: per exit request,
     *  min(5, max(marker count, largest attempt number in that
     *  request's own markers)). No session-wide counting. */
    static int derivedCodeAttempts(EventIndex idx, Model.ExitRequest req) {
        String key = normalizeGuidId(req.id);
        Integer count = idx.codeAttemptsByReq.get(key);
        Integer max = idx.codeAttemptMaxByReq.get(key);
        int v = Math.max(count == null ? 0 : count.intValue(),
                max == null ? 0 : max.intValue());
        return Math.min(MAX_CODE_ATTEMPTS, v);
    }

    /** Pending-state tombstone: the closed/decided session (and
     *  exit request) plus the event tail since the last successful
     *  save, written and synced before exit is announced. If the
     *  document save then fails and the process is killed, the next
     *  load applies this instead of reviving a live session, DND or
     *  overlay, or a pending request with no cooldown. */
    static String pendingStateJson(Model.Doc doc, Model.Session session,
                                   Model.ExitRequest exit,
                                   long savedEventCount) {
        Map<String, Object> root = Json.map();
        root.put("v", 2);
        root.put("applied", false);
        // Recency base: the chain point this tombstone was written
        // against, so a stale tombstone cannot revert newer work.
        long base = Math.max(0, Math.min(savedEventCount,
                doc.events.size()));
        root.put("baseEventCount", base);
        root.put("baseHash", base == 0 ? GENESIS
                : doc.events.get((int) base - 1).hash);
        root.put("session", session == null ? null : session.toJson());
        root.put("exit", exit == null ? null : exit.toJson());
        List<Object> tail = new ArrayList<Object>();
        for (Model.Event e : doc.events) {
            if (e.seq > savedEventCount) tail.add(e.toJson());
        }
        root.put("events", tail);
        root.put("pendingDndRestoreFilter", doc.pendingDndRestoreFilter);
        root.put("pendingDndAppliedFilter", doc.pendingDndAppliedFilter);
        root.put("pendingDndRestoreAt", doc.pendingDndRestoreAt);
        return Json.write(root);
    }
    /** Applies a close/decision tombstone atomically: every part
     *  validates first, a stale base never reverts a newer
     *  document, and changed is precise over the full records. */
    /** Lifecycle rank for tombstone no-revert checks:
     *  scheduled < check-in < live < closed. */
    private static int sessionStateRank(String state) {
        if ("scheduled".equals(state)) return 0;
        if ("checkin".equals(state)) return 1;
        if (isLiveState(state)) return 2;
        return 3;
    }
    static boolean applyPendingState(Model.Doc doc, String json) {
        return applyPendingStateResult(doc, json) == 1;
    }
    static int applyPendingStateResult(Model.Doc doc, String json) {
        try {
            Object parsed = Json.parse(json);
            if (!(parsed instanceof Map)) return -1;
            Map<String, Object> root = Json.obj(parsed);
            Object version = root.get("v");
            if (!(version instanceof Json.Num)
                    || !((Json.Num) version).integralLexeme
                    || (((Number) version).longValue() != 1L
                        && ((Number) version).longValue() != 2L)) {
                return -1;
            }
            long tombstoneVersion = ((Number) version).longValue();
            // No unknown keys ride a tombstone: v2 is exactly the
            // writer's key set; v1 may omit base/applied but may
            // not invent fields either.
            {
                java.util.Set<String> allowed =
                        new HashSet<String>(java.util.Arrays.asList(
                                "v", "applied", "baseEventCount",
                                "baseHash", "session", "exit",
                                "events", "pendingDndRestoreFilter",
                                "pendingDndAppliedFilter",
                                "pendingDndRestoreAt"));
                if (!allowed.containsAll(root.keySet())) return -1;
                if (tombstoneVersion == 2L
                        && root.size() != allowed.size()) return -1;
            }
            if (tombstoneVersion == 2L) {
                // The writer always emits exactly these keys with
                // applied=false; anything else is corruption, not
                // a quietly superseded witness.
                if (!Boolean.FALSE.equals(root.get("applied"))
                        || !root.containsKey("session")
                        || !root.containsKey("exit")
                        || !root.containsKey("events")
                        || !root.containsKey("baseEventCount")
                        || !root.containsKey("baseHash")) {
                    return -1;
                }
                Object bh = root.get("baseHash");
                if (!(bh instanceof String)
                        || !((String) bh).matches("[0-9a-f]{64}")) {
                    return -1;
                }
                Object bc = root.get("baseEventCount");
                if (!(bc instanceof Json.Num)
                        || !((Json.Num) bc).integralLexeme) {
                    return -1;
                }
            }
            Model.Session incomingSession = null;
            Object sessionValue = root.get("session");
            if (sessionValue != null) {
                if (!(sessionValue instanceof Map)) return -1;
                incomingSession = Model.Session.fromJson(
                        Json.obj(sessionValue));
                if (incomingSession.id == null) return -1;
                incomingSession.id = normalizeGuidId(incomingSession.id);
                incomingSession.areaId =
                        normalizeGuidId(incomingSession.areaId);
                incomingSession.templateId =
                        normalizeGuidId(incomingSession.templateId);
                incomingSession.scheduleRuleId =
                        normalizeGuidId(incomingSession.scheduleRuleId);
                incomingSession.exitRequestId =
                        normalizeGuidId(incomingSession.exitRequestId);
                incomingSession.rescheduledFromId =
                        normalizeGuidId(incomingSession.rescheduledFromId);
            }
            Model.ExitRequest incomingExit = null;
            Object exitValue = root.get("exit");
            if (exitValue != null) {
                if (!(exitValue instanceof Map)) return -1;
                incomingExit = Model.ExitRequest.fromJson(
                        Json.obj(exitValue));
                if (incomingExit.id == null) return -1;
                incomingExit.id = normalizeGuidId(incomingExit.id);
                incomingExit.sessionId =
                        normalizeGuidId(incomingExit.sessionId);
                if (incomingExit.reasons != null
                        && incomingExit.reasons.size() > 64) {
                    return -1;
                }
            }
            List<Model.Event> tail = new ArrayList<Model.Event>();
            Object eventsValue = root.get("events");
            if (eventsValue != null) {
                if (!(eventsValue instanceof List)) return -1;
                for (Object o : Json.arr(eventsValue)) {
                    if (!(o instanceof Map)) return -1;
                    tail.add(Model.Event.fromJson(Json.obj(o)));
                }
            }
            // DND fields must be present, integral and in range;
            // corrupt values reject the whole tombstone untouched.
            if (!(root.get("pendingDndRestoreFilter") instanceof Json.Num)
                    || !(root.get("pendingDndAppliedFilter")
                            instanceof Json.Num)
                    || !(root.get("pendingDndRestoreAt")
                            instanceof Json.Num)
                    || !((Json.Num) root.get("pendingDndRestoreFilter"))
                            .integralLexeme
                    || !((Json.Num) root.get("pendingDndAppliedFilter"))
                            .integralLexeme
                    || !((Json.Num) root.get("pendingDndRestoreAt"))
                            .integralLexeme) return -1;
            int restore = Json.integer(root, "pendingDndRestoreFilter", -1);
            int applied = Json.integer(root, "pendingDndAppliedFilter", -1);
            long restoreAt = Json.lng(root, "pendingDndRestoreAt", 0);
            // Legitimate shapes: cleared (-1,-1,0), in-session
            // intent (valid, valid, 0), restore due (valid, valid,
            // now). Anything else is corrupt.
            if (restore < -1 || restore > 4 || applied < -1
                    || applied > 4 || restoreAt < 0
                    || restoreAt > MAX_TIMESTAMP
                    || (restore == -1 && (applied != -1
                            || restoreAt != 0))
                    || (restore != -1 && !isValidDndFilter(restore))
                    || (restore != -1 && !isValidDndFilter(applied))) {
                return -1;
            }
            boolean hasBase = root.containsKey("baseEventCount");
            long base = hasBase
                    ? Json.lng(root, "baseEventCount", -1)
                    : (tail.isEmpty() ? doc.events.size()
                            : tail.get(0).seq - 1);
            String baseHash = hasBase
                    ? Json.str(root, "baseHash", "") : null;
            if (base < 0) return -1;
            // Base ahead of the loaded document (main corrupt,
            // older .bak loaded): the tombstone is the only
            // witness of the close/decision. Distinct result so
            // the caller keeps it and never revives the session.
            if (base > doc.events.size()) return 3;
            String docBaseHash = base == 0 ? GENESIS
                    : doc.events.get((int) base - 1).hash;
            // Validate the tail against its claimed base first:
            // an internally valid tail on another base is stale,
            // not corrupt, and must not create a failure event.
            String prev = hasBase ? baseHash : docBaseHash;
            // Tail times never run backwards within the tail.
            // Against the base event they are judged only when
            // the claimed base is this document's base: a valid
            // tail on another base is stale (2 below), never
            // corrupt for standing 1 ms before our base event.
            boolean sameBase = !hasBase
                    || docBaseHash.equals(baseHash);
            long prevAt = sameBase && base > 0
                    ? doc.events.get((int) base - 1).at : 0;
            for (int i = 0; i < tail.size(); i++) {
                Model.Event e = tail.get(i);
                // A braced or parenthesised GUID session id in
                // the tail joins and normalises like any other
                // position; the hash already folds the spelling.
                e.sessionId = normalizeGuidId(e.sessionId);
                if (e.seq != base + i + 1 || !prev.equals(e.prevHash)
                        || !EVENT_TYPES.contains(e.type)
                        || e.at < 0 || e.at > MAX_TIMESTAMP
                        || e.at < prevAt
                        || !isCanonicalDetail(e.type, e.detail)
                        || (e.sessionId != null
                            && !isCanonicalId(e.sessionId))
                        || !sha256Hex(prev + "|" + canonical(e))
                                .equals(e.hash)) {
                    return -1;
                }
                prev = e.hash;
                prevAt = e.at;
            }
            if (hasBase && !docBaseHash.equals(baseHash)) return 2;
            // Recency: if the document already advanced past this
            // tombstone with different events, it is stale.
            int present = (int) Math.min(tail.size(),
                    doc.events.size() - base);
            for (int i = 0; i < present; i++) {
                if (!doc.events.get((int) base + i).hash
                        .equals(tail.get(i).hash)) return 2;
            }
            if (doc.events.size() > base + tail.size()) return 2;
            if (hasBase && present >= tail.size()) {
                // No new tail event proves this witness is newer than
                // the saved document. State can change without an
                // event, so an old leftover may only be an exact
                // no-op; it must never revert a closed/changed
                // session, exit or DND state.
                if (incomingSession != null) {
                    for (Model.Session x : doc.sessions) {
                        if (normalizeGuidId(x.id).equals(
                                incomingSession.id)
                                && !Json.write(incomingSession.toJson())
                                        .equals(Json.write(
                                                x.toJson()))
                                && !(x.isLive()
                                        && !incomingSession.isLive()
                                        && !"scheduled".equals(
                                                incomingSession.state))) {
                            return 2;
                        }
                    }
                }
                if (incomingExit != null) {
                    for (Model.ExitRequest x : doc.exits) {
                        if (normalizeGuidId(x.id).equals(incomingExit.id)
                                && !Json.write(incomingExit.toJson())
                                        .equals(Json.write(
                                                x.toJson()))
                                && !("pending".equals(x.decision)
                                        && !"pending".equals(
                                                incomingExit.decision))) {
                            return 2;
                        }
                    }
                }
            }
            if (!hasBase && present >= tail.size()) {
                // A legacy tombstone without a base never reverts a
                // newer document: with no new tail events it may
                // only add a missing record or be an exact no-op.
                if (incomingSession != null) {
                    for (Model.Session x : doc.sessions) {
                        if (normalizeGuidId(x.id).equals(
                                incomingSession.id)
                                && !Json.write(incomingSession.toJson())
                                        .equals(Json.write(
                                                x.toJson()))
                                && !(x.isLive()
                                        && !incomingSession.isLive()
                                        && !"scheduled".equals(
                                                incomingSession.state))) {
                            return 2;
                        }
                    }
                }
                if (incomingExit != null) {
                    for (Model.ExitRequest x : doc.exits) {
                        if (normalizeGuidId(x.id).equals(incomingExit.id)
                                && !Json.write(incomingExit.toJson())
                                        .equals(Json.write(
                                                x.toJson()))
                                && !("pending".equals(x.decision)
                                        && !"pending".equals(
                                                incomingExit.decision))) {
                            return 2;
                        }
                    }
                }
            }
            if (present >= tail.size()
                    && (restore != doc.pendingDndRestoreFilter
                        || applied != doc.pendingDndAppliedFilter
                        || restoreAt != doc.pendingDndRestoreAt)
                    && !(doc.pendingDndRestoreFilter == -1
                        && restore != -1
                        && incomingSession != null
                        && !incomingSession.isLive())
                    && !(restore == doc.pendingDndRestoreFilter
                        && applied == doc.pendingDndAppliedFilter
                        && doc.pendingDndRestoreAt == 0
                        && restoreAt > 0)) {
                // No new tail event proves this witness newer:
                // its DND state may not revert a newer restore
                // decision either. The forward steps allowed are
                // a cleared document gaining the pending restore
                // of the session this tombstone closes, and an
                // in-session intent becoming restore-due with
                // the same filters.
                return 2;
            }
            // Cross-field schema: records must agree with each
            // other and with the existing document, not merely
            // parse field by field.
            {
                Model.Session existingSession = null;
                if (incomingSession != null) {
                    for (Model.Session x : doc.sessions) {
                        if (incomingSession.id.equals(
                                normalizeGuidId(x.id))) {
                            existingSession = x; break;
                        }
                    }
                    if (existingSession != null) {
                        if ((existingSession.areaId != null
                                    && incomingSession.areaId != null
                                    && !java.util.Objects.equals(
                                        normalizeGuidId(
                                                existingSession.areaId),
                                        incomingSession.areaId))
                                || (existingSession.templateId != null
                                    && incomingSession.templateId != null
                                    && !java.util.Objects.equals(
                                        normalizeGuidId(
                                                existingSession.templateId),
                                        incomingSession.templateId))
                                || (existingSession.scheduleRuleId != null
                                    && incomingSession.scheduleRuleId != null
                                    && !java.util.Objects.equals(
                                        normalizeGuidId(
                                                existingSession.scheduleRuleId),
                                        incomingSession.scheduleRuleId))
                                || (existingSession.plannedStart != 0
                                    && incomingSession.plannedStart != 0
                                    && existingSession.plannedStart
                                        != incomingSession.plannedStart)
                                || (existingSession.plannedMinutes != 0
                                    && incomingSession.plannedMinutes != 0
                                    && existingSession.plannedMinutes
                                        != incomingSession.plannedMinutes)
                                || (existingSession.startedAt != 0
                                    && incomingSession.startedAt != 0
                                    && existingSession.startedAt
                                            != incomingSession.startedAt)) {
                            return -1;
                        }
                    }
                    if (incomingSession.isLive()
                            && incomingSession.endedAt != 0) return -1;
                    if ("scheduled".equals(incomingSession.state)
                            && (incomingSession.startedAt != 0
                                || incomingSession.endedAt != 0)) {
                        return -1;
                    }
                    if (incomingSession.endedAt != 0
                            && incomingSession.startedAt != 0
                            && incomingSession.endedAt
                                    < incomingSession.startedAt) {
                        return -1;
                    }
                    if (incomingSession.exitRequestId != null
                            && incomingExit != null
                            && !incomingSession.exitRequestId.equals(
                                    incomingExit.id)) return -1;
                    // The session state never reverts: a closed
                    // session stays closed in its own state
                    // (missed may still be cancelled), and a
                    // live session never returns to check-in or
                    // scheduled. A completed session coming back
                    // active is corruption, quarantined by the
                    // caller, never applied.
                    if (existingSession != null) {
                        if (existingSession.isClosed()) {
                            boolean same = existingSession.state
                                    .equals(incomingSession.state);
                            boolean missedCancel = "missed".equals(
                                    existingSession.state)
                                    && "cancelled".equals(
                                            incomingSession.state);
                            if (!same && !missedCancel) return -1;
                        } else if (sessionStateRank(
                                        incomingSession.state)
                                < sessionStateRank(
                                        existingSession.state)) {
                            return -1;
                        }
                    }
                    if (incomingSession.emergencyBypass
                            && !"broken".equals(
                                    incomingSession.state)) {
                        return -1;
                    }
                    // The tail itself is canonical for this
                    // session: start/end stamps match the
                    // session record (the emergency line is
                    // stamped endedAt exactly), one terminal
                    // line at most, and no run event after the
                    // terminal line (missed -> cancelled and
                    // emergency -> broken are the only
                    // continuations).
                    String tailTerminal = null;
                    int tailStarted = 0;
                    for (Model.Event e : tail) {
                        if (e.sessionId == null
                                || !normalizeGuidId(e.sessionId)
                                        .equals(incomingSession.id)) {
                            continue;
                        }
                        boolean terminal = "session_completed"
                                .equals(e.type)
                                || "session_broken".equals(e.type)
                                || "session_missed".equals(e.type)
                                || "session_cancelled".equals(e.type)
                                || "emergency_bypass".equals(e.type);
                        if (tailTerminal != null) {
                            boolean continuation =
                                    ("session_missed".equals(
                                            tailTerminal)
                                        && "session_cancelled"
                                                .equals(e.type))
                                    || ("emergency_bypass".equals(
                                            tailTerminal)
                                        && "session_broken"
                                                .equals(e.type))
                                    || "manual_edit".equals(e.type)
                                    || "data_exported".equals(e.type)
                                    || "data_imported".equals(e.type)
                                    || "clock_changed".equals(e.type)
                                    || "permission_lost".equals(e.type)
                                    || "ai_linked".equals(e.type)
                                    || "ai_unlinked".equals(e.type)
                                    || "tracking_gap".equals(e.type)
                                    || "device_restarted".equals(e.type)
                                    || "session_rescheduled"
                                            .equals(e.type);
                            if (!continuation) return -1;
                        }
                        if ("session_started".equals(e.type)) {
                            if (++tailStarted > 1
                                    || e.at != incomingSession
                                            .startedAt) {
                                return -1;
                            }
                        } else if ("session_completed".equals(e.type)
                                || "session_broken".equals(e.type)
                                || "emergency_bypass".equals(e.type)) {
                            if (e.at != incomingSession.endedAt) {
                                return -1;
                            }
                        } else if ("session_missed".equals(e.type)) {
                            if (e.at < incomingSession.endedAt) {
                                return -1;
                            }
                        } else if ("session_cancelled".equals(e.type)) {
                            boolean missedCancel =
                                    incomingSession.startedAt == 0
                                    && incomingSession.endedAt
                                            == incomingSession
                                                    .plannedStart
                                                    + 30 * MIN;
                            if (missedCancel
                                    ? e.at < incomingSession.endedAt
                                    : e.at != incomingSession
                                            .endedAt) {
                                return -1;
                            }
                        }
                        if ("emergency_bypass".equals(e.type)
                                && (!incomingSession.emergencyBypass
                                    || !"broken".equals(
                                            incomingSession.state))) {
                            return -1;
                        }
                        if (terminal) tailTerminal = e.type;
                    }
                    // A terminal tail line and the incoming
                    // state agree: completed/broken/missed/
                    // cancelled lines close the session in
                    // that state (missed may be cancelled).
                    if ("session_completed".equals(tailTerminal)
                            && !"completed".equals(
                                    incomingSession.state)) {
                        return -1;
                    }
                    if (("session_broken".equals(tailTerminal)
                            || "emergency_bypass".equals(tailTerminal))
                            && !"broken".equals(
                                    incomingSession.state)) {
                        return -1;
                    }
                    if ("session_missed".equals(tailTerminal)
                            && !"missed".equals(incomingSession.state)
                            && !"cancelled".equals(
                                    incomingSession.state)) {
                        return -1;
                    }
                    if ("session_cancelled".equals(tailTerminal)
                            && !"cancelled".equals(
                                    incomingSession.state)) {
                        return -1;
                    }
                }
                if (incomingExit != null) {
                    if (incomingSession != null
                            && !incomingExit.sessionId.equals(
                                    incomingSession.id)) return -1;
                    Model.Session owner = existingSession != null
                            ? existingSession
                            : (incomingSession != null
                                    && incomingExit.sessionId.equals(
                                            incomingSession.id)
                                    ? incomingSession : null);
                    if (owner == null) {
                        for (Model.Session x : doc.sessions) {
                            if (incomingExit.sessionId.equals(
                                    normalizeGuidId(x.id))) {
                                owner = x; break;
                            }
                        }
                    }
                    if (owner == null) return 2;
                    if (incomingExit.at != 0 && owner.startedAt != 0
                            && incomingExit.at < owner.startedAt) {
                        return -1;
                    }
                    if ("approved".equals(incomingExit.decision)) {
                        if (incomingExit.score < 0
                                || incomingExit.score > 100) return -1;
                        if (incomingExit.codeHash != null
                                && !incomingExit.codeHash.matches(
                                        "[0-9a-f]{64}")) return -1;
                        if (incomingExit.codeUsedAt != 0
                                && incomingExit.codeExpiresAt != 0
                                && incomingExit.codeUsedAt
                                        > incomingExit.codeExpiresAt) {
                            return -1;
                        }
                    } else {
                        if (incomingExit.codeHash != null
                                || incomingExit.codeUsedAt != 0) {
                            return -1;
                        }
                    }
                }
                for (Model.Event e : tail) {
                    boolean sessionEvent = !"data_exported".equals(e.type)
                            && !"data_imported".equals(e.type)
                            && !"manual_edit".equals(e.type)
                            && !"clock_changed".equals(e.type)
                            && !"permission_lost".equals(e.type)
                            && !"ai_linked".equals(e.type)
                            && !"ai_unlinked".equals(e.type);
                    if (sessionEvent && e.sessionId == null) return -1;
                    if (e.sessionId != null && incomingSession != null
                            && !normalizeGuidId(e.sessionId).equals(
                                    incomingSession.id)
                            && (incomingExit == null
                                || !normalizeGuidId(e.sessionId).equals(
                                        incomingExit.sessionId))) {
                        // Tail events for another session cannot
                        // ride a close/decision witness.
                        boolean known = false;
                        for (Model.Session x : doc.sessions) {
                            if (normalizeGuidId(e.sessionId).equals(
                                    normalizeGuidId(x.id))) known = true;
                        }
                        if (!known) return -1;
                    }
                }
            }
            // Witness records must already exist in this document.
            // A tombstone left from another document/start-fresh
            // must never revive a session or exit request here.
            if (incomingSession != null) {
                boolean found = false;
                for (Model.Session x : doc.sessions) {
                    if (incomingSession.id.equals(
                            normalizeGuidId(x.id))) found = true;
                }
                if (!found) return 2;
            }
            if (incomingExit != null) {
                boolean found = false;
                for (Model.ExitRequest x : doc.exits) {
                    if (incomingExit.id.equals(
                            normalizeGuidId(x.id))) found = true;
                }
                if (!found) return 2;
            }
            // Caps validated before any mutation: a failed apply
            // leaves the document exactly as loaded.
            if (incomingSession != null
                    && doc.sessions.size() >= MAX_SESSIONS) {
                boolean sessionFound = false;
                for (Model.Session x : doc.sessions) {
                    if (incomingSession.id.equals(
                            normalizeGuidId(x.id))) {
                        sessionFound = true; break;
                    }
                }
                if (!sessionFound) return -1;
            }
            if (incomingExit != null) {
                boolean exitFound = false;
                for (Model.ExitRequest x : doc.exits) {
                    if (incomingExit.id.equals(normalizeGuidId(x.id))) {
                        exitFound = true; break;
                    }
                }
                if (!exitFound && doc.exits.size() >= MAX_EXITS) {
                    return -1;
                }
            }
            if (doc.events.size() + (tail.size() - present)
                    > MAX_EVENTS) return -1;
            // A tombstone never introduces a second live session
            // or a live exit belonging to another live session.
            if (incomingSession != null && incomingSession.isLive()) {
                for (Model.Session x : doc.sessions) {
                    if (x.isLive()
                            && !normalizeGuidId(x.id).equals(
                                    normalizeGuidId(incomingSession.id))) {
                        return -1;
                    }
                }
            }
            if (incomingExit != null
                    && "pending".equals(incomingExit.decision)) {
                String exitSession = normalizeGuidId(
                        incomingExit.sessionId);
                boolean exitSessionLive = incomingSession != null
                        && incomingSession.isLive()
                        && normalizeGuidId(incomingSession.id)
                                .equals(exitSession);
                for (Model.Session x : doc.sessions) {
                    if (!x.isLive()) continue;
                    if (normalizeGuidId(x.id).equals(exitSession)) {
                        exitSessionLive = true;
                    } else if (incomingSession == null
                            || !normalizeGuidId(x.id).equals(
                                    normalizeGuidId(
                                            incomingSession.id))) {
                        // Another live session stands while this
                        // pending exit targets a different one.
                        if (exitSessionLive
                                || incomingSession != null) return -1;
                    }
                }
                if (incomingSession != null && incomingSession.isLive()
                        && !normalizeGuidId(incomingSession.id)
                                .equals(exitSession)) {
                    return -1;
                }
            }
            boolean changed = false;
            if (incomingSession != null) {
                boolean found = false;
                for (int i = 0; i < doc.sessions.size(); i++) {
                    if (incomingSession.id.equals(
                            normalizeGuidId(doc.sessions.get(i).id))) {
                        found = true;
                        if (!Json.write(incomingSession.toJson()).equals(
                                Json.write(doc.sessions.get(i).toJson()))) {
                            changed = true;
                        }
                        doc.sessions.set(i, incomingSession);
                        break;
                    }
                }
                if (!found) {
                    if (doc.sessions.size() >= MAX_SESSIONS) return -1;
                    doc.sessions.add(incomingSession);
                    changed = true;
                }
            }
            if (incomingExit != null) {
                boolean found = false;
                for (int i = 0; i < doc.exits.size(); i++) {
                    if (incomingExit.id.equals(
                            normalizeGuidId(doc.exits.get(i).id))) {
                        found = true;
                        if (!Json.write(incomingExit.toJson()).equals(
                                Json.write(doc.exits.get(i).toJson()))) {
                            changed = true;
                        }
                        doc.exits.set(i, incomingExit);
                        break;
                    }
                }
                if (!found) {
                    if (doc.exits.size() >= MAX_EXITS) return -1;
                    doc.exits.add(incomingExit);
                    changed = true;
                }
            }
            for (int i = present; i < tail.size(); i++) {
                doc.events.add(tail.get(i));
                changed = true;
            }
            if (restore != doc.pendingDndRestoreFilter
                    || applied != doc.pendingDndAppliedFilter
                    || restoreAt != doc.pendingDndRestoreAt) {
                doc.pendingDndRestoreFilter = restore;
                doc.pendingDndAppliedFilter = applied;
                doc.pendingDndRestoreAt = restoreAt;
                changed = true;
            }
            doc.invalidateIndexes();
            return changed ? 1 : 0;
        } catch (Exception e) {
            return -1;
        }
    }
    private static void appendJsonStringList(Json.Sink out,
                                             List<String> values) {
        out.append('[');
        boolean first = true;
        if (values != null) {
            for (String v : values) {
                if (!first) out.append(',');
                first = false;
                out.jsonString(v);
            }
        }
        out.append(']');
    }
    private static void appendJsonNullableLong(Json.Sink out,
                                               boolean present,
                                               long value) {
        if (present) out.append(value); else out.append("null");
    }
    static long coreEstimateChars(Model.Doc doc) {
        long est = 4096;
        for (Model.Area a : doc.areas) {
            est += 240 + jsonEscapedChars(a.id) + jsonEscapedChars(a.name) + jsonEscapedChars(a.goal);
            for (List<String> xs : java.util.Arrays.asList(
                    a.blockedApps, a.allowedApps, a.blockedSites,
                    a.allowedSites)) {
                if (xs != null) {
                    for (String x : xs) est += jsonEscapedChars(x) + 4;
                }
            }
        }
        for (Model.Template t : doc.templates) {
            est += 300 + jsonEscapedChars(t.id) + jsonEscapedChars(t.name) + jsonEscapedChars(t.kind)
                    + jsonEscapedChars(t.strictness);
        }
        for (Model.ScheduleRule r : doc.rules) {
            est += 280 + jsonEscapedChars(r.id) + jsonEscapedChars(r.areaId)
                    + jsonEscapedChars(r.templateId) + jsonEscapedChars(r.goalText)
                    + (r.weekdays == null ? 0 : r.weekdays.size() * 3L);
        }
        for (Model.Session x : doc.sessions) {
            est += 650 + jsonEscapedChars(x.id) + jsonEscapedChars(x.areaId)
                    + jsonEscapedChars(x.templateId) + jsonEscapedChars(x.scheduleRuleId)
                    + jsonEscapedChars(x.state) + jsonEscapedChars(x.goalText)
                    + jsonEscapedChars(x.doneUnit) + jsonEscapedChars(x.stuckPoint)
                    + jsonEscapedChars(x.note) + jsonEscapedChars(x.exitRequestId)
                    + jsonEscapedChars(x.rescheduledFromId);
        }
        for (Model.Event e : doc.events) {
            est += 238 + jsonEscapedChars(e.type) + jsonEscapedChars(e.sessionId)
                    + jsonEscapedChars(e.detail);
        }
        for (Model.ExitRequest r : doc.exits) {
            est += 720 + jsonEscapedChars(r.id) + jsonEscapedChars(r.sessionId)
                    + jsonEscapedChars(r.category) + jsonEscapedChars(r.consequence)
                    + jsonEscapedChars(r.delegateHow) + jsonEscapedChars(r.reasonText)
                    + jsonEscapedChars(r.decision) + jsonEscapedChars(r.decidedBy)
                    + jsonEscapedChars(r.codeHash);
            if (r.reasons != null) {
                for (String x : r.reasons) est += jsonEscapedChars(x) + 4;
            }
        }
        if (doc.settings != null) {
            est += 420 + jsonEscapedChars(doc.settings.language)
                    + jsonEscapedChars(doc.settings.aiProvider)
                    + jsonEscapedChars(doc.settings.aiModel)
                    + jsonEscapedChars(doc.settings.aiBaseUrl);
        }
        return Math.max(4096, Math.min(est, MAX_BACKUP_BYTES));
    }
    static String coreBackupJson(Model.Doc docIn) {
        return coreBackupJsonInternal(docIn, false);
    }
    static String coreBackupJsonOwned(Model.Doc[] holder) {
        Model.Doc doc = holder == null ? null : holder[0];
        if (holder != null) holder[0] = null;
        return coreBackupJsonInternal(doc, true);
    }
    private static String coreBackupJsonInternal(Model.Doc docIn,
                                                 boolean owned) {
        Model.Doc prepared = exportableDoc(docIn, owned);
        Json.StringSink sink = new Json.StringSink(
                (int) coreEstimateChars(prepared));
        writePreparedCoreBackup(prepared, sink);
        String json = sink.b.toString();
        if (utf8Length(json) > MAX_BACKUP_BYTES - 4096L) {
            throw schema("backup too large: exceeds 64 MiB file ceiling");
        }
        parseCoreBackup(json);
        return json;
    }
    /** Core backup as UTF-8 bytes directly: exporting a
     *  near-cap Arabic document holds the bytes once, never
     *  the UTF-16 String and its encoded copy. The exact
     *  bytes are strict-parsed section by section before
     *  they are handed out, at every size. */
    /** Counts the exact UTF-8 bytes the core writer emits, so
     *  the byte sink is presized exactly (a CJK document is
     *  three bytes a char: chars*2 under-presized it into
     *  doubling copies and OOM) and toBytes needs no copy. */
    private static final class CountingSink implements Json.Sink {
        long n;
        public Json.Sink append(String ascii) {
            n += utf8Length(ascii); return this;
        }
        public Json.Sink append(char c) {
            n += c < 0x80 ? 1 : c < 0x800 ? 2 : 3; return this;
        }
        public Json.Sink append(long v) {
            n += numBytes(v); return this;
        }
        public Json.Sink append(boolean v) {
            n += v ? 4 : 5; return this;
        }
        public void jsonString(String value) {
            n += jsonStringBytes(value);
        }
    }
    static long coreBackupExactBytes(Model.Doc prepared) {
        CountingSink counting = new CountingSink();
        writePreparedCoreBackup(prepared, counting);
        return counting.n;
    }
    static byte[] coreBackupBytes(Model.Doc docIn, boolean owned) {
        Model.Doc prepared = exportableDoc(docIn, owned);
        docIn = null;
        long exact = coreBackupExactBytes(prepared);
        if (exact > MAX_BACKUP_BYTES - 4096) {
            throw schema("backup too large: exceeds 64 MiB file ceiling");
        }
        Json.Utf8Sink sink = new Json.Utf8Sink(exact, true);
        writePreparedCoreBackup(prepared, sink);
        prepared = null;
        byte[] bytes = sink.toBytes();
        parseCoreBackupBytes(bytes);
        return bytes;
    }
    private static void writeCoreBackup(Model.Doc docIn,
                                        boolean owned,
                                        Json.Sink out) {
        writePreparedCoreBackup(exportableDoc(docIn, owned), out);
    }
    private static void writePreparedCoreBackup(Model.Doc doc,
                                                Json.Sink out) {
        Model.Settings st = doc.settings;
        String provider = st.aiProvider;
        if (provider != null) {
            oneOf(provider, "settings.aiProvider",
                    "openai-compatible", "anthropic", "gemini");
        }
        if (st.aiBaseUrl != null && !st.aiBaseUrl.isEmpty()
                && !"openai-compatible".equals(provider)) {
            throw schema("settings.aiBaseUrl only for openai-compatible");
        }
        if (st.aiBaseUrl != null && !st.aiBaseUrl.isEmpty()
                && !isValidAiBaseUrl(st.aiBaseUrl)) {
            throw schema("settings.aiBaseUrl");
        }
        Map<String, int[]> sessionCounts =
                new HashMap<String, int[]>();
        for (Model.Event e : doc.events) {
            if (e.sessionId == null) continue;
            int slot = "distraction_attempt".equals(e.type) ? 0
                    : "emergency_bypass".equals(e.type) ? 1 : -1;
            if (slot < 0) continue;
            String key = normalizeGuidId(e.sessionId);
            int[] counts = sessionCounts.get(key);
            if (counts == null) {
                counts = new int[2];
                sessionCounts.put(key, counts);
            }
            counts[slot]++;
        }
        // Sink presized by the caller (chars or bytes).
        out.append("{\"schemaVersion\":1,\"areas\":[");
        boolean first = true;
        for (Model.Area a : doc.areas) {
            if (!first) out.append(',');
            first = false;
            out.append("{\"id\":"); out.jsonString(a.id);
            out.append(",\"name\":"); out.jsonString(a.name);
            out.append(",\"goal\":"); out.jsonString(a.goal);
            out.append(",\"blockedApps\":");
            appendJsonStringList(out, a.blockedApps);
            out.append(",\"allowedApps\":");
            appendJsonStringList(out, a.allowedApps);
            out.append(",\"blockedSites\":");
            appendJsonStringList(out, a.blockedSites);
            out.append(",\"allowedSites\":");
            appendJsonStringList(out, a.allowedSites);
            out.append(",\"createdAt\":").append(a.createdAt);
            out.append(",\"archived\":").append(a.archived);
            out.append('}');
        }
        out.append("],\"templates\":[");
        first = true;
        for (Model.Template t : doc.templates) {
            String name = t.name;
            if (hasBuiltinPrefix(name)) {
                name = builtinCoreName(t.id);
                if (name == null) throw schema("templates.name");
            }
            String err = validateTemplateValues(name, t.kind,
                    t.focusMinutes, t.breakMinutes, t.breaksAllowed,
                    t.pausesAllowed, t.pauseMaxMinutes, t.strictness);
            if (err != null) throw schema("templates." + err);
            if (!first) out.append(',');
            first = false;
            out.append("{\"id\":"); out.jsonString(t.id);
            out.append(",\"name\":"); out.jsonString(name);
            out.append(",\"kind\":"); out.jsonString(t.kind);
            out.append(",\"focusMinutes\":").append(t.focusMinutes);
            out.append(",\"breakMinutes\":").append(t.breakMinutes);
            out.append(",\"breaksAllowed\":").append(t.breaksAllowed);
            out.append(",\"pausesAllowed\":").append(t.pausesAllowed);
            out.append(",\"pauseMaxMinutes\":")
                    .append(t.pauseMaxMinutes);
            out.append(",\"strictness\":");
            out.jsonString(t.strictness);
            out.append(",\"isBuiltIn\":").append(t.builtin);
            out.append('}');
        }
        out.append("],\"scheduleRules\":[");
        first = true;
        for (Model.ScheduleRule r : doc.rules) {
            if (r.goalText == null || r.goalText.trim().isEmpty()) {
                throw schema("scheduleRules.goalText empty");
            }
            if (!first) out.append(',');
            first = false;
            out.append("{\"id\":"); out.jsonString(r.id);
            out.append(",\"areaId\":");
            out.jsonString(r.areaId);
            out.append(",\"templateId\":");
            out.jsonString(r.templateId);
            out.append(",\"weekdays\":[");
            boolean firstDay = true;
            if (r.weekdays != null) {
                for (Integer d : r.weekdays) {
                    if (!firstDay) out.append(',');
                    firstDay = false;
                    if (d == null) out.append("null");
                    else out.append(d.intValue());
                }
            }
            out.append("],\"startMinuteOfDay\":")
                    .append(r.startMinuteOfDay);
            out.append(",\"goalText\":");
            out.jsonString(r.goalText);
            out.append(",\"enabled\":").append(r.enabled);
            out.append('}');
        }
        out.append("],\"sessions\":[");
        first = true;
        for (Model.Session x : doc.sessions) {
            if (x.goalText == null || x.goalText.trim().isEmpty()) {
                throw schema("sessions.goalText empty");
            }
            int doneCount;
            String dc = x.doneCount == null ? "" : x.doneCount.trim();
            if (dc.isEmpty()) doneCount = 0;
            else {
                try { doneCount = Integer.parseInt(dc); }
                catch (NumberFormatException e) {
                    throw schema(
                            "sessions.outcome.doneCount not a number");
                }
                if (doneCount < 0 || doneCount > 100_000) {
                    throw schema("sessions.outcome.doneCount");
                }
            }
            if (!first) out.append(',');
            first = false;
            out.append("{\"id\":"); out.jsonString(x.id);
            out.append(",\"areaId\":");
            out.jsonString(x.areaId);
            out.append(",\"templateId\":");
            out.jsonString(x.templateId);
            out.append(",\"scheduleRuleId\":");
            out.jsonString(x.scheduleRuleId);
            out.append(",\"state\":"); out.jsonString(x.state);
            out.append(",\"goalText\":");
            out.jsonString(x.goalText);
            out.append(",\"plannedStart\":").append(x.plannedStart);
            out.append(",\"plannedMinutes\":")
                    .append(x.plannedMinutes);
            out.append(",\"startedAt\":");
            appendJsonNullableLong(out, x.startedAt != 0, x.startedAt);
            out.append(",\"endedAt\":");
            appendJsonNullableLong(out, x.endedAt != 0, x.endedAt);
            out.append(",\"breakMinutesTotal\":")
                    .append(x.breakMinutesTotal);
            out.append(",\"pauseCount\":").append(x.pauseCount);
            out.append(",\"pauseMinutesTotal\":")
                    .append(x.pauseMinutesTotal);
            out.append(",\"lateStartMinutes\":")
                    .append(x.lateStartMinutes);
            out.append(",\"outcome\":{\"doneCount\":")
                    .append(doneCount);
            out.append(",\"doneUnit\":");
            out.jsonString(x.doneUnit == null ? "" : x.doneUnit);
            out.append(",\"stuckPoint\":");
            out.jsonString(
                    x.stuckPoint == null ? "" : x.stuckPoint);
            out.append(",\"note\":");
            out.jsonString(x.note == null ? "" : x.note);
            out.append("},\"focusScore\":");
            appendJsonNullableLong(out, x.focusScore != null,
                    x.focusScore == null ? 0 : x.focusScore);
            out.append(",\"integrityScore\":");
            appendJsonNullableLong(out, x.integrityScore != null,
                    x.integrityScore == null ? 0 : x.integrityScore);
            out.append(",\"exitRequestId\":");
            out.jsonString(x.exitRequestId);
            out.append(",\"rescheduledFromId\":");
            out.jsonString(x.rescheduledFromId);
            int[] counts = sessionCounts.get(normalizeGuidId(x.id));
            out.append(",\"distractionAttempts\":")
                    .append(counts == null ? 0 : counts[0]);
            out.append(",\"pauseOverrunMinutes\":")
                    .append(x.pauseOverrunMinutes);
            out.append(",\"breakLateMinutes\":")
                    .append(x.breakLateMinutes);
            out.append(",\"breakCount\":").append(x.breaksUsed);
            out.append(",\"pauseStartedAt\":");
            appendJsonNullableLong(out,
                    "paused".equals(x.state) && x.stateSince != 0,
                    x.stateSince);
            out.append(",\"breakStartedAt\":");
            appendJsonNullableLong(out,
                    "break".equals(x.state) && x.stateSince != 0,
                    x.stateSince);
            out.append(",\"emergencyBypass\":")
                    .append(counts != null && counts[1] > 0);
            out.append('}');
        }
        out.append("],\"events\":[");
        first = true;
        for (Model.Event e : doc.events) {
            if (!first) out.append(',');
            first = false;
            out.append("{\"seq\":").append(e.seq);
            out.append(",\"at\":").append(e.at);
            out.append(",\"type\":"); out.jsonString(e.type);
            out.append(",\"sessionId\":");
            out.jsonString(e.sessionId);
            out.append(",\"detail\":");
            out.jsonString(e.detail);
            out.append(",\"prevHash\":");
            out.jsonString(e.prevHash);
            out.append(",\"hash\":"); out.jsonString(e.hash);
            out.append('}');
        }
        out.append("],\"exitRequests\":[");
        first = true;
        for (Model.ExitRequest r : doc.exits) {
            boolean pendingDecision = !"approved".equals(r.decision)
                    && !"rejected".equals(r.decision);
            String decidedBy = r.decidedBy;
            if (pendingDecision && !"local".equals(decidedBy)
                    && !"ai:openai-compatible".equals(decidedBy)
                    && !"ai:anthropic".equals(decidedBy)
                    && !"ai:gemini".equals(decidedBy)) {
                decidedBy = "local";
            }
            boolean spent = r.codeUsedAt != 0;
            if (!first) out.append(',');
            first = false;
            out.append("{\"id\":"); out.jsonString(r.id);
            out.append(",\"sessionId\":");
            out.jsonString(r.sessionId);
            out.append(",\"at\":").append(r.at);
            out.append(",\"category\":");
            out.jsonString(r.category);
            out.append(",\"answers\":{\"category\":");
            out.jsonString(r.category);
            out.append(",\"consequenceText\":");
            out.jsonString(r.consequence);
            out.append(",\"someoneElseCanHandle\":")
                    .append(r.canDelegate);
            out.append(",\"delegateNote\":");
            out.jsonString(r.delegateHow);
            out.append(",\"knewBeforeSession\":")
                    .append(r.knewBefore);
            out.append(",\"learnedMinutesAgo\":");
            appendJsonNullableLong(out, r.learnedMinutesAgo >= 0,
                    r.learnedMinutesAgo);
            out.append(",\"reasonText\":");
            out.jsonString(r.reasonText);
            out.append("},\"reasonText\":");
            out.jsonString(r.reasonText);
            out.append(",\"decision\":");
            out.jsonString(pendingDecision ? "rejected"
                    : r.decision);
            out.append(",\"score\":").append(storedExitScore(r.score,
                    "approved".equals(r.decision)
                            && !pendingDecision));
            out.append(",\"reasons\":");
            appendJsonStringList(out, r.reasons);
            out.append(",\"decidedBy\":");
            out.jsonString(decidedBy);
            out.append(",\"codeHash\":");
            out.jsonString(pendingDecision || spent
                    ? null : r.codeHash);
            out.append(",\"codeExpiresAt\":");
            appendJsonNullableLong(out,
                    !(pendingDecision || spent || r.codeHash == null
                            || r.codeExpiresAt == 0),
                    r.codeExpiresAt);
            out.append(",\"codeUsedAt\":");
            appendJsonNullableLong(out,
                    !(pendingDecision
                            || "rejected".equals(r.decision)
                            || r.codeUsedAt == 0),
                    r.codeUsedAt);
            out.append(",\"codeAttempts\":").append(Math.max(0,
                    Math.min(MAX_CODE_ATTEMPTS, r.codeAttempts)));
            out.append('}');
        }
        out.append("],\"settings\":{\"language\":");
        out.jsonString("ar".equals(st.language)
                || "en".equals(st.language) ? st.language : null);
        out.append(",\"alertsSound\":").append(st.alertsSound);
        out.append(",\"alertsEscalate\":").append(st.alertsEscalate);
        out.append(",\"aiProvider\":");
        out.jsonString(provider);
        out.append(",\"aiModel\":"); out.jsonString(st.aiModel);
        out.append(",\"aiBaseUrl\":");
        out.jsonString(st.aiBaseUrl == null
                || st.aiBaseUrl.isEmpty() ? null : st.aiBaseUrl);
        out.append(",\"aiConsentAt\":null");
        out.append(",\"strongerLock\":").append(st.strongerLock);
        out.append(",\"dndDuringSession\":")
                .append(st.dndDuringSession);
        out.append("}}");
        doc = null;
        sessionCounts = null;
        st = null;
    }

    /** Shapes exportableDoc mints when it recovers orphan
     *  references. Only records in exactly these shapes may exceed
     *  a creation cap on import, so recovery works even at the cap
     *  while ordinary records stay capped and re-export is stable. */
    static boolean isRecoveredArea(Model.Area a) {
        return "Recovered area".equals(a.name)
                && a.goal.isEmpty() && a.blockedApps.isEmpty()
                && a.allowedApps.isEmpty() && a.blockedSites.isEmpty()
                && a.allowedSites.isEmpty();
    }
    static boolean isRecoveredTemplate(Model.Template t) {
        return ("قالب محذوف".equals(t.name)
                || "Recovered template".equals(t.name)) && !t.builtin
                && "custom".equals(t.kind) && t.focusMinutes == 50
                && t.breakMinutes == 0 && t.breaksAllowed == 0
                && t.pausesAllowed == 0 && t.pauseMaxMinutes == 0
                && "standard".equals(t.strictness);
    }
    static boolean isRecoveredSession(Model.Session s) {
        return "cancelled".equals(s.state)
                && "recovered-area".equals(s.areaId)
                && "recovered-template".equals(s.templateId)
                && "Recovered record".equals(s.goalText)
                && s.plannedMinutes == 50 && s.startedAt == 0
                && s.endedAt == s.plannedStart
                && s.focusScore == null && s.integrityScore == null;
    }
    private static List<String> canonicalSitesStrict(
            List<String> in, String field) {
        List<String> out = new ArrayList<String>();
        Set<String> seen = new HashSet<String>();
        for (String x : in) {
            String canon = x == null ? null : siteKey(x);
            if (canon == null || !isValidSiteEntry(canon)) {
                throw schema(field);
            }
            if (!seen.add(canon)) throw schema(field + " duplicate");
            out.add(canon);
        }
        return out;
    }
    private static boolean isLowerHex64(String v) {
        if (v == null || v.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = v.charAt(i);
            if (!((c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }
    static Model.Doc parseCoreBackup(String json) {
        return parseCoreBackupParsed(Json.parse(json));
    }
    static Model.Doc parseCoreBackupBytes(byte[] json) {
        return parseCoreBackupBytes(json, 0,
                json == null ? 0 : json.length);
    }
    /** Core backup bytes parse section by section when the
     *  top level has exactly the exported shape in exported
     *  order: each section tree is converted and released
     *  before the next is parsed, so a composite-cap file
     *  never holds file + whole tree + document at once.
     *  Any other shape takes the whole-tree path, which
     *  judges it exactly as before. */
    static Model.Doc parseCoreBackupBytes(final byte[] json,
            final int off, final int len) {
        final java.util.Map<String, int[]> ranges =
                sectionRanges(json, off, len, new String[]{
                        "schemaVersion", "areas", "templates",
                        "scheduleRules", "sessions", "events",
                        "exitRequests", "settings"});
        if (ranges == null) {
            return parseCoreBackupParsed(
                    Json.parseUtf8(json, off, len));
        }
        Object version = Json.parseUtf8(json,
                ranges.get("schemaVersion")[0],
                ranges.get("schemaVersion")[1]
                        - ranges.get("schemaVersion")[0]);
        if (!(version instanceof Json.Num)) {
            throw schema("schemaVersion");
        }
        int schemaVersion = ((Json.Num) version).intValue();
        if (((Json.Num) version).doubleValue() != schemaVersion) {
            throw schema("schemaVersion");
        }
        if (schemaVersion > 1) {
            throw new Model.UnsupportedVersionException(
                    "unsupported backup schemaVersion: "
                            + schemaVersion);
        }
        if (schemaVersion != 1) throw schema("schemaVersion");
        return parseCoreBackupSections(new CoreSectionSource() {
            @Override public Object section(String key) {
                int[] r = ranges.get(key);
                // The previous section tree is dead once
                // converted; at composite caps, collecting it
                // before the next large section parse keeps
                // file + document + one section inside a
                // bounded heap instead of two sections.
                if (r[1] - r[0] > 8 * 1024 * 1024) {
                    System.gc();
                }
                return Json.parseUtf8(json, r[0], r[1] - r[0]);
            }
        });
    }
    private interface CoreSectionSource {
        Object section(String key);
    }
    /** Byte ranges of the eight top-level values, only when
     *  the keys are exactly the exported set, unescaped, in
     *  exported order, with nothing after the closing brace.
     *  Null (whole-tree path) for anything else, including
     *  malformed input the scanner cannot delimit. */
    static java.util.Map<String, int[]> sectionRanges(
            byte[] b, int off, int len, String[] keys) {
        if (b == null || off < 0 || len < 0
                || off + len > b.length) return null;
        java.util.Map<String, int[]> out =
                new HashMap<String, int[]>();
        int end = off + len;
        int i = skipJsonWs(b, off, end);
        if (i >= end || b[i] != '{') return null;
        i++;
        for (int k = 0; k < keys.length; k++) {
            i = skipJsonWs(b, i, end);
            String want = "\"" + keys[k] + "\"";
            if (i + want.length() > end) return null;
            for (int j = 0; j < want.length(); j++) {
                if (b[i + j] != (byte) want.charAt(j)) return null;
            }
            i += want.length();
            i = skipJsonWs(b, i, end);
            if (i >= end || b[i] != ':') return null;
            i = skipJsonWs(b, i + 1, end);
            int valueEnd = scanJsonValue(b, i, end);
            if (valueEnd < 0) return null;
            out.put(keys[k], new int[]{i, valueEnd});
            i = skipJsonWs(b, valueEnd, end);
            if (k + 1 < keys.length) {
                if (i >= end || b[i] != ',') return null;
                i++;
            }
        }
        if (i >= end || b[i] != '}') return null;
        return skipJsonWs(b, i + 1, end) == end ? out : null;
    }
    private static int skipJsonWs(byte[] b, int i, int end) {
        while (i < end && (b[i] == ' ' || b[i] == '\t'
                || b[i] == '\n' || b[i] == '\r')) i++;
        return i;
    }
    /** End index of the JSON value at i, or -1 when it cannot
     *  be delimited. Structure only: the section itself is
     *  still fully parsed and judged by Json.parseUtf8. */
    private static int scanJsonValue(byte[] b, int i, int end) {
        if (i >= end) return -1;
        byte c = b[i];
        if (c == '"') return scanJsonString(b, i, end);
        if (c == '{' || c == '[') {
            int depth = 0;
            while (i < end) {
                byte x = b[i];
                if (x == '"') {
                    i = scanJsonString(b, i, end);
                    if (i < 0) return -1;
                    continue;
                }
                if (x == '{' || x == '[') depth++;
                else if (x == '}' || x == ']') {
                    depth--;
                    if (depth == 0) return i + 1;
                    if (depth < 0) return -1;
                }
                i++;
            }
            return -1;
        }
        int j = i;
        while (j < end && b[j] != ',' && b[j] != '}'
                && b[j] != ']' && b[j] != ' ' && b[j] != '\t'
                && b[j] != '\n' && b[j] != '\r') j++;
        return j > i ? j : -1;
    }
    private static int scanJsonString(byte[] b, int i, int end) {
        i++;
        while (i < end) {
            byte x = b[i];
            if (x == '\\') { i += 2; continue; }
            if (x == '"') return i + 1;
            // Unsigned: UTF-8 continuation bytes are negative
            // as signed bytes and must not read as controls.
            if ((x & 0xff) < 0x20) return -1;
            i++;
        }
        return -1;
    }
    private static List<Object> coreSectionList(
            CoreSectionSource source, String key, String field,
            int max) {
        Object v = source.section(key);
        if (!(v instanceof List)) throw schema(field);
        List<Object> out = Json.arr(v);
        if (out.size() > max) throw schema(field + " too large");
        return out;
    }
    private static Model.Doc parseCoreBackupParsed(Object parsed) {
        final Map<String, Object> root = reqObject(parsed, "root");
        int schemaVersion = reqInt(root, "schemaVersion", "schemaVersion");
        if (schemaVersion > 1) {
            throw new Model.UnsupportedVersionException(
                    "unsupported backup schemaVersion: " + schemaVersion);
        }
        if (schemaVersion != 1) throw schema("schemaVersion");
        exactKeys(root, "root", "schemaVersion", "areas", "templates",
                "scheduleRules", "sessions", "events", "exitRequests", "settings");
        return parseCoreBackupSections(new CoreSectionSource() {
            @Override public Object section(String key) {
                return root.get(key);
            }
        });
    }
    private static Model.Doc parseCoreBackupSections(
            CoreSectionSource source) {
        Model.Doc doc = new Model.Doc();
        Set<String> areaIds = new HashSet<String>();
        List<Object> areasList = coreSectionList(source, "areas", "areas", 1000 + 4096);
        for (int sectionIndex = 0; sectionIndex < areasList.size(); sectionIndex++) {
            Object o = areasList.get(sectionIndex);
            areasList.set(sectionIndex, null);
            Map<String, Object> m = reqObject(o, "areas[]");
            exactKeys(m, "areas[]", "id", "name", "goal", "blockedApps",
                    "allowedApps", "blockedSites", "allowedSites", "createdAt", "archived");
            Model.Area a = new Model.Area();
            a.id = reqId(m, "id", "areas.id"); unique(areaIds, a.id, "areas");
            a.name = reqString(m, "name", "areas.name");
            if (!hasVisibleText(a.name) || !hasLetterOrDigit(a.name)
                    || hasBidiControls(a.name) || hasBuiltinPrefix(a.name)
                    || hasNameControl(a.name)
                    || hasNameEdgeSpace(a.name)
                    || a.name.length() > 5000) {
                throw schema("areas.name");
            }
            a.goal = reqString(m, "goal", "areas.goal");
            if (hasBidiControls(a.goal) || hasNameControl(a.goal)) {
                throw schema("areas.goal");
            }
            a.blockedApps = reqStringList(m, "blockedApps", "areas.blockedApps");
            a.allowedApps = reqStringList(m, "allowedApps", "areas.allowedApps");
            a.blockedSites = reqStringList(m, "blockedSites", "areas.blockedSites");
            a.allowedSites = reqStringList(m, "allowedSites", "areas.allowedSites");
            for (String x : a.blockedApps) if (!isCanonicalAppEntry(x)) throw schema("areas.blockedApps entry non-canonical");
            for (String x : a.allowedApps) if (!isCanonicalAppEntry(x)) throw schema("areas.allowedApps entry non-canonical");
            a.blockedSites = canonicalSitesStrict(a.blockedSites,
                    "areas.blockedSites entry");
            a.allowedSites = canonicalSitesStrict(a.allowedSites,
                    "areas.allowedSites entry");
            if (areaListOverlap(a) != null) throw schema("areas lists overlap");
            a.createdAt = reqLong(m, "createdAt", "areas.createdAt");
            timestampRange(a.createdAt, "areas.createdAt");
            a.archived = reqBool(m, "archived", "areas.archived");
            doc.areas.add(a);
        }
        // Recovered placeholders count toward the cap: strict
        // import never accepts a document above it.
        if (doc.areas.size() > MAX_AREAS) throw schema("areas cap");
        Set<String> templateIds = new HashSet<String>();
        List<Object> templatesList = coreSectionList(source, "templates", "templates", 1000 + 4096);
        for (int sectionIndex = 0; sectionIndex < templatesList.size(); sectionIndex++) {
            Object o = templatesList.get(sectionIndex);
            templatesList.set(sectionIndex, null);
            Map<String, Object> m = reqObject(o, "templates[]");
            exactKeys(m, "templates[]", "id", "name", "kind", "focusMinutes",
                    "breakMinutes", "breaksAllowed", "pausesAllowed",
                    "pauseMaxMinutes", "strictness", "isBuiltIn");
            Model.Template t = new Model.Template();
            t.id = reqId(m, "id", "templates.id"); unique(templateIds, t.id, "templates");
            t.name = reqString(m, "name", "templates.name");
            t.kind = reqString(m, "kind", "templates.kind");
            t.focusMinutes = reqInt(m, "focusMinutes", "templates.focusMinutes");
            t.breakMinutes = reqInt(m, "breakMinutes", "templates.breakMinutes");
            t.breaksAllowed = reqInt(m, "breaksAllowed", "templates.breaksAllowed");
            t.pausesAllowed = reqInt(m, "pausesAllowed", "templates.pausesAllowed");
            t.pauseMaxMinutes = reqInt(m, "pauseMaxMinutes", "templates.pauseMaxMinutes");
            t.strictness = reqString(m, "strictness", "templates.strictness");
            t.builtin = reqBool(m, "isBuiltIn", "templates.isBuiltIn");
            if (hasReservedBuiltinTemplateId(t.id)) {
                throw schema("templates.id reserved builtin");
            }
            String coreName = builtinCoreName(t.id);
            if (coreName != null) {
                // A built-in id must carry the canonical values. An
                // edited built-in travels as a custom template; it is
                // never silently reset to the standard values here.
                Model.Template std = null;
                for (Model.Template x : Model.builtinTemplates()) {
                    if (x.id.equals(t.id)) std = x;
                }
                if (std == null || !t.builtin
                        || !(coreName.equals(t.name)
                            || ("builtin-deep".equals(t.id)
                                && "Deep study".equals(t.name)))
                        || !std.kind.equals(t.kind)
                        || t.focusMinutes != std.focusMinutes
                        || t.breakMinutes != std.breakMinutes
                        || t.breaksAllowed != std.breaksAllowed
                        || t.pausesAllowed != std.pausesAllowed
                        || t.pauseMaxMinutes != std.pauseMaxMinutes
                        || !std.strictness.equals(t.strictness)) {
                    throw schema("templates built-in mismatch");
                }
                t = std;
            } else {
                if (t.builtin) throw schema("templates unknown built-in");
                String err = validateTemplateValues(t.name, t.kind, t.focusMinutes,
                        t.breakMinutes, t.breaksAllowed, t.pausesAllowed,
                        t.pauseMaxMinutes, t.strictness);
                if (err != null) throw schema("templates." + err);
            }
            doc.templates.add(t);
        }
        int ordinaryTemplates = doc.templates.size();
        int missingBuiltins = 0;
        for (Model.Template std : Model.builtinTemplates()) {
            if (!templateIds.contains(std.id)) missingBuiltins++;
        }
        // Imported templates plus the builtins restored below must
        // stay within the cap (recovered placeholders aside), or
        // the next export could not be re-imported.
        if (ordinaryTemplates + missingBuiltins > MAX_TEMPLATES) {
            throw schema("templates cap with builtins");
        }
        for (Model.Template std : Model.builtinTemplates()) {
            if (!templateIds.contains(std.id)) {
                doc.templates.add(std);
                templateIds.add(std.id);
            }
        }
        Set<String> ruleIds = new HashSet<String>();
        List<Object> scheduleRulesList = coreSectionList(source, "scheduleRules", "scheduleRules", 1000);
        for (int sectionIndex = 0; sectionIndex < scheduleRulesList.size(); sectionIndex++) {
            Object o = scheduleRulesList.get(sectionIndex);
            scheduleRulesList.set(sectionIndex, null);
            Map<String, Object> m = reqObject(o, "scheduleRules[]");
            exactKeys(m, "scheduleRules[]", "id", "areaId", "templateId", "weekdays",
                    "startMinuteOfDay", "goalText", "enabled");
            Model.ScheduleRule r = new Model.ScheduleRule();
            r.id = reqId(m, "id", "scheduleRules.id"); unique(ruleIds, r.id, "scheduleRules");
            r.areaId = reqId(m, "areaId", "scheduleRules.areaId");
            r.templateId = reqId(m, "templateId", "scheduleRules.templateId");
            if (!areaIds.contains(r.areaId)) throw schema("scheduleRules.areaId unknown");
            if (!templateIds.contains(r.templateId)) {
                throw schema("scheduleRules.templateId unknown");
            }
            for (Object d : reqArray(m, "weekdays", "scheduleRules.weekdays", 1000)) {
                if (!(d instanceof Json.Num) || !((Json.Num) d).integralLexeme) {
                    throw schema("scheduleRules.weekdays");
                }
                double dv = ((Number) d).doubleValue();
                if (dv != Math.floor(dv) || dv < 1 || dv > 7) throw schema("scheduleRules.weekdays");
                int day = (int) dv;
                if (r.weekdays.contains(day)) throw schema("scheduleRules.weekdays duplicate");
                if (!r.weekdays.isEmpty()
                        && day < r.weekdays.get(r.weekdays.size() - 1)) {
                    throw schema("scheduleRules.weekdays unsorted");
                }
                r.weekdays.add(day);
            }
            if (r.weekdays.isEmpty()) throw schema("scheduleRules.weekdays empty");
            r.startMinuteOfDay = reqInt(m, "startMinuteOfDay", "scheduleRules.startMinuteOfDay");
            range(r.startMinuteOfDay, 0, 1439, "scheduleRules.startMinuteOfDay");
            r.goalText = reqString(m, "goalText", "scheduleRules.goalText");
            if (!hasVisibleText(r.goalText) || hasBidiControls(r.goalText)
                    || hasNameControl(r.goalText)
                    || r.goalText.length() > 100_000) {
                throw schema("scheduleRules.goalText empty");
            }
            r.enabled = reqBool(m, "enabled", "scheduleRules.enabled");
            doc.rules.add(r);
        }
        Map<String, Model.Template> templatesById =
                new HashMap<String, Model.Template>();
        for (Model.Template t : doc.templates) {
            templatesById.put(normalizeGuidId(t.id), t);
        }
        Set<String> sessionIds = new HashSet<String>();
        Map<String, Integer> storedAttempts = new HashMap<String, Integer>();
        List<Object> sessionsList = coreSectionList(source, "sessions", "sessions", MAX_SESSIONS + 4096);
        for (int sectionIndex = 0; sectionIndex < sessionsList.size(); sectionIndex++) {
            Object o = sessionsList.get(sectionIndex);
            sessionsList.set(sectionIndex, null);
            Map<String, Object> m = reqObject(o, "sessions[]");
            exactKeys(m, "sessions[]", "id", "areaId", "templateId", "scheduleRuleId",
                    "state", "goalText", "plannedStart", "plannedMinutes", "startedAt",
                    "endedAt", "breakMinutesTotal", "pauseCount", "pauseMinutesTotal",
                    "lateStartMinutes", "outcome", "focusScore", "integrityScore",
                    "exitRequestId", "rescheduledFromId", "distractionAttempts",
                    "pauseOverrunMinutes", "breakLateMinutes", "breakCount",
                    "pauseStartedAt", "breakStartedAt", "emergencyBypass");
            Model.Session s = new Model.Session();
            s.id = reqId(m, "id", "sessions.id"); unique(sessionIds, s.id, "sessions");
            s.areaId = reqId(m, "areaId", "sessions.areaId");
            s.templateId = reqId(m, "templateId", "sessions.templateId");
            s.scheduleRuleId = optId(m, "scheduleRuleId", "sessions.scheduleRuleId");
            s.state = reqString(m, "state", "sessions.state");
            oneOf(s.state, "sessions.state", "scheduled", "checkin", "active",
                    "paused", "break", "completed", "broken", "missed", "cancelled");
            if (isLiveState(s.state)) {
                // A live session (check-in included) cannot be imported:
                // it would bypass
                // the blocking-service and DND gates on this device.
                // Close it on the source device, then export again.
                throw schema("sessions live session cannot be imported; "
                        + "close it first");
            }
            s.goalText = reqString(m, "goalText", "sessions.goalText");
            if (!hasVisibleText(s.goalText) || hasBidiControls(s.goalText)
                    || hasNameControl(s.goalText)
                    || s.goalText.length() > 100_000) {
                throw schema("sessions.goalText empty");
            }
            s.plannedStart = reqLong(m, "plannedStart", "sessions.plannedStart");
            if (s.plannedStart < 1) throw schema("sessions.plannedStart");
            timestampRange(s.plannedStart, "sessions.plannedStart");
            s.plannedMinutes = reqInt(m, "plannedMinutes", "sessions.plannedMinutes");
            range(s.plannedMinutes, 1, 1440, "sessions.plannedMinutes");
            Long started = optLong(m, "startedAt", "sessions.startedAt");
            Long ended = optLong(m, "endedAt", "sessions.endedAt");
            s.startedAt = started == null ? 0 : started;
            s.endedAt = ended == null ? 0 : ended;
            timestampRange(s.startedAt, "sessions.startedAt");
            timestampRange(s.endedAt, "sessions.endedAt");
            if (("scheduled".equals(s.state) || "checkin".equals(s.state))
                    && (started != null || ended != null)) throw schema("sessions live timestamps");
            if (s.isClosed() && ended == null) throw schema("sessions.endedAt");
            if (started != null && ended != null && ended < started) {
                throw schema("sessions endedAt before startedAt");
            }
            if ("cancelled".equals(s.state) && started != null) {
                throw schema("sessions cancelled with startedAt");
            }
            s.breakMinutesTotal = reqInt(m, "breakMinutesTotal", "sessions.breakMinutesTotal");
            s.pauseCount = reqInt(m, "pauseCount", "sessions.pauseCount");
            s.pauseMinutesTotal = reqInt(m, "pauseMinutesTotal", "sessions.pauseMinutesTotal");
            s.lateStartMinutes = reqInt(m, "lateStartMinutes", "sessions.lateStartMinutes");
            range(s.breakMinutesTotal, 0, 100000, "sessions.breakMinutesTotal");
            range(s.pauseCount, 0, 100000, "sessions.pauseCount");
            range(s.pauseMinutesTotal, 0, 100000, "sessions.pauseMinutesTotal");
            range(s.lateStartMinutes, 0, 100000, "sessions.lateStartMinutes");
            Map<String, Object> outcome = reqObject(m.get("outcome"), "sessions.outcome");
            exactKeys(outcome, "sessions.outcome", "doneCount", "doneUnit",
                    "stuckPoint", "note");
            int doneCount = reqInt(outcome, "doneCount", "sessions.outcome.doneCount");
            range(doneCount, 0, 100_000, "sessions.outcome.doneCount");
            s.doneCount = doneCount == 0 ? "" : Integer.toString(doneCount);
            s.doneUnit = reqString(outcome, "doneUnit", "sessions.outcome.doneUnit");
            if (s.doneUnit.length() > 5000) throw schema("sessions.outcome.doneUnit");
            s.stuckPoint = reqString(outcome, "stuckPoint", "sessions.outcome.stuckPoint", true);
            s.note = reqString(outcome, "note", "sessions.outcome.note", true);
            // Scores are verified against the event log below; a file
            // whose numbers disagree is rejected, never repaired.
            if ("scheduled".equals(s.state)
                    && (doneCount != 0 || !s.doneUnit.isEmpty()
                            || !s.stuckPoint.isEmpty()
                            || !s.note.isEmpty())) {
                throw schema("sessions scheduled outcome");
            }
            s.focusScore = optInt(m, "focusScore", "sessions.focusScore");
            s.integrityScore = optInt(m, "integrityScore", "sessions.integrityScore");
            if (s.focusScore != null) range(s.focusScore, 0, 100, "sessions.focusScore");
            if (s.integrityScore != null) {
                range(s.integrityScore, 0, 100, "sessions.integrityScore");
            }
            s.exitRequestId = optId(m, "exitRequestId", "sessions.exitRequestId");
            s.rescheduledFromId = optId(m, "rescheduledFromId", "sessions.rescheduledFromId");
            s.recovered = s.rescheduledFromId != null;
            int attempts = reqInt(m, "distractionAttempts", "sessions.distractionAttempts");
            range(attempts, 0, 100000, "sessions.distractionAttempts");
            storedAttempts.put(s.id, attempts);
            s.pauseOverrunMinutes = reqInt(m, "pauseOverrunMinutes", "sessions.pauseOverrunMinutes");
            s.breakLateMinutes = reqInt(m, "breakLateMinutes", "sessions.breakLateMinutes");
            s.breaksUsed = reqInt(m, "breakCount", "sessions.breakCount");
            range(s.pauseOverrunMinutes, 0, 100000, "sessions.pauseOverrunMinutes");
            range(s.breakLateMinutes, 0, 100000, "sessions.breakLateMinutes");
            range(s.breaksUsed, 0, 100000, "sessions.breakCount");
            Long pauseStarted = optLong(m, "pauseStartedAt", "sessions.pauseStartedAt");
            Long breakStarted = optLong(m, "breakStartedAt", "sessions.breakStartedAt");
            if (pauseStarted != null) throw schema("sessions.pauseStartedAt");
            if (breakStarted != null) throw schema("sessions.breakStartedAt");
            if (pauseStarted != null) timestampRange(pauseStarted, "sessions.pauseStartedAt");
            if (breakStarted != null) timestampRange(breakStarted, "sessions.breakStartedAt");
            // A missed session ended when its check-in window closed.
            if ("missed".equals(s.state)
                    && s.endedAt != s.plannedStart + 30 * MIN) {
                throw schema("sessions missed endedAt");
            }
            s.stateSince = pauseStarted != null ? pauseStarted
                    : breakStarted != null ? breakStarted
                    : s.startedAt != 0 ? s.startedAt : s.plannedStart;
            s.pauseReason = "paused".equals(s.state) ? "other" : "";
            s.emergencyBypass = reqBool(m, "emergencyBypass", "sessions.emergencyBypass");
            if (s.startedAt != 0) {
                // Closed sessions: reconstruct banked focus from the Core
                // fields for the record and reports.
                long end = s.endedAt != 0 ? s.endedAt : s.stateSince;
                long derived = end - s.startedAt
                        - s.pauseMinutesTotal * MIN - s.breakMinutesTotal * MIN;
                s.focusElapsedMs = Math.max(0, Math.min(
                        s.plannedMinutes * MIN, derived));
                Model.Template tpl = templatesById.get(s.templateId);
                int block = tpl != null ? tpl.focusMinutes : s.plannedMinutes;
                s.blockFocusMs = Math.max(0, Math.min(block * MIN,
                        s.focusElapsedMs - (long) s.breaksUsed * block * MIN));
            }
            doc.sessions.add(s);
        }
        if (doc.sessions.size() > MAX_SESSIONS) {
            throw schema("sessions cap");
        }
        int live = 0;
        for (Model.Session s : doc.sessions) if (s.isLive()) live++;
        if (live > 1) throw schema("sessions more than one live");
        List<Object> eventsList = coreSectionList(source, "events", "events", MAX_EVENTS);
        for (int sectionIndex = 0; sectionIndex < eventsList.size(); sectionIndex++) {
            Object o = eventsList.get(sectionIndex);
            eventsList.set(sectionIndex, null);
            Map<String, Object> m = reqObject(o, "events[]");
            exactKeys(m, "events[]", "seq", "at", "type", "sessionId", "detail",
                    "prevHash", "hash");
            Model.Event e = new Model.Event();
            e.seq = reqLong(m, "seq", "events.seq");
            e.at = reqLong(m, "at", "events.at");
            e.type = reqString(m, "type", "events.type");
            e.sessionId = optId(m, "sessionId", "events.sessionId");
            e.detail = reqString(m, "detail", "events.detail");
            e.prevHash = reqString(m, "prevHash", "events.prevHash");
            e.hash = reqString(m, "hash", "events.hash");
            if (!isLowerHex64(e.prevHash) || !isLowerHex64(e.hash)) {
                throw schema("events hash format");
            }
            doc.events.add(e);
        }
        if (verifyChain(doc.events) != -1) throw schema("events integrity chain broken");
        boolean detailNormalised = false;
        long prevEventAt = Long.MIN_VALUE;
        for (Model.Event e : doc.events) {
            // Unified: event times never run backwards. Append
            // clamps at write time, so a decreasing log is forged
            // or corrupt and refused, never repaired on import.
            if (e.at < prevEventAt) {
                throw schema("events.at decreasing");
            }
            prevEventAt = e.at;
            timestampRange(e.at, "events.at");
            if (e.sessionId != null && !sessionIds.contains(e.sessionId)) {
                throw schema("events.sessionId unknown");
            }
            String normDetail = normalizeDetailGuids(
                    e.type, e.detail);
            if (!normDetail.equals(e.detail)) {
                // Braced/parenthesised GUID detail accepted
                // and stored normalised, as SPEC promises;
                // the chain was verified above over either
                // spelling, and is re-sealed over the stored
                // form below.
                e.detail = normDetail;
                detailNormalised = true;
            }
            if (!isCanonicalDetail(e.type, e.detail)) {
                throw schema("events.detail non-canonical");
            }
        }
        if (detailNormalised) rechainEvents(doc);
        for (Model.Session s : doc.sessions) {
            if (!areaIds.contains(s.areaId)) throw schema("sessions.areaId unknown");
            if (!templateIds.contains(s.templateId)) {
                throw schema("sessions.templateId unknown");
            }
            if (s.scheduleRuleId != null && !ruleIds.contains(s.scheduleRuleId)) {
                throw schema("sessions.scheduleRuleId unknown");
            }
            if (s.rescheduledFromId != null
                    && !sessionIds.contains(s.rescheduledFromId)) {
                throw schema("sessions.rescheduledFromId unknown");
            }
        }
        EventIndex idx = indexEvents(doc);
        Map<String, Model.Session> sessionsById =
                new HashMap<String, Model.Session>();
        for (Model.Session s : doc.sessions) sessionsById.put(s.id, s);
        for (Model.Session s : doc.sessions) {
            SessionEvents se = idx.of(s.id);
            if (se.detailBad) throw schema("sessions event detail");
            if (storedAttempts.get(s.id) != se.count("distraction_attempt")) {
                throw schema("sessions.distractionAttempts does not match events");
            }
            if (s.emergencyBypass != (se.count("emergency_bypass") > 0)) {
                throw schema("sessions.emergencyBypass does not match events");
            }
            if (s.pauseCount != se.count("pause_started")) {
                throw schema("sessions.pauseCount does not match events");
            }
            if (s.breaksUsed != se.count("break_started")) {
                throw schema("sessions.breakCount does not match events");
            }
            if (s.pauseMinutesTotal != Math.min(100000L, se.pauseMinutes)) {
                throw schema("sessions.pauseMinutesTotal does not match events");
            }
            if (s.breakMinutesTotal != Math.min(100000L, se.breakMinutes)) {
                throw schema("sessions.breakMinutesTotal does not match events");
            }
            if (s.pauseOverrunMinutes != Math.min(100000L, se.pauseOverrun)) {
                throw schema("sessions.pauseOverrunMinutes does not match events");
            }
            if (s.breakLateMinutes != Math.min(100000L, se.breakLate)) {
                throw schema("sessions.breakLateMinutes does not match events");
            }
            if (se.startedCount > 1) throw schema("sessions started twice");
            int expectedLate = se.startedCount == 0 || se.lateStart == null
                    ? 0 : se.lateStart;
            if (s.lateStartMinutes != expectedLate) {
                throw schema("sessions.lateStartMinutes does not match events");
            }
            if (("scheduled".equals(s.state) || "checkin".equals(s.state))
                    && (s.focusScore != null || s.integrityScore != null
                            || s.pauseMinutesTotal != 0
                            || s.breakMinutesTotal != 0)) {
                throw schema("sessions not-started counters/scores");
            }
            // Legal state matrix, unified: a session that never
            // started carries no run counters, no emergency flag
            // and no exit request; completed/broken started and
            // ended; emergency bypass belongs to broken only.
            boolean neverStarted = "scheduled".equals(s.state)
                    || "missed".equals(s.state)
                    || ("cancelled".equals(s.state) && s.startedAt == 0);
            if (neverStarted && (s.pauseCount != 0 || s.breaksUsed != 0
                    || s.pauseMinutesTotal != 0 || s.breakMinutesTotal != 0
                    || s.pauseOverrunMinutes != 0 || s.breakLateMinutes != 0
                    || s.lateStartMinutes != 0
                    || storedAttempts.get(s.id) != 0
                    || s.emergencyBypass || s.exitRequestId != null
                    || se.startedCount != 0)) {
                throw schema("sessions " + s.state
                        + " carries run state it cannot have");
            }
            // Event/state matrix: terminal and run events must
            // agree with the state (a scheduled session carrying a
            // session_completed line is rejected, never repaired).
            int terminalCompleted = se.count("session_completed");
            int terminalBroken = se.count("session_broken");
            int terminalMissed = se.count("session_missed");
            int terminalCancelled = se.count("session_cancelled");
            int runEvents = se.count("checkin_started")
                    + se.count("session_locked")
                    + se.count("pause_started") + se.count("pause_ended")
                    + se.count("break_started") + se.count("break_ended")
                    + se.count("break_return_late")
                    + se.count("distraction_attempt")
                    + se.count("exit_requested") + se.count("exit_approved")
                    + se.count("exit_rejected")
                    + se.count("emergency_bypass")
                    + se.count("tracking_gap")
                    + se.count("device_restarted");
            if ("scheduled".equals(s.state)
                    && (terminalCompleted + terminalBroken + terminalMissed
                            + terminalCancelled + runEvents) != 0) {
                throw schema("sessions scheduled carries run/terminal events");
            }
            if ("missed".equals(s.state)
                    && (terminalCompleted + terminalBroken
                            + terminalCancelled + runEvents != 0
                            || terminalMissed != 1)) {
                throw schema("sessions missed event matrix");
            }
            if ("cancelled".equals(s.state)
                    && (terminalCompleted + terminalBroken
                            + terminalMissed != 0
                            || terminalCancelled != 1
                            || (s.startedAt == 0 && runEvents != 0))) {
                throw schema("sessions cancelled event matrix");
            }
            if ("completed".equals(s.state)
                    && (terminalCompleted != 1 || terminalBroken != 0
                            || terminalMissed != 0
                            || terminalCancelled != 0)) {
                throw schema("sessions completed event matrix");
            }
            // Broken carries session_broken, emergency_bypass
            // alone (old Windows backups), or both together;
            // each at most once, at least one of them.
            if ("broken".equals(s.state)
                    && ((terminalBroken != 1
                            && !(terminalBroken == 0
                                && se.count("emergency_bypass") == 1))
                            || se.count("emergency_bypass") > 1
                            || terminalCompleted != 0
                            || terminalMissed != 0
                            || terminalCancelled != 0)) {
                throw schema("sessions broken event matrix");
            }
            if ("scheduled".equals(s.state)
                    && (s.startedAt != 0 || s.endedAt != 0)) {
                throw schema("sessions scheduled timestamps");
            }
            if ("missed".equals(s.state) && s.startedAt != 0) {
                throw schema("sessions missed startedAt");
            }
            if (("completed".equals(s.state) || "broken".equals(s.state))
                    && (s.startedAt == 0 || s.endedAt == 0)) {
                throw schema("sessions " + s.state + " timestamps");
            }
            if (s.emergencyBypass && !"broken".equals(s.state)) {
                throw schema("sessions emergencyBypass only when broken");
            }
            if ("cancelled".equals(s.state)
                    && (s.focusScore != null || s.integrityScore != null)) {
                throw schema("sessions cancelled scored");
            }
            if (s.rescheduledFromId != null) {
                Model.Session origin = sessionsById.get(s.rescheduledFromId);
                if (origin == null || !"missed".equals(origin.state)
                        || origin.rescheduledFromId != null
                        || s.id.equals(origin.id)) {
                    throw schema("sessions.rescheduledFromId");
                }
            }
            s.outcomeEdited = se.count("manual_edit") > 0;
        }
        // One recovery per missed session.
        Set<String> recoveredFrom = new HashSet<String>();
        for (Model.Session s : doc.sessions) {
            if (s.rescheduledFromId != null
                    && !recoveredFrom.add(s.rescheduledFromId)) {
                throw schema("sessions.rescheduledFromId duplicate");
            }
        }
        // Start/end stamps match their events exactly, except
        // missed/cancelled-after-missed whose event lands at
        // discovery/cancellation, at or after endedAt.
        for (Model.Event e : doc.events) {
            if (e.sessionId == null) continue;
            Model.Session owner = sessionsById.get(e.sessionId);
            if (owner == null) continue;
            if ("session_started".equals(e.type)
                    && e.at != owner.startedAt) {
                throw schema("events session_started at mismatch");
            }
            if (("session_completed".equals(e.type)
                    || "session_broken".equals(e.type))
                    && e.at != owner.endedAt) {
                throw schema("events session end at mismatch");
            }
            if ("emergency_bypass".equals(e.type)
                    && e.at != owner.endedAt) {
                throw schema("events emergency_bypass at mismatch");
            }
            if (("session_missed".equals(e.type)
                    || ("session_cancelled".equals(e.type)
                        && owner.startedAt == 0
                        && owner.endedAt
                                == owner.plannedStart + 30 * MIN))
                    && e.at < owner.endedAt) {
                throw schema("events session missed/cancelled at");
            }
        }
        Set<String> exitIds = new HashSet<String>();
        List<Object> exitRequestsList = coreSectionList(source, "exitRequests", "exitRequests", MAX_EXITS);
        for (int sectionIndex = 0; sectionIndex < exitRequestsList.size(); sectionIndex++) {
            Object o = exitRequestsList.get(sectionIndex);
            exitRequestsList.set(sectionIndex, null);
            Map<String, Object> m = reqObject(o, "exitRequests[]");
            exactKeys(m, "exitRequests[]", "id", "sessionId", "at", "category",
                    "answers", "reasonText", "decision", "score", "reasons",
                    "decidedBy", "codeHash", "codeExpiresAt", "codeUsedAt",
                    "codeAttempts");
            Model.ExitRequest r = new Model.ExitRequest();
            r.id = reqId(m, "id", "exitRequests.id"); unique(exitIds, r.id, "exitRequests");
            r.sessionId = reqId(m, "sessionId", "exitRequests.sessionId");
            if (!sessionIds.contains(r.sessionId)) throw schema("exitRequests.sessionId unknown");
            Model.Session exitSession = sessionsById.get(r.sessionId);
            if (exitSession == null || exitSession.startedAt == 0) {
                throw schema("exitRequests session never started");
            }
            r.at = reqLong(m, "at", "exitRequests.at");
            timestampRange(r.at, "exitRequests.at");
            r.category = reqString(m, "category", "exitRequests.category");
            oneOf(r.category, "exitRequests.category", "health", "family",
                    "work_urgent", "technical", "other");
            Map<String, Object> answers = reqObject(m.get("answers"), "exitRequests.answers");
            exactKeys(answers, "exitRequests.answers", "category", "consequenceText",
                    "someoneElseCanHandle", "delegateNote", "knewBeforeSession",
                    "learnedMinutesAgo", "reasonText");
            String answerCategory = reqString(answers, "category", "answers.category");
            if (!answerCategory.equals(r.category)) throw schema("answers.category mismatch");
            r.consequence = reqString(answers, "consequenceText", "answers.consequenceText", true);
            r.canDelegate = reqBool(answers, "someoneElseCanHandle", "answers.someoneElseCanHandle");
            r.delegateHow = reqString(answers, "delegateNote", "answers.delegateNote");
            r.knewBefore = reqBool(answers, "knewBeforeSession", "answers.knewBeforeSession");
            Integer learned = optInt(answers, "learnedMinutesAgo", "answers.learnedMinutesAgo");
            if (learned != null) range(learned, 0, 100000, "answers.learnedMinutesAgo");
            r.learnedMinutesAgo = learned == null ? -1 : learned;
            String answerReason = reqString(answers, "reasonText", "answers.reasonText", true);
            r.reasonText = reqString(m, "reasonText", "exitRequests.reasonText", true);
            if (!answerReason.equals(r.reasonText)) throw schema("exitRequests.reasonText mismatch");
            r.decision = reqString(m, "decision", "exitRequests.decision");
            oneOf(r.decision, "exitRequests.decision", "approved", "rejected");
            r.score = reqInt(m, "score", "exitRequests.score");
            range(r.score, 0, 100, "exitRequests.score");
            if ("approved".equals(r.decision) && r.score < APPROVE_AT) {
                throw schema("exitRequests approved below threshold");
            }
            List<String> rawReasons = new ArrayList<String>();
            for (Object x : reqArray(m, "reasons", "exitRequests.reasons", 1000)) {
                if (!(x instanceof String)) throw schema("exitRequests.reasons");
                rawReasons.add((String) x);
            }
            // Reasons must already be in stored form (sanitized,
            // at most 50 x 300); anything else is refused, not trimmed.
            r.reasons = sanitizeReasonsForBackup(rawReasons);
            java.util.List<String> mappedRaw =
                    new ArrayList<String>();
            for (String rawReason : rawReasons) {
                String mapped = "pending-decision".equals(rawReason)
                        ? "pending_interrupted" : rawReason;
                if (!mappedRaw.contains(mapped)) {
                    mappedRaw.add(mapped);
                }
            }
            if (!r.reasons.equals(mappedRaw)) {
                throw schema("exitRequests.reasons");
            }
            requireCanonicalReasons(r.reasons);
            r.decidedBy = reqString(m, "decidedBy", "exitRequests.decidedBy");
            oneOf(r.decidedBy, "exitRequests.decidedBy", "local",
                    "ai:openai-compatible", "ai:anthropic", "ai:gemini");
            r.codeHash = optString(m, "codeHash", "exitRequests.codeHash");
            Long expires = optLong(m, "codeExpiresAt", "exitRequests.codeExpiresAt");
            Long used = optLong(m, "codeUsedAt", "exitRequests.codeUsedAt");
            r.codeExpiresAt = expires == null ? 0 : expires;
            r.codeUsedAt = used == null ? 0 : used;
            if (expires != null) timestampRange(expires, "exitRequests.codeExpiresAt");
            if (used != null) timestampRange(used, "exitRequests.codeUsedAt");
            if (used != null && expires != null && used > expires) {
                throw schema("exitRequests codeUsedAt after expiry");
            }
            if ("rejected".equals(r.decision)
                    && (r.codeHash != null || expires != null
                            || used != null)) {
                throw schema("exitRequests rejected code fields");
            }
            // Unified with Windows: a spent code may still carry
            // its hash and/or expiry (used no later than expiry,
            // checked above); both are stripped below with every
            // imported code. An unused code still needs hash and
            // expiry together or neither.
            if (used == null && (r.codeHash == null) != (expires == null)) {
                throw schema("exitRequests code hash/expiry mismatch");
            }
            if (r.codeHash != null
                    && (!"approved".equals(r.decision)
                        || !r.codeHash.matches("[0-9a-f]{64}"))) {
                throw schema("exitRequests code without expiry");
            }
            int storedCodeAttempts = reqInt(m, "codeAttempts",
                    "exitRequests.codeAttempts");
            range(storedCodeAttempts, 0, MAX_CODE_ATTEMPTS,
                    "exitRequests.codeAttempts");
            if (storedCodeAttempts != derivedCodeAttempts(idx, r)) {
                throw schema("exitRequests.codeAttempts does not match events");
            }
            r.codeAttempts = storedCodeAttempts;
            // Exit codes never survive an import: hash and expiry are
            // cleared together so no code issued on another device (or
            // before the backup) can end a session here. Attempts stay.
            r.codeHash = null;
            r.codeExpiresAt = 0;
            doc.exits.add(r);
        }
        Map<String, Model.ExitRequest> exitsById =
                new HashMap<String, Model.ExitRequest>();
        Map<String, List<Model.ExitRequest>> exitsBySession =
                new HashMap<String, List<Model.ExitRequest>>();
        for (Model.ExitRequest r : doc.exits) {
            exitsById.put(r.id, r);
            List<Model.ExitRequest> list = exitsBySession.get(r.sessionId);
            if (list == null) {
                list = new ArrayList<Model.ExitRequest>();
                exitsBySession.put(r.sessionId, list);
            }
            list.add(r);
        }
        for (List<Model.ExitRequest> list : exitsBySession.values()) {
            java.util.Collections.sort(list,
                    new java.util.Comparator<Model.ExitRequest>() {
                @Override public int compare(Model.ExitRequest a,
                                             Model.ExitRequest b) {
                    int c = Long.compare(a.at, b.at);
                    return c != 0 ? c : a.id.compareTo(b.id);
                }
            });
        }
        // Timing retries derive from the exit requests, which are
        // parsed after the event index: recompute before scoring.
        recomputeTimingRetries(idx, doc);
        for (Model.Session s : doc.sessions) {
            if (s.exitRequestId != null) {
                Model.ExitRequest owner = exitsById.get(s.exitRequestId);
                if (owner == null || !s.id.equals(owner.sessionId)
                        || !"approved".equals(owner.decision)) {
                    throw schema("sessions.exitRequestId not approved");
                }
            }
            if (s.isClosed()) {
                // Scores must match the event log exactly: a
                // non-canonical integrity grade is refused.
                Scores sc = score(idx, s);
                boolean unscoredCancelled = "cancelled".equals(s.state)
                        && s.focusScore == null && s.integrityScore == null;
                if (!unscoredCancelled) {
                    if (s.focusScore == null
                            || s.focusScore.intValue() != sc.focus) {
                        throw schema("sessions.focusScore does not match events");
                    }
                    if (s.integrityScore == null
                            || s.integrityScore.intValue() != sc.integrity) {
                        throw schema("sessions.integrityScore does not match events");
                    }
                }
            }
            // Cooldown derivation in request-time order, never file
            // order: an earlier rejection earns the shorter cooldown.
            int rejections = 0;
            long cooldownUntil = 0;
            List<Model.ExitRequest> mine = exitsBySession.get(s.id);
            if (mine != null) {
                for (Model.ExitRequest r : mine) {
                    if ("rejected".equals(r.decision)) {
                        rejections++;
                        cooldownUntil = Math.max(cooldownUntil,
                                r.at + cooldownMinutes(rejections) * MIN);
                    }
                }
            }
            s.exitRejections = rejections;
            s.exitCooldownUntil = cooldownUntil;
        }
        Map<String, Object> settings = reqObject(source.section("settings"), "settings");
        exactKeys(settings, "settings", "language", "alertsSound", "alertsEscalate",
                "aiProvider", "aiModel", "aiBaseUrl", "aiConsentAt", "strongerLock",
                "dndDuringSession");
        Model.Settings st = new Model.Settings();
        String language = optString(settings, "language", "settings.language");
        if (language != null) oneOf(language, "settings.language", "ar", "en");
        st.language = language == null ? "system" : language;
        st.alertsSound = reqBool(settings, "alertsSound", "settings.alertsSound");
        st.alertsEscalate = reqBool(settings, "alertsEscalate", "settings.alertsEscalate");
        st.aiProvider = optString(settings, "aiProvider", "settings.aiProvider");
        if (st.aiProvider != null) {
            oneOf(st.aiProvider, "settings.aiProvider",
                    "openai-compatible", "anthropic", "gemini");
        }
        st.aiModel = optString(settings, "aiModel", "settings.aiModel");
        if (st.aiModel != null && st.aiProvider == null) {
            throw schema("settings.aiModel orphan");
        }
        if (st.aiModel != null && !isValidAiModel(st.aiModel)) {
            throw schema("settings.aiModel");
        }
        st.aiBaseUrl = optString(settings, "aiBaseUrl", "settings.aiBaseUrl");
        if (st.aiBaseUrl != null && st.aiBaseUrl.length() > 2000) {
            throw schema("settings.aiBaseUrl");
        }
        if (st.aiBaseUrl != null && !"openai-compatible".equals(st.aiProvider)) {
            throw schema("settings.aiBaseUrl only for openai-compatible");
        }
        if (st.aiBaseUrl != null) {
            String strictBase = strictAiBaseUrl(st.aiBaseUrl);
            if (strictBase == null) throw schema("settings.aiBaseUrl");
            st.aiBaseUrl = strictBase;
        }
        Long consent = optLong(settings, "aiConsentAt", "settings.aiConsentAt");
        if (consent != null) timestampRange(consent, "settings.aiConsentAt");
        if (consent != null && st.aiProvider == null) {
            throw schema("settings.aiConsentAt orphan");
        }
        // The whole AI link is local to the device that made it:
        // provider, model, base URL and consent were validated
        // above, then cleared inside the parser itself, so no
        // caller can resurrect a link (or its orphan key) from an
        // imported document.
        st.aiProvider = null;
        st.aiModel = null;
        st.aiBaseUrl = null;
        clearAiConsent(st);
        // Imported strongerLock never enables protection without
        // explicit review on this device (unified with Windows):
        // the flag is zeroed; actual device-admin state is
        // untouched and re-synced when Settings is reviewed.
        reqBool(settings, "strongerLock", "settings.strongerLock");
        st.strongerLock = false;
        st.dndDuringSession = reqBool(settings, "dndDuringSession", "settings.dndDuringSession");
        doc.settings = st;
        return doc;
    }

    // ---------------------------------------------------------- scheduling
    /** Creates scheduled sessions for the coming 7 days from enabled rules.
     *  Idempotent: a rule+plannedStart pair is created once. Returns count. */
    static int generateScheduled(Model.Doc doc, long now, TimeZone tz) {
        if (now < 0 || now > MAX_TIMESTAMP) {
            throw new IllegalArgumentException(
                    "generation_time_out_of_range");
        }
        synchronized (Model.Doc.LOCK) {
            return generateScheduledLocked(doc, now, tz);
        }
    }
    private static int generateScheduledLocked(Model.Doc doc, long now,
                                               TimeZone tz) {
        // Growth policy: minting stops at the session/event caps
        // or the byte block estimate (checked per mint below);
        // a full exit collection never stops generation.
        long runningBytes = estimateDocBytesCached(doc);
        int created = 0;
        Map<String, Model.Area> areasById = new HashMap<String, Model.Area>();
        for (Model.Area a : doc.areas) {
            areasById.put(normalizeGuidId(a.id), a);
        }
        Map<String, Model.Template> templatesById =
                new HashMap<String, Model.Template>();
        for (Model.Template t : doc.templates) {
            templatesById.put(normalizeGuidId(t.id), t);
        }
        // Existing rule occurrences by rule + local calendar day, so a
        // timezone change (same rule, same local day, different epoch)
        // never duplicates a session. A cancelled occurrence still
        // counts: the user cancelled that day's session on purpose.
        // Rule-edit drops detach the session from the rule first, so a
        // changed rule can still generate its replacement.
        Set<String> existing = new HashSet<String>();
        Map<Long, Long> dayCache = new HashMap<Long, Long>();
        for (Model.Session x : doc.sessions) {
            if (x.scheduleRuleId != null) {
                Long day = dayCache.get(x.plannedStart);
                if (day == null) {
                    day = dayStartMs(x.plannedStart, tz);
                    dayCache.put(x.plannedStart, day);
                }
                existing.add(normalizeGuidId(x.scheduleRuleId)
                        + "@" + day);
            }
        }
        // Validate each rule/template once, not once per day:
        // 1000 rules x 7 days must not repeat template validation,
        // goal scans and weekday set building.
        java.util.List<Model.ScheduleRule> validRules =
                new ArrayList<Model.ScheduleRule>();
        Map<Model.ScheduleRule, boolean[]> ruleDays =
                new java.util.IdentityHashMap<Model.ScheduleRule,
                        boolean[]>();
        Map<String, Boolean> templateOk =
                new HashMap<String, Boolean>();
        for (Model.ScheduleRule r : doc.rules) {
            if (!r.enabled) continue;
            Model.Area area = areasById.get(normalizeGuidId(r.areaId));
            Model.Template t = templatesById.get(
                    normalizeGuidId(r.templateId));
            if (area == null || area.archived || t == null) continue;
            if (!isCanonicalId(normalizeGuidId(r.id))
                    || !isCanonicalId(normalizeGuidId(r.areaId))
                    || !isCanonicalId(normalizeGuidId(r.templateId))) {
                continue;
            }
            Boolean ok = templateOk.get(normalizeGuidId(t.id));
            if (ok == null) {
                String tplName = builtinCoreName(t.id) != null
                        ? builtinCoreName(t.id) : t.name;
                ok = validateTemplateValues(tplName, t.kind,
                        t.focusMinutes, t.breakMinutes,
                        t.breaksAllowed, t.pausesAllowed,
                        t.pauseMaxMinutes, t.strictness) == null;
                templateOk.put(normalizeGuidId(t.id), ok);
            }
            if (!ok) continue;
            if (!validGoalText(r.goalText)) continue;
            if (r.weekdays == null || r.weekdays.isEmpty()) continue;
            boolean[] days = new boolean[8];
            boolean weekdaysOk = true;
            for (Integer d : r.weekdays) {
                if (d == null || d < 1 || d > 7 || days[d]) {
                    weekdaysOk = false;
                } else {
                    days[d] = true;
                }
            }
            if (!weekdaysOk) continue;
            if (r.startMinuteOfDay < 0 || r.startMinuteOfDay > 1439) {
                continue;
            }
            validRules.add(r);
            ruleDays.put(r, days);
        }
        Map<String, Long> wallCache = new HashMap<String, Long>();
        Calendar todayCal = Calendar.getInstance(tz);
        todayCal.setTimeInMillis(now);
        // Collect every candidate first, then mint in unified
        // order (plannedStart, then rule id) so caps/byte clipping
        // never favour a later session of an earlier-listed rule.
        final java.util.List<Object[]> candidates =
                new ArrayList<Object[]>();
        for (int day = 0; day < 7; day++) {
            Calendar date = Calendar.getInstance(
                    TimeZone.getTimeZone("UTC"));
            date.clear();
            date.set(todayCal.get(Calendar.YEAR),
                    todayCal.get(Calendar.MONTH),
                    todayCal.get(Calendar.DAY_OF_MONTH) + day);
            int dow = date.get(Calendar.DAY_OF_WEEK);
            int iso = dow == Calendar.SUNDAY ? 7 : dow - 1;
            int year = date.get(Calendar.YEAR);
            int month = date.get(Calendar.MONTH);
            int dayOfMonth = date.get(Calendar.DAY_OF_MONTH);
            for (Model.ScheduleRule r : validRules) {
                if (!ruleDays.get(r)[iso]) continue;
                String wallKey = day + ":" + r.startMinuteOfDay;
                Long plannedBox = wallCache.get(wallKey);
                long planned;
                if (plannedBox == null) {
                    planned = wallTimeMs(year, month, dayOfMonth,
                            r.startMinuteOfDay, tz);
                    wallCache.put(wallKey, planned);
                } else {
                    planned = plannedBox.longValue();
                }
                // Generation never crosses the unified 2100
                // bound: planned start plus planned minutes
                // stays at or before it, or nothing is minted.
                Model.Template candTemplate = templatesById.get(
                        normalizeGuidId(r.templateId));
                if (planned < 0 || planned > MAX_TIMESTAMP
                        || candTemplate == null
                        || candTemplate.focusMinutes < 0
                        || planned > MAX_TIMESTAMP
                                - (long) candTemplate.focusMinutes
                                        * MIN) continue;
                if (planned + 30 * MIN <= now) continue;
                Long plannedDay = dayCache.get(planned);
                if (plannedDay == null) {
                    plannedDay = dayStartMs(planned, tz);
                    dayCache.put(planned, plannedDay);
                }
                String key = normalizeGuidId(r.id) + "@" + plannedDay;
                if (existing.contains(key)) continue;
                candidates.add(new Object[]{planned, r, key});
            }
        }
        java.util.Collections.sort(candidates,
                new java.util.Comparator<Object[]>() {
            @Override public int compare(Object[] a, Object[] b) {
                int c = Long.compare((Long) a[0], (Long) b[0]);
                if (c != 0) return c;
                return String.valueOf(normalizeGuidId(
                        ((Model.ScheduleRule) a[1]).id)).compareTo(
                        String.valueOf(normalizeGuidId(
                                ((Model.ScheduleRule) b[1]).id)));
            }
        });
        for (Object[] cand : candidates) {
            long planned = (Long) cand[0];
            Model.ScheduleRule r = (Model.ScheduleRule) cand[1];
            String key = (String) cand[2];
            if (existing.contains(key)) continue;
            Model.Template t = templatesById.get(normalizeGuidId(r.templateId));
            // Unified mint cost: 2048 + escaped goal bytes
            // (without the surrounding quotes), as on Windows.
            long mintBytes = 2048
                    + Math.max(0, jsonStringBytes(r.goalText) - 2);
            if (doc.sessions.size() >= MAX_SESSIONS
                    || doc.events.size()
                            >= MAX_EVENTS - EVENT_CLOSE_RESERVE) {
                return created;
            }
            if (runningBytes + mintBytes > DOC_BLOCK_BYTES) {
                // Skip the expensive candidate; a cheaper later
                // candidate may still mint, as on Windows.
                continue;
            }
            existing.add(key);
            runningBytes += mintBytes;
            Model.Session sess = new Model.Session();
            sess.areaId = normalizeGuidId(r.areaId);
            sess.templateId = normalizeGuidId(r.templateId);
            sess.scheduleRuleId = normalizeGuidId(r.id);
            sess.goalText = r.goalText;
            sess.plannedStart = planned;
            sess.plannedMinutes = t.focusMinutes;
            doc.sessions.add(sess);
            appendEvent(doc, "session_scheduled", sess.id, "source=rule", now);
            created++;
        }
        return created;
    }

    /** Disabling/editing/deleting a rule cancels only its future
     *  scheduled sessions. Today's due unstarted session (and
     *  any scheduled session whose planned start has arrived)
     *  separates from the rule and becomes missed, never
     *  rewritten as cancelled, as on Windows. A live check-in
     *  is never cancelled by a rule change. Started, live and
     *  past sessions stay as their own records; on delete they
     *  are detached from the removed rule. Returns cancelled
     *  ids so alarms can be dropped. */
    static List<String> cancelRuleSessions(Model.Doc doc, String ruleId,
                                           long now, TimeZone tz) {
        return cancelRuleSessions(doc, ruleId, now, tz, false);
    }
    private static List<String> cancelRuleSessions(Model.Doc doc,
            String ruleId, long now, TimeZone tz,
            boolean detachAll) {
        List<String> cancelled = new ArrayList<String>();
        long todayStart = dayStartMs(now, tz);
        String want = ruleId == null ? null
                : normalizeGuidId(ruleId.trim());
        for (Model.Session s : doc.sessions) {
            if (want == null || !want.equals(
                    normalizeGuidId(s.scheduleRuleId))) continue;
            // Only a future scheduled occurrence cancels. A due
            // or past one separates from the rule below and
            // becomes missed, never rewritten as cancelled.
            boolean cancellable = "scheduled".equals(s.state)
                    && s.plannedStart > now;
            if (!cancellable) {
                // Past/closed records detach even on edit; a live
                // session (check-in, active, paused or break),
                // even one planned yesterday, keeps its rule link
                // while the rule exists so generation cannot mint
                // a duplicate beside it, and detaches only on
                // delete.
                if (detachAll || s.isClosed()
                        || (!s.isLive()
                            && s.plannedStart < todayStart)
                        || ("scheduled".equals(s.state)
                            && s.plannedStart <= now)) {
                    s.scheduleRuleId = null;
                }
                continue;
            }
            s.state = "cancelled";
            s.endedAt = Math.max(0L, Math.min(MAX_TIMESTAMP, now));
            // A cancelled record carries no residue of a run,
            // except startedAt, which remains as recorded:
            // cancelling a future occurrence never rewrites
            // history, as on Windows.
            s.focusScore = null;
            s.integrityScore = null;
            s.scheduleRuleId = null;
            s.exitRequestId = null;
            s.emergencyBypass = false;
            s.pauseCount = 0;
            s.pauseMinutesTotal = 0;
            s.pauseOverrunMinutes = 0;
            s.pauseReason = "";
            s.breaksUsed = 0;
            s.breakMinutesTotal = 0;
            s.breakLateMinutes = 0;
            s.lateStartMinutes = 0;
            s.doneCount = "";
            s.doneUnit = "";
            s.stuckPoint = "";
            s.note = "";
            s.focusElapsedMs = 0;
            s.stateSince = 0;
            s.blockFocusMs = 0;
            s.stateElapsedMs = 0;
            s.anchorElapsedRealtime = 0;
            s.lastMonitoredElapsedRealtime = 0;
            s.gapAllowanceSeconds = 0;
            s.anchorBootCount = 0;
            s.restartRecordedBootCount = 0;
            s.dndPriorFilter = -1;
            s.dndAppliedFilter = -1;
            s.dndAppliedAt = 0;
            s.dndPermissionLostRecorded = false;
            s.dndTamperRecordedAt = 0;
            s.exitRejections = 0;
            s.exitCooldownUntil = 0;
            s.exitCooldownMonoUntil = 0;
            s.exitCooldownBootCount = 0;
            s.outcomeEdited = false;
            s.recovered = false;
            s.dndApplied = false;
            appendEvent(doc, "session_cancelled", s.id,
                    "reason=rule_changed", now);
            cancelled.add(s.id);
        }
        return cancelled;
    }
    /** Pending-export v3: the header is inside the wrapped
     *  plaintext, so event/created/generation/written are
     *  authenticated with the payload. plainLength is the full
     *  unwrapped length: header line + payload. */
    static final int PENDING_WRAP_OVERHEAD = 28;
    private static Long canonicalPendingLong(String v, long lo, long hi) {
        if (v == null || v.isEmpty() || v.length() > 19) return null;
        if (v.length() > 1 && v.charAt(0) == '0') return null;
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (c < '0' || c > '9') return null;
        }
        try {
            long n = Long.parseLong(v);
            return n >= lo && n <= hi ? Long.valueOf(n) : null;
        } catch (NumberFormatException e) { return null; }
    }
    static boolean pendingExportIdValid(String id) {
        return id != null && id.length() == 36 && isGuidShape(id)
                && id.equals(id.toLowerCase(Locale.ROOT));
    }
    static boolean pendingExportHeaderValid(String header,
                                            long plainLength,
                                            long now) {
        if (header == null) return false;
        String[] parts = header.split("\\|", -1);
        if ((parts.length != 6 && parts.length != 7)
                || !"v3".equals(parts[0])) return false;
        if (!("backup".equals(parts[1]) || "text/csv".equals(parts[1])
                || "application/pdf".equals(parts[1]))) return false;
        if (!("0".equals(parts[5]) || "1".equals(parts[5]))) return false;
        if (parts.length == 7 && !pendingExportIdValid(parts[6])) {
            return false;
        }
        Long created = canonicalPendingLong(parts[2], 1, MAX_TIMESTAMP);
        Long length = canonicalPendingLong(parts[3], 1, MAX_BACKUP_BYTES);
        Long generation = canonicalPendingLong(parts[4], 1,
                1000000000L);
        if (created == null || length == null || generation == null) {
            return false;
        }
        long headerBytes =
                header.getBytes(StandardCharsets.UTF_8).length + 1;
        if (plainLength != headerBytes + length.longValue()) return false;
        return pendingExportValid(created.longValue(), now,
                length.longValue());
    }
    static boolean pendingExportWritten(String header) {
        if (header == null) return false;
        String[] parts = header.split("\\|", -1);
        return (parts.length == 6 || parts.length == 7)
                && "v3".equals(parts[0]) && "1".equals(parts[5]);
    }
    /** Every notification channel variant actually used, so the
     *  muted check inspects the right channels. */
    static List<String> notificationChannelIds(boolean session,
                                               boolean sound,
                                               boolean escalate,
                                               boolean bypass) {
        List<String> ids = new ArrayList<String>();
        String base = session ? "session" : "reminders";
        String suffix = (sound ? "_s" : "_q");
        String bypassSuffix = bypass ? "_b" : "";
        // Non-escalating calls use the no-vibrate variant;
        // escalating calls use the vibrate variant when enabled.
        ids.add(base + suffix + "_n" + bypassSuffix);
        if (escalate) ids.add(base + suffix + "_v" + bypassSuffix);
        return ids;
    }
    /** A rule generates only when it is whole: area and template exist,
     *  goal written, weekdays within 1..7, start within the day. */
    /** A goal is visible text with no bidi/format controls and no
     *  line breaks; a mathematical letter is a letter. */
    static boolean validGoalText(String goal) {
        if (hasLoneSurrogate(goal)) return false;
        if (!hasVisibleText(goal)) return false;
        for (int i = 0; i < goal.length();) {
            int cp = goal.codePointAt(i);
            int type = unicode16Type(cp);
            if (isNameControlCp(cp)) return false;
            if (cp != ' ' && (type == Character.CONTROL
                    || type == Character.FORMAT
                    || type == Character.LINE_SEPARATOR
                    || type == Character.PARAGRAPH_SEPARATOR)) {
                return false;
            }
            if (isFormatMark(cp)) return false;
            i += Character.charCount(cp);
        }
        return true;
    }
    /** Why an area cannot be archived now, or null: an enabled
     *  rule or an upcoming session would be stranded. */
    static String archiveAreaRefusal(Model.Doc doc, String areaId,
                                     long now) {
        String want = areaId == null ? null
                : normalizeGuidId(areaId);
        for (Model.Session x : doc.sessions) {
            if (want != null && want.equals(
                    normalizeGuidId(x.areaId)) && x.isLive()) {
                return "live_session_locked";
            }
        }
        for (Model.ScheduleRule r : doc.rules) {
            if (r.enabled && want != null && want.equals(
                    normalizeGuidId(r.areaId))) {
                return "area_has_upcoming";
            }
        }
        for (Model.Session x : doc.sessions) {
            if (want != null && want.equals(
                    normalizeGuidId(x.areaId))
                    && ("scheduled".equals(x.state)
                            || "checkin".equals(x.state))
                    && x.plannedStart + 30 * MIN > now) {
                return "area_has_upcoming";
            }
        }
        return null;
    }
    /** Deleting a rule cancels its future sessions first (with
     *  records), then removes the rule. Returns cancelled ids. */
    static List<String> deleteRule(Model.Doc doc, String ruleId,
                                   long now, TimeZone tz) {
        String want = ruleId == null ? null
                : normalizeGuidId(ruleId);
        boolean exists = false;
        if (want != null) {
            for (Model.ScheduleRule r : doc.rules) {
                if (want.equals(normalizeGuidId(r.id))) {
                    exists = true;
                    break;
                }
            }
        }
        if (!exists) return new ArrayList<String>();
        List<String> cancelled = cancelRuleSessions(doc, ruleId, now,
                tz, true);
        java.util.Iterator<Model.ScheduleRule> it = doc.rules.iterator();
        while (it.hasNext()) {
            if (want != null && want.equals(
                    normalizeGuidId(it.next().id))) it.remove();
        }
        return cancelled;
    }
    static boolean validScheduleRule(Model.Doc doc, Model.ScheduleRule r) {
        if (r == null || doc == null
                || !isCanonicalId(normalizeGuidId(r.id))) return false;
        Model.Area ruleArea = null;
        Model.Template t = null;
        String wantArea = normalizeGuidId(r.areaId);
        String wantTemplate = normalizeGuidId(r.templateId);
        for (Model.Area a : doc.areas) {
            if (wantArea != null && wantArea.equals(
                    normalizeGuidId(a.id))) ruleArea = a;
        }
        for (Model.Template x : doc.templates) {
            if (wantTemplate != null && wantTemplate.equals(
                    normalizeGuidId(x.id))) t = x;
        }
        if (ruleArea == null || ruleArea.archived || t == null) {
            return false;
        }
        String tplName = builtinCoreName(t.id) != null
                ? builtinCoreName(t.id) : t.name;
        if (validateTemplateValues(tplName, t.kind, t.focusMinutes,
                t.breakMinutes, t.breaksAllowed, t.pausesAllowed,
                t.pauseMaxMinutes, t.strictness) != null) return false;
        if (!validGoalText(r.goalText)) return false;
        if (r.weekdays == null || r.weekdays.isEmpty()) return false;
        java.util.Set<Integer> seen = new HashSet<Integer>();
        for (Integer d : r.weekdays) {
            if (d == null || d < 1 || d > 7 || !seen.add(d)) {
                return false;
            }
        }
        return r.startMinuteOfDay >= 0 && r.startMinuteOfDay <= 1439;
    }

    /** Recovered (rescheduled) sessions already placed on that local day. */
    static int recoveredOnDay(Model.Doc doc, long dayStartMs, TimeZone tz) {
        long from = dayStartMs(dayStartMs, tz);
        long to = addCalendarDays(from, 1, tz);
        int n = 0;
        for (Model.Session s : doc.sessions) {
            if (s.rescheduledFromId != null && s.plannedStart >= from && s.plannedStart < to
                    && !"cancelled".equals(s.state)) n++;
        }
        return n;
    }

    /** Local calendar day [start, nextStart) containing ms. Calendar
     *  arithmetic, never +24h: a DST day is 23 or 25 hours. */
    /** First instant of the local date containing ms. When midnight
     *  does not exist (Cairo 2026-04-24, clocks jump 00:00 -> 01:00)
     *  the day starts at the transition instant, and the next day
     *  renormalises back to local midnight instead of drifting. */
    /** Unified DST wall-time policy: a nonexistent wall time
     *  shifts forward by the gap magnitude (02:30 in a one-hour
     *  gap becomes 03:30; a deleted day jumps to the next day at
     *  the same wall time), and an ambiguous wall time resolves
     *  to its second occurrence. */
    static long clampTimestamp(long ms) {
        return Math.max(0L, Math.min(MAX_TIMESTAMP, ms));
    }
    static long wallTimeMs(int year, int month, int dayOfMonth,
                           int minuteOfDay, TimeZone tz) {
        if (month < 0 || month > 11 || minuteOfDay < 0
                || minuteOfDay > 1439) {
            throw new IllegalArgumentException("invalid date");
        }
        int maxDay = month == 1
                ? ((year % 4 == 0 && year % 100 != 0)
                        || year % 400 == 0 ? 29 : 28)
                : (month == 3 || month == 5 || month == 8
                        || month == 10 ? 30 : 31);
        if (dayOfMonth < 1 || dayOfMonth > maxDay) {
            throw new IllegalArgumentException("invalid date");
        }
        Calendar utc = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        utc.clear();
        utc.set(year, month, dayOfMonth, minuteOfDay / 60,
                minuteOfDay % 60, 0);
        long naive = utc.getTimeInMillis();
        // Fast path: no offset transition anywhere near, so the
        // single candidate is the only occurrence.
        int off0 = tz.getOffset(naive);
        if (tz.getOffset(naive - 48 * 60 * MIN) == off0
                && tz.getOffset(naive + 48 * 60 * MIN) == off0) {
            long candidate = naive - off0;
            Calendar c = Calendar.getInstance(tz);
            c.setTimeInMillis(candidate);
            if (c.get(Calendar.YEAR) == year
                    && c.get(Calendar.MONTH) == month
                    && c.get(Calendar.DAY_OF_MONTH) == dayOfMonth
                    && c.get(Calendar.HOUR_OF_DAY) == minuteOfDay / 60
                    && c.get(Calendar.MINUTE) == minuteOfDay % 60) {
                return clampTimestamp(candidate);
            }
        }
        long best = Long.MIN_VALUE;
        java.util.Set<Integer> offsets = new HashSet<Integer>();
        for (long probe = naive - 48 * 60 * MIN;
                probe <= naive + 48 * 60 * MIN; probe += 6 * 60 * MIN) {
            offsets.add(tz.getOffset(probe));
        }
        for (Integer offset : offsets) {
            long candidate = naive - offset;
            Calendar c = Calendar.getInstance(tz);
            c.setTimeInMillis(candidate);
            if (c.get(Calendar.YEAR) == year
                    && c.get(Calendar.MONTH) == month
                    && c.get(Calendar.DAY_OF_MONTH) == dayOfMonth
                    && c.get(Calendar.HOUR_OF_DAY) == minuteOfDay / 60
                    && c.get(Calendar.MINUTE) == minuteOfDay % 60
                    && c.get(Calendar.SECOND) == 0) {
                // Repeated midnight: first occurrence. Other
                // ambiguous wall times: second occurrence.
                if (minuteOfDay == 0) {
                    if (best == Long.MIN_VALUE || candidate < best) {
                        best = candidate;
                    }
                } else if (candidate > best) {
                    best = candidate;
                }
            }
        }
        if (best != Long.MIN_VALUE) return clampTimestamp(best);
        // Gap: find the offset transition whose skipped wall
        // interval contains the requested wall time.
        long step = 15 * MIN;
        long prevT = naive - 48 * 60 * MIN;
        int prevOffset = tz.getOffset(prevT);
        for (long t = prevT + step; t <= naive + 48 * 60 * MIN; t += step) {
            int offset = tz.getOffset(t);
            if (offset != prevOffset) {
                long gapStartWall = t - step + prevOffset;
                long gapEndWall = t + offset;
                if (offset > prevOffset && naive >= gapStartWall - step
                        && naive < gapEndWall) {
                    long shifted = naive + (offset - prevOffset);
                    Calendar c = Calendar.getInstance(
                            TimeZone.getTimeZone("UTC"));
                    c.setTimeInMillis(shifted);
                    return clampTimestamp(wallTimeMs(
                            c.get(Calendar.YEAR),
                            c.get(Calendar.MONTH),
                            c.get(Calendar.DAY_OF_MONTH),
                            c.get(Calendar.HOUR_OF_DAY) * 60
                                    + c.get(Calendar.MINUTE), tz));
                }
            }
            prevT = t;
            prevOffset = offset;
        }
        return clampTimestamp(naive - tz.getOffset(naive));
    }
    static long wallTimeMs(long dayStartMs, int minuteOfDay, TimeZone tz) {
        Calendar c = Calendar.getInstance(tz);
        c.setTimeInMillis(dayStartMs);
        return wallTimeMs(c.get(Calendar.YEAR), c.get(Calendar.MONTH),
                c.get(Calendar.DAY_OF_MONTH), minuteOfDay, tz);
    }
    static long dayStartMs(long ms, TimeZone tz) {
        Calendar c = Calendar.getInstance(tz);
        c.setTimeInMillis(ms);
        int y = c.get(Calendar.YEAR), mo = c.get(Calendar.MONTH),
                d = c.get(Calendar.DAY_OF_MONTH);
        c.set(Calendar.HOUR_OF_DAY, 0); c.set(Calendar.MINUTE, 0);
        c.set(Calendar.SECOND, 0); c.set(Calendar.MILLISECOND, 0);
        long start = c.getTimeInMillis();
        // If lenient resolution landed on the previous date, step
        // forward to the first instant of the target date; if it
        // overshot into the target date past a skipped midnight,
        // that instant is already the first of the date.
        Calendar probe = Calendar.getInstance(tz);
        probe.setTimeInMillis(start);
        if (probe.get(Calendar.YEAR) != y || probe.get(Calendar.MONTH) != mo
                || probe.get(Calendar.DAY_OF_MONTH) != d) {
            long lo = start, hi = start + 48 * 60 * MIN;
            while (hi - lo > 1) {
                long mid = lo + (hi - lo) / 2;
                probe.setTimeInMillis(mid);
                boolean before = probe.get(Calendar.YEAR) < y
                        || (probe.get(Calendar.YEAR) == y
                            && (probe.get(Calendar.MONTH) < mo
                                || (probe.get(Calendar.MONTH) == mo
                                    && probe.get(Calendar.DAY_OF_MONTH) < d)));
                if (before) lo = mid; else hi = mid;
            }
            start = hi;
        }
        // Repeated midnight (clocks fall back across 00:00): the
        // lenient resolution lands on the second 00:00; the day
        // starts at the first instant carrying this local date.
        Calendar before = Calendar.getInstance(tz);
        before.setTimeInMillis(start - 1);
        if (before.get(Calendar.YEAR) == y
                && before.get(Calendar.MONTH) == mo
                && before.get(Calendar.DAY_OF_MONTH) == d) {
            long lo = start - 48 * 60 * MIN, hi = start;
            while (hi - lo > 1) {
                long mid = lo + (hi - lo) / 2;
                probe.setTimeInMillis(mid);
                boolean beforeDate = probe.get(Calendar.YEAR) < y
                        || (probe.get(Calendar.YEAR) == y
                            && (probe.get(Calendar.MONTH) < mo
                                || (probe.get(Calendar.MONTH) == mo
                                    && probe.get(Calendar.DAY_OF_MONTH)
                                            < d)));
                if (beforeDate) lo = mid; else hi = mid;
            }
            start = hi;
        }
        return clampTimestamp(start);
    }
    static long addCalendarDays(long dayStartMs, int days, TimeZone tz) {
        Calendar c = Calendar.getInstance(tz);
        c.setTimeInMillis(dayStartMs);
        c.add(Calendar.DAY_OF_YEAR, days);
        // Renormalise to local midnight of the resulting date: adding
        // a day to a skipped-midnight start (01:00) must not drift.
        long result = dayStartMs(c.getTimeInMillis(), tz);
        // A wholly skipped date (Pacific/Apia 2011-12-30) has
        // no midnight: stepping back onto it leniently lands
        // on the following day again, so -1 would return the
        // same day. The previous actual day is the day that
        // contains the instant before this day began.
        if (days < 0 && result >= dayStartMs(dayStartMs, tz)) {
            result = dayStartMs(dayStartMs(dayStartMs, tz) - 1, tz);
        }
        return clampTimestamp(result);
    }
    /** Monday-to-Monday calendar week containing ms: {start, end}. */
    static long[] weekBoundsMs(long ms, TimeZone tz) {
        long today = dayStartMs(ms, tz);
        Calendar c = Calendar.getInstance(tz);
        c.setTimeInMillis(today);
        int dow = c.get(Calendar.DAY_OF_WEEK);
        int iso = dow == Calendar.SUNDAY ? 7 : dow - 1;
        long monday = addCalendarDays(today, -(iso - 1), tz);
        return new long[]{monday, addCalendarDays(monday, 7, tz)};
    }

    // ---------------------------------------------------- lifecycle guards
    static boolean isLiveState(String state) {
        return "checkin".equals(state) || "active".equals(state)
                || "paused".equals(state) || "break".equals(state);
    }
    /** Core transition table. Check-in may break (emergency) or miss;
     *  a missed session may still be cancelled with a record. There is
     *  deliberately no checkin -> scheduled escape. */
    static boolean canTransition(String from, String to) {
        if ("scheduled".equals(from)) {
            return "checkin".equals(to) || "missed".equals(to) || "cancelled".equals(to);
        }
        if ("checkin".equals(from)) {
            return "active".equals(to) || "broken".equals(to)
                    || "missed".equals(to) || "cancelled".equals(to);
        }
        if ("active".equals(from)) {
            return "paused".equals(to) || "break".equals(to)
                    || "completed".equals(to) || "broken".equals(to);
        }
        if ("paused".equals(from) || "break".equals(from)) {
            return "active".equals(to) || "broken".equals(to);
        }
        if ("missed".equals(from)) return "cancelled".equals(to);
        return false;
    }
    static boolean checkinExpired(Model.Session s, long now) {
        return ("scheduled".equals(s.state) || "checkin".equals(s.state))
                && now >= s.plannedStart + 30 * MIN;
    }
    static boolean hasRecovered(Model.Doc doc, String originalId) {
        for (Model.Session s : doc.sessions) {
            if (originalId != null && normalizeGuidId(originalId).equals(
                    normalizeGuidId(s.rescheduledFromId))) return true;
        }
        return false;
    }
    /** One recovery only, on the original session's day or the next,
     *  at most two recovered sessions on the target day, never chained
     *  from a recovery session itself. Returns an error code or null. */
    static String rescheduleError(Model.Doc doc, Model.Session original,
                                  long targetStart, long now, TimeZone tz) {
        if (original == null || !"missed".equals(original.state)) return "not_missed";
        if (original.rescheduledFromId != null) return "already_rescheduled";
        if (hasRecovered(doc, original.id)) return "already_rescheduled";
        if (!validGoalText(cleanedRescheduleGoal(original.goalText))) {
            return "goal_required";
        }
        if (targetStart < 0 || targetStart > MAX_TIMESTAMP
                || targetStart <= now) return "target_in_past";
        long day0 = dayStartMs(original.plannedStart, tz);
        long day2 = addCalendarDays(day0, 2, tz);
        if (targetStart < day0 || targetStart >= day2) {
            return "reschedule_day_out_of_range";
        }
        if (recoveredOnDay(doc, targetStart, tz) >= 2) return "recovered_limit_reached";
        if (!canCreateSession(doc)) return "record_full";
        return null;
    }
    /** A legacy goal carrying U+2028, private-use or a
     *  noncharacter is cleaned (each separates to a space) and
     *  accepted for reschedule, as on Windows, never carried raw
     *  into the recovered session. */
    private static String cleanedRescheduleGoal(String goal) {
        return trimText(stripBidiControls(goal == null ? "" : goal));
    }
    static Model.Session applyReschedule(Model.Doc doc, Model.Session original,
                                         long targetStart, long now, TimeZone tz) {
        if (rescheduleError(doc, original, targetStart, now, tz) != null) return null;
        if (!canCreateSession(doc)
                || doc.events.size() > MAX_EVENTS - EVENT_CLOSE_RESERVE - 2) {
            return null;
        }
        Model.Session r = new Model.Session();
        r.areaId = normalizeGuidId(original.areaId);
        r.templateId = normalizeGuidId(original.templateId);
        r.goalText = cleanedRescheduleGoal(original.goalText);
        r.plannedStart = targetStart;
        r.plannedMinutes = original.plannedMinutes;
        r.scheduleRuleId = null; // a recovery belongs to no rule
        r.rescheduledFromId = normalizeGuidId(original.id);
        r.recovered = true;
        if (!isCanonicalId(r.rescheduledFromId)) return null;
        doc.sessions.add(r);
        Model.Event first = appendEvent(doc, "session_rescheduled",
                r.id, "from=" + r.rescheduledFromId, now);
        Model.Event second = first == null ? null
                : appendEvent(doc, "session_scheduled", r.id,
                        "source=recovery", now);
        if (first == null || second == null) {
            Logic.removeEventForRollback(doc, first);
            doc.sessions.remove(r);
            return null;
        }
        return r;
    }

    // ------------------------------------------------------ monotonic time
    /** Milliseconds that may be banked from a monotonic anchor. After a
     *  process restart only up to the last persisted checkpoint counts;
     *  after a reboot nothing beyond the banked total counts. Wall-clock
     *  movement never enters this calculation. */
    static long monitoredDeltaMs(long anchor, long checkpoint, long monoNow,
                                 boolean sameBoot, boolean processRestarted) {
        if (anchor <= 0 || !sameBoot) return 0;
        long end = processRestarted ? Math.min(checkpoint, monoNow) : monoNow;
        return Math.max(0, end - anchor);
    }
    static long focusElapsedMs(Model.Session s, long monoNow, boolean monitoredProcess) {
        long ms = s.focusElapsedMs;
        if ("active".equals(s.state)) {
            ms += monitoredDeltaMs(s.anchorElapsedRealtime,
                    s.lastMonitoredElapsedRealtime, monoNow, true, !monitoredProcess);
        }
        return ms;
    }
    static long stateElapsedMs(Model.Session s, long monoNow, boolean monitoredProcess) {
        long ms = s.stateElapsedMs;
        if (("paused".equals(s.state) || "break".equals(s.state))
                && s.anchorElapsedRealtime > 0) {
            // Pause/break are durations, not focus: they keep running
            // while the process is dead (same boot), so killing the
            // app cannot extend them. Focus stays checkpoint-capped.
            ms += Math.max(0, monoNow - s.anchorElapsedRealtime);
        }
        return ms;
    }
    /** Banks monitored time and re-anchors at monoNow. Returns banked ms. */
    static long bankMonitored(Model.Session s, long monoNow, int bootCount,
                              boolean sameBoot, boolean processRestarted) {
        return bankMonitored(s, monoNow, bootCount,
                sameBoot ? "same" : "restarted", processRestarted);
    }
    static long bankMonitored(Model.Session s, long monoNow, int bootCount,
                              String bootRelation, boolean processRestarted) {
        return bankMonitored(s, monoNow, bootCount, bootRelation,
                processRestarted, 0);
    }
    static long bankMonitored(Model.Session s, long monoNow, int bootCount,
                              String bootRelation, boolean processRestarted,
                              long wallNow) {
        // Focus banks unless a restart is proven (checkpoint-capped
        // after a process restart). Pause/break duration banks from
        // the monotonic anchor on a proven same boot; when the boot
        // is unknown (bootCount == 0, including a transient zero
        // read) a bounded wall-clock fallback from stateSince banks
        // the duration instead of erasing it, and with no wall time
        // supplied the anchor is preserved untouched so a later
        // proven reading still banks the full interval.
        long delta = monitoredDeltaMs(s.anchorElapsedRealtime,
                s.lastMonitoredElapsedRealtime, monoNow,
                !"restarted".equals(bootRelation), processRestarted);
        if ("active".equals(s.state)) {
            s.focusElapsedMs += delta;
            s.blockFocusMs += delta;
        } else if ("paused".equals(s.state) || "break".equals(s.state)) {
            long stateDelta = 0;
            if ("same".equals(bootRelation)
                    && s.anchorElapsedRealtime > 0) {
                stateDelta = Math.max(0, monoNow - s.anchorElapsedRealtime);
                s.stateElapsedMs += stateDelta;
            } else if ("unknown".equals(bootRelation)) {
                if (wallNow > 0 && s.stateSince > 0) {
                    long wallTotal = Math.max(0,
                            Math.min(DAY, wallNow - s.stateSince));
                    long target = Math.max(s.stateElapsedMs, wallTotal);
                    stateDelta = target - s.stateElapsedMs;
                    s.stateElapsedMs = target;
                    // Rebase so repeated unknown checkpoints and a
                    // later proven boot never double-count.
                    s.stateSince = wallNow - s.stateElapsedMs;
                } else {
                    return 0; // preserve anchor and boot count
                }
            }
            delta = stateDelta;
        }
        s.anchorElapsedRealtime = monoNow;
        s.lastMonitoredElapsedRealtime = monoNow;
        s.anchorBootCount = bootCount;
        return delta;
    }
    /** Pause accounting: total minutes round up (ceil), overrun counts
     *  full minutes beyond the limit only. Returns {total, overrun}. */
    static int[] pauseTotals(long pausedMs, int pauseMaxMinutes) {
        long ms = Math.max(0, pausedMs);
        int total = (int) Math.min(100_000,
                Math.ceil(ms / (double) MIN));
        int over = (int) Math.min(100_000, Math.max(0,
                (ms - (long) Math.max(0, pauseMaxMinutes) * MIN) / MIN));
        return new int[]{total, over};
    }
    /** Break accounting: same shape. Returns {total, late}. */
    static int[] breakTotals(long breakMs, int breakMinutes) {
        long ms = Math.max(0, breakMs);
        int total = (int) Math.min(100_000,
                Math.ceil(ms / (double) MIN));
        int late = (int) Math.min(100_000, Math.max(0,
                (ms - (long) Math.max(0, breakMinutes) * MIN) / MIN));
        return new int[]{total, late};
    }
    /** Default system doors are blocked during every live session
     *  (active, paused, break), whatever the lists say. */
    static boolean defaultBlockingActive(String state) {
        return "active".equals(state) || "paused".equals(state)
                || "break".equals(state);
    }
    /** The user's own list blocks while active, and returns the moment
     *  a pause or break overruns its limit, so an overrun is not an
     *  unlimited exit. Inside the limit the user may use their apps. */
    static boolean userListBlockingActive(String state, long stateElapsedMs,
                                          long pauseLimitMs, long breakLimitMs) {
        if ("active".equals(state)) return true;
        if ("paused".equals(state)) return stateElapsedMs >= pauseLimitMs;
        if ("break".equals(state)) return stateElapsedMs >= breakLimitMs;
        return false;
    }
    /** Distraction attempts are counted on a foreground change, not on
     *  every periodic re-evaluation: the same package sitting in the
     *  foreground counts once per long dedup window, and again only
     *  after the user actually leaves and comes back. */
    static final long ATTEMPT_DEDUP_MS = 5 * MIN;
    static final long ATTEMPT_MIN_INTERVAL_MS = 30_000L;
    static boolean shouldRecordAttempt(boolean foregroundChanged, String pkg,
                                       String lastAttemptPackage,
                                       long lastAttemptAt, long now) {
        // Temporal dedup: flip-flopping to the same package inside
        // thirty seconds is one approach, however often the
        // foreground changed in between.
        if (pkg != null && pkg.equals(lastAttemptPackage)
                && now - lastAttemptAt < ATTEMPT_MIN_INTERVAL_MS
                && now >= lastAttemptAt) return false;
        if (foregroundChanged) return true;
        if (pkg == null || !pkg.equals(lastAttemptPackage)) return true;
        return now - lastAttemptAt >= ATTEMPT_DEDUP_MS;
    }
    /** Stable wide id for alarms/notifications: FNV-1a 64 over the
     *  session id and kind, folded to a positive int. Never the bare
     *  32-bit String.hashCode, whose collisions are trivial to find. */
    static int stableId(String sessionId, int kind) {
        long h = 0xcbf29ce484222325L;
        String key = (sessionId == null ? "" : sessionId) + "#" + kind;
        for (byte b : key.getBytes(StandardCharsets.UTF_8)) {
            h ^= b & 0xffL;
            h *= 0x100000001b3L;
        }
        // SplitMix64 finalizer: similar session ids must not fold to
        // neighbouring notification/alarm ids.
        h ^= h >>> 30; h *= 0xbf58476d1ce4e5b9L;
        h ^= h >>> 27; h *= 0x94d049bb133111ebL;
        h ^= h >>> 31;
        int id = (int) (h & 0x7fffffffL);
        return id == 0 ? 1 : id;
    }
    /** Focus banks only while the screen is on. The one exception is the
     *  checkpoint-capped delta after a process restart, which was
     *  monitored time before the process died. */
    static boolean shouldBankFocus(String state, boolean screenOn,
                                   boolean processRestarted) {
        if (!"active".equals(state)) return true;
        return screenOn || processRestarted;
    }
    /** Focus minutes rounded half-up to the nearest minute. */
    static long focusMinutesRounded(long focusMs) {
        if (focusMs <= 0) return 0;
        long capped = Math.min(focusMs, 100_000L * MIN);
        return Math.min(100_000L, (capped + MIN / 2) / MIN);
    }
    /** Area list overlap: an app or site cannot be both blocked and
     *  allowed. Returns the offending entry, or null. */
    /** Site identity for duplicate/overlap purposes: www.example.com
     *  and example.com are the same site. */
    private static String trimAsciiControls(String text) {
        if (text == null) return "";
        int a = 0, z = text.length();
        while (a < z && text.charAt(a) <= 0x20) a++;
        while (z > a && text.charAt(z - 1) <= 0x20) z--;
        return text.substring(a, z);
    }
    private static java.util.List<String> splitSiteEntries(String text) {
        java.util.List<String> out = new ArrayList<String>();
        StringBuilder cur = new StringBuilder();
        boolean inUrl = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\n' || c == '\r' || c == '\u0085'
                    || c == '\u2028' || c == '\u2029') {
                out.add(cur.toString()); cur.setLength(0); inUrl = false;
                continue;
            }
            if ((c == ',' || c == ';' || c == '\u061b'
                    || c == '\u060c' || c == '\uff0c'
                    || c == '\u3001' || c == '\uff1b') && !inUrl) {
                out.add(cur.toString()); cur.setLength(0);
                continue;
            }
            cur.append(c);
            String soFar = trimAsciiControls(cur.toString())
                    .toLowerCase(Locale.ROOT);
            if (soFar.startsWith("http://")
                    || soFar.startsWith("https://")) inUrl = true;
        }
        out.add(cur.toString());
        return out;
    }
    /** Fullwidth ASCII (U+FF01..U+FF5E) folds to ASCII and the
     *  ideographic/small/vertical/halfwidth full stops fold to
     *  a dot; nothing else folds here (no NFKC, so \u00b2
     *  stays \u00b2). */
    static String foldFullwidth(String text) {
        if (text == null) return null;
        StringBuilder b = null;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == 0x3002 || c == 0xff61 || c == 0xfe52
                    || c == 0xfe12) {
                if (b == null) {
                    b = new StringBuilder(text.length());
                    b.append(text, 0, i);
                }
                b.append('.');
            } else if (c >= 0xff01 && c <= 0xff5e) {
                if (b == null) {
                    b = new StringBuilder(text.length());
                    b.append(text, 0, i);
                }
                b.append((char) (c - 0xfee0));
            } else if (b != null) b.append(c);
        }
        return b == null ? text : b.toString();
    }
    static String siteKey(String site) {
        if (site == null) return "";
        // Strict unified form: NBSP/format padding is not silently
        // removed into acceptance, and dotted capital I lowercases
        // to i plus a combining dot (invalid), as on Windows.
        // Fullwidth ASCII folds to the site it spells (only the
        // fullwidth range: a superscript digit such as
        // youtube\u00b2.com stays invalid, never folds to 2).
        String key = lowerUnified(
                foldFullwidth(trimAsciiControls(site)));
        while (key.endsWith(".")) {
            key = key.substring(0, key.length() - 1);
        }
        // Fold www only while the remainder is itself a valid
        // site: www.www.example.com folds twice, www.www.com
        // stays because www.com names no site.
        while (key.startsWith("www.")) {
            String rest = key.substring(4);
            while (rest.endsWith(".")) {
                rest = rest.substring(0, rest.length() - 1);
            }
            if (!isValidSiteEntry(rest)) break;
            key = rest;
        }
        return key;
    }
    static String areaListOverlap(Model.Area a) {
        if (a == null) return null;
        // App identity is case-insensitive for list purposes:
        // a duplicate inside one list, or com.Slack blocked while
        // com.slack is allowed, is one entry claimed twice.
        Set<String> seenApps = new HashSet<String>();
        for (String x : a.allowedApps) {
            String canon = x == null ? null
                    : canonicalizeAppEntry(x);
            String key = canon == null ? null
                    : lowerUnified(canon);
            if (key == null || !seenApps.add(key)) {
                return x;
            }
        }
        Set<String> seenBlocked = new HashSet<String>();
        for (String x : a.blockedApps) {
            String canon = x == null ? null
                    : canonicalizeAppEntry(x);
            String key = canon == null ? null
                    : lowerUnified(canon);
            if (key == null || seenApps.contains(key)
                    || !seenBlocked.add(key)) return x;
        }
        Set<String> seenSites = new HashSet<String>();
        for (String y : a.allowedSites) {
            if (!seenSites.add(siteKey(y))) return y;
        }
        for (String x : a.blockedSites) {
            if (!seenSites.add(siteKey(x))) return x;
        }
        return null;
    }
    /** One canonical app entry, unified: an Android package name
     *  or a Windows process image name, case preserved literally
     *  (com.Slack, MyApp.exe, Notepad++.exe), at most 260 chars.
     *  Process names may carry spaces, '+', parentheses, a leading
     *  hyphen, accented or Arabic or mathematical letters; paths,
     *  separators, ';'/'=' (detail corruption) and format/control
     *  characters are never canonical. */
    static final int MAX_APP_ENTRY_LENGTH = 260;
    private static boolean isPackageEntry(String entry) {
        return entry.matches(
                "[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)+");
    }
    private static boolean isProcessEntry(String entry) {
        if (entry.length() <= 4
                || !entry.toLowerCase(Locale.ROOT).endsWith(".exe")) {
            return false;
        }
        String stem = entry.substring(0, entry.length() - 4);
        // A hidden name (.hidden.exe) and a double-dot stem
        // (a..b.exe) are real files, unified with Windows.
        String stemCore = stem.endsWith(" ")
                ? stem.substring(0, stem.length() - 1) : stem;
        if (stem.isEmpty() || stemCore.isEmpty()
                || !stemCore.equals(trimText(stemCore))
                || stemCore.endsWith(".")
                || !hasLetterOrDigit(stemCore)) return false;
        // The stem must start with a letter, digit or a balanced
        // parenthesised name such as (app).exe: -app.exe and
        // +app.exe never canonicalise.
        int first = stem.codePointAt(0);
        int second = stem.length() > Character.charCount(first)
                ? stem.codePointAt(Character.charCount(first)) : -1;
        boolean bracketed = (first == '(' && stemCore.endsWith(")"))
                || (first == '[' && stemCore.endsWith("]"))
                || (first == '{' && stemCore.endsWith("}"));
        boolean prefixed = first == '_' || first == '#'
                || first == '@' || first == '~' || first == '.'
                || (first >= 0x2600 && first <= 0x27bf)
                || first >= 0x1f000;
        if (!isLetterOrDigitCp(first)
                && !(bracketed && stem.length() > 2
                    && isLetterOrDigitCp(second))
                && !(prefixed && second >= 0
                    && isLetterOrDigitCp(second))) {
            return false;
        }
        for (int i = 0; i < entry.length();) {
            int cp = entry.codePointAt(i);
            i += Character.charCount(cp);
            if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)
                    || isFormatMark(cp) || isPrivateUseCp(cp)
                    || isNoncharacterCp(cp)
                    || unicode16Type(cp) == Character.UNASSIGNED
                    || (cp < 128
                            && "\\/:*?\"<>|;=".indexOf(cp) >= 0)) {
                return false;
            }
            if (cp != ' ' && (Character.isWhitespace(cp)
                    || Character.isSpaceChar(cp))) return false;
        }
        return true;
    }
    private static boolean isCanonicalAppEntryShape(String entry) {
        if (entry == null || entry.isEmpty()
                || entry.length() > MAX_APP_ENTRY_LENGTH
                || !entry.equals(trimText(entry))
                || hasLoneSurrogate(entry)) return false;
        return isPackageEntry(entry) || isProcessEntry(entry);
    }
    /** Canonical means exactly its own canonical form, as on
     *  Windows: a fullwidth, ligature or circled spelling that
     *  canonicalises to a different entry is valid input, but
     *  it is not itself canonical and strict import refuses
     *  it rather than storing the impersonation. */
    static boolean isCanonicalAppEntry(String entry) {
        return isCanonicalAppEntryShape(entry)
                && entry.equals(canonicalizeAppEntry(entry));
    }
    /** A blocked/allowed app entry as entered locally: canonical,
     *  or an absolute Windows path whose image name is canonical. */
    static boolean isValidAppEntry(String entry) {
        if (entry == null || entry.isEmpty()
                || !entry.equals(trimText(entry))) return false;
        if (hasAppNameControl(entry)) return false;
        if (isCanonicalAppEntry(entry)) return true;
        // An impersonation spelling (circled \u24b9iscord.exe,
        // fullwidth) is a valid entry: it canonicalises to the
        // ASCII entry it impersonates.
        return canonicalizeAppEntry(entry) != null;
    }
    /** Best canonical form of a locally stored app entry, or null
     *  when it cannot be canonicalised without losing meaning
     *  (export then refuses with a report instead of silently
     *  dropping or flattening it). Case is preserved literally;
     *  an absolute Windows path reduces to its image name, a
     *  relative path is never flattened to its basename. */
    /** Fullwidth ASCII, Latin ligatures and underscore look-alikes
     *  fold to the ASCII entry they impersonate, so a blocked app
     *  typed in those forms still matches its real package/process
     *  name. Other scripts (Arabic, accented) pass through. */
    private static String foldAppEntry(String e) {
        StringBuilder b = null;
        for (int i = 0; i < e.length(); i++) {
            char c = e.charAt(i);
            String folded = null;
            if (c >= 0xff01 && c <= 0xff5e) {
                folded = String.valueOf((char) (c - 0xfee0));
            } else if (c == 0x3000) {
                folded = " ";
            } else if (c == 0xfb00) folded = "ff";
            else if (c == 0xfb01) folded = "fi";
            else if (c == 0xfb02) folded = "fl";
            else if (c == 0xfb03) folded = "ffi";
            else if (c == 0xfb04) folded = "ffl";
            else if (c == 0xfb05 || c == 0xfb06) folded = "st";
            else if (c == 0x02cd || c == 0x2017 || c == 0x203f
                    || c == 0x2054 || c == 0xfe33 || c == 0xfe34
                    || c == 0xfe4d || c == 0xfe4e
                    || c == 0xfe4f) folded = "_";
            else if (c == 0xfe59 || c == 0x207d
                    || c == 0x208d) folded = "(";
            else if (c == 0xfe5a || c == 0x207e
                    || c == 0x208e) folded = ")";
            if (folded == null) {
                if (b != null) b.append(c);
            } else {
                if (b == null) {
                    b = new StringBuilder(e.length());
                    b.append(e, 0, i);
                }
                b.append(folded);
            }
        }
        return b == null ? e : b.toString();
    }
    private static boolean hasAppNameControl(String entry) {
        return hasAppNameControl(entry, true);
    }
    private static boolean hasAppNameControl(String entry,
            boolean includePrivate) {
        for (int i = 0; i < entry.length();) {
            int cp = entry.codePointAt(i);
            int type = unicode16Type(cp);
            if (cp == 0x00ad || cp == 0x0085
                    || cp == 0x2028 || cp == 0x2029
                    || (includePrivate && isPrivateUseCp(cp))
                    || isNoncharacterCp(cp)
                    || (cp >= 0xe0000 && cp <= 0xe0fff)
                    || (cp >= 0xd800 && cp <= 0xdfff)
                    || type == Character.UNASSIGNED) {
                return true;
            }
            i += Character.charCount(cp);
        }
        return false;
    }
    static String canonicalizeAppEntry(String entry) {
        if (entry == null
                || hasAppNameControl(entry, false)) return null;
        StringBuilder strippedB = new StringBuilder(entry.length());
        for (int i = 0; i < entry.length();) {
            int cp = entry.codePointAt(i);
            i += Character.charCount(cp);
            if (!isPrivateUseCp(cp)) strippedB.appendCodePoint(cp);
        }
        String stripped = strippedB.toString();
        String e = foldAppEntry(trimText(stripped));
        if (isCanonicalAppEntryShape(e)) return e;
        // NFKC impersonations (circled, mathematical, squared,
        // superscript forms) fold when the whole result is the
        // ASCII entry they impersonate; other scripts keep
        // their identity and never flatten through NFKC.
        if (!hasLoneSurrogate(e)) {
            String nfkc = normalizeUnified(e,
                    java.text.Normalizer.Form.NFKC);
            boolean ascii = true;
            for (int i = 0; i < nfkc.length(); i++) {
                if (nfkc.charAt(i) >= 0x80) ascii = false;
            }
            if (ascii && !nfkc.equals(e)) {
                e = foldAppEntry(lowerUnified(nfkc));
                if (isCanonicalAppEntryShape(e)) return e;
            }
        }
        if (e.matches("[A-Za-z]:[\\\\/].*")) {
            String path = e.replace('/', '\\');
            String base = path.substring(path.lastIndexOf('\\') + 1);
            return isCanonicalAppEntryShape(base)
                    && base.equals(canonicalizeAppEntry(base))
                    ? base : null;
        }
        return null;
    }
    /** A site entry is a strict domain: labels of letters/digits/hyphen,
     *  an alphabetic TLD, no scheme, port, path, wildcard or underscore. */
    static boolean isValidSiteEntry(String entry) {
        if (entry == null || entry.length() < 4 || entry.length() > 253
                || !entry.equals(entry.trim())
                || !entry.equals(entry.toLowerCase(Locale.ROOT))) return false;
        String[] labels = entry.split("\\.", -1);
        if (labels.length < 2) return false;
        // www.<tld> alone (www.com) names no site.
        if (labels.length == 2 && "www".equals(labels[0])) return false;
        for (int i = 0; i < labels.length; i++) {
            String label = labels[i];
            if (label.isEmpty() || label.length() > 63
                    || label.startsWith("-") || label.endsWith("-")
                    || !label.matches("[a-z0-9-]+")) return false;
        }
        String tld = labels[labels.length - 1];
        // An executable/file name is not a site, whatever
        // TLD-shaped suffix it carries (bat/cmd included).
        if (java.util.Arrays.asList("exe", "dll", "bat", "cmd",
                "scr", "msi", "apk", "jar", "ps1", "vbs", "js", "mjs",
                "bin", "deb", "rpm", "dmg", "pkg",
                "sys", "ocx", "cpl", "hta", "wsf", "jse", "vbe", "gadget",
                "ins", "isp", "jnlp", "lib", "lnk", "mde", "msc", "msp",
                "nsh", "pif", "reg", "rgs", "sct", "shb", "shs", "u3p",
                "vb", "vxd", "wsc", "wsh", "xbap", "xll").contains(tld)) {
            return false;
        }
        return tld.length() >= 2 && tld.matches("[a-z]+");
    }
    /** Packages blocked by default during a session whatever the area
     *  lists say: system settings, the package installer and the
     *  permission controller — the doors to disabling the blocker or
     *  uninstalling mid-session. The dialer and emergency calls are
     *  never in this set and always pass. */
    static final String[] DEFAULT_BLOCKED_PACKAGES = {
        "com.android.settings",
        "com.google.android.settings",
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller",
        "com.miui.securitycenter",
        "com.lbe.security.miui",
        "com.miui.packageinstaller",
        "com.samsung.android.packageinstaller",
        "com.huawei.systemmanager",
        "com.coloros.safecenter",
        "com.android.vending",
        "com.google.android.apps.wellbeing",
        "com.samsung.android.lool",
        "com.google.android.documentsui",
        "com.android.documentsui",
        // OEM settings / security / installer / permission doors.
        "com.miui.securitycenter", "com.xiaomi.securitycenter",
        "com.miui.packageinstaller", "com.xiaomi.packageinstaller",
        "com.samsung.android.settings", "com.samsung.android.app.settings",
        "com.samsung.android.permissioncontroller",
        "com.samsung.android.packageinstaller",
        "com.samsung.android.lool", "com.samsung.android.sm",
        "com.huawei.settings", "com.huawei.packageinstaller",
        "com.honor.systemmanager", "com.hihonor.systemmanager",
        "com.coloros.safecenter", "com.oppo.safecenter",
        "com.coloros.packageinstaller", "com.oppo.packageinstaller",
        "com.oplus.safecenter", "com.oplus.packageinstaller",
        "com.vivo.permissionmanager", "com.vivo.packageinstaller",
        "com.iqoo.secure", "com.realme.safecenter",
        "com.oneplus.security", "com.oneplus.packageinstaller",
        "com.transsion.settings", "com.transsion.phoenix", "com.infinix.xhide",
        "com.tecno.packageinstaller", "com.itel.packageinstaller",
        "com.asus.packageinstaller", "com.sonyericsson.packageinstaller",
        "com.lge.packageinstaller", "com.motorola.packageinstaller",
        "com.google.android.apps.wellbeing",
        "com.samsung.android.forest", "com.miui.wellbeing",
        "com.google.android.apps.kids.familylink",
        "com.android.vending", "com.huawei.appmarket",
        "com.xiaomi.market", "com.oppo.market", "com.vivo.appstore",
        "com.samsung.android.galaxyapps",
        "com.android.settings.intelligence",
        "com.google.android.settings.intelligence",
        "com.android.managedprovisioning",
        "com.google.android.managedprovisioning",
    };
    private static final java.util.Set<String> DEFAULT_BLOCKED_SET =
            new HashSet<String>(
                    java.util.Arrays.asList(DEFAULT_BLOCKED_PACKAGES));
    static boolean isDefaultBlockedPackage(String pkg) {
        return pkg != null && DEFAULT_BLOCKED_SET.contains(pkg);
    }

    static long unmonitoredGapSeconds(long lastMonitoredMono, long monoNow,
                                      boolean sameBoot) {
        if (!sameBoot || lastMonitoredMono <= 0) return 0;
        return Math.max(0, (monoNow - lastMonitoredMono) / 1000L);
    }
    /** Cumulative gap accounting: repeated short kills add up.
     *  Returns {recordSeconds, newAllowance}: under-threshold
     *  gaps bank into the persisted allowance; once the total
     *  passes 120s the whole cumulative gap records once and
     *  the allowance resets. */
    static long[] cumulativeGap(long allowanceSeconds,
                                long gapSeconds) {
        long total = Math.max(0, allowanceSeconds)
                + Math.max(0, gapSeconds);
        if (total > 120) return new long[]{total, 0};
        return new long[]{0, total};
    }
    static long clockDiscrepancySeconds(long lastWall, long lastMono,
                                        long wallNow, long monoNow) {
        if (lastWall <= 0 || lastMono <= 0) return 0;
        return Math.abs((wallNow - lastWall) - (monoNow - lastMono)) / 1000L;
    }

    /** Site list parsing, unified: Locale.ROOT folding, scheme and
     *  a leading www. stripped only as prefixes, input and list
     *  size capped, invalid entries dropped. */
    static List<String> parseSites(String text) {
        List<String> out = new ArrayList<String>();
        if (text == null) return out;
        String capped = truncateClean(text, 100_000);
        for (String line : splitSiteEntries(capped)) {
            if (out.size() >= 1000) break;
            String site = canonicalSiteInput(line);
            if (site != null && !out.contains(site)) out.add(site);
        }
        return out;
    }
    /** One entered site in canonical form, or null when the line
     *  is blank or invalid. www. strips only when a valid domain
     *  remains, so www.com is invalid, never silently com. */
    private static String canonicalSiteInput(String line) {
        String site = trimAsciiControls(line == null ? "" : line);
        if (site.isEmpty()) return null;
        // A fullwidth-spelled URL folds before scheme detection.
        site = foldFullwidth(site);
        String lowSite = lowerUnified(site);
        boolean url = lowSite.startsWith("https://")
                || lowSite.startsWith("http://");
        if (lowSite.startsWith("https://")) site = site.substring(8);
        else if (lowSite.startsWith("http://")) site = site.substring(7);
        if (url) {
            int end = site.length();
            for (char sep : new char[]{'/', '?', '#'}) {
                int at = site.indexOf(sep);
                if (at >= 0) end = Math.min(end, at);
            }
            site = site.substring(0, end);
            int atSign = site.lastIndexOf('@');
            if (atSign >= 0) site = site.substring(atSign + 1);
            int colon = site.lastIndexOf(':');
            if (colon >= 0) {
                String port = site.substring(colon + 1);
                if (!port.matches("[0-9]{1,5}")) return null;
                long pv = Long.parseLong(port);
                if (pv < 1 || pv > 65535) return null;
                site = site.substring(0, colon);
            }
        }
        site = siteKey(site);
        return isValidSiteEntry(site) ? site : null;
    }
    /** First non-blank entered site line that is not a valid site,
     *  or null: the UI refuses the save naming it instead of
     *  parseSites silently dropping it. */
    static String firstInvalidSiteLine(String text) {
        if (text == null) return null;
        String capped = truncateClean(text, 100_000);
        for (String line : splitSiteEntries(capped)) {
            String trimmed = trimAsciiControls(line);
            if (trimmed.isEmpty()) continue;
            if (canonicalSiteInput(line) == null) return trimmed;
        }
        return null;
    }
    /** Consent is valid only for the exact provider, base URL and
     *  model recorded when the user consented on this device.
     *  Bump when what is sent changes shape. v2: pattern-advice
     *  payload labels state their periods honestly (calendar-week
     *  aggregates; patterns over the last 30 days), so consent is
     *  re-asked under the new wording, as on Windows. */
    static final int AI_PAYLOAD_VERSION = 2;
    static boolean aiConsentValid(Model.Settings st, String effectiveModel) {
        return aiConsentValid(st, effectiveModel, null);
    }
    /** Consent binds provider, base, model, the exact final
     *  destination URL and the payload version. A legacy consent
     *  without destination/version is invalid until re-bound. */
    static boolean aiConsentValid(Model.Settings st, String effectiveModel,
                                  String destination) {
        if (st == null || st.aiConsentAt <= 0 || st.aiProvider == null) {
            return false;
        }
        String base = st.aiBaseUrl == null ? "" : st.aiBaseUrl;
        String consentBase = st.aiConsentBaseUrl == null
                ? "" : st.aiConsentBaseUrl;
        return st.aiProvider.equals(st.aiConsentProvider)
                && aiUrlBindingMatches(base, consentBase)
                && effectiveModel != null
                && effectiveModel.equals(st.aiConsentModel)
                && destination != null && !destination.isEmpty()
                && aiUrlBindingMatches(destination,
                        st.aiConsentDestination)
                && st.aiConsentPayloadVersion == AI_PAYLOAD_VERSION;
    }
    /** A legacy consent binding written with an upper-case
     *  scheme/host or an explicit default :443 is the same
     *  destination as its canonical form, as on Windows; any
     *  other difference (host, path, port, trailing slash)
     *  is a different binding and never matches. */
    private static boolean aiUrlBindingMatches(String current,
                                               String consent) {
        if (current == null || consent == null) return false;
        if (current.equals(consent)) return true;
        String a = strictAiBaseUrl(current);
        String b = strictAiBaseUrl(consent);
        return a != null && a.equals(b);
    }
    static void clearAiConsent(Model.Settings st) {
        if (st == null) return;
        st.aiConsentAt = 0;
        st.aiConsentProvider = null;
        st.aiConsentBaseUrl = null;
        st.aiConsentModel = null;
        st.aiConsentDestination = null;
        st.aiConsentPayloadVersion = 0;
    }
    /** Pattern-advice text as shown: bidi stripped, length capped
     *  without splitting a surrogate pair. */
    static String sanitizeAdviceText(String text) {
        String clean = stripBidiControls(text == null ? "" : text);
        if (clean.length() <= 4000) return clean;
        int end = 4000;
        if (Character.isHighSurrogate(clean.charAt(end - 1))) {
            end--;
        }
        return clean.substring(0, end);
    }
    /** Update gate: https, allowed GitHub host, port 443 only (or
     *  implicit), no fragment, no credentials. A query is
     *  allowed; an empty fragment, dot segments, a space or an
     *  encoded separator in the path, and a trailing dot on the
     *  host refuse. An upper-case host canonicalises to lower
     *  case (canonicalUpdateUrl). */
    static boolean isAllowedUpdateUrl(String url) {
        return canonicalUpdateUrl(url) != null;
    }
    static String canonicalUpdateUrl(String url) {
        if (url == null || url.length() > 4096) return null;
        // The scheme is case-insensitive and canonicalises to
        // lower case, like the host.
        if (!url.regionMatches(true, 0, "https://", 0, 8)) {
            return null;
        }
        for (int i = 0; i < url.length(); i++) {
            char c = url.charAt(i);
            if (c <= 0x20 || c >= 0x7f || c == '\\' || c == '#') {
                return null;
            }
        }
        String rest = url.substring(8);
        int slash = rest.indexOf('/');
        // A path is required, and it may not carry dot segments
        // or encoded separators that re-root the request on
        // another authority path than the one shown. The query
        // after '?' is not path: %2f there is data, not a
        // separator.
        if (slash < 0) return null;
        String pathAndQuery = rest.substring(slash);
        int q = pathAndQuery.indexOf('?');
        String path = q >= 0 ? pathAndQuery.substring(0, q)
                : pathAndQuery;
        String lowPath = path.toLowerCase(Locale.ROOT);
        if (path.startsWith("//") || lowPath.contains("/./")
                || lowPath.contains("/../")
                || lowPath.endsWith("/.") || lowPath.endsWith("/..")
                || lowPath.contains("%2e") || lowPath.contains("%2f")
                || lowPath.contains("%5c")) return null;
        for (String segment : path.split("/", -1)) {
            if (".".equals(segment) || "..".equals(segment)) {
                return null;
            }
        }
        String authority = rest.substring(0, slash);
        if (authority.isEmpty() || authority.indexOf('@') >= 0) {
            return null;
        }
        String host = authority;
        String port = "";
        int colon = authority.lastIndexOf(':');
        if (colon >= 0) {
            if (!":443".equals(authority.substring(colon))) {
                return null;
            }
            host = authority.substring(0, colon);
            // The default port is never part of the canonical
            // form, here or in the AI base URL.
            port = "";
        }
        if (host.endsWith(".")) return null;
        String canonHost = host.toLowerCase(Locale.ROOT);
        if (!isAllowedGithubHost(canonHost)) return null;
        try {
            java.net.URI u = new java.net.URI(url);
            if (u.getHost() == null
                    || !canonHost.equals(
                            u.getHost().toLowerCase(Locale.ROOT))
                    || u.getUserInfo() != null
                    || u.getFragment() != null) return null;
        } catch (Exception e) {
            return null;
        }
        return "https://" + canonHost + port + pathAndQuery;
    }
    /** Redirect target resolution: a query-only reference
     *  (?x=1) keeps the base path's file name and replaces only
     *  the query (RFC 3986); java.net.URL would resolve it to
     *  the containing directory. Null on an unparseable target. */
    static String resolveRedirectUrl(String base, String location) {
        if (base == null || location == null) return null;
        // An empty Location resolves to the base itself and
        // would repeat the same hop until the limit: refuse
        // it immediately instead of following it.
        if (location.isEmpty()) return null;
        // Judged as written, never normalised into acceptance:
        // edge spaces/controls and dot segments (../, ./, a
        // trailing /. or /..) refuse, so the hop that is
        // checked is the hop that was sent.
        if (!location.equals(trimHeaderValue(location))
                || location.indexOf('\u0000') >= 0) return null;
        for (int i = 0; i < location.length(); i++) {
            char c = location.charAt(i);
            if (c <= 0x20 || c == 0x7f) return null;
        }
        // A fragment-only or fragment-carrying reference and a
        // scheme-like prefix without "//" (https:evil.com,
        // https:/path) refuse as written, as on Windows: they
        // are never normalised into a hop that was not sent.
        if (location.indexOf('#') >= 0) return null;
        int colon = location.indexOf(':');
        if (colon > 0 && location.substring(0, colon).matches(
                "[A-Za-z][A-Za-z0-9+.-]*")
                && !location.startsWith("://", colon)) {
            return null;
        }
        String locPath = location;
        int locCut = locPath.length();
        int locQ = locPath.indexOf('?');
        if (locQ >= 0) locCut = Math.min(locCut, locQ);
        int locH = locPath.indexOf('#');
        if (locH >= 0) locCut = Math.min(locCut, locH);
        locPath = locPath.substring(0, locCut);
        for (String segment : locPath.split("/", -1)) {
            if (".".equals(segment) || "..".equals(segment)) {
                return null;
            }
        }
        if (location.startsWith("?")) {
            String stem = base;
            int hash = stem.indexOf('#');
            if (hash >= 0) stem = stem.substring(0, hash);
            int q = stem.indexOf('?');
            if (q >= 0) stem = stem.substring(0, q);
            return stem + location;
        }
        try {
            return new java.net.URL(new java.net.URL(base), location)
                    .toString();
        } catch (Exception e) {
            return null;
        }
    }
    /** The one unified name-skeleton fold table (AI provider
     *  fields and HTTP framing names alike): Latin diacritics
     *  fold through NFD mark stripping in skeletonKey, and
     *  every look-alike that decomposition cannot reach --
     *  Greek, Cyrillic (small te included), Armenian, Cherokee
     *  (U+13C0 is g), small capitals, U+0501, U+0585 and kin --
     *  folds here to the Latin letter it impersonates, and
     *  Arabic-Indic digits fold as ASCII digits do (0 to o,
     *  1 to l). The same table stands on Windows. Null when
     *  the character impersonates nothing. */
    private static String skeletonFold(char c) {
        // Cherokee small letters fold as their capitals.
        if (c >= 0xab70 && c <= 0xabbf) c = (char) (c - 0x97d0);
        else if (c >= 0x13f8 && c <= 0x13fd) c = (char) (c - 8);
        switch (c) {
            case '\u0251': case '\u0252': case '\u0250': case '\u00aa': case '\u03b1': case '\u0391': case '\u0430': case '\u0410': case '\u0561': case '\u0531': case '\u13aa': case '\u13b8': case '\u1d00': return "a";
            case '\u0299': case '\u03b2': case '\u0432': case '\u0412': case '\u042c': case '\u044c': case '\u13cf': case '\u13d6': case '\u13e4': case '\u13ed': case '\u0180': case '\u0182': case '\u0183': case '\u0184': case '\u0185': case '\u0253': case '\u0392': case '\u0562': return "b";
            case '\u03f2': case '\u03f9': case '\u0441': case '\u0421': case '\u03c2': case '\u13af': case '\u13dd': case '\u0254': case '\u0255': case '\u0187': case '\u0188': case '\u1d04': return "c";
            case '\u0111': case '\u0110': case '\u00f0': case '\u00d0': case '\u0501': case '\u0256': case '\u0257': case '\u0434': case '\u0414': case '\u0564': case '\u0534': case '\u13a0': case '\u0189': case '\u018a': case '\u018b': case '\u018c': case '\u018d': case '\u1d05': case '\u03b4': case '\u0500': case '\u056a': case '\u056e': return "d";
            case '\u025b': case '\u025c': case '\u025e': case '\u0259': case '\u03b5': case '\u0395': case '\u0435': case '\u0415': case '\u0454': case '\u0404': case '\u0565': case '\u0535': case '\u0567': case '\u0537': case '\u13ac': case '\u13db': case '\u13f5': case '\u0258': case '\u025a': case '\u025d': case '\u018e': case '\u018f': case '\u0190': case '\u1d07': case '\u01dd': case '\u029a': case '\u044d': case '\u0568': return "e";
            case '\u0192': case '\u0586': case '\u0556': case '\u13b0': case '\u0284': case '\u0191': case '\ua730': case '\u0584': return "f";
            case '\u0261': case '\u0262': case '\u13c0': case '\u13ad': case '\u13b6': case '\u13bf': case '\u13de': case '\u13e3': case '\u13ec': case '\u13f0': case '\u0581': case '\u0551': case '\u0563': case '\u0533': case '\u0193': case '\u029b': return "g";
            case '\u0266': case '\u04bb': case '\u04ba': case '\u0570': case '\u0540': case '\u03b7': case '\u0397': case '\u043d': case '\u041d': case '\u13c2': case '\u13e0': case '\u13e8': case '\u13f1': case '\u0127': case '\u0126': case '\u029c': case '\u0195': case '\u13bb': return "h";
            case '\u0131': case '\u0268': case '\u0269': case '\u03b9': case '\u0399': case '\u0456': case '\u0406': case '\u0457': case '\u0407': case '\u056b': case '\u053b': case '\u13a5': case '\u02b2': case '\u0196': case '\u0197': case '\u026a': return "i";
            case '\u029d': case '\u0458': case '\u0408': case '\u0575': case '\u13ab': case '\u13c1': case '\u13d7': case '\u03f3': case '\u025f': case '\u1d0a': case '\u0237': return "j";
            case '\u03ba': case '\u039a': case '\u043a': case '\u041a': case '\u056f': case '\u053f': case '\u13e5': case '\u13e6': case '\u029e': case '\u0199': case '\u0198': case '\u0138': case '\u03f0': case '\u1d0b': return "k";
            case '\u0142': case '\u0141': case '\u026b': case '\u026c': case '\u026d': case '\u056c': case '\u053c': case '\u13dc': case '\u029f': case '\u019a': case '\u019b': case '\u039b': case '\u03bb': return "l";
            case '\u043c': case '\u041c': case '\u0574': case '\u0544': case '\u13b7': case '\u13e1': case '\u0271': case '\u019c': case '\u1d0d': case '\u039c': return "m";
            case '\u0576': case '\u0546': case '\u0578': case '\u0548': case '\u03c0': case '\u043f': case '\u041f': case '\u0438': case '\u0418': case '\u0439': case '\u0419': case '\u043b': case '\u041b': case '\u0272': case '\u0273': case '\u014b': case '\u0274': case '\u019d': case '\u019e': case '\u03d6': case '\u0572': case '\u057c': return "n";
            case '\u00f8': case '\u00d8': case '\u03bf': case '\u039f': case '\u043e': case '\u0555': case '\u0585': case '\u03c3': case '\u03b8': case '\u0398': case '\u0275': case '\u0298': case '\u13a4': case '\u13ba': case '\u13bc': case '\u13be': case '\u13c5': case '\u00ba': case '\u03d1': case '\u03d5': case '\u03f4': case '\u019f': case '\u1d0f': case '\u03a6': case '\u03c6': case '\u041e': case '\u0444': return "o";
            case '\u03c1': case '\u03a1': case '\u0440': case '\u0420': case '\u057a': case '\u054a': case '\u13a8': case '\u13ae': case '\u01a5': case '\u0278': case '\u03f1': case '\u03fc': case '\u1d18': case '\u0569': return "p";
            case '\u02a0': case '\u0566': case '\u0536': case '\u13e2': case '\ua7af': return "q";
            case '\u0279': case '\u027a': case '\u027b': case '\u027c': case '\u027d': case '\u027e': case '\u0433': case '\u0413': case '\u0491': case '\u0490': case '\u0580': case '\u0550': case '\u13a1': case '\u13b2': case '\u13d1': case '\u13d2': case '\u13f2': case '\u0280': case '\u03b3': case '\u0393': case '\u044f': case '\u042f': case '\u01a6': return "r";
            case '\u0455': case '\u0405': case '\u13a6': case '\u13d5': case '\u13da': case '\u13f4': case '\u0282': case '\u0283': case '\u0285': case '\ua731': case '\u01a8': case '\u01a7': case '\u01a9': case '\u01aa': case '\u13b4': return "s";
            case '\u03c4': case '\u03a4': case '\u0442': case '\u0422': case '\u057f': case '\u13a2': case '\u13d8': case '\u0287': case '\u0288': case '\u01ad': case '\u0167': case '\u0166': case '\u01ab': case '\u01ac': case '\u01ae': case '\u1d1b': return "t";
            case '\u03c5': case '\u03a5': case '\u0443': case '\u0423': case '\u057d': case '\u054d': case '\u03bc': case '\u026f': case '\u0289': case '\u028a': case '\u13cc': case '\u0446': case '\u0426': case '\u01b1': case '\u1d1c': case '\u0582': return "u";
            case '\u03bd': case '\u039d': case '\u028b': case '\u057e': case '\u054e': case '\u13d9': case '\u13df': case '\u13e7': case '\u01b2': case '\u1d20': case '\u028c': return "v";
            case '\u03c9': case '\u03a9': case '\u13b3': case '\u13d4': case '\u13e9': case '\u13ea': case '\u028d': case '\u0448': case '\u0428': case '\u0449': case '\u0429': case '\u0577': case '\u0547': case '\u01bf': case '\u1d21': return "w";
            case '\u03c7': case '\u03a7': case '\u0445': case '\u0425': case '\u056d': case '\u053d': case '\u0436': case '\u0416': case '\u02e3': case '\u03be': return "x";
            case '\u0545': case '\u13a9': case '\u13bd': case '\u028f': case '\u01b3': case '\u01b4': case '\u028e': case '\u03a8': case '\u03c8': case '\u13b9': return "y";
            case '\u03b6': case '\u0396': case '\u0437': case '\u0417': case '\u13c3': case '\u0290': case '\u0291': case '\u0292': case '\u0293': case '\u01b6': case '\u01b5': case '\u01b7': case '\u01b8': case '\u01b9': case '\u01ba': case '\u01bb': case '\u01bc': case '\u01bd': case '\u01be': case '\u1d22': case '\u13c9': return "z";
            case '\u00e6': case '\u00c6': return "ae";
            case '\u0153': case '\u0152': return "oe";
            case '\u00df': case '\u1e9e': return "ss";
            case '\u00fe': case '\u00de': return "th";
            case '\u0133': case '\u0132': return "ij";
            case '\u02a3': case '\u02a4': case '\u02a5': case '\u01c6': case '\u01c5': case '\u01c4': return "dz";
            case '\u02a6': case '\u02a7': case '\u02a8': return "ts";
            case '\u01c9': case '\u01c8': case '\u01c7': return "lj";
            case '\u01cc': case '\u01cb': case '\u01ca': return "nj";
            case '\u1d01': case '\u1d2c': case '\u1d43': case '\u1d44': case '\u1d9b': return "a";
            case '\u1d03': case '\u1d47': case '\u1d45': case '\u1d9c': return "b";
            case '\u1d48': case '\u1d9e': return "d";
            case '\u1d08': case '\u1d49': case '\u1d4a': case '\u1d9f': return "e";
            case '\u1d4d': case '\u1da2': return "g";
            case '\u02b0': case '\u02b1': case '\u1d78': return "h";
            case '\u1d35': case '\u2071': case '\u1da6': return "i";
            case '\u1d4f': case '\u1dbf': return "k";
            case '\u1d38': case '\u02e1': case '\u1da9': return "l";
            case '\u1d39': case '\u1d50': case '\u1dac': return "m";
            case '\u1d3a': case '\u207f': case '\u1db0': return "n";
            case '\u1d3c': case '\u1d52': case '\u1db1': return "o";
            case '\u1d3e': case '\u1d56': case '\u1db2': return "p";
            case '\u1d3f': case '\u02b3': case '\u02b4': case '\u02b5': case '\u02b6': case '\u1db9': return "r";
            case '\u02e2': case '\u1db3': return "s";
            case '\u1d40': case '\u1d57': case '\u1db5': return "t";
            case '\u1d41': case '\u1d58': case '\u1db6': return "u";
            case '\u1d5b': return "v";
            case '\u1d42': case '\u02b7': return "w";
            case '\u02b8': return "y";
            case '\u1dbb': return "z";
            case '0': case '\u0660': case '\u06f0': return "o";
            case '1': case '\u0661': case '\u06f1': return "l";
            case '\u0662': case '\u06f2': return "2";
            case '\u0663': case '\u06f3': return "3";
            case '\u0664': case '\u06f4': return "4";
            case '\u0665': case '\u06f5': return "5";
            case '\u0666': case '\u06f6': return "6";
            case '\u0667': case '\u06f7': return "7";
            case '\u0668': case '\u06f8': return "8";
            case '\u0669': case '\u06f9': return "9";
            default: return null;
        }
    }
    static String skeletonKey(String name) {
        if (name == null) return "";
        String folded = normalizeUnified(
                normalizeUnified(name,
                        java.text.Normalizer.Form.NFKC),
                java.text.Normalizer.Form.NFD);
        StringBuilder b = new StringBuilder(folded.length());
        for (int i = 0; i < folded.length(); i++) {
            char c = folded.charAt(i);
            if (Character.isHighSurrogate(c)
                    && i + 1 < folded.length()
                    && Character.isLowSurrogate(
                            folded.charAt(i + 1))) {
                int cp = Character.toCodePoint(c,
                        folded.charAt(i + 1));
                // New astral digits this runtime predates
                // still fold through the unified digit table,
                // never drop out of the skeleton.
                int dig = unicode16Type(cp)
                        == Character.DECIMAL_DIGIT_NUMBER
                        ? digitUnified(cp) : -1;
                if (dig >= 0 && dig <= 9) {
                    b.append(dig == 0 ? 'o' : dig == 1 ? 'l'
                            : (char) ('0' + dig));
                }
                i++;
                continue;
            }
            int type = unicode16Type(c);
            // Diacritics fold to their base letter: a-acute is
            // a, o-umlaut is o, in every script that decomposes.
            if (type == Character.NON_SPACING_MARK
                    || type == Character.ENCLOSING_MARK) {
                continue;
            }
            String mapped = skeletonFold(c);
            if (mapped != null) {
                b.append(mapped);
                continue;
            }
            c = Character.toLowerCase(c);
            if ((c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')) {
                b.append(c);
            }
        }
        return b.toString();
    }
    /** Update-response framing over the header map the platform
     *  exposes: one Content-Length with no leading zeros, never
     *  Content-Length beside Transfer-Encoding, Transfer-Encoding
     *  exactly one chunked, Content-Encoding identity only
     *  (any gzip update body refuses, empty or not, exactly
     *  as on Windows: identity was the only encoding ever
     *  requested), Trailer names allowed only. Returns
     *  Boolean.FALSE for identity, null to refuse. */
    /** A framing header under a look-alike name (underscore,
     *  dot, space or doubled dash spelling) is smuggling, not
     *  an unknown header to ignore. */
    private static boolean isFramingLookalike(String name) {
        if (name == null) return false;
        String low = name.toLowerCase(Locale.ROOT);
        if ("content-length".equals(low)
                || "transfer-encoding".equals(low)
                || "content-encoding".equals(low)
                || "content-type".equals(low)
                || "trailer".equals(low)) return false;
        String flat = skeletonKey(name);
        return "contentlength".equals(flat)
                || "transferencoding".equals(flat)
                || "contentencoding".equals(flat)
                || "contenttype".equals(flat)
                || "trailer".equals(flat);
    }
    /** A colon-split framing spelling: the header name plus
     *  the first word of its value spells a framing header
     *  (Content: Length;5, Content: Type, application/json,
     *  Transfer: Encoding chunked, Content: Ty pe). The
     *  split-off half must end at a separator or the value
     *  end, so an ordinary word that merely starts with the
     *  same letters (Content: Typewriter) is not refused. */
    static boolean colonSplitFraming(String name, String value) {
        if (name == null || value == null) return false;
        String nameSkeleton = skeletonKey(name);
        if (nameSkeleton.isEmpty()) return false;
        StringBuilder built = new StringBuilder();
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == ':') break;
            String folded = skeletonKey(String.valueOf(c));
            if (folded.isEmpty()) {
                // Separator inside the split-off half (space,
                // tab, quote, dash-like marks the skeleton
                // drops): the half may already be complete.
                if (isFramingSkeleton(nameSkeleton
                        + built.toString())) return true;
                continue;
            }
            built.append(folded);
            if (isFramingSkeleton(nameSkeleton + built.toString())) {
                // Complete only at a word boundary: end of
                // value, a colon, or a separator next.
                if (i + 1 >= value.length()) return true;
                char next = value.charAt(i + 1);
                if (next == ':' || skeletonKey(
                        String.valueOf(next)).isEmpty()) {
                    return true;
                }
            }
            if (built.length() > 32) return false;
        }
        return isFramingSkeleton(nameSkeleton + built.toString());
    }
    private static boolean isFramingSkeleton(String flat) {
        return "contentlength".equals(flat)
                || "transferencoding".equals(flat)
                || "contentencoding".equals(flat)
                || "contenttype".equals(flat)
                || "trailer".equals(flat);
    }
    /** Header value trim: space/tab only, so a NUL or other
     *  control hiding at the edge refuses instead of trimming
     *  into acceptance. */
    private static String trimHeaderValue(String v) {
        if (v == null) return "";
        int a = 0, z = v.length();
        while (a < z && (v.charAt(a) == ' ' || v.charAt(a) == '\t')) a++;
        while (z > a && (v.charAt(z - 1) == ' '
                || v.charAt(z - 1) == '\t')) z--;
        return v.substring(a, z);
    }
    static Boolean updateFramingGzip(
            java.util.Map<String, java.util.List<String>> fields) {
        return updateFramingGzip(fields, 200);
    }
    /** Update payload kinds and their one strict content
     *  type: release JSON, checksum text, APK binary. An HTML
     *  error page or a missing/duplicate type never stands. */
    static boolean isUpdateContentType(String kind, String value) {
        if (value == null) return false;
        String[] parts = value.split(";", -1);
        String media = trimHeaderValue(parts[0]);
        if ("json".equals(kind)) return isJsonContentType(value);
        if ("sums".equals(kind)) {
            if ("application/octet-stream".equalsIgnoreCase(media)) {
                return parts.length == 1;
            }
            if (!"text/plain".equalsIgnoreCase(media)) return false;
            if (parts.length == 1) return true;
            if (parts.length != 2) return false;
            String param = trimHeaderValue(parts[1]);
            int eq = param.indexOf('=');
            return eq > 0
                    && "charset".equalsIgnoreCase(
                            trimHeaderValue(param.substring(0, eq)))
                    && "utf-8".equalsIgnoreCase(
                            trimHeaderValue(param.substring(eq + 1)));
        }
        if ("apk".equals(kind)) {
            return parts.length == 1
                    && ("application/octet-stream"
                            .equalsIgnoreCase(media)
                        || "application/vnd.android.package-archive"
                            .equalsIgnoreCase(media));
        }
        return false;
    }
    static Boolean updateFramingGzip(
            java.util.Map<String, java.util.List<String>> fields,
            int status, String kind) {
        Boolean gzip = updateFramingGzip(fields, status);
        if (gzip == null || kind == null) return gzip;
        if (status < 200 || status >= 300) return gzip;
        String seen = null;
        for (java.util.Map.Entry<String,
                java.util.List<String>> e : fields.entrySet()) {
            if (e.getKey() == null) continue;
            if (!"content-type".equals(
                    e.getKey().toLowerCase(Locale.ROOT))) continue;
            if (seen != null || e.getValue() == null
                    || e.getValue().size() != 1) return null;
            seen = e.getValue().get(0);
        }
        return isUpdateContentType(kind, seen) ? gzip : null;
    }
    static Boolean updateFramingGzip(
            java.util.Map<String, java.util.List<String>> fields,
            int status) {
        if (fields == null) return null;
        boolean lengthSeen = false, teSeen = false, ceSeen = false;
        long lengthValue = -1;
        for (java.util.Map.Entry<String,
                java.util.List<String>> e : fields.entrySet()) {
            if (e.getKey() == null) continue;
            if (isFramingLookalike(e.getKey())) return null;
            String name = e.getKey().toLowerCase(Locale.ROOT);
            java.util.List<String> values = e.getValue();
            if (values == null) return null;
            if (!"content-length".equals(name)
                    && !"transfer-encoding".equals(name)
                    && !"content-encoding".equals(name)
                    && !"content-type".equals(name)
                    && !"trailer".equals(name)) {
                for (String v : values) {
                    if (colonSplitFraming(e.getKey(), v)) {
                        return null;
                    }
                }
            }
            if ("content-length".equals(name)) {
                if (lengthSeen || values.size() != 1) return null;
                lengthSeen = true;
                String v = trimHeaderValue(values.get(0));
                if (v.isEmpty() || v.length() > 15
                        || (v.length() > 1 && v.charAt(0) == '0')) {
                    return null;
                }
                lengthValue = 0;
                for (int i = 0; i < v.length(); i++) {
                    if (v.charAt(i) < '0' || v.charAt(i) > '9') {
                        return null;
                    }
                    lengthValue = lengthValue * 10
                            + (v.charAt(i) - '0');
                }
            } else if ("transfer-encoding".equals(name)) {
                if (teSeen || values.size() != 1
                        || values.get(0) == null
                        || !"chunked".equalsIgnoreCase(
                                trimHeaderValue(values.get(0)))) {
                    return null;
                }
                teSeen = true;
            } else if ("content-encoding".equals(name)) {
                if (ceSeen || values.size() != 1
                        || values.get(0) == null) return null;
                ceSeen = true;
                String v = trimHeaderValue(values.get(0));
                if (!"identity".equalsIgnoreCase(v)) return null;
            } else if ("trailer".equals(name)) {
                if (values.isEmpty()) return null;
                for (String v : values) {
                    if (v == null) return null;
                    for (String part : v.split(",", -1)) {
                        // A declaration is one token: a colon
                        // inside it (x:y) is not a name.
                        String declared = part.trim();
                        if (!isHttpToken(declared)
                                || isForbiddenTrailerName(
                                        declared.toLowerCase(
                                                Locale.ROOT))) {
                            return null;
                        }
                    }
                }
            }
        }
        if (lengthSeen && teSeen) return null;
        // 205 stands only with Content-Length: 0 alone: no
        // chunked body and no non-zero length, in the update
        // path exactly as in the AI head parse.
        if (status == 205 && (teSeen
                || (lengthSeen && lengthValue != 0))) return null;
        // No body framing at all on 1xx/204/304: a
        // Content-Length (even 0) or Transfer-Encoding there
        // is smuggling shape, refused as written.
        if (((status >= 100 && status < 200)
                || status == 204 || status == 304)
                && (lengthSeen || teSeen)) return null;
        // No length and no chunking is unframed, refused except
        // on the no-body 204/304 statuses.
        if (!lengthSeen && !teSeen && status != 204
                && status != 304
                && !(status >= 100 && status < 200)) return null;
        return Boolean.FALSE;
    }

    // ---------------------------------------------------- HTTP head
    /** Parsed HTTP/1.1 response head for the pinned AI transport.
     *  contentLength -1 means chunked (or absent with a body the
     *  caller reads to the cap). */
    static final class HttpHead {
        int status = -1;
        long contentLength = -1;
        boolean chunked;
        boolean closeDelimited;
        boolean gzip;
        boolean noBody;
        boolean contentTypeSeen;
        boolean contentTypeJson;
    }
    /** Strict head parse: status line HTTP/1.0 or 1.1 with a
     *  three-digit status, token header names, no obs-fold, no
     *  control or non-ASCII bytes in values, duplicate
     *  Content-Length refused even when identical, Transfer-Encoding
     *  exactly one chunked, Content-Encoding only identity or gzip,
     *  and no body framing on 1xx/204/205/304. Returns null on
     *  anything ambiguous — the pinned transport refuses rather
     *  than guesses. */
    /** application/json, optionally with a utf-8 charset
     *  parameter and nothing else. Any other media type or
     *  parameter is not the JSON answer the transport
     *  agreed to read. */
    static boolean isJsonContentType(String value) {
        if (value == null) return false;
        boolean charsetSeen = false;
        String[] parts = value.split(";", -1);
        if (!"application/json".equalsIgnoreCase(
                trimHeaderValue(parts[0]))) return false;
        for (int i = 1; i < parts.length; i++) {
            String param = trimHeaderValue(parts[i]);
            int eq = param.indexOf('=');
            if (eq <= 0) return false;
            String k = trimHeaderValue(param.substring(0, eq));
            String v = trimHeaderValue(param.substring(eq + 1));
            if (!"charset".equalsIgnoreCase(k) || charsetSeen
                    || !"utf-8".equalsIgnoreCase(v)) {
                return false;
            }
            charsetSeen = true;
        }
        return true;
    }
    static HttpHead parseHttpHead(String head) {
        if (head == null || head.length() > 65536) return null;
        String[] lines = head.split("\r\n", -1);
        if (lines.length < 2) return null;
        String statusLine = lines[0];
        boolean http10 = statusLine.startsWith("HTTP/1.0 ");
        if (!http10
                && !statusLine.startsWith("HTTP/1.1 ")) return null;
        String rest = statusLine.substring(9);
        if (rest.length() < 3) return null;
        for (int i = 0; i < 3; i++) {
            char c = rest.charAt(i);
            if (c < '0' || c > '9') return null;
        }
        if (rest.length() > 3 && rest.charAt(3) != ' ') return null;
        for (int i = 3; i < rest.length(); i++) {
            char c = rest.charAt(i);
            // The reason phrase is ASCII only: a non-ASCII
            // reason is a different framing than it claims.
            if (c < 0x20 || c > 0x7e) return null;
        }
        HttpHead out = new HttpHead();
        out.status = Integer.parseInt(rest.substring(0, 3));
        if (out.status < 100 || out.status > 599) return null;
        out.noBody = out.status < 200 || out.status == 204
                || out.status == 205 || out.status == 304;
        long length = -1;
        boolean lengthSeen = false, teSeen = false, ceSeen = false;
        boolean ctSeen = false;
        int headerCount = 0;
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (line.isEmpty()) {
                if (i != lines.length - 1
                        && !(i == lines.length - 2
                                && lines[lines.length - 1].isEmpty())) {
                    return null; // blank line inside the head
                }
                continue;
            }
            if (++headerCount > 200) return null;
            if (line.charAt(0) == ' ' || line.charAt(0) == '\t') return null;
            int colon = line.indexOf(':');
            if (colon <= 0) return null;
            String rawName = line.substring(0, colon);
            String name = rawName
                    .toLowerCase(java.util.Locale.ROOT);
            String value = trimHeaderValue(line.substring(colon + 1));
            if (isFramingLookalike(rawName)) return null;
            // A colon-split spelling (Content: Length) is the
            // framing header its skeleton spells.
            if (!"content-length".equals(name)
                    && !"transfer-encoding".equals(name)
                    && !"content-encoding".equals(name)
                    && !"content-type".equals(name)
                    && !"trailer".equals(name)) {
                if (colonSplitFraming(rawName, value)) return null;
            }
            for (int j = 0; j < name.length(); j++) {
                char c = name.charAt(j);
                boolean token = (c >= 'a' && c <= 'z')
                        || (c >= '0' && c <= '9')
                        || "!#$%&'*+-.^_`|~".indexOf(c) >= 0;
                if (!token) return null;
            }
            for (int j = 0; j < value.length(); j++) {
                char c = value.charAt(j);
                if ((c < 0x20 && c != '\t') || c >= 0x7f) return null;
            }
            if ("content-length".equals(name)) {
                if (lengthSeen) return null;
                if (value.isEmpty() || value.length() > 15
                        || (value.length() > 1
                                && value.charAt(0) == '0')) return null;
                long v = 0;
                for (int j = 0; j < value.length(); j++) {
                    char c = value.charAt(j);
                    if (c < '0' || c > '9') return null;
                    v = v * 10 + (c - '0');
                }
                lengthSeen = true;
                length = v;
            } else if ("transfer-encoding".equals(name)) {
                if (teSeen || !"chunked".equalsIgnoreCase(value)) return null;
                teSeen = true;
                out.chunked = true;
            } else if ("content-encoding".equals(name)) {
                if (ceSeen) return null;
                ceSeen = true;
                if ("gzip".equalsIgnoreCase(value)) {
                    out.gzip = true;
                } else if (!"identity".equalsIgnoreCase(value)) {
                    return null;
                }
            } else if ("content-type".equals(name)) {
                if (ctSeen) return null;
                ctSeen = true;
                out.contentTypeSeen = true;
                out.contentTypeJson = isJsonContentType(value);
                // A declared non-JSON body refuses outright;
                // the caller additionally requires JSON on a
                // final response that carries a body.
                if (!out.contentTypeJson) return null;
            } else if ("trailer".equals(name)) {
                if (value.isEmpty()) return null;
                for (String tok : value.split(",", -1)) {
                    String declared = tok.trim()
                            .toLowerCase(Locale.ROOT);
                    if (!isHttpToken(declared)
                            || isForbiddenTrailerName(declared)) {
                        return null;
                    }
                }
            } else if ("connection".equals(name)) {
                for (String tok : value.toLowerCase(Locale.ROOT)
                        .split(",")) {
                    if ("close".equals(tok.trim())) {
                        out.closeDelimited = true;
                    }
                }
            }
        }
        if (out.chunked && lengthSeen) return null;
        // Chunked transfer coding does not exist in
        // HTTP/1.0: a 1.0 head claiming it is ambiguous
        // framing and refuses.
        if (http10 && out.chunked) return null;
        if (((out.status >= 100 && out.status < 200)
                || out.status == 204 || out.status == 304)
                && (lengthSeen || teSeen)) return null;
        // Unframed (no Content-Length, no chunking) refuses
        // except on 204/304; a no-body status (204, 205 or
        // 304) carrying gzip refuses too, as on Windows
        // (205 stands only with Content-Length: 0 alone,
        // enforced by the no-body check below).
        if (!out.chunked && !lengthSeen && out.status != 204
                && out.status != 304
                && !(out.status >= 100 && out.status < 200)) {
            return null;
        }
        if ((out.status == 204 || out.status == 205
                || out.status == 304) && out.gzip) return null;
        if (out.noBody && (out.chunked || (lengthSeen && length != 0))) {
            return null;
        }
        // A final response carries exactly the JSON content
        // type agreed for this transport: missing on any
        // final status -- 204, 205 and 304 included, an HTML
        // error page included -- refuses, exactly as on
        // Windows. An interim 1xx head may omit it here, but
        // the transport refuses every 1xx outright and never
        // re-sends the request for a following head; a
        // declared non-JSON type already refused above.
        if (out.status >= 200 && !ctSeen) return null;
        out.contentLength = out.noBody ? 0 : (lengthSeen ? length : -1);
        return out;
    }
    /** Chunk-size line: hex, optional extensions after ';'. -1 on
     *  anything else or an absurd size. */
    private static boolean validChunkExtensions(String ext) {
        int i = 0;
        while (i < ext.length()) {
            // BWS around ';' and '=' is accepted (RFC 9112).
            while (i < ext.length()
                    && (ext.charAt(i) == ' ' || ext.charAt(i) == '\t')) i++;
            if (i >= ext.length() || ext.charAt(i) != ';') return false;
            i++;
            while (i < ext.length()
                    && (ext.charAt(i) == ' ' || ext.charAt(i) == '\t')) i++;
            int start = i;
            while (i < ext.length() && ext.charAt(i) != ';'
                    && ext.charAt(i) != '='
                    && ext.charAt(i) != ' ' && ext.charAt(i) != '\t') i++;
            String name = ext.substring(start, i);
            if (!isHttpToken(name)) return false;
            String low = name.toLowerCase(Locale.ROOT);
            if (isForbiddenTrailerName(low)) return false;
            while (i < ext.length()
                    && (ext.charAt(i) == ' ' || ext.charAt(i) == '\t')) i++;
            if (i < ext.length() && ext.charAt(i) == '=') {
                i++;
                while (i < ext.length()
                        && (ext.charAt(i) == ' '
                            || ext.charAt(i) == '\t')) i++;
                if (i < ext.length() && ext.charAt(i) == '"') {
                    i++;
                    boolean closed = false;
                    while (i < ext.length()) {
                        char c = ext.charAt(i);
                        if (c == '\\') {
                            if (i + 1 >= ext.length()) return false;
                            char q = ext.charAt(i + 1);
                            if (!((q >= 0x20 && q <= 0x7e)
                                    || q == '\t')) return false;
                            i += 2;
                        } else if (c == '"') {
                            closed = true; i++; break;
                        } else if (c == '\t' || c == ' '
                                || c == 0x21
                                || (c >= 0x23 && c <= 0x5b)
                                || (c >= 0x5d && c <= 0x7e)) {
                            i++;
                        } else return false;
                    }
                    if (!closed) return false;
                } else {
                    int vs = i;
                    while (i < ext.length() && ext.charAt(i) != ';'
                            && ext.charAt(i) != ' '
                            && ext.charAt(i) != '\t') i++;
                    if (!isHttpToken(ext.substring(vs, i))) return false;
                }
            }
        }
        return true;
    }
    static boolean isHttpToken(String v) {
        if (v == null || v.isEmpty()) return false;
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            boolean token = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || "!#$%&'*+-.^_`|~".indexOf(c) >= 0;
            if (!token) return false;
        }
        return true;
    }
    private static boolean isForbiddenTrailerName(String low) {
        // Look-alike spellings (Content_Type, Cache+Control,
        // T-E, --Content-Type, fullwidth/homoglyph forms) are
        // judged by their alphanumeric skeleton against the
        // hyphen form: forbidden as a trailer, in a Trailer
        // declaration and as a chunk extension alike.
        return java.util.Arrays.asList(
                "contentlength", "transferencoding",
                "contentencoding", "trailer", "te", "host",
                "contenttype", "cachecontrol", "expect", "pragma",
                "range", "contentrange", "ifmatch", "ifnonematch",
                "ifmodifiedsince", "ifunmodifiedsince", "ifrange",
                "authorization", "cookie", "setcookie",
                "wwwauthenticate", "proxyauthenticate",
                "contentmd5", "digest", "contentdigest",
                "reprdigest", "signature", "signatureinput",
                "connection", "keepalive", "proxyconnection",
                "upgrade", "proxyauthorization")
                .contains(skeletonKey(low));
    }
    static boolean validTrailerLine(String line) {
        if (line == null || line.isEmpty()) return false;
        char first = line.charAt(0);
        if (first == ' ' || first == '\t') return false;
        int colon = line.indexOf(':');
        if (colon <= 0) return false;
        String name = line.substring(0, colon);
        if (!isHttpToken(name)) return false;
        String low = name.toLowerCase(Locale.ROOT);
        if (isForbiddenTrailerName(low)) return false;
        // Colon-split spelling (Content: Type; x, Content:
        // Length: 5) is the forbidden trailer it spells.
        if (colonSplitFraming(name, line.substring(colon + 1))) {
            return false;
        }
        for (int i = colon + 1; i < line.length(); i++) {
            char c = line.charAt(i);
            if ((c < 0x20 && c != '\t') || c >= 0x7f) return false;
        }
        return true;
    }
    /** -1 invalid, 0 absent/false, 1 true (draft/prerelease). */
    static int releaseFlagState(Map<String, Object> root, String key) {
        if (root == null || !root.containsKey(key)) return 0;
        Object v = root.get(key);
        if (!(v instanceof Boolean)) return -1;
        return ((Boolean) v).booleanValue() ? 1 : 0;
    }
    static boolean safReplacementRefused(long size) {
        return size != 0;
    }
    static final int MAX_QUARANTINE_FILES = 20;
    /** Effective quarantine age key: the name stamp (or mtime
     *  when no stamp parses), capped just past now. Files
     *  quarantined while the clock ran in the future keep a
     *  future stamp after the clock is corrected; without
     *  the cap they would outrank every real newer file
     *  forever and pruning would delete the real newest. */
    static long quarantineEffectiveKey(String name, long modified,
                                       long now) {
        long key = quarantineStampKey(name, modified);
        long ceiling = now > Long.MAX_VALUE - 5 * MIN
                ? Long.MAX_VALUE : now + 5 * MIN;
        return Math.min(key, ceiling);
    }
    static List<String> quarantinePruneNames(List<String> names,
            List<Long> modified, int cap) {
        return quarantinePruneNames(names, modified, cap,
                Long.MAX_VALUE, null);
    }
    /** Oldest-first prune list. The most recently quarantined
     *  file is protected outright: after a clock rollback its
     *  stamp and mtime can both read older than future-stamped
     *  predecessors, and no ordering of the two can tell it
     *  apart, so the caller names it and it is never pruned;
     *  the next-oldest files go instead. */
    static List<String> quarantinePruneNames(
            final List<String> names, final List<Long> modified,
            int cap, final long now, String protectedName) {
        List<Integer> order = new ArrayList<Integer>();
        for (int i = 0; i < names.size(); i++) order.add(i);
        java.util.Collections.sort(order,
                new java.util.Comparator<Integer>() {
            @Override public int compare(Integer a, Integer b) {
                long ma = quarantineEffectiveKey(names.get(a),
                        modified.get(a), now);
                long mb = quarantineEffectiveKey(names.get(b),
                        modified.get(b), now);
                if (ma != mb) return ma < mb ? -1 : 1;
                long ta = quarantineEffectiveKey(null,
                        modified.get(a), now);
                long tb = quarantineEffectiveKey(null,
                        modified.get(b), now);
                if (ta != tb) return ta < tb ? -1 : 1;
                long sa = quarantineSuffixKey(names.get(a));
                long sb = quarantineSuffixKey(names.get(b));
                if (sa != sb) return sa < sb ? -1 : 1;
                return names.get(a).compareTo(names.get(b));
            }
        });
        List<String> out = new ArrayList<String>();
        int excess = names.size() - Math.max(0, cap);
        for (int i = 0; i < order.size() && out.size() < excess;
                i++) {
            String name = names.get(order.get(i));
            if (name.equals(protectedName)) continue;
            out.add(name);
        }
        return out;
    }
    static long parseChunkSize(String line) {
        if (line == null) return -1;
        String t = line;
        int semi = t.indexOf(';');
        if (semi >= 0) {
            if (!validChunkExtensions(t.substring(semi))) return -1;
            t = t.substring(0, semi);
            while (t.endsWith(" ") || t.endsWith("\t")) {
                t = t.substring(0, t.length() - 1);
            }
        }
        if (t.isEmpty() || t.length() > 8) return -1;
        long v = 0;
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            else return -1;
            v = v * 16 + d;
        }
        return v;
    }

    // ------------------------------------------------------------ AI/update
    /** Canonical custom AI base URL, or null. Canonical form:
     *  https lower case; host lower-case ASCII/punycode FQDN, a
     *  plain dotted-quad IPv4, or a compressed IPv6 literal, all
     *  global-unicast when literal; port 1..65535 with the default
     *  443 omitted; path empty or normalised segments (no empty or
     *  dot segments, no trailing slash, percent escapes upper-case
     *  with unreserved characters decoded, non-ASCII UTF-8
     *  percent-encoded); no credentials, query or fragment.
     *  Obfuscated address spellings (single number, hex, octal,
     *  short inet_aton forms) never canonicalise. The consent
     *  screen shows this exact form before the user agrees. */
    static String canonicalAiBaseUrl(String url) {
        if (url == null || url.length() > 2000
                || hasLoneSurrogate(url)) return null;
        // Format marks anywhere (host included) are refused before
        // trimText can delete them into a different host.
        for (int i = 0; i < url.length();) {
            int cp = url.codePointAt(i);
            if (isFormatMark(cp)) return null;
            i += Character.charCount(cp);
        }
        if (!url.equals(trimText(url))) return null;
        String u = url;
        if (u.isEmpty()) return null;
        for (int i = 0; i < u.length(); i++) {
            char c = u.charAt(i);
            if (c <= ' ' || c == 0x7f || c == '\\' || c == '?' || c == '#'
                    || isFormatMark(c)) return null;
        }
        int schemeEnd = u.indexOf("://");
        if (schemeEnd <= 0
                || !"https".equalsIgnoreCase(u.substring(0, schemeEnd))) {
            return null;
        }
        String rest = u.substring(schemeEnd + 3);
        int slash = rest.indexOf('/');
        String authority = slash >= 0 ? rest.substring(0, slash) : rest;
        String path = slash >= 0 ? rest.substring(slash) : "";
        if (authority.isEmpty() || authority.indexOf('@') >= 0) return null;
        String host;
        String portPart = null;
        if (authority.startsWith("[")) {
            int close = authority.indexOf(']');
            if (close < 0) return null;
            host = authority.substring(1, close);
            String tail = authority.substring(close + 1);
            if (!tail.isEmpty()) {
                if (!tail.startsWith(":")) return null;
                portPart = tail.substring(1);
            }
            byte[] bytes = parseIpv6(host);
            if (bytes == null || isBlockedIpBytes(bytes)) return null;
            host = "[" + formatIpv6(bytes) + "]";
        } else {
            int colon = authority.lastIndexOf(':');
            if (colon >= 0) {
                if (authority.indexOf(':') != colon) return null;
                host = authority.substring(0, colon);
                portPart = authority.substring(colon + 1);
            } else {
                host = authority;
            }
            host = canonicalHost(host);
            if (host == null) return null;
        }
        String port = "";
        if (portPart != null) {
            if (!portPart.matches("[0-9]+")
                    || (portPart.length() > 1
                            && portPart.startsWith("0"))) return null;
            long pv;
            try { pv = Long.parseLong(portPart); }
            catch (NumberFormatException e) { return null; }
            if (pv < 1 || pv > 65535) return null;
            if (pv != 443) port = ":" + pv;
        }
        String canonPath = canonicalUrlPath(path);
        if (canonPath == null) return null;
        return "https://" + host + port + canonPath;
    }
    private static String canonicalHost(String host) {
        if (host == null || host.isEmpty() || host.length() > 253
                || host.endsWith(".")) return null;
        if (host.matches("[0-9.]+")) {
            String[] parts = host.split("\\.", -1);
            if (parts.length != 4) return null;
            long value = 0;
            for (String part : parts) {
                if (!part.matches("0|[1-9][0-9]{0,2}")) return null;
                int n = Integer.parseInt(part);
                if (n > 255) return null;
                value = (value << 8) | n;
            }
            return isBlockedIpv4(value) ? null : host;
        }
        // ASCII/punycode only: a Unicode host (U+2024 included,
        // never a dot) is refused; the user enters xn-- form.
        for (int i = 0; i < host.length(); i++) {
            if (host.charAt(i) > 0x7f) return null;
        }
        String ascii;
        try {
            ascii = java.net.IDN.toASCII(host, java.net.IDN.ALLOW_UNASSIGNED);
        } catch (Exception e) { return null; }
        ascii = ascii.toLowerCase(Locale.ROOT);
        if (ascii.length() > 253 || isBlockedLiteralHost(ascii)) return null;
        String[] labels = ascii.split("\\.", -1);
        if (labels.length < 2) return null;
        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63
                    || label.startsWith("-") || label.endsWith("-")
                    || !label.matches("[a-z0-9-]+")) return null;
            if (label.startsWith("xn--")) {
                // A punycode label must decode to a non-ASCII label
                // that re-encodes to itself; xn--a is not one.
                // Manual codec: java.net.IDN is IDNA2003 and
                // rejects IDNA2008 deviations such as xn--fa-hia.
                String decoded = punycodeDecode(label.substring(4));
                if (decoded == null || decoded.isEmpty()) return null;
                boolean nonAscii = false;
                for (int i = 0; i < decoded.length();) {
                    int cp = decoded.codePointAt(i);
                    if (cp > 0x7f) nonAscii = true;
                    if (cp <= 0x20 || (cp >= 0x7f && cp <= 0x9f)
                            || cp == '.' || isFormatMark(cp)) {
                        return null;
                    }
                    i += Character.charCount(cp);
                }
                if (!nonAscii
                        || !label.equals("xn--"
                                + punycodeEncode(decoded))) return null;
            }
        }
        String tld = labels[labels.length - 1];
        if (tld.length() < 2
                || !(tld.matches("[a-z]+") || tld.startsWith("xn--"))) {
            return null;
        }
        return ascii;
    }

    // RFC 3492 punycode, enough to validate xn-- labels including
    // IDNA2008 deviations java.net.IDN (IDNA2003) refuses.
    private static int punyAdapt(int delta, int numPoints,
                                 boolean first) {
        delta = first ? delta / 700 : delta / 2;
        delta += delta / numPoints;
        int k = 0;
        while (delta > 455) {
            delta /= 35;
            k += 36;
        }
        return k + 36 * delta / (delta + 38);
    }
    private static int punyDigit(char c) {
        if (c >= 'a' && c <= 'z') return c - 'a';
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= '0' && c <= '9') return c - '0' + 26;
        return -1;
    }
    private static String punycodeDecode(String input) {
        try {
            java.util.List<Integer> out =
                    new ArrayList<Integer>();
            int idx = input.lastIndexOf('-');
            int pos;
            if (idx >= 0) {
                for (int i = 0; i < idx; i++) {
                    char c = input.charAt(i);
                    if (c > 0x7f) return null;
                    out.add((int) c);
                }
                pos = idx + 1;
            } else {
                pos = 0;
            }
            int n = 128, i = 0, bias = 72;
            while (pos < input.length()) {
                int oldi = i, w = 1;
                for (int k = 36;; k += 36) {
                    if (pos >= input.length()) return null;
                    int digit = punyDigit(input.charAt(pos++));
                    if (digit < 0) return null;
                    i += digit * w;
                    if (i < 0) return null;
                    int t = k <= bias ? 1
                            : k >= bias + 26 ? 26 : k - bias;
                    if (digit < t) break;
                    w *= 36 - t;
                    if (w < 0) return null;
                }
                int outLen = out.size() + 1;
                bias = punyAdapt(i - oldi, outLen, oldi == 0);
                n += i / outLen;
                i %= outLen;
                if (n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) {
                    return null;
                }
                out.add(i, n);
                i++;
            }
            StringBuilder b = new StringBuilder();
            for (int cp : out) b.appendCodePoint(cp);
            return b.toString();
        } catch (Exception e) {
            return null;
        }
    }
    private static String punycodeEncode(String input) {
        int[] cps = new int[input.codePointCount(0, input.length())];
        for (int i = 0, j = 0; i < input.length();) {
            int cp = input.codePointAt(i);
            cps[j++] = cp;
            i += Character.charCount(cp);
        }
        StringBuilder out = new StringBuilder();
        int basic = 0;
        for (int cp : cps) {
            if (cp < 0x80) {
                out.append((char) cp);
                basic++;
            }
        }
        int handled = basic;
        if (basic > 0 && handled < cps.length) out.append('-');
        int n = 128, delta = 0, bias = 72;
        String digits = "abcdefghijklmnopqrstuvwxyz0123456789";
        while (handled < cps.length) {
            int m = Integer.MAX_VALUE;
            for (int cp : cps) if (cp >= n && cp < m) m = cp;
            delta += (m - n) * (handled + 1);
            n = m;
            for (int cp : cps) {
                if (cp < n) {
                    delta++;
                } else if (cp == n) {
                    int q = delta;
                    for (int k = 36;; k += 36) {
                        int t = k <= bias ? 1
                                : k >= bias + 26 ? 26 : k - bias;
                        if (q < t) break;
                        out.append(digits.charAt(
                                t + (q - t) % (36 - t)));
                        q = (q - t) / (36 - t);
                    }
                    out.append(digits.charAt(q));
                    bias = punyAdapt(delta, handled + 1,
                            handled == basic);
                    delta = 0;
                    handled++;
                }
            }
            delta++;
            n++;
        }
        return out.toString();
    }
    private static boolean percentDecodesToFormat(String segment) {
        java.io.ByteArrayOutputStream bytes =
                new java.io.ByteArrayOutputStream();
        for (int i = 0; i < segment.length();) {
            char c = segment.charAt(i);
            if (c == '%' && i + 2 < segment.length()) {
                try {
                    bytes.write(Integer.parseInt(
                            segment.substring(i + 1, i + 3), 16));
                } catch (Exception e) { return true; }
                i += 3;
            } else {
                byte[] b = String.valueOf(c)
                        .getBytes(StandardCharsets.UTF_8);
                bytes.write(b, 0, b.length);
                i++;
            }
        }
        String decoded;
        try {
            decoded = strictUtf8(bytes.toByteArray());
        } catch (Exception e) { return true; }
        for (int i = 0; i < decoded.length();) {
            int cp = decoded.codePointAt(i);
            if (isFormatMark(cp) || cp < 0x20
                    || (cp >= 0x7f && cp <= 0x9f)) return true;
            i += Character.charCount(cp);
        }
        return hasLoneSurrogate(decoded);
    }
    private static String canonicalUrlPath(String path) {
        if (path == null || path.isEmpty() || "/".equals(path)) return "";
        String p = path;
        while (p.length() > 1 && p.endsWith("/")) {
            p = p.substring(0, p.length() - 1);
        }
        if (p.isEmpty() || "/".equals(p)) return "";
        String[] segments = p.substring(1).split("/", -1);
        StringBuilder out = new StringBuilder();
        for (String segment : segments) {
            if (segment.isEmpty() || ".".equals(segment)
                    || "..".equals(segment)) return null;
            if (percentDecodesToFormat(segment)) return null;
            StringBuilder seg = new StringBuilder();
            for (int i = 0; i < segment.length();) {
                char c = segment.charAt(i);
                if (c == '%') {
                    if (i + 2 >= segment.length()) return null;
                    String hex = segment.substring(i + 1, i + 3);
                    if (!hex.matches("[0-9A-Fa-f]{2}")) return null;
                    int v = Integer.parseInt(hex, 16);
                    if (v <= 0x20 || v == 0x7f || v == '/' || v == '\\'
                            || v == '.' || v == '?' || v == '#') {
                        return null;
                    }
                    if (isUnreserved((char) v)) seg.append((char) v);
                    else seg.append('%').append(
                            String.format(Locale.ROOT, "%02X", v));
                    i += 3;
                } else if (c < 0x80) {
                    if (!isPchar(c)) return null;
                    seg.append(c);
                    i++;
                } else {
                    int cp = segment.codePointAt(i);
                    for (byte b : new String(Character.toChars(cp))
                            .getBytes(StandardCharsets.UTF_8)) {
                        seg.append('%').append(String.format(
                                Locale.ROOT, "%02X", b & 0xff));
                    }
                    i += Character.charCount(cp);
                }
            }
            out.append('/').append(seg);
        }
        return out.toString();
    }
    private static boolean isUnreserved(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9') || c == '-' || c == '.'
                || c == '_' || c == '~';
    }
    private static boolean isPchar(char c) {
        return isUnreserved(c) || "!$&'()*+,;=:@".indexOf(c) >= 0;
    }
    /** RFC 5952 text form: lower case, longest zero run compressed. */
    static String formatIpv6(byte[] b) {
        int[] g = new int[8];
        for (int i = 0; i < 8; i++) {
            g[i] = ((b[i * 2] & 0xff) << 8) | (b[i * 2 + 1] & 0xff);
        }
        int bestStart = -1, bestLen = 0, runStart = -1, runLen = 0;
        for (int i = 0; i < 8; i++) {
            if (g[i] == 0) {
                if (runStart < 0) { runStart = i; runLen = 1; }
                else runLen++;
                if (runLen > bestLen) { bestStart = runStart; bestLen = runLen; }
            } else { runStart = -1; runLen = 0; }
        }
        if (bestLen < 2) bestStart = -1;
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < 8;) {
            if (i == bestStart) {
                out.append("::");
                i += bestLen;
                if (i >= 8) break;
                continue;
            }
            if (out.length() > 0 && out.charAt(out.length() - 1) != ':') {
                out.append(':');
            }
            out.append(Integer.toHexString(g[i]));
            i++;
        }
        if (out.length() == 0) return "::";
        return out.toString();
    }
    /** True only for the canonical form itself; a merely parseable
     *  URL must canonicalise first and be shown to the user. */
    static boolean isValidAiBaseUrl(String url) {
        return url != null && url.equals(canonicalAiBaseUrl(url));
    }
    /** Strict-import form: the canonical URL, or either legacy
     *  spelling (scheme/host letter case, explicit default :443)
     *  normalised to it. Anything else that merely canonicalises
     *  (trailing slash, percent or path rewriting) is refused, so
     *  import never silently rewrites the destination. */
    static String strictAiBaseUrl(String url) {
        if (url == null || hasLoneSurrogate(url)) return null;
        String canon = canonicalAiBaseUrl(url);
        if (canon == null) return null;
        if (url.equals(canon)) return canon;
        // Legacy spellings only: scheme/host letter case in any
        // combination and an explicit default :443. Path must be
        // exactly canonical (no trailing slash or rewriting).
        int schemeEnd = url.indexOf("://");
        if (schemeEnd <= 0
                || !"https".equalsIgnoreCase(
                        url.substring(0, schemeEnd))) return null;
        String rest = url.substring(schemeEnd + 3);
        int slash = rest.indexOf('/');
        String authority = slash >= 0 ? rest.substring(0, slash) : rest;
        String path = slash >= 0 ? rest.substring(slash) : "";
        int canonSchemeEnd = canon.indexOf("://");
        String canonRest = canon.substring(canonSchemeEnd + 3);
        int canonSlash = canonRest.indexOf('/');
        String canonAuthority = canonSlash >= 0
                ? canonRest.substring(0, canonSlash) : canonRest;
        String canonPath = canonSlash >= 0
                ? canonRest.substring(canonSlash) : "";
        if (!path.equals(canonPath)) return null;
        if (authority.equalsIgnoreCase(canonAuthority)) return canon;
        boolean canonHasPort = canonAuthority.startsWith("[")
                ? canonAuthority.indexOf("]:") >= 0
                : canonAuthority.indexOf(':') >= 0;
        if (!canonHasPort
                && authority.equalsIgnoreCase(canonAuthority + ":443")) {
            return canon;
        }
        return null;
    }
    /** Literal loopback / private / link-local / reserved addresses and
     *  localhost names are refused as a custom AI endpoint, in every
     *  spelling: dotted quad, single number, hex, octal-ish, IPv6. A
     *  public hostname that resolves privately is a DNS matter the
     *  literal check cannot see; the consent screen names the host. */
    static boolean isBlockedLiteralHost(String host) {
        if (host == null) return true;
        String h = host.trim().toLowerCase(Locale.ROOT);
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (h.isEmpty() || "localhost".equals(h) || h.endsWith(".localhost")) {
            return true;
        }
        if (h.indexOf(':') >= 0) return isBlockedIpv6(h);
        Long ipv4 = parseLiteralIpv4(h);
        if (ipv4 != null) return isBlockedIpv4(ipv4.longValue());
        // A host made only of digits, dots and hex markers that did not
        // parse as an address is an obfuscated address, not a name.
        if (h.matches("[0-9a-fx.]+") && h.matches(".*[0-9].*")
                && (h.indexOf('.') >= 0 || h.matches("[0-9]+")
                        || h.startsWith("0x"))) {
            return true;
        }
        return false;
    }
    private static Long parseLiteralIpv4(String h) {
        try {
            if (h.matches("[0-9]+")) {
                long v = Long.parseLong(h);
                return v <= 0xffffffffL ? v : null;
            }
            if (h.matches("0x[0-9a-f]+")) {
                long v = Long.parseLong(h.substring(2), 16);
                return v <= 0xffffffffL ? v : null;
            }
            String[] parts = h.split("\\.", -1);
            if (parts.length < 2 || parts.length > 4) return null;
            long[] nums = new long[parts.length];
            for (int i = 0; i < parts.length; i++) {
                String part = parts[i];
                if (part.isEmpty()) return null;
                if (part.matches("0x[0-9a-f]+")) {
                    nums[i] = Long.parseLong(part.substring(2), 16);
                } else if (part.matches("0[0-7]+")) {
                    nums[i] = Long.parseLong(part, 8);
                } else if (part.matches("[0-9]+")) {
                    nums[i] = Long.parseLong(part);
                } else return null;
            }
            // inet_aton shapes: a.b, a.b.c, a.b.c.d
            long value;
            if (parts.length == 4) {
                for (long n : nums) if (n > 255) return null;
                value = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3];
            } else if (parts.length == 3) {
                if (nums[0] > 255 || nums[1] > 255 || nums[2] > 65535) return null;
                value = (nums[0] << 24) | (nums[1] << 16) | nums[2];
            } else {
                if (nums[0] > 255 || nums[1] > 0xffffffL) return null;
                value = (nums[0] << 24) | nums[1];
            }
            return value;
        } catch (NumberFormatException e) {
            return null;
        }
    }
    private static boolean isBlockedIpv4(long v) {
        long a = (v >>> 24) & 0xff, b = (v >>> 16) & 0xff,
                c = (v >>> 8) & 0xff;
        if (a == 0 || a == 10 || a == 127) return true;          // this-host, private, loopback
        if (a == 169 && b == 254) return true;                    // link-local
        if (a == 172 && b >= 16 && b <= 31) return true;          // private
        if (a == 192 && b == 168) return true;                    // private
        if (a == 100 && b >= 64 && b <= 127) return true;         // CGNAT shared space
        if (a == 192 && b == 0 && c == 0) return true;            // IETF special /24
        if (a == 192 && b == 0 && c == 2) return true;            // TEST-NET-1
        if (a == 198 && (b == 18 || b == 19)) return true;        // benchmarking
        if (a == 198 && b == 51 && c == 100) return true;         // TEST-NET-2
        if (a == 198 && b == 97 && c == 38) return true;          // special-purpose /24
        if (a == 203 && b == 0 && c == 113) return true;          // TEST-NET-3
        if (a == 192 && b == 31 && c == 196) return true;         // AS112
        if (a == 192 && b == 52 && c == 193) return true;         // AMT
        if (a == 192 && b == 12 && c == 109) return true;         // AS112-v4
        if (a == 192 && b == 88 && c == 99) return true;          // 6to4 relay, deprecated
        if (a == 192 && b == 175 && c == 48) return true;         // direct-delegation AS112
        if (a >= 224) return true;                                // multicast + reserved
        return false;
    }
    /** Parses an IPv6 literal in every spelling (compressed, expanded,
     *  embedded dotted IPv4) to 16 bytes, or null when malformed. */
    static byte[] parseIpv6(String h) {
        if (h == null) return null;
        String addr = h.trim().toLowerCase(Locale.ROOT);
        // A zone id is refused, never stripped: the checked address
        // must be the address that would be contacted.
        if (addr.indexOf('%') >= 0) return null;
        if (addr.startsWith("[") && addr.endsWith("]")) {
            addr = addr.substring(1, addr.length() - 1);
        }
        int dc = addr.indexOf("::");
        if (dc >= 0 && addr.indexOf("::", dc + 2) >= 0) return null;
        String head = dc >= 0 ? addr.substring(0, dc) : addr;
        String tail = dc >= 0 ? addr.substring(dc + 2) : "";
        java.util.List<Integer> groups = new java.util.ArrayList<Integer>();
        java.util.List<Integer> tailGroups = new java.util.ArrayList<Integer>();
        if (!parseIpv6Side(head, groups, dc < 0) || !parseIpv6Side(tail, tailGroups, true)) {
            return null;
        }
        int total = groups.size() + tailGroups.size();
        if (dc < 0 && total != 8) return null;
        if (dc >= 0 && total >= 8) return null;
        byte[] out = new byte[16];
        int pos = 0;
        for (int g : groups) { out[pos++] = (byte) (g >>> 8); out[pos++] = (byte) g; }
        pos += (8 - total) * 2;
        for (int g : tailGroups) { out[pos++] = (byte) (g >>> 8); out[pos++] = (byte) g; }
        return out;
    }
    private static boolean parseIpv6Side(String side, java.util.List<Integer> out,
                                         boolean mayEmbedV4) {
        if (side.isEmpty()) return true;
        String[] parts = side.split(":", -1);
        for (int i = 0; i < parts.length; i++) {
            String part = parts[i];
            if (part.indexOf('.') >= 0) {
                if (!mayEmbedV4 || i != parts.length - 1) return false;
                Long v4 = parseLiteralIpv4(part);
                // Embedded form must be a plain dotted quad.
                if (v4 == null || part.split("\\.", -1).length != 4) return false;
                out.add((int) (v4.longValue() >>> 16));
                out.add((int) (v4.longValue() & 0xffff));
            } else {
                if (part.isEmpty() || part.length() > 4
                        || !part.matches("[0-9a-f]+")) return false;
                out.add(Integer.parseInt(part, 16));
            }
        }
        return true;
    }
    private static long embeddedV4(byte[] b, int off) {
        return ((long) (b[off] & 0xff) << 24) | ((b[off + 1] & 0xff) << 16)
                | ((b[off + 2] & 0xff) << 8) | (b[off + 3] & 0xff);
    }
    /** True when a resolved/literal address is not ordinary global
     *  unicast. Translation prefixes (v4-mapped/compatible, NAT64
     *  64:ff9b::/96 and local-use 64:ff9b:1::/48, 6to4 2002::/16,
     *  Teredo 2001::/32) are refused outright, whatever IPv4 they
     *  embed: the endpoint the key would reach is the translator's
     *  choice, not the address that was checked. Unified with
     *  Windows. */
    static boolean isBlockedIpBytes(byte[] b) {
        if (b == null) return true;
        if (b.length == 4) return isBlockedIpv4(embeddedV4(b, 0));
        if (b.length != 16) return true;
        int b0 = b[0] & 0xff, b1 = b[1] & 0xff, b2 = b[2] & 0xff, b3 = b[3] & 0xff;
        boolean headZero = true;
        for (int i = 0; i < 10; i++) if (b[i] != 0) headZero = false;
        if (headZero) return true; // ::/96 mapped/compatible/unspecified/loopback
        if (b0 == 0x00 && b1 == 0x64 && b2 == 0xff && b3 == 0x9b) {
            return true; // NAT64 well-known and local-use
        }
        if (b0 == 0x20 && b1 == 0x02) return true; // 6to4
        if (b0 == 0x20 && b1 == 0x01 && b2 == 0 && b3 == 0) {
            return true; // Teredo
        }
        // Only global unicast 2000::/3 may pass; documentation,
        // benchmarking and ORCHID ranges inside it still refuse.
        if ((b0 & 0xe0) != 0x20) return true;
        // Special-purpose ranges inside 2000::/3 (allowlist form, as
        // on Windows): only ordinary global unicast passes.
        if (b0 == 0x20 && b1 == 0x01 && b2 <= 0x01) return true; // 2001::/23 IETF special (Teredo, benchmarking, ORCHID, AMT, 2001:4:112::/48 AS112)
        if (b0 == 0x20 && b1 == 0x01 && b2 == 0x0d && b3 == 0xb8) return true; // 2001:db8::/32 doc
        if (b0 == 0x26 && b1 == 0x20 && b2 == 0x00 && b3 == 0x4f
                && (b[4] & 0xff) == 0x80 && b[5] == 0) return true; // 2620:4f:8000::/48 AS112
        if (b0 == 0x3f && b1 == 0xff && (b2 & 0xf0) == 0x00) return true; // 3fff::/20 doc
        return false;
    }
    private static boolean isBlockedIpv6(String h) {
        byte[] b = parseIpv6(h);
        return b == null || isBlockedIpBytes(b);
    }
    /** Host named to the user before anything is sent. */
    static String hostOf(String url) {
        try {
            String host = new java.net.URI(url).getHost();
            return host == null ? "" : host;
        } catch (Exception e) {
            return "";
        }
    }
    /** AI reasons as stored: at most 10, each at most 300 chars, bidi
     *  overrides and controls stripped. */
    static List<String> sanitizeAiReasons(List<String> reasons) {
        List<String> out = new ArrayList<String>();
        if (reasons == null) return out;
        for (String r : reasons) {
            if (out.size() >= 10) break;
            if (r == null) continue;
            StringBuilder b = new StringBuilder(r.length());
            for (int i = 0; i < r.length();) {
                int cp = r.codePointAt(i);
                i += Character.charCount(cp);
                if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) {
                    b.append(' '); continue;
                }
                if (isFormatMark(cp)) continue;
                b.appendCodePoint(cp);
            }
            String clean = trimText(b.toString());
            if (clean.length() > 300) {
                clean = clean.substring(0,
                        graphemeSafeEnd(clean, 300));
            }
            if (!clean.isEmpty()) out.add(clean);
        }
        return out;
    }
    static int clampAiScore(int score) {
        return Math.max(0, Math.min(100, score));
    }
    /** API key shape: bounded, no whitespace or controls, so a key can
     *  never smuggle CRLF into a header. */
    static boolean isValidAiKey(String key) {
        if (key == null || key.length() < 8 || key.length() > 512) return false;
        for (int i = 0; i < key.length(); i++) {
            char c = key.charAt(i);
            // Printable ASCII only: no whitespace, controls, bidi or
            // zero-width characters can ride into a header or a
            // consent screen disguised as part of the key.
            if (c < 0x21 || c > 0x7e) return false;
        }
        return true;
    }
    /** AI key record bound atomically to its destination: key,
     *  provider, base URL and effective model travel in one wrapped
     *  record, so a crash can never pair a new key with the old
     *  destination or the old key with a new one. A legacy unbound
     *  record parses to null and is never sent. */
    static String aiKeyRecordJson(String key, String provider,
                                  String baseUrl, String model) {
        Map<String, Object> m = Json.map();
        m.put("v", 2);
        m.put("key", key);
        m.put("provider", provider);
        m.put("baseUrl", baseUrl);
        m.put("model", model);
        return Json.write(m);
    }
    static String parseAiKeyRecord(String json, String provider,
                                   String baseUrl, String model) {
        try {
            Object parsed = Json.parse(json);
            if (!(parsed instanceof Map)) return null;
            Map<String, Object> m = Json.obj(parsed);
            Object v = m.get("v");
            if (!(v instanceof Json.Num)
                    || ((Number) v).doubleValue() != 2) return null;
            String key = Json.str(m, "key", null);
            if (key == null || !isValidAiKey(key)) return null;
            if (!java.util.Objects.equals(provider,
                    Json.str(m, "provider", null))) return null;
            String boundBase = Json.str(m, "baseUrl", null);
            String wantBase = baseUrl == null || baseUrl.isEmpty()
                    ? null : baseUrl;
            if (!java.util.Objects.equals(wantBase, boundBase)) return null;
            if (!java.util.Objects.equals(model,
                    Json.str(m, "model", null))) return null;
            return key;
        } catch (Exception e) {
            return null;
        }
    }
    static boolean aiKeyRecordBound(String json) {
        try {
            Object parsed = Json.parse(json);
            if (!(parsed instanceof Map)) return false;
            Map<String, Object> m = Json.obj(parsed);
            Object v = m.get("v");
            return v instanceof Json.Num
                    && ((Number) v).doubleValue() == 2
                    && Json.str(m, "key", null) != null;
        } catch (Exception e) {
            return false;
        }
    }
    /** Model id shape: bounded (unified schema aiModel <= 200), no
     *  whitespace or controls (it travels in a URL path / JSON field). */
    static boolean isValidAiModel(String model) {
        // Unified with Windows: printable ASCII except ~ and *,
        // no .., \\ or //, and no leading /, . or - and no
        // trailing / or . (a trailing - is allowed).
        if (model == null || model.isEmpty() || model.length() > 200) {
            return false;
        }
        char first = model.charAt(0);
        char last = model.charAt(model.length() - 1);
        if (first == '/' || first == '.' || first == '-') return false;
        if (last == '/' || last == '.') return false;
        if (model.contains("..") || model.indexOf('\\') >= 0
                || model.contains("//")) return false;
        for (int i = 0; i < model.length(); i++) {
            char c = model.charAt(i);
            if (c < '!' || c > '}' || c == '~' || c == '*') return false;
        }
        return true;
    }
    private static void appendHexPadded(StringBuilder b, int value,
                                        int width, boolean upper) {
        String digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
        for (int shift = (width - 1) * 4; shift >= 0; shift -= 4) {
            b.append(digits.charAt((value >>> shift) & 15));
        }
    }
    private static String fullwidthForm(String value) {
        StringBuilder b = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            b.append(c >= '!' && c <= '~' ? (char) (c + 0xfee0) : c);
        }
        return b.toString();
    }
    private static String htmlEntityForm(String value, boolean hex) {
        StringBuilder b = new StringBuilder(value.length() * 5);
        for (int i = 0; i < value.length(); i++) {
            int cp = value.charAt(i);
            if (hex) {
                b.append("&#x").append(Integer.toHexString(cp))
                        .append(';');
            } else {
                b.append("&#").append(cp).append(';');
            }
        }
        return b.toString();
    }
    private static String percentEncodeAll(String value, boolean upper) {
        byte[] raw = value.getBytes(StandardCharsets.UTF_8);
        StringBuilder b = new StringBuilder(raw.length * 3);
        for (byte x : raw) {
            b.append('%');
            appendHexPadded(b, x & 0xff, 2, upper);
        }
        return b.toString();
    }
    private static String base32Hex(byte[] raw) {
        String alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
        StringBuilder b = new StringBuilder((raw.length * 8 + 39) / 5 * 8);
        int buffer = 0, bits = 0;
        for (byte value : raw) {
            buffer = (buffer << 8) | (value & 0xff);
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                b.append(alphabet.charAt((buffer >>> bits) & 31));
            }
        }
        if (bits > 0) {
            b.append(alphabet.charAt((buffer << (5 - bits)) & 31));
        }
        while (b.length() % 8 != 0) b.append('=');
        return b.toString();
    }
    private static String base32HexDecode(String token) {
        String alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
        java.io.ByteArrayOutputStream out =
                new java.io.ByteArrayOutputStream();
        int buffer = 0, bits = 0;
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (c == '=') break;
            int v = alphabet.indexOf(c);
            if (v < 0) return null;
            buffer = (buffer << 5) | v;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                out.write((buffer >>> bits) & 0xff);
            }
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }
    /** Hard cap enforced inside the redactor itself, not only by
     *  callers: provider text past this is cut (surrogate-safe)
     *  before any variant scan, so cost is bounded however large
     *  the response was. A decision/advice needs far less. */
    static final int MAX_STRIP_TEXT_CHARS = 16 * 1024;
    /** Removes any echo of the API key from provider text before it is
     *  shown or stored in reasons/advice. */
    /** Work budget for one redaction: past it the whole
     *  text is withheld as [redacted] rather than shown
     *  half-checked or left spinning on crafted input. */
    static final long MAX_STRIP_NANOS = 1_500_000_000L;
    /** Tag characters U+E0000..U+E007F decode to the ASCII
     *  they encode (U+E0020..U+E007E) or drop, so a secret
     *  spelled in tags, or separated by them, is judged in
     *  plain form inside stripSecretEcho itself. */
    private static String decodeTagCharacters(String text) {
        return tagCharactersForm(text, true);
    }
    private static String dropTagCharacters(String text) {
        return tagCharactersForm(text, false);
    }
    private static boolean hasTagCharacters(String text) {
        for (int i = 0; i < text.length();) {
            int cp = text.codePointAt(i);
            if (cp >= 0xe0000 && cp <= 0xe007f) return true;
            i += Character.charCount(cp);
        }
        return false;
    }
    private static String tagCharactersForm(String text,
            boolean decode) {
        StringBuilder b = null;
        for (int i = 0; i < text.length();) {
            int cp = text.codePointAt(i);
            int w = Character.charCount(cp);
            if (cp >= 0xe0000 && cp <= 0xe007f) {
                if (b == null) {
                    b = new StringBuilder(text.length());
                    b.append(text, 0, i);
                }
                if (decode && cp >= 0xe0020 && cp <= 0xe007e) {
                    b.append((char) (cp - 0xe0000));
                }
            } else if (b != null) {
                b.append(text, i, i + w);
            }
            i += w;
        }
        return b == null ? text : b.toString();
    }
    private static boolean stripExpired(long deadline) {
        return System.nanoTime() > deadline;
    }
    /** One comprehensive budget per top-level redaction: the
     *  deadline lives in a thread-local so every helper phase
     *  and every nested strip inside a reasons check shares
     *  the same budget instead of each restarting it. Past
     *  the deadline the work fails closed: the whole text is
     *  withheld, or the reasons are treated as an echo. */
    private static final ThreadLocal<Long> STRIP_DEADLINE =
            new ThreadLocal<Long>();
    private static boolean stripExpired() {
        Long deadline = STRIP_DEADLINE.get();
        return deadline != null
                && System.nanoTime() > deadline.longValue();
    }
    static String stripSecretEcho(String text, String secret) {
        return stripSecretEcho(text, secret, 0L);
    }
    static String stripSecretEcho(String text, String secret,
                                  long deadline) {
        Long active = STRIP_DEADLINE.get();
        if (active != null) {
            if (stripExpired()) return "[redacted]";
            return stripSecretEchoInner(text, secret,
                    active.longValue());
        }
        long own = deadline != 0L ? deadline
                : System.nanoTime() + MAX_STRIP_NANOS;
        STRIP_DEADLINE.set(Long.valueOf(own));
        try {
            if (stripExpired()) return "[redacted]";
            return stripSecretEchoInner(text, secret, own);
        } finally {
            STRIP_DEADLINE.remove();
        }
    }
    private static String stripSecretEchoInner(String text,
                                               String secret,
                                               long stripDeadline) {
        if (text == null) return "";
        if (text.length() > MAX_STRIP_TEXT_CHARS) {
            int cut = MAX_STRIP_TEXT_CHARS;
            if (Character.isHighSurrogate(text.charAt(cut - 1))) cut--;
            text = text.substring(0, cut);
        }
        if (secret == null || secret.isEmpty()) {
            return decodeTagCharacters(text);
        }
        if (!hasTagCharacters(text)) {
            return stripSecretEchoForm(text, secret, stripDeadline);
        }
        // Tag characters are judged in both readings: decoded
        // (a secret spelled in tags, or alternating plain/tag)
        // and dropped (a plain secret separated by tag
        // characters, whose decoded letters would otherwise
        // break its adjacency and leak it). One shared budget.
        String decoded = decodeTagCharacters(text);
        String dropped = dropTagCharacters(text);
        if (decoded.equals(dropped)) {
            return stripSecretEchoForm(decoded, secret,
                    stripDeadline);
        }
        String outDecoded = stripSecretEchoForm(decoded, secret,
                stripDeadline);
        if ("[redacted]".equals(outDecoded)
                && stripExpired(stripDeadline)) {
            return "[redacted]";
        }
        String outDropped = stripSecretEchoForm(dropped, secret,
                stripDeadline);
        boolean decodedChanged = !outDecoded.equals(decoded);
        boolean droppedChanged = !outDropped.equals(dropped);
        if (decodedChanged && droppedChanged) return "[redacted]";
        return droppedChanged ? outDropped : outDecoded;
    }
    private static String stripSecretEchoForm(String text,
            String secret, long stripDeadline) {
        // A real key is at most 512 chars (isValidAiKey).
        // A longer "secret" cannot be one, and building its
        // variant forms is the unbounded work: exact echo
        // only, bounded by the text cap above.
        if (secret.length() > 512) {
            return text.replace(secret, "[redacted]");
        }
        String out = text.replace(secret, "[redacted]");
        // Encoded echoes: URL-encoded, base64 and hex forms of the key.
        try {
            String enc = java.net.URLEncoder.encode(secret, "UTF-8");
            if (!enc.equals(secret)) out = out.replace(enc, "[redacted]");
        } catch (Exception ignored) { }
        byte[] raw = secret.getBytes(StandardCharsets.UTF_8);
        String b64 = java.util.Base64.getEncoder().encodeToString(raw);
        String b64Url = java.util.Base64.getUrlEncoder().encodeToString(raw);
        out = out.replace(b64, "[redacted]");
        out = out.replace(b64Url, "[redacted]");
        // Unpadded base64 and line-wrapped base64 echoes.
        out = out.replace(b64.replace("=", ""), "[redacted]");
        out = out.replace(b64Url.replace("=", ""), "[redacted]");
        out = redactSpaced(out, b64.replace("=", ""));
        out = redactSpaced(out, b64Url.replace("=", ""));
        // Reversed echo.
        String reversed = new StringBuilder(secret).reverse().toString();
        if (!reversed.equals(secret)) {
            out = out.replace(reversed, "[redacted]");
            out = redactSpaced(out, reversed);
        }
        // Percent-encoded echo, upper and lower case hex, and the
        // fully percent-encoded form.
        try {
            String enc = java.net.URLEncoder.encode(secret, "UTF-8");
            out = out.replace(enc.toLowerCase(Locale.ROOT), "[redacted]");
            StringBuilder pct = new StringBuilder();
            StringBuilder pctLow = new StringBuilder();
            for (byte b : raw) {
                pct.append('%');
                appendHexPadded(pct, b & 0xff, 2, true);
                pctLow.append('%');
                appendHexPadded(pctLow, b & 0xff, 2, false);
            }
            out = out.replace(pct.toString(), "[redacted]");
            out = out.replace(pctLow.toString(), "[redacted]");
        } catch (Exception ignored) { }
        StringBuilder hex = new StringBuilder(raw.length * 2);
        for (byte b : raw) appendHexPadded(hex, b & 0xff, 2, false);
        out = out.replace(hex.toString(), "[redacted]");
        out = out.replace(hex.toString().toUpperCase(Locale.ROOT), "[redacted]");
        out = redactSpaced(out, hex.toString());
        out = redactSpaced(out, hex.toString().toUpperCase(Locale.ROOT));
        // Homoglyph/fullwidth spellings of the key and its main
        // encodings, judged in skeleton space before fragment
        // passes can break the span apart.
        if (System.nanoTime() > stripDeadline) {
            return "[redacted]";
        }
        out = redactSkeletonForms(out, secret, b64, b64Url,
                hex.toString());
        if (stripExpired(stripDeadline)) return "[redacted]";
        // Cheap single-transform encodings of the whole key:
        // double-base64, hex-of-base64, base64-of-hex,
        // reversed-base64, ROT13, base32 and UTF-16BE/LE forms.
        String hexLower = hex.toString();
        String hexUpper = hexLower.toUpperCase(Locale.ROOT);
        String b64Hex = hexOf(b64.getBytes(StandardCharsets.UTF_8));
        String b32 = base32(raw);
        String rot13Secret = rot13(secret);
        String rot47Secret = rot47(secret);
        String b32Hex = base32Hex(raw);
        String b32HexNoPad = b32Hex.replace("=", "");
        String b32HexLower = b32Hex.toLowerCase(Locale.ROOT);
        String pctAllUp = percentEncodeAll(secret, true);
        String pctAllLow = percentEncodeAll(secret, false);
        String shaSecret = sha256Hex(secret);
        byte[] utf16be = secret.getBytes(
                java.nio.charset.StandardCharsets.UTF_16BE);
        byte[] utf16le = secret.getBytes(
                java.nio.charset.StandardCharsets.UTF_16LE);
        String[] variants = {
            java.util.Base64.getEncoder().encodeToString(
                    b64.getBytes(StandardCharsets.UTF_8)),
            java.util.Base64.getUrlEncoder().encodeToString(
                    b64Url.getBytes(StandardCharsets.UTF_8)),
            // Triple base64, both alphabets.
            java.util.Base64.getEncoder().encodeToString(
                    java.util.Base64.getEncoder().encodeToString(
                            b64.getBytes(StandardCharsets.UTF_8))
                            .getBytes(StandardCharsets.UTF_8)),
            java.util.Base64.getUrlEncoder().encodeToString(
                    java.util.Base64.getUrlEncoder().encodeToString(
                            b64Url.getBytes(StandardCharsets.UTF_8))
                            .getBytes(StandardCharsets.UTF_8)),
            b64Hex,
            b64Hex.toUpperCase(Locale.ROOT),
            java.util.Base64.getEncoder().encodeToString(
                    hexLower.getBytes(StandardCharsets.UTF_8)),
            java.util.Base64.getEncoder().encodeToString(
                    hexUpper.getBytes(StandardCharsets.UTF_8)),
            new StringBuilder(b64).reverse().toString(),
            new StringBuilder(b64.replace("=", "")).reverse().toString(),
            rot13Secret,
            b32,
            b32.replace("=", ""),
            b32.toLowerCase(Locale.ROOT),
            hexOf(utf16be),
            hexOf(utf16be).toUpperCase(Locale.ROOT),
            java.util.Base64.getEncoder().encodeToString(utf16be),
            hexOf(utf16le),
            java.util.Base64.getEncoder().encodeToString(utf16le),
            utf16Interleaved(secret, true),
            utf16Interleaved(secret, false),
            rot47Secret,
            new StringBuilder(rot47Secret).reverse().toString(),
            rot47(reversed),
            rot13(reversed),
            new StringBuilder(rot13Secret).reverse().toString(),
            rot13(b64),
            rot47(b64),
            new StringBuilder(rot13(b64)).reverse().toString(),
            new StringBuilder(rot47(b64)).reverse().toString(),
            shaSecret,
            shaSecret.toUpperCase(Locale.ROOT),
            java.util.Base64.getEncoder().encodeToString(
                    hexBytes(shaSecret)),
            java.util.Base64.getUrlEncoder().encodeToString(
                    hexBytes(shaSecret)),
            secret.toUpperCase(Locale.ROOT),
            secret.toLowerCase(Locale.ROOT),
            b32Hex,
            b32HexNoPad,
            b32HexLower,
            b32HexNoPad.toLowerCase(Locale.ROOT),
            rot13(b64.replace("=", "")),
            rot13(b64Url),
            rot13(b64Url.replace("=", "")),
            percentEncodeAll(pctAllUp, true),
            percentEncodeAll(pctAllLow, true),
            pctAllUp.replace("%", "%25"),
            pctAllLow.replace("%", "%25"),
            percentEncodeAll(b64, true),
            percentEncodeAll(b64, false),
            percentEncodeAll(b64.replace("=", ""), true),
            percentEncodeAll(b64Url, true),
            java.util.Base64.getEncoder().encodeToString(
                    reversed.getBytes(StandardCharsets.UTF_8)),
            java.util.Base64.getUrlEncoder().encodeToString(
                    reversed.getBytes(StandardCharsets.UTF_8)),
            java.util.Base64.getEncoder().encodeToString(
                    ("XX" + secret).getBytes(StandardCharsets.UTF_8)),
            java.util.Base64.getUrlEncoder().encodeToString(
                    ("XX" + secret).getBytes(StandardCharsets.UTF_8)),
        };
        for (String variant : variants) {
            if (stripExpired(stripDeadline)) return "[redacted]";
            if (variant != null && variant.length() >= 6
                    && !variant.equals(secret)
                    && out.contains(variant)) {
                out = out.replace(variant, "[redacted]");
                if (variant.indexOf('=') >= 0) {
                    out = out.replace(variant.replace("=", ""),
                            "[redacted]");
                }
            }
        }
        {
            java.util.List<String> extra = new ArrayList<String>();
            StringBuilder jsBrace = new StringBuilder();
            StringBuilder jsBraceUp = new StringBuilder();
            StringBuilder jsBracePad = new StringBuilder();
            StringBuilder chrHexPlus = new StringBuilder();
            StringBuilder chrHexComma = new StringBuilder();
            StringBuilder chrDecPlus = new StringBuilder();
            for (int i = 0; i < secret.length(); i++) {
                int cp = secret.charAt(i);
                jsBrace.append("\\u{").append(Integer.toHexString(cp)).append('}');
                jsBraceUp.append("\\u{").append(Integer.toHexString(cp).toUpperCase(Locale.ROOT)).append('}');
                jsBracePad.append("\\u{"); appendHexPadded(jsBracePad, cp, 6, false); jsBracePad.append('}');
                if (i > 0) { chrHexPlus.append('+'); chrHexComma.append(','); chrDecPlus.append('+'); }
                chrHexPlus.append("chr(0x").append(Integer.toHexString(cp)).append(')');
                chrHexComma.append("chr(0x").append(Integer.toHexString(cp)).append(')');
                chrDecPlus.append("chr(").append(cp).append(')');
            }
            extra.add(jsBrace.toString()); extra.add(jsBraceUp.toString());
            extra.add(jsBracePad.toString());
            extra.add(chrHexPlus.toString()); extra.add(chrHexComma.toString());
            extra.add(chrHexPlus.toString().replace("+", " + "));
            extra.add(chrHexComma.toString().replace(",", ", "));
            extra.add(chrHexPlus.toString().replace("+", ";"));
            extra.add(chrHexPlus.toString().replace("+", " "));
            extra.add(chrDecPlus.toString());
            // Triple HTML entities, decimal/hex/amp spellings.
            for (int form = 0; form < 6; form++) {
                StringBuilder b = new StringBuilder();
                for (int i = 0; i < secret.length(); i++) {
                    int cp = secret.charAt(i);
                    if (form == 0) b.append("&amp;amp;#").append(cp).append(';');
                    else if (form == 1) b.append("&#38;#38;#").append(cp).append(';');
                    else if (form == 2) b.append("&amp;amp;#x").append(Integer.toHexString(cp)).append(';');
                    else if (form == 3) b.append("&#38;#38;#x").append(Integer.toHexString(cp)).append(';');
                    else if (form == 4) b.append("&amp;#38;#").append(cp).append(';');
                    else b.append("&#x26;#x26;#x").append(Integer.toHexString(cp)).append(';');
                }
                extra.add(b.toString());
            }
            // Caesar rotations of base64/base64url, padded and
            // unpadded, and both reversed compositions at every
            // shift: Caesar of the reversed base64 and the
            // reversal of the Caesar form.
            String revB64 = new StringBuilder(b64).reverse()
                    .toString();
            String revB64NoPad = new StringBuilder(
                    b64.replace("=", "")).reverse().toString();
            String revB64Url = new StringBuilder(b64Url)
                    .reverse().toString();
            String revB64UrlNoPad = new StringBuilder(
                    b64Url.replace("=", "")).reverse().toString();
            for (int n = 1; n < 26; n++) {
                if (stripExpired(stripDeadline)) {
                    return "[redacted]";
                }
                extra.add(rotN(b64, n));
                extra.add(rotN(b64.replace("=", ""), n));
                extra.add(rotN(b64Url, n));
                extra.add(rotN(b64Url.replace("=", ""), n));
                // Fullwidth Caesar(base64) is the same echo.
                extra.add(fullwidthForm(rotN(b64, n)));
                extra.add(fullwidthForm(
                        rotN(b64.replace("=", ""), n)));
                extra.add(fullwidthForm(rotN(b64Url, n)));
                extra.add(fullwidthForm(
                        rotN(b64Url.replace("=", ""), n)));
                extra.add(rotN(revB64, n));
                extra.add(rotN(revB64NoPad, n));
                extra.add(rotN(revB64Url, n));
                extra.add(rotN(revB64UrlNoPad, n));
                extra.add(new StringBuilder(rotN(b64, n))
                        .reverse().toString());
                extra.add(new StringBuilder(
                        rotN(b64.replace("=", ""), n))
                        .reverse().toString());
                extra.add(new StringBuilder(rotN(b64Url, n))
                        .reverse().toString());
                extra.add(new StringBuilder(
                        rotN(b64Url.replace("=", ""), n))
                        .reverse().toString());
            }
            // Caesar and reversal compositions of the percent
            // form, both hex cases: every such form carries a
            // percent sign, so the family is only built when
            // one stands in the text.
            if (out.indexOf('%') >= 0) {
                for (String pctForm : new String[]{pctAllUp,
                        pctAllLow}) {
                    String revPct = new StringBuilder(pctForm)
                            .reverse().toString();
                    extra.add(revPct);
                    for (int n = 1; n < 26; n++) {
                        extra.add(rotN(pctForm, n));
                        extra.add(rotN(revPct, n));
                        extra.add(new StringBuilder(
                                rotN(pctForm, n)).reverse()
                                .toString());
                    }
                }
            }
            // UTF-32BE/LE hex and base64.
            byte[] utf32be = secret.getBytes(java.nio.charset.Charset.forName("UTF-32BE"));
            byte[] utf32le = secret.getBytes(java.nio.charset.Charset.forName("UTF-32LE"));
            extra.add(hexOf(utf32be)); extra.add(hexOf(utf32be).toUpperCase(Locale.ROOT));
            extra.add(hexOf(utf32le)); extra.add(hexOf(utf32le).toUpperCase(Locale.ROOT));
            extra.add(java.util.Base64.getEncoder().encodeToString(utf32be));
            extra.add(java.util.Base64.getEncoder().encodeToString(utf32le));
            // Triple percent encoding, case combinations.
            for (boolean a : new boolean[]{true, false}) {
                for (boolean b : new boolean[]{true, false}) {
                    extra.add(percentEncodeAll(percentEncodeAll(
                            percentEncodeAll(secret, a), b), true));
                    extra.add(percentEncodeAll(percentEncodeAll(
                            percentEncodeAll(secret, a), b), false));
                }
            }
            for (String form : extra) {
                if (stripExpired(stripDeadline)) {
                    return "[redacted]";
                }
                if (form != null && form.length() >= 6
                        && !form.equals(secret) && out.contains(form)) {
                    out = out.replace(form, "[redacted]");
                }
            }
            if (out.length() <= 16384) {
                out = redactFragmentsMulti(out, extra, 6);
            }
        }
        if (stripExpired(stripDeadline)) return "[redacted]";
        out = redactExtraSecretForms(out, secret, raw, b64, hexLower);
        if (stripExpired(stripDeadline)) return "[redacted]";
        // Inserted separators (emoji, Arabic letters, q/x, bullet
        // with spaces) between characters of the secret and its
        // main encodings, in bounded cleaned-stream passes.
        out = redactInsertedSeparators(out, secret + "\u0001"
                + b64.replace("=", "") + "\u0001"
                + b64Url.replace("=", "") + "\u0001" + hexLower
                + "\u0001" + swapCase(secret));
        out = redactDecodedMixed(out, secret);
        if (stripExpired(stripDeadline)) return "[redacted]";
        out = redactEncodedTokens(out, secret);
        if (stripExpired(stripDeadline)) return "[redacted]";
        out = redactBase64WithPrefix(out, secret);
        if (stripExpired(stripDeadline)) return "[redacted]";
        out = redactFolded(out, secret);
        if (stripExpired(stripDeadline)) return "[redacted]";
        StringBuilder bigU = new StringBuilder(secret.length() * 10);
        StringBuilder bigUUp = new StringBuilder(secret.length() * 10);
        for (int i = 0; i < secret.length(); i++) {
            bigU.append("\\U");
            appendHexPadded(bigU, secret.charAt(i), 8, false);
            bigUUp.append("\\U");
            appendHexPadded(bigUUp, secret.charAt(i), 8, true);
        }
        out = out.replace(bigU.toString(), "[redacted]");
        out = out.replace(bigUUp.toString(), "[redacted]");
        // JSON unicode escapes and HTML numeric entities, both cases.
        StringBuilder jsonEsc = new StringBuilder(secret.length() * 6);
        StringBuilder jsonEscUp = new StringBuilder(secret.length() * 6);
        StringBuilder htmlDec = new StringBuilder();
        StringBuilder htmlHex = new StringBuilder();
        for (int i = 0; i < secret.length(); i++) {
            char ch = secret.charAt(i);
            jsonEsc.append("\\u");
            appendHexPadded(jsonEsc, ch, 4, false);
            jsonEscUp.append("\\u");
            appendHexPadded(jsonEscUp, ch, 4, true);
            htmlDec.append("&#").append((int) ch).append(';');
            htmlHex.append("&#x").append(Integer.toHexString(ch)).append(';');
        }
        out = out.replace(jsonEsc.toString(), "[redacted]");
        out = out.replace(jsonEscUp.toString(), "[redacted]");
        out = redactSpaced(out, jsonEsc.toString());
        out = out.replace(htmlDec.toString(), "[redacted]");
        out = out.replace(htmlHex.toString(), "[redacted]");
        // Layered echoes: percent-encoding of the HTML-entity
        // form, and the percent form with the percent sign
        // itself written as an HTML entity (&#37; / &#x25;).
        for (String layered : new String[]{
                percentEncodeAll(htmlDec.toString(), true),
                percentEncodeAll(htmlDec.toString(), false),
                percentEncodeAll(htmlHex.toString(), true),
                percentEncodeAll(htmlHex.toString(), false),
                pctAllUp.replace("%", "&#37;"),
                pctAllLow.replace("%", "&#37;"),
                pctAllUp.replace("%", "&#x25;"),
                pctAllLow.replace("%", "&#x25;")}) {
            if (stripExpired(stripDeadline)) return "[redacted]";
            if (layered.length() >= 6 && out.contains(layered)) {
                out = out.replace(layered, "[redacted]");
            }
        }
        // Three layers of percent/HTML encoding in any order
        // (percent upper/lower, HTML decimal/hex at each
        // layer) are the same echo, replaced whole.
        for (int a = 0; a < 4; a++) {
            for (int b = 0; b < 4; b++) {
                for (int c = 0; c < 4; c++) {
                    if (stripExpired(stripDeadline)) {
                        return "[redacted]";
                    }
                    String form = secret;
                    for (int layer : new int[]{c, b, a}) {
                        if (layer == 0) {
                            form = percentEncodeAll(form, true);
                        } else if (layer == 1) {
                            form = percentEncodeAll(form, false);
                        } else if (layer == 2) {
                            form = htmlEntityForm(form, false);
                        } else {
                            form = htmlEntityForm(form, true);
                        }
                        if (form.length() > out.length()) break;
                    }
                    if (form.length() >= 6
                            && form.length() <= out.length()
                            && out.contains(form)) {
                        out = out.replace(form, "[redacted]");
                    }
                }
            }
        }
        out = redactSpaced(out, htmlDec.toString());
        out = redactSpaced(out, htmlHex.toString());
        // Double HTML entities: &#38;#115; and &amp;#115; forms.
        {
            StringBuilder dblDec = new StringBuilder();
            StringBuilder dblDecAmp = new StringBuilder();
            StringBuilder dblHex = new StringBuilder();
            for (int i = 0; i < secret.length(); i++) {
                int ch = secret.charAt(i);
                dblDec.append("&#38;#").append(ch).append(';');
                dblDecAmp.append("&amp;#").append(ch).append(';');
                dblHex.append("&#38;#x")
                        .append(Integer.toHexString(ch)).append(';');
            }
            out = out.replace(dblDec.toString(), "[redacted]");
            out = out.replace(dblDecAmp.toString(), "[redacted]");
            out = out.replace(dblHex.toString(), "[redacted]");
        }
        // Key split by spaces/controls/newlines between characters.
        out = redactSpaced(out, secret);
        out = redactSpaced(out, secret.toUpperCase(Locale.ROOT));
        out = redactSpaced(out, b32HexNoPad);
        // Composite-key echo: the key's alphanumeric segments in
        // order with any separators substituted or inserted between
        // them (sk-live-... echoed as sk_live_... or sk live ...),
        // and any single long segment echoed on its own.
        out = redactComposite(out, secret);
        java.util.List<String> segments =
                new ArrayList<String>();
        for (int i = 0; i < secret.length();) {
            if (!isAsciiAlnum(secret.charAt(i))) { i++; continue; }
            int j = i;
            while (j < secret.length()
                    && isAsciiAlnum(secret.charAt(j))) j++;
            String segment = secret.substring(i, j);
            if (segment.length() >= 6 && !segments.contains(segment)) {
                segments.add(segment);
            }
            i = j;
        }
        java.util.Collections.sort(segments,
                new java.util.Comparator<String>() {
                    @Override public int compare(String a, String b) {
                        return Integer.compare(b.length(), a.length());
                    }
                });
        for (int i = 0; i < segments.size(); i++) {
            if (stripExpired(stripDeadline)) return "[redacted]";
            out = out.replace(segments.get(i), "[redacted]");
            out = redactSpaced(out, segments.get(i));
        }
        // Any long fragment of the key (12+ chars) is still a leak,
        // plain or with separators inserted between its characters.
        if (stripExpired(stripDeadline)) return "[redacted]";
        out = redactR13Forms(out, secret, raw);
        if (stripExpired(stripDeadline)) return "[redacted]";
        if (secret.length() >= 6) {
            out = redactFragments(out, secret, 6);
            // No fragments left in any main encoding or Caesar
            // rotation, plain or separator-spaced.
            java.util.List<String> mainForms =
                    new ArrayList<String>();
            mainForms.add(b64);
            mainForms.add(b64.replace("=", ""));
            mainForms.add(b64Url);
            mainForms.add(b64Url.replace("=", ""));
            mainForms.add(hexLower);
            mainForms.add(hexUpper);
            mainForms.add(base32(raw));
            mainForms.add(base32(raw).replace("=", ""));
            mainForms.add(reversed);
            mainForms.add(swapCase(secret));
            mainForms.add(secret.toUpperCase(Locale.ROOT));
            mainForms.add(secret.toLowerCase(Locale.ROOT));
            for (int n = 1; n < 26; n++) {
                if (stripExpired(stripDeadline)) {
                    return "[redacted]";
                }
                mainForms.add(rotN(secret, n));
            }
            // Plain Caesar fragments already ran in the multi-form
            // pass above; plain encoded fragments run here, and
            // every form runs separator-spaced in one pass.
            out = redactFragmentsMulti(out,
                    mainForms.subList(0, 12), 6);
            // Caesar(base64) separated by a dot, space or any
            // separator between every character is the same
            // echo as the plain form, at every shift.
            for (int n = 1; n < 26; n++) {
                if (stripExpired(stripDeadline)) {
                    return "[redacted]";
                }
                mainForms.add(rotN(b64, n));
                mainForms.add(rotN(b64.replace("=", ""), n));
                mainForms.add(rotN(b64Url, n));
                mainForms.add(rotN(b64Url.replace("=", ""), n));
            }
            mainForms.add(secret);
            out = redactSpacedFragmentsMulti(out, mainForms, 6);
        }
        // Chunked/stride/homoglyph echoes are judged at every
        // length up to the strip cap, never skipped past an
        // arbitrary size where an echo could hide in filler.
        if (System.nanoTime() > stripDeadline) {
            return "[redacted]";
        }
        out = redactChunkedNoise(out, secret);
        if (stripExpired(stripDeadline)) return "[redacted]";
        out = redactStrideEcho(out, secret);
        if (stripExpired(stripDeadline)) return "[redacted]";
        out = redactHomoglyphEcho(out, secret);
        if (stripExpired(stripDeadline)) return "[redacted]";
        return out;
    }
    /** Reasons judged collectively for a key echo: the key
     *  split into cuts across reason strings, each cut padded
     *  with constant filler (a repeated character or a repeated
     *  short pattern at the cut's edges), is still one echo.
     *  The joined reasons are checked as written, with every
     *  constant run collapsed and with each reason's constant
     *  edge padding stripped, before any reason is shown. */
    static boolean secretEchoInReasons(List<String> reasons,
                                       String secret) {
        return secretEchoInReasons(reasons, secret, 0L);
    }
    static boolean secretEchoInReasons(List<String> reasons,
                                       String secret,
                                       long deadline) {
        Long active = STRIP_DEADLINE.get();
        if (active != null) {
            return secretEchoInReasonsInner(reasons, secret);
        }
        long own = deadline != 0L ? deadline
                : System.nanoTime() + MAX_STRIP_NANOS;
        STRIP_DEADLINE.set(Long.valueOf(own));
        try {
            return secretEchoInReasonsInner(reasons, secret);
        } finally {
            STRIP_DEADLINE.remove();
        }
    }
    private static boolean secretEchoInReasonsInner(
            List<String> reasons, String secret) {
        // One budget for every strip below and the chunked
        // cut check: expiry fails closed (echo assumed).
        if (stripExpired()) return true;
        if (reasons == null || secret == null
                || secret.isEmpty()) return false;
        StringBuilder joined = new StringBuilder();
        for (String r : reasons) {
            if (r != null) joined.append(r);
        }
        String all = joined.toString();
        if (!stripSecretEcho(all, secret).equals(all)) return true;
        if (stripExpired()) return true;
        // Constant runs collapsed to one character and removed
        // outright: padded cuts become contiguous again.
        for (boolean remove : new boolean[]{false, true}) {
            StringBuilder b = new StringBuilder(all.length());
            for (int i = 0; i < all.length();) {
                int j = i + 1;
                while (j < all.length()
                        && all.charAt(j) == all.charAt(i)) j++;
                if (j - i >= 3) {
                    if (!remove) b.append(all.charAt(i));
                } else {
                    b.append(all, i, j);
                }
                i = j;
            }
            String flat = b.toString();
            if (!stripSecretEcho(flat, secret).equals(flat)) {
                return true;
            }
        }
        // Each reason with its constant edge padding stripped:
        // a repeated character run or a repeated 2..8 char
        // pattern covering the edge, at either end.
        StringBuilder stripped = new StringBuilder();
        for (String r : reasons) {
            if (r == null) continue;
            stripped.append(stripConstantPadding(r));
        }
        String cuts = stripped.toString();
        if (!stripSecretEcho(cuts, secret).equals(cuts)) {
            return true;
        }
        if (stripExpired()) return true;
        // Variable-length padding around small cuts: strip short
        // constant runs and repeated patterns at either edge of
        // each reason, whatever their length, and judge the
        // joined middles.
        StringBuilder variable = new StringBuilder();
        for (String r : reasons) {
            if (r == null) continue;
            variable.append(stripVariablePadding(r));
        }
        String middles = variable.toString();
        if (!stripSecretEcho(middles, secret).equals(middles)) {
            return true;
        }
        if (stripExpired()) return true;
        // Sequential 2/3-char cuts of the secret across the
        // joined reasons with bounded variable padding between
        // cuts: enough ordered cuts covering most of the secret
        // prove the echo even when no single reason, run or
        // pattern shape gives it away.
        return chunkedCutEcho(all, secret);
    }
    private static String stripVariablePadding(String r) {
        String out = r;
        for (int pass = 0; pass < 6; pass++) {
            String next = stripVariablePaddingOnce(out);
            if (next.equals(out)) break;
            out = next;
        }
        return out;
    }
    private static String stripVariablePaddingOnce(String r) {
        int n = r.length();
        if (n < 4) return r;
        int headRun = 1;
        while (headRun < n && r.charAt(headRun) == r.charAt(0)) {
            headRun++;
        }
        if (headRun >= 2 && headRun < n) {
            return r.substring(headRun);
        }
        int tailRun = 1;
        while (tailRun < n
                && r.charAt(n - 1 - tailRun) == r.charAt(n - 1)) {
            tailRun++;
        }
        if (tailRun >= 2 && tailRun < n) {
            return r.substring(0, n - tailRun);
        }
        for (int period = 2; period <= 8; period++) {
            int head = 0;
            while (head + period <= n
                    && r.regionMatches(head, r, 0, period)) {
                head += period;
            }
            if (head >= period * 2 && head < n) {
                return r.substring(head);
            }
            int tail = 0;
            while (tail + period <= n
                    && r.regionMatches(n - tail - period, r,
                            n - period, period)) {
                tail += period;
            }
            if (tail >= period * 2 && tail < n) {
                return r.substring(0, n - tail);
            }
        }
        return r;
    }
    private static boolean chunkedCutEcho(String all,
                                          String secret) {
        if (stripExpired()) return true;
        if (secret.length() < 12) return false;
        for (int chunkSize : new int[]{2, 3}) {
            for (int offset = 0; offset < chunkSize; offset++) {
                if (secret.length() - offset < 12) continue;
                String firstChunk = secret.substring(offset,
                        offset + chunkSize);
                int searchFrom = 0;
                while (true) {
                    if (stripExpired()) return true;
                    int first = all.indexOf(firstChunk, searchFrom);
                    if (first < 0) break;
                    searchFrom = first + 1;
                    int p = offset + chunkSize;
                    int covered = chunkSize;
                    int matched = 1;
                    int lastEnd = first + chunkSize;
                    while (p < secret.length()) {
                        int len = Math.min(chunkSize,
                                secret.length() - p);
                        String chunk = secret.substring(p, p + len);
                        int at = all.indexOf(chunk, lastEnd);
                        if (at < 0 || at - lastEnd > 64) break;
                        covered += len;
                        matched++;
                        p += len;
                        lastEnd = at + len;
                    }
                    int remaining = secret.length() - offset;
                    if (matched >= 6 && covered >= 12
                            && (covered >= remaining
                                || (matched >= 8 && covered >= 16
                                    && covered * 3
                                            >= remaining * 2))) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static String stripConstantPadding(String r) {
        String out = r;
        for (int pass = 0; pass < 4; pass++) {
            String next = stripConstantPaddingOnce(out);
            if (next.equals(out)) break;
            out = next;
        }
        return out;
    }
    private static String stripConstantPaddingOnce(String r) {
        int n = r.length();
        if (n < 8) return r;
        // Repeated-character run at either edge.
        int headRun = 1;
        while (headRun < n && r.charAt(headRun) == r.charAt(0)) {
            headRun++;
        }
        if (headRun >= 8 && headRun < n) {
            return r.substring(headRun);
        }
        int tailRun = 1;
        while (tailRun < n
                && r.charAt(n - 1 - tailRun) == r.charAt(n - 1)) {
            tailRun++;
        }
        if (tailRun >= 8 && tailRun < n) {
            return r.substring(0, n - tailRun);
        }
        // Repeated short pattern at either edge, covering at
        // least half the reason or at least 16 chars.
        for (int period = 2; period <= 8; period++) {
            int head = 0;
            while (head + period <= n
                    && r.regionMatches(head, r, 0, period)) {
                head += period;
            }
            if (head >= 16 && head < n
                    && (head * 2 >= n || head >= 64)) {
                return r.substring(head);
            }
            int tail = 0;
            while (tail + period <= n
                    && r.regionMatches(n - tail - period, r,
                            n - period, period)) {
                tail += period;
            }
            if (tail >= 16 && tail < n
                    && (tail * 2 >= n || tail >= 64)) {
                return r.substring(0, n - tail);
            }
        }
        return r;
    }
    /** One character in skeleton space, or 0 when it carries no
     *  skeleton letter/digit (separators and punctuation drop
     *  out, exactly as skeletonKey drops them). Fullwidth,
     *  homoglyph-table and diacritic spellings fold to the
     *  Latin letter they impersonate; 0 and 1 fold as the
     *  skeleton folds them. */
    private static char skeletonStreamChar(char c,
            java.util.Map<Character, Character> cache) {
        if (c < 0x80) {
            if (c >= 'a' && c <= 'z') return c;
            if (c >= 'A' && c <= 'Z') {
                return (char) (c - 'A' + 'a');
            }
            if (c == '0') return 'o';
            if (c == '1') return 'l';
            if (c >= '2' && c <= '9') return c;
            return 0;
        }
        Character cached = cache.get(c);
        if (cached != null) return cached.charValue();
        char folded = 0;
        if (c >= 0xff01 && c <= 0xff5e) {
            folded = skeletonStreamChar((char) (c - 0xfee0), cache);
        } else {
            String mapped = skeletonFold(c);
            if (mapped != null && mapped.length() == 1) {
                folded = mapped.charAt(0);
            } else if (mapped == null) {
                String nfd = java.text.Normalizer.normalize(
                        String.valueOf(c),
                        java.text.Normalizer.Form.NFD);
                if (nfd.length() >= 2) {
                    char base = nfd.charAt(0);
                    boolean marksOnly = true;
                    for (int i = 1; i < nfd.length(); i++) {
                        int type = Character.getType(nfd.charAt(i));
                        if (type != Character.NON_SPACING_MARK
                                && type != Character.ENCLOSING_MARK) {
                            marksOnly = false;
                            break;
                        }
                    }
                    if (marksOnly && base < 0x80) {
                        folded = skeletonStreamChar(base, cache);
                    }
                }
            }
        }
        cache.put(c, folded);
        return folded;
    }
    /** Homoglyph/fullwidth echo of the key, its base64 (plain
     *  and every Caesar shift) or its hex: the text is folded
     *  into skeleton space with separators dropped (so a
     *  dotted fullwidth Caesar base64 is one stream), 6-grams
     *  of every form's skeleton are matched in one rolling
     *  pass, and a merged span is redacted whole only when it
     *  actually contains a non-ASCII folded character, so
     *  ordinary prose is never eaten by this pass. Skipped
     *  entirely when no foldable character stands in the text. */
    private static boolean hasWhitespace(String text, int from,
                                         int to) {
        for (int i = from; i < to; i++) {
            char c = text.charAt(i);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                return true;
            }
        }
        return false;
    }
    private static String redactSkeletonForms(String text,
            String secret, String b64, String b64Url, String hex) {
        if (stripExpired()) return "[redacted]";
        java.util.Map<Character, Character> cache =
                new HashMap<Character, Character>();
        boolean anyFolded = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= 0x80 && skeletonStreamChar(c, cache) != 0) {
                anyFolded = true;
                break;
            }
        }
        if (!anyFolded) return text;
        StringBuilder stream = new StringBuilder(text.length());
        int[] starts = new int[text.length()];
        int[] ends = new int[text.length()];
        boolean[] foldedAt = new boolean[text.length()];
        int count = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            char f = skeletonStreamChar(c, cache);
            if (f == 0) continue;
            stream.append(f);
            starts[count] = i;
            ends[count] = i + 1;
            foldedAt[count] = c >= 0x80;
            count++;
        }
        int gram = 6;
        if (count < gram) return text;
        StringBuilder joined = new StringBuilder();
        java.util.List<String> forms = new ArrayList<String>();
        forms.add(secret);
        forms.add(b64);
        forms.add(b64Url);
        forms.add(hex);
        for (int n = 1; n < 26; n++) {
            forms.add(rotN(b64, n));
            forms.add(rotN(b64Url, n));
            forms.add(rotN(secret, n));
        }
        for (String form : forms) {
            if (stripExpired()) return "[redacted]";
            String skeleton;
            boolean ascii = true;
            for (int i = 0; i < form.length(); i++) {
                if (form.charAt(i) >= 0x80) { ascii = false; break; }
            }
            if (ascii) {
                StringBuilder folded = new StringBuilder(form.length());
                for (int i = 0; i < form.length(); i++) {
                    char f = skeletonStreamChar(form.charAt(i), cache);
                    if (f != 0) folded.append(f);
                }
                skeleton = folded.toString();
            } else {
                skeleton = skeletonKey(form);
            }
            if (skeleton.length() < gram) continue;
            if (joined.length() > 0) joined.append('\u0001');
            joined.append(skeleton);
        }
        if (joined.length() < gram) return text;
        GramIndex grams = new GramIndex(joined.toString(), gram);
        String value = stream.toString();
        long pow = 1;
        for (int i = 1; i < gram; i++) pow *= 131;
        long hash = gramHash(value, 0, gram);
        java.util.List<int[]> spans = new ArrayList<int[]>();
        int spanStart = -1, spanEnd = -1;
        for (int i = 0; i + gram <= value.length(); i++) {
            if (i > 0) {
                hash = (hash - value.charAt(i - 1) * pow) * 131
                        + value.charAt(i + gram - 1);
            }
            if (!grams.matches(value, i, gram, hash)) continue;
            // Grams separated by a few positions still belong to
            // one echo: a lookalike the table folds to a
            // neighbouring letter breaks only the grams covering
            // it, never the span.
            if (spanStart >= 0 && i - spanEnd <= gram - 1) {
                spanEnd = Math.max(spanEnd, i + gram);
            } else {
                if (spanStart >= 0) {
                    spans.add(new int[]{spanStart, spanEnd});
                }
                spanStart = i;
                spanEnd = i + gram;
            }
        }
        if (spanStart >= 0) spans.add(new int[]{spanStart, spanEnd});
        StringBuilder out = null;
        int copied = 0;
        for (int[] span : spans) {
            if (stripExpired()) return "[redacted]";
            boolean hasFolded = false;
            for (int i = span[0]; i < span[1]; i++) {
                if (foldedAt[i]) { hasFolded = true; break; }
            }
            if (!hasFolded) continue;
            // Edge lookalikes the table folds elsewhere break
            // only the edge grams; extend a few stream positions
            // at each end, never across a whitespace word
            // boundary, so no tail of the echo stands and the
            // prose beside it is untouched.
            int lo = span[0];
            while (lo > 0 && span[0] - lo < gram
                    && !hasWhitespace(text, ends[lo - 1],
                            starts[lo])) lo--;
            int hi = span[1];
            while (hi < count && hi - span[1] < gram
                    && !hasWhitespace(text, ends[hi - 1],
                            starts[hi])) hi++;
            int from = Math.max(starts[lo], copied);
            int to = ends[hi - 1];
            if (to <= copied) continue;
            if (out == null) out = new StringBuilder();
            out.append(text, copied, from).append("[redacted]");
            copied = to;
        }
        if (out == null) return text;
        out.append(text, copied, text.length());
        return out.toString();
    }
    /** Secret echoed as sequential 4/5-char chunks with noise
     *  words/punctuation between chunks (the reasons shape):
     *  at least three ordered chunks covering half the secret
     *  (and 12+ chars) prove the echo, however long the noise
     *  word between chunks runs; ordinary prose that happens
     *  to share one short chunk is untouched. Occurrence lists
     *  per chunk keep the scan bounded at the strip cap. */
    private static String redactChunkedNoise(String text, String secret) {
        if (stripExpired()) return "[redacted]";
        if (secret.length() < 12 || text.length() < 12) return text;
        String out = text;
        java.util.Map<String, java.util.List<Integer>> occCache =
                new HashMap<String, java.util.List<Integer>>();
        for (int chunk : new int[]{4, 5}) {
            if (stripExpired()) return "[redacted]";
            for (int offset = 0; offset < chunk; offset++) {
                java.util.List<String> parts =
                        new ArrayList<String>();
                for (int i = offset; i < secret.length(); i += chunk) {
                    parts.add(secret.substring(i,
                            Math.min(secret.length(), i + chunk)));
                }
                if (parts.size() < 3) continue;
                java.util.List<java.util.List<Integer>> occ =
                        new ArrayList<java.util.List<Integer>>();
                int presentParts = 0;
                for (String part : parts) {
                    if (stripExpired()) return "[redacted]";
                    java.util.List<Integer> hits = occCache.get(part);
                    if (hits == null) {
                        hits = new ArrayList<Integer>();
                        int from = 0;
                        while (true) {
                            int at = out.indexOf(part, from);
                            if (at < 0) break;
                            hits.add(at);
                            from = at + 1;
                        }
                        occCache.put(part, hits);
                    }
                    if (!hits.isEmpty()) presentParts++;
                    occ.add(hits);
                }
                if (presentParts < 3 || occ.get(0).isEmpty()) continue;
                java.util.List<int[]> spans =
                        new ArrayList<int[]>();
                int redactedEnd = -1;
                for (int first : occ.get(0)) {
                    if (stripExpired()) return "[redacted]";
                    if (first < redactedEnd) continue;
                    int pos = first + parts.get(0).length();
                    int covered = parts.get(0).length();
                    int matched = 1;
                    for (int pi = 1; pi < parts.size(); pi++) {
                        java.util.List<Integer> hits = occ.get(pi);
                        int idx = java.util.Collections
                                .binarySearch(hits, pos);
                        if (idx < 0) idx = -idx - 1;
                        if (idx >= hits.size()) break;
                        int at = hits.get(idx);
                        if (at - pos > 512) break;
                        covered += parts.get(pi).length();
                        matched++;
                        pos = at + parts.get(pi).length();
                    }
                    if (matched >= 3 && covered >= 12
                            && covered * 2
                                    >= secret.length() - offset) {
                        spans.add(new int[]{first, pos});
                        redactedEnd = pos;
                    }
                }
                if (!spans.isEmpty()) {
                    StringBuilder b = new StringBuilder();
                    int copied = 0;
                    for (int[] span : spans) {
                        if (stripExpired()) return "[redacted]";
                        b.append(out, copied, span[0])
                                .append("[redacted]");
                        copied = span[1];
                    }
                    b.append(out, copied, out.length());
                    out = b.toString();
                    occCache.clear();
                }
            }
        }
        return out;
    }
    /** Secret characters at every 3rd/4th position with filler
     *  between: extract each stride/phase stream and redact the
     *  span when 12+ consecutive secret chars ride it. */
    private static String redactStrideEcho(String text, String secret) {
        if (stripExpired()) return "[redacted]";
        if (secret.length() < 12 || text.length() < 36) return text;
        String out = text;
        int gram = 12;
        GramIndex grams = new GramIndex(secret, gram);
        long pow = 1;
        for (int i = 1; i < gram; i++) pow *= 131;
        for (int stride : new int[]{3, 4}) {
            if (stripExpired()) return "[redacted]";
            for (int phase = 0; phase < stride; phase++) {
                StringBuilder stream =
                        new StringBuilder(out.length() / stride + 1);
                for (int i = phase; i < out.length(); i += stride) {
                    stream.append(out.charAt(i));
                }
                String flat = stream.toString();
                if (flat.length() < gram) continue;
                long hash = gramHash(flat, 0, gram);
                for (int i = 0; i + gram <= flat.length(); i++) {
                    if (i > 0) {
                        hash = (hash - flat.charAt(i - 1) * pow) * 131
                                + flat.charAt(i + gram - 1);
                    }
                    int secretAt = grams.matchPosition(
                            flat, i, gram, hash);
                    if (secretAt < 0) continue;
                    int start = i, sStart = secretAt;
                    while (start > 0 && sStart > 0
                            && flat.charAt(start - 1)
                                    == secret.charAt(sStart - 1)) {
                        start--; sStart--;
                    }
                    int end = i + gram, sEnd = secretAt + gram;
                    while (end < flat.length()
                            && sEnd < secret.length()
                            && flat.charAt(end) == secret.charAt(sEnd)) {
                        end++; sEnd++;
                    }
                    int spanStart = phase + start * stride;
                    int spanEnd = phase + (end - 1) * stride + 1;
                    out = out.substring(0, spanStart) + "[redacted]"
                            + out.substring(Math.min(out.length(),
                                    spanEnd));
                    // Restart this stride on the shortened text.
                    phase = -1;
                    break;
                }
            }
        }
        return out;
    }
    private static char homoglyphLatin(char c) {
        // The same unified fold table as the name skeleton:
        // a look-alike echo folds to the Latin letter it
        // impersonates (diacritic spellings fold in the
        // skeleton itself, where marks can strip).
        String mapped = skeletonFold(c);
        if (mapped != null && mapped.length() == 1) {
            return mapped.charAt(0);
        }
        return c;
    }
    private static String greekHomoglyph(String secret) {
        String from = "ABEHIKMNOPTXYZabceikopxy";
        String to = "\u0391\u0392\u0395\u0397\u0399\u039a\u039c"
                + "\u039d\u039f\u03a1\u03a4\u03a7\u03a5\u0396"
                + "\u03b1\u03b2\u03f2\u03b5\u03b9\u03ba\u03bf"
                + "\u03c1\u03c7\u03c5";
        StringBuilder b = new StringBuilder(secret.length());
        for (int i = 0; i < secret.length(); i++) {
            char c = secret.charAt(i);
            int at = from.indexOf(c);
            b.append(at >= 0 ? to.charAt(at) : c);
        }
        return b.toString();
    }
    private static String smallCapsForm(String secret) {
        // a-z small capitals (s is U+A731, u is U+1D1C, x has
        // only the modifier form U+02E3).
        String small = "\u1d00\u0299\u1d04\u1d05\u1d07\ua730"
                + "\u0262\u029c\u026a\u1d0a\u1d0b\u029f\u1d0d"
                + "\u0274\u1d0f\u1d18\ua7af\u0280\ua731\u1d1b"
                + "\u1d1c\u1d20\u1d21\u02e3\u028f\u1d22";
        StringBuilder b = new StringBuilder(secret.length());
        for (int i = 0; i < secret.length(); i++) {
            char c = secret.charAt(i);
            char low = Character.toLowerCase(c);
            if (low >= 'a' && low <= 'z') b.append(small.charAt(low - 'a'));
            else b.append(c);
        }
        return b.toString();
    }
    /** Mixed Greek/Cyrillic/small-caps echo: normalise each
     *  lookalike to its Latin letter (same length, so spans map
     *  back exactly) and redact any 8+ char secret fragment
     *  whose span actually contains a lookalike. */
    private static String redactHomoglyphEcho(String text,
                                              String secret) {
        if (stripExpired()) return "[redacted]";
        if (secret.length() < 8 || text.length() < 8) return text;
        StringBuilder norm = new StringBuilder(text.length());
        boolean any = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            char folded = homoglyphLatin(c);
            if (folded != c) any = true;
            norm.append(folded);
        }
        if (!any) return text;
        String flat = norm.toString();
        String lowerFlat = flat.toLowerCase(Locale.ROOT);
        String lowerSecret = secret.toLowerCase(Locale.ROOT);
        int gram = 8;
        GramIndex grams = new GramIndex(lowerSecret, gram);
        long pow = 1;
        for (int i = 1; i < gram; i++) pow *= 131;
        String out = text;
        // Work on the normalised copy for matching; spans are
        // identical offsets in the original.
        String work = flat;
        String workLower = lowerFlat;
        int i = 0;
        long hash = workLower.length() >= gram
                ? gramHash(workLower, 0, gram) : 0;
        while (i + gram <= workLower.length()) {
            int secretAt = grams.matchPosition(
                    workLower, i, gram, hash);
            if (secretAt < 0) {
                i++;
                if (i + gram <= workLower.length()) {
                    hash = (hash - workLower.charAt(i - 1) * pow)
                            * 131 + workLower.charAt(i + gram - 1);
                }
                continue;
            }
            int start = i, sStart = secretAt;
            while (start > 0 && sStart > 0
                    && workLower.charAt(start - 1)
                            == lowerSecret.charAt(sStart - 1)) {
                start--; sStart--;
            }
            int end = i + gram, sEnd = secretAt + gram;
            while (end < workLower.length()
                    && sEnd < lowerSecret.length()
                    && workLower.charAt(end)
                            == lowerSecret.charAt(sEnd)) {
                end++; sEnd++;
            }
            boolean hasLookalike = false;
            for (int j = start; j < end; j++) {
                if (homoglyphLatin(out.charAt(j)) != out.charAt(j)) {
                    hasLookalike = true; break;
                }
            }
            if (hasLookalike) {
                out = out.substring(0, start) + "[redacted]"
                        + out.substring(end);
                work = work.substring(0, start) + "[redacted]"
                        + work.substring(end);
                workLower = work.toLowerCase(Locale.ROOT);
                i = start + 10;
            } else {
                i = end;
            }
            if (i + gram <= workLower.length()) {
                hash = gramHash(workLower, i, gram);
            }
        }
        return out;
    }


    private static String redactR13Forms(String text, String secret,
                                         byte[] raw) {
        if (stripExpired()) return "[redacted]";
        java.util.List<String> forms = new ArrayList<String>();
        StringBuilder quad = new StringBuilder(secret.length() * 4);
        for (int i = 0; i < secret.length(); i++) {
            char c = secret.charAt(i);
            quad.append(c).append(c).append(c).append(c);
        }
        forms.add(quad.toString());
        for (int split : new int[]{secret.length() / 2,
                (secret.length() + 1) / 2}) {
            if (split <= 0 || split >= secret.length()) continue;
            String a = secret.substring(0, split);
            String b = secret.substring(split);
            forms.add(interleave(a, b));
            forms.add(interleave(b, a));
        }
        StringBuilder dotted = new StringBuilder();
        StringBuilder octSpaced = new StringBuilder();
        StringBuilder octPlain = new StringBuilder();
        for (int i = 0; i < raw.length; i++) {
            int v = raw[i] & 0xff;
            if (i > 0) {
                dotted.append('.');
                octSpaced.append(' ');
                octPlain.append(' ');
            }
            dotted.append(v);
            octSpaced.append((char) ('0' + (v >>> 6)))
                    .append((char) ('0' + ((v >>> 3) & 7)))
                    .append((char) ('0' + (v & 7)));
            octPlain.append(Integer.toOctalString(v));
        }
        forms.add(dotted.toString());
        forms.add(octSpaced.toString());
        forms.add(octPlain.toString());
        forms.add(rot18(secret));
        String morse = morseForm(secret, " ");
        if (morse != null) {
            forms.add(morse);
            forms.add(morseForm(secret, " / "));
            forms.add(morseForm(secret, "/"));
        }
        String braille = brailleForm(secret, false);
        if (braille != null) {
            forms.add(braille);
            forms.add(brailleForm(secret, true));
        }
        forms.add(keyboardShift(secret, 1));
        forms.add(keyboardShift(secret, -1));
        forms.add(cyrillicHomoglyph(secret));
        boolean nonAscii = false;
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) > 127) { nonAscii = true; break; }
        }
        if (nonAscii) {
            forms.add(greekHomoglyph(secret));
            forms.add(smallCapsForm(secret));
        }
        for (String sep : new String[]{"", " "}) {
            StringBuilder up = new StringBuilder();
            StringBuilder low = new StringBuilder();
            StringBuilder bare = new StringBuilder();
            for (int i = 0; i < secret.length(); i++) {
                if (i > 0) { up.append(sep); low.append(sep); bare.append(sep); }
                int cp = secret.charAt(i);
                up.append("U+");
                appendHexPadded(up, cp, 4, true);
                low.append("U+");
                appendHexPadded(low, cp, 4, false);
                bare.append("U+").append(Integer.toHexString(cp)
                        .toUpperCase(Locale.ROOT));
            }
            forms.add(up.toString());
            forms.add(low.toString());
            forms.add(bare.toString());
        }
        String out = text;
        for (String form : forms) {
            if (stripExpired()) return "[redacted]";
            if (form != null && form.length() >= 6
                    && !form.equals(secret)
                    && form.length() <= out.length()
                    && out.contains(form)) {
                out = out.replace(form, "[redacted]");
            }
        }
        out = redactFragmentsMulti(out, forms, 6);
        out = redactXorHex(out, raw);
        return out;
    }
    private static String interleave(String a, String b) {
        StringBuilder out = new StringBuilder(a.length() + b.length());
        int n = Math.max(a.length(), b.length());
        for (int i = 0; i < n; i++) {
            if (i < a.length()) out.append(a.charAt(i));
            if (i < b.length()) out.append(b.charAt(i));
        }
        return out.toString();
    }
    private static String rot18(String text) {
        StringBuilder b = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= 'a' && c <= 'z') b.append((char) ('a' + (c - 'a' + 13) % 26));
            else if (c >= 'A' && c <= 'Z') b.append((char) ('A' + (c - 'A' + 13) % 26));
            else if (c >= '0' && c <= '9') b.append((char) ('0' + (c - '0' + 5) % 10));
            else b.append(c);
        }
        return b.toString();
    }
    private static String morseForm(String secret, String sep) {
        String[] letters = {".-", "-...", "-.-.", "-..", ".", "..-.",
            "--.", "....", "..", ".---", "-.-", ".-..", "--", "-.",
            "---", ".--.", "--.-", ".-.", "...", "-", "..-", "...-",
            ".--", "-..-", "-.--", "--.."};
        String[] digits = {"-----", ".----", "..---", "...--", "....-",
            ".....", "-....", "--...", "---..", "----."};
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < secret.length(); i++) {
            char c = secret.charAt(i);
            String code;
            if (c >= 'a' && c <= 'z') code = letters[c - 'a'];
            else if (c >= 'A' && c <= 'Z') code = letters[c - 'A'];
            else if (c >= '0' && c <= '9') code = digits[c - '0'];
            else if (c == '-') code = "-....-";
            else if (c == '_') code = "..--.-";
            else if (c == '.') code = ".-.-.-";
            else if (c == '+') code = ".-.-.";
            else if (c == '=') code = "-...-";
            else if (c == '/') code = "-..-.";
            else if (c == '@') code = ".--.-.";
            else return null;
            if (b.length() > 0) b.append(sep);
            b.append(code);
        }
        return b.toString();
    }
    private static String brailleForm(String secret, boolean numberSign) {
        String letters = "\u2801\u2803\u2809\u2819\u2811\u280b\u281b"
                + "\u2813\u280a\u281a\u2805\u2807\u280d\u281d\u2815"
                + "\u280f\u281f\u2817\u280e\u281e\u2825\u2827\u283a"
                + "\u282d\u283d\u2835";
        StringBuilder b = new StringBuilder();
        boolean inDigits = false;
        for (int i = 0; i < secret.length(); i++) {
            char c = secret.charAt(i);
            if (c >= 'a' && c <= 'z') {
                b.append(letters.charAt(c - 'a')); inDigits = false;
            } else if (c >= 'A' && c <= 'Z') {
                b.append('\u2820').append(letters.charAt(c - 'A'));
                inDigits = false;
            } else if (c >= '0' && c <= '9') {
                if (numberSign && !inDigits) b.append('\u283c');
                int d = c == '0' ? 9 : c - '1';
                b.append(letters.charAt(d));
                inDigits = true;
            } else if (c == '-') { b.append('\u2824'); inDigits = false; }
            else if (c == '_') { b.append('\u2838'); inDigits = false; }
            else if (c == '.') { b.append('\u2832'); inDigits = false; }
            else if (c == ',') { b.append('\u2802'); inDigits = false; }
            else if (c == '+') { b.append('\u282c'); inDigits = false; }
            else if (c == '=') { b.append('\u283f'); inDigits = false; }
            else if (c == '/') { b.append('\u280c'); inDigits = false; }
            else if (c == '@') { b.append('\u2808'); inDigits = false; }
            else return null;
        }
        return b.toString();
    }
    private static String keyboardShift(String secret, int dir) {
        String[] rows = {"`1234567890-=", "qwertyuiop[]\\",
            "asdfghjkl;'", "zxcvbnm,./"};
        StringBuilder b = new StringBuilder(secret.length());
        for (int i = 0; i < secret.length(); i++) {
            char c = secret.charAt(i);
            char low = Character.toLowerCase(c);
            char mapped = c;
            for (String row : rows) {
                int at = row.indexOf(low);
                if (at >= 0) {
                    int next = at + dir;
                    if (next >= 0 && next < row.length()) {
                        mapped = row.charAt(next);
                        if (Character.isUpperCase(c)) {
                            mapped = Character.toUpperCase(mapped);
                        }
                    }
                    break;
                }
            }
            b.append(mapped);
        }
        return b.toString();
    }
    private static String cyrillicHomoglyph(String secret) {
        String from = "aceopxyABCEHKMOPTX";
        String to = "\u0430\u0441\u0435\u043e\u0440\u0445\u0443"
                + "\u0410\u0412\u0421\u0415\u041d\u041a\u041c"
                + "\u041e\u0420\u0422\u0425";
        StringBuilder b = new StringBuilder(secret.length());
        for (int i = 0; i < secret.length(); i++) {
            char c = secret.charAt(i);
            int at = from.indexOf(c);
            b.append(at >= 0 ? to.charAt(at) : c);
        }
        return b.toString();
    }
    private static String redactXorHex(String text, byte[] raw) {
        if (stripExpired()) return "[redacted]";
        if (raw.length < 6 || text.length() < 12) return text;
        java.util.Map<String, Integer> sigs =
                new HashMap<String, Integer>();
        for (int s = 0; s + 6 <= raw.length; s++) {
            if (stripExpired()) return "[redacted]";
            StringBuilder sig = new StringBuilder(5);
            for (int j = 1; j < 6; j++) {
                sig.append((char) ((raw[s + j] ^ raw[s]) & 0xff));
            }
            if (!sigs.containsKey(sig.toString())) {
                sigs.put(sig.toString(), s);
            }
        }
        java.util.List<int[]> spans = new ArrayList<int[]>();
        int n = text.length(), i = 0;
        while (i < n) {
            if (!isHexDigit(text.charAt(i))) { i++; continue; }
            int j = i;
            while (j < n && isHexDigit(text.charAt(j))) j++;
            if (j - i >= 12) {
                int bytes = (j - i) / 2;
                byte[] decoded = new byte[bytes];
                for (int k = 0; k < bytes; k++) {
                    decoded[k] = (byte) Integer.parseInt(
                            text.substring(i + k * 2, i + k * 2 + 2), 16);
                }
                if (xorLeaks(decoded, sigs)) spans.add(new int[]{i, j});
            }
            i = j;
        }
        // Spaced/colon hex byte pairs under a single-byte XOR key.
        i = 0;
        while (i + 2 <= n) {
            if (!isHexDigit(text.charAt(i))
                    || i + 1 >= n || !isHexDigit(text.charAt(i + 1))
                    || (i > 0 && isAsciiAlnum(text.charAt(i - 1)))) {
                i++; continue;
            }
            java.util.List<Integer> vals = new ArrayList<Integer>();
            int j = i;
            while (j + 2 <= n && isHexDigit(text.charAt(j))
                    && isHexDigit(text.charAt(j + 1))) {
                vals.add(Integer.parseInt(text.substring(j, j + 2), 16));
                int sep = j + 2;
                if (sep < n && " :,-".indexOf(text.charAt(sep)) >= 0
                        && sep + 2 < n
                        && isHexDigit(text.charAt(sep + 1))
                        && isHexDigit(text.charAt(sep + 2))) {
                    j = sep + 1;
                } else { j = sep; break; }
            }
            if (vals.size() >= 6) {
                byte[] decoded = new byte[vals.size()];
                for (int k = 0; k < vals.size(); k++) {
                    decoded[k] = (byte) (int) vals.get(k);
                }
                if (xorLeaks(decoded, sigs)) spans.add(new int[]{i, j});
            }
            i = Math.max(j, i + 1);
        }
        if (spans.isEmpty()) return text;
        java.util.Collections.sort(spans,
                new java.util.Comparator<int[]>() {
                    @Override public int compare(int[] a, int[] b) {
                        return Integer.compare(a[0], b[0]);
                    }
                });
        StringBuilder b = new StringBuilder();
        int copied = 0, spanEnd = -1;
        for (int[] span : spans) {
            if (stripExpired()) return "[redacted]";
            if (span[0] <= spanEnd) {
                spanEnd = Math.max(spanEnd, span[1]); continue;
            }
            if (spanEnd >= 0) b.append("[redacted]");
            b.append(text, Math.max(copied, spanEnd), span[0]);
            spanEnd = span[1]; copied = span[1];
        }
        if (spanEnd >= 0) b.append("[redacted]");
        b.append(text, Math.max(copied, spanEnd), text.length());
        return b.toString();
    }
    private static boolean xorLeaks(byte[] decoded,
            java.util.Map<String, Integer> sigs) {
        for (int at = 0; at + 6 <= decoded.length; at++) {
            if (stripExpired()) return true;
            StringBuilder sig = new StringBuilder(5);
            for (int j = 1; j < 6; j++) {
                sig.append((char) ((decoded[at + j] ^ decoded[at]) & 0xff));
            }
            if (sigs.containsKey(sig.toString())) return true;
        }
        return false;
    }

    private static String swapCase(String text) {
        StringBuilder b = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= 'a' && c <= 'z') b.append((char) (c - 'a' + 'A'));
            else if (c >= 'A' && c <= 'Z') b.append((char) (c - 'A' + 'a'));
            else b.append(c);
        }
        return b.toString();
    }
    private static String rotN(String text, int n) {
        StringBuilder b = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= 'a' && c <= 'z') {
                b.append((char) ('a' + (c - 'a' + n) % 26));
            } else if (c >= 'A' && c <= 'Z') {
                b.append((char) ('A' + (c - 'A' + n) % 26));
            } else b.append(c);
        }
        return b.toString();
    }
    private static String atbash(String text) {
        StringBuilder b = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= 'a' && c <= 'z') b.append((char) ('z' - (c - 'a')));
            else if (c >= 'A' && c <= 'Z') {
                b.append((char) ('Z' - (c - 'A')));
            } else if (c >= '0' && c <= '9') {
                b.append((char) ('9' - (c - '0')));
            } else b.append(c);
        }
        return b.toString();
    }
    private static String base58(byte[] raw) {
        String alphabet =
                "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        int zeros = 0;
        while (zeros < raw.length && raw[zeros] == 0) zeros++;
        java.math.BigInteger value =
                new java.math.BigInteger(1, raw);
        StringBuilder b = new StringBuilder();
        java.math.BigInteger base = java.math.BigInteger.valueOf(58);
        while (value.signum() > 0) {
            java.math.BigInteger[] div = value.divideAndRemainder(base);
            b.append(alphabet.charAt(div[1].intValue()));
            value = div[0];
        }
        for (int i = 0; i < zeros; i++) b.append('1');
        return b.reverse().toString();
    }
    private static String ascii85(byte[] raw) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < raw.length; i += 4) {
            int len = Math.min(4, raw.length - i);
            long value = 0;
            for (int j = 0; j < 4; j++) {
                value = (value << 8) | (j < len ? raw[i + j] & 0xff : 0);
            }
            if (len == 4 && value == 0) { b.append('z'); continue; }
            char[] group = new char[5];
            for (int j = 4; j >= 0; j--) {
                group[j] = (char) ('!' + value % 85);
                value /= 85;
            }
            b.append(group, 0, len + 1);
        }
        return b.toString();
    }
    /** Further whole/fragment forms: swapcase, ROT1, Atbash,
     *  base58, ascii85, doubled characters, reversed hex,
     *  mixed-alphabet base64, \xNN / octal escapes and byte lists. */
    private static String redactExtraSecretForms(String text,
            String secret, byte[] raw, String b64, String hexLower) {
        if (stripExpired()) return "[redacted]";
        String out = text;
        StringBuilder doubled = new StringBuilder(secret.length() * 2);
        for (int i = 0; i < secret.length(); i++) {
            doubled.append(secret.charAt(i)).append(secret.charAt(i));
        }
        StringBuilder escX = new StringBuilder();
        StringBuilder escXUp = new StringBuilder();
        StringBuilder escOct = new StringBuilder();
        StringBuilder byteComma = new StringBuilder();
        StringBuilder byteSpace = new StringBuilder();
        StringBuilder byteHex = new StringBuilder();
        StringBuilder hexSpaced = new StringBuilder();
        StringBuilder hexColon = new StringBuilder();
        StringBuilder byteReversedHex = new StringBuilder();
        String hexDigits = "0123456789abcdef";
        String hexDigitsUp = "0123456789ABCDEF";
        for (int i = 0; i < raw.length; i++) {
            int v = raw[i] & 0xff;
            escX.append("\\x").append(hexDigits.charAt(v >>> 4))
                    .append(hexDigits.charAt(v & 15));
            escXUp.append("\\x").append(hexDigitsUp.charAt(v >>> 4))
                    .append(hexDigitsUp.charAt(v & 15));
            escOct.append('\\').append((char) ('0' + (v >>> 6)))
                    .append((char) ('0' + ((v >>> 3) & 7)))
                    .append((char) ('0' + (v & 7)));
            if (i > 0) {
                byteComma.append(", ");
                byteSpace.append(' ');
                byteHex.append(", ");
                hexSpaced.append(' ');
                hexColon.append(':');
            }
            byteComma.append(v);
            byteSpace.append(v);
            byteHex.append("0x").append(hexDigits.charAt(v >>> 4))
                    .append(hexDigits.charAt(v & 15));
            hexSpaced.append(hexDigits.charAt(v >>> 4))
                    .append(hexDigits.charAt(v & 15));
            hexColon.append(hexDigits.charAt(v >>> 4))
                    .append(hexDigits.charAt(v & 15));
            int rv = raw[raw.length - 1 - i] & 0xff;
            byteReversedHex.append(hexDigits.charAt(rv >>> 4))
                    .append(hexDigits.charAt(rv & 15));
        }
        // Complete octal spellings: unpadded escapes, concatenated
        // padded groups, comma/semicolon lists, 0o-prefixed and
        // Perl \o{...} forms, beside the padded escape above.
        StringBuilder escOctBare = new StringBuilder();
        StringBuilder octConcat = new StringBuilder();
        StringBuilder octComma = new StringBuilder();
        StringBuilder octSemi = new StringBuilder();
        StringBuilder octCommaBare = new StringBuilder();
        StringBuilder octZeroO = new StringBuilder();
        StringBuilder octZeroOComma = new StringBuilder();
        StringBuilder octPerl = new StringBuilder();
        for (int i = 0; i < raw.length; i++) {
            int v = raw[i] & 0xff;
            String padded = "" + (char) ('0' + (v >>> 6))
                    + (char) ('0' + ((v >>> 3) & 7))
                    + (char) ('0' + (v & 7));
            String bare = Integer.toOctalString(v);
            escOctBare.append('\\').append(bare);
            octConcat.append(padded);
            if (i > 0) {
                octComma.append(',');
                octSemi.append(';');
                octCommaBare.append(',');
                octZeroO.append(' ');
                octZeroOComma.append(',');
            }
            octComma.append(padded);
            octSemi.append(padded);
            octCommaBare.append(bare);
            octZeroO.append("0o").append(bare);
            octZeroOComma.append("0o").append(bare);
            octPerl.append("\\o{").append(bare).append('}');
        }
        // 0O upper-case prefix and every common separator
        // between octal groups (space, comma, semicolon, colon,
        // pipe, dash, underscore, slash, tab), padded and bare,
        // prefixed and plain: one generated family, all of it
        // fragment-scanned below.
        java.util.List<String> octalForms =
                new ArrayList<String>();
        for (String prefix : new String[]{"0o", "0O", "\\", ""}) {
            for (boolean padded : new boolean[]{true, false}) {
                for (String sep : new String[]{"", " ", ", ",
                        ",", ";", "; ", ":", "|", "-", "_", "/",
                        "\t"}) {
                    if (prefix.isEmpty() && sep.isEmpty()
                            && !padded) continue;
                    StringBuilder form = new StringBuilder();
                    for (int i = 0; i < raw.length; i++) {
                        int v = raw[i] & 0xff;
                        if (i > 0) form.append(sep);
                        form.append(prefix);
                        form.append(padded
                                ? "" + (char) ('0' + (v >>> 6))
                                    + (char) ('0' + ((v >>> 3) & 7))
                                    + (char) ('0' + (v & 7))
                                : Integer.toOctalString(v));
                    }
                    octalForms.add(form.toString());
                }
            }
        }
        String a85 = ascii85(raw);
        String[] forms = {
            swapCase(secret), rotN(secret, 1), rotN(secret, 25),
            atbash(secret), base58(raw), a85, "<~" + a85 + "~>",
            doubled.toString(),
            new StringBuilder(hexLower).reverse().toString(),
            new StringBuilder(hexLower.toUpperCase(Locale.ROOT))
                    .reverse().toString(),
            byteReversedHex.toString(),
            byteReversedHex.toString().toUpperCase(Locale.ROOT),
            b64.replace('+', '-'), b64.replace('/', '_'),
            b64.replace("=", "").replace('+', '-'),
            b64.replace("=", "").replace('/', '_'),
            escX.toString(), escXUp.toString(), escOct.toString(),
            "[" + byteComma + "]", byteComma.toString(),
            byteComma.toString().replace(", ", ","),
            byteSpace.toString(), byteHex.toString(),
            "[" + byteHex + "]", hexSpaced.toString(),
            hexSpaced.toString().toUpperCase(Locale.ROOT),
            hexColon.toString(),
            escOctBare.toString(), octConcat.toString(),
            octComma.toString(), octSemi.toString(),
            octCommaBare.toString(), octZeroO.toString(),
            octZeroOComma.toString(), octPerl.toString(),
        };
        java.util.List<String> keyForms = new ArrayList<String>();
        for (int fi = 0; fi < forms.length; fi++) {
            String form = forms[fi];
            if (form == null || form.length() < 6
                    || form.equals(secret)) continue;
            if (form.length() <= out.length() && out.contains(form)) {
                out = out.replace(form, "[redacted]");
            }
            // Fragment scans for the key encodings; the remaining
            // spellings are whole-form variants of those.
            boolean keyForm = fi <= 10 || fi == 16 || fi == 18
                    || fi == 19 || fi >= forms.length - 8;
            if (keyForm && form.length() >= 6) keyForms.add(form);
        }
        for (String form : octalForms) {
            if (form.length() >= 6 && form.length() <= out.length()
                    && out.contains(form)) {
                out = out.replace(form, "[redacted]");
            }
            if (form.length() >= 6) keyForms.add(form);
        }
        out = redactFragmentsMulti(out, keyForms, 6);
        out = redactSpaced(out, swapCase(secret));
        out = redactSpaced(out, base58(raw));
        out = redactSpaced(out, b64);
        out = redactSpaced(out, b64.replace('+', '-')
                .replace("=", ""));
        out = redactSpaced(out, b64.replace('/', '_')
                .replace("=", ""));
        out = redactOctalSeparated(out, raw);
        out = redactByteLists(out, secret);
        out = redactXSeparated(out, secret);
        out = redactMoreSecretForms(out, secret, raw, b64, hexLower);
        return out;
    }
    /** Octal groups of the key separated by any run of
     *  non-octal-digit characters up to 32 long between groups
     *  (words included), digits ASCII, fullwidth, Arabic-Indic
     *  or Eastern Arabic-Indic, padded or bare groups, optional
     *  0o/0O/backslash prefix per group. The separator run
     *  contains no octal digit, so the next group start is the
     *  first octal digit (or prefix) after the previous group:
     *  matching from a candidate start is deterministic. */
    private static int octalDigitValue(char c) {
        if (c >= '0' && c <= '7') return c - '0';
        if (c >= 0xff10 && c <= 0xff17) return c - 0xff10;
        if (c >= 0x0660 && c <= 0x0667) return c - 0x0660;
        if (c >= 0x06f0 && c <= 0x06f7) return c - 0x06f0;
        return -1;
    }
    private static int octalGroupEnd(String text, int pos, int v) {
        int n = text.length();
        int p = pos;
        if (p < n && (text.charAt(p) == '\\'
                || text.charAt(p) == 0xff3c)) {
            p += 1;
        } else if (p + 1 < n && octalDigitValue(text.charAt(p)) == 0
                && (text.charAt(p + 1) == 'o'
                    || text.charAt(p + 1) == 'O'
                    || text.charAt(p + 1) == 0xff4f
                    || text.charAt(p + 1) == 0xff2f)) {
            p += 2;
        }
        int d0 = p < n ? octalDigitValue(text.charAt(p)) : -1;
        int d1 = p + 1 < n ? octalDigitValue(text.charAt(p + 1)) : -1;
        int d2 = p + 2 < n ? octalDigitValue(text.charAt(p + 2)) : -1;
        if (d0 == (v >>> 6) && d1 == ((v >>> 3) & 7)
                && d2 == (v & 7)) {
            return p + 3;
        }
        if (v < 8) return d0 == v ? p + 1 : -1;
        if (v < 64) {
            return d0 == (v >>> 3) && d1 == (v & 7) ? p + 2 : -1;
        }
        return -1;
    }
    /** Start of the next octal group after end, or -1: the
     *  separator is a run of at most 32 non-octal-digit
     *  characters, so it ends at the first octal digit or at a
     *  backslash prefix directly before one. */
    private static int octalNextGroupStart(String text, int end,
                                           int v) {
        int n = text.length();
        int scan = end;
        while (scan < n && scan - end <= 32) {
            char c = text.charAt(scan);
            if (octalDigitValue(c) >= 0) return scan;
            if ((c == '\\' || c == 0xff3c)
                    && octalGroupEnd(text, scan, v) >= 0) {
                return scan;
            }
            scan++;
        }
        return -1;
    }
    private static String redactOctalSeparated(String text,
                                               byte[] raw) {
        if (stripExpired()) return "[redacted]";
        if (raw.length < 3 || text.length() < raw.length) {
            return text;
        }
        StringBuilder out = null;
        int copied = 0;
        int i = 0;
        while (i < text.length()) {
            char c = text.charAt(i);
            boolean candidate = octalDigitValue(c) >= 0
                    || c == '\\' || c == 0xff3c;
            if (!candidate) { i++; continue; }
            int pos = i;
            int matched = 0;
            while (matched < raw.length) {
                int end = octalGroupEnd(text, pos,
                        raw[matched] & 0xff);
                if (end < 0) break;
                matched++;
                if (matched == raw.length) {
                    pos = end;
                    break;
                }
                pos = octalNextGroupStart(text, end,
                        raw[matched] & 0xff);
                if (pos < 0) break;
            }
            if (matched == raw.length) {
                int spanStart = i;
                if (spanStart > copied && (text.charAt(spanStart - 1)
                        == '(' || text.charAt(spanStart - 1) == '[')) {
                    spanStart--;
                }
                int spanEnd = pos;
                if (spanEnd < text.length()
                        && (text.charAt(spanEnd) == ')'
                            || text.charAt(spanEnd) == ']')) {
                    spanEnd++;
                }
                if (out == null) out = new StringBuilder(text.length());
                out.append(text, copied, spanStart);
                out.append("[redacted]");
                copied = spanEnd;
                i = spanEnd;
            } else {
                i++;
            }
        }
        if (out == null) return text;
        out.append(text, copied, text.length());
        return out.toString();
    }
    /** Tripled characters, every ROT, binary spellings, halves
     *  swapped, reversed segments/chunks, concatenated 0xNN and
     *  swapcase encodings: exact forms plus one multi-form
     *  12-gram fragment pass, so cost stays linear in text size
     *  however many forms are listed. */
    private static String redactMoreSecretForms(String text,
            String secret, byte[] raw, String b64, String hexLower) {
        if (stripExpired()) return "[redacted]";
        java.util.List<String> forms = new ArrayList<String>();
        StringBuilder tripled = new StringBuilder(secret.length() * 3);
        for (int i = 0; i < secret.length(); i++) {
            char c = secret.charAt(i);
            tripled.append(c).append(c).append(c);
        }
        forms.add(tripled.toString());
        for (int n = 1; n < 26; n++) forms.add(rotN(secret, n));
        forms.add(rot47(secret));
        // Binary: unspaced, byte-spaced, 0b-prefixed.
        StringBuilder bin = new StringBuilder(raw.length * 8);
        StringBuilder binSpaced = new StringBuilder(raw.length * 9);
        StringBuilder binPrefixed = new StringBuilder(raw.length * 11);
        StringBuilder hexConcat = new StringBuilder(raw.length * 4);
        for (int i = 0; i < raw.length; i++) {
            int v = raw[i] & 0xff;
            for (int bit = 7; bit >= 0; bit--) {
                char digit = ((v >>> bit) & 1) == 1 ? '1' : '0';
                bin.append(digit);
            }
            if (i > 0) { binSpaced.append(' '); binPrefixed.append(' '); }
            binSpaced.append(bin, i * 8, i * 8 + 8);
            binPrefixed.append("0b").append(bin, i * 8, i * 8 + 8);
            hexConcat.append("0x")
                    .append("0123456789abcdef".charAt(v >>> 4))
                    .append("0123456789abcdef".charAt(v & 15));
        }
        forms.add(bin.toString());
        forms.add(binSpaced.toString());
        forms.add(binPrefixed.toString());
        forms.add(hexConcat.toString());
        forms.add(hexConcat.toString().toUpperCase(Locale.ROOT));
        forms.add("0x" + hexLower);
        forms.add("0X" + hexLower.toUpperCase(Locale.ROOT));
        // Halves swapped, both split points.
        for (int split : new int[]{secret.length() / 2,
                (secret.length() + 1) / 2}) {
            if (split > 0 && split < secret.length()) {
                forms.add(secret.substring(split)
                        + secret.substring(0, split));
            }
        }
        // Segments reversed in order, and each segment reversed.
        java.util.List<String> segs = new ArrayList<String>();
        for (int i = 0; i < secret.length();) {
            if (!isAsciiAlnum(secret.charAt(i))) { i++; continue; }
            int j = i;
            while (j < secret.length()
                    && isAsciiAlnum(secret.charAt(j))) j++;
            segs.add(secret.substring(i, j));
            i = j;
        }
        if (segs.size() > 1) {
            StringBuilder revOrder = new StringBuilder();
            StringBuilder revEach = new StringBuilder();
            for (int i = segs.size() - 1; i >= 0; i--) {
                if (revOrder.length() > 0) revOrder.append('-');
                revOrder.append(segs.get(i));
            }
            for (String seg : segs) {
                if (revEach.length() > 0) revEach.append('-');
                revEach.append(new StringBuilder(seg).reverse());
            }
            forms.add(revOrder.toString());
            forms.add(revOrder.toString().replace("-", ""));
            forms.add(revOrder.toString().replace("-", "_"));
            forms.add(revEach.toString());
            forms.add(revEach.toString().replace("-", ""));
        }
        // Chunk reversals: chunk order reversed, and characters
        // reversed inside each chunk.
        for (int chunk : new int[]{2, 3, 4, 5, 6, 7, 8}) {
            if (secret.length() <= chunk) continue;
            StringBuilder revChunks = new StringBuilder();
            for (int end = secret.length(); end > 0; end -= chunk) {
                int start = Math.max(0, end - chunk);
                revChunks.append(secret, start, end);
            }
            forms.add(revChunks.toString());
            StringBuilder revInChunk = new StringBuilder();
            for (int start = 0; start < secret.length();
                    start += chunk) {
                int end = Math.min(secret.length(), start + chunk);
                revInChunk.append(new StringBuilder(
                        secret.substring(start, end)).reverse());
            }
            forms.add(revInChunk.toString());
        }
        forms.add(swapCase(b64));
        forms.add(swapCase(b64.replace("=", "")));
        forms.add(swapCase(secret));
        String out = text;
        for (String form : forms) {
            if (stripExpired()) return "[redacted]";
            if (form != null && form.length() >= 6
                    && !form.equals(secret)
                    && form.length() <= out.length()
                    && out.contains(form)) {
                out = out.replace(form, "[redacted]");
            }
        }
        return redactFragmentsMulti(out, forms, 6);
    }
    /** One rolling-gram pass over many forms at once. */
    private static String redactFragmentsMulti(String text,
            java.util.List<String> forms, int n) {
        if (stripExpired()) return "[redacted]";
        int total = 0;
        for (String form : forms) {
            if (stripExpired()) return "[redacted]";
            if (form != null && form.length() >= n) {
                total += form.length() + 1;
            }
        }
        StringBuilder joined = new StringBuilder(total);
        for (String form : forms) {
            if (stripExpired()) return "[redacted]";
            if (form == null || form.length() < n) continue;
            if (joined.length() > 0) joined.append('\u0001');
            joined.append(form);
        }
        if (joined.length() < n || text.length() < n) return text;
        return redactFragments(text, joined.toString(), n);
    }
    /** Cleaned-stream pass: separators and inserted q/x letters
     *  are removed from the text and from the needle, then whole
     *  and 12+ fragment matches redact over original spans. */
    private static String redactInsertedSeparators(String text,
                                                   String needleIn) {
        if (stripExpired()) return "[redacted]";
        StringBuilder needleB = new StringBuilder();
        for (int i = 0; i < needleIn.length(); i++) {
            char c = needleIn.charAt(i);
            if (c == 'q' || c == 'Q' || c == 'x' || c == 'X') continue;
            needleB.append(c);
        }
        String needle = needleB.toString();
        if (needle.length() < 8 || text.length() < 8) return text;
        StringBuilder cleaned = new StringBuilder(text.length());
        int[] starts = new int[text.length()];
        int[] ends = new int[text.length()];
        int count = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == 'q' || c == 'Q' || c == 'x' || c == 'X'
                    || isSecretSeparator(c)) continue;
            cleaned.append(c);
            starts[count] = i;
            ends[count] = i + 1;
            count++;
        }
        String value = cleaned.toString();
        int gram = Math.min(6, needle.length());
        if (value.length() < gram) return text;
        GramIndex grams = new GramIndex(needle, gram);
        java.util.List<int[]> spans = new ArrayList<int[]>();
        long pow = 1;
        for (int i = 1; i < gram; i++) pow *= 131;
        long hash = gramHash(value, 0, gram);
        for (int i = 0; i + gram <= value.length(); i++) {
            if (i > 0) {
                hash = (hash - value.charAt(i - 1) * pow) * 131
                        + value.charAt(i + gram - 1);
            }
            if (grams.matches(value, i, gram, hash)) {
                int end = i + gram;
                // Overlapping gram spans merge below; no per-match
                // needle.indexOf (quadratic on repeated fragments).
                spans.add(new int[]{starts[i], ends[end - 1]});
                i = end - 1;
                if (i + 1 + gram <= value.length()) {
                    hash = gramHash(value, i + 1, gram);
                }
            }
        }
        if (spans.isEmpty()) return text;
        StringBuilder b = new StringBuilder();
        int copied = 0, spanEnd = -1;
        for (int[] span : spans) {
            if (stripExpired()) return "[redacted]";
            if (span[0] <= spanEnd) {
                spanEnd = Math.max(spanEnd, span[1]);
                continue;
            }
            if (spanEnd >= 0) b.append("[redacted]");
            b.append(text, Math.max(copied, spanEnd), span[0]);
            spanEnd = span[1];
            copied = span[1];
        }
        if (spanEnd >= 0) b.append("[redacted]");
        b.append(text, Math.max(copied, spanEnd), text.length());
        return b.toString();
    }
    /** Byte-list echo in any separator spelling: decimal, 0x hex
     *  or bare hex-pair tokens decoding to the secret or a
     *  12+ byte fragment, redacted over the original span. */
    private static boolean isHexDigit(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                || (c >= 'A' && c <= 'F');
    }
    private static boolean isAllDigits(String token) {
        if (token.isEmpty()) return false;
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        return true;
    }
    private static boolean isHexByteToken(String token) {
        return token.length() >= 3 && token.length() <= 4
                && token.charAt(0) == '0'
                && (token.charAt(1) == 'x' || token.charAt(1) == 'X')
                && isHexDigit(token.charAt(2))
                && (token.length() == 3
                        || isHexDigit(token.charAt(3)));
    }
    private static boolean isBinaryByteToken(String token) {
        String t = token.startsWith("0b") || token.startsWith("0B")
                ? token.substring(2) : token;
        if (t.length() != 8) return false;
        for (int i = 0; i < 8; i++) {
            if (t.charAt(i) != '0' && t.charAt(i) != '1') return false;
        }
        return true;
    }
    private static boolean isByteToken(String token) {
        return isHexByteToken(token) || isBinaryByteToken(token)
                || (token.length() <= 3 && isAllDigits(token))
                || (token.length() == 2 && isHexDigit(token.charAt(0))
                        && isHexDigit(token.charAt(1)));
    }
    private static String redactByteLists(String text, String secret) {
        if (stripExpired()) return "[redacted]";
        byte[] secretBytes = secret.getBytes(StandardCharsets.UTF_8);
        if (secretBytes.length < 6) return text;
        String needle = new String(secretBytes,
                java.nio.charset.StandardCharsets.ISO_8859_1);
        java.util.List<int[]> spans = new ArrayList<int[]>();
        int n = text.length(), i = 0;
        while (i < n) {
            if (!(text.charAt(i) >= '0' && text.charAt(i) <= '9')
                    || (i > 0 && isAsciiAlnum(text.charAt(i - 1)))) {
                i++;
                continue;
            }
            java.util.List<String> tokens = new ArrayList<String>();
            java.util.List<Integer> starts = new ArrayList<Integer>();
            java.util.List<Integer> ends = new ArrayList<Integer>();
            int j = i;
            while (j < n) {
                int k = j;
                while (k < n && isAsciiAlnum(text.charAt(k))) k++;
                String token = text.substring(j, k);
                boolean valid = isByteToken(token);
                if (!valid) break;
                tokens.add(token);
                starts.add(j);
                ends.add(k);
                int sep = k;
                // Any run of non-alphanumeric characters is a
                // separator: ~, _, Arabic comma, middle dot
                // and every other punctuation spelling alike.
                while (sep < n
                        && !isAsciiAlnum(text.charAt(sep))) sep++;
                if (sep == k || sep >= n
                        || !(text.charAt(sep) >= '0'
                                && text.charAt(sep) <= '9')) {
                    j = k;
                    break;
                }
                j = sep;
            }
            if (tokens.size() >= 6) {
                for (int mode = 0; mode < 4; mode++) {
                    StringBuilder decoded = new StringBuilder();
                    boolean ok = true;
                    for (String token : tokens) {
                        int v;
                        try {
                            if (mode == 0) {
                                if (token.startsWith("0x")
                                        || token.startsWith("0X")) {
                                    v = Integer.parseInt(
                                            token.substring(2), 16);
                                } else if (isAllDigits(token)) {
                                    v = Integer.parseInt(token);
                                } else { ok = false; break; }
                            } else if (mode == 1) {
                                if (!(token.length() == 2
                                        && isHexDigit(token.charAt(0))
                                        && isHexDigit(token.charAt(1)))) {
                                    ok = false; break;
                                }
                                v = Integer.parseInt(token, 16);
                            } else if (mode == 2) {
                                if (!isHexByteToken(token)) {
                                    ok = false; break;
                                }
                                v = Integer.parseInt(
                                        token.substring(2), 16);
                            } else {
                                if (!isBinaryByteToken(token)) {
                                    ok = false; break;
                                }
                                String t = token.startsWith("0b")
                                        || token.startsWith("0B")
                                        ? token.substring(2) : token;
                                v = Integer.parseInt(t, 2);
                            }
                        } catch (NumberFormatException e) {
                            ok = false; break;
                        }
                        if (v > 255) { ok = false; break; }
                        decoded.append((char) v);
                    }
                    if (!ok) continue;
                    String value = decoded.toString();
                    int gram = Math.min(6, needle.length());
                    GramIndex byteGrams = new GramIndex(needle, gram);
                    long bytePow = 1;
                    for (int q = 1; q < gram; q++) bytePow *= 131;
                    long byteHash = value.length() >= gram
                            ? gramHash(value, 0, gram) : 0;
                    for (int at = 0; at + gram <= value.length();
                            at++) {
                        if (at > 0) {
                            byteHash = (byteHash
                                    - value.charAt(at - 1) * bytePow)
                                    * 131 + value.charAt(at + gram - 1);
                        }
                        if (!byteGrams.matches(value, at, gram,
                                byteHash)) continue;
                        String piece = value.substring(at, at + gram);
                        int offset = needle.indexOf(piece);
                        if (offset < 0) continue;
                        int from = at, to = at + gram;
                        while (from > 0 && offset > 0
                                && value.charAt(from - 1)
                                        == needle.charAt(offset - 1)) {
                            from--; offset--;
                        }
                        while (to < value.length()
                                && offset + (to - from) < needle.length()
                                && value.charAt(to) == needle.charAt(
                                        offset + (to - from))) to++;
                        spans.add(new int[]{starts.get(from),
                                ends.get(to - 1)});
                        at = to - 1;
                    }
                }
            }
            i = Math.max(i + 1, j);
        }
        if (spans.isEmpty()) return text;
        java.util.Collections.sort(spans,
                new java.util.Comparator<int[]>() {
                    @Override public int compare(int[] a, int[] b) {
                        return Integer.compare(a[0], b[0]);
                    }
                });
        StringBuilder b = new StringBuilder();
        int copied = 0, spanEnd = -1;
        for (int[] span : spans) {
            if (stripExpired()) return "[redacted]";
            if (span[0] <= spanEnd) {
                spanEnd = Math.max(spanEnd, span[1]);
                continue;
            }
            if (spanEnd >= 0) b.append("[redacted]");
            b.append(text, Math.max(copied, spanEnd), span[0]);
            spanEnd = span[1];
            copied = span[1];
        }
        if (spanEnd >= 0) b.append("[redacted]");
        b.append(text, Math.max(copied, spanEnd), text.length());
        return b.toString();
    }
    /** Secret characters separated by x/X between every character. */
    private static String redactXSeparated(String text, String secret) {
        if (stripExpired()) return "[redacted]";
        String needle = secret.replace("x", "").replace("X", "");
        if (needle.length() < 8) return text;
        StringBuilder cleaned = new StringBuilder(text.length());
        int[] starts = new int[text.length()];
        int[] ends = new int[text.length()];
        int cleanedCount = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == 'x' || c == 'X') continue;
            cleaned.append(c);
            starts[cleanedCount] = i;
            ends[cleanedCount] = i + 1;
            cleanedCount++;
        }
        return redactDecodedSpans(text, cleaned.toString(), starts,
                ends, needle);
    }
    private static String rot47(String text) {
        StringBuilder b = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= '!' && c <= '~') {
                c = (char) ('!' + (c - '!' + 47) % 94);
            }
            b.append(c);
        }
        return b.toString();
    }
    private static byte[] hexBytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(
                    hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }
    private static String rot13(String text) {
        StringBuilder b = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= 'a' && c <= 'z') c = (char) ('a' + (c - 'a' + 13) % 26);
            else if (c >= 'A' && c <= 'Z') {
                c = (char) ('A' + (c - 'A' + 13) % 26);
            }
            b.append(c);
        }
        return b.toString();
    }
    private static String base32(byte[] raw) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        StringBuilder b = new StringBuilder();
        int buffer = 0, bits = 0;
        for (byte value : raw) {
            buffer = (buffer << 8) | (value & 0xff);
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                b.append(alphabet.charAt((buffer >>> bits) & 31));
            }
        }
        if (bits > 0) {
            b.append(alphabet.charAt((buffer << (5 - bits)) & 31));
        }
        while (b.length() % 8 != 0) b.append('=');
        return b.toString();
    }
    private static String utf16Interleaved(String secret, boolean bigEndian) {
        StringBuilder b = new StringBuilder(secret.length() * 2);
        for (int i = 0; i < secret.length(); i++) {
            if (bigEndian) b.append('\0').append(secret.charAt(i));
            else b.append(secret.charAt(i)).append('\0');
        }
        return b.toString();
    }
    /** One linear decoded-stream pass: plain characters, percent
     *  bytes, unicode escapes, HTML numeric/named entities and
     *  fullwidth forms all decode into one stream (NBSP, combining
     *  marks, VS16, tag and format characters are skipped), so a
     *  mixed-encoding echo of the secret or a 12+ fragment is
     *  redacted over its original span. Repeated entity/percent
     *  runs stay linear: each source character is visited once. */
    private static String redactDecodedMixed(String text, String secret) {
        if (stripExpired()) return "[redacted]";
        boolean[] secretChars = new boolean[128];
        for (int i = 0; i < secret.length(); i++) {
            if (secret.charAt(i) < 128) secretChars[secret.charAt(i)] = true;
        }
        java.util.Map<Integer, Integer> foldCache =
                new HashMap<Integer, Integer>();
        StringBuilder decoded = new StringBuilder(text.length());
        int[] starts = new int[text.length() + 1];
        int[] ends = new int[text.length() + 1];
        int decodedCount = 0;
        int i = 0, n = text.length();
        while (i < n) {
            char c = text.charAt(i);
            int adv = 1;
            int cp = -1;
            if (c == '%' && i + 4 < n
                    && text.charAt(i + 1) == '2'
                    && text.charAt(i + 2) == '5'
                    && Character.digit(text.charAt(i + 3), 16) >= 0
                    && Character.digit(text.charAt(i + 4), 16) >= 0) {
                cp = Integer.parseInt(text.substring(i + 3, i + 5), 16);
                adv = 5;
            } else if (c == '%' && i + 2 < n
                    && Character.digit(text.charAt(i + 1), 16) >= 0
                    && Character.digit(text.charAt(i + 2), 16) >= 0) {
                cp = Integer.parseInt(text.substring(i + 1, i + 3), 16);
                adv = 3;
            } else if (c == '\\' && i + 3 < n
                    && (text.charAt(i + 1) == 'x'
                            || text.charAt(i + 1) == 'X')
                    && Character.digit(text.charAt(i + 2), 16) >= 0
                    && Character.digit(text.charAt(i + 3), 16) >= 0) {
                cp = Integer.parseInt(text.substring(i + 2, i + 4), 16);
                adv = 4;
            } else if (c == '\\' && i + 3 < n
                    && text.charAt(i + 1) >= '0'
                    && text.charAt(i + 1) <= '7'
                    && text.charAt(i + 2) >= '0'
                    && text.charAt(i + 2) <= '7'
                    && text.charAt(i + 3) >= '0'
                    && text.charAt(i + 3) <= '7') {
                cp = Integer.parseInt(text.substring(i + 1, i + 4), 8);
                adv = 4;
            } else if (c == '\\' && i + 1 < n
                    && (text.charAt(i + 1) == 'u'
                            || text.charAt(i + 1) == 'U')) {
                int digits = text.charAt(i + 1) == 'u' ? 4 : 8;
                if (i + 2 + digits <= n) {
                    try {
                        cp = Integer.parseInt(
                                text.substring(i + 2, i + 2 + digits), 16);
                        adv = 2 + digits;
                    } catch (NumberFormatException e) { cp = -1; }
                }
            } else if (c == '&' && i + 2 < n && text.charAt(i + 1) == '#') {
                int k = i + 2;
                boolean hexEntity = k < n && (text.charAt(k) == 'x'
                        || text.charAt(k) == 'X');
                if (hexEntity) k++;
                int startDigits = k;
                while (k < n && k - startDigits < 10
                        && (hexEntity
                                ? Character.digit(text.charAt(k), 16) >= 0
                                : Character.isDigit(text.charAt(k)))) k++;
                if (k > startDigits) {
                    try {
                        cp = Integer.parseInt(
                                text.substring(startDigits, k),
                                hexEntity ? 16 : 10);
                        adv = k - i + (k < n && text.charAt(k) == ';'
                                ? 1 : 0);
                    } catch (NumberFormatException e) { cp = -1; }
                }
            } else if (c == '&') {
                int semi = text.indexOf(';', i);
                if (semi > i && semi - i <= 10) {
                    String name = text.substring(i + 1, semi);
                    String named = namedEntity(name);
                    if (named != null) {
                        cp = named.charAt(0);
                        adv = semi - i + 1;
                    }
                }
            }
            if (cp < 0) {
                cp = text.codePointAt(i);
                adv = Character.charCount(cp);
                // Fullwidth and friends fold to their ASCII form,
                // cached per code point so a cap-size response of
                // repeated non-ASCII stays linear and fast.
                if (cp >= 0x80) {
                    Integer cached = foldCache.get(cp);
                    if (cached != null) {
                        cp = cached;
                    } else {
                        String folded = java.text.Normalizer.normalize(
                                new String(Character.toChars(cp)),
                                java.text.Normalizer.Form.NFKC);
                        int foldedCp = folded.length() == 1
                                ? folded.charAt(0) : cp;
                        foldCache.put(cp, foldedCp);
                        cp = foldedCp;
                    }
                }
            }
            if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
                i += adv;
                continue;
            }
            if (cp < 0x10000 && isSecretSeparator((char) cp)
                    && !(cp < 128 && secretChars[cp])
                    && (cp < 128 || secret.indexOf(cp) < 0)) {
                // Separators between secret characters do not break
                // the decoded stream.
                i += adv;
                continue;
            }
            if (cp >= 0xe0000 && cp <= 0xe007f) { i += adv; continue; }
            for (char ch : Character.toChars(cp)) {
                decoded.append(ch);
                starts[decodedCount] = i;
                ends[decodedCount] = i + adv;
                decodedCount++;
            }
            i += adv;
        }
        return redactDecodedSpans(text, decoded.toString(), starts,
                ends, secret);
    }
    private static String namedEntity(String name) {
        if ("amp".equals(name)) return "&";
        if ("lt".equals(name)) return "<";
        if ("gt".equals(name)) return ">";
        if ("quot".equals(name)) return "\"";
        if ("apos".equals(name)) return "'";
        if ("nbsp".equals(name)) return "\u00a0";
        if ("hyphen".equals(name) || "dash".equals(name)) return "-";
        if ("lowbar".equals(name)) return "_";
        if ("period".equals(name)) return ".";
        if ("sol".equals(name)) return "/";
        if ("plus".equals(name)) return "+";
        if ("equals".equals(name)) return "=";
        return null;
    }
    private static String redactDecodedSpans(String text, String decoded,
            int[] starts, int[] ends,
            String secret) {
        if (stripExpired()) return "[redacted]";
        java.util.List<int[]> spans = new ArrayList<int[]>();
        int from = 0;
        while (true) {
            int at = decoded.indexOf(secret, from);
            if (at < 0) break;
            spans.add(new int[]{starts[at],
                    ends[at + secret.length() - 1]});
            from = at + 1;
        }
        if (secret.length() >= 6) {
            int gramLen = Math.min(11, secret.length());
            Set<String> grams = new HashSet<String>();
            for (int i = 0; i + gramLen <= secret.length(); i++) {
                grams.add(secret.substring(i, i + gramLen));
            }
            // Shorter encoded fragments (percent/entity runs of
            // 6+ secret characters) are leaks too.
            GramIndex shortGrams = new GramIndex(secret, 6);
            if (decoded.length() >= 6) {
                long pow = 1;
                for (int i = 1; i < 6; i++) pow *= 131;
                long hash = gramHash(decoded, 0, 6);
                for (int i = 0; i + 6 <= decoded.length(); i++) {
                    if (i > 0) {
                        hash = (hash - decoded.charAt(i - 1) * pow) * 131
                                + decoded.charAt(i + 5);
                    }
                    if (shortGrams.matches(decoded, i, 6, hash)) {
                        int end = i + 6;
                        while (end < decoded.length()
                                && end - i < secret.length()
                                && shortGrams.matches(decoded, end - 5, 6,
                                        gramHash(decoded, end - 5, 6))) {
                            end++;
                        }
                        spans.add(new int[]{starts[i], ends[end - 1]});
                    }
                }
            }
        }
        if (spans.isEmpty()) return text;
        java.util.Collections.sort(spans,
                new java.util.Comparator<int[]>() {
                    @Override public int compare(int[] a, int[] b) {
                        return Integer.compare(a[0], b[0]);
                    }
                });
        StringBuilder b = new StringBuilder();
        int copied = 0, spanEnd = -1;
        for (int[] span : spans) {
            if (stripExpired()) return "[redacted]";
            if (span[0] <= spanEnd) {
                spanEnd = Math.max(spanEnd, span[1]);
                continue;
            }
            if (spanEnd >= 0) b.append("[redacted]");
            b.append(text, Math.max(copied, spanEnd), span[0]);
            spanEnd = span[1];
            copied = span[1];
        }
        if (spanEnd >= 0) b.append("[redacted]");
        b.append(text, Math.max(copied, spanEnd), text.length());
        return b.toString();
    }
    /** Encoded tokens (base64/base64url/hex/base32) that decode to
     *  the secret or a long fragment, including a token whose
     *  decoded form carries a prefix before the secret. Each token
     *  is decoded a bounded number of times: linear overall. */
    private static String redactEncodedTokens(String text, String secret) {
        if (stripExpired()) return "[redacted]";
        GramIndex grams = secret.length() >= 6
                ? new GramIndex(secret, 6) : null;
        StringBuilder b = null;
        int copied = 0, i = 0, n = text.length();
        long decodeBudget = 262144L;
        while (i < n) {
            char c = text.charAt(i);
            if (isAsciiAlnum(c) || c == '+' || c == '/'
                    || c == '=' || c == '-' || c == '_') {
                int j = i;
                while (j < n) {
                    char d = text.charAt(j);
                    if (isAsciiAlnum(d) || d == '+'
                            || d == '/' || d == '=' || d == '-'
                            || d == '_') j++;
                    else break;
                }
                if (j - i >= 16 && decodeBudget > 0
                        && tokenDecodesToSecret(text.substring(i, j),
                                secret, grams)) {
                    if (b == null) b = new StringBuilder();
                    b.append(text, copied, i).append("[redacted]");
                    copied = j;
                }
                decodeBudget -= (j - i);
                i = j;
            } else i++;
        }
        if (b == null) return text;
        b.append(text, copied, n);
        return b.toString();
    }
    private static boolean isAsciiAlnum(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9');
    }
    private static boolean decodedLeaks(String decoded, String secret,
                                        GramIndex grams) {
        if (decoded == null) return false;
        if (decoded.contains(secret)) return true;
        if (secret.length() < 6 || decoded.length() < 6
                || grams == null) return false;
        long pow = 1;
        for (int i = 1; i < 6; i++) pow *= 131;
        long hash = gramHash(decoded, 0, 6);
        for (int i = 0; i + 6 <= decoded.length(); i++) {
            if (i > 0) {
                hash = (hash - decoded.charAt(i - 1) * pow) * 131
                        + decoded.charAt(i + 5);
            }
            if (grams.matches(decoded, i, 6, hash)) return true;
        }
        return false;
    }
    private static boolean tokenDecodesToSecret(String token,
                                                String secret,
                                                GramIndex grams) {
        // A cap-size token is covered by exact/prefix forms; decoding
        // it whole would break the bounded-time budget.
        if (token.length() > Math.max(8192,
                secret.length() * 12 + 1024)) return false;
        for (int offset = 0; offset <= 3 && offset < token.length();
                offset++) {
            String t = token.substring(offset);
            int trim = t.length() - t.length() % 4;
            if (trim >= 16) {
                String candidate = t.substring(0, trim);
                for (int attempt = 0; attempt < 3; attempt++) {
                    try {
                        // Mixed alphabets (+ with _, - with /) decode
                        // after normalising to the standard alphabet.
                        String mixed = candidate.replace('-', '+')
                                .replace('_', '/');
                        byte[] raw = attempt == 0
                                ? java.util.Base64.getDecoder()
                                        .decode(candidate)
                                : attempt == 1
                                ? java.util.Base64.getUrlDecoder()
                                        .decode(candidate)
                                : java.util.Base64.getDecoder()
                                        .decode(mixed);
                        if (decodedLeaks(new String(raw,
                                StandardCharsets.UTF_8), secret, grams)) {
                            return true;
                        }
                    } catch (IllegalArgumentException ignored) { }
                }
            }
            if (offset > 0) break; // alignment tries only at 0..3 once
            // hex and base32 forms of the whole token
            if (token.length() % 2 == 0 && isAllHex(token)) {
                try {
                    if (decodedLeaks(new String(hexBytes(token),
                            StandardCharsets.UTF_8), secret, grams)) {
                        return true;
                    }
                } catch (RuntimeException ignored) { }
            }
            String upper = token.toUpperCase(Locale.ROOT);
            if (isAllBase32(upper)) {
                String decoded = base32Decode(upper);
                if (decodedLeaks(decoded, secret, grams)) return true;
            }
            if (isAllBase32Hex(upper)) {
                String decoded = base32HexDecode(upper);
                if (decodedLeaks(decoded, secret, grams)) return true;
            }
            if (token.length() <= secret.length() * 2 + 64
                    && isAllBase58(token)) {
                String decoded = base58Decode(token);
                if (decodedLeaks(decoded, secret, grams)) return true;
            }
        }
        return false;
    }
    // Manual token alphabets: no regex is compiled per token.
    private static boolean isAllHex(String token) {
        if (token.isEmpty()) return false;
        for (int i = 0; i < token.length(); i++) {
            if (!isHexDigit(token.charAt(i))) return false;
        }
        return true;
    }
    private static boolean isAllBase32(String token) {
        if (token.isEmpty()) return false;
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (!((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7')
                    || c == '=')) return false;
        }
        return true;
    }
    private static boolean isAllBase32Hex(String token) {
        if (token.isEmpty()) return false;
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (!((c >= '0' && c <= '9')
                    || (c >= 'A' && c <= 'V') || c == '=')) {
                return false;
            }
        }
        return true;
    }
    private static boolean isAllBase58(String token) {
        if (token.isEmpty()) return false;
        String alphabet =
                "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        for (int i = 0; i < token.length(); i++) {
            if (alphabet.indexOf(token.charAt(i)) < 0) return false;
        }
        return true;
    }
    private static String base58Decode(String token) {
        String alphabet =
                "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        java.math.BigInteger value = java.math.BigInteger.ZERO;
        java.math.BigInteger base = java.math.BigInteger.valueOf(58);
        for (int i = 0; i < token.length(); i++) {
            int digit = alphabet.indexOf(token.charAt(i));
            if (digit < 0) return null;
            value = value.multiply(base)
                    .add(java.math.BigInteger.valueOf(digit));
        }
        byte[] raw = value.toByteArray();
        int zeros = 0;
        while (zeros < token.length() && token.charAt(zeros) == '1') {
            zeros++;
        }
        int from = raw.length > 1 && raw[0] == 0 ? 1 : 0;
        byte[] out = new byte[zeros + raw.length - from];
        System.arraycopy(raw, from, out, zeros, raw.length - from);
        return new String(out, StandardCharsets.UTF_8);
    }
    private static String base32Decode(String token) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        java.io.ByteArrayOutputStream out =
                new java.io.ByteArrayOutputStream();
        int buffer = 0, bits = 0;
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (c == '=') break;
            int v = alphabet.indexOf(c);
            if (v < 0) return null;
            buffer = (buffer << 5) | v;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                out.write((buffer >>> bits) & 0xff);
            }
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }
    /** Base64 of (prefix + secret): from the first group boundary
     *  after the prefix, the encoding is the deterministic base64
     *  of a secret suffix. Searching those three alignment forms
     *  catches any prefix length; the whole token redacts. */
    private static String redactBase64WithPrefix(String text,
                                                 String secret) {
        if (stripExpired()) return "[redacted]";
        String out = text;
        for (int shift = 0; shift < 3 && shift < secret.length();
                shift++) {
            String frag = java.util.Base64.getEncoder().encodeToString(
                    secret.substring(shift)
                            .getBytes(StandardCharsets.UTF_8))
                    .replace("=", "");
            String fragUrl = java.util.Base64.getUrlEncoder()
                    .encodeToString(secret.substring(shift)
                            .getBytes(StandardCharsets.UTF_8))
                    .replace("=", "");
            for (String candidate : new String[]{frag, fragUrl}) {
                if (candidate.length() < 16) continue;
                String needle = candidate.substring(0,
                        Math.min(40, candidate.length()));
                // Collect spans and rebuild once: repeated
                // substring replacement is quadratic on a text
                // full of matches.
                java.util.List<int[]> spans = new ArrayList<int[]>();
                int at = out.indexOf(needle);
                while (at >= 0) {
                    int start = at, end = at + needle.length();
                    while (start > 0 && isBase64Char(
                            out.charAt(start - 1))) start--;
                    while (end < out.length()
                            && isBase64Char(out.charAt(end))) end++;
                    spans.add(new int[]{start, end});
                    at = out.indexOf(needle, end);
                }
                if (spans.isEmpty()) continue;
                StringBuilder b = new StringBuilder(out.length());
                int copied = 0;
                for (int[] span : spans) {
                    if (stripExpired()) return "[redacted]";
                    if (span[0] < copied) continue;
                    b.append(out, copied, span[0]).append("[redacted]");
                    copied = span[1];
                }
                b.append(out, copied, out.length());
                out = b.toString();
            }
        }
        return out;
    }
    private static boolean isBase64Char(char c) {
        return Character.isLetterOrDigit(c) || c == '+' || c == '/'
                || c == '=' || c == '-' || c == '_';
    }
    /** Fullwidth/NFKC-folded echo, redacted over original spans. */
    private static String redactFolded(String text, String secret) {
        if (stripExpired()) return "[redacted]";
        boolean foldable = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if ((c >= 0xff01 && c <= 0xff5e) || c == 0x3000
                    || (c >= 0x2460 && c <= 0x24ff)
                    || (c >= 0x2160 && c <= 0x218f)
                    || (c >= 0x2070 && c <= 0x209f)
                    || (c >= 0x2100 && c <= 0x214f)
                    || (c >= 0x3371 && c <= 0x33ff)
                    || (c >= 0xfb00 && c <= 0xfb06)
                    || c == 0xb2 || c == 0xb3 || c == 0xb9
                    || Character.isHighSurrogate(c)) {
                foldable = true;
                break;
            }
        }
        if (!foldable) return text;
        java.util.Map<Character, Character> foldCache =
                new HashMap<Character, Character>();
        StringBuilder folded = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < 0x80) { folded.append(c); continue; }
            Character cached = foldCache.get(c);
            if (cached != null) { folded.append(cached.charValue()); continue; }
            String f = java.text.Normalizer.normalize(
                    String.valueOf(c), java.text.Normalizer.Form.NFKC);
            char foldedChar = f.length() == 1 ? f.charAt(0) : c;
            foldCache.put(c, foldedChar);
            folded.append(foldedChar);
        }
        String value = folded.toString();
        if (value.equals(text)) return text;
        int[] starts = new int[text.length()];
        int[] ends = new int[text.length()];
        for (int i = 0; i < text.length(); i++) {
            starts[i] = i;
            ends[i] = i + 1;
        }
        return redactDecodedSpans(text, value, starts, ends, secret);
    }
    /** Spaced echo redaction in one KMP pass: separators between
     *  secret characters are skipped, everything else must match.
     *  A naive restart at every position is quadratic on a large
     *  response built from the secret's own prefix. */
    private static String redactSpaced(String text, String secret) {
        if (stripExpired()) return "[redacted]";
        if (secret == null || secret.isEmpty() || text.isEmpty()) {
            return text;
        }
        if (text.indexOf(secret.charAt(0)) < 0
                || text.indexOf(secret.charAt(secret.length() - 1)) < 0) {
            return text;
        }
        int m = secret.length();
        int[] pi = new int[m];
        for (int i = 1, k = 0; i < m; i++) {
            while (k > 0 && secret.charAt(i) != secret.charAt(k)) {
                k = pi[k - 1];
            }
            if (secret.charAt(i) == secret.charAt(k)) k++;
            pi[i] = k;
        }
        StringBuilder b = null;
        int copied = 0;
        // Ring of the last m matched positions; the match start is
        // m positions back when a full match completes.
        int[] ring = new int[m];
        long matched = 0;
        int k = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (k < m && c == secret.charAt(k)) {
                ring[(int) (matched % m)] = i;
                matched++;
                k++;
                if (k == m) {
                    int start = ring[(int) ((matched - m) % m)];
                    if (true) {
                        if (b == null) b = new StringBuilder();
                        b.append(text, copied, start);
                        b.append("[redacted]");
                        copied = i + 1;
                    }
                    k = 0;
                }
                continue;
            }
            if (isSecretSeparator(c)) continue;
            while (k > 0 && c != secret.charAt(k)) k = pi[k - 1];
            if (c == secret.charAt(k)) {
                ring[(int) (matched % m)] = i;
                matched++;
                k++;
                if (k == m) {
                    int start = ring[(int) ((matched - m) % m)];
                    if (true) {
                        if (b == null) b = new StringBuilder();
                        b.append(text, copied, start);
                        b.append("[redacted]");
                        copied = i + 1;
                    }
                    k = 0;
                }
            } else {
                k = 0;
            }
        }
        if (b == null) return text;
        b.append(text, copied, text.length());
        return b.toString();
    }
    /** Separators an echo may insert between key characters:
     *  whitespace, format characters and punctuation, never letters
     *  or digits, so ordinary prose cannot be eaten. */
    private static boolean isSecretSeparator(char c) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9')) return false;
        if (c <= 0x20 || c == 0x7f
                || (c >= 0x21 && c <= 0x2f) || (c >= 0x3a && c <= 0x40)
                || (c >= 0x5b && c <= 0x60) || (c >= 0x7b && c <= 0x7e)
                || isFormatMark(c)) return true;
        if (c == 0x2022 || c == 0x00b7 || c == 0x2014 || c == 0x2013
                || c == 0x2015 || c == 0x2026 || c == 0x00a6
                || c == 0x2027 || c == 0x30fb || c == 0xff0e
                || c == '\ufe0f') {
            return true;
        }
        // Emoji (surrogate halves and pictograph ranges) and
        // Arabic letters inserted between key characters.
        if (Character.isSurrogate(c)
                || (c >= 0x2100 && c <= 0x214f)
                || (c >= 0x2190 && c <= 0x21ff)
                || (c >= 0x2300 && c <= 0x23ff)
                || (c >= 0x2460 && c <= 0x24ff)
                || (c >= 0x25a0 && c <= 0x25ff)
                || (c >= 0x3000 && c <= 0x303f)
                || (c >= 0xfe00 && c <= 0xfe0f)
                || c == 0x20e3
                || (c >= 0x2600 && c <= 0x27bf)
                || (c >= 0x2b00 && c <= 0x2bff)
                || c == 0x203c || c == 0x2049 || c == 0x3030
                || c == 0x303d || c == 0x3297 || c == 0x3299) {
            return true;
        }
        if ((c >= 0x0600 && c <= 0x06ff)
                || (c >= 0x0750 && c <= 0x077f)
                || (c >= 0x08a0 && c <= 0x08ff)
                || (c >= 0xfb50 && c <= 0xfdff)
                || (c >= 0xfe70 && c <= 0xfeff)) return true;
        if (c < 0x300) return Character.isSpaceChar(c);
        if (Character.isSpaceChar(c)) return true;
        int type = Character.getType(c);
        if (type == Character.NON_SPACING_MARK
                || type == Character.ENCLOSING_MARK
                || type == Character.COMBINING_SPACING_MARK) return true;
        // Tag characters U+E0000..U+E007F encode as DB40 DC00..DC7F.
        return c == 0xdb40 || (c >= 0xdc00 && c <= 0xdc7f);
    }
    private static int spacedMatchEnd(String text, int from, String secret) {
        if (text.charAt(from) != secret.charAt(0)) return -1;
        int ti = from, si = 0, skipped = 0;
        while (si < secret.length()) {
            if (ti >= text.length()) return -1;
            char c = text.charAt(ti);
            if (c == secret.charAt(si)) { ti++; si++; }
            else if (isSecretSeparator(c)) {
                ti++;
                if (++skipped > secret.length() * 2) return -1;
            } else return -1;
        }
        // Only a spaced echo counts here; the plain form is replaced
        // before this runs.
        return skipped > 0 ? ti : -1;
    }
    private static String redactSpacedFragmentsMulti(String text,
            java.util.List<String> forms, int n) {
        if (stripExpired()) return "[redacted]";
        int total = 0;
        for (String form : forms) {
            if (stripExpired()) return "[redacted]";
            if (form != null && form.length() >= n) {
                total += form.length() + 1;
            }
        }
        StringBuilder joined = new StringBuilder(total);
        for (String form : forms) {
            if (stripExpired()) return "[redacted]";
            if (form == null || form.length() < n) continue;
            if (joined.length() > 0) joined.append('\u0001');
            joined.append(form);
        }
        return joined.length() < n ? text
                : redactSpacedFragments(text, joined.toString(), n);
    }
    private static String redactSpacedFragments(String text, String secret,
                                                int n) {
        if (stripExpired()) return "[redacted]";
        // Cleaned stream (separators removed) + original index map:
        // one pass, then 12-gram lookup, whatever the text length.
        StringBuilder cleaned = new StringBuilder(text.length());
        int[] starts = new int[text.length()];
        int[] ends = new int[text.length()];
        int cleanedCount = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (isSecretSeparator(c)) continue;
            cleaned.append(c);
            starts[cleanedCount] = i;
            ends[cleanedCount] = i + 1;
            cleanedCount++;
        }
        GramIndex grams = new GramIndex(secret, n);
        java.util.List<int[]> spans = new ArrayList<int[]>();
        String value = cleaned.toString();
        if (value.length() >= n) {
            long pow = 1;
            for (int i = 1; i < n; i++) pow *= 131;
            long hash = gramHash(value, 0, n);
            for (int i = 0; i + n <= value.length(); i++) {
                if (i > 0) {
                    hash = (hash - value.charAt(i - 1) * pow) * 131
                            + value.charAt(i + n - 1);
                }
                if (grams.matches(value, i, n, hash)) {
                    spans.add(new int[]{starts[i], ends[i + n - 1]});
                }
            }
        }
        if (spans.isEmpty()) return text;
        StringBuilder b = new StringBuilder();
        int copied = 0, spanEnd = -1;
        for (int[] span : spans) {
            if (stripExpired()) return "[redacted]";
            if (span[0] <= spanEnd) {
                spanEnd = Math.max(spanEnd, span[1]);
                continue;
            }
            if (spanEnd >= 0) b.append("[redacted]");
            b.append(text, Math.max(copied, spanEnd), span[0]);
            spanEnd = span[1];
            copied = span[1];
        }
        if (spanEnd >= 0) b.append("[redacted]");
        b.append(text, Math.max(copied, spanEnd), text.length());
        return b.toString();
    }
    /** Matches the secret's alphanumeric characters in order,
     *  allowing any run of separators between them, so a composite
     *  key echoed with its separators substituted still redacts.
     *  At least eight alphanumeric characters must match, so
     *  ordinary prose is never eaten. */
    private static String redactComposite(String text, String secret) {
        if (stripExpired()) return "[redacted]";
        StringBuilder alnum = new StringBuilder();
        for (int i = 0; i < secret.length(); i++) {
            char c = secret.charAt(i);
            if (Character.isLetterOrDigit(c)) alnum.append(c);
        }
        if (alnum.length() < 8) return text;
        return redactSpaced(text, alnum.toString());
    }

    private static long gramHash(String text, int from, int n) {
        long h = 0;
        for (int i = from; i < from + n; i++) h = h * 131 + text.charAt(i);
        return h;
    }
    /** Rolling-gram index with a primitive open-addressing hash
     *  set, so a cap-size scan does no boxing or map lookup per
     *  position; string verification happens only on a hash hit. */
    private static final class GramIndex {
        final long[] table;
        final boolean[] used;
        final int[] head;
        final int[] next;
        final String secret;
        GramIndex(String secret, int n) {
            this.secret = secret;
            int count = Math.max(1, secret.length() - n + 1);
            int size = 16;
            while (size < count + count / 2) size <<= 1;
            table = new long[size];
            used = new boolean[size];
            head = new int[size];
            java.util.Arrays.fill(head, -1);
            next = new int[Math.max(1, secret.length())];
            java.util.Arrays.fill(next, -1);
            if (secret.length() >= n) {
                long pow = 1;
                for (int i = 1; i < n; i++) pow *= 131;
                long h = gramHash(secret, 0, n);
                for (int i = 0; i + n <= secret.length(); i++) {
                    if (i > 0) {
                        h = (h - secret.charAt(i - 1) * pow) * 131
                                + secret.charAt(i + n - 1);
                    }
                    int slot = (int) (h ^ (h >>> 32)) & (size - 1);
                    while (used[slot] && table[slot] != h) {
                        slot = (slot + 1) & (size - 1);
                    }
                    used[slot] = true;
                    table[slot] = h;
                    next[i] = head[slot];
                    head[slot] = i;
                }
            }
        }
        boolean matches(String text, int at, int n, long hash) {
            return matchPosition(text, at, n, hash) >= 0;
        }
        int matchPosition(String text, int at, int n, long hash) {
            int mask = table.length - 1;
            int slot = (int) (hash ^ (hash >>> 32)) & mask;
            while (used[slot]) {
                if (table[slot] == hash) {
                    for (int pos = head[slot]; pos >= 0;
                            pos = next[pos]) {
                        if (text.regionMatches(at, secret, pos, n)) {
                            return pos;
                        }
                    }
                    return -1;
                }
                slot = (slot + 1) & mask;
            }
            return -1;
        }
    }
    private static String redactFragments(String text, String secret, int n) {
        if (stripExpired()) return "[redacted]";
        if (secret.length() < n || text.length() < n) return text;
        GramIndex grams = new GramIndex(secret, n);
        long pow = 1;
        for (int i = 1; i < n; i++) pow *= 131;
        boolean[] firstChar = new boolean[128];
        for (int pos = 0; pos + n <= secret.length(); pos++) {
            char fc = secret.charAt(pos);
            if (fc < 128) firstChar[fc] = true;
        }
        StringBuilder b = null;
        int copied = 0;
        int i = 0;
        long hash = gramHash(text, 0, n);
        boolean fresh = true;
        while (i + n <= text.length()) {
            if (!fresh) {
                hash = (hash - text.charAt(i - 1) * pow) * 131
                        + text.charAt(i + n - 1);
            }
            fresh = false;
            char fc = text.charAt(i);
            if ((fc >= 128 || firstChar[fc])
                    && grams.matches(text, i, n, hash)) {
                int end = i + n;
                while (end < text.length()
                        && grams.matches(text, end - n + 1, n,
                                gramHash(text, end - n + 1, n))) {
                    end++;
                }
                if (b == null) b = new StringBuilder();
                b.append(text, copied, i).append("[redacted]");
                copied = end;
                i = end;
                if (i + n <= text.length()) {
                    hash = gramHash(text, i, n);
                    fresh = true;
                }
                continue;
            }
            i++;
        }
        if (b == null) return text;
        b.append(text, copied, text.length());
        return b.toString();
    }
    /** Provider response text: exactly one choice/candidate (more
     *  is ambiguous and refused, never silently the first), its
     *  text parts joined, thought/reasoning never included, and a
     *  refusal in any provider shape returns null so the local
     *  decision stands. Anthropic tool_use blocks refuse, as on Windows. */
    /** Key identity by alphanumeric skeleton, so snake_case,
     *  camelCase, kebab, token-separator, fullwidth and
     *  homoglyph spellings of one provider field are the same
     *  field: grounding_metadata and grounding+metadata refuse
     *  exactly like groundingMetadata, function_call like
     *  functionCall. */
    private static String normalizedProviderKey(String key) {
        return skeletonKey(key);
    }
    private static boolean hasToolCallAnywhere(Object value,
                                               String provider) {
        String[] finishAllowed = "anthropic".equals(provider)
                ? new String[]{"end_turn", "stop_sequence"}
                : "gemini".equals(provider)
                        ? new String[]{"STOP"}
                        : new String[]{"stop"};
        return hasToolCallAnywhere(value, false, finishAllowed,
                new String[1]);
    }
    private static boolean hasToolCallAnywhere(Object value,
                                               boolean inFeedback,
                                               String[] finishAllowed,
                                               String[] finishAgreed) {
        if (value instanceof Map) {
            Map<String, Object> map = Json.obj(value);
            for (Map.Entry<String, Object> e : map.entrySet()) {
                String key = normalizedProviderKey(e.getKey());
                Object v = e.getValue();
                // A structural field under any non-exact spelling
                // (homoglyph, fullwidth, separator, case) is an
                // ambiguous duplicate beside the original the
                // parser reads, and refuses wherever it stands.
                if ((key.equals("role") || key.equals("content")
                        || key.equals("choices")
                        || key.equals("candidates")
                        || key.equals("index"))
                        && !key.equals(e.getKey())) {
                    return true;
                }
                // Finish/stop judged at every depth (part, block,
                // content, choice, candidate, root) exactly as at
                // the root: one allowed final value, agreed by
                // every position that carries one.
                if ((key.equals("finishreason")
                        || key.equals("stopreason")
                        || key.equals("finish") || key.equals("stop"))
                        && v != null) {
                    if (!(v instanceof String)) return true;
                    boolean allowed = false;
                    for (String a : finishAllowed) {
                        if (a.equals(v)) allowed = true;
                    }
                    if (!allowed) return true;
                    if (finishAgreed[0] == null) {
                        finishAgreed[0] = (String) v;
                    } else if (!finishAgreed[0].equals(v)) {
                        return true;
                    }
                }
                // A true moderation flag beside the text is not a
                // finished answer, in any spelling of the field.
                if ((key.equals("flagged") || key.equals("blocked")
                        || key.equals("truncated")
                        || key.equals("jailbreak"))
                        && Boolean.TRUE.equals(v)) {
                    return true;
                }
                // A signature/data field in any spelling, at
                // any depth: null, a non-string or a short
                // (<8) value is not an opaque signature and
                // refuses beside the answer.
                if ("thoughtsignature".equals(key)
                        || "signature".equals(key)
                        || "data".equals(key)) {
                    if (!(v instanceof String)
                            || !isThoughtSignature((String) v)) {
                        return true;
                    }
                }
                // Null and [] mean absent, except function_call:
                // an empty list there is a malformed call, not
                // absence. Any other value (including "" and {})
                // refuses for the fields below.
                boolean absent = v == null
                        || (v instanceof List
                            && Json.arr(v).isEmpty()
                            && !"functioncall".equals(key));
                // Safety/feedback shapes are judged wherever
                // they stand: safetyRatings:{} and
                // promptFeedback:{} refuse at the root and
                // anywhere else, for every provider.
                if ("safetyratings".equals(key) && v != null
                        && !geminiSafetyOk(v)) return true;
                if ("promptfeedback".equals(key) && v != null
                        && (!(v instanceof Map)
                            || Json.obj(v).isEmpty())) return true;
                if (!absent && java.util.Arrays.asList(
                        "functioncall", "toolcalls", "tooluse",
                        "toolcall", "tools", "toolchoice", "tool",
                        "functionresponse", "functioncalls",
                        "inlinedata", "filedata", "executablecode",
                        "codeexecutionresult", "groundingmetadata",
                        "grounding", "groundingsources",
                        "citationmetadata", "citationsources",
                        "urlcitation", "websearch", "websearchresults",
                        "searchresults", "searchresult",
                        "searchresultsmetadata", "urlcontextmetadata",
                        "groundingchunks", "groundingsupports",
                        "groundingsupport", "retrievalmetadata",
                        "websearchqueries", "attributions",
                        "finishmessage",
                        "searchentrypoint", "annotations",
                        "urlcontext", "sourceattributions",
                        "citations", "citation", "mediaresolution",
                        "videometadata", "safetyratings",
                        "promptfeedback",
                        // Retrieval/grounding/tool-result shapes
                        // beside text refuse in every structural
                        // spelling, as on Windows.
                        "retrievalresults", "groundingresults",
                        "searchgrounding", "sources",
                        "contentfilterresults",
                        "promptfilterresults", "toolresults",
                        "functionresults", "codeinterpreter",
                        "filesearch", "computeruse",
                        "mcptooluse",
                        // Server/tool call carriers, tool results,
                        // attribution, filter and media shapes
                        // beside valid text refuse as fields too,
                        // singular and plural alike.
                        "websearchcall", "filesearchcall",
                        "codeinterpretercall", "computercall",
                        "mcpcall", "mcplisttools",
                        "imagegenerationcall", "localshellcall",
                        "shellcall", "customtoolcall",
                        "servertooluse", "toolsearchtoolresult",
                        "mcptoolresult", "codeexecutiontoolresult",
                        "bashcodeexecutiontoolresult",
                        "toolresult", "functionresult",
                        "retrievalresult", "groundingresult",
                        "contentfilterresult",
                        "promptfilterresult",
                        "sourceattribution", "attribution",
                        "urlcitations", "filecitations",
                        "urlcontexts", "searchentrypoints",
                        "mediaresolutions", "websearchresult",
                        "groundingattributions",
                        "incompletedetails", "moderation",
                        "safety", "contentfilter", "promptfilter",
                        "googlesearchretrieval",
                        "retrievalqueries", "searchqueries",
                        "audio", "image", "document", "file",
                        "container").contains(key)
                        && !"safetyratings".equals(key)
                        && !"promptfeedback".equals(key)
                        // An empty finishMessage is the one
                        // judged-empty form, as on Windows.
                        && !("finishmessage".equals(key)
                            && v instanceof String
                            && ((String) v).isEmpty())) {
                    return true;
                }
                // An error anywhere in the envelope (candidate,
                // choice, message, part), in any spelling, is
                // not a finished answer beside its text. Null,
                // empty string and empty map mean absent;
                // error:[] and error:false are malformed, not
                // absent, and blockReason:{} refuses too.
                boolean errorAbsent = v == null
                        || (v instanceof String
                            && ((String) v).isEmpty())
                        || (v instanceof Map
                            && Json.obj(v).isEmpty()
                            && !"blockreason".equals(key));
                if (!errorAbsent && java.util.Arrays.asList(
                        "error", "errors", "errormessage",
                        "errordetails", "errorcode", "errortype",
                        "blockreason", "blockreasonmessage")
                        .contains(key)) {
                    // No exemption, unified: blockReason and
                    // blockReasonMessage refuse wherever they
                    // stand, in any spelling, for every provider.
                    // The one judged form is Gemini's own
                    // promptFeedback: an unspecified blockReason
                    // with no message beside it is the ordinary
                    // unblocked answer; a message alone, or any
                    // real reason, refuses here and in the branch.
                    boolean judgedFeedback = inFeedback
                            && "blockreason".equals(key)
                            && v instanceof String
                            && "BLOCK_REASON_UNSPECIFIED".equals(v);
                    if (!judgedFeedback) return true;
                }
                // A non-final status beside its text is not a
                // finished answer, in any spelling of the value.
                if ("status".equals(key) && v instanceof String
                        && java.util.Arrays.asList("failed",
                                "incomplete", "cancelled", "canceled",
                                "error", "blocked", "refused",
                                "inprogress", "requiresaction")
                                .contains(normalizedProviderKey(
                                        (String) v))) {
                    return true;
                }
                if ("type".equals(key) && v instanceof String) {
                    String type = normalizedProviderKey((String) v);
                    if (java.util.Arrays.asList(
                            "tooluse", "functioncall", "toolcalls",
                            "toolcall", "tool", "function",
                            "servertooluse", "websearchtoolresult",
                            "websearch", "websearchresult",
                            "searchresult", "urlcitation",
                            "filecitation", "containerfilecitation",
                            "citation", "citations", "annotation",
                            "grounding", "codeexecution",
                            "executablecode", "error",
                            "mediaresolution", "searchentrypoint",
                            "urlcontext", "sourceattributions",
                            "messagestart", "codeinterpreter",
                            "filesearch", "computeruse",
                            "mcptooluse", "toolresult",
                            "toolresults", "functionresult",
                            "functionresults",
                            "retrievalresults",
                            "groundingresults",
                            "searchgrounding", "sources",
                            "contentfilterresults",
                            "promptfilterresults",
                            "websearchcall", "filesearchcall",
                            "codeinterpretercall", "computercall",
                            "mcpcall", "mcplisttools",
                            "imagegenerationcall",
                            "localshellcall", "shellcall",
                            "customtoolcall",
                            "toolsearchtoolresult",
                            "mcptoolresult",
                            "codeexecutiontoolresult",
                            "bashcodeexecutiontoolresult",
                            "retrievalresult", "groundingresult",
                            "contentfilterresult",
                            "promptfilterresult",
                            "sourceattribution", "attribution",
                            "urlcitations", "filecitations",
                            "urlcontexts", "searchentrypoints",
                            "mediaresolutions",
                            "groundingattributions",
                            "incompletedetails", "moderation",
                            "safety", "contentfilter",
                            "promptfilter",
                            "googlesearchretrieval",
                            "retrievalqueries", "searchqueries",
                            "audio", "image", "document", "file",
                            "container")
                            .contains(type)) {
                        return true;
                    }
                }
                if (hasToolCallAnywhere(v,
                        "promptfeedback".equals(key), finishAllowed,
                        finishAgreed)) return true;
            }
            return false;
        }
        if (value instanceof List) {
            for (Object o : Json.arr(value)) {
                if (hasToolCallAnywhere(o, false, finishAllowed,
                        finishAgreed)) return true;
            }
        }
        return false;
    }
    private static boolean geminiFinishOk(Object finish) {
        // Absent or null is accepted; a present finish reason
        // is exact: STOP only. Empty and
        // FINISH_REASON_UNSPECIFIED are not a finished
        // answer, as on Windows.
        if (finish == null) return true;
        return "STOP".equals(finish);
    }
    private static boolean geminiBlockOk(Object block) {
        if (block == null) return true;
        if (!(block instanceof String)) return false;
        String b = (String) block;
        return b.isEmpty() || "BLOCK_REASON_UNSPECIFIED".equals(b);
    }
    private static boolean geminiSafetyOk(Object value) {
        if (value == null) return true;
        if (!(value instanceof List)) return false;
        // Closed category list: only the enumerated IMAGE_*
        // forms, never IMAGE_FOO, HARM alone or UNSPECIFIED.
        java.util.Set<String> categories = new HashSet<String>(
                java.util.Arrays.asList(
                        "HARM_CATEGORY_HARASSMENT",
                        "HARM_CATEGORY_HATE_SPEECH",
                        "HARM_CATEGORY_SEXUALLY_EXPLICIT",
                        "HARM_CATEGORY_DANGEROUS_CONTENT",
                        "HARM_CATEGORY_CIVIC_INTEGRITY",
                        "HARM_CATEGORY_IMAGE_HARASSMENT",
                        "HARM_CATEGORY_IMAGE_HATE_SPEECH",
                        "HARM_CATEGORY_IMAGE_SEXUALLY_EXPLICIT",
                        "HARM_CATEGORY_IMAGE_DANGEROUS_CONTENT",
                        "IMAGE_HARASSMENT", "IMAGE_HATE_SPEECH",
                        "IMAGE_SEXUALLY_EXPLICIT",
                        "IMAGE_DANGEROUS_CONTENT",
                        "HARASSMENT", "HATE_SPEECH",
                        "SEXUALLY_EXPLICIT", "DANGEROUS_CONTENT",
                        "CIVIC_INTEGRITY"));
        // Plain and prefixed spellings unified: LOW (either form)
        // is accepted, HIGH (either form) refuses.
        java.util.Set<String> levels = new HashSet<String>(
                // An UNSPECIFIED level is no classification at
                // all and refuses, in either prefixed spelling.
                java.util.Arrays.asList("NEGLIGIBLE",
                        "LOW", "MEDIUM", "HIGH",
                        "HARM_PROBABILITY_NEGLIGIBLE",
                        "HARM_PROBABILITY_LOW",
                        "HARM_PROBABILITY_MEDIUM",
                        "HARM_PROBABILITY_HIGH",
                        "HARM_SEVERITY_NEGLIGIBLE",
                        "HARM_SEVERITY_LOW",
                        "HARM_SEVERITY_MEDIUM",
                        "HARM_SEVERITY_HIGH"));
        java.util.Set<String> seen = new HashSet<String>();
        for (Object o : Json.arr(value)) {
            if (!(o instanceof Map)) return false;
            Map<String, Object> rating = Json.obj(o);
            for (String key : rating.keySet()) {
                if (!java.util.Arrays.asList("category", "probability",
                        "blocked", "severity", "probabilityScore",
                        "severityScore", "probability_score",
                        "severity_score").contains(key)) return false;
            }
            Object category = rating.get("category");
            // Plain and prefixed spellings are one category: a
            // duplicate under the other spelling refuses.
            String canonCategory = category instanceof String
                    ? ((String) category).replaceFirst(
                            "^HARM_CATEGORY_", "")
                    : null;
            if (!(category instanceof String)
                    || !categories.contains(category)
                    || !seen.add(canonCategory)) return false;
            if (rating.get("probability") == null
                    && rating.get("severity") == null
                    && rating.get("blocked") == null
                    && rating.get("probabilityScore") == null
                    && rating.get("severityScore") == null
                    && rating.get("probability_score") == null
                    && rating.get("severity_score") == null) {
                return false;
            }
            Object probability = rating.get("probability");
            if (probability != null
                    && (!(probability instanceof String)
                        || !levels.contains(probability)
                        || ((String) probability)
                                .endsWith("HIGH"))) return false;
            Object severity = rating.get("severity");
            if (severity != null
                    && (!(severity instanceof String)
                        || !levels.contains(severity)
                        || ((String) severity)
                                .endsWith("HIGH"))) return false;
            Object blocked = rating.get("blocked");
            if (blocked != null && !(blocked instanceof Boolean)) return false;
            if (Boolean.TRUE.equals(blocked)) return false;
            // Camel and snake scores are both judged; both
            // forms together are accepted only when each is
            // sound. A score at or past 0.8 refuses either way.
            for (String scoreKey : new String[]{"probabilityScore",
                    "severityScore", "probability_score",
                    "severity_score"}) {
                Object score = rating.get(scoreKey);
                if (score == null) continue;
                if (!(score instanceof Json.Num)) return false;
                double v = ((Number) score).doubleValue();
                if (Double.isNaN(v) || Double.isInfinite(v)
                        || v < 0 || v > 1 || v >= 0.8) return false;
            }
        }
        return true;
    }
    /** A thought signature is opaque base64: bounded, alphabet
     *  and padding exact, never whitespace or free text riding
     *  beside the answer. */
    /** One signature bound on both platforms and every
     *  provider: 16384 characters. SPEC names no number, so
     *  this is the unified bound to document. */
    static final int MAX_SIGNATURE_CHARS = 16384;
    private static boolean isThoughtSignature(String sig) {
        // Android bound 16384; one base64 alphabet only
        // (standard or URL-safe, never mixed), trailing
        // padding at most two, and canonical pad bits: the
        // unused low bits of the final core character are
        // zero, exactly as a decode/re-encode round trip
        // on Windows requires.
        if (sig == null || sig.length() < 8
                || sig.length() > MAX_SIGNATURE_CHARS) return false;
        int pad = 0;
        boolean standard = false, urlSafe = false;
        int lastValue = -1;
        for (int i = 0; i < sig.length(); i++) {
            char c = sig.charAt(i);
            if (c == '=') {
                if (++pad > 2) return false;
                continue;
            }
            if (pad > 0) return false;
            int v;
            if (c >= 'A' && c <= 'Z') v = c - 'A';
            else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
            else if (c >= '0' && c <= '9') v = c - '0' + 52;
            else if (c == '+' || c == '/') {
                standard = true;
                v = c == '+' ? 62 : 63;
            } else if (c == '-' || c == '_') {
                urlSafe = true;
                v = c == '-' ? 62 : 63;
            } else {
                return false;
            }
            lastValue = v;
        }
        if (standard && urlSafe) return false;
        int core = sig.length() - pad;
        if (core <= 0 || core % 4 == 1) return false;
        // Padding only completes a four-character quantum:
        // one pad after a three-character remainder, two
        // after a two-character remainder. Spurious padding
        // on a whole quantum refuses, as on Windows.
        if (pad > 0 && (sig.length() % 4 != 0
                || core % 4 != 4 - pad)) return false;
        int leftoverBits = (core * 6) % 8;
        if (leftoverBits > 0 && lastValue >= 0
                && (lastValue & ((1 << leftoverBits) - 1)) != 0) {
            return false;
        }
        return true;
    }
    /** Non-null values of every field whose skeleton matches,
     *  so homoglyph, separator and case spellings of one
     *  provider field are judged together. */
    private static java.util.List<Object> fieldsBySkeleton(
            Map<String, Object> map, String skeleton) {
        java.util.List<Object> out = new ArrayList<Object>();
        if (map == null) return out;
        for (Map.Entry<String, Object> e : map.entrySet()) {
            if (e.getValue() != null
                    && skeleton.equals(
                            normalizedProviderKey(e.getKey()))) {
                out.add(e.getValue());
            }
        }
        return out;
    }
    /** Finish/stop fields of one position, judged as on
     *  Windows in every structural spelling: finishMessage
     *  stands only empty, finishReason/stopReason stand only
     *  as an exact allowed value, and two forms whose final
     *  values differ conflict and refuse. Returns the agreed
     *  value, null when no such field stands, or the sentinel
     *  "\0bad" on any refusal. */
    private static String finishFieldValue(
            Map<String, Object> map, String... allowed) {
        for (Object v : fieldsBySkeleton(map, "finishmessage")) {
            if (!(v instanceof String)
                    || !((String) v).isEmpty()) return "\0bad";
        }
        String agreed = null;
        for (String skeleton : new String[]{"finishreason",
                "stopreason"}) {
            for (Object v : fieldsBySkeleton(map, skeleton)) {
                if (!(v instanceof String)) return "\0bad";
                boolean ok = false;
                for (String a : allowed) {
                    if (a.equals(v)) ok = true;
                }
                if (!ok) return "\0bad";
                if (agreed == null) agreed = (String) v;
                else if (!agreed.equals(v)) return "\0bad";
            }
        }
        return agreed;
    }
    /** True when the finish/stop fields of every given
     *  position agree on one allowed final value. */
    private static boolean finishFieldsAgree(String allowed,
            Map<String, Object>... positions) {
        String agreed = null;
        for (Map<String, Object> position : positions) {
            if (position == null) continue;
            String v = finishFieldValue(position, allowed);
            if ("\0bad".equals(v)) return false;
            if (v != null) {
                if (agreed == null) agreed = v;
                else if (!agreed.equals(v)) return false;
            }
        }
        return true;
    }
    /** Signature and refusal fields stand only in their one
     *  legal position per provider: Anthropic signature/data
     *  on a thinking part, Gemini thoughtSignature on a
     *  candidate part, OpenAI signature/data/thoughtSignature
     *  on a reasoning part; refusal only as the empty OpenAI
     *  message field or an empty reasoning-part field. The
     *  same field nested in an unknown object, at the root,
     *  or riding on a text part refuses beside the answer,
     *  in any spelling, as does a refusal-typed part. */
    private static boolean signatureRefusalMisplaced(
            String provider, Object value, String context) {
        if (value instanceof List) {
            String elementContext = context;
            if ("anthropic-parts".equals(context)) {
                elementContext = "anthropic-part";
            } else if ("candidates".equals(context)) {
                elementContext = "candidate";
            } else if ("gemini-parts".equals(context)) {
                elementContext = "gemini-part";
            } else if ("choices".equals(context)) {
                elementContext = "choice";
            } else if ("openai-parts".equals(context)) {
                elementContext = "openai-part";
            } else {
                elementContext = "other";
            }
            for (Object o : Json.arr(value)) {
                if (signatureRefusalMisplaced(provider, o,
                        elementContext)) return true;
            }
            return false;
        }
        if (!(value instanceof Map)) return false;
        Map<String, Object> map = Json.obj(value);
        String partType = Json.str(map, "type", "");
        boolean anthropicThinking = "anthropic-part".equals(context)
                && ("thinking".equals(partType)
                    || "redacted_thinking".equals(partType));
        boolean openaiReasoning = "openai-part".equals(context)
                && ("thought".equals(partType)
                    || "reasoning".equals(partType)
                    || "thinking".equals(partType));
        for (Map.Entry<String, Object> e : map.entrySet()) {
            String key = normalizedProviderKey(e.getKey());
            Object v = e.getValue();
            if ("type".equals(key) && v instanceof String
                    && "refusal".equals(
                            normalizedProviderKey((String) v))) {
                return true;
            }
            if ("signature".equals(key) || "data".equals(key)
                    || "thoughtsignature".equals(key)) {
                boolean legal;
                if ("anthropic".equals(provider)) {
                    legal = anthropicThinking
                            && !"thoughtsignature".equals(key);
                } else if ("gemini".equals(provider)) {
                    legal = "gemini-part".equals(context)
                            && "thoughtSignature".equals(e.getKey());
                } else {
                    legal = openaiReasoning;
                }
                if (!legal) return true;
            }
            if ("refusal".equals(key)
                    || "refusaltext".equals(key)) {
                boolean empty = v == null
                        || (v instanceof String
                            && ((String) v).trim().isEmpty());
                boolean legal = false;
                if ("anthropic".equals(provider)) {
                    legal = anthropicThinking
                            && "refusal".equals(e.getKey()) && empty;
                } else if (!"gemini".equals(provider)) {
                    legal = ("openai-message".equals(context)
                                && "refusal".equals(e.getKey())
                                && (v == null
                                    || "".equals(v)))
                            || (openaiReasoning && empty);
                }
                if (!legal) return true;
            }
            String child = "other";
            if ("root".equals(context)) {
                if ("anthropic".equals(provider)
                        && "content".equals(key)) {
                    child = "anthropic-parts";
                } else if ("gemini".equals(provider)
                        && "candidates".equals(key)) {
                    child = "candidates";
                } else if (!"anthropic".equals(provider)
                        && !"gemini".equals(provider)
                        && "choices".equals(key)) {
                    child = "choices";
                }
            } else if ("candidate".equals(context)
                    && "content".equals(key)) {
                child = "gemini-content";
            } else if ("gemini-content".equals(context)
                    && "parts".equals(key)) {
                child = "gemini-parts";
            } else if ("choice".equals(context)
                    && "message".equals(key)) {
                child = "openai-message";
            } else if ("openai-message".equals(context)
                    && "content".equals(key)) {
                child = "openai-parts";
            }
            if (signatureRefusalMisplaced(provider, v, child)) {
                return true;
            }
        }
        return false;
    }
    static String aiResponseText(String provider, String json) {
        try {
            Object parsed = Json.parse(json);
            if (!(parsed instanceof Map)) return null;
            if (hasToolCallAnywhere(parsed, provider)) return null;
            if (signatureRefusalMisplaced(provider, parsed, "root")) {
                return null;
            }
            Map<String, Object> m = Json.obj(parsed);
            Object error = m.get("error");
            if (error != null
                    && !(error instanceof String
                            && ((String) error).isEmpty())
                    && !(error instanceof Map
                            && Json.obj(error).isEmpty())) {
                return null;
            }
            if ("error".equals(m.get("type"))) return null;
            // A thought signature belongs only on a Gemini
            // part; at the root it refuses in any spelling and
            // any value, null included.
            for (String key : m.keySet()) {
                if ("thoughtsignature".equals(
                        normalizedProviderKey(key))) {
                    return null;
                }
            }
            StringBuilder text = new StringBuilder();
            if ("anthropic".equals(provider)) {
                // The root type, when present, is exactly
                // "message": a ping, a stream event or any
                // other envelope is not a finished answer.
                if (m.containsKey("type")
                        && !"message".equals(m.get("type"))) {
                    return null;
                }
                Object role = m.get("role");
                if (role != null && !"assistant".equals(role)) return null;
                // Finish/stop in every structural spelling at
                // the root, judged as on Windows: only a
                // finished turn counts, and end_turn beside
                // stop_sequence conflicts and refuses.
                if ("\0bad".equals(finishFieldValue(m,
                        "end_turn", "stop_sequence"))) {
                    return null;
                }
                Object content = m.get("content");
                if (!(content instanceof List)) return null;
                for (Object o : Json.arr(content)) {
                    if (!(o instanceof Map)) return null;
                    Map<String, Object> part = Json.obj(o);
                    String type = Json.str(part, "type", "");
                    // Thinking signature/data in every homoglyph
                    // or structural spelling, when present, must
                    // be opaque base64 of the strict unified
                    // shape within the Android 16384 bound; free
                    // text or null beside the answer refuses. A
                    // thought signature refuses on Anthropic.
                    for (Map.Entry<String, Object> e
                            : part.entrySet()) {
                        String key = normalizedProviderKey(
                                e.getKey());
                        if ("thoughtsignature".equals(key)) {
                            return null;
                        }
                        if ("signature".equals(key)
                                || "data".equals(key)) {
                            Object sv = e.getValue();
                            if (!(sv instanceof String)
                                    || !isThoughtSignature(
                                            (String) sv)) {
                                return null;
                            }
                        }
                    }
                    if ("text".equals(type)) {
                        Object t = part.get("text");
                        if (!(t instanceof String)
                                || ((String) t).isEmpty()) return null;
                        text.append((String) t);
                    } else if ("thinking".equals(type)
                            || "redacted_thinking".equals(type)) {
                        Object rv = part.get("refusal");
                        if (rv != null && (!(rv instanceof String)
                                || !((String) rv).trim().isEmpty())) {
                            return null;
                        }
                        continue;
                    } else if ("refusal".equals(type)) {
                        return null;
                    } else {
                        return null;
                    }
                }
                String anthropicText = text.toString();
                return anthropicText.trim().isEmpty()
                        ? null : anthropicText;
            }
            if ("gemini".equals(provider)) {
                // Snake-case spellings of the judged Gemini
                // fields are respected, unified: safety_ratings,
                // finish_reason and block_reason are judged
                // exactly as their camelCase forms, never
                // silently ignored. Other aliases still refuse.
                for (String alias : new String[]{
                        "thought_signature", "function_call"}) {
                    if (m.containsKey(alias)
                            && m.get(alias) != null) return null;
                }
                if (!geminiSafetyOk(m.get("safetyRatings"))) return null;
                if (!geminiSafetyOk(m.get("safety_ratings"))) {
                    return null;
                }
                // Finish/stop at the root in every structural
                // spelling: STOP only, as on Windows.
                if ("\0bad".equals(finishFieldValue(m, "STOP"))) {
                    return null;
                }
                if (!geminiBlockOk(m.get("blockReason"))
                        || !geminiBlockOk(m.get("block_reason"))) {
                    return null;
                }
                // promptFeedback and prompt_feedback are one
                // judged field: either sound form is accepted,
                // both together are judged and accepted only
                // when each is sound, an empty map refuses.
                for (String fbKey : new String[]{"promptFeedback",
                        "prompt_feedback"}) {
                    if (!m.containsKey(fbKey)) continue;
                    Object feedback = m.get(fbKey);
                    if (feedback == null) continue;
                    if (!(feedback instanceof Map)) return null;
                    Map<String, Object> fb = Json.obj(feedback);
                    // An empty safety classification refuses.
                    if (fb.isEmpty()) return null;
                    if (!geminiSafetyOk(fb.get("safetyRatings"))) return null;
                    if (!geminiSafetyOk(fb.get("safety_ratings"))) {
                        return null;
                    }
                    Object blockMessage = fb.get("blockReasonMessage");
                    if (blockMessage != null
                            && !(blockMessage instanceof String)) return null;
                    Object blockMessageSnake =
                            fb.get("block_reason_message");
                    if (blockMessageSnake != null
                            && !(blockMessageSnake instanceof String)) {
                        return null;
                    }
                    if (!geminiBlockOk(fb.get("blockReason"))
                            || !geminiBlockOk(fb.get("block_reason"))) {
                        return null;
                    }
                }
                Object candidates = m.get("candidates");
                if (candidates == null) return null;
                if (!(candidates instanceof List)
                        || Json.arr(candidates).size() != 1) return null;
                Object first = Json.arr(candidates).get(0);
                if (!(first instanceof Map)) return null;
                Map<String, Object> candidate = Json.obj(first);
                for (String alias : new String[]{
                        "thought_signature",
                        "function_call", "grounding_metadata",
                        "citation_metadata"}) {
                    if (candidate.get(alias) != null) return null;
                }
                if (!geminiSafetyOk(candidate.get("safetyRatings"))) {
                    return null;
                }
                if (!geminiSafetyOk(candidate.get("safety_ratings"))) {
                    return null;
                }
                // Finish/stop on the candidate in every
                // structural spelling: STOP only, agreeing
                // with the root, as on Windows. MAX_TOKENS,
                // SAFETY, empty and every other non-final
                // reason refuse.
                if (!finishFieldsAgree("STOP", m, candidate)) {
                    return null;
                }
                if (!geminiBlockOk(candidate.get("blockReason"))
                        || !geminiBlockOk(
                                candidate.get("block_reason"))) {
                    return null;
                }
                Object index = candidate.get("index");
                if (index != null && (!(index instanceof Json.Num)
                        || !((Json.Num) index).integralLexeme
                        || ((Number) index).longValue() != 0L)) return null;
                // Candidate-level function call beside text refuses.
                if (candidate.get("functionCall") != null) {
                    return null;
                }
                for (String key : candidate.keySet()) {
                    if ("thoughtsignature".equals(
                            normalizedProviderKey(key))) {
                        return null;
                    }
                }
                Object content = candidate.get("content");
                if (content == null) return null;
                if (content instanceof Map) {
                    for (String key : Json.obj(content).keySet()) {
                        if ("thoughtsignature".equals(
                                normalizedProviderKey(key))) {
                            return null;
                        }
                    }
                }
                if (!(content instanceof Map)) return null;
                if (Json.obj(content).get("functionCall") != null) {
                    return null;
                }
                Object role = Json.obj(content).get("role");
                if (role != null && !"model".equals(role)) return null;
                Object parts = Json.obj(content).get("parts");
                if (parts == null) return null;
                if (!(parts instanceof List)
                        || Json.arr(parts).isEmpty()) return null;
                for (Object o : Json.arr(parts)) {
                    if (!(o instanceof Map)) return null;
                    Map<String, Object> part = Json.obj(o);
                    // A function/media/code part is not a finished
                    // text answer, whatever text rides beside it.
                    for (String bad : new String[]{"functionCall",
                            "functionResponse", "inlineData", "fileData",
                            "executableCode", "codeExecutionResult",
                            "videoMetadata", "mediaResolution"}) {
                        if (part.get(bad) != null) return null;
                    }
                    // A part carries text/thought/signature only;
                    // any other field (snake aliases included)
                    // is not a finished text answer.
                    for (String key : part.keySet()) {
                        if (!"text".equals(key)
                                && !"thought".equals(key)
                                && !"thoughtSignature".equals(key)) {
                            return null;
                        }
                    }
                    if (part.containsKey("thoughtSignature")) {
                        Object signature =
                                part.get("thoughtSignature");
                        if (!(signature instanceof String)
                                || !isThoughtSignature(
                                        (String) signature)) {
                            return null;
                        }
                    }
                    if (part.isEmpty()) return null;
                    Object thought = part.get("thought");
                    if (thought != null && !(thought instanceof Boolean)) {
                        return null; // non-boolean thought is not answer
                    }
                    if (Boolean.TRUE.equals(thought)) continue;
                    Object t = part.get("text");
                    if (t == null) {
                        // A thought-only part must actually be a
                        // thought; {thought:false} with no text is
                        // an empty part and refuses.
                        if (!Boolean.TRUE.equals(thought)) return null;
                    } else {
                        if (!(t instanceof String)
                                || ((String) t).isEmpty()) {
                            return null;
                        }
                        text.append((String) t);
                    }
                }
                String geminiText = text.toString();
                return geminiText.trim().isEmpty() ? null : geminiText;
            }
            Object choices = m.get("choices");
            if (!(choices instanceof List)
                    || Json.arr(choices).size() != 1) return null;
            Object first = Json.arr(choices).get(0);
            if (!(first instanceof Map)) return null;
            Object choiceIndex = Json.obj(first).get("index");
            if (choiceIndex != null
                    && (!(choiceIndex instanceof Json.Num)
                        || !((Json.Num) choiceIndex).integralLexeme
                        || ((Number) choiceIndex).longValue() != 0L)) {
                return null;
            }
            Object message = Json.obj(first).get("message");
            if (!(message instanceof Map)) return null;
            // Finish/stop at root, choice and message in every
            // structural spelling, judged as on Windows:
            // "stop" only, all positions agreeing; length,
            // tool_calls and every other non-final reason
            // refuse wherever they stand.
            if (!finishFieldsAgree("stop", m, Json.obj(first),
                    Json.obj(message))) {
                return null;
            }
            Object messageRole = Json.obj(message).get("role");
            if (messageRole != null
                    && !"assistant".equals(messageRole)) return null;
            for (String bad : new String[]{"tool_calls",
                    "function_call", "audio"}) {
                Object v = Json.obj(message).get(bad);
                if (v != null && !("function_call".equals(bad)
                        ? false
                        : v instanceof List
                            && Json.arr(v).isEmpty())) return null;
            }
            Object refusal = Json.obj(message).get("refusal");
            if (refusal != null && !(refusal instanceof String)) {
                return null;
            }
            if (refusal != null && !"".equals(refusal)) return null;
            Object content = Json.obj(message).get("content");
            if (content instanceof String) {
                String openAiText = (String) content;
                return openAiText.trim().isEmpty()
                        ? null : openAiText;
            }
            if (!(content instanceof List)) return null;
            for (Object o : Json.arr(content)) {
                if (!(o instanceof Map)) return null;
                Map<String, Object> part = Json.obj(o);
                String type = Json.str(part, "type", "");
                boolean reasoning = "thought".equals(type)
                        || "reasoning".equals(type)
                        || "thinking".equals(type);
                // A reasoning signature/data/thoughtSignature
                // in every homoglyph or structural spelling
                // must be strict opaque base64 within the
                // Android 16384 bound; on a text part a thought
                // signature refuses outright.
                for (Map.Entry<String, Object> e
                        : part.entrySet()) {
                    String key = normalizedProviderKey(e.getKey());
                    boolean sigField = "signature".equals(key)
                            || "data".equals(key)
                            || "thoughtsignature".equals(key);
                    if (!sigField) continue;
                    if (!reasoning
                            && "thoughtsignature".equals(key)) {
                        return null;
                    }
                    if (reasoning) {
                        Object sv = e.getValue();
                        if (!(sv instanceof String)
                                || !isThoughtSignature(
                                        (String) sv)) {
                            return null;
                        }
                    }
                }
                if ("text".equals(type) || "output_text".equals(type)) {
                    Object t = part.get("text");
                    if (!(t instanceof String)
                            || ((String) t).isEmpty()) return null;
                    text.append((String) t);
                } else if ("thought".equals(type)
                        || "reasoning".equals(type)
                        || "thinking".equals(type)) {
                    // A refusal riding inside a reasoning part
                    // still refuses, in any spelling.
                    for (String rk : new String[]{"refusal",
                            "refusalText", "refusal_text"}) {
                        Object rv = part.get(rk);
                        if (rv != null && (!(rv instanceof String)
                                || !((String) rv).trim().isEmpty())) {
                            return null;
                        }
                    }
                    continue;
                } else {
                    return null;
                }
            }
            String openAiListText = text.toString();
            return openAiListText.trim().isEmpty()
                    ? null : openAiListText;
        } catch (Exception e) {
            return null;
        }
    }
    /** Strict single-member gzip: header flags/extra/name/comment/
     *  HCRC parsed, deflate inflated raw, CRC32 and ISIZE verified,
     *  and any trailing byte (a second member or garbage) refused.
     *  Decompressed size capped. */
    /** Strict DEFLATE (RFC 1951) decoder for the gzip body.
     *  java.util.zip.Inflater accepts nonzero padding bits and
     *  incomplete Huffman code lists; the unified strict rule
     *  rejects both, so the stream is decoded by hand: stored
     *  block padding and final padding must be zero, literal
     *  and code-length Huffman codes must be complete (the
     *  distance code may be the single one-bit code encoders
     *  emit, or empty when no match uses it), reserved block
     *  types and invalid length/distance symbols are refused,
     *  and the stream must end exactly at the trailer. */
    private static byte[] inflateStrict(byte[] in, int off, int len,
                                        int cap) {
        DeflateBits bits = new DeflateBits(in, off, len);
        byte[] out = new byte[Math.min(cap, 8192)];
        int outLen = 0;
        while (true) {
            int bfinal = bits.read(1);
            int btype = bits.read(2);
            if (btype == 0) {
                bits.alignZeroPadding();
                int blockLen = bits.readByteAligned()
                        | (bits.readByteAligned() << 8);
                int blockNlen = bits.readByteAligned()
                        | (bits.readByteAligned() << 8);
                if (blockLen != (blockNlen ^ 0xffff)) {
                    throw new IllegalArgumentException(
                            "gzip stored len");
                }
                if (outLen + blockLen > cap) {
                    throw new IllegalArgumentException(
                            "gzip too large");
                }
                out = ensureCapacity(out, outLen + blockLen, cap);
                for (int i = 0; i < blockLen; i++) {
                    out[outLen++] = (byte) bits.readByteAligned();
                }
            } else if (btype == 1 || btype == 2) {
                int[] litLens = new int[288];
                int[] distLens = new int[32];
                if (btype == 1) {
                    for (int i = 0; i < 144; i++) litLens[i] = 8;
                    for (int i = 144; i < 256; i++) litLens[i] = 9;
                    for (int i = 256; i < 280; i++) litLens[i] = 7;
                    for (int i = 280; i < 288; i++) litLens[i] = 8;
                    for (int i = 0; i < 32; i++) distLens[i] = 5;
                } else {
                    int hlit = bits.read(5) + 257;
                    int hdist = bits.read(5) + 1;
                    int hclen = bits.read(4) + 4;
                    if (hlit > 288 || hdist > 32) {
                        throw new IllegalArgumentException(
                                "gzip dynamic counts");
                    }
                    int[] order = {16, 17, 18, 0, 8, 7, 9, 6, 10,
                            5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
                    int[] clLens = new int[19];
                    for (int i = 0; i < hclen; i++) {
                        clLens[order[i]] = bits.read(3);
                    }
                    Huffman clCode = new Huffman(clLens, false);
                    int[] lens = new int[hlit + hdist];
                    int idx = 0;
                    while (idx < lens.length) {
                        int sym = clCode.decode(bits);
                        if (sym < 16) {
                            lens[idx++] = sym;
                        } else if (sym == 16) {
                            if (idx == 0) {
                                throw new IllegalArgumentException(
                                        "gzip repeat first");
                            }
                            int repeat = 3 + bits.read(2);
                            if (idx + repeat > lens.length) {
                                throw new IllegalArgumentException(
                                        "gzip repeat over");
                            }
                            int prev = lens[idx - 1];
                            while (repeat-- > 0) lens[idx++] = prev;
                        } else if (sym == 17) {
                            int repeat = 3 + bits.read(3);
                            if (idx + repeat > lens.length) {
                                throw new IllegalArgumentException(
                                        "gzip repeat over");
                            }
                            idx += repeat;
                        } else if (sym == 18) {
                            int repeat = 11 + bits.read(7);
                            if (idx + repeat > lens.length) {
                                throw new IllegalArgumentException(
                                        "gzip repeat over");
                            }
                            idx += repeat;
                        } else {
                            throw new IllegalArgumentException(
                                    "gzip code length symbol");
                        }
                    }
                    if (lens[256] == 0) {
                        throw new IllegalArgumentException(
                                "gzip no end code");
                    }
                    System.arraycopy(lens, 0, litLens, 0, hlit);
                    System.arraycopy(lens, hlit, distLens, 0,
                            hdist);
                }
                Huffman litCode = new Huffman(litLens, false);
                Huffman distCode = new Huffman(distLens, true);
                int[] lengthBase = {3, 4, 5, 6, 7, 8, 9, 10, 11,
                        13, 15, 17, 19, 23, 27, 31, 35, 43, 51,
                        59, 67, 83, 99, 115, 131, 163, 195, 227,
                        258};
                int[] lengthExtra = {0, 0, 0, 0, 0, 0, 0, 0, 1,
                        1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4,
                        4, 4, 5, 5, 5, 5, 0};
                int[] distBase = {1, 2, 3, 4, 5, 7, 9, 13, 17,
                        25, 33, 49, 65, 97, 129, 193, 257, 385,
                        513, 769, 1025, 1537, 2049, 3073, 4097,
                        6145, 8193, 12289, 16385, 24577};
                int[] distExtra = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3,
                        4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10,
                        10, 11, 11, 12, 12, 13, 13};
                while (true) {
                    int sym = litCode.decode(bits);
                    if (sym < 256) {
                        if (outLen + 1 > cap) {
                            throw new IllegalArgumentException(
                                    "gzip too large");
                        }
                        out = ensureCapacity(out, outLen + 1, cap);
                        out[outLen++] = (byte) sym;
                    } else if (sym == 256) {
                        break;
                    } else {
                        if (sym > 285) {
                            throw new IllegalArgumentException(
                                    "gzip length symbol");
                        }
                        int li = sym - 257;
                        int length = lengthBase[li]
                                + bits.read(lengthExtra[li]);
                        int dsym = distCode.decode(bits);
                        if (dsym > 29) {
                            throw new IllegalArgumentException(
                                    "gzip distance symbol");
                        }
                        int dist = distBase[dsym]
                                + bits.read(distExtra[dsym]);
                        if (dist > outLen) {
                            throw new IllegalArgumentException(
                                    "gzip distance too far");
                        }
                        if (outLen + length > cap) {
                            throw new IllegalArgumentException(
                                    "gzip too large");
                        }
                        out = ensureCapacity(out, outLen + length,
                                cap);
                        for (int i = 0; i < length; i++) {
                            out[outLen] = out[outLen - dist];
                            outLen++;
                        }
                    }
                }
            } else {
                throw new IllegalArgumentException(
                        "gzip reserved block");
            }
            if (bfinal == 1) break;
        }
        bits.finishZeroPadding();
        byte[] body = new byte[outLen];
        System.arraycopy(out, 0, body, 0, outLen);
        return body;
    }
    private static byte[] ensureCapacity(byte[] out, int need,
                                         int cap) {
        if (need <= out.length) return out;
        int size = out.length == 0 ? 8192 : out.length;
        while (size < need) {
            size = size > cap / 2 ? cap : size * 2;
            if (size >= need) break;
            if (size == cap) break;
        }
        byte[] next = new byte[Math.max(size, need)];
        System.arraycopy(out, 0, next, 0, out.length);
        return next;
    }
    /** LSB-first DEFLATE bit reader with strict padding. */
    private static final class DeflateBits {
        private final byte[] in;
        private final int end;
        private int pos;
        private int bitPos;
        DeflateBits(byte[] in, int off, int len) {
            this.in = in;
            this.pos = off;
            this.end = off + len;
        }
        int read(int count) {
            int value = 0;
            for (int i = 0; i < count; i++) {
                if (pos >= end) {
                    throw new IllegalArgumentException(
                            "gzip truncated");
                }
                int bit = (in[pos] >> bitPos) & 1;
                value |= bit << i;
                if (++bitPos == 8) {
                    bitPos = 0;
                    pos++;
                }
            }
            return value;
        }
        /** Discard bits to the byte boundary; they must be 0. */
        void alignZeroPadding() {
            if (bitPos == 0) return;
            if (pos >= end) {
                throw new IllegalArgumentException(
                        "gzip truncated");
            }
            int mask = (0xff << bitPos) & 0xff;
            if ((in[pos] & mask) != 0) {
                throw new IllegalArgumentException(
                        "gzip stored padding");
            }
            bitPos = 0;
            pos++;
        }
        int readByteAligned() {
            if (bitPos != 0 || pos >= end) {
                throw new IllegalArgumentException(
                        "gzip truncated");
            }
            return in[pos++] & 0xff;
        }
        /** The stream ends here: final padding bits are zero
         *  and no byte follows inside the gzip body. */
        void finishZeroPadding() {
            if (bitPos != 0) {
                if (pos >= end) {
                    throw new IllegalArgumentException(
                            "gzip truncated");
                }
                int mask = (0xff << bitPos) & 0xff;
                if ((in[pos] & mask) != 0) {
                    throw new IllegalArgumentException(
                            "gzip final padding");
                }
                pos++;
                bitPos = 0;
            }
            if (pos != end) {
                throw new IllegalArgumentException(
                        "gzip trailing data");
            }
        }
    }
    /** Canonical Huffman code; oversubscribed lists and
     *  incomplete lists are refused, except the distance
     *  code's single one-bit code (or an empty distance list
     *  no match ever reads). */
    private static final class Huffman {
        private final int[] counts = new int[16];
        private final int[] symbols;
        private final boolean empty;
        Huffman(int[] lens, boolean distance) {
            int total = 0;
            int maxLen = 0;
            for (int len : lens) {
                if (len < 0 || len > 15) {
                    throw new IllegalArgumentException(
                            "gzip code length");
                }
                if (len > 0) {
                    counts[len]++;
                    total++;
                    if (len > maxLen) maxLen = len;
                }
            }
            empty = total == 0;
            if (empty) {
                if (!distance) {
                    throw new IllegalArgumentException(
                            "gzip incomplete code");
                }
                symbols = new int[0];
                return;
            }
            // Kraft check: left counts free slots per length.
            int left = 1;
            for (int len = 1; len <= 15; len++) {
                left <<= 1;
                left -= counts[len];
                if (left < 0) {
                    throw new IllegalArgumentException(
                            "gzip oversubscribed code");
                }
            }
            boolean singleOneBit = total == 1 && maxLen == 1;
            if (left > 0 && !(distance && singleOneBit)) {
                throw new IllegalArgumentException(
                        "gzip incomplete code");
            }
            int[] offsets = new int[16];
            for (int len = 1; len < 15; len++) {
                offsets[len + 1] = offsets[len] + counts[len];
            }
            symbols = new int[total];
            for (int sym = 0; sym < lens.length; sym++) {
                if (lens[sym] > 0) {
                    symbols[offsets[lens[sym]]++] = sym;
                }
            }
        }
        int decode(DeflateBits bits) {
            if (empty) {
                throw new IllegalArgumentException(
                        "gzip distance code absent");
            }
            int code = 0;
            int first = 0;
            int index = 0;
            for (int len = 1; len <= 15; len++) {
                code |= bits.read(1);
                int count = counts[len];
                if (code - first < count) {
                    return symbols[index + (code - first)];
                }
                index += count;
                first = (first + count) << 1;
                code <<= 1;
            }
            throw new IllegalArgumentException(
                    "gzip invalid code");
        }
    }
    /** AI gzip rule unified with Windows: only a strict
     *  empty gzip member stands; a non-empty gzip body, an
     *  empty byte array under a gzip header, and any corrupt
     *  member refuse. */
    static boolean isValidEmptyGzip(byte[] in) {
        try {
            return gunzipStrict(in, 0).length == 0;
        } catch (Exception e) {
            return false;
        }
    }
    static byte[] gunzipStrict(byte[] in, int cap) throws Exception {
        if (in == null || in.length < 18 || cap < 0) {
            throw new IllegalArgumentException("gzip short");
        }
        if ((in[0] & 0xff) != 0x1f || (in[1] & 0xff) != 0x8b
                || in[2] != 8) {
            throw new IllegalArgumentException("gzip header");
        }
        int flags = in[3] & 0xff;
        if ((flags & 0xe0) != 0) {
            throw new IllegalArgumentException("gzip flags");
        }
        int pos = 10;
        if ((flags & 0x04) != 0) { // FEXTRA
            if (pos + 2 > in.length) throw new IllegalArgumentException("gzip extra");
            int xlen = (in[pos] & 0xff) | ((in[pos + 1] & 0xff) << 8);
            pos += 2 + xlen;
            if (pos > in.length) throw new IllegalArgumentException("gzip extra");
        }
        if ((flags & 0x08) != 0) { // FNAME
            while (pos < in.length && in[pos] != 0) pos++;
            pos++;
        }
        if ((flags & 0x10) != 0) { // FCOMMENT
            while (pos < in.length && in[pos] != 0) pos++;
            pos++;
        }
        if ((flags & 0x02) != 0) { // FHCRC: low 16 bits of header CRC32
            if (pos + 2 > in.length) {
                throw new IllegalArgumentException("gzip fhcrc");
            }
            java.util.zip.CRC32 headerCrc = new java.util.zip.CRC32();
            headerCrc.update(in, 0, pos);
            int stored = (in[pos] & 0xff) | ((in[pos + 1] & 0xff) << 8);
            if (stored != (int) (headerCrc.getValue() & 0xffff)) {
                throw new IllegalArgumentException("gzip fhcrc");
            }
            pos += 2;
        }
        if (pos > in.length - 8) {
            throw new IllegalArgumentException("gzip truncated");
        }
        byte[] body = inflateStrict(in, pos, in.length - pos - 8,
                cap);
        long crc = (in[in.length - 8] & 0xffL)
                | ((in[in.length - 7] & 0xffL) << 8)
                | ((in[in.length - 6] & 0xffL) << 16)
                | ((in[in.length - 5] & 0xffL) << 24);
        long isize = (in[in.length - 4] & 0xffL)
                | ((in[in.length - 3] & 0xffL) << 8)
                | ((in[in.length - 2] & 0xffL) << 16)
                | ((in[in.length - 1] & 0xffL) << 24);
        java.util.zip.CRC32 check = new java.util.zip.CRC32();
        check.update(body);
        if (check.getValue() != crc
                || (body.length & 0xffffffffL) != isize) {
            throw new IllegalArgumentException("gzip checksum");
        }
        return body;
    }
    static final class AiDecision {
        boolean ok, approved;
        int score;
        final List<String> reasons = new ArrayList<String>();
    }
    /** Strict provider-decision parse: decision must be exactly
     *  approved|rejected, score an integer 0..100, reasons a list of
     *  strings. Anything malformed is ok=false and the caller falls
     *  back to the local decision. */
    static AiDecision parseAiDecision(String text) {
        AiDecision out = new AiDecision();
        try {
            if (text == null) return out;
            // The whole text is one JSON object: no prose
            // prefix, no markdown fence, no suffix. Json.parse
            // already refuses trailing content; a leading
            // non-brace refuses here.
            String trimmed = text.trim();
            if (!trimmed.startsWith("{")
                    || !trimmed.endsWith("}")) return out;
            Object parsed = Json.parse(trimmed);
            if (!(parsed instanceof Map)) return out;
            Map<String, Object> m = Json.obj(parsed);
            // Exactly the three decision fields: an extra
            // field is a different protocol, never ignored.
            if (m.size() != 3 || !m.containsKey("decision")
                    || !m.containsKey("score")
                    || !m.containsKey("reasons")) return out;
            Object decision = m.get("decision");
            if (!"approved".equals(decision) && !"rejected".equals(decision)) {
                return out;
            }
            Object score = m.get("score");
            if (!(score instanceof Json.Num)
                    || !((Json.Num) score).integralLexeme) return out;
            double sv = ((Number) score).doubleValue();
            // Integral lexeme only (no 50.0, no 5e1), and
            // -0 is not a score spelling either.
            if (sv < 0 || sv > 100 || sv != Math.floor(sv)
                    || Double.doubleToRawLongBits(sv)
                        == Double.doubleToRawLongBits(-0.0)) {
                return out;
            }
            Object reasons = m.get("reasons");
            if (!(reasons instanceof List)) return out;
            // Over the cap refuses whole; a reason is never
            // silently truncated into a different reason.
            if (Json.arr(reasons).size() > 10) return out;
            List<String> raw = new ArrayList<String>();
            for (Object o : Json.arr(reasons)) {
                if (!(o instanceof String)) return out;
                if (((String) o).length() > 300) return out;
                raw.add((String) o);
            }
            out.approved = "approved".equals(decision);
            out.score = (int) sv;
            out.reasons.addAll(sanitizeAiReasons(raw));
            out.ok = true;
            return out;
        } catch (Exception e) {
            return new AiDecision();
        }
    }
    /** GitHub hosts an update may ever talk to, asset URLs and every
     *  redirect hop included. */
    static boolean isAllowedGithubHost(String host) {
        if (host == null) return false;
        String h = host.trim().toLowerCase(Locale.ROOT);
        return "api.github.com".equals(h) || "github.com".equals(h)
                || "objects.githubusercontent.com".equals(h)
                || "release-assets.githubusercontent.com".equals(h)
                || "media.githubusercontent.com".equals(h);
    }
    /** Initial update asset URL bound to this repository, the exact
     *  release tag and the exact asset name — not merely a GitHub
     *  host. Redirect hops stay host-constrained separately. */
    static boolean isReleaseAssetUrl(String url, String tag,
                                     String assetName) {
        if (url == null || tag == null || assetName == null) return false;
        String expected = "https://github.com/Ziad-Dev187/djn-proctor"
                + "/releases/download/" + encodePathSegment(tag)
                + "/" + encodePathSegment(assetName);
        return expected.equals(url);
    }
    /** The one SHA256SUMS line for exactly this asset name. Returns the
     *  lower-case hash, or null when the line is missing, duplicated,
     *  names a different asset, or the hash is not valid hex. */
    static boolean signingLineageAccepted(
            java.util.Collection<String> currentSigners,
            java.util.Collection<String> archiveSigners,
            java.util.Collection<String> archiveHistory) {
        if (currentSigners == null || archiveSigners == null
                || currentSigners.isEmpty()
                || archiveSigners.isEmpty()) return false;
        java.util.Set<String> current =
                new HashSet<String>(currentSigners);
        java.util.Set<String> archive =
                new HashSet<String>(archiveSigners);
        if (current.equals(archive)) return true;
        if (archiveHistory == null) return false;
        return new HashSet<String>(archiveHistory)
                .containsAll(current);
    }
    static String parseSha256Sums(String sums, String assetName) {
        // Strict, unified with Windows: at most 1 MiB / 4096 lines,
        // one leading BOM, CRLF or LF (one final CR), names 5..128
        // of [A-Za-z0-9._-], starting alphanumeric, no trailing dot,
        // no "..", no case-insensitive duplicates.
        if (sums == null || assetName == null) return null;
        if (utf8Length(sums) > 1024L * 1024L) return null;
        String body = sums.startsWith("\ufeff")
                ? sums.substring(1) : sums;
        if (body.indexOf('\ufeff') >= 0 || body.isEmpty()) return null;
        if (body.endsWith("\n")) {
            body = body.substring(0, body.length() - 1);
            if (body.endsWith("\r")) {
                body = body.substring(0, body.length() - 1);
            }
        }
        if (body.isEmpty() || body.endsWith("\n")
                || body.endsWith("\r")) return null;
        String[] lines = body.split("\n", -1);
        if (lines.length > 4096) return null;
        String found = null;
        java.util.Set<String> seen = new HashSet<String>();
        for (String rawLine : lines) {
            String line = rawLine;
            if (line.endsWith("\r")) {
                line = line.substring(0, line.length() - 1);
            }
            if (line.length() < 71 || line.indexOf('\r') >= 0) {
                return null;
            }
            for (int i = 0; i < 64; i++) {
                char c = line.charAt(i);
                if (!((c >= '0' && c <= '9')
                        || (c >= 'a' && c <= 'f'))) return null;
            }
            if (line.charAt(64) != ' '
                    || (line.charAt(65) != ' '
                        && line.charAt(65) != '*')) return null;
            String name = line.substring(66);
            if (name.length() < 5 || name.length() > 128
                    || name.endsWith(".") || name.contains("..")
                    || !seen.add(name.toLowerCase(Locale.ROOT))) {
                return null;
            }
            char first = name.charAt(0);
            if (!((first >= '0' && first <= '9')
                    || (first >= 'a' && first <= 'z')
                    || (first >= 'A' && first <= 'Z'))) return null;
            for (int i = 0; i < name.length(); i++) {
                char c = name.charAt(i);
                if (!((c >= '0' && c <= '9')
                        || (c >= 'a' && c <= 'z')
                        || (c >= 'A' && c <= 'Z')
                        || c == '.' || c == '_' || c == '-')) {
                    return null;
                }
            }
            if (name.equals(assetName)) found = line.substring(0, 64);
        }
        return found;
    }
    /** The URL exactly as it will be contacted, safe to show in the
     *  consent text: bidi/format stripped, and a Unicode (IDN) host
     *  shown together with its punycode form so look-alike domains
     *  cannot pass as the real provider. Returns "" for no URL. */
    static String displayUrlForConsent(String url) {
        if (url == null || url.isEmpty()) return "";
        String clean = stripBidiControls(url).replace(" ", "");
        try {
            // URI.getHost() is null for Unicode hosts, so take the
            // authority apart by hand.
            String host = null;
            int schemeEnd = clean.indexOf("://");
            if (schemeEnd >= 0) {
                String rest = clean.substring(schemeEnd + 3);
                int end = rest.length();
                for (char sep : new char[]{'/', ':', '?', '#'}) {
                    int at = rest.indexOf(sep);
                    if (at >= 0 && at < end) end = at;
                }
                host = rest.substring(0, end);
                int atSign = host.lastIndexOf('@');
                if (atSign >= 0) host = host.substring(atSign + 1);
            }
            if (host != null) {
                boolean ascii = true;
                for (int i = 0; i < host.length(); i++) {
                    if (host.charAt(i) > 0x7f) ascii = false;
                }
                if (!ascii) {
                    String puny = java.net.IDN.toASCII(host,
                            java.net.IDN.ALLOW_UNASSIGNED);
                    return clean + " (" + puny + ")";
                }
            }
        } catch (Exception ignored) { }
        return clean;
    }
    /** A custom base URL applies only to OpenAI-compatible. */
    static String effectiveAiBase(String provider, String customBase, String defaultBase) {
        if ("openai-compatible".equals(provider) && customBase != null
                && !customBase.trim().isEmpty()) {
            String base = canonicalAiBaseUrl(customBase);
            if (base == null) throw new IllegalArgumentException("ai base url");
            return base;
        }
        return defaultBase;
    }
    static String encodePathSegment(String value) {
        StringBuilder out = new StringBuilder();
        for (byte b : (value == null ? "" : value).getBytes(StandardCharsets.UTF_8)) {
            int c = b & 0xff;
            boolean unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
            if (unreserved) out.append((char) c);
            else out.append(String.format(Locale.US, "%%%02X", c));
        }
        return out.toString();
    }
    /** Compares strict x.y.z versions: no v, no spaces, no
     *  suffix. Throws on anything unparseable. */
    static int compareVersions(String a, String b) {
        String[] pa = versionParts(a);
        String[] pb = versionParts(b);
        int n = Math.max(pa.length, pb.length);
        for (int i = 0; i < n; i++) {
            long va = i < pa.length ? Long.parseLong(pa[i]) : 0;
            long vb = i < pb.length ? Long.parseLong(pb[i]) : 0;
            if (va != vb) return va < vb ? -1 : 1;
        }
        return 0;
    }
    private static String[] versionParts(String v) {
        // Strict release-tag form, unified: exactly x.y.z, no v,
        // no surrounding spaces, no leading zeros, no prerelease
        // or build suffix, each component at most nine digits.
        if (v == null || v.length() > 32
                || !v.matches("(0|[1-9][0-9]{0,8})\\.(0|[1-9][0-9]{0,8})"
                        + "\\.(0|[1-9][0-9]{0,8})")) {
            throw new IllegalArgumentException("version");
        }
        return v.split("\\.");
    }
    /** Basename-only, conservative APK asset name; null when unsafe. */
    static String sanitizeApkAssetName(String name) {
        if (name == null) return null;
        String base = name.trim().replace('\\', '/');
        int slash = base.lastIndexOf('/');
        if (slash >= 0) base = base.substring(slash + 1);
        if (base.length() < 5 || base.length() > 128) return null;
        if (!base.toLowerCase(Locale.ROOT).endsWith(".apk")) return null;
        if (base.contains("..")) return null;
        if (!base.matches("[A-Za-z0-9][A-Za-z0-9._-]*")) return null;
        // A version suffix, when present, is exactly x.y.z:
        // djn-proctor.apk and djn-proctor-1.2.3.apk pass,
        // djn-proctor-1.2.apk and djn-proctor-1.2.3.4.apk do not.
        String stem = base.substring(0, base.length() - 4);
        java.util.regex.Matcher vm = java.util.regex.Pattern.compile(
                ".*[-_v]([0-9]+(?:\\.[0-9]+)+)$").matcher(stem);
        if (vm.matches()
                && !vm.group(1).matches(
                        "(0|[1-9][0-9]{0,8})\\.(0|[1-9][0-9]{0,8})"
                                + "\\.(0|[1-9][0-9]{0,8})")) {
            return null;
        }
        return base;
    }
    static boolean isValidDndFilter(int filter) {
        // NotificationManager INTERRUPTION_FILTER_ALL..ALARMS.
        // UNKNOWN (0) is a read failure, never a state to save,
        // apply or restore.
        return filter >= 1 && filter <= 4;
    }
    static boolean shouldRestoreDnd(boolean dndApplied, int priorFilter) {
        return dndApplied && isValidDndFilter(priorFilter);
    }
    /** Pending DND restore decision. "restore": the current filter
     *  is still the session filter, put the prior one back.
     *  "clear": nothing to do (already at the prior filter, the user
     *  changed it by hand since, the pending record is invalid, or
     *  the restore-due timestamp is stale/future-dated, so an old
     *  filter is never imposed). "wait": the current filter reads
     *  UNKNOWN, retry later. dueAt is when the restore became due
     *  (session close); 0 means a crash left it before close, and
     *  the current-filter check alone decides. */
    static String dndRestoreDecision(int pendingFilter, int appliedFilter,
                                     long dueAt, long now,
                                     int currentFilter) {
        if (!isValidDndFilter(pendingFilter)) return "clear";
        if (!isValidDndFilter(currentFilter)) return "wait";
        if (currentFilter == pendingFilter) return "clear";
        if (isValidDndFilter(appliedFilter)) {
            // Our session filter is still applied: restore it even
            // when the wall clock was turned back past the due time
            // or the record is old. A different current filter is
            // the user's own change and is never overwritten.
            return currentFilter == appliedFilter ? "restore" : "clear";
        }
        if (dueAt > now + 5 * MIN) return "wait";
        if (dueAt > 0 && now - dueAt > 7 * DAY) return "clear";
        return "restore";
    }
    /** Pending-export lifetime: one hour, a small future clock skew
     *  tolerated, anything further in the future refused, and the
     *  byte length must fit the backup ceiling. */
    static boolean pendingExportValid(long createdAt, long now,
                                      long length) {
        if (length <= 0 || length > MAX_BACKUP_BYTES) return false;
        if (createdAt > now) return false;
        return now - createdAt <= 60 * MIN;
    }
    /** Read timeout for the next socket read: whatever remains of
     *  the overall deadline, never a fresh full timeout per read. */
    static int remainingTimeoutMs(long deadlineMono, long nowMono) {
        // Both instants are monotonic nanoseconds (System.nanoTime);
        // the result is milliseconds, rounded up so a live deadline
        // never reads as already expired.
        long leftNs = deadlineMono - nowMono;
        if (leftNs <= 0) return 0;
        long leftMs = (leftNs + 999_999L) / 1_000_000L;
        return (int) Math.min(leftMs, Integer.MAX_VALUE);
    }
    /** Reads a stream fully with a hard cap and no memory doubling:
     *  a known declared size allocates exactly once (plus one probe
     *  byte), an unknown size assembles chunk buffers once. Throws
     *  when the cap is exceeded or the declared size lies upward. */
    static byte[] readBounded(java.io.InputStream in, int maxBytes,
                              long declaredSize) throws java.io.IOException {
        if (declaredSize > maxBytes) {
            throw new java.io.IOException("file too large");
        }
        // Chunked assembly with one reused buffer: a declared size
        // never sizes a speculative allocation (a hostile provider
        // declaring 64 MiB for a 3-byte file allocates nothing like
        // it), and a zero-byte read is a broken stream, refused
        // instead of looping forever.
        java.util.List<byte[]> chunks = new ArrayList<byte[]>();
        byte[] chunk = new byte[64 * 1024];
        int total = 0;
        while (true) {
            int want = chunk.length;
            if (declaredSize >= 0) {
                long left = declaredSize + 1 - total;
                if (left <= 0) {
                    throw new java.io.IOException(
                            "file larger than declared");
                }
                want = (int) Math.min(want, left);
            } else if (total > maxBytes) {
                throw new java.io.IOException("file too large");
            }
            int n = in.read(chunk, 0, want);
            if (n < 0) break;
            if (n == 0) throw new java.io.IOException("stream stalled");
            total += n;
            if (declaredSize >= 0 && total > declaredSize) {
                throw new java.io.IOException("file larger than declared");
            }
            if (total > maxBytes) throw new java.io.IOException("file too large");
            chunks.add(java.util.Arrays.copyOf(chunk, n));
        }
        byte[] out = new byte[total];
        int off = 0;
        for (byte[] c : chunks) {
            System.arraycopy(c, 0, out, off, c.length);
            off += c.length;
        }
        return out;
    }
    // Window decisions for the blocking service, pure so the
    // PiP/split/system-door matrix is JVM-tested. Types mirror
    // AccessibilityWindowInfo: application 1, input method 2,
    // system 3, accessibility overlay 4, split divider 5,
    // magnification overlay 6.
    /** Exact OEM system-door packages (control centre, sidebar,
     *  edge panel, game space, power keeper): each is a door to
     *  other apps or to stopping the blocker, none is a dialer,
     *  emergency or IME package. */
    private static final java.util.Set<String> OEM_DOOR_PACKAGES =
            new HashSet<String>(java.util.Arrays.asList(
                    "com.miui.controlcenter",
                    "com.xiaomi.controlcenter",
                    "com.miui.powerkeeper",
                    "com.miui.gamebooster",
                    "com.xiaomi.gamebooster",
                    "com.samsung.android.app.cocktailbarservice",
                    "com.samsung.android.game.gametools",
                    "com.samsung.android.game.gamehome",
                    "com.huawei.systemmanager",
                    "com.hihonor.systemmanager",
                    "com.honor.systemmanager",
                    "com.coloros.smartsidebar",
                    "com.oplus.smartsidebar",
                    "com.oppo.smartsidebar",
                    "com.oneplus.smartsidebar",
                    "com.realme.smartsidebar",
                    "com.vivo.smartsidebar",
                    "com.iqoo.smartsidebar",
                    "com.coloros.gamebooster",
                    "com.oplus.gamebooster",
                    "com.vivo.gamebooster",
                    "com.transsion.smartsidebar",
                    "com.infinix.smartsidebar",
                    "com.tecno.smartsidebar",
                    "com.asus.gamebooster",
                    "com.sonyericsson.gamebooster"));
    private static boolean isOemSystemPrefix(String lowPkg) {
        return lowPkg.startsWith("com.oem.")
                || lowPkg.startsWith("com.miui.")
                || lowPkg.startsWith("com.xiaomi.")
                || lowPkg.startsWith("com.samsung.")
                || lowPkg.startsWith("com.huawei.")
                || lowPkg.startsWith("com.honor.")
                || lowPkg.startsWith("com.hihonor.")
                || lowPkg.startsWith("com.coloros.")
                || lowPkg.startsWith("com.oplus.")
                || lowPkg.startsWith("com.oppo.")
                || lowPkg.startsWith("com.oneplus.")
                || lowPkg.startsWith("com.realme.")
                || lowPkg.startsWith("com.vivo.")
                || lowPkg.startsWith("com.iqoo.")
                || lowPkg.startsWith("com.transsion.")
                || lowPkg.startsWith("com.infinix.")
                || lowPkg.startsWith("com.tecno.")
                || lowPkg.startsWith("com.itel.")
                || lowPkg.startsWith("com.asus.")
                || lowPkg.startsWith("com.lge.")
                || lowPkg.startsWith("com.motorola.")
                || lowPkg.startsWith("com.sonyericsson.")
                || lowPkg.startsWith("com.sonymobile.")
                || lowPkg.equals("com.android.systemui")
                || lowPkg.startsWith("com.android.");
    }
    /** A real SystemUI package: the AOSP name, Samsung's, or an
     *  OEM-prefixed *.systemui. A fake com.evil.systemui grants
     *  no volume/keyguard door. */
    private static boolean isSystemUiPackage(String pkg) {
        if ("com.android.systemui".equals(pkg)) return true;
        String low = pkg.toLowerCase(Locale.ROOT);
        return low.endsWith(".systemui") && isOemSystemPrefix(low);
    }
    /** ApplicationInfo flags that mark an actual system
     *  package (FLAG_SYSTEM, FLAG_UPDATED_SYSTEM_APP). A
     *  user-installed package that merely claims a dialer,
     *  incall or SystemUI name carries neither. */
    static boolean isSystemPackageFlags(int flags) {
        return (flags & (1 | 128)) != 0;
    }
    /** PackageManager.SIGNATURE_MATCH: the package is signed
     *  with the platform key. */
    static boolean isPlatformSignatureMatch(int result) {
        return result == 0;
    }
    static final int WINDOW_IGNORE = 0;
    static final int WINDOW_PASS = 1;
    static final int WINDOW_BLOCK = 2;
    static final int WINDOW_DOOR = 3;
    static final int WINDOW_EMERGENCY_DOOR = 4;
    static int windowDecision(int windowType, String pkg, String className,
                              String ownPackage, boolean dialer,
                              boolean defaultBlocked, boolean userBlocked,
                              boolean allowed) {
        return windowDecision(windowType, pkg, className, ownPackage,
                dialer, defaultBlocked, userBlocked, allowed, false);
    }
    static int windowDecision(int windowType, String pkg, String className,
                              String ownPackage, boolean dialer,
                              boolean defaultBlocked, boolean userBlocked,
                              boolean allowed,
                              boolean emergencyCallFullscreen) {
        return windowDecision(windowType, pkg, className, ownPackage,
                dialer, defaultBlocked, userBlocked, allowed,
                emergencyCallFullscreen, emergencyCallFullscreen);
    }
    static int windowDecision(int windowType, String pkg, String className,
                              String ownPackage, boolean dialer,
                              boolean defaultBlocked, boolean userBlocked,
                              boolean allowed,
                              boolean emergencyCallFullscreen,
                              boolean fullscreenOrFocused) {
        // No system-package fact supplied: name alone grants
        // no door. Callers that can prove the package is an
        // actual system package use the full form.
        return windowDecision(windowType, pkg, className, ownPackage,
                dialer, defaultBlocked, userBlocked, allowed,
                emergencyCallFullscreen, fullscreenOrFocused, false);
    }
    static int windowDecision(int windowType, String pkg, String className,
                              String ownPackage, boolean dialer,
                              boolean defaultBlocked, boolean userBlocked,
                              boolean allowed,
                              boolean emergencyCallFullscreen,
                              boolean fullscreenOrFocused,
                              boolean systemPackage) {
        if (pkg == null) return WINDOW_IGNORE;
        String cls = className == null ? ""
                : className.toLowerCase(Locale.ROOT);
        // Type filtering comes before the dialer package check: an
        // IME, split divider, magnification or system/overlay window
        // that happens to carry a dialer package is not the phone
        // door and must never hide the blocker.
        if (windowType == 2) {
            // A blocked IME package blocks; an ordinary IME is
            // ignored so typing in allowed fields still works.
            if ((defaultBlocked || userBlocked) && !allowed) {
                return WINDOW_BLOCK;
            }
            return WINDOW_IGNORE;
        }
        if (windowType == 5 || windowType == 6) {
            return WINDOW_IGNORE; // split divider, magnification
        }
        if (pkg.equals(ownPackage)) {
            return windowType == 1 ? WINDOW_PASS : WINDOW_IGNORE;
        }
        // An explicitly allowed application window passes over
        // class-name heuristics (sidebar/quicksettings and
        // kin): only exact known doors and the default-blocked
        // set still block it.
        String lowPkgEarly = pkg.toLowerCase(Locale.ROOT);
        if (allowed && windowType == 1 && !defaultBlocked
                && !userBlocked
                && (!systemPackage
                    || (!OEM_DOOR_PACKAGES.contains(pkg)
                        && !"com.android.systemui".equals(pkg)
                        && !isSystemUiPackage(pkg)
                        && !isOemSystemPrefix(lowPkgEarly)))
                && !"com.android.intentresolver".equals(pkg)
                && !lowPkgEarly.contains("intentresolver")
                && !cls.contains("resolveractivity")
                && !cls.contains("chooseractivity")) {
            return WINDOW_PASS;
        }
        // The phone always passes, as the UI promises: a real
        // dialer application window is a door whatever the lists
        // say. Non-application windows carrying a dialer package
        // were filtered above and never become the phone door.
        if ("com.android.intentresolver".equals(pkg)
                || lowPkgEarly.contains("intentresolver")
                || cls.contains("resolveractivity")
                || cls.contains("chooseractivity")) {
            return WINDOW_BLOCK;
        }
        if (windowType == 1 && isEmergencyCallWindow(pkg, className,
                windowType, emergencyCallFullscreen,
                fullscreenOrFocused, systemPackage)) {
            return WINDOW_EMERGENCY_DOOR;
        }
        if (windowType == 1 && dialer && systemPackage) {
            return WINDOW_DOOR;
        }
        boolean blockedDialer = false;
        // Trusted incallui small/unfocused: at most a door, never
        // emergency, so a blocked window beside it still wins.
        if (windowType == 1 && systemPackage
                && TRUSTED_INCALL_PACKAGES.contains(pkg)) {
            return fullscreenOrFocused ? WINDOW_DOOR : WINDOW_PASS;
        }
        // Unknown OEM in-call UI (package or class names it): a
        // full-screen or focused application window is a phone
        // door; a small unfocused one passes like any window.
        // It is never the emergency door: that needs a trusted
        // package below.
        if (windowType == 1 && systemPackage && !dialer
                && !defaultBlocked && !userBlocked
                && (pkg.toLowerCase(Locale.ROOT).contains("incall")
                        || pkg.toLowerCase(Locale.ROOT).contains("callui")
                        || pkg.toLowerCase(Locale.ROOT).contains("dialer")
                        || cls.contains("incall")
                        || cls.contains("callui")
                        || cls.contains("dialer"))) {
            return fullscreenOrFocused ? WINDOW_DOOR : WINDOW_PASS;
        }
        // OEM system doors, whatever window type they report:
        // OPlus Quick Settings (type 3), MIUI control center
        // (type 1), the system chooser (type 1), and an unknown
        // type carrying a Quick Settings class. None passes as a
        // bypass; the aggregate still lets an emergency door win.
        boolean qsClass = cls.contains("quicksettings")
                || cls.contains("qs.") || cls.contains(".qs")
                || cls.contains("controlcenter")
                || cls.contains("notificationshade")
                || cls.contains("shadewindow");
        String lowPkg = pkg.toLowerCase(Locale.ROOT);
        // Documented OEM system-door packages: control centres,
        // smart sidebars / edge panels, game spaces and power
        // keepers are all doors to the app drawer or to killing
        // the blocker. Exact package names only; a look-alike
        // user package with a similar name is not blocked here.
        if (windowType == 1 && (defaultBlocked || userBlocked)
                && (lowPkg.contains("incall")
                        || lowPkg.contains("callui")
                        || lowPkg.contains("dialer")
                        || cls.contains("incall")
                        || cls.contains("callui")
                        || cls.contains("dialer"))) {
            return WINDOW_BLOCK;
        }
        if (allowed && windowType == 1 && !defaultBlocked
                && (!systemPackage
                    || (!OEM_DOOR_PACKAGES.contains(pkg)
                        && !"com.android.systemui".equals(pkg)
                        && !isSystemUiPackage(pkg)
                        && !isOemSystemPrefix(lowPkg)))) {
            return WINDOW_PASS;
        }
        if ((systemPackage && OEM_DOOR_PACKAGES.contains(pkg))
                || "com.android.intentresolver".equals(pkg)
                || lowPkg.contains("intentresolver")
                || cls.contains("resolveractivity")
                || cls.contains("chooseractivity")) {
            return WINDOW_BLOCK;
        }
        // OEM-prefixed system surfaces by class: sidebar, power
        // menu, recents, screenshot toolbar and floating ball
        // classes block only under a known OEM/system prefix, so
        // a user app that merely names a class SidebarActivity
        // still passes unless the user listed it.
        if (systemPackage && isOemSystemPrefix(lowPkg)
                && (cls.contains("smartsidebar")
                        || cls.contains("sidebar")
                        || cls.contains("edgepanel")
                        || cls.contains("cocktailbar")
                        || cls.contains("powermenu")
                        || cls.contains("globalactions")
                        || cls.contains("recents")
                        || cls.contains("screenshot")
                        || cls.contains("floatingball")
                        || cls.contains("gamebooster")
                        || cls.contains("gamespace")
                        || cls.contains("controlcenter")
                        || cls.contains("quicksettings"))) {
            return WINDOW_BLOCK;
        }
        if ((cls.contains("volumepanel")
                || cls.contains("volumedialog")
                || cls.contains("keyguard"))
                && systemPackage && isSystemUiPackage(pkg)) {
            return (windowType != 1 || fullscreenOrFocused)
                    ? WINDOW_DOOR : WINDOW_IGNORE;
        }
        boolean panelClass = cls.contains("panelview")
                || cls.contains("notificationpanel");
        if (panelClass && !cls.contains("volumepanel")
                && (pkg.endsWith(".systemui")
                        || "com.samsung.android.systemui".equals(pkg)
                        || windowType == 1)) {
            return WINDOW_BLOCK;
        }
        if (qsClass) {
            return WINDOW_BLOCK;
        }
        if (systemPackage && "com.android.systemui".equals(pkg)) {
            if (cls.contains("quicksettings") || cls.contains("qs.")
                    || cls.contains(".qs") || cls.contains("controlcenter")
                    || cls.contains("notificationshade")
                    || cls.contains("shadewindow")) {
                return WINDOW_BLOCK; // doors to disabling the blocker
            }
            if (cls.contains("panelview")
                    || cls.contains("notificationpanel")) {
                return WINDOW_BLOCK;
            }
            if (cls.contains("volumedialog") || cls.contains("volumepanel")
                    || cls.contains("keyguard")) {
                return (windowType != 1 || fullscreenOrFocused)
                        ? WINDOW_DOOR : WINDOW_IGNORE;
            }
            if (cls.contains("incall") || cls.contains("callui")) {
                if (defaultBlocked || userBlocked) return WINDOW_BLOCK;
                return fullscreenOrFocused ? WINDOW_DOOR : WINDOW_IGNORE;
            }
            return WINDOW_IGNORE; // status/navigation bars and the rest
        }
        if (dialer && systemPackage) {
            if (windowType != 1) return WINDOW_IGNORE;
            return WINDOW_DOOR;
        }
        if (windowType == 3 || windowType == 4) {
            // System/alert/accessibility-overlay windows: a blocked
            // app's floating window blocks; anything else (system
            // dialogs, other overlays) must not hide the blocker.
            if (defaultBlocked || (userBlocked && !allowed)) {
                return WINDOW_BLOCK;
            }
            return WINDOW_IGNORE;
        }
        if (systemPackage && isSystemUiPackage(pkg)
                && !fullscreenOrFocused) {
            return WINDOW_IGNORE;
        }
        if (defaultBlocked) return WINDOW_BLOCK;
        if (userBlocked && !allowed) return WINDOW_BLOCK;
        return WINDOW_PASS;
    }
    /** An actual emergency call: the one door that wins over a
     *  visible blocked window. Height (94% counts) and focus do
     *  not disqualify an identified emergency-call window; the
     *  overlay must never cover it. A regular dialer/in-call
     *  window without the emergency class is only a door. */
    /** Trusted call packages, exact names only: a fake
     *  *.incallui / dialer / systemui suffix grants no door.
     *  Samsung's real incallui is listed. */
    static final java.util.Set<String> TRUSTED_CALL_PACKAGES =
            new HashSet<String>(java.util.Arrays.asList(
                    "com.android.dialer",
                    "com.google.android.dialer",
                    "com.samsung.android.dialer",
                    "com.android.server.telecom",
                    "com.android.incallui",
                    "com.samsung.android.incallui"));
    private static final java.util.Set<String> TRUSTED_INCALL_PACKAGES =
            new HashSet<String>(java.util.Arrays.asList(
                    "com.android.server.telecom",
                    "com.android.incallui",
                    "com.samsung.android.incallui"));
    static boolean isEmergencyCallWindow(String pkg, String className,
                                         int windowType,
                                         boolean fullscreen,
                                         boolean focused) {
        return isEmergencyCallWindow(pkg, className, windowType,
                fullscreen, focused, false);
    }
    static boolean isEmergencyCallWindow(String pkg, String className,
                                         int windowType,
                                         boolean fullscreen,
                                         boolean focused,
                                         boolean systemPackage) {
        // The emergency door is granted by package identity,
        // not by name: only an actual system package counts.
        if (pkg == null || windowType != 1 || !systemPackage) {
            return false;
        }
        // Trusted in-call UI is an emergency door only fullscreen
        // or with a proven emergency class below; a small
        // unfocused incallui must not hide the overlay.
        // Regular fullscreen incall is only a door (handled by the
        // caller); emergency requires the proven class below.
        String cls = className == null ? ""
                : className.toLowerCase(Locale.ROOT);
        // Exact token only: EmergencyCallActivity counts,
        // NotEmergencyFake / emergencyx do not.
        boolean emergencyClass = false;
        for (String token : cls.split("[^a-z0-9]+")) {
            if (token.startsWith("emergency")
                    && (token.length() == 9
                            || token.substring(9).startsWith("call")
                            || token.substring(9).startsWith("dial")
                            || token.substring(9).startsWith("activity")
                            || token.substring(9).startsWith("ui"))) {
                emergencyClass = true;
                break;
            }
        }
        if (emergencyClass) {
            return TRUSTED_CALL_PACKAGES.contains(pkg)
                    || "com.android.systemui".equals(pkg);
        }
        // Ordinary fullscreen/focused incall is only a door,
        // never the emergency door that beats a blocked window.
        return false;
    }
    /** One decision over every visible window: a visible blocked
     *  window (split/PiP/freeform, Quick Settings included) beats
     *  a phone/call door beside it; only an actual full-screen
     *  emergency call beats the blocked window. */
    /** Every visible window ignored (SystemUI bars, IME, own
     *  overlay, divider): no judgeable application window. With
     *  the blocker overlay up that keeps the overlay and is not
     *  blindness; without it, it is blind. */
    static boolean onlyIgnoredDecisions(List<Integer> decisions) {
        if (decisions == null || decisions.isEmpty()) return false;
        for (Integer d : decisions) {
            if (d == null || d.intValue() != WINDOW_IGNORE) {
                return false;
            }
        }
        return true;
    }
    /** Boundary wake for alarm sessions past the scheduled cap:
     *  a minute before the next reminder, never in the past. */
    static long alarmBoundaryTick(long nextPlannedStart, long now) {
        long at = nextPlannedStart - 11 * MIN;
        return at > now ? at : now + MIN;
    }
    static final int MAX_SCHEDULED_ALARM_SESSIONS = 200;
    static final class AlarmPlan {
        final java.util.Set<String> sessionIds =
                new HashSet<String>();
        String boundarySessionId;
        long boundaryTick;
    }
    /** Which scheduled sessions carry alarms: the nearest ones
     *  with an alarm still in the future (plannedStart+30min
     *  missed alarm not yet past) inside the 8-day window, at
     *  most the cap. Past sessions never consume the cap: two
     *  hundred stale scheduled records must not starve every
     *  future session of its reminders. The boundary session is
     *  the first future one past the cap/window, woken by one
     *  tick before its reminder is due. */
    static AlarmPlan alarmPlan(List<Model.Session> sessions,
                               long now) {
        AlarmPlan plan = new AlarmPlan();
        List<Model.Session> future =
                new ArrayList<Model.Session>();
        if (sessions != null) {
            for (Model.Session s : sessions) {
                if (s != null && "scheduled".equals(s.state)
                        && s.plannedStart + 30 * MIN > now) {
                    future.add(s);
                }
            }
        }
        java.util.Collections.sort(future,
                new java.util.Comparator<Model.Session>() {
            @Override public int compare(Model.Session a,
                                         Model.Session b) {
                int c = Long.compare(a.plannedStart,
                        b.plannedStart);
                return c != 0 ? c
                        : String.valueOf(a.id).compareTo(
                                String.valueOf(b.id));
            }
        });
        for (Model.Session s : future) {
            if (s.plannedStart > now + 8 * DAY
                    || plan.sessionIds.size()
                            >= MAX_SCHEDULED_ALARM_SESSIONS) {
                if (plan.boundarySessionId == null) {
                    plan.boundarySessionId = s.id;
                    plan.boundaryTick = s.plannedStart
                            > now + 8 * DAY
                            ? s.plannedStart - 8 * DAY
                            : alarmBoundaryTick(s.plannedStart,
                                    now);
                }
                continue;
            }
            plan.sessionIds.add(s.id);
        }
        return plan;
    }
    /** Draft generation for a key: the highest generation of
     *  any cleared prefix that prefixes the key. Cleared
     *  prefixes may end in a dash (draft:exit-) while keys
     *  carry further colon segments (draft:exit-reason:<id>),
     *  so generation is matched by prefix, never by deriving
     *  one canonical prefix from the key. */
    static long draftGenerationFor(
            java.util.Map<String, Long> generations, String key) {
        long best = 0;
        if (generations != null && key != null) {
            for (java.util.Map.Entry<String, Long> e
                    : generations.entrySet()) {
                if (e.getKey() != null
                        && key.startsWith(e.getKey())
                        && e.getValue() != null) {
                    best = Math.max(best, e.getValue().longValue());
                }
            }
        }
        return best;
    }
    static boolean draftKeySuppressed(
            java.util.Set<String> suppressedPrefixes, String key) {
        if (suppressedPrefixes == null || key == null) return false;
        for (String prefix : suppressedPrefixes) {
            if (prefix != null && key.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }
    static int aggregateWindowDecision(List<Integer> decisions) {
        boolean block = false, door = false, pass = false;
        if (decisions != null) {
            for (Integer d : decisions) {
                if (d == null) continue;
                if (d == WINDOW_EMERGENCY_DOOR) return WINDOW_EMERGENCY_DOOR;
                if (d == WINDOW_BLOCK) block = true;
                else if (d == WINDOW_DOOR) door = true;
                else if (d == WINDOW_PASS) pass = true;
            }
        }
        if (block) return WINDOW_BLOCK;
        if (door) return WINDOW_DOOR;
        if (pass) return WINDOW_PASS;
        return WINDOW_IGNORE;
    }
    /** Ordered start refusal, so the message names the real reason:
     *  another live session, missing/archived area, empty goal,
     *  timing, list conflict, full record, service off, service
     *  enabled but not answering. Null means start may proceed. */
    static String startRefusalReason(boolean otherLive, boolean areaOk,
                                     boolean goalOk, boolean tooEarly,
                                     boolean checkinExpired,
                                     boolean listsConflict,
                                     boolean recordFull,
                                     boolean accessibilityOn,
                                     boolean heartbeatFresh) {
        return startRefusalReason(otherLive, areaOk, true, goalOk,
                tooEarly, checkinExpired, listsConflict, recordFull,
                accessibilityOn, heartbeatFresh);
    }
    static String startRefusalReason(boolean otherLive, boolean areaOk,
                                     boolean templateOk, boolean goalOk,
                                     boolean tooEarly,
                                     boolean checkinExpired,
                                     boolean listsConflict,
                                     boolean recordFull,
                                     boolean accessibilityOn,
                                     boolean heartbeatFresh) {
        if (otherLive) return "other_live";
        if (!areaOk) return "area";
        if (!templateOk) return "template";
        if (!goalOk) return "goal";
        if (tooEarly) return "too_early";
        if (checkinExpired) return "checkin_expired";
        if (listsConflict) return "lists_conflict";
        if (recordFull) return "record_full";
        if (!accessibilityOn) return "accessibility_off";
        if (!heartbeatFresh) return "heartbeat_stale";
        return null;
    }
    /** Busy variant: only the short document-replacement phase of
     *  an import may refuse a start, and it says so explicitly.
     *  Long operations (picker, AI, update, import verification)
     *  never block starting. */
    static String startRefusalReason(boolean otherLive, boolean areaOk,
                                     boolean templateOk, boolean goalOk,
                                     boolean tooEarly,
                                     boolean checkinExpired,
                                     boolean listsConflict,
                                     boolean recordFull,
                                     boolean accessibilityOn,
                                     boolean heartbeatFresh,
                                     boolean busy) {
        String base = startRefusalReason(otherLive, areaOk, templateOk,
                goalOk, tooEarly, checkinExpired, listsConflict,
                recordFull, accessibilityOn, heartbeatFresh);
        if (base != null) return base;
        return busy ? "busy" : null;
    }
    static boolean busyBlocksStart(String busyKind) {
        return "import_apply".equals(busyKind);
    }
    /** Tri-state integrity chain: verifying is never "intact". */
    static String chainState(boolean verifying, long brokenSeq) {
        if (brokenSeq >= 0) return "broken";
        return verifying ? "verifying" : "intact";
    }
    /** Heartbeat state for start gating and display: only a recent
     *  successful evaluation is fresh; repeated failures show. */
    static String heartbeatState(boolean connected, long lastMono,
                                 long nowMono, int failures) {
        return heartbeatState(connected, lastMono, nowMono, failures,
                false);
    }
    /** Blind: the service is connected and beating but sees no
     *  visible window to judge (second space, work profile,
     *  cloned app, secondary display, or a window list the OEM
     *  withholds). Blind is never fresh: it refuses a start and
     *  is recorded during a live session. */
    static String heartbeatState(boolean connected, long lastMono,
                                 long nowMono, int failures,
                                 boolean blind) {
        if (!connected) return "off";
        if (blind) return "blind";
        if (failures >= 3) return "failing";
        if (lastMono > 0 && nowMono - lastMono < 45_000L
                && nowMono >= lastMono) return "fresh";
        return "stale";
    }
    /** Last distraction attempt per package for dedup seeding
     *  after a restart: every package, not only the latest one. */
    static java.util.Map<String, Long> seedAttemptDedup(
            java.util.List<Model.Event> events, String sessionId,
            long now) {
        java.util.Map<String, Long> out =
                new java.util.LinkedHashMap<String, Long>();
        // Bound to one live session: no session, no seed. Attempts
        // from a previous session never suppress recording in the
        // next one.
        if (events == null || sessionId == null) return out;
        String want = normalizeGuidId(sessionId.trim());
        for (Model.Event e : events) {
            if (!"distraction_attempt".equals(e.type)
                    || e.detail == null
                    || !e.detail.startsWith("app=")) continue;
            if (!want.equals(normalizeGuidId(e.sessionId))) continue;
            if (e.at > now || now - e.at >= ATTEMPT_DEDUP_MS) continue;
            String pkg = e.detail.substring(4);
            Long cur = out.get(pkg);
            if (cur == null || e.at > cur.longValue()) {
                out.remove(pkg);
                out.put(pkg, e.at);
                while (out.size() > 256) {
                    java.util.Iterator<String> it =
                            out.keySet().iterator();
                    it.next(); it.remove();
                }
            }
        }
        return out;
    }
    /** Backup-passphrase creation warnings (warn, never refuse):
     *  comma-joined codes edge_space, space, bidi, nul, control.
     *  An ordinary internal space (a passphrase phrase) never
     *  warns; only edge whitespace and non-ASCII space chars do. */
    /** Edge-space for warnings/trim: Unicode spaces plus the C1
     *  controls and line/paragraph separators String.trim and
     *  Character.isWhitespace miss (NEL, DEL, U+2028/U+2029). */
    static boolean isEdgeSpaceCp(int cp) {
        return cp <= 0x20 || (cp >= 0x7f && cp <= 0x9f)
                || cp == 0x2028 || cp == 0x2029
                || Character.isWhitespace(cp)
                || Character.isSpaceChar(cp);
    }
    /** Largest end <= end that does not split a grapheme cluster:
     *  combining marks, variation selectors, skin tones, ZWJ
     *  sequences, keycaps and regional-indicator pairs stay with
     *  their base. */
    private static boolean isHangulJamoJoin(int prev, int next) {
        boolean prevL = (prev >= 0x1100 && prev <= 0x115f)
                || (prev >= 0xa960 && prev <= 0xa97c);
        boolean prevV = (prev >= 0x1160 && prev <= 0x11a7)
                || (prev >= 0xd7b0 && prev <= 0xd7c6);
        boolean nextV = (next >= 0x1160 && next <= 0x11a7)
                || (next >= 0xd7b0 && next <= 0xd7c6);
        boolean nextT = (next >= 0x11a8 && next <= 0x11ff)
                || (next >= 0xd7fb && next <= 0xd7ff);
        boolean nextL = (next >= 0x1100 && next <= 0x115f)
                || (next >= 0xa960 && next <= 0xa97c);
        boolean prevT = (prev >= 0x11a8 && prev <= 0x11ff)
                || (prev >= 0xd7fb && prev <= 0xd7ff);
        boolean prevLv = prev >= 0xac00 && prev <= 0xd7a3
                && (prev - 0xac00) % 28 == 0;
        boolean prevLvt = prev >= 0xac00 && prev <= 0xd7a3
                && (prev - 0xac00) % 28 != 0;
        boolean nextLv = next >= 0xac00 && next <= 0xd7a3;
        // GB6-GB8 whole: L x (L|V|LV|LVT), (V|LV) x (V|T),
        // (T|LVT) x T. A cut inside any jamo sequence backs
        // off whole, never leaving a separated jamo.
        return (prevL && (nextL || nextV || nextLv))
                || ((prevV || prevLv) && (nextV || nextT))
                || ((prevT || prevLvt) && nextT);
    }
    private static boolean isViramaCp(int cp) {
        switch (cp) {
            case 0x094d: case 0x09cd: case 0x0a4d: case 0x0acd:
            case 0x0b4d: case 0x0bcd: case 0x0c4d: case 0x0ccd:
            case 0x0d4d: case 0x0dca: case 0x17d1: case 0x17d3:
            case 0x1b45: case 0xa98b: case 0xa9c0: case 0xaaf6:
            case 0xeb48: case 0xeb49: case 0x11002: case 0x110b9:
            case 0x111c0: case 0x11241: case 0x11722: case 0x11932:
            case 0x11a47: case 0x11c3f: case 0x11d44: case 0x11d97:
            case 0x16af5: case 0x16b45: case 0x1e4ec:
                return true;
            default:
                return false;
        }
    }
    /** Grapheme Prepend class (GB9b): no break after it, so a
     *  cut that would strand a prepend (U+0D4E and kin) from
     *  the character it belongs to backs off over it. */
    private static boolean isPrependCp(int cp) {
        return (cp >= 0x0600 && cp <= 0x0605) || cp == 0x06dd
                || cp == 0x070f || cp == 0x0890 || cp == 0x0891
                || cp == 0x08e2 || cp == 0x0d4e || cp == 0x110bd
                || cp == 0x110cd
                || (cp >= 0x111c0 && cp <= 0x111c5)
                || cp == 0x111c9 || cp == 0x111cc
                || (cp >= 0x111d0 && cp <= 0x111d5);
    }
    private static boolean isLetterCp(int cp) {
        int type = unicode16Type(cp);
        return type == Character.UPPERCASE_LETTER
                || type == Character.LOWERCASE_LETTER
                || type == Character.TITLECASE_LETTER
                || type == Character.MODIFIER_LETTER
                || type == Character.OTHER_LETTER;
    }
    private static boolean isGraphemeExtender(int cp) {
        int type = unicode16Type(cp);
        return type == Character.NON_SPACING_MARK
                || type == Character.COMBINING_SPACING_MARK
                || type == Character.ENCLOSING_MARK
                || (cp >= 0xfe00 && cp <= 0xfe0f)
                || (cp >= 0xe0100 && cp <= 0xe01ef)
                || (cp >= 0x1f3fb && cp <= 0x1f3ff)
                || (cp >= 0xe0020 && cp <= 0xe007f)
                || cp == 0x200c || cp == 0x200d;
    }
    static int graphemeSafeEnd(String text, int end) {
        if (text == null) return 0;
        int limit = Math.max(0, Math.min(end, text.length()));
        if (limit >= text.length()) return text.length();
        // Cluster scan identical to Windows GraphemeClusters:
        // prepends chain and consume the following rune (a flag
        // pair after the chain whole, but never a CR/LF), an
        // extender follows its base, ZWJ consumes the rune
        // after it, and a virama after a letter joins the next
        // letter across intervening extenders (never a digit).
        // The cut is the last cluster boundary at or before
        // the limit.
        int cut = 0;
        int i = 0;
        while (i < text.length()) {
            int start = i;
            int cp = text.codePointAt(i);
            i += Character.charCount(cp);
            if (cp == '\r' && i < text.length()
                    && text.charAt(i) == '\n') {
                i++;
            } else if (cp >= 0x1f1e6 && cp <= 0x1f1ff
                    && i < text.length()) {
                int nx = text.codePointAt(i);
                if (nx >= 0x1f1e6 && nx <= 0x1f1ff) {
                    i += Character.charCount(nx);
                }
            }
            int prev = cp;
            while (isPrependCp(prev) && i < text.length()
                    && text.codePointAt(i) != '\r'
                    && text.codePointAt(i) != '\n') {
                prev = text.codePointAt(i);
                i += Character.charCount(prev);
                if (prev >= 0x1f1e6 && prev <= 0x1f1ff
                        && i < text.length()) {
                    int nx = text.codePointAt(i);
                    if (nx >= 0x1f1e6 && nx <= 0x1f1ff) {
                        i += Character.charCount(nx);
                    }
                }
            }
            boolean clusterHasLetter = isLetterCp(cp)
                    || isLetterCp(prev);
            while (i < text.length()) {
                int next = text.codePointAt(i);
                boolean extender = isGraphemeExtender(next);
                if (extender) {
                    i += Character.charCount(next);
                    if (next == 0x200d && i < text.length()) {
                        prev = text.codePointAt(i);
                        i += Character.charCount(prev);
                    } else if (isViramaCp(next)
                            && clusterHasLetter) {
                        int look = i;
                        while (look < text.length()
                                && isGraphemeExtender(
                                        text.codePointAt(look))) {
                            look += Character.charCount(
                                    text.codePointAt(look));
                        }
                        if (look < text.length()
                                && isLetterCp(
                                        text.codePointAt(look))) {
                            i = look;
                            prev = text.codePointAt(i);
                            i += Character.charCount(prev);
                        } else {
                            prev = next;
                        }
                    } else {
                        prev = next;
                    }
                    continue;
                }
                if (isHangulJamoJoin(prev, next)) {
                    prev = next;
                    i += Character.charCount(next);
                    continue;
                }
                break;
            }
            if (i > limit) break;
            cut = i;
            if (start >= limit) break;
        }
        return cut;
    }
    static String passphraseWarnings(String p) {
        if (p == null || p.isEmpty()) return "";
        StringBuilder out = new StringBuilder();
        int firstCp = p.codePointAt(0);
        int lastCp = p.codePointBefore(p.length());
        boolean edge = isEdgeSpaceCp(firstCp)
                || isEdgeSpaceCp(lastCp);
        boolean space = false, nul = false, control = false;
        boolean invisible = false, combiningStart = false;
        boolean noncharacter = hasNoncharacter(p.toCharArray());
        boolean loneSurrogate = hasLoneSurrogate(p);
        boolean nfcChanges = !loneSurrogate
                && !java.text.Normalizer.isNormalized(p,
                        java.text.Normalizer.Form.NFC);
        if (!p.isEmpty()) {
            int firstCp0 = p.codePointAt(0);
            int firstType = Character.getType(firstCp0);
            int lastCp0 = p.codePointBefore(p.length());
            combiningStart = firstType == Character.NON_SPACING_MARK
                    || firstType == Character.COMBINING_SPACING_MARK
                    || firstType == Character.ENCLOSING_MARK
                    || (firstCp0 >= 0xfe00 && firstCp0 <= 0xfe0f)
                    || (firstCp0 >= 0x1f3fb && firstCp0 <= 0x1f3ff)
                    || firstCp0 == 0x200d || lastCp0 == 0x200d;
        }
        for (int i = 0; i < p.length();) {
            int cp = p.codePointAt(i);
            i += Character.charCount(cp);
            if (cp == 0) nul = true;
            else if (isFormatMark(cp)) invisible = true;
            else if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) {
                control = true;
            } else if (cp != ' ' && Character.isSpaceChar(cp)) {
                space = true;
            }
        }
        if (edge) out.append("edge_space");
        if (space) {
            if (out.length() > 0) out.append(',');
            out.append("space");
        }
        if (hasBidiControls(p)) {
            if (out.length() > 0) out.append(',');
            out.append("bidi");
        }
        if (nul) {
            if (out.length() > 0) out.append(',');
            out.append("nul");
        }
        if (control) {
            if (out.length() > 0) out.append(',');
            out.append("control");
        }
        if (nfcChanges) {
            if (out.length() > 0) out.append(',');
            out.append("nfc");
        }
        if (loneSurrogate) {
            if (out.length() > 0) out.append(',');
            out.append("lone_surrogate");
        }
        if (invisible) {
            if (out.length() > 0) out.append(',');
            out.append("invisible");
        }
        if (combiningStart) {
            if (out.length() > 0) out.append(',');
            out.append("combining_start");
        }
        if (noncharacter) {
            if (out.length() > 0) out.append(',');
            out.append("noncharacter");
        }
        return out.toString();
    }
    /** A fallback/update file is stale only past its whole TTL;
     *  a future mtime (clock games) never expires it early. */
    /** A downloaded update APK is stale once it is no longer
     *  newer than the installed app (installed or superseded),
     *  unreadable as an archive, or a week old. A verified newer
     *  APK inside the week is kept for install. */
    static boolean updateApkStale(long modifiedAt, long now,
            long archiveVersionCode, long currentVersionCode) {
        if (archiveVersionCode <= currentVersionCode) return true;
        return staleFileExpired(modifiedAt, now, 7 * 24 * 60 * MIN);
    }
    static boolean staleFileExpired(long modifiedAt, long now,
                                    long ttlMs) {
        return modifiedAt > 0 && now > modifiedAt
                && now - modifiedAt > ttlMs;
    }
    /** Alarm cache reuse: an unchanged alarm inside two seconds,
     *  or a tick alarm still due within the next minute. A tick
     *  cached far in the future (the wall clock was set back)
     *  is never reused: the tick must not wait out the rollback. */
    static boolean alarmCacheUsable(boolean tick, long cachedAt,
                                    long wantedAt, long now,
                                    boolean exactSame) {
        if (!exactSame) return false;
        if (Math.abs(cachedAt - wantedAt) < 2000) return true;
        return tick && cachedAt > now
                && cachedAt <= now + MIN + 5_000L;
    }
    /** Why a pending export cannot finish, exactly: expired,
     *  future-dated, invalid shape, or unreadable payload. The
     *  message the user sees names this reason, never a generic
     *  timeout for a corrupt file. */
    static String pendingExportState(boolean headerValid,
                                     long createdAt, long now,
                                     boolean payloadReadable) {
        if (createdAt > now) return "future";
        if (createdAt > 0 && now - createdAt > 60 * MIN) {
            return "expired";
        }
        if (!headerValid) return "invalid";
        if (!payloadReadable) return "unreadable";
        return "ready";
    }
    /** A pending export blocks import, except on the
     *  explicit recovery path: when the Keystore key is
     *  lost the pending file can never be decrypted, so it
     *  must not strand the import/start-fresh choice that
     *  quarantines it. Everywhere else it still blocks. */
    static boolean pendingExportBlocksImport(boolean hasPending,
            boolean recoveryUndecryptable) {
        return hasPending && !recoveryUndecryptable;
    }
    /** Temp files a load-time sweep may delete. A pending
     *  export temp is never sweepable here: its writer may
     *  be mid-write in this process, and only the pending
     *  machinery itself, under its lock and generation,
     *  removes it. */
    static boolean isSweepableTmp(String name) {
        return name != null && name.endsWith(".tmp")
                && !name.startsWith("pending-export.");
    }
    /** Schedule-advice aggregates, labelled with the exact
     *  periods they cover: the report is the calendar week
     *  (Monday to Sunday) and the patterns are the last 30
     *  days. The payload never claims one period for both. */
    static String adviceAggregates(Report week, Patterns p) {
        return "Calendar week (Mon-Sun): planned " + week.planned
                + ", completed " + week.completed + ", broken "
                + week.broken + ", missed " + week.missed
                + ", focus minutes " + week.focusMinutes
                + ", distraction attempts " + week.attempts
                + ", avg focus " + (week.avgFocus < 0 ? "n/a"
                        : Long.toString(Math.round(week.avgFocus)))
                + ", avg integrity " + (week.avgIntegrity < 0
                        ? "n/a" : Long.toString(
                                Math.round(week.avgIntegrity)))
                + ". Patterns (last 30 days): most attempted app count "
                + p.mostAttemptedCount
                + ". Worst failure hour " + p.worstHour
                + " (" + p.worstHourFailures
                + "). Top exit category " + p.topExitCategory
                + " (" + p.topExitCount + ")."
                + " Break-late average first half "
                + p.breakLateFirstHalf
                + ", second half " + p.breakLateSecondHalf + ".";
    }
    static boolean showAiKeyDelete(boolean hasKey, boolean orphaned) {
        return hasKey || orphaned;
    }
    /** Counter accumulation capped at the unified 100,000. */
    static int cappedCounterAdd(int current, int add) {
        long v = (long) Math.max(0, current) + Math.max(0, add);
        return (int) Math.min(100_000L, v);
    }
    /** A recovery day option is enabled only inside the original
     *  day / next-day window and not wholly past. */
    static boolean rescheduleDayAllowed(long originalPlanned,
                                        long targetDayStart, long now,
                                        TimeZone tz) {
        long day0 = dayStartMs(originalPlanned, tz);
        long day2 = addCalendarDays(day0, 2, tz);
        long targetEnd = addCalendarDays(targetDayStart, 1, tz);
        return targetDayStart >= day0 && targetDayStart < day2
                && targetEnd > now;
    }
    /** Alarm notification window: a stale alarm outside its
     *  window never notifies. Kinds mirror Engine K_*. */
    static boolean alarmNotificationDue(int kind, long plannedStart,
                                        long now) {
        switch (kind) {
            case 1: return now >= plannedStart - 15 * MIN
                    && now < plannedStart;
            case 2: return now >= plannedStart - 2 * MIN
                    && now < plannedStart + 10 * MIN;
            case 3: return now >= plannedStart + 3 * MIN
                    && now < plannedStart + 20 * MIN;
            case 4: return now >= plannedStart + 13 * MIN
                    && now < plannedStart + 30 * MIN;
            case 5: case 6: case 7: case 8: case 9: case 10:
                return true;
            default: return false;
        }
    }
    /** App-picker label: package shown only when labels collide. */
    static String appPickerLabel(String label, String pkg,
                                 boolean duplicateLabel) {
        String clean = label == null ? "" : label;
        return duplicateLabel ? clean + " (" + pkg + ")" : clean;
    }
    /** Starting an existing check-in session needs event headroom
     *  for started+locked plus the close reserve, not room for a
     *  new session record. */
    static boolean canStartSession(Model.Doc doc) {
        return doc.events.size() <= MAX_EVENTS - EVENT_CLOSE_RESERVE - 2
                && estimateDocBytesCached(doc)
                        < DOC_MAX_SAVE_BYTES - 1024 * 1024;
    }

    // ------------------------------------------------------ reports/patterns
    static double roundOneDecimal(double v) {
        return Math.floor(v * 10.0 + 0.5) / 10.0;
    }
    static final class Report {
        int planned, completed, broken, missed, cancelled;
        long focusMinutes;
        int attempts;
        double avgFocus = -1, avgIntegrity = -1;
    }

    static Report report(Model.Doc doc, long from, long to) {
        return report(indexEvents(doc), doc, from, to);
    }
    /** Report over a caller-built index, so a screen showing nine
     *  reports indexes the event log once, not nine times. */
    static Report report(EventIndex idx, Model.Doc doc, long from, long to) {
        Report r = new Report();
        long focusSum = 0, integritySum = 0, focusMs = 0;
        int focusScored = 0, integrityScored = 0;
        java.util.Set<String> seenIds = new HashSet<String>();
        for (Model.Session s : doc.sessions) {
            long when = s.plannedStart;
            if (when < from || when >= to) continue;
            if (s.id != null && !seenIds.add(
                    normalizeGuidId(s.id))) continue;
            // "Planned" excludes cancelled sessions.
            if (!"cancelled".equals(s.state)) r.planned++;
            if ("completed".equals(s.state)) r.completed++;
            else if ("broken".equals(s.state)) r.broken++;
            else if ("missed".equals(s.state)) r.missed++;
            else if ("cancelled".equals(s.state)) r.cancelled++;
            focusMs += Math.min(7L * 24 * 3600 * 1000L,
                    Math.max(0, s.focusElapsedMs));
            r.attempts += idx.of(s.id).count("distraction_attempt");
            // Cancelled sessions never enter the averages (SPEC), even
            // when a legacy record carries a score. Each average stands
            // on its own scored sessions.
            if ("cancelled".equals(s.state)) continue;
            if (s.focusScore != null) {
                focusSum += Math.max(0, Math.min(100, s.focusScore));
                focusScored++;
            }
            if (s.integrityScore != null) {
                integritySum += Math.max(0, Math.min(100, s.integrityScore));
                integrityScored++;
            }
        }
        // Unified with Windows: the period cap rounds up.
        long periodMinutes = to > from
                ? Math.max(0, (to - from + MIN - 1) / MIN)
                : Long.MAX_VALUE;
        r.focusMinutes = Math.min(focusMinutesRounded(focusMs),
                periodMinutes);
        if (focusScored > 0) {
            r.avgFocus = roundOneDecimal((double) focusSum / focusScored);
        }
        if (integrityScored > 0) {
            r.avgIntegrity = roundOneDecimal(
                    (double) integritySum / integrityScored);
        }
        return r;
    }

    static final class Patterns {
        String mostAttemptedApp; int mostAttemptedCount;
        int worstHour = -1; int worstHourFailures;
        String topExitCategory; int topExitCount;
        double breakLateFirstHalf = -1, breakLateSecondHalf = -1;
    }

    /** One exit category, one group: case, fullwidth and
     *  separator spellings of a canonical category aggregate
     *  together (work-urgent, Work Urgent and work_urgent are
     *  one pattern); an unknown category keeps its folded
     *  spelling rather than vanishing. */
    static String canonicalPatternCategory(String category) {
        if (category == null) return "";
        String folded = lowerUnified(
                foldFullwidth(trimText(category)))
                .replace('-', '_').replace(' ', '_');
        while (folded.contains("__")) {
            folded = folded.replace("__", "_");
        }
        if ("health".equals(folded) || "family".equals(folded)
                || "work_urgent".equals(folded)
                || "technical".equals(folded)
                || "other".equals(folded)) {
            return folded;
        }
        return "other";
    }
    static Patterns patterns(Model.Doc doc, long now, TimeZone tz) {
        Patterns p = new Patterns();
        // Pattern period: the last 30 days inclusive
        // [now-30d, now], as on Windows; older records and
        // future-dated records (clock games) never form a
        // pattern.
        long periodStart = now - 30 * DAY;
        Map<String, Integer> apps = new HashMap<String, Integer>();
        Map<String, String> appDisplay = new HashMap<String, String>();
        for (Model.Event e : doc.events) {
            if (e.at > now || e.at < periodStart) continue;
            if ("distraction_attempt".equals(e.type) && e.detail != null
                    && !e.detail.isEmpty()) {
                // Aggregate the canonical detail, never the
                // raw spelling: a legacy detail with extra
                // segments, a path, or an impersonation form
                // is the same app as its canonical entry.
                String canonDetail = canonicalizeLegacyDetail(
                        e.type, e.detail);
                String app = (canonDetail != null
                        ? canonDetail : e.detail).trim();
                String low = app.toLowerCase(Locale.ROOT);
                // The too-long markers name no app/site and form
                // no named pattern in either spelling: the
                // kind= form and the bare form judge alike.
                if ("kind=app_too_long".equals(low)
                        || "kind=site_too_long".equals(low)
                        || "app_too_long".equals(low)
                        || "site_too_long".equals(low)) continue;
                boolean site = low.startsWith("site=");
                boolean appPrefix = low.startsWith("app=");
                if (appPrefix) app = app.substring(4).trim();
                else if (site) app = siteKey(app.substring(5));
                else app = app.trim();
                if (site && app.endsWith(".")) {
                    app = app.substring(0, app.length() - 1);
                }
                if (app.isEmpty()) continue;
                // Unified display: normalized lower-case. A site
                // already lost www. in siteKey, and only when a
                // valid domain remained (www.com stays www.com);
                // an app named www.foo.exe keeps its name whole.
                // One app, one group: a fullwidth/circled/case
                // spelling of discord.exe is discord.exe, never
                // a second pattern beside the ASCII form.
                String canonApp = site ? null
                        : canonicalizeAppEntry(app);
                String key;
                if (!site && !appPrefix
                        && !app.toLowerCase(Locale.ROOT)
                                .endsWith(".exe")
                        && isValidSiteEntry(siteKey(app))) {
                    // A bare domain keys as the site it names:
                    // www.youtube.com prints youtube.com.
                    key = siteKey(app);
                } else {
                    key = canonApp != null
                            ? lowerUnified(canonApp)
                            : lowerUnified(foldFullwidth(app));
                }
                if (key.isEmpty()) continue;
                Integer n = apps.get(key);
                apps.put(key, n == null ? 1 : n + 1);
            }
        }
        String bestKey = null;
        for (Map.Entry<String, Integer> e : apps.entrySet()) {
            // Deterministic tie-break: count desc, then name asc.
            if (e.getValue() > p.mostAttemptedCount
                    || (e.getValue() == p.mostAttemptedCount
                            && bestKey != null
                            && e.getKey().compareTo(bestKey) < 0)) {
                bestKey = e.getKey();
                p.mostAttemptedCount = e.getValue();
                p.mostAttemptedApp = e.getKey();
            }
        }
        // A pattern needs at least two occurrences; one is an anecdote.
        if (p.mostAttemptedCount < 2) {
            p.mostAttemptedApp = null; p.mostAttemptedCount = 0;
        }
        int[] hourFail = new int[24];
        Calendar cal = Calendar.getInstance(tz);
        List<Model.Session> closed = new ArrayList<Model.Session>();
        for (Model.Session s : doc.sessions) {
            if (s.plannedStart > now
                    || s.plannedStart < periodStart) continue;
            if (s.isClosed() && !"cancelled".equals(s.state)) closed.add(s);
            if ("broken".equals(s.state) || "missed".equals(s.state)) {
                cal.setTimeInMillis(s.plannedStart);
                hourFail[cal.get(Calendar.HOUR_OF_DAY)]++;
            }
        }
        for (int h = 0; h < 24; h++) {
            if (hourFail[h] > p.worstHourFailures) {
                p.worstHourFailures = hourFail[h];
                p.worstHour = h;
            }
        }
        if (p.worstHourFailures < 2) {
            p.worstHour = -1; p.worstHourFailures = 0;
        }
        Map<String, Integer> cats = new HashMap<String, Integer>();
        for (Model.ExitRequest r : doc.exits) {
            if (r.at > now || r.at < periodStart
                    || r.category == null) continue;
            String cat = canonicalPatternCategory(r.category);
            Integer n = cats.get(cat);
            cats.put(cat, n == null ? 1 : n + 1);
        }
        for (Map.Entry<String, Integer> e : cats.entrySet()) {
            if (e.getValue() > p.topExitCount
                    || (e.getValue() == p.topExitCount
                            && p.topExitCategory != null
                            && e.getKey().compareTo(p.topExitCategory) < 0)) {
                p.topExitCount = e.getValue();
                p.topExitCategory = e.getKey();
            }
        }
        if (p.topExitCount < 2) {
            p.topExitCategory = null; p.topExitCount = 0;
        }
        // break-late trend: average late minutes, first half vs second
        // half, in planned-start order.
        boolean alreadySorted = true;
        for (int i = 1; i < closed.size(); i++) {
            Model.Session a = closed.get(i - 1), b = closed.get(i);
            if (a.plannedStart > b.plannedStart
                    || (a.plannedStart == b.plannedStart
                            && String.valueOf(normalizeGuidId(a.id))
                                    .compareTo(String.valueOf(
                                            normalizeGuidId(b.id)))
                                    > 0)) {
                alreadySorted = false;
                break;
            }
        }
        if (!alreadySorted) java.util.Collections.sort(closed,
                new java.util.Comparator<Model.Session>() {
                    @Override public int compare(Model.Session a, Model.Session b) {
                        int c = Long.compare(a.plannedStart, b.plannedStart);
                        return c != 0 ? c : String.valueOf(
                                normalizeGuidId(a.id)).compareTo(
                                        String.valueOf(
                                                normalizeGuidId(b.id)));
                    }
                });
        List<Model.Session> withBreaks = new ArrayList<Model.Session>();
        for (Model.Session s : closed) if (s.breaksUsed > 0) withBreaks.add(s);
        if (withBreaks.size() >= 2) {
            int half = withBreaks.size() / 2;
            double a = 0, b = 0;
            for (int i = 0; i < half; i++) {
                a += clampCounter(withBreaks.get(i).breakLateMinutes);
            }
            for (int i = half; i < withBreaks.size(); i++) {
                b += clampCounter(withBreaks.get(i).breakLateMinutes);
            }
            p.breakLateFirstHalf = roundOneDecimal(a / half);
            p.breakLateSecondHalf = roundOneDecimal(
                    b / (withBreaks.size() - half));
        }
        return p;
    }

    // ----------------------------------------------------------------- CSV
    private static long satAdd(long a, long b) {
        long r = a + b;
        return r < 0 ? Long.MAX_VALUE / 4 : r;
    }
    private static long csvCellBytes(String x) {
        if (x == null) return 2;
        long bytes = 3; // wrapping quotes plus apostrophe headroom
        for (int i = 0; i < x.length();) {
            int cp = x.codePointAt(i);
            i += Character.charCount(cp);
            if (isFormatMark(cp) || cp == 0xfffc) {
                bytes += 1; // cleaned to a space
            } else if (cp == '"') {
                bytes += 2; // quote doubling
            } else if (cp < 0x80) {
                bytes += 1;
            } else if (cp < 0x800) {
                bytes += 2;
            } else if (cp < 0x10000) {
                bytes += 3;
            } else {
                bytes += 4;
            }
            if (bytes > MAX_BACKUP_BYTES) return bytes;
        }
        return bytes;
    }
    static long csvEstimateBytes(Model.Doc doc, long from, long to) {
        java.util.Map<String, String> areas =
                new HashMap<String, String>();
        for (Model.Area a : doc.areas) {
            areas.put(normalizeGuidId(a.id), a.name);
        }
        java.util.Map<String, String> templates =
                new HashMap<String, String>();
        for (Model.Template t : doc.templates) {
            templates.put(normalizeGuidId(t.id), t.name);
        }
        return csvEstimateBytes(doc, from, to,
                new java.util.function.Function<Model.Session, String>() {
                    @Override public String apply(Model.Session s) {
                        String v = areas.get(normalizeGuidId(s.areaId));
                        return v == null || v.trim().isEmpty()
                                ? L.s("\u0645\u062c\u0627\u0644 \u0645\u062d\u0630\u0648\u0641", "Deleted area") : v;
                    }
                },
                new java.util.function.Function<Model.Session, String>() {
                    @Override public String apply(Model.Session s) {
                        String v = templates.get(
                                normalizeGuidId(s.templateId));
                        return v == null ? "" : v;
                    }
                });
    }
    static long csvEstimateBytes(Model.Doc doc, long from, long to,
            java.util.function.Function<Model.Session, String> areaName,
            java.util.function.Function<Model.Session, String> templateName) {
        long est = 512;
        for (Model.Session s : doc.sessions) {
            if (s.plannedStart < from || s.plannedStart >= to) continue;
            est = satAdd(est, 256);
            est = satAdd(est, csvCellBytes(s.id));
            est = satAdd(est, csvCellBytes(areaName.apply(s)));
            est = satAdd(est, csvCellBytes(templateName.apply(s)));
            est = satAdd(est, csvCellBytes(s.state));
            est = satAdd(est, csvCellBytes(s.goalText));
            est = satAdd(est, csvCellBytes(s.doneCount));
            est = satAdd(est, csvCellBytes(s.doneUnit));
            est = satAdd(est, csvCellBytes(s.stuckPoint));
            est = satAdd(est, csvCellBytes(s.note));
            if (est > MAX_BACKUP_BYTES) return est;
        }
        return est;
    }
    static long pdfEstimateBytes(Model.Doc doc, long from, long to) {
        // The PDF fits each cell to its column: a long goal or
        // note adds at most its fitted lines, never its full text.
        long lines = 12;
        for (Model.Session s : doc.sessions) {
            if (s.plannedStart < from || s.plannedStart >= to) continue;
            lines += 1;
            if (s.goalText != null && !s.goalText.isEmpty()) lines += 1;
            // Exporter renders a done line only for doneCount;
            // note/stuck/doneUnit alone add no PDF line.
            if (s.doneCount != null && !s.doneCount.isEmpty()) lines += 1;
            if (lines > 10_000_000L) lines = 10_000_000L;
        }
        // First page carries seal/summary/header (~40 row lines);
        // later pages carry ~45. Footer may add one page.
        long pages = lines <= 40 ? 1 : 1 + (lines - 40 + 44) / 45;
        return satAdd(65536, satAdd(pages * 32768L, lines * 512L));
    }
    /** CSV output target: the String form for small callers and
     *  tests, a counting pass and the exact-presized UTF-8 sink
     *  (BOM included) for the export path, so a near-cap Arabic
     *  or CJK record never holds String + getBytes + BOM copy. */
    private interface CsvOut {
        void append(String ascii);
        void append(char c);
        void append(long v);
        void cell(String v);
    }
    private static final class CsvStringOut implements CsvOut {
        final StringBuilder b;
        CsvStringOut(int cap) { b = new StringBuilder(cap); }
        public void append(String ascii) { b.append(ascii); }
        public void append(char c) { b.append(c); }
        public void append(long v) { b.append(v); }
        public void cell(String v) { b.append(csvCell(v)); }
    }
    private static final class CsvCountingOut implements CsvOut {
        long n;
        public void append(String ascii) { n += utf8Length(ascii); }
        public void append(char c) { n += c < 0x80 ? 1 : 3; }
        public void append(long v) { n += numBytes(v); }
        public void cell(String v) { n += csvCellExactBytes(v); }
    }
    private static final class CsvBytesOut implements CsvOut {
        final Json.Utf8Sink sink;
        CsvBytesOut(Json.Utf8Sink sink) { this.sink = sink; }
        public void append(String ascii) { sink.appendText(ascii); }
        public void append(char c) { sink.appendCodePointRaw(c); }
        public void append(long v) { sink.append(v); }
        public void cell(String v) { appendCsvCell(sink, v); }
    }
    /** Cleaned CSV cell stream, unified: format marks removed,
     *  a noncharacter/private-use code point separates to a
     *  space, a lone surrogate becomes U+FFFD, and every line
     *  ending inside the cell (CR, LF, CRLF, LFCR, U+2028,
     *  U+2029, NEL) folds to exactly one CRLF, yielded here as
     *  the sentinel '\n'. A CRLF pair followed by a CR is two
     *  line endings and both stand, as on Windows, so no break
     *  the writer recorded is folded away. A bare CR or LF
     *  never splits a spreadsheet row as written. */
    private static final class CsvCleaner {
        private final String v;
        private int i;
        CsvCleaner(String v) { this.v = v; }
        int next() {
            while (i < v.length()) {
                int cp = v.codePointAt(i);
                i += Character.charCount(cp);
                boolean cr = cp == '\r';
                boolean lf = cp == '\n' || cp == 0x2028
                        || cp == 0x2029 || cp == 0x0085;
                if (cr || lf) {
                    // A CR/LF pair (either order, format marks
                    // between them already removed) is one
                    // line ending, never two.
                    while (i < v.length()) {
                        int ncp = v.codePointAt(i);
                        // A private-use or noncharacter code
                        // point after a line break separates
                        // with a space; it is never swallowed
                        // into the CR/LF pair as a format mark.
                        if ((isFormatMark(ncp) || ncp == 0xfffc)
                                && !isNoncharacterCp(ncp)
                                && !isPrivateUseCp(ncp)) {
                            i += Character.charCount(ncp);
                            continue;
                        }
                        boolean ncr = ncp == '\r';
                        boolean nlf = ncp == '\n' || ncp == 0x2028
                                || ncp == 0x2029 || ncp == 0x0085;
                        if ((cr && nlf) || (lf && ncr)) {
                            // The pair is one ending; a
                            // further CR or LF after it is a
                            // second ending and stands.
                            i += Character.charCount(ncp);
                        }
                        break;
                    }
                    return '\n';
                }
                if (isNoncharacterCp(cp) || isPrivateUseCp(cp)) {
                    return ' ';
                }
                if (cp >= 0xd800 && cp <= 0xdfff) return 0xfffd;
                if (isFormatMark(cp) || cp == 0xfffc) continue;
                return cp;
            }
            return -1;
        }
    }
    /** Formula decision over the cleaned stream: the first
     *  non-space character decides. 0 is no formula, 1 puts
     *  the neutralising apostrophe at the very start of the
     *  cell, and 2 -- a line break precedes the formula --
     *  puts it at the formula itself, so the quoted cell
     *  carries no formula at a line start inside it. The
     *  same positions stand on Windows. */
    private static int csvFormula(String v) {
        CsvCleaner scan = new CsvCleaner(v);
        int cp;
        boolean breakSeen = false;
        while ((cp = scan.next()) >= 0) {
            if (cp == '\n') breakSeen = true;
            // Only whitespace is skipped before the formula
            // decision: a NUL or other control first means
            // the cell does not start as a formula.
            if (cp == ' ' || Character.isWhitespace(cp)
                    || Character.isSpaceChar(cp)) {
                continue;
            }
            if (cp == '\'') {
                // An apostrophe first is already neutralised
                // (or a lone apostrophe, which is no formula).
                return 0;
            }
            boolean formula =
                    "=+-@|;\u061b\uff1b\uff1d\uff0b\uff0d\uff20"
                    .indexOf(cp) >= 0;
            return formula ? (breakSeen ? 2 : 1) : 0;
        }
        return 0;
    }
    /** Exact UTF-8 bytes of csvCell(v), computed by scanning
     *  the same cleaned stream the writer emits. */
    static long csvCellExactBytes(String v) {
        if (v == null) return 0;
        long bytes = 0;
        long quotes = 0;
        boolean needsQuote = false;
        CsvCleaner scan = new CsvCleaner(v);
        int cp;
        while ((cp = scan.next()) >= 0) {
            if (cp == '\n') {
                needsQuote = true;
                bytes += 2;
                continue;
            }
            if (cp == '"' || cp == ',' || cp == ';'
                    || cp == 0x061b || cp == 0xff1b) {
                needsQuote = true;
            }
            if (cp == '"') quotes++;
            bytes += cp < 0x80 ? 1 : cp < 0x800 ? 2
                    : cp < 0x10000 ? 3 : 4;
        }
        if (csvFormula(v) != 0) bytes += 1;
        if (needsQuote) bytes += 2 + quotes;
        return bytes;
    }
    /** csvCell written straight into the byte sink: two scans
     *  of the cleaned stream, no cleaned String copy of a
     *  near-cap cell. */
    private static void appendCsvCell(Json.Utf8Sink sink, String v) {
        if (v == null) return;
        boolean needsQuote = false;
        CsvCleaner scan = new CsvCleaner(v);
        int cp;
        while ((cp = scan.next()) >= 0) {
            if (cp == '\n' || cp == '"' || cp == ','
                    || cp == ';' || cp == 0x061b
                    || cp == 0xff1b) {
                needsQuote = true;
                break;
            }
        }
        if (needsQuote) sink.appendRawByte('"');
        int formula = csvFormula(v);
        if (formula == 1) sink.appendRawByte('\'');
        CsvCleaner emit = new CsvCleaner(v);
        boolean decided = false;
        while ((cp = emit.next()) >= 0) {
            if (formula == 2 && !decided
                    && cp != ' ' && !Character.isWhitespace(cp)
                    && !Character.isSpaceChar(cp)) {
                decided = true;
                sink.appendRawByte('\'');
            }
            if (cp == '\n') {
                sink.appendRawByte('\r');
                sink.appendRawByte('\n');
                continue;
            }
            if (cp == '"' && needsQuote) sink.appendRawByte('"');
            sink.appendCodePointRaw(cp);
        }
        if (needsQuote) sink.appendRawByte('"');
    }
    static String csv(Model.Doc doc, long from, long to,
                      java.util.function.Function<Long, String> fmtTime,
                      java.util.function.Function<Model.Session, String> areaName,
                      java.util.function.Function<Model.Session, String> templateName) {
        long est = csvEstimateBytes(doc, from, to, areaName, templateName);
        CsvStringOut out = new CsvStringOut((int) Math.min(
                8_388_608L, Math.max(512L, est)));
        writeCsv(doc, from, to, fmtTime, areaName, templateName, out);
        return out.b.toString();
    }
    /** CSV as UTF-8 bytes with BOM, exact-presized: the export
     *  path holds the bytes once. */
    static byte[] csvBytes(Model.Doc doc, long from, long to,
                      java.util.function.Function<Long, String> fmtTime,
                      java.util.function.Function<Model.Session, String> areaName,
                      java.util.function.Function<Model.Session, String> templateName) {
        CsvCountingOut counting = new CsvCountingOut();
        writeCsv(doc, from, to, fmtTime, areaName, templateName,
                counting);
        long exact = counting.n + 3;
        if (exact > MAX_BACKUP_BYTES) {
            throw new IllegalStateException("csv too large");
        }
        Json.Utf8Sink sink = new Json.Utf8Sink(exact, true);
        sink.appendRawByte(0xEF);
        sink.appendRawByte(0xBB);
        sink.appendRawByte(0xBF);
        writeCsv(doc, from, to, fmtTime, areaName, templateName,
                new CsvBytesOut(sink));
        return sink.toBytes();
    }
    private static void writeCsv(Model.Doc doc, long from, long to,
                      java.util.function.Function<Long, String> fmtTime,
                      java.util.function.Function<Model.Session, String> areaName,
                      java.util.function.Function<Model.Session, String> templateName,
                      CsvOut b) {
        b.append("session_id,area,template,state,planned_start,started_at,ended_at,"
                + "planned_minutes,focus_minutes,late_start_minutes,attempts,pauses,"
                + "pause_minutes,break_minutes,break_late_minutes,focus_score,"
                + "integrity_score,goal,done_count,done_unit,stuck_point,note\r\n");
        EventIndex idx = indexEvents(doc);
        List<Model.Session> rows = new ArrayList<Model.Session>();
        for (Model.Session s : doc.sessions) {
            if (s.plannedStart >= from && s.plannedStart < to) rows.add(s);
        }
        java.util.Collections.sort(rows,
                new java.util.Comparator<Model.Session>() {
                    @Override public int compare(Model.Session a, Model.Session b2) {
                        int c = Long.compare(a.plannedStart, b2.plannedStart);
                        return c != 0 ? c : String.valueOf(
                                normalizeGuidId(a.id)).compareTo(
                                        String.valueOf(
                                                normalizeGuidId(b2.id)));
                    }
                });
        for (Model.Session s : rows) {
            b.cell(normalizeGuidId(s.id)); b.append(',');
            String csvArea = areaName.apply(s);
            b.cell(csvArea == null || csvArea.trim().isEmpty()
                    ? L.s("\u0645\u062c\u0627\u0644 \u0645\u062d\u0630\u0648\u0641", "Deleted area")
                    : csvArea); b.append(',');
            b.cell(templateName.apply(s)); b.append(',');
            b.cell(s.state); b.append(',');
            b.cell(fmtTime.apply(s.plannedStart)); b.append(',');
            b.cell(s.startedAt == 0 ? "" : fmtTime.apply(s.startedAt));
            b.append(',');
            b.cell(s.endedAt == 0 ? "" : fmtTime.apply(s.endedAt));
            b.append(',');
            b.append(s.plannedMinutes); b.append(',');
            b.append(Math.min(7L * 24 * 60,
                     focusMinutesRounded(
                             Math.max(0, s.focusElapsedMs))));
            b.append(',');
            b.append(s.lateStartMinutes); b.append(',');
            b.append(idx.of(s.id).count("distraction_attempt"));
            b.append(',');
            b.append(s.pauseCount); b.append(',');
            b.append(s.pauseMinutesTotal); b.append(',');
            b.append(s.breakMinutesTotal); b.append(',');
            b.append(s.breakLateMinutes); b.append(',');
            if (s.focusScore != null) b.append(s.focusScore.longValue());
            b.append(',');
            if (s.integrityScore != null) {
                b.append(s.integrityScore.longValue());
            }
            b.append(',');
            b.cell(s.goalText); b.append(',');
            b.append(csvDoneCount(s.doneCount)); b.append(',');
            b.cell(s.doneUnit); b.append(',');
            b.cell(s.stuckPoint); b.append(',');
            b.cell(s.note); b.append("\r\n");
        }
    }

    static long csvDoneCount(String doneCount) {
        String dc = doneCount == null ? "" : trimText(doneCount);
        if (dc.isEmpty()) return 0;
        boolean digits = true;
        for (int i = 0; i < dc.length(); i++) {
            if (dc.charAt(i) < '0' || dc.charAt(i) > '9') digits = false;
        }
        if (!digits) return 0;
        return Math.min(100_000L, parseClampedLong(dc));
    }
    static String csvCell(String v) {
        if (v == null) return "";
        StringBuilder clean = new StringBuilder(v.length());
        CsvCleaner scan = new CsvCleaner(v);
        int cp;
        while ((cp = scan.next()) >= 0) {
            if (cp == '\n') clean.append("\r\n");
            else clean.appendCodePoint(cp);
        }
        String s = clean.toString();
        int formula = csvFormula(v);
        if (formula == 1) {
            s = "'" + s;
        } else if (formula == 2) {
            int at = 0;
            while (at < s.length()) {
                int fcp = s.codePointAt(at);
                if (fcp != ' ' && !Character.isWhitespace(fcp)
                        && !Character.isSpaceChar(fcp)) break;
                at += Character.charCount(fcp);
            }
            s = s.substring(0, at) + "'" + s.substring(at);
        }
        if (s.contains(",") || s.contains("\"") || s.contains("\n")
                || s.contains("\r") || s.contains(";")
                || s.contains("\u061b") || s.contains("\uff1b")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }

}
