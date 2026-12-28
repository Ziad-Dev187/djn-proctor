package com.ziad.djnproctor;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Data model from docs/SPEC.md. One encrypted document per device.
 *  All timestamps epoch milliseconds UTC. Pure Java: JVM-testable. */
final class Model {
    /** Data written by a newer version of the app. This is not
     *  corruption: it must never be quarantined, overwritten or
     *  silently stripped of its unknown fields. */
    static final class UnsupportedVersionException extends IllegalArgumentException {
        UnsupportedVersionException(String message) { super(message); }
    }
    private static void rejectUnknownKeys(Map<String, Object> m, String what,
                                          String... known) {
        java.util.Set<String> ok = new java.util.HashSet<String>(
                java.util.Arrays.asList(known));
        for (String k : m.keySet()) {
            if (!ok.contains(k)) {
                throw new UnsupportedVersionException(
                        "unsupported " + what + " field: " + k);
            }
        }
    }

    // Strict local load: exact keys, exact types, integral numbers,
    // enums and ranges. Nothing is defaulted, clamped, filtered or
    // truncated silently; a file that does not match is corruption
    // and the store falls back / quarantines instead of repairing.
    private static final long MAX_TS = 4_102_444_800_000L;
    private static void exactKeys(Map<String, Object> m, String what,
                                  String... known) {
        rejectUnknownKeys(m, what, known);
        for (String k : known) {
            if (!m.containsKey(k)) {
                throw new IllegalArgumentException(
                        "missing " + what + " field: " + k);
            }
        }
    }
    private static String reqStr(Map<String, Object> m, String key,
                                 int maxLen) {
        Object v = m.get(key);
        if (!(v instanceof String) || ((String) v).length() > maxLen) {
            throw new IllegalArgumentException("field " + key);
        }
        return (String) v;
    }
    private static String reqId(Map<String, Object> m, String key) {
        String v = reqStr(m, key, 128);
        if (v.isEmpty()) throw new IllegalArgumentException("field " + key);
        return v;
    }
    private static String optStr(Map<String, Object> m, String key,
                                 int maxLen) {
        Object v = m.get(key);
        if (v == null) return null;
        if (!(v instanceof String) || ((String) v).length() > maxLen) {
            throw new IllegalArgumentException("field " + key);
        }
        // An empty optional string is deleted, not corruption
        // (an empty local aiBaseUrl loads as no base URL).
        return ((String) v).isEmpty() ? null : (String) v;
    }
    private static String reqStrTrunc(Map<String, Object> m, String key,
                                      int maxLen) {
        Object v = m.get(key);
        if (v == null) return "";
        if (!(v instanceof String)) {
            throw new IllegalArgumentException("field " + key);
        }
        String text = (String) v;
        return text.length() > maxLen ? text.substring(0, maxLen) : text;
    }
    private static int reqIntSaturating(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (!(v instanceof Json.Num)
                || !((Json.Num) v).integralLexeme) {
            throw new IllegalArgumentException("field " + key);
        }
        double d = ((Json.Num) v).v;
        if (d != Math.rint(d)) {
            throw new IllegalArgumentException("field " + key);
        }
        if (d < -1_000_000) return -1_000_000;
        if (d > 1_000_000) return 1_000_000;
        return (int) d;
    }
    private static boolean reqBool(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (!(v instanceof Boolean)) {
            throw new IllegalArgumentException("field " + key);
        }
        return (Boolean) v;
    }
    private static long reqLong(Map<String, Object> m, String key,
                                long lo, long hi) {
        Object v = m.get(key);
        if (!(v instanceof Json.Num)
                || !((Json.Num) v).integralLexeme) {
            throw new IllegalArgumentException("field " + key);
        }
        double d = ((Json.Num) v).v;
        if (d < lo || d > hi || d != Math.rint(d)) {
            throw new IllegalArgumentException("field " + key);
        }
        return (long) d;
    }
    private static int reqInt(Map<String, Object> m, String key,
                              int lo, int hi) {
        return (int) reqLong(m, key, lo, hi);
    }
    private static Integer optInt(Map<String, Object> m, String key,
                                  int lo, int hi) {
        if (m.get(key) == null) return null;
        return reqInt(m, key, lo, hi);
    }
    private static String reqEnum(Map<String, Object> m, String key,
                                  String... allowed) {
        String v = reqStr(m, key, 64);
        for (String a : allowed) if (a.equals(v)) return v;
        throw new IllegalArgumentException("field " + key);
    }
    private static List<String> reqStrList(Map<String, Object> m,
                                           String key, int maxItems,
                                           int maxLen) {
        Object v = m.get(key);
        if (!(v instanceof List) || ((List<?>) v).size() > maxItems) {
            throw new IllegalArgumentException("field " + key);
        }
        List<String> out = new ArrayList<String>();
        for (Object o : (List<?>) v) {
            if (!(o instanceof String)
                    || ((String) o).length() > maxLen) {
                throw new IllegalArgumentException("field " + key);
            }
            out.add((String) o);
        }
        return out;
    }
    // Local session/exit records omit default-valued fields
    // when written; reading fills the defaults back before the
    // exact-key check, so older full-form files and the new
    // compact form both load, and unknown fields still refuse.
    private static void fillDefault(Map<String, Object> m,
                                    String key, Object value) {
        if (!m.containsKey(key)) m.put(key, value);
    }
    private static Json.Num numDefault(long v) {
        return new Json.Num(v, true);
    }
    private Model() {}

    static String newId() { return UUID.randomUUID().toString(); }
    private static long textLen(String x) {
        // Escaped length, not raw: quote/backslash/control-heavy
        // text presizes to its written size, never doubles.
        return Logic.jsonEscapedChars(x);
    }
    private static long listTextLen(List<String> xs) {
        long n = 2;
        if (xs != null) for (String x : xs) n += textLen(x) + 1;
        return n;
    }
    // Direct serialisation: no intermediate maps/lists, so saving
    // at the caps does not allocate a second copy of the document
    // on the caller's thread. Field order matches toJson exactly.
    private static void key(Json.Sink b, boolean first, String name) {
        if (!first) b.append(',');
        b.append('"'); b.append(name); b.append("\":");
    }
    private static void strField(Json.Sink b, boolean first,
                                 String name, String v) {
        key(b, first, name);
        b.jsonString(v);
    }
    private static void numField(Json.Sink b, boolean first,
                                 String name, long v) {
        key(b, first, name);
        b.append(v);
    }
    private static void boolField(Json.Sink b, boolean first,
                                  String name, boolean v) {
        key(b, first, name);
        b.append(v);
    }
    private static void strListField(Json.Sink b, boolean first,
                                     String name, List<String> xs) {
        key(b, first, name);
        b.append('[');
        if (xs != null) {
            for (int i = 0; i < xs.size(); i++) {
                if (i > 0) b.append(',');
                b.jsonString(xs.get(i));
            }
        }
        b.append(']');
    }

    static final class Area {
        String id = newId(), name = "", goal = "";
        List<String> blockedApps = new ArrayList<String>();
        List<String> allowedApps = new ArrayList<String>();
        List<String> blockedSites = new ArrayList<String>();
        List<String> allowedSites = new ArrayList<String>();
        long createdAt;
        boolean archived;
        Map<String, Object> toJson() {
            Map<String, Object> m = Json.map();
            m.put("id", id); m.put("name", name); m.put("goal", goal);
            m.put("blockedApps", Json.listOfStrings(blockedApps));
            m.put("allowedApps", Json.listOfStrings(allowedApps));
            m.put("blockedSites", Json.listOfStrings(blockedSites));
            m.put("allowedSites", Json.listOfStrings(allowedSites));
            m.put("createdAt", createdAt); m.put("archived", archived);
            return m;
        }
        void writeJson(Json.Sink b) {
            b.append('{');
            strField(b, true, "id", id);
            strField(b, false, "name", name);
            strField(b, false, "goal", goal);
            strListField(b, false, "blockedApps", blockedApps);
            strListField(b, false, "allowedApps", allowedApps);
            strListField(b, false, "blockedSites", blockedSites);
            strListField(b, false, "allowedSites", allowedSites);
            numField(b, false, "createdAt", createdAt);
            boolField(b, false, "archived", archived);
            b.append('}');
        }
        static Area fromJson(Map<String, Object> m) {
            exactKeys(m, "area", "id", "name", "goal", "blockedApps", "allowedApps", "blockedSites", "allowedSites", "createdAt", "archived");
            Area a = new Area();
            a.id = reqId(m, "id");
            a.name = reqStrTrunc(m, "name", 200_000);
            a.goal = reqStrTrunc(m, "goal", 1_000_000);
            a.blockedApps = reqStrList(m, "blockedApps", 10_000, 5000);
            a.allowedApps = reqStrList(m, "allowedApps", 10_000, 5000);
            a.blockedSites = reqStrList(m, "blockedSites", 10_000, 5000);
            a.allowedSites = reqStrList(m, "allowedSites", 10_000, 5000);
            a.createdAt = reqLong(m, "createdAt", 0, MAX_TS);
            a.archived = reqBool(m, "archived");
            return a;
        }
    }

    static final class Template {
        String id = newId(), name = "", kind = "custom";
        int focusMinutes = 50, breakMinutes = 10, breaksAllowed = 2;
        int pausesAllowed = 2, pauseMaxMinutes = 10;
        String strictness = "standard"; // standard|strict|exam
        boolean builtin;
        Map<String, Object> toJson() {
            Map<String, Object> m = Json.map();
            m.put("id", id); m.put("name", name); m.put("kind", kind);
            m.put("focusMinutes", focusMinutes); m.put("breakMinutes", breakMinutes);
            m.put("breaksAllowed", breaksAllowed); m.put("pausesAllowed", pausesAllowed);
            m.put("pauseMaxMinutes", pauseMaxMinutes); m.put("strictness", strictness);
            m.put("builtin", builtin);
            return m;
        }
        void writeJson(Json.Sink b) {
            b.append('{');
            strField(b, true, "id", id);
            strField(b, false, "name", name);
            strField(b, false, "kind", kind);
            numField(b, false, "focusMinutes", focusMinutes);
            numField(b, false, "breakMinutes", breakMinutes);
            numField(b, false, "breaksAllowed", breaksAllowed);
            numField(b, false, "pausesAllowed", pausesAllowed);
            numField(b, false, "pauseMaxMinutes", pauseMaxMinutes);
            strField(b, false, "strictness", strictness);
            boolField(b, false, "builtin", builtin);
            b.append('}');
        }
        static Template fromJson(Map<String, Object> m) {
            rejectUnknownKeys(m, "template", "id", "name", "kind",
                    "focusMinutes", "breakMinutes", "breaksAllowed",
                    "pausesAllowed", "pauseMaxMinutes", "strictness",
                    "builtin");
            Template t = new Template();
            if (m.containsKey("id")) t.id = reqId(m, "id");
            // Tolerant local load: missing/null fields keep the
            // defaults (breaks 2, pauses 2, pauseMax 10), a long
            // name truncates, out-of-range values load and clamp
            // on export, and an unknown kind/strictness falls
            // back instead of quarantining the document.
            if (m.get("name") != null) {
                t.name = reqStrTrunc(m, "name", 200_000);
            }
            if (m.get("kind") != null) {
                String kind = reqStr(m, "kind", 64);
                t.kind = java.util.Arrays.asList("custom", "exam",
                        "deep", "review", "work", "code", "read")
                        .contains(kind) ? kind : "custom";
            }
            if (m.get("focusMinutes") != null) {
                t.focusMinutes = reqIntSaturating(m, "focusMinutes");
            }
            if (m.get("breakMinutes") != null) {
                t.breakMinutes = reqIntSaturating(m, "breakMinutes");
            }
            if (m.get("breaksAllowed") != null) {
                t.breaksAllowed = reqIntSaturating(m, "breaksAllowed");
            }
            if (m.get("pausesAllowed") != null) {
                t.pausesAllowed = reqIntSaturating(m, "pausesAllowed");
            }
            if (m.get("pauseMaxMinutes") != null) {
                t.pauseMaxMinutes =
                        reqIntSaturating(m, "pauseMaxMinutes");
            }
            if (m.get("strictness") != null) {
                String strictness = reqStr(m, "strictness", 64);
                t.strictness = java.util.Arrays.asList("standard",
                        "strict", "exam").contains(strictness)
                        ? strictness : "standard";
            }
            if (m.get("builtin") != null) {
                t.builtin = reqBool(m, "builtin");
            }
            return t;
        }
        static int clamp(int v, int lo, int hi) { return Math.max(lo, Math.min(hi, v)); }
    }

    static final class ScheduleRule {
        String id = newId(), areaId = "", templateId = "", goalText = "";
        List<Integer> weekdays = new ArrayList<Integer>(); // 1..7 Mon..Sun
        int startMinuteOfDay = 9 * 60;
        boolean enabled = true;
        Map<String, Object> toJson() {
            Map<String, Object> m = Json.map();
            m.put("id", id); m.put("areaId", areaId); m.put("templateId", templateId);
            List<Object> wd = new ArrayList<Object>();
            for (Integer d : weekdays) wd.add(d);
            m.put("weekdays", wd);
            m.put("startMinuteOfDay", startMinuteOfDay);
            m.put("goalText", goalText); m.put("enabled", enabled);
            return m;
        }
        void writeJson(Json.Sink b) {
            b.append('{');
            strField(b, true, "id", id);
            strField(b, false, "areaId", areaId);
            strField(b, false, "templateId", templateId);
            key(b, false, "weekdays");
            b.append('[');
            if (weekdays != null) {
                for (int i = 0; i < weekdays.size(); i++) {
                    if (i > 0) b.append(',');
                    Integer d = weekdays.get(i);
                    b.append(d == null ? "null" : d.toString());
                }
            }
            b.append(']');
            numField(b, false, "startMinuteOfDay", startMinuteOfDay);
            strField(b, false, "goalText", goalText);
            boolField(b, false, "enabled", enabled);
            b.append('}');
        }
        static ScheduleRule fromJson(Map<String, Object> m) {
            exactKeys(m, "schedulerule", "id", "areaId", "templateId", "weekdays", "startMinuteOfDay", "goalText", "enabled");
            ScheduleRule r = new ScheduleRule();
            r.id = reqId(m, "id");
            r.areaId = reqStr(m, "areaId", 128);
            r.templateId = reqStr(m, "templateId", 128);
            r.goalText = reqStrTrunc(m, "goalText", 1_000_000);
            Object wd = m.get("weekdays");
            if (!(wd instanceof List) || ((List<?>) wd).size() > 7) {
                throw new IllegalArgumentException("field weekdays");
            }
            for (Object o : (List<?>) wd) {
                if (!(o instanceof Json.Num)
                        || !((Json.Num) o).integralLexeme) {
                    throw new IllegalArgumentException(
                            "field weekdays");
                }
                double d = ((Json.Num) o).v;
                if (d < 1 || d > 7 || d != Math.rint(d)
                        || r.weekdays.contains((int) d)) {
                    throw new IllegalArgumentException(
                            "field weekdays");
                }
                r.weekdays.add((int) d);
            }
            r.startMinuteOfDay = reqInt(m, "startMinuteOfDay", 0, 1439);
            r.enabled = reqBool(m, "enabled");
            return r;
        }
    }

    static final class Session {
        String id = newId(), areaId = "", templateId = "", scheduleRuleId;
        String state = "scheduled"; // scheduled checkin active paused break completed broken missed cancelled
        String goalText = "";
        long plannedStart;
        int plannedMinutes = 50;
        long startedAt, endedAt;
        int breakMinutesTotal, pauseCount, pauseMinutesTotal, lateStartMinutes;
        // outcome
        String doneCount = "", doneUnit = "", stuckPoint = "", note = "";
        Integer focusScore, integrityScore;
        String exitRequestId, rescheduledFromId;
        // runtime accounting (persisted so process death / reboot resume exactly)
        long focusElapsedMs;      // banked monitored focus, excluding current run
        long stateSince;          // wall time current state began (display/audit)
        long blockFocusMs;        // banked monitored focus in current block
        long stateElapsedMs;      // banked monitored time in paused/break state
        long anchorElapsedRealtime; // monotonic anchor for the current run
        long lastMonitoredElapsedRealtime; // last persisted monitored checkpoint
        long gapAllowanceSeconds; // cumulative unmonitored seconds under the gap threshold
        int anchorBootCount;
        int restartRecordedBootCount;
        int dndPriorFilter = -1, dndAppliedFilter = -1;
        long dndAppliedAt;
        boolean dndPermissionLostRecorded;
        long dndTamperRecordedAt;
        int breaksUsed, breakLateMinutes, pauseOverrunMinutes;
        String pauseReason = "";
        int exitRejections;
        long exitCooldownUntil;
        long exitCooldownMonoUntil; int exitCooldownBootCount;
        boolean outcomeEdited, recovered, dndApplied, emergencyBypass;
        boolean isLive() {
            return "active".equals(state) || "paused".equals(state)
                    || "break".equals(state) || "checkin".equals(state);
        }
        boolean isClosed() {
            return "completed".equals(state) || "broken".equals(state)
                    || "missed".equals(state) || "cancelled".equals(state);
        }
        Map<String, Object> toJson() {
            Map<String, Object> m = Json.map();
            m.put("id", id); m.put("areaId", areaId); m.put("templateId", templateId);
            m.put("scheduleRuleId", scheduleRuleId); m.put("state", state);
            m.put("goalText", goalText); m.put("plannedStart", plannedStart);
            m.put("plannedMinutes", plannedMinutes);
            m.put("startedAt", startedAt); m.put("endedAt", endedAt);
            m.put("breakMinutesTotal", breakMinutesTotal);
            m.put("pauseCount", pauseCount); m.put("pauseMinutesTotal", pauseMinutesTotal);
            m.put("lateStartMinutes", lateStartMinutes);
            m.put("doneCount", doneCount); m.put("doneUnit", doneUnit);
            m.put("stuckPoint", stuckPoint); m.put("note", note);
            m.put("focusScore", focusScore); m.put("integrityScore", integrityScore);
            m.put("exitRequestId", exitRequestId); m.put("rescheduledFromId", rescheduledFromId);
            m.put("focusElapsedMs", focusElapsedMs); m.put("stateSince", stateSince);
            m.put("blockFocusMs", blockFocusMs); m.put("stateElapsedMs", stateElapsedMs);
            m.put("anchorElapsedRealtime", anchorElapsedRealtime);
            m.put("lastMonitoredElapsedRealtime", lastMonitoredElapsedRealtime);
            m.put("gapAllowanceSeconds", gapAllowanceSeconds);
            m.put("anchorBootCount", anchorBootCount);
            m.put("restartRecordedBootCount", restartRecordedBootCount);
            m.put("dndPriorFilter", dndPriorFilter);
            m.put("dndAppliedFilter", dndAppliedFilter);
            m.put("dndAppliedAt", dndAppliedAt);
            m.put("dndPermissionLostRecorded", dndPermissionLostRecorded);
            m.put("dndTamperRecordedAt", dndTamperRecordedAt);
            m.put("breaksUsed", breaksUsed);
            m.put("breakLateMinutes", breakLateMinutes);
            m.put("pauseOverrunMinutes", pauseOverrunMinutes);
            m.put("pauseReason", pauseReason); m.put("exitRejections", exitRejections);
            m.put("exitCooldownUntil", exitCooldownUntil);
            m.put("exitCooldownMonoUntil", exitCooldownMonoUntil);
            m.put("exitCooldownBootCount", exitCooldownBootCount);
            m.put("outcomeEdited", outcomeEdited); m.put("recovered", recovered);
            m.put("dndApplied", dndApplied); m.put("emergencyBypass", emergencyBypass);
            return m;
        }
        void writeJson(Json.Sink b) {
            // Compact local form: default-valued fields are
            // omitted (fromJson fills them back). An all-caps
            // document otherwise serialises past the local
            // save ceiling even though its backup fits.
            b.append('{');
            strField(b, true, "id", id);
            strField(b, false, "areaId", areaId);
            strField(b, false, "templateId", templateId);
            if (scheduleRuleId != null) {
                strField(b, false, "scheduleRuleId", scheduleRuleId);
            }
            strField(b, false, "state", state);
            strField(b, false, "goalText", goalText);
            numField(b, false, "plannedStart", plannedStart);
            numField(b, false, "plannedMinutes", plannedMinutes);
            numField(b, false, "startedAt", startedAt);
            numField(b, false, "endedAt", endedAt);
            if (breakMinutesTotal != 0) numField(b, false,
                    "breakMinutesTotal", breakMinutesTotal);
            if (pauseCount != 0) numField(b, false,
                    "pauseCount", pauseCount);
            if (pauseMinutesTotal != 0) numField(b, false,
                    "pauseMinutesTotal", pauseMinutesTotal);
            if (lateStartMinutes != 0) numField(b, false,
                    "lateStartMinutes", lateStartMinutes);
            if (doneCount != null && !doneCount.isEmpty()) {
                strField(b, false, "doneCount", doneCount);
            }
            if (doneUnit != null && !doneUnit.isEmpty()) {
                strField(b, false, "doneUnit", doneUnit);
            }
            if (stuckPoint != null && !stuckPoint.isEmpty()) {
                strField(b, false, "stuckPoint", stuckPoint);
            }
            if (note != null && !note.isEmpty()) {
                strField(b, false, "note", note);
            }
            if (focusScore != null) {
                key(b, false, "focusScore");
                b.append(focusScore.toString());
            }
            if (integrityScore != null) {
                key(b, false, "integrityScore");
                b.append(integrityScore.toString());
            }
            if (exitRequestId != null) {
                strField(b, false, "exitRequestId", exitRequestId);
            }
            if (rescheduledFromId != null) strField(b, false,
                    "rescheduledFromId", rescheduledFromId);
            if (focusElapsedMs != 0) numField(b, false,
                    "focusElapsedMs", focusElapsedMs);
            if (stateSince != 0) numField(b, false,
                    "stateSince", stateSince);
            if (blockFocusMs != 0) numField(b, false,
                    "blockFocusMs", blockFocusMs);
            if (stateElapsedMs != 0) numField(b, false,
                    "stateElapsedMs", stateElapsedMs);
            if (anchorElapsedRealtime != 0) numField(b, false,
                    "anchorElapsedRealtime", anchorElapsedRealtime);
            if (lastMonitoredElapsedRealtime != 0) numField(b,
                    false, "lastMonitoredElapsedRealtime",
                    lastMonitoredElapsedRealtime);
            if (gapAllowanceSeconds != 0) numField(b, false,
                    "gapAllowanceSeconds", gapAllowanceSeconds);
            if (anchorBootCount != 0) numField(b, false,
                    "anchorBootCount", anchorBootCount);
            if (restartRecordedBootCount != 0) numField(b, false,
                    "restartRecordedBootCount",
                    restartRecordedBootCount);
            if (dndPriorFilter != -1) numField(b, false,
                    "dndPriorFilter", dndPriorFilter);
            if (dndAppliedFilter != -1) numField(b, false,
                    "dndAppliedFilter", dndAppliedFilter);
            if (dndAppliedAt != 0) numField(b, false,
                    "dndAppliedAt", dndAppliedAt);
            if (dndPermissionLostRecorded) boolField(b, false,
                    "dndPermissionLostRecorded", true);
            if (dndTamperRecordedAt != 0) numField(b, false,
                    "dndTamperRecordedAt", dndTamperRecordedAt);
            if (breaksUsed != 0) numField(b, false,
                    "breaksUsed", breaksUsed);
            if (breakLateMinutes != 0) numField(b, false,
                    "breakLateMinutes", breakLateMinutes);
            if (pauseOverrunMinutes != 0) numField(b, false,
                    "pauseOverrunMinutes", pauseOverrunMinutes);
            if (pauseReason != null && !pauseReason.isEmpty()) {
                strField(b, false, "pauseReason", pauseReason);
            }
            if (exitRejections != 0) numField(b, false,
                    "exitRejections", exitRejections);
            if (exitCooldownUntil != 0) numField(b, false,
                    "exitCooldownUntil", exitCooldownUntil);
            if (exitCooldownMonoUntil != 0) numField(b, false,
                    "exitCooldownMonoUntil", exitCooldownMonoUntil);
            if (exitCooldownBootCount != 0) numField(b, false,
                    "exitCooldownBootCount", exitCooldownBootCount);
            if (outcomeEdited) boolField(b, false,
                    "outcomeEdited", true);
            if (recovered) boolField(b, false, "recovered", true);
            if (dndApplied) boolField(b, false, "dndApplied", true);
            if (emergencyBypass) boolField(b, false,
                    "emergencyBypass", true);
            b.append('}');
        }
        static Session fromJson(Map<String, Object> m) {
            // Default-valued fields are omitted when written
            // (and gapAllowanceSeconds was absent in older
            // files); fill every default back before judging.
            fillDefault(m, "scheduleRuleId", null);
            fillDefault(m, "breakMinutesTotal", numDefault(0));
            fillDefault(m, "pauseCount", numDefault(0));
            fillDefault(m, "pauseMinutesTotal", numDefault(0));
            fillDefault(m, "lateStartMinutes", numDefault(0));
            fillDefault(m, "doneCount", "");
            fillDefault(m, "doneUnit", "");
            fillDefault(m, "stuckPoint", "");
            fillDefault(m, "note", "");
            fillDefault(m, "focusScore", null);
            fillDefault(m, "integrityScore", null);
            fillDefault(m, "exitRequestId", null);
            fillDefault(m, "rescheduledFromId", null);
            fillDefault(m, "focusElapsedMs", numDefault(0));
            fillDefault(m, "stateSince", numDefault(0));
            fillDefault(m, "blockFocusMs", numDefault(0));
            fillDefault(m, "stateElapsedMs", numDefault(0));
            fillDefault(m, "anchorElapsedRealtime", numDefault(0));
            fillDefault(m, "lastMonitoredElapsedRealtime",
                    numDefault(0));
            fillDefault(m, "gapAllowanceSeconds", numDefault(0));
            fillDefault(m, "anchorBootCount", numDefault(0));
            fillDefault(m, "restartRecordedBootCount", numDefault(0));
            fillDefault(m, "dndPriorFilter", numDefault(-1));
            fillDefault(m, "dndAppliedFilter", numDefault(-1));
            fillDefault(m, "dndAppliedAt", numDefault(0));
            fillDefault(m, "dndPermissionLostRecorded",
                    Boolean.FALSE);
            fillDefault(m, "dndTamperRecordedAt", numDefault(0));
            fillDefault(m, "breaksUsed", numDefault(0));
            fillDefault(m, "breakLateMinutes", numDefault(0));
            fillDefault(m, "pauseOverrunMinutes", numDefault(0));
            fillDefault(m, "pauseReason", "");
            fillDefault(m, "exitRejections", numDefault(0));
            fillDefault(m, "exitCooldownUntil", numDefault(0));
            fillDefault(m, "exitCooldownMonoUntil", numDefault(0));
            fillDefault(m, "exitCooldownBootCount", numDefault(0));
            fillDefault(m, "outcomeEdited", Boolean.FALSE);
            fillDefault(m, "recovered", Boolean.FALSE);
            fillDefault(m, "dndApplied", Boolean.FALSE);
            fillDefault(m, "emergencyBypass", Boolean.FALSE);
            exactKeys(m, "session", "id", "areaId", "templateId", "scheduleRuleId", "state", "goalText", "plannedStart", "plannedMinutes", "startedAt", "endedAt", "breakMinutesTotal", "pauseCount", "pauseMinutesTotal", "lateStartMinutes", "doneCount", "doneUnit", "stuckPoint", "note", "focusScore", "integrityScore", "exitRequestId", "rescheduledFromId", "focusElapsedMs", "stateSince", "blockFocusMs", "stateElapsedMs", "anchorElapsedRealtime", "lastMonitoredElapsedRealtime", "gapAllowanceSeconds", "anchorBootCount", "restartRecordedBootCount", "dndPriorFilter", "dndAppliedFilter", "dndAppliedAt", "dndPermissionLostRecorded", "dndTamperRecordedAt", "breaksUsed", "breakLateMinutes", "pauseOverrunMinutes", "pauseReason", "exitRejections", "exitCooldownUntil", "exitCooldownMonoUntil", "exitCooldownBootCount", "outcomeEdited", "recovered", "dndApplied", "emergencyBypass");
            Session s = new Session();
            s.id = reqId(m, "id");
            s.areaId = reqStr(m, "areaId", 128);
            s.templateId = reqStr(m, "templateId", 128);
            s.scheduleRuleId = optStr(m, "scheduleRuleId", 128);
            s.state = reqEnum(m, "state", "scheduled", "checkin",
                    "active", "paused", "break", "completed", "broken",
                    "missed", "cancelled");
            s.goalText = reqStrTrunc(m, "goalText", 1_000_000);
            s.plannedStart = reqLong(m, "plannedStart", 0, MAX_TS);
            s.plannedMinutes = reqInt(m, "plannedMinutes", 1, 1440);
            s.startedAt = reqLong(m, "startedAt", 0, MAX_TS);
            s.endedAt = reqLong(m, "endedAt", 0, MAX_TS);
            s.breakMinutesTotal = reqInt(m, "breakMinutesTotal", 0, 100_000);
            s.pauseCount = reqInt(m, "pauseCount", 0, 100_000);
            s.pauseMinutesTotal = reqInt(m, "pauseMinutesTotal", 0, 100_000);
            s.lateStartMinutes = reqInt(m, "lateStartMinutes", 0, 100_000);
            s.doneCount = reqStrTrunc(m, "doneCount", 100_000);
            s.doneUnit = reqStrTrunc(m, "doneUnit", 200_000);
            s.stuckPoint = reqStrTrunc(m, "stuckPoint", 1_000_000);
            s.note = reqStrTrunc(m, "note", 1_000_000);
            s.focusScore = optInt(m, "focusScore", 0, 100);
            s.integrityScore = optInt(m, "integrityScore", 0, 100);
            s.exitRequestId = optStr(m, "exitRequestId", 128);
            s.rescheduledFromId = optStr(m, "rescheduledFromId", 128);
            s.focusElapsedMs = reqLong(m, "focusElapsedMs", 0, 1_000_000_000_000L);
            s.stateSince = reqLong(m, "stateSince", 0, MAX_TS);
            s.blockFocusMs = reqLong(m, "blockFocusMs", 0, 1_000_000_000_000L);
            s.stateElapsedMs = reqLong(m, "stateElapsedMs", 0, 1_000_000_000_000L);
            s.anchorElapsedRealtime = reqLong(m, "anchorElapsedRealtime", 0, 1_000_000_000_000L);
            s.lastMonitoredElapsedRealtime = reqLong(m, "lastMonitoredElapsedRealtime", 0, 1_000_000_000_000L);
            s.gapAllowanceSeconds = reqLong(m, "gapAllowanceSeconds", 0, 100_000_000L);
            s.anchorBootCount = reqInt(m, "anchorBootCount", 0, 1_000_000);
            s.restartRecordedBootCount = reqInt(m, "restartRecordedBootCount", 0, 1_000_000);
            s.dndPriorFilter = reqInt(m, "dndPriorFilter", -1, 4);
            s.dndAppliedFilter = reqInt(m, "dndAppliedFilter", -1, 4);
            s.dndAppliedAt = reqLong(m, "dndAppliedAt", 0, MAX_TS);
            s.dndPermissionLostRecorded = reqBool(m, "dndPermissionLostRecorded");
            s.dndTamperRecordedAt = reqLong(m, "dndTamperRecordedAt", 0, MAX_TS);
            s.breaksUsed = reqInt(m, "breaksUsed", 0, 100_000);
            s.breakLateMinutes = reqInt(m, "breakLateMinutes", 0, 100_000);
            s.pauseOverrunMinutes = reqInt(m, "pauseOverrunMinutes", 0, 100_000);
            s.pauseReason = reqEnum(m, "pauseReason", "", "water",
                    "bathroom", "prayer", "stretch", "other");
            s.exitRejections = reqInt(m, "exitRejections", 0, 100_000);
            s.exitCooldownUntil = reqLong(m, "exitCooldownUntil", 0, MAX_TS);
            s.exitCooldownMonoUntil = reqLong(m, "exitCooldownMonoUntil", 0, 1_000_000_000_000L);
            s.exitCooldownBootCount = reqInt(m, "exitCooldownBootCount", 0, 1_000_000);
            s.outcomeEdited = reqBool(m, "outcomeEdited");
            s.recovered = reqBool(m, "recovered");
            s.dndApplied = reqBool(m, "dndApplied");
            s.emergencyBypass = reqBool(m, "emergencyBypass");
            return s;
        }
    }

    static final class Event {
        long seq, at;
        String type = "", sessionId, detail = "";
        String prevHash = "", hash = "";
        Map<String, Object> toJson() {
            Map<String, Object> m = Json.map();
            m.put("seq", seq); m.put("at", at); m.put("type", type);
            m.put("sessionId", sessionId); m.put("detail", detail);
            m.put("prevHash", prevHash); m.put("hash", hash);
            return m;
        }
        void writeJson(Json.Sink b) {
            b.append('{');
            numField(b, true, "seq", seq);
            numField(b, false, "at", at);
            strField(b, false, "type", type);
            strField(b, false, "sessionId", sessionId);
            strField(b, false, "detail", detail);
            strField(b, false, "prevHash", prevHash);
            strField(b, false, "hash", hash);
            b.append('}');
        }
        static Event fromJson(Map<String, Object> m) {
            exactKeys(m, "event", "seq", "at", "type", "sessionId", "detail", "prevHash", "hash");
            Event e = new Event();
            e.seq = reqLong(m, "seq", 1, 100_000_000L);
            e.at = reqLong(m, "at", 0, MAX_TS);
            e.type = reqStr(m, "type", 64);
            if (e.type.isEmpty()) {
                throw new IllegalArgumentException("field type");
            }
            e.sessionId = optStr(m, "sessionId", 128);
            e.detail = reqStr(m, "detail", 120);
            e.prevHash = reqStr(m, "prevHash", 64);
            e.hash = reqStr(m, "hash", 64);
            if (!e.prevHash.matches("[0-9a-f]{64}")
                    || !e.hash.matches("[0-9a-f]{64}")) {
                throw new IllegalArgumentException("field hash");
            }
            return e;
        }
    }

    static final class ExitRequest {
        String id = newId(), sessionId = "";
        long at;
        String category = "other"; // health family work_urgent technical other
        String consequence = "", delegateHow = "", reasonText = "";
        boolean canDelegate, knewBefore;
        int learnedMinutesAgo = -1;
        String decision = "pending"; // pending (local only)|approved|rejected
        int score;
        List<String> reasons = new ArrayList<String>();
        String decidedBy = "local"; // local | ai:<provider>
        String codeHash;
        long codeExpiresAt, codeUsedAt;
        long codeExpiresMono; int codeExpiresBootCount;
        boolean codeExpiredSeen;
        int codeAttempts;
        Map<String, Object> toJson() {
            Map<String, Object> m = Json.map();
            m.put("id", id); m.put("sessionId", sessionId); m.put("at", at);
            m.put("category", category); m.put("consequence", consequence);
            m.put("canDelegate", canDelegate); m.put("delegateHow", delegateHow);
            m.put("knewBefore", knewBefore); m.put("learnedMinutesAgo", learnedMinutesAgo);
            m.put("reasonText", reasonText); m.put("decision", decision);
            m.put("score", score); m.put("reasons", Json.listOfStrings(reasons));
            m.put("decidedBy", decidedBy); m.put("codeHash", codeHash);
            m.put("codeExpiresAt", codeExpiresAt); m.put("codeUsedAt", codeUsedAt);
            m.put("codeExpiresMono", codeExpiresMono);
            m.put("codeExpiresBootCount", codeExpiresBootCount);
            m.put("codeExpiredSeen", codeExpiredSeen);
            m.put("codeAttempts", codeAttempts);
            return m;
        }
        void writeJson(Json.Sink b) {
            // Compact local form, same omission rule as
            // sessions: defaults are filled back on read.
            b.append('{');
            strField(b, true, "id", id);
            strField(b, false, "sessionId", sessionId);
            numField(b, false, "at", at);
            strField(b, false, "category", category);
            if (consequence != null && !consequence.isEmpty()) {
                strField(b, false, "consequence", consequence);
            }
            if (canDelegate) boolField(b, false, "canDelegate", true);
            if (delegateHow != null && !delegateHow.isEmpty()) {
                strField(b, false, "delegateHow", delegateHow);
            }
            if (knewBefore) boolField(b, false, "knewBefore", true);
            if (learnedMinutesAgo != -1) numField(b, false,
                    "learnedMinutesAgo", learnedMinutesAgo);
            if (reasonText != null && !reasonText.isEmpty()) {
                strField(b, false, "reasonText", reasonText);
            }
            strField(b, false, "decision", decision);
            if (score != 0) numField(b, false, "score", score);
            if (reasons != null && !reasons.isEmpty()) {
                strListField(b, false, "reasons", reasons);
            }
            if (decidedBy != null && !"local".equals(decidedBy)) {
                strField(b, false, "decidedBy", decidedBy);
            }
            if (codeHash != null) {
                strField(b, false, "codeHash", codeHash);
            }
            if (codeExpiresAt != 0) numField(b, false,
                    "codeExpiresAt", codeExpiresAt);
            if (codeUsedAt != 0) numField(b, false,
                    "codeUsedAt", codeUsedAt);
            if (codeExpiresMono != 0) numField(b, false,
                    "codeExpiresMono", codeExpiresMono);
            if (codeExpiresBootCount != 0) numField(b, false,
                    "codeExpiresBootCount", codeExpiresBootCount);
            if (codeExpiredSeen) boolField(b, false,
                    "codeExpiredSeen", true);
            if (codeAttempts != 0) numField(b, false,
                    "codeAttempts", codeAttempts);
            b.append('}');
        }
        static ExitRequest fromJson(Map<String, Object> m) {
            fillDefault(m, "consequence", "");
            fillDefault(m, "canDelegate", Boolean.FALSE);
            fillDefault(m, "delegateHow", "");
            fillDefault(m, "knewBefore", Boolean.FALSE);
            fillDefault(m, "learnedMinutesAgo", numDefault(-1));
            fillDefault(m, "reasonText", "");
            fillDefault(m, "score", numDefault(0));
            fillDefault(m, "reasons", new ArrayList<Object>());
            fillDefault(m, "decidedBy", "local");
            fillDefault(m, "codeHash", null);
            fillDefault(m, "codeExpiresAt", numDefault(0));
            fillDefault(m, "codeUsedAt", numDefault(0));
            fillDefault(m, "codeExpiresMono", numDefault(0));
            fillDefault(m, "codeExpiresBootCount", numDefault(0));
            fillDefault(m, "codeExpiredSeen", Boolean.FALSE);
            fillDefault(m, "codeAttempts", numDefault(0));
            exactKeys(m, "exitrequest", "id", "sessionId", "at", "category", "consequence", "canDelegate", "delegateHow", "knewBefore", "learnedMinutesAgo", "reasonText", "decision", "score", "reasons", "decidedBy", "codeHash", "codeExpiresAt", "codeUsedAt", "codeExpiresMono", "codeExpiresBootCount", "codeExpiredSeen", "codeAttempts");
            ExitRequest r = new ExitRequest();
            r.id = reqId(m, "id");
            r.sessionId = reqStr(m, "sessionId", 128);
            r.at = reqLong(m, "at", 0, MAX_TS);
            r.category = reqEnum(m, "category", "health", "family",
                    "work_urgent", "technical", "other");
            r.consequence = reqStrTrunc(m, "consequence", 1_000_000);
            r.canDelegate = reqBool(m, "canDelegate");
            r.delegateHow = reqStrTrunc(m, "delegateHow", 1_000_000);
            r.knewBefore = reqBool(m, "knewBefore");
            r.learnedMinutesAgo = reqInt(m, "learnedMinutesAgo", -1, 100_000);
            r.reasonText = reqStrTrunc(m, "reasonText", 1_000_000);
            r.decision = reqEnum(m, "decision", "pending",
                    "approved", "rejected");
            r.score = reqInt(m, "score", -100, 100);
            r.reasons = reqStrList(m, "reasons", 100, 5000);
            r.decidedBy = reqStr(m, "decidedBy", 64);
            if (!"local".equals(r.decidedBy)
                    && !r.decidedBy.startsWith("ai:")) {
                throw new IllegalArgumentException("field decidedBy");
            }
            // An upper-case/corrupt code hash loads and verifies
            // as invalid without consuming an attempt.
            r.codeHash = optStr(m, "codeHash", 5000);
            r.codeExpiresAt = reqLong(m, "codeExpiresAt", 0, MAX_TS);
            r.codeExpiresMono = reqLong(m, "codeExpiresMono", 0, 1_000_000_000_000L);
            r.codeExpiresBootCount = reqInt(m, "codeExpiresBootCount", 0, 1_000_000);
            r.codeExpiredSeen = reqBool(m, "codeExpiredSeen");
            r.codeUsedAt = reqLong(m, "codeUsedAt", 0, MAX_TS);
            r.codeAttempts = reqInt(m, "codeAttempts", 0, 5);
            return r;
        }
    }

    static final class Settings {
        String language = "system"; // system|ar|en
        boolean alertsSound = true, alertsEscalate = true;
        String aiProvider, aiModel, aiBaseUrl;
        long aiConsentAt;
        // Consent binding, local to this device only: the provider,
        // base URL and model the user actually consented to. Never
        // written into a backup.
        String aiConsentProvider, aiConsentBaseUrl, aiConsentModel;
        String aiConsentDestination;
        int aiConsentPayloadVersion;
        boolean strongerLock, dndDuringSession = true;
        Map<String, Object> toJson() {
            Map<String, Object> m = Json.map();
            m.put("language", language);
            m.put("alertsSound", alertsSound); m.put("alertsEscalate", alertsEscalate);
            m.put("aiProvider", aiProvider); m.put("aiModel", aiModel);
            m.put("aiBaseUrl", aiBaseUrl); m.put("aiConsentAt", aiConsentAt);
            m.put("aiConsentProvider", aiConsentProvider);
            m.put("aiConsentBaseUrl", aiConsentBaseUrl);
            m.put("aiConsentModel", aiConsentModel);
            m.put("aiConsentDestination", aiConsentDestination);
            m.put("aiConsentPayloadVersion", aiConsentPayloadVersion);
            m.put("strongerLock", strongerLock); m.put("dndDuringSession", dndDuringSession);
            return m;
        }
        void writeJson(Json.Sink b) {
            b.append('{');
            strField(b, true, "language", language);
            boolField(b, false, "alertsSound", alertsSound);
            boolField(b, false, "alertsEscalate", alertsEscalate);
            strField(b, false, "aiProvider", aiProvider);
            strField(b, false, "aiModel", aiModel);
            strField(b, false, "aiBaseUrl", aiBaseUrl);
            numField(b, false, "aiConsentAt", aiConsentAt);
            strField(b, false, "aiConsentProvider", aiConsentProvider);
            strField(b, false, "aiConsentBaseUrl", aiConsentBaseUrl);
            strField(b, false, "aiConsentModel", aiConsentModel);
            strField(b, false, "aiConsentDestination", aiConsentDestination);
            numField(b, false, "aiConsentPayloadVersion",
                    aiConsentPayloadVersion);
            boolField(b, false, "strongerLock", strongerLock);
            boolField(b, false, "dndDuringSession", dndDuringSession);
            b.append('}');
        }
        static Settings fromJson(Map<String, Object> m) {
            // Destination/payload-version are newer local-only
            // consent fields: old local files load without them and
            // simply have no valid consent until re-bound.
            rejectUnknownKeys(m, "settings", "language", "alertsSound", "alertsEscalate", "aiProvider", "aiModel", "aiBaseUrl", "aiConsentAt", "aiConsentProvider", "aiConsentBaseUrl", "aiConsentModel", "aiConsentDestination", "aiConsentPayloadVersion", "strongerLock", "dndDuringSession");
            for (String k : new String[]{"language", "alertsSound",
                    "alertsEscalate", "aiProvider", "aiModel", "aiBaseUrl",
                    "aiConsentAt", "aiConsentProvider", "aiConsentBaseUrl",
                    "aiConsentModel", "strongerLock", "dndDuringSession"}) {
                if (!m.containsKey(k)) {
                    throw new IllegalArgumentException(
                            "missing settings field: " + k);
                }
            }
            Settings s = new Settings();
            s.language = reqEnum(m, "language", "system", "ar", "en");
            s.alertsSound = reqBool(m, "alertsSound");
            s.alertsEscalate = reqBool(m, "alertsEscalate");
            s.aiProvider = optStr(m, "aiProvider", 5000);
            if (s.aiProvider != null
                    && !"openai-compatible".equals(s.aiProvider)
                    && !"anthropic".equals(s.aiProvider)
                    && !"gemini".equals(s.aiProvider)) {
                // Corrupt/orphan AI loads; export strips it.
                s.aiProvider = null;
            }
            s.aiModel = optStr(m, "aiModel", 100_000);
            s.aiBaseUrl = optStr(m, "aiBaseUrl", 100_000);
            s.aiConsentAt = reqLong(m, "aiConsentAt", 0, MAX_TS);
            s.aiConsentProvider = optStr(m, "aiConsentProvider", 5000);
            s.aiConsentBaseUrl = optStr(m, "aiConsentBaseUrl", 100_000);
            s.aiConsentModel = optStr(m, "aiConsentModel", 100_000);
            s.aiConsentDestination = m.containsKey("aiConsentDestination")
                    ? optStr(m, "aiConsentDestination", 100_000) : null;
            s.aiConsentPayloadVersion =
                    m.containsKey("aiConsentPayloadVersion")
                    ? reqInt(m, "aiConsentPayloadVersion", 0, 1_000_000) : 0;
            s.strongerLock = reqBool(m, "strongerLock");
            s.dndDuringSession = reqBool(m, "dndDuringSession");
            return s;
        }
    }

    static final class Doc {
        /** The one document lock: estimate, append, index,
         *  snapshot and every store mutation share it, so no
         *  estimate/append pair can interleave across locks. */
        static final Object LOCK = new Object();
        int version = 1;
        List<Area> areas = new ArrayList<Area>();
        List<Template> templates = new ArrayList<Template>();
        List<ScheduleRule> rules = new ArrayList<ScheduleRule>();
        List<Session> sessions = new ArrayList<Session>();
        List<Event> events = new ArrayList<Event>();
        List<ExitRequest> exits = new ArrayList<ExitRequest>();
        Settings settings = new Settings();
        long lastHeartbeat;
        long lastHeartbeatElapsedRealtime;
        int lastBootCount;
        int pendingDndRestoreFilter = -1;
        int pendingDndAppliedFilter = -1;
        long pendingDndRestoreAt;
        boolean accessibilityWasOn = true;
        // Transient indexes extended by the appended tail; hits
        // validate position identity in O(1), so a same-size
        // delete+add rebuilds instead of returning a stale record.
        // A miss scans the list once for the key before answering
        // null: a same-size delete+add whose new record is asked
        // for first is found and rebuilds, while a truly absent
        // id (stale alarm, deleted area) costs one scan, never a
        // rebuild. A record replaced in place under a new id is
        // found the same way.
        private transient java.util.Map<String, Area> areaIndex;
        private transient java.util.Map<String, Template> templateIndex;
        private transient java.util.Map<String, Session> sessionIndex;
        private transient java.util.Map<String, Integer> areaPos;
        private transient java.util.Map<String, Integer> templatePos;
        private transient java.util.Map<String, Integer> sessionPos;
        private transient int areaIndexSize = -1;
        private transient int templateIndexSize = -1;
        private transient int sessionIndexSize = -1;
        private transient Session liveCache;
        private transient long mutationGeneration;
        long mutationGeneration() {
            synchronized (LOCK) { return mutationGeneration; }
        }

        void invalidateIndexes() {
          synchronized (LOCK) {
            mutationGeneration++;
            areaIndex = null; templateIndex = null; sessionIndex = null;
            areaPos = null; templatePos = null; sessionPos = null;
            areaIndexSize = -1; templateIndexSize = -1;
            sessionIndexSize = -1; liveCache = null;
          }
        }
        private interface IdOf<T> { String id(T record); }
        /** True when some record's normalised id is the key, in
         *  any GUID spelling the index itself would fold. */
        private static <T> boolean presentById(
                java.util.List<T> records, String key, IdOf<T> idOf) {
            for (T record : records) {
                String id = idOf.id(record);
                if (id == null) continue;
                if (id.equals(key)
                        || (id.length() == 36 && key.length() == 36
                            && id.equalsIgnoreCase(key))
                        || ((id.length() == 32 || id.length() == 34
                                || id.length() == 38)
                            && key.equals(
                                Logic.normalizeGuidId(id)))) {
                    return true;
                }
            }
            return false;
        }
        private void rebuildAreas() {
            areaIndex = new java.util.HashMap<String, Area>();
            areaPos = new java.util.HashMap<String, Integer>();
            for (int i = 0; i < areas.size(); i++) {
                String k = Logic.normalizeGuidId(areas.get(i).id);
                areaIndex.put(k, areas.get(i));
                areaPos.put(k, i);
            }
            areaIndexSize = areas.size();
        }
        private void rebuildTemplates() {
            templateIndex = new java.util.HashMap<String, Template>();
            templatePos = new java.util.HashMap<String, Integer>();
            for (int i = 0; i < templates.size(); i++) {
                String k = Logic.normalizeGuidId(templates.get(i).id);
                templateIndex.put(k, templates.get(i));
                templatePos.put(k, i);
            }
            templateIndexSize = templates.size();
        }
        private void rebuildSessions() {
            sessionIndex = new java.util.HashMap<String, Session>();
            sessionPos = new java.util.HashMap<String, Integer>();
            for (int i = 0; i < sessions.size(); i++) {
                String k = Logic.normalizeGuidId(sessions.get(i).id);
                sessionIndex.put(k, sessions.get(i));
                sessionPos.put(k, i);
            }
            sessionIndexSize = sessions.size();
        }
        Area area(String id) {
            synchronized (LOCK) {
                return areaLocked(id);
            }
        }
        private Area areaLocked(String id) {
            if (id == null) return null;
            if (areaIndex == null || areaIndexSize > areas.size()) {
                rebuildAreas();
            }
            while (areaIndexSize < areas.size()) {
                Area a = areas.get(areaIndexSize);
                String k = Logic.normalizeGuidId(a.id);
                areaIndex.put(k, a);
                areaPos.put(k, areaIndexSize);
                areaIndexSize++;
            }
            String key = Logic.normalizeGuidId(id.trim());
            Area hit = areaIndex.get(key);
            if (hit == null) {
                if (!presentById(areas, key, new IdOf<Area>() {
                        @Override public String id(Area a) {
                            return a.id;
                        }
                    })) return null;
                rebuildAreas();
                return areaIndex.get(key);
            }
            Integer pos = areaPos.get(key);
            if (pos == null || pos >= areas.size()
                    || areas.get(pos) != hit) {
                rebuildAreas();
                hit = areaIndex.get(key);
            }
            return hit;
        }
        Template template(String id) {
            synchronized (LOCK) {
                return templateLocked(id);
            }
        }
        private Template templateLocked(String id) {
            if (id == null) return null;
            if (templateIndex == null
                    || templateIndexSize > templates.size()) {
                rebuildTemplates();
            }
            while (templateIndexSize < templates.size()) {
                Template t = templates.get(templateIndexSize);
                String k = Logic.normalizeGuidId(t.id);
                templateIndex.put(k, t);
                templatePos.put(k, templateIndexSize);
                templateIndexSize++;
            }
            String key = Logic.normalizeGuidId(id.trim());
            Template hit = templateIndex.get(key);
            if (hit == null) {
                if (!presentById(templates, key,
                        new IdOf<Template>() {
                        @Override public String id(Template t) {
                            return t.id;
                        }
                    })) return null;
                rebuildTemplates();
                return templateIndex.get(key);
            }
            Integer pos = templatePos.get(key);
            if (pos == null || pos >= templates.size()
                    || templates.get(pos) != hit) {
                rebuildTemplates();
                hit = templateIndex.get(key);
            }
            return hit;
        }
        Session session(String id) {
            synchronized (LOCK) {
                return sessionLocked(id);
            }
        }
        private Session sessionLocked(String id) {
            if (id == null) return null;
            if (sessionIndex == null
                    || sessionIndexSize > sessions.size()) {
                rebuildSessions();
            }
            while (sessionIndexSize < sessions.size()) {
                Session x = sessions.get(sessionIndexSize);
                String k = Logic.normalizeGuidId(x.id);
                sessionIndex.put(k, x);
                sessionPos.put(k, sessionIndexSize);
                sessionIndexSize++;
            }
            String key = Logic.normalizeGuidId(id.trim());
            Session hit = sessionIndex.get(key);
            if (hit == null) {
                if (!presentById(sessions, key,
                        new IdOf<Session>() {
                        @Override public String id(Session x) {
                            return x.id;
                        }
                    })) return null;
                rebuildSessions();
                return sessionIndex.get(key);
            }
            Integer pos = sessionPos.get(key);
            if (pos == null || pos >= sessions.size()
                    || sessions.get(pos) != hit) {
                rebuildSessions();
                hit = sessionIndex.get(key);
            }
            return hit;
        }
        Session liveSession() {
            synchronized (LOCK) {
                return liveSessionLocked();
            }
        }
        private Session liveSessionLocked() {
            if (liveCache != null && liveCache.isLive()
                    && session(liveCache.id) == liveCache) {
                return liveCache;
            }
            liveCache = null;
            for (Session x : sessions) {
                if (x.isLive()) { liveCache = x; return x; }
            }
            return null;
        }
        Session otherLiveSession(String sessionId) {
            synchronized (LOCK) {
                Session live = liveSessionLocked();
                if (live != null && !live.id.equals(sessionId)) {
                    return live;
                }
                for (Session s : sessions) {
                    if (s.isLive() && !s.id.equals(sessionId)) {
                        return s;
                    }
                }
                return null;
            }
        }
        String toJsonString() {
            synchronized (LOCK) {
                return toJsonStringLocked();
            }
        }
        private String toJsonStringLocked() {
            Json.StringSink sink = new Json.StringSink(
                    (int) Math.min(Math.max(jsonHintChars(), 1 << 16),
                            80L * 1024 * 1024));
            writeJsonTo(sink);
            return sink.b.toString();
        }
        /** UTF-8 form written directly to bytes: saving a
         *  near-cap Arabic document never holds the UTF-16
         *  String and its encoded copy beside the document. */
        byte[] toJsonBytes() {
            synchronized (LOCK) {
                return toJsonBytesLocked();
            }
        }
        private byte[] toJsonBytesLocked() {
            // Exact presize: toBytes returns the buffer itself,
            // never a second full copy beside it.
            Json.Utf8Sink sink = new Json.Utf8Sink(
                    Logic.estimateDocBytes(this), true);
            writeJsonTo(sink);
            return sink.toBytes();
        }
        private long jsonHintChars() {
            long hint = 4096L + events.size() * 300L
                    + sessions.size() * 900L + exits.size() * 500L
                    + (areas.size() + templates.size()
                            + rules.size()) * 600L;
            // Text-heavy documents must presize from the text itself:
            // count-only hints double a 32 MiB builder at save time.
            for (Area a : areas) {
                hint += textLen(a.id) + textLen(a.name) + textLen(a.goal)
                        + listTextLen(a.blockedApps)
                        + listTextLen(a.allowedApps)
                        + listTextLen(a.blockedSites)
                        + listTextLen(a.allowedSites);
            }
            for (Template t : templates) {
                hint += textLen(t.id) + textLen(t.name)
                        + textLen(t.kind) + textLen(t.strictness);
            }
            for (ScheduleRule r : rules) {
                hint += textLen(r.id) + textLen(r.areaId)
                        + textLen(r.templateId) + textLen(r.goalText);
            }
            for (Session x : sessions) {
                hint += textLen(x.id) + textLen(x.areaId)
                        + textLen(x.templateId)
                        + textLen(x.scheduleRuleId) + textLen(x.state)
                        + textLen(x.goalText) + textLen(x.doneCount)
                        + textLen(x.doneUnit) + textLen(x.stuckPoint)
                        + textLen(x.note) + textLen(x.exitRequestId)
                        + textLen(x.rescheduledFromId)
                        + textLen(x.pauseReason);
            }
            for (Event e : events) {
                hint += textLen(e.type) + textLen(e.sessionId)
                        + textLen(e.detail) + textLen(e.prevHash)
                        + textLen(e.hash);
            }
            for (ExitRequest r : exits) {
                hint += textLen(r.id) + textLen(r.sessionId)
                        + textLen(r.category) + textLen(r.consequence)
                        + textLen(r.delegateHow) + textLen(r.reasonText)
                        + textLen(r.decision) + textLen(r.decidedBy)
                        + textLen(r.codeHash) + listTextLen(r.reasons);
            }
            if (settings != null) {
                hint += textLen(settings.language)
                        + textLen(settings.aiProvider)
                        + textLen(settings.aiModel)
                        + textLen(settings.aiBaseUrl)
                        + textLen(settings.aiConsentProvider)
                        + textLen(settings.aiConsentBaseUrl)
                        + textLen(settings.aiConsentModel)
                        + textLen(settings.aiConsentDestination);
            }
            return hint;
        }
        private void writeJsonTo(Json.Sink b) {
            b.append('{');
            numField(b, true, "version", version);
            key(b, false, "areas");
            b.append('[');
            for (int i = 0; i < areas.size(); i++) {
                if (i > 0) b.append(',');
                areas.get(i).writeJson(b);
            }
            b.append(']');
            key(b, false, "templates");
            b.append('[');
            for (int i = 0; i < templates.size(); i++) {
                if (i > 0) b.append(',');
                templates.get(i).writeJson(b);
            }
            b.append(']');
            key(b, false, "rules");
            b.append('[');
            for (int i = 0; i < rules.size(); i++) {
                if (i > 0) b.append(',');
                rules.get(i).writeJson(b);
            }
            b.append(']');
            key(b, false, "sessions");
            b.append('[');
            for (int i = 0; i < sessions.size(); i++) {
                if (i > 0) b.append(',');
                sessions.get(i).writeJson(b);
            }
            b.append(']');
            key(b, false, "events");
            b.append('[');
            for (int i = 0; i < events.size(); i++) {
                if (i > 0) b.append(',');
                events.get(i).writeJson(b);
            }
            b.append(']');
            key(b, false, "exits");
            b.append('[');
            for (int i = 0; i < exits.size(); i++) {
                if (i > 0) b.append(',');
                exits.get(i).writeJson(b);
            }
            b.append(']');
            key(b, false, "settings");
            settings.writeJson(b);
            numField(b, false, "lastHeartbeat", lastHeartbeat);
            numField(b, false, "lastHeartbeatElapsedRealtime",
                    lastHeartbeatElapsedRealtime);
            numField(b, false, "lastBootCount", lastBootCount);
            numField(b, false, "pendingDndRestoreFilter",
                    pendingDndRestoreFilter);
            numField(b, false, "pendingDndAppliedFilter",
                    pendingDndAppliedFilter);
            numField(b, false, "pendingDndRestoreAt", pendingDndRestoreAt);
            boolField(b, false, "accessibilityWasOn", accessibilityWasOn);
            b.append('}');
        }
        static Doc fromJsonBytes(final byte[] json) {
            // Section by section when the top level has exactly
            // the written shape in written order: each section
            // tree is converted and released before the next is
            // parsed, so an all-caps local file never holds the
            // bytes, the whole tree and the document at once.
            final java.util.Map<String, int[]> ranges =
                    json == null ? null : Logic.sectionRanges(
                            json, 0, json.length, new String[]{
                                    "version", "areas", "templates",
                                    "rules", "sessions", "events",
                                    "exits", "settings",
                                    "lastHeartbeat",
                                    "lastHeartbeatElapsedRealtime",
                                    "lastBootCount",
                                    "pendingDndRestoreFilter",
                                    "pendingDndAppliedFilter",
                                    "pendingDndRestoreAt",
                                    "accessibilityWasOn"});
            if (ranges == null) {
                return fromParsed(Json.parseUtf8(json));
            }
            return fromSections(new SectionSource() {
                @Override public Object section(String key) {
                    int[] r = ranges.get(key);
                    return Json.parseUtf8(json, r[0], r[1] - r[0]);
                }
            }, null);
        }
        static Doc fromJsonString(String json) {
            return fromParsed(Json.parse(json));
        }
        private interface SectionSource {
            Object section(String key);
        }
        private static Doc fromParsed(Object parsed) {
            if (!(parsed instanceof Map)) throw new IllegalArgumentException("doc object");
            final Map<String, Object> m = Json.obj(parsed);
            return fromSections(new SectionSource() {
                @Override public Object section(String key) {
                    return m.get(key);
                }
            }, m);
        }
        private static Doc fromSections(SectionSource source,
                                        Map<String, Object> root) {
            Doc d = new Doc();
            Object versionValue = source.section("version");
            // A fractional version (1.0, 2.5) is malformed, never a
            // newer version to open read-only and never truncated.
            if (!(versionValue instanceof Json.Num)
                    || !((Json.Num) versionValue).integralLexeme) {
                throw new IllegalArgumentException("doc version");
            }
            d.version = (int) ((Json.Num) versionValue).v;
            if (d.version > 1) {
                throw new UnsupportedVersionException(
                        "unsupported doc version: " + d.version);
            }
            if (d.version != 1) throw new IllegalArgumentException("doc version");
            if (root != null) {
                // Whole-tree path: the root key set is judged
                // here. The sectional path only runs when the
                // keys are exactly this set in this order.
                exactKeys(root, "doc", "version", "areas",
                        "templates", "rules", "sessions", "events",
                        "exits", "settings", "lastHeartbeat",
                        "lastHeartbeatElapsedRealtime",
                        "lastBootCount", "pendingDndRestoreFilter",
                        "pendingDndAppliedFilter",
                        "pendingDndRestoreAt", "accessibilityWasOn");
            }
            java.util.Set<String> ids = new java.util.HashSet<String>();
            java.util.List<Object> raw_areas = requiredArrayValue(source.section("areas"), "areas", 5096);
            for (int ri = 0; ri < raw_areas.size(); ri++) {
                Object o = raw_areas.set(ri, null);
                Area x = Area.fromJson(requiredObject(o));
                if (!ids.add("a:" + x.id)) throw new IllegalArgumentException("duplicate area id");
                d.areas.add(x);
            }
            java.util.List<Object> raw_templates = requiredArrayValue(source.section("templates"), "templates", 5096);
            for (int ri = 0; ri < raw_templates.size(); ri++) {
                Object o = raw_templates.set(ri, null);
                Template x = Template.fromJson(requiredObject(o));
                if (!ids.add("t:" + x.id)) throw new IllegalArgumentException("duplicate template id");
                d.templates.add(x);
            }
            java.util.List<Object> raw_rules = requiredArrayValue(source.section("rules"), "rules", 1000);
            for (int ri = 0; ri < raw_rules.size(); ri++) {
                Object o = raw_rules.set(ri, null);
                ScheduleRule x = ScheduleRule.fromJson(requiredObject(o));
                if (!ids.add("r:" + x.id)) throw new IllegalArgumentException("duplicate rule id");
                d.rules.add(x);
            }
            java.util.List<Object> raw_sessions = requiredArrayValue(source.section("sessions"), "sessions", 34_096);
            for (int ri = 0; ri < raw_sessions.size(); ri++) {
                Object o = raw_sessions.set(ri, null);
                Session x = Session.fromJson(requiredObject(o));
                if (!ids.add("s:" + x.id)) throw new IllegalArgumentException("duplicate session id");
                d.sessions.add(x);
            }
            java.util.List<Object> raw_events = requiredArrayValue(source.section("events"), "events", 100_000);
            for (int ri = 0; ri < raw_events.size(); ri++) {
                Object o = raw_events.set(ri, null);
                Event e = Event.fromJson(requiredObject(o));
                // Clear corruption gate at load: seq must be exactly
                // sequential from 1. Duplicate/decreasing/gapped seq
                // is never silently accepted to fail a later check.
                if (e.seq != d.events.size() + 1L) {
                    throw new IllegalArgumentException(
                            "event seq out of order: " + e.seq);
                }
                d.events.add(e);
            }
            java.util.List<Object> raw_exits = requiredArrayValue(source.section("exits"), "exits", 30_000);
            for (int ri = 0; ri < raw_exits.size(); ri++) {
                Object o = raw_exits.set(ri, null);
                ExitRequest x = ExitRequest.fromJson(requiredObject(o));
                if (!ids.add("x:" + x.id)) throw new IllegalArgumentException("duplicate exit id");
                d.exits.add(x);
            }
            d.settings = Settings.fromJson(
                    requiredObject(source.section("settings")));
            Map<String, Object> m = new java.util.HashMap<
                    String, Object>();
            for (String k : new String[]{"lastHeartbeat",
                    "lastHeartbeatElapsedRealtime", "lastBootCount",
                    "pendingDndRestoreFilter",
                    "pendingDndAppliedFilter", "pendingDndRestoreAt",
                    "accessibilityWasOn"}) {
                m.put(k, source.section(k));
            }
            d.lastHeartbeat = reqLong(m, "lastHeartbeat", 0, MAX_TS);
            d.lastHeartbeatElapsedRealtime = reqLong(m,
                    "lastHeartbeatElapsedRealtime", 0, 1_000_000_000_000L);
            d.lastBootCount = reqInt(m, "lastBootCount", 0, 1_000_000);
            d.pendingDndRestoreFilter = reqInt(m, "pendingDndRestoreFilter", -1, 4);
            d.pendingDndAppliedFilter = reqInt(m, "pendingDndAppliedFilter", -1, 4);
            d.pendingDndRestoreAt = reqLong(m, "pendingDndRestoreAt", 0, MAX_TS);
            d.accessibilityWasOn = reqBool(m, "accessibilityWasOn");
            normalizeLocalDoc(d);
            return d;
        }
        private static boolean isStandardBuiltinId(String id) {
            return "builtin-exam".equals(id)
                    || "builtin-deep".equals(id)
                    || "builtin-review".equals(id)
                    || "builtin-work".equals(id)
                    || "builtin-code".equals(id)
                    || "builtin-read".equals(id);
        }

        private static String normId(String id) {
            return id == null ? null
                    : Logic.normalizeGuidId(id.trim());
        }
        private static String normOptId(String id) {
            String v = normId(id);
            return v == null || v.isEmpty() ? null : v;
        }
        /** Local-load repair: ids/refs trimmed and GUID-folded,
         *  area/template/rule non-canonical or duplicate ids
         *  renamed with references re-pointed, reserved builtin
         *  ids (builtin_exam included) renamed, and at most one
         *  live session survives. Session/exit ids with inner
         *  spaces stay until export repair rechains the copy,
         *  so the stored hash chain is never falsified here. */
        private static void normalizeLocalDoc(Doc d) {
            for (Area a : d.areas) a.id = normId(a.id);
            for (Template t : d.templates) t.id = normId(t.id);
            for (ScheduleRule r : d.rules) {
                r.id = normId(r.id);
                r.areaId = normId(r.areaId);
                r.templateId = normId(r.templateId);
            }
            for (Session x : d.sessions) {
                x.id = normId(x.id);
                x.areaId = normId(x.areaId);
                x.templateId = normId(x.templateId);
                x.scheduleRuleId = normOptId(x.scheduleRuleId);
                x.exitRequestId = normOptId(x.exitRequestId);
                x.rescheduledFromId = normOptId(x.rescheduledFromId);
            }
            for (ExitRequest r : d.exits) {
                r.id = normId(r.id);
                r.sessionId = normId(r.sessionId);
            }
            for (Event e : d.events) {
                e.sessionId = normOptId(e.sessionId);
            }
            // Areas: rename non-canonical/duplicate, remap refs.
            {
                java.util.Map<String, String> remap =
                        new java.util.HashMap<String, String>();
                java.util.Set<String> used =
                        new java.util.HashSet<String>();
                for (Area a : d.areas) {
                    String old = a.id;
                    if (!Logic.isCanonicalId(old) || used.contains(old)) {
                        String fresh = newId();
                        while (used.contains(fresh)) fresh = newId();
                        if (!remap.containsKey(old)) remap.put(old, fresh);
                        a.id = fresh;
                    } else if (!remap.containsKey(old)) {
                        remap.put(old, old);
                    }
                    used.add(a.id);
                }
                for (ScheduleRule r : d.rules) {
                    String m = remap.get(r.areaId);
                    if (m != null) r.areaId = m;
                }
                for (Session x : d.sessions) {
                    String m = remap.get(x.areaId);
                    if (m != null) x.areaId = m;
                }
            }
            // Templates likewise (reserved handled below too).
            {
                java.util.Map<String, String> remap =
                        new java.util.HashMap<String, String>();
                java.util.Set<String> used =
                        new java.util.HashSet<String>();
                for (Template t : d.templates) {
                    String old = t.id;
                    if (!Logic.isCanonicalId(old) || used.contains(old)) {
                        String fresh = newId();
                        while (used.contains(fresh)) fresh = newId();
                        if (!remap.containsKey(old)) remap.put(old, fresh);
                        t.id = fresh;
                        t.builtin = false;
                    } else if (!remap.containsKey(old)) {
                        remap.put(old, old);
                    }
                    used.add(t.id);
                }
                for (ScheduleRule r : d.rules) {
                    String m = remap.get(r.templateId);
                    if (m != null) r.templateId = m;
                }
                for (Session x : d.sessions) {
                    String m = remap.get(x.templateId);
                    if (m != null) x.templateId = m;
                }
            }
            // Rules: rename, remap session scheduleRuleId.
            {
                java.util.Map<String, String> remap =
                        new java.util.HashMap<String, String>();
                java.util.Set<String> used =
                        new java.util.HashSet<String>();
                for (ScheduleRule r : d.rules) {
                    String old = r.id;
                    if (!Logic.isCanonicalId(old) || used.contains(old)) {
                        String fresh = newId();
                        while (used.contains(fresh)) fresh = newId();
                        if (!remap.containsKey(old)) remap.put(old, fresh);
                        r.id = fresh;
                    } else if (!remap.containsKey(old)) {
                        remap.put(old, old);
                    }
                    used.add(r.id);
                }
                for (Session x : d.sessions) {
                    if (x.scheduleRuleId != null) {
                        String m = remap.get(x.scheduleRuleId);
                        if (m != null) x.scheduleRuleId = m;
                    }
                }
            }
            // Duplicate session/exit ids after folding: later
            // records get a fresh id, references stay with first.
            {
                java.util.Set<String> used =
                        new java.util.HashSet<String>();
                for (Session x : d.sessions) {
                    if (used.contains(x.id)) {
                        String fresh = newId();
                        while (used.contains(fresh)) fresh = newId();
                        x.id = fresh;
                    }
                    used.add(x.id);
                }
                used.clear();
                for (ExitRequest r : d.exits) {
                    if (used.contains(r.id)) {
                        String fresh = newId();
                        while (used.contains(fresh)) fresh = newId();
                        r.id = fresh;
                    }
                    used.add(r.id);
                }
            }
            // At most one live session: earliest survives.
            Session keep = null;
            long keepAt = Long.MAX_VALUE;
            for (Session x : d.sessions) {
                if (!x.isLive()) continue;
                long at = x.startedAt != 0 ? x.startedAt : x.plannedStart;
                if (at < keepAt) { keepAt = at; keep = x; }
            }
            if (keep != null) {
                for (Session x : d.sessions) {
                    if (x == keep || !x.isLive()) continue;
                    if (x.startedAt == 0) {
                        x.state = "cancelled";
                        x.endedAt = Math.max(0, x.plannedStart);
                        x.focusScore = null;
                        x.integrityScore = null;
                    } else {
                        x.state = "broken";
                        long end = x.endedAt > x.startedAt ? x.endedAt
                                : x.startedAt
                                        + Math.max(1, x.plannedMinutes)
                                                * 60_000L;
                        x.endedAt = Math.min(MAX_TS, end);
                    }
                    x.dndApplied = false;
                }
            }
            renameNonstandardBuiltinTemplates(d);
            d.invalidateIndexes();
        }
        private static void renameNonstandardBuiltinTemplates(Doc d) {
            java.util.Map<String, String> remap =
                    new java.util.HashMap<String, String>();
            java.util.Set<String> used =
                    new java.util.HashSet<String>();
            for (Template t : d.templates) used.add(t.id);
            for (Template t : d.templates) {
                String low = t.id == null ? ""
                        : t.id.toLowerCase(java.util.Locale.ROOT);
                if (!isStandardBuiltinId(t.id)
                        && (low.startsWith("builtin-")
                                || low.startsWith("builtin:")
                                || low.startsWith("builtin_"))) {
                    String fresh = newId();
                    while (used.contains(fresh)) fresh = newId();
                    used.add(fresh);
                    remap.put(t.id, fresh);
                    t.id = fresh;
                    t.builtin = false;
                }
            }
            if (remap.isEmpty()) return;
            for (ScheduleRule r : d.rules) {
                String m = remap.get(r.templateId);
                if (m != null) r.templateId = m;
            }
            for (Session x : d.sessions) {
                String m = remap.get(x.templateId);
                if (m != null) x.templateId = m;
            }
            d.invalidateIndexes();
        }
        private static java.util.List<Object> requiredArrayValue(
                Object v, String key, int max) {
            if (!(v instanceof java.util.List)
                    || ((java.util.List<?>) v).size() > max) {
                throw new IllegalArgumentException("doc " + key);
            }
            return Json.arr(v);
        }
        private static Map<String, Object> requiredObject(Object v) {
            if (!(v instanceof Map)) throw new IllegalArgumentException("doc entry");
            return Json.obj(v);
        }
    }

    /** Deep copy without validation: snapshots of the live
     *  document (which export then repairs/validates) must not
     *  fail strict-load checks on values export would fix. */
    /** Lists copied, records shared: captured under the store lock
     *  in O(records) pointer copies, deep-copied outside it. */
    static Doc shallowDoc(Doc d) {
        synchronized (Doc.LOCK) { return shallowDocLocked(d); }
    }
    private static Doc shallowDocLocked(Doc d) {
        Doc c = new Doc();
        c.version = d.version;
        c.areas = new ArrayList<Area>(d.areas);
        c.templates = new ArrayList<Template>(d.templates);
        c.rules = new ArrayList<ScheduleRule>(d.rules);
        c.sessions = new ArrayList<Session>(d.sessions);
        c.events = new ArrayList<Event>(d.events);
        c.exits = new ArrayList<ExitRequest>(d.exits);
        c.settings = d.settings;
        c.lastHeartbeat = d.lastHeartbeat;
        c.lastHeartbeatElapsedRealtime = d.lastHeartbeatElapsedRealtime;
        c.lastBootCount = d.lastBootCount;
        c.pendingDndRestoreFilter = d.pendingDndRestoreFilter;
        c.pendingDndAppliedFilter = d.pendingDndAppliedFilter;
        c.pendingDndRestoreAt = d.pendingDndRestoreAt;
        c.accessibilityWasOn = d.accessibilityWasOn;
        return c;
    }
    static Doc copyDoc(Doc d) {
        synchronized (Doc.LOCK) { return copyDocLocked(d); }
    }
    private static Doc copyDocLocked(Doc d) {
        Doc c = new Doc();
        c.version = d.version;
        c.areas = new ArrayList<Area>(d.areas.size());
        c.templates = new ArrayList<Template>(d.templates.size());
        c.rules = new ArrayList<ScheduleRule>(d.rules.size());
        c.sessions = new ArrayList<Session>(d.sessions.size());
        c.events = new ArrayList<Event>(d.events.size());
        c.exits = new ArrayList<ExitRequest>(d.exits.size());
        for (Area a : d.areas) {
            Area x = new Area();
            x.id = a.id; x.name = a.name; x.goal = a.goal;
            x.blockedApps = new ArrayList<String>(a.blockedApps);
            x.allowedApps = new ArrayList<String>(a.allowedApps);
            x.blockedSites = new ArrayList<String>(a.blockedSites);
            x.allowedSites = new ArrayList<String>(a.allowedSites);
            x.createdAt = a.createdAt; x.archived = a.archived;
            c.areas.add(x);
        }
        for (Template t : d.templates) {
            Template x = new Template();
            x.id = t.id; x.name = t.name; x.kind = t.kind;
            x.focusMinutes = t.focusMinutes;
            x.breakMinutes = t.breakMinutes;
            x.breaksAllowed = t.breaksAllowed;
            x.pausesAllowed = t.pausesAllowed;
            x.pauseMaxMinutes = t.pauseMaxMinutes;
            x.strictness = t.strictness; x.builtin = t.builtin;
            c.templates.add(x);
        }
        for (ScheduleRule r : d.rules) {
            ScheduleRule x = new ScheduleRule();
            x.id = r.id; x.areaId = r.areaId; x.templateId = r.templateId;
            x.weekdays = new ArrayList<Integer>(r.weekdays);
            x.startMinuteOfDay = r.startMinuteOfDay;
            x.goalText = r.goalText; x.enabled = r.enabled;
            c.rules.add(x);
        }
        for (Session s : d.sessions) {
            Session x = new Session();
            x.id = s.id; x.areaId = s.areaId; x.templateId = s.templateId;
            x.scheduleRuleId = s.scheduleRuleId; x.state = s.state;
            x.goalText = s.goalText; x.plannedStart = s.plannedStart;
            x.plannedMinutes = s.plannedMinutes;
            x.startedAt = s.startedAt; x.endedAt = s.endedAt;
            x.breakMinutesTotal = s.breakMinutesTotal;
            x.pauseCount = s.pauseCount;
            x.pauseMinutesTotal = s.pauseMinutesTotal;
            x.lateStartMinutes = s.lateStartMinutes;
            x.doneCount = s.doneCount; x.doneUnit = s.doneUnit;
            x.stuckPoint = s.stuckPoint; x.note = s.note;
            x.focusScore = s.focusScore; x.integrityScore = s.integrityScore;
            x.exitRequestId = s.exitRequestId;
            x.rescheduledFromId = s.rescheduledFromId;
            x.focusElapsedMs = s.focusElapsedMs; x.stateSince = s.stateSince;
            x.blockFocusMs = s.blockFocusMs;
            x.stateElapsedMs = s.stateElapsedMs;
            x.anchorElapsedRealtime = s.anchorElapsedRealtime;
            x.lastMonitoredElapsedRealtime = s.lastMonitoredElapsedRealtime;
            x.gapAllowanceSeconds = s.gapAllowanceSeconds;
            x.anchorBootCount = s.anchorBootCount;
            x.restartRecordedBootCount = s.restartRecordedBootCount;
            x.dndPriorFilter = s.dndPriorFilter;
            x.dndAppliedFilter = s.dndAppliedFilter;
            x.dndAppliedAt = s.dndAppliedAt;
            x.dndPermissionLostRecorded = s.dndPermissionLostRecorded;
            x.dndTamperRecordedAt = s.dndTamperRecordedAt;
            x.breaksUsed = s.breaksUsed;
            x.breakLateMinutes = s.breakLateMinutes;
            x.pauseOverrunMinutes = s.pauseOverrunMinutes;
            x.pauseReason = s.pauseReason;
            x.exitRejections = s.exitRejections;
            x.exitCooldownUntil = s.exitCooldownUntil;
            x.exitCooldownMonoUntil = s.exitCooldownMonoUntil;
            x.exitCooldownBootCount = s.exitCooldownBootCount;
            x.outcomeEdited = s.outcomeEdited; x.recovered = s.recovered;
            x.dndApplied = s.dndApplied;
            x.emergencyBypass = s.emergencyBypass;
            c.sessions.add(x);
        }
        for (Event e : d.events) {
            Event x = new Event();
            x.seq = e.seq; x.at = e.at; x.type = e.type;
            x.sessionId = e.sessionId; x.detail = e.detail;
            x.prevHash = e.prevHash; x.hash = e.hash;
            c.events.add(x);
        }
        for (ExitRequest r : d.exits) {
            ExitRequest x = new ExitRequest();
            x.id = r.id; x.sessionId = r.sessionId; x.at = r.at;
            x.category = r.category; x.consequence = r.consequence;
            x.delegateHow = r.delegateHow; x.reasonText = r.reasonText;
            x.canDelegate = r.canDelegate; x.knewBefore = r.knewBefore;
            x.learnedMinutesAgo = r.learnedMinutesAgo;
            x.decision = r.decision; x.score = r.score;
            x.reasons = new ArrayList<String>(r.reasons);
            x.decidedBy = r.decidedBy; x.codeHash = r.codeHash;
            x.codeExpiresAt = r.codeExpiresAt; x.codeUsedAt = r.codeUsedAt;
            x.codeExpiresMono = r.codeExpiresMono;
            x.codeExpiresBootCount = r.codeExpiresBootCount;
            x.codeExpiredSeen = r.codeExpiredSeen;
            x.codeAttempts = r.codeAttempts;
            c.exits.add(x);
        }
        Settings st = new Settings();
        st.language = d.settings.language;
        st.alertsSound = d.settings.alertsSound;
        st.alertsEscalate = d.settings.alertsEscalate;
        st.aiProvider = d.settings.aiProvider;
        st.aiModel = d.settings.aiModel;
        st.aiBaseUrl = d.settings.aiBaseUrl;
        st.aiConsentAt = d.settings.aiConsentAt;
        st.aiConsentProvider = d.settings.aiConsentProvider;
        st.aiConsentBaseUrl = d.settings.aiConsentBaseUrl;
        st.aiConsentModel = d.settings.aiConsentModel;
        st.aiConsentDestination = d.settings.aiConsentDestination;
        st.aiConsentPayloadVersion = d.settings.aiConsentPayloadVersion;
        st.strongerLock = d.settings.strongerLock;
        st.dndDuringSession = d.settings.dndDuringSession;
        c.settings = st;
        c.lastHeartbeat = d.lastHeartbeat;
        c.lastHeartbeatElapsedRealtime = d.lastHeartbeatElapsedRealtime;
        c.lastBootCount = d.lastBootCount;
        c.pendingDndRestoreFilter = d.pendingDndRestoreFilter;
        c.pendingDndAppliedFilter = d.pendingDndAppliedFilter;
        c.pendingDndRestoreAt = d.pendingDndRestoreAt;
        c.accessibilityWasOn = d.accessibilityWasOn;
        return c;
    }

    /** Built-in templates exactly as the spec lists them. Names are stored
     *  as keys ("builtin:deep") and rendered in the chosen language. */
    static List<Template> builtinTemplates() {
        List<Template> out = new ArrayList<Template>();
        out.add(builtin("exam", 120, 0, 0, 0, 0, "exam"));
        out.add(builtin("deep", 50, 10, 2, 2, 10, "strict"));
        out.add(builtin("review", 25, 5, 2, 1, 5, "standard"));
        out.add(builtin("work", 90, 15, 2, 2, 10, "standard"));
        out.add(builtin("code", 50, 10, 2, 2, 10, "strict"));
        out.add(builtin("read", 45, 10, 1, 1, 10, "standard"));
        return out;
    }
    private static Template builtin(String kind, int focus, int brk, int breaks,
                                    int pauses, int pauseMax, String strict) {
        Template t = new Template();
        t.id = "builtin-" + kind;
        t.name = "builtin:" + kind;
        t.kind = kind;
        t.focusMinutes = focus; t.breakMinutes = brk; t.breaksAllowed = breaks;
        t.pausesAllowed = pauses; t.pauseMaxMinutes = pauseMax;
        t.strictness = strict; t.builtin = true;
        return t;
    }
}
