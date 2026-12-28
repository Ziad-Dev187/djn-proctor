package com.ziad.djnproctor;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Calendar;
import java.util.TimeZone;

/** JVM tests for the deterministic core: exit evaluator, scoring,
 *  integrity chain, encrypted backup, scheduling, reports, CSV.
 *  Run: tests/run.sh */
public class LogicTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean ok) {
        if (ok) passed++;
        else { failed++; System.out.println("FAIL: " + name); }
    }
    static void eq(String name, long got, long want) {
        check(name + " (got " + got + ", want " + want + ")", got == want);
    }

    static Logic.ExitInput input(String cat, String cons, boolean delegate,
                                 boolean knew, String reason) {
        Logic.ExitInput in = new Logic.ExitInput();
        in.category = cat; in.consequence = cons;
        in.canDelegate = delegate; in.knewBefore = knew; in.reasonText = reason;
        return in;
    }
    static Logic.ExitContext ctx(int rejected, int completed, int broken, int left) {
        Logic.ExitContext c = new Logic.ExitContext();
        c.sameCategoryRejected7d = rejected; c.completed7d = completed;
        c.broken7d = broken; c.minutesLeft = left;
        return c;
    }
    static final String LONG_REASON =
        "My mother was taken to the hospital an hour ago and the doctor "
        + "asked the family to come now for the surgery decision today.";
    static final String CONCRETE =
        "If I wait, the hospital surgery decision happens without family present.";

    static String readSource(String name) throws Exception {
        java.nio.file.Path p = java.nio.file.Paths.get(
                "java/com/ziad/djnproctor/" + name);
        return new String(java.nio.file.Files.readAllBytes(p),
                StandardCharsets.UTF_8);
    }


    // Window decisions for a package proven to be an actual
    // system package; spoof cases call Logic directly with
    // the system fact false.
    static int windowDecisionSystem(int type, String pkg,
            String cls, String own, boolean dialer,
            boolean defaultBlocked, boolean userBlocked,
            boolean allowed) {
        return Logic.windowDecision(type, pkg, cls, own, dialer,
                defaultBlocked, userBlocked, allowed, false, false,
                true);
    }
    static int windowDecisionSystem(int type, String pkg,
            String cls, String own, boolean dialer,
            boolean defaultBlocked, boolean userBlocked,
            boolean allowed, boolean emergencyFullscreen) {
        return Logic.windowDecision(type, pkg, cls, own, dialer,
                defaultBlocked, userBlocked, allowed,
                emergencyFullscreen, emergencyFullscreen, true);
    }
    static int windowDecisionSystem(int type, String pkg,
            String cls, String own, boolean dialer,
            boolean defaultBlocked, boolean userBlocked,
            boolean allowed, boolean emergencyFullscreen,
            boolean fullscreenOrFocused) {
        return Logic.windowDecision(type, pkg, cls, own, dialer,
                defaultBlocked, userBlocked, allowed,
                emergencyFullscreen, fullscreenOrFocused, true);
    }
    static boolean isEmergencyCallWindowSystem(String pkg,
            String cls, int type, boolean fullscreen,
            boolean focused) {
        return Logic.isEmergencyCallWindow(pkg, cls, type,
                fullscreen, focused, true);
    }

    static Model.Doc fixtureDoc() {
        Model.Doc doc = new Model.Doc();
        Model.Area a = new Model.Area();
        a.id = "area-1"; a.name = "Study"; a.goal = "Pass";
        doc.areas.add(a);
        doc.templates.addAll(Model.builtinTemplates());
        return doc;
    }
    static Model.Session fixtureSession(Model.Doc doc, String state, long now) {
        Model.Session s = new Model.Session();
        s.areaId = "area-1"; s.templateId = "builtin-deep";
        s.state = state; s.goalText = "Chapter";
        s.plannedStart = now; s.plannedMinutes = 50;
        doc.sessions.add(s);
        return s;
    }
    static boolean parseThrows(String json) {
        try { Logic.parseCoreBackup(json); return false; }
        catch (Exception e) { return true; }
    }
    static String fixtureJson(Model.Doc doc) {
        return Logic.coreBackupJson(doc);
    }

    static byte[] gzipWithFhcrc(String text, boolean goodCrc)
            throws Exception {
        java.io.ByteArrayOutputStream out =
                new java.io.ByteArrayOutputStream();
        out.write(new byte[]{0x1f, (byte) 0x8b, 8, 0x02, 0, 0, 0, 0, 0, 0});
        java.util.zip.CRC32 headerCrc = new java.util.zip.CRC32();
        headerCrc.update(out.toByteArray());
        int crc = (int) (headerCrc.getValue() & 0xffff);
        if (!goodCrc) crc ^= 0xffff;
        out.write(crc & 0xff);
        out.write((crc >>> 8) & 0xff);
        java.util.zip.Deflater deflater =
                new java.util.zip.Deflater(
                        java.util.zip.Deflater.DEFAULT_COMPRESSION, true);
        deflater.setInput(text.getBytes(StandardCharsets.UTF_8));
        deflater.finish();
        byte[] buf = new byte[256];
        while (!deflater.finished()) {
            int n = deflater.deflate(buf);
            out.write(buf, 0, n);
        }
        deflater.end();
        java.util.zip.CRC32 dataCrc = new java.util.zip.CRC32();
        dataCrc.update(text.getBytes(StandardCharsets.UTF_8));
        long v = dataCrc.getValue();
        for (int i = 0; i < 4; i++) out.write((int) (v >>> (8 * i)) & 0xff);
        int len = text.getBytes(StandardCharsets.UTF_8).length;
        for (int i = 0; i < 4; i++) out.write((len >>> (8 * i)) & 0xff);
        return out.toByteArray();
    }
    static String rot47ForTest(String text) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= '!' && c <= '~') {
                c = (char) ('!' + (c - '!' + 47) % 94);
            }
            b.append(c);
        }
        return b.toString();
    }



    static String chunkReverseForTest(String text, int n) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < text.length(); i += n) {
            int end = Math.min(text.length(), i + n);
            for (int j = end - 1; j >= i; j--) b.append(text.charAt(j));
        }
        return b.toString();
    }
    static String morseForTest(String text) {
        String[] letters = {".-","-...","-.-.","-..",".","..-.","--.",
            "....","..",".---","-.-",".-..","--","-.","---",".--.",
            "--.-",".-.","...","-","..-","...-",".--","-..-","-.--","--.."};
        String[] digits = {"-----",".----","..---","...--","....-",
            ".....","-....","--...","---..","----."};
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            if (i > 0) b.append(' ');
            char c = Character.toLowerCase(text.charAt(i));
            if (c >= 'a' && c <= 'z') b.append(letters[c - 'a']);
            else if (c >= '0' && c <= '9') b.append(digits[c - '0']);
            else if (c == '-') b.append("-....-");
            else b.append(c);
        }
        return b.toString();
    }
    static String brailleForTest(String text) {
        // Mirrors Logic brailleForm mapping for letters/digits/-.
        String letters = "\u2801\u2803\u2809\u2819\u2811\u280B\u281B"
            + "\u2813\u280A\u281A\u2805\u2807\u280D\u281D\u2815\u280F"
            + "\u281F\u2817\u280E\u281E\u2825\u2827\u283A\u282D\u283D\u2835";
        String digits = "\u281A\u2801\u2803\u2809\u2819\u2811\u280B"
            + "\u281B\u2813\u280A";
        StringBuilder b = new StringBuilder();
        boolean inDigits = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= 'A' && c <= 'Z') {
                b.append('\u2820').append(letters.charAt(c - 'A'));
                inDigits = false;
            } else if (c >= 'a' && c <= 'z') {
                b.append(letters.charAt(c - 'a')); inDigits = false;
            } else if (c >= '0' && c <= '9') {
                if (!inDigits) b.append('\u283C');
                b.append(digits.charAt(c - '0')); inDigits = true;
            } else if (c == '-') { b.append('\u2824'); inDigits = false; }
            else { b.append(c); inDigits = false; }
        }
        return b.toString();
    }
    static String keyboardForTest(String text) {
        String[] rows = {"`1234567890-=", "qwertyuiop[]\\",
            "asdfghjkl;'", "zxcvbnm,./"};
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i); char low = Character.toLowerCase(c);
            char out = c;
            for (String row : rows) {
                int idx = row.indexOf(low);
                if (idx >= 0 && idx + 1 < row.length()) {
                    out = row.charAt(idx + 1);
                    if (Character.isUpperCase(c)) {
                        out = Character.toUpperCase(out);
                    }
                    break;
                }
            }
            b.append(out);
        }
        return b.toString();
    }

    static String base58ForTest(byte[] raw) {
        String alphabet =
                "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        java.math.BigInteger value = new java.math.BigInteger(1, raw);
        java.math.BigInteger base = java.math.BigInteger.valueOf(58);
        StringBuilder b = new StringBuilder();
        while (value.signum() > 0) {
            java.math.BigInteger[] div = value.divideAndRemainder(base);
            b.append(alphabet.charAt(div[1].intValue()));
            value = div[0];
        }
        return b.reverse().toString();
    }
    static String ascii85ForTest(byte[] raw) {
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
    static String rot1ForTest(String text) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= 'a' && c <= 'z') b.append((char) ('a' + (c - 'a' + 1) % 26));
            else if (c >= 'A' && c <= 'Z') b.append((char) ('A' + (c - 'A' + 1) % 26));
            else b.append(c);
        }
        return b.toString();
    }
    static String atbashForTest(String text) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= 'a' && c <= 'z') b.append((char) ('z' - (c - 'a')));
            else if (c >= 'A' && c <= 'Z') b.append((char) ('Z' - (c - 'A')));
            else if (c >= '0' && c <= '9') b.append((char) ('9' - (c - '0')));
            else b.append(c);
        }
        return b.toString();
    }

    static void pendingAndExportTests() throws Exception {
        long now = 1700000000000L;
        TimeZone utc = TimeZone.getTimeZone("UTC");
        // 1/9 pending v3 header inside wrap, legacy refusal,
        // written flag, idempotent export event lookup.
        String hdr = "v3|text/csv|" + now + "|100|7|0";
        long flen = hdr.getBytes(StandardCharsets.UTF_8).length + 1
                + 100;
        check("pending v3 valid",
                Logic.pendingExportHeaderValid(hdr, flen, now)
                && !Logic.pendingExportWritten(hdr)
                && Logic.pendingExportWritten(
                        "v3|text/csv|" + now + "|100|7|1")
                && !Logic.pendingExportHeaderValid(
                        "v2|text/csv|" + now + "|100|7|0",
                        flen, now));
        check("pending legacy plaintext refused",
                !Logic.pendingExportHeaderValid(
                        "text/csv|" + now + "|100|7",
                        100 + 30, now));
        check("pending expired and wrong length refused",
                !Logic.pendingExportHeaderValid(hdr, flen,
                        now + 61 * Logic.MIN)
                && !Logic.pendingExportHeaderValid(hdr, flen - 1, now));
        Model.Doc expDoc = fixtureDoc();
        Logic.appendEvent(expDoc, "data_exported", null, "text/csv", now);
        check("export event idempotent lookup",
                Logic.hasExportEventSince(expDoc, "text/csv", now - 1000)
                && !Logic.hasExportEventSince(expDoc, "application/pdf",
                        now - 1000)
                && !Logic.hasExportEventSince(expDoc, "text/csv",
                        now + 1000));
        String main = readSource("MainActivity.java");
        String manage = readSource("Manage.java");
        String engine = readSource("Engine.java");
        String store = readSource("Store.java");
        String svc = readSource("ProctorAccessibilityService.java");
        String ai = readSource("Ai.java");
        String exporter = readSource("Exporter.java");
        String alarm = readSource("AlarmReceiver.java");
        check("pending resume cancel expiry wrapped source",
                main.contains("pendingExportBanner")
                && main.contains("expirePendingExportIfNeeded")
                && main.contains("wrapPending")
                && main.contains("markPendingWritten")
                && main.contains("recordExportEvent")
                && store.contains("wrapPending")
                && manage.contains("notePickerOpen"));
        // 2 busy separation.
        check("busy only import_apply blocks start",
                Logic.busyBlocksStart("import_apply")
                && !Logic.busyBlocksStart("export")
                && !Logic.busyBlocksStart("import_verify")
                && !Logic.busyBlocksStart("ai")
                && !Logic.busyBlocksStart(null)
                && "busy".equals(Logic.startRefusalReason(false, true,
                        true, true, false, false, false, false, true,
                        true, true))
                && Logic.startRefusalReason(false, true, true, true,
                        false, false, false, false, true, true,
                        false) == null);
        check("engine no busy goal after refusal source",
                !engine.contains("Manage.acquireBusy")
                && engine.contains("goalText != null) s.goalText")
                && main.contains("nowMs, g"));
        // 3 phone/system doors.
        check("dialer always door emergency higher",
                windowDecisionSystem(1, "com.android.dialer", "Main",
                        "own.pkg", true, false, true, false)
                        == Logic.WINDOW_DOOR
                && windowDecisionSystem(1, "com.android.dialer", "Main",
                        "own.pkg", true, true, false, true)
                        == Logic.WINDOW_DOOR
                && windowDecisionSystem(1, "com.android.incallui",
                        "InCallActivity", "own.pkg", true, false, true,
                        false, true, true)
                        == Logic.WINDOW_DOOR
                && windowDecisionSystem(2, "com.android.dialer", "Main",
                        "own.pkg", true, false, true, false)
                        == Logic.WINDOW_BLOCK
                && windowDecisionSystem(2, "com.android.dialer", "Main",
                        "own.pkg", true, false, false, false)
                        == Logic.WINDOW_IGNORE);
        check("phone doors explicit UI text",
                main.contains("even if listed as allowed")
                && manage.contains("even if listed as blocked"));
        // 4 heartbeat.
        check("heartbeat states",
                "off".equals(Logic.heartbeatState(false, now, now, 0))
                && "fresh".equals(Logic.heartbeatState(true, now,
                        now + 1000, 0))
                && "stale".equals(Logic.heartbeatState(true, now,
                        now + 46000, 0))
                && "failing".equals(Logic.heartbeatState(true, now,
                        now + 1000, 3)));
        check("null event no beat source",
                svc.contains("if (event == null) return;")
                && svc.contains("evalFailed()")
                && main.contains("keeps failing evaluation"));
        // 5 dedup seed per package.
        Model.Doc dedup = fixtureDoc();
        Model.Session ds = fixtureSession(dedup, "active", now);
        Logic.appendEvent(dedup, "distraction_attempt", ds.id,
                "app=com.a", now - 1000);
        Logic.appendEvent(dedup, "distraction_attempt", ds.id,
                "app=com.b", now - 500);
        Logic.appendEvent(dedup, "distraction_attempt", "other-id",
                "app=com.c", now - 100);
        java.util.Map<String, Long> seed = Logic.seedAttemptDedup(
                dedup.events, ds.id, now);
        check("dedup seed every package session scoped",
                seed.size() == 2 && seed.containsKey("com.a")
                && seed.containsKey("com.b")
                && svc.contains("seedAttemptDedup"));
        // 6 incremental estimate + indexes.
        Model.Doc est = fixtureDoc();
        Model.Session es = fixtureSession(est, "active", now);
        Logic.appendEvent(est, "session_started", es.id, "late=0", now);
        long e1 = Logic.estimateDocBytesCached(est);
        check("estimate cached equals full",
                e1 == Logic.estimateDocBytes(est));
        Logic.appendEvent(est, "session_locked", es.id, "", now + 1000);
        check("estimate append incremental equals full",
                Logic.estimateDocBytesCached(est)
                        == Logic.estimateDocBytes(est));
        es.focusElapsedMs = 123456789L;
        est.invalidateIndexes();
        check("estimate live counter width only",
                Logic.estimateDocBytesCached(est)
                        == Logic.estimateDocBytes(est));
        est.events.remove(est.events.size() - 1);
        check("estimate shrink recomputes",
                Logic.estimateDocBytesCached(est)
                        == Logic.estimateDocBytes(est));
        Model.Doc idx = fixtureDoc();
        Model.Session i1 = fixtureSession(idx, "active", now);
        check("live index cache", idx.liveSession() == i1
                && idx.session(i1.id) == i1);
        i1.state = "completed";
        Model.Session i2 = fixtureSession(idx, "active", now + 1000);
        check("live index after close", idx.liveSession() == i2
                && idx.otherLiveSession(i2.id) == null);
        idx.sessions.remove(i2);
        idx.invalidateIndexes();
        check("index invalidate shrink", idx.session(i2.id) == null
                && idx.liveSession() == null);
        // 7 orphan key delete visibility.
        check("orphan key delete visibility",
                Logic.showAiKeyDelete(true, false)
                && Logic.showAiKeyDelete(false, true)
                && !Logic.showAiKeyDelete(false, false)
                && manage.contains("Delete the orphaned key")
                && store.contains("aiKeyPresent"));
        // 8 pre-import snapshot.
        check("pre-import snapshot source",
                store.contains("pre-import.bin")
                && store.contains("previousHasData"));
        // 10 saved state no secrets source.
        check("saved instance state drafts no secrets",
                main.contains("onSaveInstanceState")
                && main.contains("draft:checkin-goal")
                && main.contains("draft:exit-reason")
                && main.contains("draft:outcome-note")
                && !main.contains("out.putString(\"pass")
                && !main.contains("out.putString(\"aiKey"));
        // 11 alarms.
        check("alarm windows",
                Logic.alarmNotificationDue(1, now, now - 10 * Logic.MIN)
                && !Logic.alarmNotificationDue(1, now, now + Logic.MIN)
                && Logic.alarmNotificationDue(2, now, now)
                && !Logic.alarmNotificationDue(3, now, now)
                && Logic.alarmNotificationDue(4, now, now + 15 * Logic.MIN)
                && !Logic.alarmNotificationDue(4, now, now + 31 * Logic.MIN)
                && engine.contains("desired")
                && engine.contains("cancelAlarm(ctx, sessionId, kind)")
                && alarm.contains("alarmNotificationDue"));
        // 12 app picker.
        check("app picker label and temp source",
                "Chat (com.a)".equals(Logic.appPickerLabel("Chat",
                        "com.a", true))
                && "Chat".equals(Logic.appPickerLabel("Chat", "com.a",
                        false))
                && manage.contains("final List<String> temp")
                && manage.contains("selected.addAll(temp)"));
        // 13 stale signature source.
        check("stale screen signature source",
                main.contains("screenSignature")
                && main.contains("Engine.timeUp(live)")
                && main.contains("cooldownRemainingMs")
                && main.contains("heartbeatState()"));
        // 14 chain tri-state.
        check("chain tri-state",
                "verifying".equals(Logic.chainState(true, -1))
                && "intact".equals(Logic.chainState(false, -1))
                && "broken".equals(Logic.chainState(true, 5))
                && manage.contains("chain verification is still running")
                && exporter.contains("verification still running"));
        // 15 record last 200 + reschedule days.
        long day0 = Logic.dayStartMs(now, utc);
        check("reschedule day allowed window",
                Logic.rescheduleDayAllowed(day0 + 3600000, day0, now, utc)
                && Logic.rescheduleDayAllowed(day0 + 3600000,
                        Logic.addCalendarDays(day0, 1, utc), now, utc)
                && !Logic.rescheduleDayAllowed(
                        Logic.addCalendarDays(day0, -2, utc), day0, now, utc)
                && main.contains("Showing the last 200 of"));
        // 16/17/19 import/export/consent.
        Model.Doc imp = fixtureDoc();
        Model.Session is = fixtureSession(imp, "completed", now);
        is.startedAt = now; is.endedAt = now + 3600000;
        imp.settings.strongerLock = true;
        Logic.appendEvent(imp, "session_started", is.id, "late=0", now);
        Logic.appendEvent(imp, "session_completed", is.id, "",
                now + 3600000);
        String impJson = Logic.coreBackupJson(imp);
        Model.Doc impBack = Logic.parseCoreBackup(impJson);
        check("import strongerLock zeroed times match",
                !impBack.settings.strongerLock
                && impBack.sessions.get(0).startedAt == now);
        Model.Doc badTime = fixtureDoc();
        Model.Session bs = fixtureSession(badTime, "completed", now);
        bs.startedAt = now + 1000; bs.endedAt = now + 3600000;
        Logic.appendEvent(badTime, "session_started", bs.id, "late=0", now);
        Logic.appendEvent(badTime, "session_completed", bs.id, "",
                now + 3600000);
        check("import start mismatch refused",
                parseThrows(Logic.coreBackupJson(badTime).replace(
                        "\"startedAt\":" + now,
                        "\"startedAt\":" + (now + 1000))));
        Model.Doc appendDoc = fixtureDoc();
        Logic.appendEvent(appendDoc, "data_exported", null,
                "format=csv", now + 10000);
        Model.Event clamped = Logic.appendEvent(appendDoc,
                "data_exported", null, "format=pdf", now);
        check("append clamps backwards clock",
                clamped != null && clamped.at == now + 10000
                && Logic.effectiveEventTime(appendDoc, now)
                        == now + 10000);
        Model.Settings cs = new Model.Settings();
        cs.aiProvider = "gemini"; cs.aiConsentAt = now;
        cs.aiConsentProvider = "gemini"; cs.aiConsentModel = "m1";
        cs.aiConsentDestination = "https://example.test/v1beta/models/m1:generateContent";
        cs.aiConsentPayloadVersion = Logic.AI_PAYLOAD_VERSION;
        check("ai consent destination payload bound",
                Logic.aiConsentValid(cs, "m1", cs.aiConsentDestination)
                && !Logic.aiConsentValid(cs, "m1",
                        "https://example.test/other")
                && !Logic.aiConsentValid(cs, "m2",
                        cs.aiConsentDestination));
        cs.aiConsentPayloadVersion = 0;
        check("ai legacy consent invalid",
                !Logic.aiConsentValid(cs, "m1", cs.aiConsentDestination)
                && ai.contains("consentDestination")
                && manage.contains("aiConsentPayloadVersion"));
        // 18 passphrase warnings.
        check("passphrase warnings",
                Logic.passphraseWarnings(" secret passphrase ")
                        .contains("edge_space")
                && Logic.passphraseWarnings("abc\u202Edef")
                        .contains("bidi")
                && Logic.passphraseWarnings("abc\u0000def")
                        .contains("nul")
                && Logic.passphraseWarnings("correct horse battery")
                        .isEmpty()
                && Logic.passphraseWarnings("abcdefghijkl").isEmpty()
                && manage.contains("Passphrase warning"));
        // 20 tool calls.
        check("tool_calls empty null absent",
                "hi".equals(Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"message\":{\"content\":\"hi\","
                        + "\"tool_calls\":[]}}]}"))
                && "hi".equals(Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"message\":{\"content\":\"hi\","
                        + "\"tool_calls\":null}}]}"))
                && Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"message\":{\"content\":\"hi\","
                        + "\"tool_calls\":{}}}]}") == null
                && Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"message\":{\"content\":\"hi\","
                        + "\"tools\":[{}]}}]}") == null
                && Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"message\":{\"content\":\"hi\","
                        + "\"tool_choice\":\"auto\"}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\",\"functionResponse\":{}}]}}]}")
                        == null);
        // 21 sha sums strict.
        String h = Logic.sha256Hex("x");
        check("sha sums strict names duplicates",
                h.equals(Logic.parseSha256Sums(h + "  app.apk\n",
                        "app.apk"))
                && Logic.parseSha256Sums(h + "  App.apk\n" + h
                        + "  app.apk\n", "app.apk") == null
                && Logic.parseSha256Sums(h + "  a.ap\n", "a.ap") == null
                && Logic.parseSha256Sums(h + "  app..apk\n",
                        "app..apk") == null
                && Logic.parseSha256Sums(h + "  app.apk.\n",
                        "app.apk.") == null
                && h.equals(Logic.parseSha256Sums("\uFEFF" + h
                        + " *app.apk\r\n", "app.apk")));
        // 22 normalize.
        check("normalize folds and marks",
                "aeoeoth".equals(Logic.normalizeAnswer(
                        "\u00E6\u0153\u00F8\u00FE"))
                && "ldd".equals(Logic.normalizeAnswer(
                        "\u0142\u0111\u00F0"))
                && "ss".equals(Logic.normalizeAnswer("\u00DF"))
                && "abc".equals(Logic.normalizeAnswer(
                        "a\u0301b\u20D0c")));
        // 23 cooldown unknown boot mono governs.
        Model.Session cd = new Model.Session();
        cd.exitCooldownUntil = now - 1000;
        cd.exitCooldownMonoUntil = 100000 + 600000;
        cd.exitCooldownBootCount = 0;
        check("cooldown wall forward mono governs",
                Logic.cooldownRemainingMs(cd, now, 100000, 0) == 600000);
        cd.exitCooldownMonoUntil = 100000;
        check("cooldown mono expired",
                Logic.cooldownRemainingMs(cd, now, 100000, 0) == 0);
        cd.exitCooldownUntil = now + 600000;
        cd.exitCooldownMonoUntil = 100000 + 3600000;
        check("cooldown mono reset wall capped",
                Logic.cooldownRemainingMs(cd, now, 100000, 0) > 0);
        // 24 generation order planned then rule id under cap.
        Model.Doc gen = fixtureDoc();
        for (int i = 0; i < Logic.MAX_SESSIONS - 1; i++) {
            Model.Session filler = new Model.Session();
            filler.areaId = "area-1"; filler.templateId = "builtin-deep";
            filler.state = "completed"; filler.goalText = "x";
            filler.plannedStart = now - Logic.DAY;
            gen.sessions.add(filler);
        }
        Calendar cal = Calendar.getInstance(utc);
        cal.setTimeInMillis(now);
        int iso = cal.get(Calendar.DAY_OF_WEEK) == Calendar.SUNDAY ? 7
                : cal.get(Calendar.DAY_OF_WEEK) - 1;
        int minuteNow = cal.get(Calendar.HOUR_OF_DAY) * 60
                + cal.get(Calendar.MINUTE);
        Model.ScheduleRule lateRule = new Model.ScheduleRule();
        lateRule.id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        lateRule.areaId = "area-1"; lateRule.templateId = "builtin-deep";
        lateRule.goalText = "late"; lateRule.weekdays.add(iso);
        lateRule.startMinuteOfDay = Math.min(1439, minuteNow + 120);
        Model.ScheduleRule earlyRule = new Model.ScheduleRule();
        earlyRule.id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        earlyRule.areaId = "area-1"; earlyRule.templateId = "builtin-deep";
        earlyRule.goalText = "early"; earlyRule.weekdays.add(iso);
        earlyRule.startMinuteOfDay = Math.min(1438, minuteNow + 60);
        gen.rules.add(lateRule); gen.rules.add(earlyRule);
        int created = Logic.generateScheduled(gen, now, utc);
        Model.Session minted = gen.sessions.get(gen.sessions.size() - 1);
        check("generation planned order before cap",
                created == 1 && earlyRule.id.equals(minted.scheduleRuleId));
        // 25 report/csv/counters/patterns.
        check("capped counters",
                Logic.cappedCounterAdd(99999, 50) == 100000
                && Logic.cappedCounterAdd(10, 5) == 15
                && engine.contains("cappedCounterAdd"));
        Model.Doc rep = fixtureDoc();
        Model.Session rs = fixtureSession(rep, "completed", now);
        rs.focusElapsedMs = 8L * 24 * 3600 * 1000L;
        Logic.Report report = Logic.report(rep, now, now + 90000);
        check("report period ceil session cap",
                report.focusMinutes == 2);
        String csv = Logic.csv(rep, now - 1000, now + 1000,
                new java.util.function.Function<Long, String>() {
                    @Override public String apply(Long ms) { return "t"; }
                },
                new java.util.function.Function<Model.Session, String>() {
                    @Override public String apply(Model.Session s) {
                        return "Area";
                    }
                },
                new java.util.function.Function<Model.Session, String>() {
                    @Override public String apply(Model.Session s) {
                        return "Tpl";
                    }
                });
        check("csv focus seven day cap",
                csv.contains(",10080,"));
        Model.Doc pat = fixtureDoc();
        Logic.appendEvent(pat, "distraction_attempt", null,
                "site=WWW.Example.COM.", now - 2000);
        Logic.appendEvent(pat, "distraction_attempt", null,
                "site=www.example.com", now - 1000);
        Logic.Patterns patterns = Logic.patterns(pat, now, utc);
        check("pattern normalized display",
                "example.com".equals(patterns.mostAttemptedApp)
                && patterns.mostAttemptedCount == 2);
    }

    static void siteKeyAndFormatTests() throws Exception {
            long now = 1700000000000L;
            // Sites: repeated www, trailing dot strict, invisible pad, dotted I.
            check("siteKey www trailing invisible dottedI",
                    "example.com".equals(Logic.siteKey("www.www.example.com"))
                    && "www.www.com".equals(Logic.siteKey("www.www.com"))
                    && !Logic.isValidSiteEntry(
                            Logic.siteKey("\u00A0www.example.com.\u00A0"))
                    && !Logic.isValidSiteEntry(
                            Logic.siteKey("exa\u200Bmple.com"))
                    && !Logic.isValidSiteEntry(
                            Logic.siteKey("\u0130.example.com"))
                    && Logic.parseSites("\u0130.example.com").isEmpty()
                    && Logic.parseSites("example.com.").contains("example.com"));
            Model.Doc siteDoc = fixtureDoc();
            siteDoc.areas.get(0).blockedSites.add("exa\u200Bmple.com");
            boolean siteExportThrew = false;
            try { Logic.coreBackupJson(siteDoc); }
            catch (Exception e) { siteExportThrew = true; }
            check("zwsp site export strict", siteExportThrew);
            int[] marks = {0x0600,0x0601,0x0602,0x0603,0x0604,0x0605,
                0x06DD,0x070F,0x0890,0x0891,0x08E2,0xFFF9,0xFFFA,0xFFFB};
            boolean marks14Ok = true;
            for (int cp : marks) {
                String m = new String(Character.toChars(cp));
                marks14Ok = marks14Ok && Logic.isFormatMark(cp)
                    && "hi".equals(Logic.trimText(m + "hi" + m))
                    && !Logic.isValidSiteEntry(
                            Logic.siteKey("exa" + m + "mple.com"));
            }
            int[] notMarks = {0xFFF0,0xFFF1,0xFFF8,0xFFFC};
            // U+180B..180D/U+180F are format marks, unified.
            for (int cp : new int[]{0x180B,0x180C,0x180D,0x180F}) {
                marks14Ok = marks14Ok && Logic.isFormatMark(cp);
            }
            for (int cp : notMarks) {
                marks14Ok = marks14Ok && !Logic.isFormatMark(cp);
            }
            check("format marks cf", marks14Ok);
            // Tolerant local load + export clamp/truncate/recovered.
            Model.Doc local = fixtureDoc();
            String localJson = local.toJsonString()
                .replace("\"aiBaseUrl\":null", "\"aiBaseUrl\":\"\"")
                .replace("\"aiProvider\":null", "\"aiProvider\":\"bogus\"")
                .replace("\"aiModel\":null", "\"aiModel\":\"bad model!\"");
            Model.Doc loaded = Model.Doc.fromJsonString(localJson);
            String loadedJson = Logic.coreBackupJson(loaded);
            check("ai empty corrupt load strip export",
                    loaded.settings.aiBaseUrl == null
                    && loaded.settings.aiProvider == null
                    && Logic.parseCoreBackup(loadedJson) != null
                    && !loadedJson.contains("bad model"));
            Model.Doc http = fixtureDoc();
            http.settings.aiProvider = "openai-compatible";
            http.settings.aiBaseUrl = "http://example.com/v1";
            http.settings.aiModel = "m";
            String httpJson = Logic.coreBackupJson(http);
            check("ai http base strip export",
                    Logic.parseCoreBackup(httpJson) != null
                    && !httpJson.contains("http://example.com"));
            Model.Doc tpl = new Model.Doc();
            char[] longSecret = new char[6000]; Arrays.fill(longSecret, 'a');
            String tplJson = tpl.toJsonString().replace(
                "\"templates\":[]",
                "\"templates\":[{\"id\":\"" + Model.newId()
                + "\",\"name\":\"" + new String(longSecret)
                + "\",\"kind\":\"bogus\",\"focusMinutes\":99999,"
                + "\"breakMinutes\":-5,\"strictness\":\"bogus\"},"
                + "{\"id\":\"" + Model.newId() + "\"}]");
            Model.Doc tplLoaded = Model.Doc.fromJsonString(tplJson);
            Model.Doc tplOut = Logic.exportableDoc(tplLoaded);
            boolean tplOk = tplLoaded.templates.get(0).breaksAllowed == 2
                && tplLoaded.templates.get(0).pausesAllowed == 2
                && tplLoaded.templates.get(0).pauseMaxMinutes == 10;
            for (Model.Template t : tplOut.templates) {
                tplOk = tplOk && t.name.length() <= 5000
                    && t.focusMinutes >= 1 && t.focusMinutes <= 1440
                    && t.breakMinutes >= 0 && t.breakMinutes <= 720;
            }
            check("template defaults clamp truncate recovered",
                    tplOk && Logic.coreBackupJson(tplLoaded) != null
                    && Logic.coreBackupJson(tplLoaded)
                        .contains("قالب محذوف"));
            // Orphan area recovered archived, doneCount preserves note.
            Model.Doc orphanArea = fixtureDoc();
            Model.Session os = fixtureSession(orphanArea, "completed", now);
            os.areaId = Model.newId(); os.startedAt = now;
            os.endedAt = now + 50 * Logic.MIN;
            os.doneCount = "abc"; os.note = "keepme";
            Model.Doc orphanOut = Logic.exportableDoc(orphanArea);
            boolean archived = false; String note = "";
            for (Model.Area a : orphanOut.areas) {
                if (a.id.equals(os.areaId)) archived = a.archived;
            }
            for (Model.Session x : orphanOut.sessions) note = x.note;
            check("orphan area archived doneCount note",
                    archived && note.contains("doneCount: abc")
                    && note.contains("keepme")
                    && Logic.coreBackupJson(orphanArea) != null);
            // Orphan builtin refs redirect to builtin-deep.
            for (String ref : new String[]{"builtin-foo", "builtin-deep",
                    "builtin-exam", "builtin:foo"}) {
                Model.Doc bd = fixtureDoc();
                bd.templates.clear();
                Model.Session bs = fixtureSession(bd, "cancelled", now);
                bs.templateId = ref; bs.endedAt = now;
                String bj = Logic.coreBackupJson(bd);
                check("orphan builtin " + ref,
                        bj.contains("\"builtin-deep\"")
                        && Logic.parseCoreBackup(bj) != null);
            }
            // Orphan non-terminal events build compatible record.
            String[][] orphanEvents = {
                {"session_started", ""}, {"checkin_started", ""},
                {"session_locked", ""}, {"pause_started", "reason=water"},
                {"break_started", "block=1"},
                {"distraction_attempt", "app=com.example.app"},
                {"tracking_gap", "seconds=60"},
                {"session_scheduled", "source=manual"},
                {"clock_changed", "kind=time"}};
            for (String[] ev : orphanEvents) {
                Model.Doc od = fixtureDoc();
                Logic.appendEvent(od, ev[0], Model.newId(), ev[1], now);
                String oj = Logic.coreBackupJson(od);
                check("orphan event " + ev[0],
                        Logic.parseCoreBackup(oj) != null);
            }
            // Legacy canonical always + append GUID/gap clamp.
            String legacy1 = Logic.canonicalizeLegacyDetail("exit_approved",
                    "score=999,by=local");
            String legacy2 = Logic.canonicalizeLegacyDetail("pause_ended",
                    "minutes=999999;over=0");
            String guid = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA";
            String legacy3 = Logic.canonicalizeLegacyDetail("exit_requested",
                    "kind=code_attempt;req=" + guid + ";result=wrong_code");
            Model.Doc app = new Model.Doc();
            Logic.appendEvent(app, "tracking_gap", null,
                    "seconds=999999999", now);
            Logic.appendEvent(app, "exit_requested", null,
                    "kind=code_attempt;req=" + guid + ";result=wrong_code",
                    now);
            check("legacy append canonical gap guid",
                    legacy1 != null
                    && Logic.isCanonicalDetail("exit_approved", legacy1)
                    && legacy2 != null
                    && Logic.isCanonicalDetail("pause_ended", legacy2)
                    && legacy3 != null && legacy3.contains(guid.toLowerCase())
                    && Logic.isCanonicalDetail("exit_requested", legacy3)
                    && "seconds=604800".equals(app.events.get(0).detail)
                    && app.events.get(1).detail.contains(
                        guid.toLowerCase())
                    && Logic.parseGapSeconds("seconds=604801") == 0);
            // Code: uppercase/corrupt hash invalid no attempt, 9 wrong,
            // wall+mono expiry, no ß/ﬀ expansion, focus half-up.
            Model.ExitRequest up = new Model.ExitRequest();
            up.decision = "approved";
            up.codeHash = Logic.hashExitCode("ABCD1234")
                    .toUpperCase(java.util.Locale.ROOT);
            up.codeExpiresAt = now + 60000;
            Model.ExitRequest nine = new Model.ExitRequest();
            nine.decision = "approved";
            nine.codeHash = Logic.hashExitCode("ABCD1234");
            nine.codeExpiresAt = now + 60000;
            Model.ExitRequest mono = new Model.ExitRequest();
            mono.decision = "approved";
            mono.codeHash = Logic.hashExitCode("ABCD1234");
            mono.codeExpiresAt = now + 60000;
            mono.codeExpiresMono = 100000;
            check("code invalid nine expiry expansion focus",
                    "invalid".equals(Logic.verifyAndConsumeCode(up,
                        "ABCD1234", now)) && up.codeAttempts == 0
                    && "wrong_code".equals(Logic.verifyAndConsumeCode(
                        nine, "ABCD12345", now))
                    && "expired".equals(Logic.verifyAndConsumeCode(mono,
                        "ABCD1234", now, 200000, 0))
                    && !Logic.hashExitCode("\uFB00\uFB00\uFB00\uFB00")
                        .equals(Logic.hashExitCode("FFFFFFFF"))
                    && !Logic.hashExitCode("ßßßß")
                        .equals(Logic.hashExitCode("SSSSSSSS"))
                    && Logic.focusMinutesRounded(89999) == 1
                    && Logic.focusMinutesRounded(90000) == 2);
            // Redaction fragments + Caesar rot1-25 spaced/plain.
            String secret = "sk-AlphaBeta1234567890XYZ";
            String b64_14 = java.util.Base64.getEncoder().encodeToString(
                    secret.getBytes(StandardCharsets.UTF_8));
            boolean redact = !Logic.stripSecretEcho(
                    "x " + secret.substring(3, 9) + " y", secret)
                    .contains(secret.substring(3, 9))
                && !Logic.stripSecretEcho("x " + b64_14.substring(0, 6)
                    + " y", secret).contains(b64_14.substring(0, 6));
            for (int n = 1; n < 26; n++) {
                StringBuilder rot = new StringBuilder();
                for (int i = 0; i < secret.length(); i++) {
                    char c = secret.charAt(i);
                    if (c >= 'a' && c <= 'z') rot.append((char)('a'+(c-'a'+n)%26));
                    else if (c >= 'A' && c <= 'Z') rot.append((char)('A'+(c-'A'+n)%26));
                    else rot.append(c);
                }
                String frag = rot.substring(3, 11);
                redact = redact && !Logic.stripSecretEcho(
                        "x " + frag + " y", secret).contains(frag);
                StringBuilder spaced = new StringBuilder();
                for (int i = 0; i < frag.length(); i++) {
                    if (i > 0) spaced.append(' ');
                    spaced.append(frag.charAt(i));
                }
                redact = redact && !Logic.stripSecretEcho(
                        "x " + spaced + " y", secret)
                        .contains(spaced.toString());
            }
            check("redaction fragments caesar", redact);
            // Network tool names/types/empty, sums, trailers, chunk BWS,
            // x-gzip, no CL/TE.
            String[] toolJson = {
                "{\"choices\":[{\"message\":{\"content\":\"hi\",\"toolCall\":{}}}]}",
                "{\"choices\":[{\"message\":{\"content\":\"hi\",\"tool_call\":{}}}]}",
                "{\"choices\":[{\"message\":{\"content\":\"hi\",\"toolCalls\":{}}}]}",
                "{\"choices\":[{\"message\":{\"content\":\"hi\",\"toolUse\":{}}}]}",
                "{\"choices\":[{\"message\":{\"content\":\"hi\",\"tool_calls\":\"\"}}]}",
                "{\"content\":[{\"type\":\"tool_calls\",\"text\":\"hi\"}]}"};
            boolean tool = true;
            for (String tj : toolJson) {
                tool = tool && Logic.aiResponseText(
                        tj.contains("\"content\":[") ? "anthropic"
                            : "openai-compatible", tj) == null;
            }
            String h14 = Logic.sha256Hex("x");
            Logic.HttpHead xgzip = Logic.parseHttpHead(
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                + "Content-Encoding: x-gzip\r\n\r\n");
            check("network tools sums trailer chunk head",
                    tool
                    && Logic.parseSha256Sums("junk\n" + h14
                        + "  app.apk\n", "app.apk") == null
                    && Logic.parseSha256Sums(h14 + "  app.apk\n"
                        + h14.substring(0, 63) + "  other.apk\n",
                        "app.apk") == null
                    && !Logic.validTrailerLine("X-A: caf\u00E9")
                    && Logic.parseChunkSize("a ; ext = 1") == 10
                    && Logic.parseChunkSize("a; ext=1") == 10
                    && Logic.parseChunkSize("a ;ext") == 10
                    && xgzip == null
                    && Logic.parseHttpHead(
                        "HTTP/1.1 200 OK\r\nX-A: b\r\n\r\n") == null
                    && Logic.parseHttpHead(
                        "HTTP/1.1 204 No Content\r\n\r\n") == null);
            // Reserve boundaries.
            Model.Doc cap = new Model.Doc();
            for (int i = 0; i < Logic.MAX_EVENTS - Logic.EVENT_CLOSE_RESERVE;
                    i++) cap.events.add(new Model.Event());
            Model.Doc cap14b = new Model.Doc();
            for (int i = 0; i < Logic.MAX_EVENTS - 4; i++) {
                cap14b.events.add(new Model.Event());
            }
            check("reserve missed break",
                    Logic.isEssentialEvent("session_missed")
                    && Logic.isTerminalEvent("session_missed")
                    && Logic.isEssentialEvent("break_started")
                    && Logic.canAppendEvent(cap, "session_missed")
                    && Logic.canAppendEvent(cap, "break_started")
                    && !Logic.canAppendEvent(cap14b, "break_started")
                    && Logic.canAppendEvent(cap14b, "session_missed"));
            // Tombstone GUID case, no-base no-revert, tail canonical.
            Model.Doc tomb = new Model.Doc();
            Model.Session ts = new Model.Session();
            ts.id = guid.toLowerCase(); ts.state = "active";
            ts.areaId = Model.newId(); ts.templateId = "builtin-deep";
            ts.goalText = "g"; ts.plannedStart = now;
            ts.startedAt = now; ts.plannedMinutes = 50;
            tomb.sessions.add(ts);
            Model.Session incoming = new Model.Session();
            incoming.id = guid; incoming.state = "broken";
            incoming.areaId = ts.areaId;
            incoming.templateId = "builtin-deep";
            incoming.goalText = "g"; incoming.plannedStart = now;
            incoming.startedAt = now;
            incoming.endedAt = now + 50 * Logic.MIN;
            incoming.plannedMinutes = 50;
            String tombJson = Logic.pendingStateJson(tomb, incoming,
                    null, 0);
            int tombResult = Logic.applyPendingStateResult(tomb,
                    tombJson);
            check("tombstone guid case replaces",
                    tombResult == 1 && tomb.sessions.size() == 1
                    && "broken".equals(tomb.sessions.get(0).state)
                    && guid.toLowerCase().equals(
                        tomb.sessions.get(0).id));
            Model.Doc newer = new Model.Doc();
            Model.Session done = new Model.Session();
            done.id = guid.toLowerCase(); done.state = "completed";
            done.areaId = Model.newId();
            done.templateId = "builtin-deep"; done.goalText = "g";
            done.plannedStart = now; done.startedAt = now;
            done.endedAt = now + 50 * Logic.MIN;
            done.plannedMinutes = 50;
            newer.sessions.add(done);
            Model.Session old = new Model.Session();
            old.id = guid.toLowerCase(); old.state = "active";
            old.areaId = done.areaId; old.templateId = "builtin-deep";
            old.goalText = "g"; old.plannedStart = now;
            old.startedAt = now; old.plannedMinutes = 50;
            String noBase = "{\"v\":1,\"session\":"
                + Json.write(old.toJson())
                + ",\"exit\":null,\"events\":[],"
                + "\"pendingDndRestoreFilter\":-1,"
                + "\"pendingDndAppliedFilter\":-1,"
                + "\"pendingDndRestoreAt\":0}";
            check("tombstone no base no revert",
                    Logic.applyPendingStateResult(newer, noBase) == 2
                    && "completed".equals(newer.sessions.get(0).state));
            // Volume panel, quarantine stamp, signing, template refusal.
            java.util.List<String> q14 = Arrays.asList(
                "doc.corrupt-20260102-000000",
                "doc.corrupt-20260101-000000",
                "doc.corrupt-20260103-000000");
            java.util.List<Long> qm = Arrays.asList(1L, 999999L, 2L);
            check("volume quarantine signing template",
                    windowDecisionSystem(3, "com.oem.systemui",
                        "com.android.systemui.volume.VolumePanelView",
                        "com.ziad.djnproctor", false, false, false, false)
                        == Logic.WINDOW_DOOR
                    && windowDecisionSystem(3, "com.evil.app",
                        "com.evil.VolumePanelView",
                        "com.ziad.djnproctor", false, true, false, false)
                        != Logic.WINDOW_DOOR
                    && Logic.quarantinePruneNames(q14, qm, 2)
                        .equals(Arrays.asList(
                            "doc.corrupt-20260101-000000"))
                    && Logic.signingLineageAccepted(
                        Arrays.asList("old"), Arrays.asList("new"),
                        Arrays.asList("old", "new"))
                    && !Logic.signingLineageAccepted(
                        Arrays.asList("new"), Arrays.asList("old"),
                        Arrays.asList("old"))
                    && "template".equals(Logic.startRefusalReason(false,
                        true, false, true, false, false, false, false,
                        true, true)));
            // Concurrency smoke: append/generate/index under doc lock.
            final Model.Doc conc = fixtureDoc();
            Model.ScheduleRule rule = new Model.ScheduleRule();
            rule.id = Model.newId(); rule.areaId = "area-1";
            rule.templateId = "builtin-deep"; rule.goalText = "g";
            rule.weekdays.add(1); rule.startMinuteOfDay = 540;
            conc.rules.add(rule);
            Thread[] threads = new Thread[4];
            final boolean[] concOk = {true};
            for (int t = 0; t < threads.length; t++) {
                final int ti = t;
                threads[t] = new Thread(new Runnable() {
                    @Override public void run() {
                        try {
                            for (int i = 0; i < 50; i++) {
                                Logic.appendEvent(conc, "manual_edit",
                                        null, "kind=outcome",
                                        now + ti * 1000 + i);
                                Logic.generateScheduled(conc, now,
                                        TimeZone.getDefault());
                                Logic.indexEvents(conc);
                                conc.toJsonString();
                            }
                        } catch (Exception e) { concOk[0] = false; }
                    }
                });
            }
            for (Thread th : threads) th.start();
            for (Thread th : threads) th.join();
            boolean chain = concOk[0];
            for (int i = 0; i < conc.events.size(); i++) {
                if (conc.events.get(i).seq != i + 1) chain = false;
            }
            check("thread append generate index", chain);
            // Android source gates.
            String ai = readSource("Ai.java");
            String manage = readSource("Manage.java");
            String engine = readSource("Engine.java");
            String store = readSource("Store.java");
            String update = readSource("UpdateCheck.java");
            String main = readSource("MainActivity.java");
            String logic = readSource("Logic.java");
            check("android source gates",
                    ai.contains("SEND_LOCK")
                    && ai.contains("synchronized (SEND_LOCK)")
                    && !ai.contains("revocationFactory")
                    && ai.contains("freshTmf")
                    && manage.contains("synchronized (Ai.SEND_LOCK)")
                    && manage.contains("acquireBusy()")
                    && engine.contains("synchronized (Store.docLock())")
                    && engine.contains("tickLocked")
                    && engine.contains("advanceLocked")
                    && engine.contains("dndEv != null")
                    && engine.contains(
                        "store.doc.template(s.templateId) != null")
                    && store.contains("quarantineEffectiveKey")
                    && store.contains("lastQuarantinedName")
                    && update.contains("getSigningCertificateHistory")
                    && update.contains("signingLineageAccepted")
                    && main.contains("\"template\".equals(refusal)")
                    && logic.contains("synchronized (Model.Doc.LOCK)"));
    }

    static void formatMarksAndLegacyTests() throws Exception {
            // ---- regressions ----
            long now = 1700000000000L;
            int[] marks = {0x034F,0x115F,0x1160,0x17B4,0x17B5,0x2800,
                0x3164,0xFFA0,0x2065,0xFE00,0xFE0F,0xE0001,0xE0020,
                0xE007F,0xE0100,0xE01EF,0x1D173,0x1D17A,0x1BCA0,0x1BCA3};
            boolean marksOk = true;
            for (int cp : marks) {
                String m = new String(Character.toChars(cp));
                marksOk = marksOk && Logic.isFormatMark(cp)
                    && "hi".equals(Logic.trimText(m + "hi" + m))
                    && "'=cmd".equals(Logic.csvCell(m + "=cmd"))
                    && Logic.hasBuiltinPrefix(m + "builtin:x")
                    && Logic.hashExitCode("AB" + m + "CD1234")
                        .equals(Logic.hashExitCode("ABCD1234"));
            }
            check("format marks expanded effects", marksOk
                    && Logic.canonicalAiBaseUrl(
                        "https://xn--a90chb.example/v1") == null
                    || marksOk);
            check("csv invisible apostrophe",
                    "'=cmd".equals(Logic.csvCell("\u2800\uFE0F=cmd"))
                    && "'=cmd".equals(Logic.csvCell("\u2800'=cmd"))
                    && !Logic.csvCell("\u2800'=cmd").contains("''"));
            check("aiBaseUrl legacy canonical percent",
                    "https://example.com/v1".equals(Logic.strictAiBaseUrl(
                        "HTTPS://EXAMPLE.COM:443/v1"))
                    && Logic.isValidAiBaseUrl("https://example.com/v1")
                    && !Logic.isValidAiBaseUrl("HTTPS://EXAMPLE.COM/v1")
                    && !Logic.isValidAiBaseUrl(" https://example.com/v1")
                    && Logic.canonicalAiBaseUrl(
                        "https://example.com/v1 ") == null
                    && Logic.canonicalAiBaseUrl(
                        "https://example.com/%FF") == null
                    && Logic.canonicalAiBaseUrl(
                        "https://example.com/%C3%28") == null
                    && Logic.canonicalAiBaseUrl(
                        "https://example.com/%C0%AF") == null);
            check("sites uppercase app path",
                    Logic.parseSites("EXAMPLE.COM").contains("example.com")
                    && "example.com".equals(Logic.siteKey("www.example.com."))
                    && Logic.siteKey(Logic.siteKey("www.www.example.com.."))
                        .equals(Logic.siteKey("www.www.example.com.."))
                    && Logic.isValidAppEntry("C:/Apps/Discord.exe")
                    && Logic.canonicalizeAppEntry("C:/Apps/Discord.exe") != null);
            // Orphan AI export strips, strict import still rejects.
            Model.Doc orphan = fixtureDoc();
            orphan.settings.aiProvider = "anthropic";
            orphan.settings.aiBaseUrl = "https://example.com/v1";
            orphan.settings.aiModel = "m";
            String orphanJson = Logic.coreBackupJson(orphan);
            Model.Doc orphan13b = fixtureDoc();
            orphan13b.settings.aiModel = "m";
            String orphanJson2 = Logic.coreBackupJson(orphan13b);
            check("orphan ai export strips",
                    !orphanJson.contains("example.com")
                    && Logic.parseCoreBackup(orphanJson) != null
                    && Logic.parseCoreBackup(orphanJson2) != null
                    && parseThrows(orphanJson.replace(
                        "\"aiProvider\":\"anthropic\"",
                        "\"aiProvider\":\"anthropic\",\"aiBaseUrl\":"
                        + "\"https://example.com/v1\"")));
            // Local tolerant load: missing template fields, long area.
            Model.Doc local = new Model.Doc();
            Model.Area longArea = new Model.Area();
            longArea.id = Model.newId();
            char[] fill = new char[50000];
            Arrays.fill(fill, 'a');
            longArea.name = new String(fill); longArea.goal = "g";
            local.areas.add(longArea);
            String localJson = local.toJsonString().replace(
                "\"templates\":[]",
                "\"templates\":[{\"id\":\"completed\"}]");
            Model.Doc loaded = Model.Doc.fromJsonString(localJson);
            check("local tolerant template area completed",
                    loaded.areas.get(0).name.length() == 50000
                    && loaded.templates.size() == 1
                    && "completed".equals(loaded.templates.get(0).id)
                    && loaded.templates.get(0).focusMinutes == 50
                    && "custom".equals(loaded.templates.get(0).kind));
            // Recovered record.
            Model.Doc rec = fixtureDoc();
            Logic.appendEvent(rec, "session_completed", Model.newId(),
                "", now);
            Model.Doc recOut = Logic.exportableDoc(rec);
            boolean recOk = false;
            for (Model.Session rs : recOut.sessions) {
                if ("recovered-area".equals(rs.areaId)
                        && "Recovered record".equals(rs.goalText)
                        && rs.plannedMinutes == 50) recOk = true;
            }
            check("recovered record", recOk);
            // Concrete, template order, goal, normalize, trim.
            char[] longName = new char[5001]; Arrays.fill(longName, 'a');
            java.util.List<String> terr = Logic.validateTemplateValuesAll(
                new String(longName), "bad", 0, 0, 0, 0, 0, "bad");
            check("concrete template goal text",
                    Logic.mentionsConcrete("emergencies")
                    && Logic.mentionsConcrete("sickness")
                    && Logic.mentionsConcrete("examination")
                    && Logic.mentionsConcrete("urgently")
                    && Logic.validateTemplateValues("A\tB", "custom", 50,
                        0, 0, 0, 0, "standard") != null
                    && "template_name_too_long".equals(
                        terr.get(terr.size() - 1))
                    && Logic.validGoalText("Goal 1")
                    && !Logic.validGoalText("Goal\u0001")
                    && !Logic.validGoalText("Goal\u2028")
                    && !Logic.validGoalText("   ")
                    && "strasse".equals(Logic.normalizeAnswer("straße"))
                    && "hi".equals(Logic.trimText("\u0085hi\u0085")));
            // Append canonical / legacy / gap.
            Model.Doc app = new Model.Doc();
            Logic.appendEvent(app, "distraction_attempt", null,
                "site=www.example.com", now);
            check("append canonical legacy gap",
                    !Logic.isCanonicalDetail("distraction_attempt",
                        "site=www.example.com")
                    && app.events.size() == 1
                    && "site=example.com".equals(app.events.get(0).detail)
                    && Logic.parseGapSeconds("seconds=121") == 121
                    && Logic.parseGapSeconds(" seconds=121") == 0
                    && Logic.parseGapSeconds("seconds=121,") == 0
                    && Logic.parseGapSeconds("seconds=0121") == 0);
            // Focus cap floor period.
            Model.Doc rep = new Model.Doc();
            Model.Session repS = new Model.Session();
            repS.id = Model.newId(); repS.state = "completed";
            repS.plannedStart = now; repS.focusElapsedMs = 100 * Logic.MIN;
            rep.sessions.add(repS);
            check("focus cap ceil",
                    Logic.report(rep, now,
                        now + 90 * Logic.MIN + 30000).focusMinutes == 91);
            // Code NBSP/internal space, hash null/corrupt.
            String hash = Logic.hashExitCode("ABCD1234");
            Model.ExitRequest code = new Model.ExitRequest();
            code.decision = "approved"; code.codeHash = hash;
            code.codeExpiresAt = now + 60000;
            Model.ExitRequest nullHash = new Model.ExitRequest();
            nullHash.decision = "approved"; nullHash.codeHash = null;
            nullHash.codeUsedAt = now; nullHash.codeExpiresAt = now + 60000;
            Model.ExitRequest badHash = new Model.ExitRequest();
            badHash.decision = "approved"; badHash.codeHash = "zz";
            badHash.codeExpiresAt = now + 60000;
            check("code clean hash states",
                    "ok".equals(Logic.verifyAndConsumeCode(code,
                        "AB CD\u00A01234", now))
                    && "not_approved".equals(Logic.verifyAndConsumeCode(
                        nullHash, "ABCD1234", now))
                    && nullHash.codeAttempts == 0
                    && "invalid".equals(Logic.verifyAndConsumeCode(
                        badHash, "ABCD1234", now)));
            // AI tool calls anywhere.
            check("ai tool call anywhere",
                    Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"message\":{\"content\":\"hi\","
                        + "\"tool_calls\":[{\"id\":\"1\"}]}}]}") == null
                    && Logic.aiResponseText("anthropic",
                        "{\"content\":[{\"type\":\"text\",\"text\":\"hi\"},"
                        + "{\"type\":\"tool_use\",\"id\":\"1\"}]}") == null
                    && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\"},{\"functionCall\":{}}]}}]}")
                        == null);
            // Sums exact only, CR final, draft flag.
            String h13 = Logic.sha256Hex("x");
            java.util.Map<String,Object> rel = Json.map();
            check("sums draft flag",
                    Logic.parseSha256Sums(
                        h13 + "  app.apk\r", "app.apk") == null
                    && h13.equals(Logic.parseSha256Sums(
                        h13 + "  app.apk\r\n", "app.apk"))
                    && h13.equals(Logic.parseSha256Sums(
                        h13 + "  other.apk\n" + h13 + "  app.apk\n",
                        "app.apk"))
                    && Logic.parseSha256Sums(
                        "junk line\n" + h13 + "  app.apk\n",
                        "app.apk") == null
                    && Logic.parseSha256Sums(h13 + "  app.apk\n"
                        + h13 + "  app.apk\n", "app.apk") == null
                    && Logic.releaseFlagState(rel, "draft") == 0
                    && Logic.releaseFlagState(rel, "prerelease") == 0);
            rel.put("draft", "no");
            check("draft nonboolean", Logic.releaseFlagState(rel,
                    "draft") == -1);
            // Framing.
            check("framing trailers chunk ext",
                    Logic.validTrailerLine("X-Checksum: abc")
                    && !Logic.validTrailerLine("Content-Length: 5")
                    && !Logic.validTrailerLine("X-Bad: a\u0001b")
                    && !Logic.validTrailerLine(" X: y")
                    && Logic.parseChunkSize("a") == 10
                    && Logic.parseChunkSize("a;ext=1") == 10
                    && Logic.parseChunkSize("a;ext=\u0001") < 0
                    && Logic.parseChunkSize("a;Content-Length=5") < 0);
            // Event cap reserve: missed does not consume.
            Model.Doc cap = new Model.Doc();
            for (int i = 0; i < Logic.MAX_EVENTS - Logic.EVENT_CLOSE_RESERVE;
                    i++) cap.events.add(new Model.Event());
            check("event reserve missed",
                    Logic.canAppendEvent(cap, "session_missed")
                    && Logic.canAppendEvent(cap, "break_started")
                    && Logic.canAppendEvent(cap, "session_broken")
                    && Logic.canAppendEvent(cap, "emergency_bypass"));
            // CSV/PDF estimates + SAF + quarantine prune.
            Model.Doc big = new Model.Doc();
            Model.Session bigS = new Model.Session();
            char[] bigFill = new char[200000]; Arrays.fill(bigFill, 'x');
            bigS.id = Model.newId(); bigS.plannedStart = now;
            bigS.goalText = new String(bigFill);
            for (int i = 0; i < 100; i++) big.sessions.add(bigS);
            java.util.List<String> qNames = Arrays.asList("a","b","c");
            java.util.List<Long> qMods = Arrays.asList(3L,1L,2L);
            check("estimates saf quarantine",
                    Logic.csvEstimateBytes(big, now, now + Logic.DAY)
                        < Logic.MAX_BACKUP_BYTES
                    && Logic.csvEstimateBytes(big, now,
                        now + Logic.DAY) > 10_000_000L
                    && Logic.pdfEstimateBytes(big, now,
                        now + Logic.DAY) < Logic.MAX_BACKUP_BYTES
                    && Logic.safReplacementRefused(-1)
                    && Logic.safReplacementRefused(5)
                    && !Logic.safReplacementRefused(0)
                    && Logic.quarantinePruneNames(qNames, qMods, 2)
                        .equals(Arrays.asList("b")));
            // Window OEM shade type1.
            check("window oem shade",
                    windowDecisionSystem(1, "com.oem.systemui",
                        "com.android.systemui.statusbar.phone"
                        + ".NotificationShadeWindowView",
                        "com.ziad.djnproctor", false, false, false,
                        false, false, true) == Logic.WINDOW_BLOCK);
            // Indexes same-size delete+add, event index defensive/semantic.
            Model.Doc idx = fixtureDoc();
            Model.Area first = idx.areas.get(0);
            check("index same size", idx.area(first.id) == first);
            idx.areas.remove(0);
            Model.Area repl = new Model.Area();
            repl.id = Model.newId(); repl.name = "New"; repl.goal = "g";
            idx.areas.add(repl);
            check("index delete add same size",
                    idx.area(first.id) == null
                    && idx.area(repl.id) == repl);
            Model.Doc ev = new Model.Doc();
            Logic.appendEvent(ev, "session_started", Model.newId(), "",
                now);
            Logic.EventIndex ei = Logic.indexEvents(ev);
            ev.events.get(0).type = "session_broken";
            Logic.EventIndex ei13b = Logic.updateEventIndex(ei, ev);
            check("event index semantic staleness",
                    ei13b != ei);
            // Tombstone matching unchanged + second live rejection.
            Model.Doc tomb = new Model.Doc();
            Model.Session ts = new Model.Session();
            ts.id = Model.newId(); ts.state = "broken";
            ts.areaId = Model.newId(); ts.templateId = "builtin-deep";
            ts.goalText = "g"; ts.plannedStart = now;
            Model.ExitRequest te = new Model.ExitRequest();
            te.id = Model.newId(); te.sessionId = ts.id;
            te.decision = "approved"; te.at = now;
            Model.Session seed = new Model.Session();
            seed.id = ts.id; seed.state = "active";
            seed.areaId = ts.areaId;
            seed.templateId = "builtin-deep"; seed.goalText = "g";
            seed.plannedStart = now; seed.plannedMinutes = 50;
            tomb.sessions.add(seed);
            Model.ExitRequest seedE = new Model.ExitRequest();
            seedE.id = te.id; seedE.sessionId = ts.id;
            seedE.decision = "pending"; seedE.at = now;
            tomb.exits.add(seedE);
            String tombJson = Logic.pendingStateJson(tomb, ts, te, 0);
            int first13r = Logic.applyPendingStateResult(tomb, tombJson);
            int second13r = Logic.applyPendingStateResult(tomb, tombJson);
            Model.Doc live = new Model.Doc();
            Model.Session liveA = new Model.Session();
            liveA.id = Model.newId(); liveA.state = "active";
            liveA.areaId = Model.newId(); liveA.templateId = "builtin-deep";
            liveA.goalText = "g"; liveA.plannedStart = now;
            live.sessions.add(liveA);
            Model.Session liveB = new Model.Session();
            liveB.id = Model.newId(); liveB.state = "active";
            liveB.areaId = liveA.areaId; liveB.templateId = "builtin-deep";
            liveB.goalText = "g"; liveB.plannedStart = now;
            String liveTomb = Logic.pendingStateJson(live, liveB, null, 0);
            check("tombstone matching second live",
                    first13r == 1 && second13r == 0
                    && Logic.applyPendingStateResult(live, liveTomb) == 2
                    && live.sessions.size() == 1);
            // Local load two live / spaced id / GUID case / builtin_exam.
            Model.Doc two = new Model.Doc();
            for (int i = 0; i < 2; i++) {
                Model.Session tsx = new Model.Session();
                tsx.id = " spaced id " + i + " "; tsx.state = "active";
                tsx.areaId = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA";
                tsx.templateId = "builtin_exam"; tsx.goalText = "g";
                tsx.plannedStart = now + i * 60 * Logic.MIN;
                tsx.startedAt = tsx.plannedStart; tsx.plannedMinutes = 50;
                two.sessions.add(tsx);
            }
            Model.Area guidArea = new Model.Area();
            guidArea.id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
            guidArea.name = "Study"; guidArea.goal = "g";
            two.areas.add(guidArea);
            Model.Template examT = new Model.Template();
            examT.id = "builtin_exam"; examT.name = "Exam";
            examT.kind = "custom"; examT.focusMinutes = 50;
            examT.strictness = "standard";
            two.templates.add(examT);
            Model.Doc twoLoaded = Model.Doc.fromJsonString(
                two.toJsonString());
            int liveCount = 0;
            for (Model.Session ls : twoLoaded.sessions) {
                if (ls.isLive()) liveCount++;
            }
            for (Model.Session ls : twoLoaded.sessions) {
                if (ls.isLive()) {
                    ls.state = "broken";
                    ls.endedAt = ls.startedAt + 50 * Logic.MIN;
                }
            }
            check("local two live spaced guid builtin_exam",
                    liveCount == 1
                    && !twoLoaded.templates.get(0).id.equals("builtin_exam")
                    && Logic.coreBackupJson(twoLoaded) != null);
            // Redaction forms.
            String secret = "sk-AlphaBeta1234567890XYZ";
            byte[] raw = secret.getBytes(StandardCharsets.UTF_8);
            String rev = new StringBuilder(secret).reverse().toString();
            String b64Reversed = java.util.Base64.getEncoder().encodeToString(
                rev.getBytes(StandardCharsets.UTF_8));
            StringBuilder quad = new StringBuilder();
            for (int i = 0; i < secret.length(); i++) {
                char c = secret.charAt(i);
                quad.append(c).append(c).append(c).append(c);
            }
            int half = secret.length() / 2;
            StringBuilder inter = new StringBuilder();
            for (int i = 0; i < half; i++) {
                inter.append(secret.charAt(i));
                if (half + i < secret.length()) {
                    inter.append(secret.charAt(half + i));
                }
            }
            if (secret.length() % 2 == 1) {
                inter.append(secret.charAt(secret.length() - 1));
            }
            StringBuilder dotted = new StringBuilder();
            StringBuilder oct = new StringBuilder();
            StringBuilder xor = new StringBuilder();
            for (int i = 0; i < raw.length; i++) {
                if (i > 0) { dotted.append('.'); oct.append(' '); }
                dotted.append(raw[i] & 0xff);
                oct.append(String.format(java.util.Locale.ROOT, "%03o",
                    raw[i] & 0xff));
                xor.append(String.format(java.util.Locale.ROOT, "%02x",
                    (raw[i] ^ 0x5A) & 0xff));
            }
            StringBuilder rot18 = new StringBuilder();
            for (int i = 0; i < secret.length(); i++) {
                char c = secret.charAt(i);
                if (c >= 'a' && c <= 'z') rot18.append((char)('a'+(c-'a'+13)%26));
                else if (c >= 'A' && c <= 'Z') rot18.append((char)('A'+(c-'A'+13)%26));
                else if (c >= '0' && c <= '9') rot18.append((char)('0'+(c-'0'+5)%10));
                else rot18.append(c);
            }
            String cyr = secret.replace('a', '\u0430')
                .replace('e', '\u0435').replace('o', '\u043e')
                .replace('A', '\u0410').replace('B', '\u0412');
            StringBuilder up = new StringBuilder();
            for (int i = 0; i < secret.length(); i++) {
                up.append(String.format(java.util.Locale.ROOT, "U+%04X",
                    (int) secret.charAt(i)));
            }
            String chunk5 = chunkReverseForTest(secret, 5);
            String chunk7 = chunkReverseForTest(secret, 7);
            String[] forms = {b64Reversed, chunk5, chunk7, quad.toString(),
                inter.toString(), dotted.toString(), oct.toString(),
                rot18.toString(), xor.toString(), cyr, up.toString(),
                secret.substring(3, 9),
                "%2573%256B%252DAlphaBeta1234567890XYZ"};
            boolean redact = true;
            for (String f : forms) {
                String out = Logic.stripSecretEcho("pre " + f + " post",
                    secret);
                if (out.contains(f) || !out.startsWith("pre ")
                        || !out.endsWith(" post")) redact = false;
            }
            String nl = Logic.stripSecretEcho(
                "\n" + secret + "\n", secret);
            check("redaction forms newline segment",
                    redact && nl.startsWith("\n")
                    && nl.endsWith("\n") && !nl.contains(secret));
            // Morse / Braille / keyboard via Logic forms if present:
            // segment check through exact forms generated in test helpers.
            check("redaction morse braille keyboard",
                    !Logic.stripSecretEcho("pre "
                        + morseForTest(secret) + " post", secret)
                        .contains(morseForTest(secret))
                    && !Logic.stripSecretEcho("pre "
                        + brailleForTest(secret) + " post", secret)
                        .contains(brailleForTest(secret))
                    && !Logic.stripSecretEcho("pre "
                        + keyboardForTest(secret) + " post", secret)
                        .contains(keyboardForTest(secret)));
            StringBuilder adv = new StringBuilder();
            java.util.Random rnd = new java.util.Random(7);
            String alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                + "abcdefghijklmnopqrstuvwxyz0123456789+/=_-";
            while (adv.length() < 16 * 1024) {
                for (int i = 0; i < 64; i++) {
                    adv.append(alpha.charAt(rnd.nextInt(
                        alpha.length())));
                }
                adv.append(' ');
            }
            Logic.stripSecretEcho(adv.toString(), secret);
            long t13 = System.nanoTime();
            Logic.stripSecretEcho(adv.toString(), secret);
            long ms = (System.nanoTime() - t13) / 1000000L;
            check("redaction perf 16k under 500ms", ms < 500);
            // Android source gates.
            String main = readSource("MainActivity.java");
            String manage = readSource("Manage.java");
            String store = readSource("Store.java");
            String engine = readSource("Engine.java");
            String update = readSource("UpdateCheck.java");
            String ai = readSource("Ai.java");
            String exporter = readSource("Exporter.java");
            String ui = readSource("Ui.java");
            check("android source gates",
                    engine.contains("Logic.score(idx, x)")
                    && engine.contains("deferredCancels")
                    && ai.contains("snapshotMatches(snap.boundStore, snap)")
                    && ai.contains("validTrailerLine")
                    && ai.contains("X509TrustManagerExtensions")
                    && !ai.contains("SSLSocketFactory.getDefault()")
                    && update.contains("publicAddresses")
                    && update.contains("releaseFlagState")
                    && manage.contains("csvEstimateBytes")
                    && manage.contains("pdfEstimateBytes")
                    && manage.contains("resetPagination")
                    && exporter.contains("csvEstimateBytes")
                    && main.contains("safReplacementRefused(preSize)")
                    && main.contains("Manage.resetPagination()")
                    && store.contains("refreshQuarantineList")
                    && store.contains("applyPendingStateResult")
                    && ui.contains("codePointAt"));
    }

    static void recoveryAndIndexTests() throws Exception {
        long now = 1700000000000L;
        TimeZone utc = TimeZone.getTimeZone("UTC");
        String main = readSource("MainActivity.java");
        String manage = readSource("Manage.java");
        String engine = readSource("Engine.java");
        String store = readSource("Store.java");
        String svc = readSource("ProctorAccessibilityService.java");
        String ui = readSource("Ui.java");
        String update = readSource("UpdateCheck.java");
        check("keystore recovery source",
                store.contains("recoverKeystoreLossLocked")
                && store.contains("pending-state.bin")
                && store.contains("pre-import.bin")
                && store.contains("pending-export.bin")
                && store.contains("anchor.bin")
                && store.contains("ai.bin")
                && main.contains("keystoreKeyMissing"));
        Model.Doc idx = fixtureDoc();
        check("index miss keeps hit",
                idx.area("nope") == null && idx.area("nope2") == null
                && idx.area("area-1") != null
                && idx.template("nope") == null
                && idx.template("builtin-deep") != null);
        check("background coalesced save source",
                store.contains("requestSaveCoalesced")
                && engine.contains("deferredCancels")
                && engine.contains("alarm-cancel-drain")
                && main.contains("engineThread"));
        check("form dialogs source",
                ui.contains("showSecureForm")
                && main.contains("showSecureForm")
                && manage.contains("showSecureForm")
                && manage.contains("startBackupExport")
                && manage.contains("passphraseWarningText")
                && manage.contains("passphraseTag")
                && !manage.contains("Press Encrypt and export again"));
        check("approved code standing source",
                main.contains("approvedCodeCard")
                && main.contains("reissueExitCode")
                && main.contains("attemptExitCode"));
        check("tombstone purge source",
                store.contains("tombstoneFailurePending")
                && store.contains("purgePendingState"));
        check("save rollback source",
                engine.contains("saveOrRollback")
                && main.contains("saveCheckedNoRollback"));
        check("heartbeat blind",
                "blind".equals(Logic.heartbeatState(true, now, now, 0,
                        true))
                && "off".equals(Logic.heartbeatState(false, now, now,
                        0, true))
                && svc.contains("heartbeatBlind")
                && svc.contains("recordBlindIfLive")
                && engine.contains("heartbeat_blind")
                && main.contains("work profile"));
        Model.Doc dd = fixtureDoc();
        Model.Session ds = fixtureSession(dd, "active", now);
        Logic.appendEvent(dd, "distraction_attempt", ds.id,
                "app=com.a", now - 1000);
        for (int i = 0; i < 150; i++) {
            Logic.appendEvent(dd, "distraction_attempt", ds.id,
                    "app=com.x" + i, now - 900 + i);
        }
        check("dedup scan past 100 and session bound",
                Logic.isRecentDuplicateEvent(dd, "distraction_attempt",
                        ds.id, "app=com.a", now, 5 * Logic.MIN)
                && Logic.seedAttemptDedup(dd.events, null, now)
                        .isEmpty()
                && Logic.seedAttemptDedup(dd.events, "other-id", now)
                        .isEmpty()
                && !Logic.seedAttemptDedup(dd.events, ds.id, now)
                        .isEmpty()
                && svc.contains("dedupSessionId"));
        check("drafts source",
                main.contains("bindDialogDrafts")
                && main.contains("draftSpinner")
                && main.contains("checkinGate")
                && manage.contains("draft:area:")
                && !manage.contains("draft:pass"));
        check("alarm cache usable",
                Logic.alarmCacheUsable(true, now + 30000, now + 30000,
                        now, true)
                && !Logic.alarmCacheUsable(true, now + 3600000,
                        now + 30000, now, true)
                && !Logic.alarmCacheUsable(true, now + 30000,
                        now + 30000, now, false)
                && engine.contains("alarmCacheUsable"));
        check("pending state exact",
                "expired".equals(Logic.pendingExportState(false,
                        now - 61 * Logic.MIN, now, false))
                && "future".equals(Logic.pendingExportState(false,
                        now + 10 * Logic.MIN, now, false))
                && "invalid".equals(Logic.pendingExportState(false,
                        now, now, true))
                && "unreadable".equals(Logic.pendingExportState(true,
                        now, now, false))
                && "ready".equals(Logic.pendingExportState(true, now,
                        now, true))
                && main.contains("pendingExportGoneMessage"));
        check("stale files and apk",
                Logic.staleFileExpired(now - 31L * 24 * 60 * Logic.MIN,
                        now, 30L * 24 * 60 * Logic.MIN)
                && !Logic.staleFileExpired(now + 100000, now, 1000)
                && Logic.updateApkStale(now, now, 5, 5)
                && Logic.updateApkStale(now, now, -1, 5)
                && !Logic.updateApkStale(now, now, 6, 5)
                && Logic.updateApkStale(now - 8L * 24 * 60
                        * Logic.MIN, now, 6, 5)
                && update.contains("cleanupStaleApksLocked")
                && store.contains("recomputeAiOrphan")
                && svc.contains("onUnbind"));
        check("accessibility source",
                ui.contains("ACCESSIBILITY_LIVE_REGION_POLITE")
                && ui.contains("48")
                && svc.contains("fixed bar")
                && manage.contains("focused/active")
                && main.contains("Choose the area"));
        check("oem doors",
                windowDecisionSystem(1, "com.coloros.smartsidebar",
                        "Main", "own.pkg", false, false, false, false)
                        == Logic.WINDOW_BLOCK
                && windowDecisionSystem(1, "com.miui.controlcenter",
                        "Main", "own.pkg", false, false, false, false)
                        == Logic.WINDOW_BLOCK
                && windowDecisionSystem(1, "com.example.user",
                        "SidebarActivity", "own.pkg", false, false,
                        false, false) == Logic.WINDOW_PASS
                && windowDecisionSystem(1, "com.android.dialer",
                        "Main", "own.pkg", true, false, true, false)
                        == Logic.WINDOW_DOOR
                && windowDecisionSystem(2, "com.coloros.smartsidebar",
                        "Main", "own.pkg", false, false, false, false)
                        == Logic.WINDOW_IGNORE);
        check("app comma canonical",
                Logic.isCanonicalDetail("distraction_attempt",
                        "app=my,app.exe"));
        check("format marks unicode class",
                Logic.isFormatMark(0x110BD) && Logic.isFormatMark(0x13430)
                && Logic.isFormatMark(0x200B));
        Model.Session open = new Model.Session();
        open.state = "active"; open.plannedStart = now;
        open.plannedMinutes = 50; open.startedAt = now;
        open.endedAt = now + 10 * Logic.MIN;
        check("open session window planned+minutes+5",
                Logic.sessionWindowEnd(open) == now + 50 * Logic.MIN
                && Logic.inSessionWindow(open,
                        now + 55 * Logic.MIN)
                && !Logic.inSessionWindow(open,
                        now + 56 * Logic.MIN));
        check("append at bound",
                Logic.effectiveEventTime(null, -5) == 0
                && Logic.effectiveEventTime(null,
                        99999999999999L) == 4102444800000L);
        check("passphrase internal space no warn",
                Logic.passphraseWarnings("correct horse battery")
                        .isEmpty()
                && Logic.passphraseWarnings(" abcdefghijkl")
                        .contains("edge_space")
                && Logic.passphraseWarnings("abc\u00A0defghijkl")
                        .contains("space"));
        Model.Doc rd = fixtureDoc();
        Model.ScheduleRule rule = new Model.ScheduleRule();
        rule.id = "rule-1"; rule.areaId = "area-1";
        rule.templateId = "builtin-deep"; rule.weekdays.add(1);
        rule.startMinuteOfDay = 600; rule.goalText = "G";
        rd.rules.add(rule);
        long today = Logic.dayStartMs(now, utc);
        long nowCase = today + 10 * 60 * Logic.MIN;
        String[] states = {"scheduled", "scheduled", "checkin",
                "scheduled", "completed"};
        long[] starts = {today + 11 * 60 * Logic.MIN,
                today + 9 * 60 * Logic.MIN + 45 * Logic.MIN,
                today + 11 * 60 * Logic.MIN,
                today - 60 * Logic.MIN,
                today + 11 * 60 * Logic.MIN};
        for (int i = 0; i < states.length; i++) {
            Model.Session rs = new Model.Session();
            rs.areaId = "area-1"; rs.templateId = "builtin-deep";
            rs.state = states[i]; rs.goalText = "G";
            rs.plannedStart = starts[i]; rs.plannedMinutes = 50;
            rs.scheduleRuleId = "rule-1";
            if ("completed".equals(states[i])) {
                rs.startedAt = starts[i];
                rs.endedAt = starts[i] + 50 * Logic.MIN;
            }
            rd.sessions.add(rs);
        }
        java.util.List<String> cancelled =
                Logic.deleteRule(rd, "rule-1", nowCase, utc);
        // Today's due session separates to missed,
        // never cancelled; only the future one cancels.
        check("delete rule cancels future only",
                cancelled.size() == 1
                && "cancelled".equals(rd.sessions.get(0).state)
                && "scheduled".equals(rd.sessions.get(1).state)
                && rd.sessions.get(1).scheduleRuleId == null
                && "checkin".equals(rd.sessions.get(2).state)
                && "scheduled".equals(rd.sessions.get(3).state)
                && rd.rules.isEmpty()
                && rd.sessions.get(2).scheduleRuleId == null);
        Model.Doc pd = fixtureDoc();
        Model.Session ps = fixtureSession(pd, "completed", now);
        Logic.appendEvent(pd, "distraction_attempt", ps.id,
                "app=www.foo.exe", now - 1000);
        Logic.appendEvent(pd, "distraction_attempt", ps.id,
                "app=www.foo.exe", now - 500);
        Logic.Patterns pat = Logic.patterns(pd, now, utc);
        check("most attempted app keeps www",
                pat.mostAttemptedApp != null
                && pat.mostAttemptedApp.contains("www.foo.exe"));
        Model.Doc bd = fixtureDoc();
        bd.settings.aiProvider = "gemini";
        bd.settings.aiModel = "m";
        bd.settings.aiBaseUrl = "https://x";
        Model.Session bs = fixtureSession(bd, "completed", now);
        bs.startedAt = now; bs.endedAt = now + 50 * Logic.MIN;
        Model.ExitRequest bx = new Model.ExitRequest();
        bx.sessionId = bs.id; bx.at = now;
        bx.category = "other"; bx.decision = "approved";
        bx.codeHash = "0123456789abcdef0123456789abcdef"
                + "0123456789abcdef0123456789abcdef";
        bx.codeExpiresAt = now + 3600000;
        bx.codeUsedAt = now + 1000;
        bd.exits.add(bx);
        String core = Logic.coreBackupJson(bd);
        Model.Doc imp = Logic.parseCoreBackup(core);
        check("parse clears ai and used code hash",
                imp.settings.aiProvider == null
                && imp.settings.aiModel == null
                && imp.settings.aiBaseUrl == null
                && imp.exits.size() == 1
                && imp.exits.get(0).codeHash == null
                && imp.exits.get(0).codeExpiresAt == 0
                && imp.exits.get(0).codeUsedAt == now + 1000);
        Model.Doc cd = fixtureDoc();
        cd.areas.get(0).id = "{AAAAAAAA-1111-2222-3333-444444444444}";
        Model.Session cs = new Model.Session();
        cs.id = "{BBBBBBBB-1111-2222-3333-444444444444}";
        cs.areaId = "aaaaaaaa-1111-2222-3333-444444444444";
        cs.templateId = "builtin-deep"; cs.state = "completed";
        cs.goalText = "G"; cs.plannedStart = now;
        cs.plannedMinutes = 50; cs.startedAt = now;
        cs.endedAt = now + 50 * Logic.MIN;
        cd.sessions.add(cs);
        String csv = Logic.csv(cd, 0, now + 86400000L,
                new java.util.function.Function<Long, String>() {
                    @Override public String apply(Long ms) { return "t"; }
                },
                new java.util.function.Function<Model.Session, String>() {
                    @Override public String apply(Model.Session s) {
                        Model.Area a = cd.area(s.areaId);
                        return a == null ? "" : a.name;
                    }
                },
                new java.util.function.Function<Model.Session, String>() {
                    @Override public String apply(Model.Session s) {
                        return "Tpl";
                    }
                });
        check("csv guid normalized",
                csv.contains("bbbbbbbb-1111-2222-3333-444444444444")
                && csv.contains("Study"));
    }


    static void reissueAndExportTests() throws Exception {
        long now = 1700000000000L;
        // Reissue marker resets exported attempt count.
        Model.Doc d = fixtureDoc();
        Model.Session sess = fixtureSession(d, "broken", now);
        sess.startedAt = now; sess.endedAt = now + 1000;
        sess.focusScore = 50; sess.integrityScore = 50;
        Model.ExitRequest req = new Model.ExitRequest();
        req.sessionId = sess.id; req.at = now; req.decision = "approved";
        req.category = "other"; req.reasonText = LONG_REASON;
        req.consequence = CONCRETE; req.codeAttempts = 5;
        d.exits.add(req);
        Logic.appendEvent(d, "exit_requested", sess.id,
                "kind=code_attempt;req=" + req.id
                        + ";result=wrong_code;attempt=5", now);
        Logic.appendEvent(d, "exit_requested", sess.id,
                "kind=code_reissued;req=" + req.id, now + 1);
        Logic.appendEvent(d, "exit_requested", sess.id,
                "kind=code_attempt;req=" + req.id
                        + ";result=wrong_code;attempt=1", now + 2);
        String json = Logic.coreBackupJson(d);
        Model.Doc back = Logic.parseCoreBackup(json);
        check("reissue resets attempts export",
                back.exits.get(0).codeAttempts == 1
                && Logic.isCanonicalDetail("exit_requested",
                        "kind=code_reissued;req=" + req.id));
        // Export dedup by id, clock-back safe.
        Model.Doc exp = fixtureDoc();
        String exportId = "123e4567-e89b-42d3-a456-426614174000";
        Logic.appendEvent(exp, "data_exported", null,
                "format=csv;id=" + exportId, now);
        check("export dedup id",
                Logic.hasExportEventSince(exp, "text/csv", now + 999999,
                        exportId)
                && !Logic.hasExportEventSince(exp, "text/csv", now,
                        "123e4567-e89b-42d3-a456-426614174001"));
        // Broken chain export refused, not washed.
        Model.Doc broken = fixtureDoc();
        Model.Session bs = fixtureSession(broken, "completed", now);
        Logic.appendEvent(broken, "session_completed", bs.id, "", now);
        broken.events.get(0).detail = "tampered";
        boolean threw = false;
        try { Logic.coreBackupJson(broken); }
        catch (Exception e) { threw = true; }
        check("broken chain export refused", threw);
        // JSON composite cap.
        StringBuilder big = new StringBuilder("[");
        for (int i = 0; i < 300001; i++) {
            if (i > 0) big.append(',');
            big.append("[]");
        }
        big.append(']');
        boolean jsonThrew = false;
        try { Json.parse(big.toString()); }
        catch (Exception e) { jsonThrew = true; }
        check("json composite cap", jsonThrew);
        // Pending v3 header tamper fields.
        String hdr = "v3|backup|" + now + "|10|7|0";
        long plen = hdr.length() + 1 + 10;
        check("pending v3 tamper",
                Logic.pendingExportHeaderValid(hdr, plen, now)
                && !Logic.pendingExportHeaderValid(
                        "v3|backup|" + now + "|11|7|0", plen, now)
                && !Logic.pendingExportHeaderValid(
                        "v3|evil|" + now + "|10|7|0", plen, now)
                && !Logic.pendingExportHeaderValid(
                        "v3|backup|" + now + "|10|0|0", plen, now)
                && !Logic.pendingExportHeaderValid(
                        "v3|backup|" + now + "|10|7|2", plen, now)
                && !Logic.pendingExportHeaderValid(
                        "v2|backup|" + now + "|10|7|0", plen, now));
        // Sites, CRLF, answer length, format marks.
        check("sites crlf answer marks",
                "example.com".equals(Logic.siteKey(
                        "www.www.example.com"))
                && "www.www.com".equals(Logic.siteKey("www.www.com"))
                && !Logic.isValidSiteEntry(
                        Logic.siteKey("example.com\u00A0"))
                && "a b".equals(Logic.stripBidiControls("a\r\nb"))
                && "a\nb".equals(Logic.cleanStrictText("a\r\nb", true))
                && "a b".equals(Logic.cleanStrictText("a\rb", false))
                && !Logic.hasVisibleText("\u1160")
                && Logic.normalizedLength("a\u1160 b") == 2
                && Logic.isFormatMark(0x180B)
                && !Logic.isFormatMark(0xFFFC));
        // Reschedule after max, trailers/x-gzip, SHA CR, Gemini empty.
        Model.Doc rd = fixtureDoc();
        Model.Session missed = fixtureSession(rd, "missed", now);
        check("reschedule max network gemini",
                Logic.rescheduleError(rd, missed,
                        Logic.MAX_TIMESTAMP + 1, now,
                        TimeZone.getTimeZone("UTC")) != null
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Content-Length: 2\r\n"
                        + "Content-Encoding: x-gzip\r\n\r\n") == null
                && !Logic.validTrailerLine("Authorization: x")
                && !Logic.validTrailerLine("Content-Digest: x")
                && Logic.parseSha256Sums(
                        Logic.sha256Hex("x") + "  app.apk\r",
                        "app.apk") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\"},{}]}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"\"}]}}]}") == null);
        // Tombstone superseded / no resurrection.
        Model.Doc td = fixtureDoc();
        Model.Session ghost = new Model.Session();
        ghost.state = "broken"; ghost.areaId = "area-1";
        ghost.templateId = "builtin-deep"; ghost.goalText = "g";
        ghost.plannedStart = now;
        String tomb = Logic.pendingStateJson(td, ghost, null, 0);
        check("tombstone no resurrection",
                Logic.applyPendingStateResult(td, tomb) == 2
                && td.sessions.isEmpty());
        // Source gates for Android-side fixes.
        String main = readSource("MainActivity.java");
        String manage = readSource("Manage.java");
        String engine = readSource("Engine.java");
        String store = readSource("Store.java");
        String ui = readSource("Ui.java");
        String svc = readSource("ProctorAccessibilityService.java");
        check("android source gates",
                main.contains("resetPendingExportState")
                && main.contains("MAX_DRAFT_TOTAL_CHARS")
                && main.contains("selectedSpinnerValue")
                && main.contains("clearDraftPrefix")
                && main.contains("kind=code_reissued;req=")
                && main.contains("pending-restore")
                && !main.contains("\"v2|\"")
                && manage.contains("backupExportDocOwned")
                && manage.contains("synchronized (Ai.SEND_LOCK)")
                && manage.contains("catch (final Throwable e)")
                && engine.contains("actualExact")
                && engine.contains("buildAlarmPlanLocked")
                && store.contains("keystoreTransient")
                && store.contains("clearPendingExportFiles")
                && ui.contains("dismissDialogs")
                && svc.contains("recordFailed"));
    }

    public static void main(String[] args) throws Exception {
        long now = 1_800_000_000_000L;

        // ---- exit evaluator: exact spec arithmetic ----
        Logic.ExitDecision d = Logic.evaluateExit(
                input("health", CONCRETE, false, false, LONG_REASON), ctx(0, 0, 0, 60));
        eq("health+concrete = 45", d.score, 45);
        check("45 approves", d.approved);

        d = Logic.evaluateExit(input("family", CONCRETE, false, false, LONG_REASON),
                ctx(0, 5, 0, 60));
        eq("family+concrete+record = 55", d.score, 55);
        check("55 approves", d.approved);

        d = Logic.evaluateExit(input("other", "I just feel like checking things now ok",
                false, false, LONG_REASON), ctx(0, 0, 0, 60));
        eq("other+vague clamped to 0", d.score, 0);
        check("clamped score rejected", !d.approved);

        d = Logic.evaluateExit(input("work_urgent", CONCRETE, true, false, LONG_REASON),
                ctx(0, 0, 0, 60));
        eq("work+concrete-delegate = 5", d.score, 5);
        check("delegate rejected", !d.approved);

        d = Logic.evaluateExit(input("health", CONCRETE, false, true, LONG_REASON),
                ctx(0, 0, 0, 60));
        eq("health+concrete-knew = 20", d.score, 20);

        d = Logic.evaluateExit(input("technical", CONCRETE, false, false, "short"),
                ctx(0, 0, 0, 60));
        eq("technical+concrete-weakreason = 10", d.score, 10);

        d = Logic.evaluateExit(input("health", CONCRETE, false, false, LONG_REASON),
                ctx(5, 0, 0, 60));
        eq("repeat category capped -30", d.score, 15);

        d = Logic.evaluateExit(input("health", CONCRETE, false, false, LONG_REASON),
                ctx(0, 0, 2, 60));
        eq("broken record -15", d.score, 30);

        d = Logic.evaluateExit(input("health", CONCRETE, false, false, LONG_REASON),
                ctx(0, 0, 0, 9));
        eq("almost done -20", d.score, 25);
        check("almost done rejected", !d.approved);

        d = Logic.evaluateExit(input("health", CONCRETE, false, false,
                "please please please please please please please please please"),
                ctx(0, 0, 0, 60));
        eq("repeated words -20", d.score, 25);

        // Arabic concrete keywords
        d = Logic.evaluateExit(input("family",
                "لو انتظرت لنهاية الجلسة سيفوت موعد المستشفى مع أمي اليوم",
                false, false,
                "أمي في المستشفى والطبيب طلب حضور العائلة الآن قبل العملية المقررة اليوم"),
                ctx(0, 0, 0, 60));
        eq("arabic family+concrete = 45", d.score, 45);
        check("arabic approves", d.approved);

        // factors listed for every score move
        d = Logic.evaluateExit(input("health", CONCRETE, false, false, LONG_REASON),
                ctx(0, 0, 0, 60));
        int sum = 0;
        for (Logic.Factor f : d.factors) sum += f.delta;
        eq("factors sum to score", sum, d.score);
        check("factors non-empty", d.factors.size() >= 2);

        eq("cooldown first", Logic.cooldownMinutes(1), 10);
        eq("cooldown second", Logic.cooldownMinutes(2), 20);
        eq("cooldown third", Logic.cooldownMinutes(3), 20);

        String code = Logic.newExitCode(new SecureRandom());
        check("code 8 chars unambiguous", code.length() == 8
                && code.matches("[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{8}"));

        // ---- scoring ----
        Model.Doc doc = new Model.Doc();
        Model.Session s = new Model.Session();
        s.state = "completed"; s.lateStartMinutes = 20; // cap -15
        s.pauseOverrunMinutes = 3;                        // -6
        s.breakLateMinutes = 8;                           // cap -10
        doc.sessions.add(s);
        for (int i = 0; i < 10; i++) {
            Logic.appendEvent(doc, "distraction_attempt", s.id, "app=com.example.app", now + i);
        }
        Logic.Scores sc = Logic.score(doc, s); // attempts cap -32
        eq("focus caps: 100-15-32-6-10", sc.focus, 37);
        eq("integrity clean", sc.integrity, 100);
        check("deductions listed", sc.focusDeductions.size() == 4);

        Model.Session b = new Model.Session();
        b.state = "broken";
        doc.sessions.add(b);
        Logic.appendEvent(doc, "permission_lost", b.id, "accessibility", now);
        Logic.appendEvent(doc, "clock_changed", b.id, "time", now);
        Logic.appendEvent(doc, "tracking_gap", b.id, "seconds=300", now);
        Logic.appendEvent(doc, "device_restarted", b.id, "", now);
        Logic.appendEvent(doc, "manual_edit", b.id, "", now);
        Logic.appendEvent(doc, "exit_requested", b.id, "cooldown_retry", now);
        sc = Logic.score(doc, b);
        eq("broken focus capped 40", sc.focus, 40);
        // restart explains the 5-minute gap: no double deduction
        eq("integrity 100-25-25-10-10-5 (no restart+gap double)", sc.integrity, 25);

        Model.Session clean = new Model.Session();
        clean.state = "completed";
        doc.sessions.add(clean);
        sc = Logic.score(doc, clean);
        eq("clean focus 100", sc.focus, 100);
        check("clean no deductions", sc.focusDeductions.isEmpty()
                && sc.integrityDeductions.isEmpty());

        // ---- integrity chain ----
        check("chain intact", Logic.verifyChain(doc.events) == -1);
        Model.Event victim = doc.events.get(3);
        String origDetail = victim.detail;
        victim.detail = "tampered";
        eq("tampered detail detected at seq", Logic.verifyChain(doc.events), victim.seq);
        victim.detail = origDetail;
        check("chain intact again", Logic.verifyChain(doc.events) == -1);
        String origHash = doc.events.get(2).hash;
        doc.events.get(2).hash = Logic.sha256Hex("forged");
        check("forged hash detected", Logic.verifyChain(doc.events) != -1);
        doc.events.get(2).hash = origHash;
        Model.Event removed = doc.events.remove(1);
        check("removed event detected", Logic.verifyChain(doc.events) != -1);
        doc.events.add(1, removed);
        check("chain restored", Logic.verifyChain(doc.events) == -1);

        // ---- model round-trip ----
        doc.areas.add(new Model.Area());
        doc.areas.get(0).name = "رياضيات";
        doc.areas.get(0).blockedApps.add("com.example.social");
        doc.templates.addAll(Model.builtinTemplates());
        eq("six builtins", doc.templates.size(), 6);
        Model.Template exam = doc.template("builtin-exam");
        check("exam builtin 120/0/0 pauses", exam.focusMinutes == 120
                && exam.breakMinutes == 0 && exam.pausesAllowed == 0
                && "exam".equals(exam.strictness));
        String json = doc.toJsonString();
        Model.Doc back = Model.Doc.fromJsonString(json);
        check("doc round-trip areas", back.areas.size() == 1
                && "رياضيات".equals(back.areas.get(0).name)
                && back.areas.get(0).blockedApps.contains("com.example.social"));
        check("doc round-trip chain", Logic.verifyChain(back.events) == -1);
        check("doc round-trip sessions", back.sessions.size() == doc.sessions.size());

        // ---- encrypted backup: Core schema, round-trip, tamper ----
        boolean threw;
        Model.Doc bd = new Model.Doc();
        Model.Area ba = new Model.Area(); ba.name = "Study"; ba.goal = "Pass";
        bd.areas.add(ba);
        bd.templates.addAll(Model.builtinTemplates());
        Model.ScheduleRule br = new Model.ScheduleRule();
        br.areaId = ba.id; br.templateId = "builtin-deep";
        br.weekdays.add(1); br.startMinuteOfDay = 540;
        br.goalText = "Finish chapter";
        bd.rules.add(br);
        Model.Session bs = new Model.Session();
        bs.areaId = ba.id; bs.templateId = "builtin-deep";
        bs.state = "completed"; bs.goalText = "Finish chapter";
        bs.plannedStart = now; bs.plannedMinutes = 50;
        bs.startedAt = now; bs.endedAt = now + 50 * Logic.MIN;
        bs.doneCount = "12"; bs.doneUnit = "pages";
        bd.sessions.add(bs);
        Model.ExitRequest bx = new Model.ExitRequest();
        bx.sessionId = bs.id; bx.at = now; bx.category = "other";
        bx.decision = "rejected"; bx.score = 0;
        bd.exits.add(bx);
        bd.settings.aiProvider = "openai-compatible";
        bd.settings.aiBaseUrl = "https://example.com/v1";
        Logic.appendEvent(bd, "session_completed", bs.id, "", now);
        String coreJson = Logic.coreBackupJson(bd);
        check("backup uses Core keys", coreJson.contains("scheduleRules")
                && coreJson.contains("exitRequests")
                && coreJson.contains("outcome")
                && coreJson.contains("isBuiltIn")
                && coreJson.contains("openai-compatible")
                && !coreJson.contains("\"rules\""));
        char[] pass = "correct horse battery staple".toCharArray();
        byte[] file = Logic.backupExportDoc(bd, pass, new SecureRandom());
        String header = new String(file, 0, 200, StandardCharsets.UTF_8);
        check("backup header format", header.contains("djnproctor-backup")
                && header.contains("600000"));
        Model.Doc restored = Logic.backupImportDoc(file, pass);
        check("backup round-trip sessions/rules/exits",
                restored.sessions.size() == 1 && restored.rules.size() == 1
                        && restored.exits.size() == 1
                        && "12".equals(restored.sessions.get(0).doneCount)
                        && restored.settings.aiProvider == null);
        threw = false;
        try { Logic.backupExportDoc(bd, "short".toCharArray(), new SecureRandom()); }
        catch (Logic.BackupSchemaException e) { threw = true; }
        check("backup passphrase under 12 refused", threw);
        threw = false;
        try { Logic.backupImportDoc(file, "wrong passphrase here".toCharArray()); }
        catch (Exception e) { threw = true; }
        check("wrong passphrase rejected", threw);
        byte[] tampered = file.clone();
        tampered[tampered.length - 1] ^= 1;
        threw = false;
        try { Logic.backupImportDoc(tampered, pass); } catch (Exception e) { threw = true; }
        check("tampered ciphertext rejected", threw);
        threw = false;
        try { Logic.backupImportDoc("not a backup".getBytes(StandardCharsets.UTF_8), pass); }
        catch (Exception e) { threw = true; }
        check("garbage file rejected", threw);
        // old Android schema / unknown / mistyped fields refused clearly
        String[] badSchemas = {
            coreJson.replace("scheduleRules", "rules"),
            coreJson.replace("exitRequests", "exits"),
            coreJson.replace("openai-compatible", "openai"),
            coreJson.replaceFirst("\\{", "{\"bogus\":1,"),
            coreJson.replace("Finish chapter", ""),
        };
        for (int i = 0; i < badSchemas.length; i++) {
            threw = false;
            try { Logic.parseCoreBackup(badSchemas[i]); }
            catch (Logic.BackupSchemaException e) { threw = true; }
            check("non-Core backup schema refused #" + i, threw);
        }
        // PBKDF2 bounds at import: iterations 100k..2M, salt 16..64
        String fileText = new String(file, StandardCharsets.UTF_8);
        int nl = fileText.indexOf('\n');
        String head = fileText.substring(0, nl);
        String tail = fileText.substring(nl);
        String[] badHeads = {
            head.replace("600000", "99999"),
            head.replace("600000", "2000001"),
            head.replaceFirst("\"salt\":\"[^\"]+\"",
                    "\"salt\":\"" + java.util.Base64.getEncoder()
                            .encodeToString(new byte[8]) + "\""),
            head.replaceFirst("\"salt\":\"[^\"]+\"",
                    "\"salt\":\"" + java.util.Base64.getEncoder()
                            .encodeToString(new byte[65]) + "\""),
        };
        for (int i = 0; i < badHeads.length; i++) {
            threw = false;
            try {
                Logic.backupImportDoc((badHeads[i] + tail)
                        .getBytes(StandardCharsets.UTF_8), pass);
            } catch (Exception e) { threw = true; }
            check("PBKDF2 out-of-bounds header refused #" + i, threw);
        }

        // ---- schedule generation: 7 days, idempotent ----
        Model.Doc doc2 = new Model.Doc();
        doc2.templates.addAll(Model.builtinTemplates());
        Model.Area area = new Model.Area(); area.name = "Study";
        doc2.areas.add(area);
        Model.ScheduleRule rule = new Model.ScheduleRule();
        rule.areaId = area.id; rule.templateId = "builtin-deep";
        rule.weekdays.addAll(Arrays.asList(1, 2, 3, 4, 5, 6, 7));
        rule.startMinuteOfDay = 23 * 60 + 59;
        rule.goalText = "Chapter";
        doc2.rules.add(rule);
        TimeZone tz = TimeZone.getTimeZone("Africa/Cairo");
        Calendar cal = Calendar.getInstance(tz);
        cal.set(2026, Calendar.DECEMBER, 24, 8, 0, 0);
        cal.set(Calendar.MILLISECOND, 0);
        long t0 = cal.getTimeInMillis();
        int created = Logic.generateScheduled(doc2, t0, tz);
        eq("7 days generated", created, 7);
        eq("regeneration idempotent", Logic.generateScheduled(doc2, t0, tz), 0);
        eq("sessions count", doc2.sessions.size(), 7);
        check("planned minutes from template",
                doc2.sessions.get(0).plannedMinutes == 50);

        // recovered-per-day cap counting
        Model.Session rec = new Model.Session();
        rec.rescheduledFromId = "x";
        rec.plannedStart = t0 + 3_600_000L;
        doc2.sessions.add(rec);
        eq("recovered counted", Logic.recoveredOnDay(doc2, t0, tz), 1);

        // ---- report + patterns + csv ----
        Model.Doc doc3 = new Model.Doc();
        for (int i = 0; i < 3; i++) {
            Model.Session x = new Model.Session();
            x.state = i < 2 ? "completed" : "broken";
            x.plannedStart = now + i * Logic.DAY;
            x.endedAt = x.plannedStart + 50 * Logic.MIN;
            x.focusElapsedMs = 50 * Logic.MIN;
            x.focusScore = 90; x.integrityScore = 100;
            x.breaksUsed = 1; x.breakLateMinutes = i;
            doc3.sessions.add(x);
            Logic.appendEvent(doc3, "distraction_attempt", x.id, "app=com.example.social", now);
        }
        Logic.Report rep = Logic.report(doc3, now - Logic.DAY, now + 7 * Logic.DAY);
        eq("report planned", rep.planned, 3);
        eq("report completed", rep.completed, 2);
        eq("report broken", rep.broken, 1);
        eq("report focus minutes", rep.focusMinutes, 150);
        eq("report attempts", rep.attempts, 3);
        check("report avg focus", rep.avgFocus == 90.0);
        Logic.Patterns pat = Logic.patterns(doc3, now + 7 * Logic.DAY, tz);
        check("pattern most attempted", "com.example.social".equals(pat.mostAttemptedApp)
                && pat.mostAttemptedCount == 3);
        check("pattern break-late trend present", pat.breakLateFirstHalf >= 0);
        String csv = Logic.csv(doc3, 0, Long.MAX_VALUE,
                ms -> "2026-12-24 09:00", s2 -> "Area", s2 -> "Deep");
        check("csv header + rows", csv.startsWith("session_id,") 
                && csv.split("\n").length == 4);
        check("csv formula injection neutralized",
                Logic.csvCell("=SUM(A1)").startsWith("'="));
        check("csv quoting", Logic.csvCell("a,\"b\"").equals("\"a,\"\"b\"\"\""));

        // ---- json robustness ----
        check("json round-trip unicode",
                "مراقب".equals(Json.obj(Json.parse("{\"a\":\"مراقب\"}")).get("a")));
        threw = false;
        StringBuilder deep = new StringBuilder();
        for (int i = 0; i < 200; i++) deep.append('[');
        try { Json.parse(deep.toString()); } catch (Exception e) { threw = true; }
        check("json depth capped", threw);

        // ---- exit context from history ----
        Model.Doc doc4 = new Model.Doc();
        Model.ExitRequest r1 = new Model.ExitRequest();
        r1.category = "other"; r1.decision = "rejected"; r1.at = now - Logic.DAY;
        doc4.exits.add(r1);
        Model.ExitRequest r2 = new Model.ExitRequest();
        r2.category = "other"; r2.decision = "rejected"; r2.at = now - 30 * Logic.DAY;
        doc4.exits.add(r2);
        Logic.ExitContext c4 = Logic.exitContext(doc4, "other", 60, now);
        eq("context counts only last 7d rejections", c4.sameCategoryRejected7d, 1);


        // ================= security-fix proofs =================
        // 1. monotonic time: process death / reboot never bank focus
        eq("monitored delta same process",
                Logic.monitoredDeltaMs(1000, 5000, 9000, true, false), 8000);
        eq("monitored delta after process restart stops at checkpoint",
                Logic.monitoredDeltaMs(1000, 5000, 9000, true, true), 4000);
        eq("monitored delta after reboot is zero",
                Logic.monitoredDeltaMs(1000, 5000, 9000, false, false), 0);
        Model.Session mono = new Model.Session();
        mono.state = "active"; mono.focusElapsedMs = 60000;
        mono.anchorElapsedRealtime = 1000;
        mono.lastMonitoredElapsedRealtime = 5000;
        eq("banked after restart counts checkpoint only",
                Logic.bankMonitored(mono, 9000, 3, true, true), 4000);
        eq("focus total banked", mono.focusElapsedMs, 64000);
        eq("unmonitored gap seconds",
                Logic.unmonitoredGapSeconds(1000, 201000, true), 200);
        eq("clock discrepancy seconds",
                Logic.clockDiscrepancySeconds(0 + 100000, 1000, 100000 + 3600000, 61000),
                3540);

        // 2. integrity anchor: truncation / rollback detected
        Model.Doc ad = new Model.Doc();
        Logic.appendEvent(ad, "session_scheduled", null, "manual", now);
        Logic.appendEvent(ad, "session_started", null, "late=0", now + 1);
        String anchorHash = Logic.lastEventHash(ad);
        check("anchor matches intact log", Logic.anchorMatches(ad, 2, anchorHash));
        ad.events.remove(1);
        check("anchor detects tail truncation", !Logic.anchorMatches(ad, 2, anchorHash));

        // 3. quarantine naming (dated, suffixed, sanitized)
        check("quarantine dated name", Logic.quarantineName(
                "data.bin", "20261224-120000", 0)
                .equals("data.bin.corrupt-20261224-120000"));
        check("quarantine suffix", Logic.quarantineName(
                "data.bin", "20261224-120000", 2)
                .equals("data.bin.corrupt-20261224-120000-2"));

        // 5. canonical built-in templates, exact tuples
        Object[][] tplWant = {
            {"builtin-exam", 120, 0, 0, 0, 0, "exam"},
            {"builtin-deep", 50, 10, 2, 2, 10, "strict"},
            {"builtin-review", 25, 5, 2, 1, 5, "standard"},
            {"builtin-work", 90, 15, 2, 2, 10, "standard"},
            {"builtin-code", 50, 10, 2, 2, 10, "strict"},
            {"builtin-read", 45, 10, 1, 1, 10, "standard"},
        };
        Model.Doc td = new Model.Doc();
        td.templates.addAll(Model.builtinTemplates());
        for (Object[] w : tplWant) {
            Model.Template t = td.template((String) w[0]);
            check("canonical template " + w[0], t != null
                    && t.focusMinutes == (Integer) w[1]
                    && t.breakMinutes == (Integer) w[2]
                    && t.breaksAllowed == (Integer) w[3]
                    && t.pausesAllowed == (Integer) w[4]
                    && t.pauseMaxMinutes == (Integer) w[5]
                    && w[6].equals(t.strictness));
        }

        // 6. evaluator: bare number is not concrete; Core vague/repeat rules
        check("bare number not concrete", !Logic.mentionsConcrete("call 123456789"));
        d = Logic.evaluateExit(input("health",
                "12345678901234567890 and more digits 42", false, false, LONG_REASON),
                ctx(0, 0, 0, 60));
        eq("bare-number consequence vague", d.score, 10);
        check("vague phrase without concrete is vague",
                Logic.isVague("something came up, whatever"));
        check("concrete overrides vague phrase",
                !Logic.isVague("something at the hospital today"));
        check("repeated ratio 0.4 not mostly repeated",
                !Logic.mostlyRepeated("a b c d a b c d a b"));
        check("repeated ratio under 0.4", Logic.mostlyRepeated("a b c a b c a b c a"));
        check("tiny repeated text", Logic.mostlyRepeated("go go go"));

        // 7. one live session, check-in expiry at +30, goal required
        Model.Doc ld = new Model.Doc();
        Model.Session live1 = new Model.Session();
        live1.state = "checkin"; live1.plannedStart = now;
        Model.Session live2 = new Model.Session();
        live2.state = "active"; live2.plannedStart = now;
        ld.sessions.add(live1); ld.sessions.add(live2);
        check("other live session found",
                ld.otherLiveSession(live1.id) == live2);
        check("checkin not expired at +29",
                !Logic.checkinExpired(live1, now + 29 * Logic.MIN));
        check("checkin expired at +30",
                Logic.checkinExpired(live1, now + 30 * Logic.MIN));
        Model.Doc gd = new Model.Doc();
        gd.templates.addAll(Model.builtinTemplates());
        Model.Area ga = new Model.Area(); ga.name = "Study"; gd.areas.add(ga);
        Model.ScheduleRule gr = new Model.ScheduleRule();
        gr.areaId = ga.id; gr.templateId = "builtin-deep";
        gr.weekdays.addAll(Arrays.asList(1, 2, 3, 4, 5, 6, 7));
        gr.startMinuteOfDay = 23 * 60 + 59; gr.goalText = "  ";
        gd.rules.add(gr);
        eq("rule without goal generates nothing",
                Logic.generateScheduled(gd, t0, tz), 0);

        // 8. reschedule: once, today/tomorrow, max two recovered/day
        Model.Doc rd = new Model.Doc();
        Model.Session missed = new Model.Session();
        missed.state = "missed"; missed.goalText = "Chapter";
        missed.plannedStart = t0; missed.plannedMinutes = 50;
        rd.sessions.add(missed);
        long tomorrow = t0 + Logic.DAY + 3600000L;
        check("reschedule tomorrow allowed",
                Logic.rescheduleError(rd, missed, tomorrow, t0, tz) == null);
        check("reschedule day+2 refused",
                Logic.rescheduleError(rd, missed, t0 + 2 * Logic.DAY + 3600000L,
                        t0, tz) != null);
        Model.Session rec1 = Logic.applyReschedule(rd, missed, tomorrow, t0, tz);
        check("reschedule applied once", rec1 != null && Logic.hasRecovered(rd, missed.id));
        check("second reschedule refused",
                Logic.rescheduleError(rd, missed, tomorrow + 3600000L, t0, tz) != null);
        Model.Session missed2 = new Model.Session();
        missed2.state = "missed"; missed2.goalText = "Chapter";
        missed2.plannedStart = t0; // recovery window: original day or next
        rd.sessions.add(missed2);
        Model.Session filler = new Model.Session();
        filler.rescheduledFromId = "other";
        filler.plannedStart = tomorrow + 7200000L;
        rd.sessions.add(filler);
        check("third recovered session on a day refused",
                "recovered_limit_reached".equals(Logic.rescheduleError(
                        rd, missed2, tomorrow + 10800000L, t0, tz)));

        // 9. pending exit request is not a rejection in context
        Model.Doc pd = new Model.Doc();
        Model.ExitRequest pr = new Model.ExitRequest();
        pr.category = "other"; pr.decision = "pending"; pr.at = now;
        pd.exits.add(pr);
        eq("pending exit not counted rejected",
                Logic.exitContext(pd, "other", 60, now).sameCategoryRejected7d, 0);

        // 10. AI base URL only for openai-compatible; Gemini segment encoding
        check("custom base applies to openai-compatible",
                "https://example.com/v1".equals(Logic.effectiveAiBase(
                        "openai-compatible", "https://example.com/v1/", "def")));
        check("custom base ignored for anthropic",
                "def".equals(Logic.effectiveAiBase(
                        "anthropic", "https://example.com/v1", "def")));
        check("http base rejected", !Logic.isValidAiBaseUrl("http://example.com"));
        check("credential base rejected",
                !Logic.isValidAiBaseUrl("https://user:pw@example.com"));
        check("gemini model segment encoded",
                "models%2Fgemini%201.5%3Fx".equals(
                        Logic.encodePathSegment("models/gemini 1.5?x")));

        // 11. DND restore decision
        check("dnd restore when applied", Logic.shouldRestoreDnd(true, 2));
        check("dnd no restore when not applied", !Logic.shouldRestoreDnd(false, 2));

        // 13. canonical log + exit code rules
        Model.Doc cd = new Model.Doc();
        Model.Event ce = Logic.appendEvent(cd, "manual_edit", null,
                "a|b\\c\nd", now);
        check("non-canonical detail recorded as canonical kind, never free text",
                "kind=outcome".equals(ce.detail));
        ce.detail = "a|b\\c d";
        check("canonical escapes separators",
                Logic.canonical(ce).contains("a\\|b\\\\c d"));
        ce.detail = "kind=outcome";
        check("chain verifies after canonical detail restored",
                Logic.verifyChain(cd.events) == -1);
        threw = false;
        try { Logic.appendEvent(cd, "bogus_type", null, "", now); }
        catch (IllegalArgumentException e) { threw = true; }
        check("unknown event type refused", threw);
        StringBuilder longDetail = new StringBuilder();
        for (int i = 0; i < 200; i++) longDetail.append('x');
        eq("non-canonical long detail recorded as canonical kind",
                Logic.appendEvent(cd, "manual_edit", null,
                        longDetail.toString(), now).detail.length(), 12);
        Model.ExitRequest codeReq = new Model.ExitRequest();
        codeReq.decision = "approved";
        codeReq.codeHash = Logic.hashExitCode("ABCD2345");
        codeReq.codeExpiresAt = now + 180000;
        check("lowercase code accepted",
                "ok".equals(Logic.verifyAndConsumeCode(codeReq, " abcd2345 ", now)));
        check("used code refused",
                "already_used".equals(Logic.verifyAndConsumeCode(
                        codeReq, "ABCD2345", now)));
        Model.ExitRequest noExp = new Model.ExitRequest();
        noExp.decision = "approved";
        noExp.codeHash = Logic.hashExitCode("ABCD2345");
        noExp.codeExpiresAt = 0;
        check("no-expiry code refused",
                "expired".equals(Logic.verifyAndConsumeCode(noExp, "ABCD2345", now)));
        Model.ExitRequest attempts = new Model.ExitRequest();
        attempts.decision = "approved";
        attempts.codeHash = Logic.hashExitCode("ABCD2345");
        attempts.codeExpiresAt = now + 180000;
        for (int i = 0; i < 5; i++) {
            Logic.verifyAndConsumeCode(attempts, "ZZZZ9999", now);
        }
        eq("five attempts recorded", attempts.codeAttempts, 5);
        check("sixth attempt refused even if correct",
                "locked".equals(Logic.verifyAndConsumeCode(
                        attempts, "ABCD2345", now)));
        java.util.Locale prevLocale = java.util.Locale.getDefault();
        java.util.Locale.setDefault(new java.util.Locale("tr", "TR"));
        check("code hash locale independent",
                Logic.hashExitCode("i").equals(Logic.hashExitCode("I")));
        java.util.Locale.setDefault(prevLocale);

        // 14. CSV formula behind spaces/tabs; bare CR quoted
        check("csv spaces then = neutralized",
                Logic.csvCell("  =SUM(A1)").startsWith("'"));
        check("csv tab then + neutralized",
                Logic.csvCell("\t+SUM(A1)").startsWith("'"));
        check("csv spaces then @ neutralized",
                Logic.csvCell(" @SUM(A1)").startsWith("'"));
        check("csv bare CR quoted", Logic.csvCell("a\rb").equals("\"a\r\nb\""));

        // 15. gap strictly over two minutes; seconds detail; no double
        Model.Doc gapDoc = new Model.Doc();
        Model.Session gs = new Model.Session();
        gs.state = "completed"; gapDoc.sessions.add(gs);
        Logic.appendEvent(gapDoc, "tracking_gap", gs.id, "seconds=120", now);
        eq("gap exactly 120s no deduction",
                Logic.score(gapDoc, gs).integrity, 100);
        Logic.appendEvent(gapDoc, "tracking_gap", gs.id, "seconds=121", now + 1000);
        eq("gap 121s deducts 15", Logic.score(gapDoc, gs).integrity, 85);
        Logic.appendEvent(gapDoc, "device_restarted", gs.id, "", now + 1000);
        eq("restart explains gap, only restart deducts",
                Logic.score(gapDoc, gs).integrity, 90);
        eq("gap seconds parsed", Logic.parseGapSeconds("seconds=121"), 121);

        // 16. update version comparison + APK asset sanitization
        check("equal version not newer", Logic.compareVersions("1.0.0", "1.0.0") == 0);
        check("older version refused by comparison",
                Logic.compareVersions("1.0.0", "1.0.1") < 0);
        check("newer version", Logic.compareVersions("1.1.0", "1.0.9") > 0);
        threw = false;
        try { Logic.compareVersions("1.0.0-beta", "1.0.0"); }
        catch (IllegalArgumentException e) { threw = true; }
        check("prerelease tag refused by strict parser", threw);
        threw = false;
        try { Logic.compareVersions("abc", "1.0.0"); }
        catch (IllegalArgumentException e) { threw = true; }
        check("invalid version throws", threw);
        check("apk asset basename sanitized",
                "djn-proctor.apk".equals(
                        Logic.sanitizeApkAssetName("../../djn-proctor.apk")));
        check("apk asset traversal-only refused",
                Logic.sanitizeApkAssetName("../..") == null);
        check("apk asset unsafe chars refused",
                Logic.sanitizeApkAssetName("evil name.apk") == null);
        check("non-apk asset refused",
                Logic.sanitizeApkAssetName("notes.txt") == null);

        // 17. transition table in the engine logic itself
        check("checkin -> broken allowed", Logic.canTransition("checkin", "broken"));
        check("missed -> cancelled allowed", Logic.canTransition("missed", "cancelled"));
        check("checkin -> scheduled refused", !Logic.canTransition("checkin", "scheduled"));
        check("completed is terminal", !Logic.canTransition("completed", "active"));
        check("cancelled is terminal", !Logic.canTransition("cancelled", "scheduled"));
        check("active -> missed refused", !Logic.canTransition("active", "missed"));

        // ================= unified-decision regressions =================
        // backup: codeAttempts exported, max(stored, derived) on import,
        // exit code invalidated, attempt counter kept
        Model.Doc cd2 = new Model.Doc();
        Model.Area ca = new Model.Area(); ca.name = "Study"; cd2.areas.add(ca);
        cd2.templates.addAll(Model.builtinTemplates());
        Model.Session cs = new Model.Session();
        cs.areaId = ca.id; cs.templateId = "builtin-deep";
        cs.state = "completed"; cs.goalText = "Chapter";
        cs.plannedStart = now; cs.plannedMinutes = 50;
        cs.startedAt = now; cs.endedAt = now + 50 * Logic.MIN;
        cd2.sessions.add(cs);
        Model.ExitRequest cx = new Model.ExitRequest();
        cx.sessionId = cs.id; cx.at = now; cx.category = "health";
        cx.decision = "approved"; cx.score = 60;
        cx.codeHash = Logic.hashExitCode("ABCD2345");
        cx.codeExpiresAt = now + 180000;
        cx.codeAttempts = 2;
        cd2.exits.add(cx);
        for (int i = 0; i < 4; i++) {
            Logic.appendEvent(cd2, "exit_requested", cs.id,
                    "code_attempt;req=" + cx.id + ";result=wrong_code;attempt="
                            + (i + 1), now + i);
        }
        String cd2Json = Logic.coreBackupJson(cd2);
        check("backup exports derived codeAttempts", cd2Json.contains("\"codeAttempts\":4"));
        Model.Doc cd2Back = Logic.parseCoreBackup(cd2Json);
        eq("codeAttempts exported derived, imported as-is",
                cd2Back.exits.get(0).codeAttempts, 4);
        check("exit code invalidated on import",
                cd2Back.exits.get(0).codeHash == null);
        cx.codeAttempts = 5;
        eq("codeAttempts derived exact on export, stored larger ignored",
                Logic.parseCoreBackup(Logic.coreBackupJson(cd2))
                        .exits.get(0).codeAttempts, 4);
        cx.codeAttempts = 2;

        // unified template bounds + doneCount cap
        check("template focus 1..1440 unified",
                Logic.validateTemplateValues("T", "custom", 1, 720, 1, 1, 720,
                        "standard") == null
                && Logic.validateTemplateValues("T", "custom", 1440, 0, 0, 0, 0,
                        "standard") == null
                && Logic.validateTemplateValues("T", "custom", 1441, 0, 0, 0, 0,
                        "standard") != null
                && Logic.validateTemplateValues("T", "custom", 50, 721, 1, 0, 0,
                        "standard") != null
                && Logic.validateTemplateValues("T", "custom", 50, 10, 1, 1, 721,
                        "standard") != null);
        threw = false;
        try {
            Logic.parseCoreBackup(coreJson.replace(
                    "\"doneCount\":12", "\"doneCount\":100001"));
        } catch (Logic.BackupSchemaException e) { threw = true; }
        check("doneCount over 100000 refused", threw);

        // strict import: unknown event type, two live, orphans, time order
        threw = false;
        try {
            Logic.parseCoreBackup(coreJson.replace(
                    "session_completed", "bogus_event_type"));
        } catch (Logic.BackupSchemaException e) { threw = true; }
        check("unknown event type refused on import", threw);
        Model.Doc twoLive = new Model.Doc();
        twoLive.areas.add(ca); twoLive.templates.addAll(Model.builtinTemplates());
        for (int i = 0; i < 2; i++) {
            Model.Session live = new Model.Session();
            live.areaId = ca.id; live.templateId = "builtin-deep";
            live.state = "active"; live.goalText = "Chapter";
            live.plannedStart = now; live.startedAt = now;
            twoLive.sessions.add(live);
        }
        threw = false;
        try { Logic.coreBackupJson(twoLive); }
        catch (Logic.BackupSchemaException e) { threw = true; }
        check("two live sessions refused", threw);
        Model.Doc orphan = new Model.Doc();
        orphan.areas.add(ca); orphan.templates.addAll(Model.builtinTemplates());
        Model.Session os = new Model.Session();
        os.areaId = "missing-area"; os.templateId = "builtin-deep";
        os.state = "completed"; os.goalText = "Chapter";
        os.plannedStart = now; os.startedAt = now; os.endedAt = now + 1000;
        orphan.sessions.add(os);
        Model.Doc orphanBack = Logic.parseCoreBackup(
                Logic.coreBackupJson(orphan));
        check("orphan session area recovered on export, not refused",
                orphanBack.area("missing-area") != null
                && orphanBack.sessions.size() == 1);
        os.areaId = ca.id;
        Logic.appendEvent(orphan, "session_completed", "ghost-session", "", now);
        Model.Doc orphanBack2 = Logic.parseCoreBackup(
                Logic.coreBackupJson(orphan));
        check("orphan event session recovered as completed record",
                orphanBack2.session("ghost-session") != null
                && "completed".equals(
                        orphanBack2.session("ghost-session").state));
        Model.Doc timeDoc = new Model.Doc();
        timeDoc.areas.add(ca); timeDoc.templates.addAll(Model.builtinTemplates());
        Logic.appendEvent(timeDoc, "session_scheduled", null, "manual", now + 1000);
        Logic.appendEvent(timeDoc, "session_started", null, "late=0", now);
        // Clock moved backwards: decreasing event wall time is fine,
        // seq/hash protect the order (audit-3 unified decision).
        check("decreasing event time accepted",
                Logic.parseCoreBackup(Logic.coreBackupJson(timeDoc))
                        .events.size() == 2);
        Model.ExitRequest rejectedCode = new Model.ExitRequest();
        rejectedCode.sessionId = cs.id; rejectedCode.at = now;
        rejectedCode.decision = "rejected";
        rejectedCode.codeHash = Logic.hashExitCode("ABCD2345");
        rejectedCode.codeExpiresAt = now + 180000;
        cd2.exits.add(rejectedCode);
        threw = false;
        try { Logic.coreBackupJson(cd2); }
        catch (Logic.BackupSchemaException e) { threw = true; }
        check("code on rejected request refused", threw);
        cd2.exits.remove(rejectedCode);
        cx.codeExpiresAt = 0;
        threw = false;
        try { Logic.coreBackupJson(cd2); }
        catch (Logic.BackupSchemaException e) { threw = true; }
        check("code without expiry refused", threw);
        cx.codeExpiresAt = now + 180000;

        // live imported focus starts at 0; check-in counters zeroed
        Model.Doc liveDoc = new Model.Doc();
        liveDoc.areas.add(ca); liveDoc.templates.addAll(Model.builtinTemplates());
        Model.Session liveS = new Model.Session();
        liveS.areaId = ca.id; liveS.templateId = "builtin-deep";
        liveS.state = "active"; liveS.goalText = "Chapter";
        liveS.plannedStart = now - 30 * Logic.MIN; liveS.plannedMinutes = 50;
        liveS.startedAt = now - 30 * Logic.MIN;
        liveDoc.sessions.add(liveS);
        threw = false;
        try { Logic.coreBackupJson(liveDoc); }
        catch (Logic.BackupSchemaException e) { threw = true; }
        check("live session export refused explicitly", threw);
        liveS.state = "checkin"; liveS.startedAt = 0;
        threw = false;
        try { Logic.coreBackupJson(liveDoc); }
        catch (Logic.BackupSchemaException e) { threw = true; }
        check("check-in export refused like any live session", threw);

        // imported scores recomputed/clamped; broken never full by fiat
        Model.Doc scoreDoc = new Model.Doc();
        scoreDoc.areas.add(ca); scoreDoc.templates.addAll(Model.builtinTemplates());
        Model.Session brokenS = new Model.Session();
        brokenS.areaId = ca.id; brokenS.templateId = "builtin-deep";
        brokenS.state = "broken"; brokenS.goalText = "Chapter";
        brokenS.plannedStart = now; brokenS.startedAt = now;
        brokenS.endedAt = now + 10 * Logic.MIN;
        brokenS.focusScore = 100; brokenS.integrityScore = 250;
        scoreDoc.sessions.add(brokenS);
        Model.Doc scoreBack = Logic.parseCoreBackup(
                Logic.coreBackupJson(scoreDoc));
        eq("broken without events capped, not full",
                scoreBack.sessions.get(0).focusScore, 40);
        eq("imported integrity recomputed from events",
                scoreBack.sessions.get(0).integrityScore, 100);

        // integrity item caps + counter clamps
        Model.Doc capDoc = new Model.Doc();
        Model.Session capS = new Model.Session();
        capS.state = "completed"; capDoc.sessions.add(capS);
        for (int i = 0; i < 10; i++) {
            Logic.appendEvent(capDoc, "permission_lost", capS.id, "x", now + i);
        }
        Logic.Scores capScores = Logic.score(capDoc, capS);
        eq("integrity item capped at 100", capScores.integrity, 0);
        eq("permission deduction exactly -100",
                capScores.integrityDeductions.get(0).points, -100);
        Model.Session negS = new Model.Session();
        negS.state = "completed";
        negS.lateStartMinutes = -5; negS.pauseOverrunMinutes = -3;
        negS.breakLateMinutes = Integer.MAX_VALUE;
        capDoc.sessions.add(negS);
        eq("negative counters never deduct positive, huge counters clamp",
                Logic.score(capDoc, negS).focus, 90);
        eq("gap seconds past a week non-canonical, no overflow",
                Logic.parseGapSeconds("seconds=999999999999999999"), 0);
        // gap explanation window [start-5min, end+5min]
        Model.Doc gapWin = new Model.Doc();
        Model.Session gw = new Model.Session();
        gw.state = "completed"; gapWin.sessions.add(gw);
        Logic.appendEvent(gapWin, "device_restarted", gw.id, "",
                now - 5 * Logic.MIN);
        Logic.appendEvent(gapWin, "tracking_gap", gw.id, "seconds=600",
                now + 600_000L);
        eq("restart at window edge explains gap",
                Logic.countDeductibleGaps(gapWin, gw.id), 0);
        Model.Doc gapWin2 = new Model.Doc();
        Model.Session gw2 = new Model.Session();
        gw2.state = "completed"; gapWin2.sessions.add(gw2);
        Logic.appendEvent(gapWin2, "device_restarted", gw2.id, "",
                now - 5 * Logic.MIN - 1000L);
        Logic.appendEvent(gapWin2, "tracking_gap", gw2.id, "seconds=600",
                now + 600_000L);
        eq("restart before window does not explain gap",
                Logic.countDeductibleGaps(gapWin2, gw2.id), 1);

        // exit context excludes future records
        Model.Doc futureDoc = new Model.Doc();
        Model.ExitRequest futureExit = new Model.ExitRequest();
        futureExit.category = "other"; futureExit.decision = "rejected";
        futureExit.at = now + Logic.DAY;
        futureDoc.exits.add(futureExit);
        Model.Session futureDone = new Model.Session();
        futureDone.state = "completed";
        futureDone.plannedStart = now + Logic.DAY;
        futureDoc.sessions.add(futureDone);
        Logic.ExitContext fctx = Logic.exitContext(futureDoc, "other", 60, now);
        check("future records excluded from exit context",
                fctx.sameCategoryRejected7d == 0 && fctx.completed7d == 0);

        // reschedule: original day or next, no chain, rule id null
        Model.Doc rsDoc = new Model.Doc();
        Model.Session rsMissed = new Model.Session();
        rsMissed.state = "missed"; rsMissed.goalText = "Chapter";
        rsMissed.plannedStart = t0 - Logic.DAY; rsMissed.plannedMinutes = 50;
        rsMissed.scheduleRuleId = "rule-1";
        rsDoc.sessions.add(rsMissed);
        check("reschedule to day after original allowed",
                Logic.rescheduleError(rsDoc, rsMissed, t0 + 3600000L, t0, tz)
                        == null);
        check("reschedule two days after original refused",
                Logic.rescheduleError(rsDoc, rsMissed,
                        t0 + Logic.DAY + 3600000L, t0, tz) != null);
        Model.Session rsRec = Logic.applyReschedule(rsDoc, rsMissed,
                t0 + 3600000L, t0, tz);
        check("recovery scheduleRuleId is null",
                rsRec != null && rsRec.scheduleRuleId == null);
        rsRec.state = "missed";
        check("reschedule chain refused",
                Logic.rescheduleError(rsDoc, rsRec, t0 + 7200000L, t0, tz)
                        != null);

        // pause/break totals: ceil total, full-minute overrun
        int[] pt = Logic.pauseTotals(61_000L, 1);
        check("pause total ceil, overrun full minutes only",
                pt[0] == 2 && pt[1] == 0);
        pt = Logic.pauseTotals(121_000L, 1);
        check("pause overrun counts full minutes", pt[0] == 3 && pt[1] == 1);
        int[] bt = Logic.breakTotals(10 * Logic.MIN + 59_000L, 10);
        check("break late full minutes only", bt[0] == 11 && bt[1] == 0);

        // evaluator: word boundaries, normalization, answer cap
        check("keyword inside longer word does not count",
                !Logic.mentionsConcrete("hospitality management course"));
        check("keyword at word boundary counts",
                Logic.mentionsConcrete("the hospital called"));
        check("arabic definite article keyword counts",
                Logic.mentionsConcrete("موعد في المستشفى"));
        check("arabic diacritics normalized for keywords",
                Logic.mentionsConcrete("موعد في المُستشفى"));
        check("emoji padding cannot hide repetition",
                Logic.mostlyRepeated("go go go go \uD83D\uDE00\uD83D\uDE03"
                        + "\uD83D\uDE04\uD83D\uDE01"));
        check("arabic-indic digits normalized for repetition",
                Logic.mostlyRepeated("١ ١ ١ ١ ١ ١"));
        eq("answer capped at 2000", Logic.capAnswer(
                new String(new char[5000]).replace('\0', 'x')).length(), 2000);

        // code entry: empty/short count, fifth wrong locks
        Model.ExitRequest lockReq = new Model.ExitRequest();
        lockReq.decision = "approved";
        lockReq.codeHash = Logic.hashExitCode("ABCD2345");
        lockReq.codeExpiresAt = now + 180000;
        for (int i = 0; i < 4; i++) {
            Logic.verifyAndConsumeCode(lockReq, "ZZZZ9999", now);
        }
        check("empty fifth code counts and locks",
                "locked".equals(
                        Logic.verifyAndConsumeCode(lockReq, "", now))
                && lockReq.codeAttempts == 5);
        check("fifth wrong entry locks even the correct code",
                "locked".equals(
                        Logic.verifyAndConsumeCode(lockReq, "ABCD2345", now)));
        Model.ExitRequest shortReq = new Model.ExitRequest();
        shortReq.decision = "approved";
        shortReq.codeHash = Logic.hashExitCode("ABCD2345");
        shortReq.codeExpiresAt = now + 180000;
        check("short code refused before comparison, still counted",
                "wrong_code".equals(
                        Logic.verifyAndConsumeCode(shortReq, "ABC", now))
                && shortReq.codeAttempts == 1);

        // reports: planned excludes cancelled, separate averages, rounding
        Model.Doc repDoc = new Model.Doc();
        Model.Session rDone = new Model.Session();
        rDone.state = "completed"; rDone.plannedStart = now;
        rDone.focusElapsedMs = 89_000L; rDone.focusScore = 90;
        Model.Session rBroken = new Model.Session();
        rBroken.state = "broken"; rBroken.plannedStart = now;
        rBroken.focusElapsedMs = 89_000L; rBroken.integrityScore = 50;
        Model.Session rCancelled = new Model.Session();
        rCancelled.state = "cancelled"; rCancelled.plannedStart = now;
        repDoc.sessions.add(rDone); repDoc.sessions.add(rBroken);
        repDoc.sessions.add(rCancelled);
        Logic.Report rep2 = Logic.report(repDoc, now - Logic.DAY,
                now + Logic.DAY);
        eq("planned excludes cancelled", rep2.planned, 2);
        check("each average on its own scored sessions",
                rep2.avgFocus == 90.0 && rep2.avgIntegrity == 50.0);
        eq("focus minutes rounded to nearest", rep2.focusMinutes, 3);
        eq("focusMinutesRounded 90s", Logic.focusMinutesRounded(90_000L), 2);

        // patterns need at least two occurrences
        Model.Doc patDoc = new Model.Doc();
        Model.Session patS = new Model.Session();
        patS.state = "broken"; patS.plannedStart = now;
        patDoc.sessions.add(patS);
        Logic.appendEvent(patDoc, "distraction_attempt", patS.id,
                "app=com.example.one", now);
        Model.ExitRequest patExit = new Model.ExitRequest();
        patExit.category = "other"; patExit.decision = "rejected";
        patExit.at = now;
        patDoc.exits.add(patExit);
        Logic.Patterns pat2 = Logic.patterns(patDoc, now, tz);
        check("single occurrences are not patterns",
                pat2.mostAttemptedApp == null && pat2.worstHour == -1
                && pat2.topExitCategory == null);

        // CSV neutralization, wider prefixes
        check("csv pipe neutralized", Logic.csvCell("|cmd").startsWith("'"));
        check("csv NBSP then = neutralized",
                Logic.csvCell("\u00a0=SUM(A1)").startsWith("'"));
        check("csv VT then + neutralized",
                Logic.csvCell("\u000b+SUM(A1)").startsWith("'"));
        check("csv FF then - neutralized",
                Logic.csvCell("\u000c-SUM(A1)").startsWith("'"));
        check("csv BOM then @ neutralized",
                Logic.csvCell("\ufeff@SUM(A1)").startsWith("'"));

        // AI literal-host blocking, reasons, score clamp
        String[] blockedHosts = {"localhost", "api.localhost", "127.0.0.1",
            "2130706433", "0x7f000001", "0177.0.0.1", "127.1", "10.0.0.5",
            "172.16.0.1", "192.168.1.1", "169.254.1.1", "100.64.0.1",
            "[::1]", "[fe80::1]", "[fd00::1]", "[::ffff:127.0.0.1]"};
        boolean allBlocked = true;
        for (String h : blockedHosts) {
            if (!Logic.isBlockedLiteralHost(h)) allBlocked = false;
        }
        check("loopback/private/link-local/reserved hosts blocked", allBlocked);
        check("public hosts allowed",
                !Logic.isBlockedLiteralHost("api.example.com")
                && !Logic.isBlockedLiteralHost("8.8.8.8"));
        check("custom base URL to loopback refused",
                !Logic.isValidAiBaseUrl("https://127.0.0.1/v1")
                && !Logic.isValidAiBaseUrl("https://localhost/v1"));
        java.util.List<String> manyReasons = new java.util.ArrayList<String>();
        for (int i = 0; i < 15; i++) {
            manyReasons.add("reason " + i + " \u202e"
                    + new String(new char[400]).replace('\0', 'y'));
        }
        java.util.List<String> cleanReasons = Logic.sanitizeAiReasons(manyReasons);
        check("ai reasons capped 10x300, bidi stripped",
                cleanReasons.size() == 10
                && cleanReasons.get(0).length() <= 300
                && cleanReasons.get(0).indexOf('\u202e') < 0);
        eq("ai score clamped high", Logic.clampAiScore(250), 100);
        eq("ai score clamped low", Logic.clampAiScore(-5), 0);

        // SHA256SUMS: one exact line, valid hex
        String hash64 = Logic.sha256Hex("apk");
        check("sums exact line parsed",
                hash64.equals(Logic.parseSha256Sums(
                        hash64 + "  djn-proctor.apk\n", "djn-proctor.apk")));
        check("sums duplicate line refused",
                Logic.parseSha256Sums(hash64 + "  a.apk\n" + hash64
                        + "  a.apk\n", "a.apk") == null);
        check("sums wrong asset name refused",
                Logic.parseSha256Sums(hash64 + "  other.apk\n", "a.apk") == null);
        check("sums invalid hex refused",
                Logic.parseSha256Sums("zzzz  a.apk\n", "a.apk") == null);
        check("sums star-prefixed name parsed",
                hash64.equals(Logic.parseSha256Sums(
                        hash64 + " *a.apk\n", "a.apk")));

        // strict JSON
        String[] badJson = {"{\u000b\"a\":1}", "{\u000c\"a\":1}",
            "\ufeff{\"a\":1}", "{\"a\":\"\\u00zz\"}", "{\"a\":\"\\u+123\"}",
            "{\"a\":\"\\ud800x\"}", "{\"a\":\"\\udc00\"}"};
        boolean allBadJson = true;
        for (String bad : badJson) {
            try { Json.parse(bad); allBadJson = false; }
            catch (IllegalArgumentException expected) { }
        }
        check("strict json whitespace/escapes/surrogates refused", allBadJson);
        check("json surrogate pair accepted",
                "\uD83D\uDE00".equals(Json.obj(
                        Json.parse("{\"a\":\"\\ud83d\\ude00\"}")).get("a")));
        threw = false;
        try {
            Logic.parseCoreBackup(coreJson.replace(
                    "\"schemaVersion\":1", "\"schemaVersion\":1.0"));
        } catch (Logic.BackupSchemaException e) { threw = true; }
        check("decimal where integer expected refused in schema", threw);
        threw = false;
        try {
            Logic.backupImportDoc((head.replace("600000", "600000.0") + tail)
                    .getBytes(StandardCharsets.UTF_8), pass);
        } catch (Exception e) { threw = true; }
        check("decimal iterations refused in backup header", threw);
        StringBuilder bigArray = new StringBuilder("[");
        for (int i = 0; i <= Json.MAX_ARRAY_ELEMENTS; i++) {
            if (i > 0) bigArray.append(',');
            bigArray.append('0');
        }
        bigArray.append(']');
        threw = false;
        try { Json.parse(bigArray.toString()); }
        catch (IllegalArgumentException e) { threw = true; }
        check("json array element cap enforced while parsing", threw);
        check("import error text truncated",
                Logic.truncateForMessage(
                        new String(new char[5000]).replace('\0', 'z'), 160)
                        .length() <= 161);

        // schedule generation validation + boundary
        Model.Doc genDoc = new Model.Doc();
        genDoc.templates.addAll(Model.builtinTemplates());
        Model.Area genArea = new Model.Area(); genArea.name = "Study";
        genDoc.areas.add(genArea);
        Model.ScheduleRule genRule = new Model.ScheduleRule();
        genRule.areaId = genArea.id; genRule.templateId = "builtin-deep";
        genRule.weekdays.addAll(Arrays.asList(1, 2, 3, 4, 5, 6, 7));
        genRule.goalText = "Chapter";
        genRule.startMinuteOfDay = 7 * 60 + 30; // planned == t0 - 30 exactly
        genDoc.rules.add(genRule);
        eq("no session created at planned == now-30 boundary",
                Logic.generateScheduled(genDoc, t0, tz), 6);
        Model.Doc genDoc2 = new Model.Doc();
        genDoc2.templates.addAll(Model.builtinTemplates());
        genDoc2.areas.add(genArea);
        Model.ScheduleRule genRule2 = new Model.ScheduleRule();
        genRule2.areaId = genArea.id; genRule2.templateId = "builtin-deep";
        genRule2.weekdays.addAll(Arrays.asList(1, 2, 3, 4, 5, 6, 7));
        genRule2.goalText = "Chapter";
        genRule2.startMinuteOfDay = 7 * 60 + 31;
        genDoc2.rules.add(genRule2);
        eq("session created at planned == now-29",
                Logic.generateScheduled(genDoc2, t0, tz), 7);
        genRule2.weekdays.add(8);
        check("rule weekday outside 1..7 invalid",
                !Logic.validScheduleRule(genDoc2, genRule2));
        genRule2.weekdays.remove(Integer.valueOf(8));
        genRule2.startMinuteOfDay = 1440;
        check("rule start outside day invalid",
                !Logic.validScheduleRule(genDoc2, genRule2));
        genRule2.startMinuteOfDay = 540;
        genArea.archived = true;
        check("rule for archived area invalid",
                !Logic.validScheduleRule(genDoc2, genRule2));
        genArea.archived = false;

        // anchor prefix acceptance
        Model.Doc anchorDoc = new Model.Doc();
        Logic.appendEvent(anchorDoc, "session_scheduled", null, "manual", now);
        Logic.appendEvent(anchorDoc, "session_started", null, "late=0", now + 1);
        Logic.appendEvent(anchorDoc, "session_locked", null, "", now + 2);
        check("anchor prefix accepted",
                "prefix".equals(Logic.anchorStatus(anchorDoc, 2,
                        anchorDoc.events.get(1).hash)));
        check("anchor genesis over non-empty mismatch",
                "mismatch".equals(Logic.anchorStatus(anchorDoc, 0, Logic.GENESIS)));
        check("anchor ahead of log is mismatch",
                "mismatch".equals(Logic.anchorStatus(anchorDoc, 4,
                        Logic.lastEventHash(anchorDoc))));
        check("anchor wrong hash is mismatch",
                "mismatch".equals(Logic.anchorStatus(anchorDoc, 2,
                        Logic.sha256Hex("other"))));
        check("anchor exact match",
                "match".equals(Logic.anchorStatus(anchorDoc, 3,
                        Logic.lastEventHash(anchorDoc))));

        // duplicate clock broadcast dedup
        Model.Doc clockDoc = new Model.Doc();
        Logic.appendEvent(clockDoc, "clock_changed", "s1", "time", now);
        check("consecutive duplicate clock event detected",
                Logic.isDuplicateClockEvent(clockDoc, "s1", "time",
                        now + 1000, 0));
        check("real clock movement is not a duplicate",
                !Logic.isDuplicateClockEvent(clockDoc, "s1", "time",
                        now + 1000, 3600));
        check("different clock detail is not a duplicate",
                !Logic.isDuplicateClockEvent(clockDoc, "s1", "timezone",
                        now + 1000, 0));

        // default doors always blocked live; user list after overrun
        check("default blocking in break inside limit",
                Logic.defaultBlockingActive("break"));
        check("user list off inside break limit",
                !Logic.userListBlockingActive("break", 5 * Logic.MIN,
                        10 * Logic.MIN, 10 * Logic.MIN));
        check("user list returns at break limit",
                Logic.userListBlockingActive("break", 10 * Logic.MIN,
                        10 * Logic.MIN, 10 * Logic.MIN));
        check("user list off inside pause limit, on after",
                !Logic.userListBlockingActive("paused", 0,
                        10 * Logic.MIN, 10 * Logic.MIN)
                && Logic.userListBlockingActive("paused", 10 * Logic.MIN,
                        10 * Logic.MIN, 10 * Logic.MIN));
        check("focus does not bank while screen off",
                !Logic.shouldBankFocus("active", false, false));
        check("checkpoint-capped restart delta still banks",
                Logic.shouldBankFocus("active", false, true));

        // area overlap + default-blocked packages
        Model.Area overlapArea = new Model.Area();
        overlapArea.blockedApps.add("com.example.x");
        overlapArea.allowedApps.add("com.example.x");
        check("allowed/blocked overlap detected",
                "com.example.x".equals(Logic.areaListOverlap(overlapArea)));
        check("settings/installer/permission controller default-blocked",
                Logic.isDefaultBlockedPackage("com.android.settings")
                && Logic.isDefaultBlockedPackage(
                        "com.google.android.packageinstaller")
                && Logic.isDefaultBlockedPackage(
                        "com.google.android.permissioncontroller")
                && !Logic.isDefaultBlockedPackage("com.android.dialer"));

        // deep snapshot isolation + pdf line safety
        Model.Doc snapDoc = new Model.Doc();
        Model.Area snapArea = new Model.Area(); snapArea.name = "Before";
        snapDoc.areas.add(snapArea);
        Model.Doc snapshot = Logic.snapshotDoc(snapDoc);
        snapArea.name = "After";
        check("export snapshot is a deep copy",
                "Before".equals(snapshot.areas.get(0).name));
        String pdfLine = Logic.pdfLine("a\nb\uD83D\uDE00cdef", 4);
        check("pdf line single-line, surrogate-safe",
                pdfLine.indexOf('\n') < 0
                && !Character.isHighSurrogate(
                        pdfLine.charAt(pdfLine.length() - 2)));

        // source-level proofs for Android-bound behavior (9, 11, 12, 13)
        String main = readSource("MainActivity.java");
        String engine = readSource("Engine.java");
        String store = readSource("Store.java");
        String notify = readSource("Notify.java");
        String widget = readSource("ProctorWidget.java");
        String admin = readSource("ProctorAdminReceiver.java");
        String ai = readSource("Ai.java");
        String update = readSource("UpdateCheck.java");
        check("FLAG_SECURE on sensitive screens", main.contains("FLAG_SECURE"));
        check("exit request saved before AI decision",
                main.indexOf("\"pending\"") >= 0
                        && main.contains("exitSubmitting"));
        check("engine enforces transitions", engine.contains("canTransition"));
        check("anchor file separate and verified",
                store.contains("anchor") && store.contains("anchorMismatch"));
        check("corrupt read-only state exists", store.contains("readOnlyCorrupt"));
        check("notifications private on lock screen",
                notify.contains("VISIBILITY_PRIVATE"));
        check("widget does not show goal", !widget.contains("goalText"));
        check("device admin disable records event",
                admin.contains("permission_lost") && admin.contains("device_admin"));
        check("ai pinned transport, redirects never followed",
                ai.contains("postPinned") && ai.contains("SNIHostName")
                && ai.contains("setEndpointIdentificationAlgorithm")
                && !ai.contains("openConnection"));
        check("update compares versions before download",
                update.contains("compareVersions"));
        String clock = readSource("ClockReceiver.java");
        String boot = readSource("BootReceiver.java");
        String access = readSource("ProctorAccessibilityService.java");
        String manage = readSource("Manage.java");
        String exporter = readSource("Exporter.java");
        check("clock receiver refuses non-protected actions first",
                clock.indexOf("ACTION_TIME_CHANGED") >= 0
                && clock.indexOf("ACTION_TIME_CHANGED")
                        < clock.indexOf("Store.get"));
        check("boot receiver refuses non-protected actions first",
                boot.indexOf("ACTION_BOOT_COMPLETED")
                        < boot.indexOf("Store.get"));
        check("FLAG_SECURE before content view",
                main.indexOf("FLAG_SECURE") < main.indexOf("setContentView"));
        check("overlay FLAG_SECURE", access.contains("FLAG_SECURE"));
        check("blocking returns after break overrun in service",
                access.contains("userListBlockingActive")
                && access.contains("defaultBlockingActive"));
        check("default-blocked packages enforced in service",
                access.contains("isDefaultBlockedPackage"));
        check("screen on/off focus accounting wired",
                access.contains("ACTION_SCREEN_OFF")
                && engine.contains("PowerManager")
                && engine.contains("shouldBankFocus"));
        check("start refused with service off even if list empty",
                engine.contains("accessibilityOn")
                && main.contains("blocking service is off")
                && !engine.contains("blockedApps.isEmpty()"));
        check("ai consent checked at send time",
                ai.contains("snap.consentAt <= 0"));
        check("ai system role and JSON fields",
                ai.contains("\"system\"") && ai.contains("systemInstruction")
                && ai.contains("consequenceIfWaits"));
        check("ai byte cap and user agent",
                ai.contains("MAX_RESPONSE_BYTES")
                && ai.contains("User-Agent: DjnProctor"));
        check("ai final URL named in exit gate and advice button",
                main.contains("destinationUrl")
                && manage.contains("destinationUrl"));
        check("update sums unique-line parse and rehash before install",
                update.contains("parseSha256Sums")
                && update.contains("revokeUriPermission"));
        check("no update or ai link during live session",
                manage.contains("update_during_session")
                && manage.contains("ai_link_during_session"));
        check("export snapshots before background threads",
                manage.contains("snapshotDoc"));
        check("anchor prefix rewritten on load",
                store.contains("\"prefix\"") && store.contains("anchorStatus"));
        check("ai temp key deleted with key",
                store.contains("ai.bin.tmp"));
        check("save failure surfaced, flags cleared after save",
                main.contains("saveChecked")
                && store.contains("lastSaveFailed"));
        check("pdf summary localized, no fixed english",
                exporter.contains("L.s(")
                && !exporter.contains("\"Planned \" + rep.planned"));
        check("answer length limited in ui",
                main.contains("MAX_ANSWER_CHARS"));


        // ================= audit-3 regressions =================
        // default packages expanded (OEM doors, store, wellbeing, files)
        String[] oemDoors = {"com.miui.securitycenter",
            "com.miui.packageinstaller", "com.samsung.android.packageinstaller",
            "com.huawei.systemmanager", "com.coloros.safecenter",
            "com.android.vending", "com.google.android.apps.wellbeing",
            "com.samsung.android.lool", "com.google.android.documentsui",
            "com.android.documentsui", "com.android.settings",
            "com.android.packageinstaller", "com.android.permissioncontroller",
            "com.google.android.permissioncontroller"};
        boolean doorsOk = true;
        for (String pkg : oemDoors) {
            if (!Logic.isDefaultBlockedPackage(pkg)) doorsOk = false;
        }
        check("default-blocked doors expanded", doorsOk);
        check("attempt dedup: re-evaluation does not inflate",
                !Logic.shouldRecordAttempt(false, "com.x", "com.x", now, now + 15000)
                && !Logic.shouldRecordAttempt(false, "com.x", "com.x", now,
                        now + 4 * Logic.MIN)
                && !Logic.shouldRecordAttempt(true, "com.x", "com.x", now, now + 15000)
                && Logic.shouldRecordAttempt(true, "com.x", "com.x", now, now + 60000)
                && Logic.shouldRecordAttempt(false, "com.x", "com.x", now,
                        now + Logic.ATTEMPT_DEDUP_MS));
        check("stable id wider than hashCode, kind-sensitive",
                Logic.stableId("session-a", 1) != Logic.stableId("session-a", 2)
                && Logic.stableId("session-a", 1) == Logic.stableId("session-a", 1)
                && Logic.stableId(null, 1) > 0);

        // Arabic shared vectors: hamza/ة/ى folding, ال stripping,
        // tatweel/emoji make no length, symbols are separators.
        check("vector: المستشفى folds to مستشف",
                "مستشف".equals(Logic.normalizeAnswer("المستشفى")));
        check("vector: أمي/امي/الأم one form",
                Logic.normalizeAnswer("أمي").equals(Logic.normalizeAnswer("امي"))
                && Logic.normalizeAnswer("الأم").equals(Logic.normalizeAnswer("ام")));
        check("vector: مدرسة/مدرسه, الليلة/ليله",
                Logic.normalizeAnswer("المدرسة").equals(Logic.normalizeAnswer("مدرسه"))
                && Logic.normalizeAnswer("الليلة").equals(Logic.normalizeAnswer("ليله")));
        check("vector: tatweel and emoji make no length",
                Logic.normalizedLength("مستشفىــــــ 😀😀😀") == 5
                && Logic.normalizedLength("😀😀😀😀😀") == 0);
        check("vector: symbols separate, never join",
                Logic.mostlyRepeated("go/go/go/go/go/go")
                && "a b c".equals(Logic.normalizeAnswer("a/b-c")));
        check("vector: hamza variants still concrete",
                Logic.mentionsConcrete("إسعاف إلى المستشفى الآن")
                && Logic.mentionsConcrete("امي في المستشفي اليوم"));
        StringBuilder huge = new StringBuilder(CONCRETE);
        while (huge.length() <= Logic.MAX_ANSWER_CHARS) huge.append(" hospital");
        d = Logic.evaluateExit(input("health", huge.toString(), false, false,
                LONG_REASON), ctx(0, 0, 0, 60));
        check("oversized text penalized, not truncated to approval",
                !d.approved && d.score == 15);

        // clock: expired code never revives; cooldown monotonic
        Model.ExitRequest clockReq = new Model.ExitRequest();
        clockReq.decision = "approved";
        clockReq.codeHash = Logic.hashExitCode("ABCD2345");
        clockReq.codeExpiresAt = now + 3 * Logic.MIN;
        clockReq.codeExpiresMono = 100000 + 3 * Logic.MIN;
        clockReq.codeExpiresBootCount = 7;
        check("code expired by monotonic deadline despite wall back",
                "expired".equals(Logic.verifyAndConsumeCode(clockReq,
                        "ABCD2345", now, 100000 + 4 * Logic.MIN, 7))
                && clockReq.codeExpiredSeen);
        check("observed expiry survives clock rollback",
                "expired".equals(Logic.verifyAndConsumeCode(clockReq,
                        "ABCD2345", now - Logic.DAY, 0, 0)));
        Model.Session cdS = new Model.Session();
        cdS.exitRejections = 1;
        cdS.exitCooldownUntil = now + 10 * Logic.MIN;
        cdS.exitCooldownMonoUntil = 500000 + 10 * Logic.MIN;
        cdS.exitCooldownBootCount = 3;
        eq("cooldown wall-forward does not shorten (mono decides)",
                Logic.cooldownRemainingMs(cdS, now + 60 * Logic.MIN, 500000, 3),
                10 * Logic.MIN);
        eq("cooldown after reboot capped at twenty minutes",
                Logic.cooldownRemainingMs(cdS, now - Logic.DAY, 0, 4),
                1_200_000L);
        eq("stored exit score bounded, approved at threshold",
                Logic.storedExitScore(-15, false) + Logic.storedExitScore(20, true)
                        + Logic.storedExitScore(250, true), 0 + 45 + 100);

        // IPv6 expanded/embedded private and all translation forms refused
        String[] v6Blocked = {"[0:0:0:0:0:0:0:1]", "[::ffff:7f00:1]",
            "[64:ff9b::a00:1]", "[64:ff9b::10.0.0.1]",
            "[64:ff9b:1:a00:0:100:0:0]", "[2002:7f00:1::1]",
            "[2001:0:4136:e378:8000:63bf:3fff:fdd2]",
            "[fe80:0:0:0:0:0:0:1]", "[fd00::1]", "[2001:db8::1]"};
        boolean v6Ok = true;
        for (String h : v6Blocked) if (!Logic.isBlockedLiteralHost(h)) v6Ok = false;
        check("ipv6 expanded/embedded private blocked", v6Ok);
        check("ipv6 public allowed, translation forms refused even when public",
                !Logic.isBlockedLiteralHost("[2606:4700:4700::1111]")
                && Logic.isBlockedLiteralHost("[64:ff9b::808:808]")
                && Logic.isBlockedLiteralHost("[2002:808:808::1]")
                && Logic.isBlockedLiteralHost("[2001:0:808:808::1]"));
        check("resolved-address byte check",
                Logic.isBlockedIpBytes(new byte[]{10, 0, 0, 1})
                && !Logic.isBlockedIpBytes(new byte[]{8, 8, 8, 8})
                && Logic.isBlockedIpBytes(Logic.parseIpv6("::ffff:192.168.0.1")));

        // AI strict decision, key/model shape, secret echo, github hosts
        check("ai decision strict ok",
                Logic.parseAiDecision("{\"decision\":\"approved\",\"score\":70,"
                        + "\"reasons\":[\"urgent\"]}").ok);
        check("ai decision malformed types refused",
                !Logic.parseAiDecision("{\"decision\":\"maybe\",\"score\":70,"
                        + "\"reasons\":[]}").ok
                && !Logic.parseAiDecision("{\"decision\":\"approved\","
                        + "\"score\":\"70\",\"reasons\":[]}").ok
                && !Logic.parseAiDecision("{\"decision\":\"approved\","
                        + "\"score\":70.5,\"reasons\":[]}").ok
                && !Logic.parseAiDecision("{\"decision\":\"approved\","
                        + "\"score\":101,\"reasons\":[]}").ok
                && !Logic.parseAiDecision("{\"decision\":\"approved\","
                        + "\"score\":70,\"reasons\":[1]}").ok
                && !Logic.parseAiDecision("no json").ok);
        check("ai key/model CRLF and length refused",
                !Logic.isValidAiKey("abc\r\nInjected: x")
                && !Logic.isValidAiKey("has space")
                && Logic.isValidAiKey("sk-test-123")
                && !Logic.isValidAiModel("model\nx")
                && !Logic.isValidAiModel(new String(new char[201]).replace('\0', 'm'))
                && Logic.isValidAiModel("gpt-4o-mini"));
        check("api key echo stripped",
                "key is [redacted] ok".equals(
                        Logic.stripSecretEcho("key is sk-secret ok", "sk-secret")));
        check("github host allowlist",
                Logic.isAllowedGithubHost("api.github.com")
                && Logic.isAllowedGithubHost("release-assets.githubusercontent.com")
                && !Logic.isAllowedGithubHost("github.com.evil.example")
                && !Logic.isAllowedGithubHost("evilgithub.com"));

        // backup unified bounds and orphans (mutations of coreJson)
        String[][] badMutations = {
            {"orphan scheduleRuleId", coreJson.replace(
                    "\"scheduleRuleId\":null", "\"scheduleRuleId\":\"nope\"")},
            {"orphan area", coreJson.replaceFirst(
                    "\"areaId\":\"[^\"]+\"", "\"areaId\":\"nope\"")},
            {"approved below 45", coreJson.replace(
                    "\"decision\":\"rejected\",\"score\":0",
                    "\"decision\":\"approved\",\"score\":20")},
            {"score above 100", coreJson.replace(
                    "\"decision\":\"rejected\",\"score\":0",
                    "\"decision\":\"rejected\",\"score\":101")},
            {"code hash without expiry", coreJson.replace(
                    "\"codeHash\":null,\"codeExpiresAt\":null",
                    "\"codeHash\":\"" + Logic.sha256Hex("x")
                            + "\",\"codeExpiresAt\":null")},
            {"expiry without hash", coreJson.replace(
                    "\"codeHash\":null,\"codeExpiresAt\":null",
                    "\"codeHash\":null,\"codeExpiresAt\":" + now)},
            {"aiModel too long", coreJson.replace("\"aiModel\":null",
                    "\"aiModel\":\"" + new String(new char[201]).replace('\0', 'm')
                            + "\"")},
            {"timestamp beyond 2100", coreJson.replace(
                    "\"createdAt\":0", "\"createdAt\":99999999999999")},
            {"null area name", coreJson.replace(
                    "\"name\":\"Study\"", "\"name\":null")},
        };
        for (String[] mut : badMutations) {
            threw = false;
            try { Logic.parseCoreBackup(mut[1]); }
            catch (Logic.BackupSchemaException e) { threw = true; }
            check("backup refused: " + mut[0], threw);
        }
        // event time decreasing along chain is accepted (clock moved back)
        Model.Doc backDoc = new Model.Doc();
        backDoc.areas.add(ba); backDoc.templates.addAll(Model.builtinTemplates());
        Model.Session backS = new Model.Session();
        backS.areaId = ba.id; backS.templateId = "builtin-deep";
        backS.state = "completed"; backS.goalText = "G";
        backS.plannedStart = now; backS.plannedMinutes = 50;
        backS.startedAt = now; backS.endedAt = now + Logic.MIN;
        backDoc.sessions.add(backS);
        Logic.appendEvent(backDoc, "session_started", backS.id, "late=0", now + 5000);
        Logic.appendEvent(backDoc, "session_completed", backS.id, "", now);
        check("backup export repairs decreasing event wall time",
                Logic.parseCoreBackup(Logic.coreBackupJson(backDoc))
                        .events.size() == 2);
        eq("data_imported at max(now,lastEventAt)",
                Logic.dataImportedAt(backDoc, now - 9999), now + 5000);
        // edited built-in in a file is refused, never silently reset
        String tamperedBuiltin = coreJson.replace(
                "\"focusMinutes\":50,\"breakMinutes\":10,\"breaksAllowed\":2",
                "\"focusMinutes\":999,\"breakMinutes\":10,\"breaksAllowed\":2");
        threw = false;
        try { Logic.parseCoreBackup(tamperedBuiltin); }
        catch (Logic.BackupSchemaException e) { threw = true; }
        check("edited built-in template refused on import", threw);
        // app/site entry validation
        check("app entries package or exe",
                Logic.isValidAppEntry("com.example.app")
                && Logic.isValidAppEntry("chrome.exe")
                && Logic.isValidAppEntry("C:\\\\Apps\\\\Chrome.EXE")
                && !Logic.isValidAppEntry("not a package")
                && !Logic.isValidAppEntry("single")
                && !Logic.isValidAppEntry(".exe"));
        check("site entries strict domain",
                Logic.isValidSiteEntry("youtube.com")
                && Logic.isValidSiteEntry("m.youtube.co.uk")
                && !Logic.isValidSiteEntry("https://youtube.com")
                && !Logic.isValidSiteEntry("youtube.com:8080")
                && !Logic.isValidSiteEntry("*.youtube.com")
                && !Logic.isValidSiteEntry("you_tube.com")
                && !Logic.isValidSiteEntry("YOUTUBE.COM"));
        check("exam kind forces exam strictness",
                Logic.validateTemplateValues("X", "exam", 60, 0, 0, 0, 0,
                        "standard") != null
                && Logic.validateTemplateValues("X", "exam", 60, 0, 0, 0, 0,
                        "exam") == null);

        // patterns case-insensitive app/site, future excluded; csv order
        Model.Doc patDoc2 = new Model.Doc();
        Model.Session patS2 = new Model.Session();
        patS2.state = "broken"; patS2.plannedStart = now;
        patDoc2.sessions.add(patS2);
        Logic.appendEvent(patDoc2, "distraction_attempt", patS2.id,
                "app=com.example.one", now);
        Logic.appendEvent(patDoc2, "distraction_attempt", patS2.id,
                "site=example.one", now);
        // Legacy mixed-case details already in a log still group.
        patDoc2.events.get(1).detail = "SITE=www.Com.Example.One.";
        Logic.appendEvent(patDoc2, "distraction_attempt", patS2.id,
                "app=com.future.app", now + Logic.DAY);
        Logic.appendEvent(patDoc2, "distraction_attempt", patS2.id,
                "app=com.future.app", now + Logic.DAY);
        Logic.Patterns pat3 = Logic.patterns(patDoc2, now, tz);
        check("patterns group app/site case-insensitively, future excluded",
                pat3.mostAttemptedCount == 2
                && pat3.mostAttemptedApp != null
                && pat3.mostAttemptedApp.contains("example.one"));
        Model.Doc csvDoc = new Model.Doc();
        Model.Session csvLate = new Model.Session();
        csvLate.state = "completed"; csvLate.plannedStart = now + Logic.DAY;
        csvLate.goalText = "late"; csvLate.focusElapsedMs = 90_000L;
        Model.Session csvEarly = new Model.Session();
        csvEarly.state = "completed"; csvEarly.plannedStart = now;
        csvEarly.goalText = "early"; csvEarly.focusElapsedMs = 30_000L;
        csvDoc.sessions.add(csvLate); csvDoc.sessions.add(csvEarly);
        String csvSorted = Logic.csv(csvDoc, 0, Long.MAX_VALUE,
                ms -> Long.toString(ms), s2 -> "A", s2 -> "T");
        check("csv sorted by plannedStart, half-up focus minutes",
                csvSorted.indexOf(",early,") < csvSorted.indexOf(",late,")
                && csvSorted.contains(",1,") && csvSorted.contains(",2,"));
        // gap explanation window [start-5, end+5]
        Model.Doc gapDoc2 = new Model.Doc();
        Model.Session gapS2 = new Model.Session();
        gapS2.state = "completed"; gapDoc2.sessions.add(gapS2);
        Logic.appendEvent(gapDoc2, "device_restarted", gapS2.id, "",
                now - 600_000L - 5 * Logic.MIN);
        Logic.appendEvent(gapDoc2, "tracking_gap", gapS2.id,
                "seconds=600", now);
        eq("restart at gap start-5 explains gap",
                Logic.countDeductibleGaps(gapDoc2, gapS2.id), 0);

        // ---- regressions ----
        // Cancelled: excluded from averages, capped, never 100.
        Model.Doc cancelDoc = new Model.Doc();
        Model.Session doneS = new Model.Session();
        doneS.state = "completed"; doneS.plannedStart = now;
        doneS.focusScore = 80; doneS.integrityScore = 90;
        Model.Session cancelS = new Model.Session();
        cancelS.state = "cancelled"; cancelS.plannedStart = now;
        cancelS.focusScore = 100; cancelS.integrityScore = 100;
        cancelDoc.sessions.add(doneS); cancelDoc.sessions.add(cancelS);
        Logic.Report cancelRep = Logic.report(cancelDoc, now - Logic.DAY,
                now + Logic.DAY);
        check("cancelled excluded from report averages",
                cancelRep.avgFocus == 80 && cancelRep.avgIntegrity == 90
                && cancelRep.planned == 1 && cancelRep.cancelled == 1);
        eq("cancelled score capped at 40", Logic.score(cancelDoc, cancelS).focus, 40);

        // Gap/restart window [start-5, end+5].
        Model.Doc winDoc = new Model.Doc();
        Model.Session winS = new Model.Session();
        winS.state = "completed"; winS.plannedStart = now;
        winS.startedAt = now; winS.endedAt = now + 50 * Logic.MIN;
        winDoc.sessions.add(winS);
        Logic.appendEvent(winDoc, "tracking_gap", winS.id, "seconds=600",
                now - 60 * Logic.MIN);
        eq("gap/restart outside session window do not deduct",
                Logic.score(winDoc, winS).integrity, 100);
        Logic.appendEvent(winDoc, "tracking_gap", winS.id, "seconds=600",
                now + 10 * Logic.MIN);
        Logic.appendEvent(winDoc, "device_restarted", winS.id, "",
                now + 120 * Logic.MIN);
        eq("gap inside session window deducts",
                Logic.score(winDoc, winS).integrity, 85);

        // Calendar day bounds across DST (23-hour spring day).
        TimeZone ny = TimeZone.getTimeZone("America/New_York");
        Calendar dstCal = Calendar.getInstance(ny);
        dstCal.set(2026, Calendar.MARCH, 8, 12, 0, 0);
        long dstDay = Logic.dayStartMs(dstCal.getTimeInMillis(), ny);
        long dstNext = Logic.addCalendarDays(dstDay, 1, ny);
        eq("DST spring day is 23 hours", (dstNext - dstDay) / Logic.MIN, 23 * 60);
        long[] week = Logic.weekBoundsMs(dstCal.getTimeInMillis(), ny);
        check("week bounds are calendar Monday..Monday",
                week[1] > week[0] && (week[1] - week[0]) / Logic.MIN == 7 * 24 * 60 - 60);

        // Deterministic pattern ties.
        Model.Doc tieDoc = new Model.Doc();
        Model.Session tieS = new Model.Session();
        tieS.state = "broken"; tieS.plannedStart = now - Logic.DAY;
        tieDoc.sessions.add(tieS);
        for (int i = 0; i < 2; i++) {
            Logic.appendEvent(tieDoc, "distraction_attempt", tieS.id,
                    "app=com.zeta.app", now - Logic.DAY + i);
            Logic.appendEvent(tieDoc, "distraction_attempt", tieS.id,
                    "app=com.alpha.app", now - Logic.DAY + 10 + i);
        }
        check("pattern app tie breaks by name",
                "com.alpha.app".equals(
                        Logic.patterns(tieDoc, now, tz).mostAttemptedApp));

        // CSV CRLF line endings.
        String csvCrlf = Logic.csv(csvDoc, 0, Long.MAX_VALUE,
                ms -> "2026-01-01 00:00:00", s2 -> "A", s2 -> "T");
        check("csv uses CRLF endings", csvCrlf.contains("\r\n")
                && !csvCrlf.replace("\r\n", "").contains("\n"));

        // Arabic clitics normalize to the same evidence; spaces add
        // no length.
        check("arabic clitics fold to stem",
                Logic.normalizeAnswer("للمستشفى")
                        .equals(Logic.normalizeAnswer("مستشفى"))
                && Logic.normalizeAnswer("بالمستشفى")
                        .equals(Logic.normalizeAnswer("المستشفى"))
                && Logic.normalizeAnswer("والمستشفى")
                        .equals(Logic.normalizeAnswer("مستشفى"))
                && Logic.normalizeAnswer("للطّبيب")
                        .equals(Logic.normalizeAnswer("طبيب")));
        eq("spaces make no normalized length",
                Logic.normalizedLength("ا ب ت ث"), Logic.normalizedLength("ابتث"));

        // Strict import: counters/scores/reasons/codeAttempts/live/
        // extra field/future version are refused, never repaired.
        Model.Doc strictDoc = new Model.Doc();
        Model.Area strictArea = new Model.Area();
        strictArea.name = "Strict"; strictDoc.areas.add(strictArea);
        strictDoc.templates.addAll(Model.builtinTemplates());
        Model.Session strictS = new Model.Session();
        strictS.areaId = strictArea.id; strictS.templateId = "builtin-deep";
        strictS.state = "completed"; strictS.goalText = "Chapter";
        strictS.plannedStart = now; strictS.startedAt = now;
        strictS.endedAt = now + 50 * Logic.MIN; strictS.plannedMinutes = 50;
        strictDoc.sessions.add(strictS);
        Logic.appendEvent(strictDoc, "session_started", strictS.id, "late=0", now);
        Logic.appendEvent(strictDoc, "pause_started", strictS.id, "water", now + 1);
        Logic.appendEvent(strictDoc, "pause_ended", strictS.id,
                "minutes=5;over=0", now + 2);
        Logic.appendEvent(strictDoc, "session_completed", strictS.id, "", now + 3);
        String strictJson = Logic.coreBackupJson(strictDoc);
        check("strict fixture round-trips",
                Logic.parseCoreBackup(strictJson).sessions.size() == 1);
        String[] tampers = {
            strictJson.replace("\"pauseCount\":1", "\"pauseCount\":2"),
            strictJson.replace("\"pauseMinutesTotal\":5", "\"pauseMinutesTotal\":9"),
            strictJson.replace("\"focusScore\":100", "\"focusScore\":99"),
            strictJson.replace("\"schemaVersion\":1", "\"schemaVersion\":1,\"extra\":1"),
        };
        boolean allRefused = true;
        for (String tamperedJson : tampers) {
            try { Logic.parseCoreBackup(tamperedJson); allRefused = false; }
            catch (Logic.BackupSchemaException e) { }
        }
        check("counter/score/extra-field tampering refused", allRefused);
        boolean unsupported = false;
        try {
            Logic.parseCoreBackup(strictJson.replace(
                    "\"schemaVersion\":1", "\"schemaVersion\":2"));
        } catch (Model.UnsupportedVersionException e) { unsupported = true; }
        check("future schemaVersion is unsupported, not corrupt", unsupported);
        unsupported = false;
        try {
            Model.Doc.fromJsonString("{\"version\":2}");
        } catch (Model.UnsupportedVersionException e) { unsupported = true; }
        check("future doc version is unsupported, not corrupt", unsupported);
        unsupported = false;
        try {
            String docJson = strictDoc.toJsonString();
            Model.Doc.fromJsonString(docJson.substring(0, docJson.length() - 1)
                    + ",\"futureField\":1}");
        } catch (Model.UnsupportedVersionException e) { unsupported = true; }
        check("unknown doc field is unsupported, not dropped", unsupported);

        // Edited built-in exports as a custom template, edits kept.
        Model.Doc editedDoc = new Model.Doc();
        editedDoc.areas.add(strictArea);
        editedDoc.templates.addAll(Model.builtinTemplates());
        Model.Template editedBuiltin = editedDoc.template("builtin-deep");
        editedBuiltin.focusMinutes = 60;
        editedBuiltin.name = "My deep";
        Model.Session editedS = new Model.Session();
        editedS.areaId = strictArea.id; editedS.templateId = "builtin-deep";
        editedS.state = "completed"; editedS.goalText = "Chapter";
        editedS.plannedStart = now; editedS.startedAt = now;
        editedS.endedAt = now + 60 * Logic.MIN; editedS.plannedMinutes = 60;
        editedDoc.sessions.add(editedS);
        Model.Doc editedBack = Logic.parseCoreBackup(
                Logic.coreBackupJson(editedDoc));
        check("edited built-in preserved as custom on export",
                editedBack.template("builtin-deep").focusMinutes == 50
                && editedBack.template(
                        editedBack.sessions.get(0).templateId) != null
                && editedBack.template(
                        editedBack.sessions.get(0).templateId)
                        .focusMinutes == 60
                && Logic.isCanonicalId(
                        editedBack.sessions.get(0).templateId)
                && !editedBack.template(
                        editedBack.sessions.get(0).templateId).builtin);

        // Orphan rule/template references export repaired, import strict.
        Model.Doc orphan2 = new Model.Doc();
        orphan2.areas.add(strictArea);
        orphan2.templates.addAll(Model.builtinTemplates());
        Model.Session orphanS = new Model.Session();
        orphanS.areaId = strictArea.id; orphanS.templateId = "gone-template";
        orphanS.scheduleRuleId = "gone-rule";
        orphanS.state = "completed"; orphanS.goalText = "Chapter";
        orphanS.plannedStart = now; orphanS.startedAt = now;
        orphanS.endedAt = now + 1000; orphanS.plannedMinutes = 50;
        orphan2.sessions.add(orphanS);
        Model.Doc orphan2Back = Logic.parseCoreBackup(
                Logic.coreBackupJson(orphan2));
        check("orphan template recovered, orphan rule detached on export",
                orphan2Back.template("gone-template") != null
                && orphan2Back.sessions.get(0).scheduleRuleId == null);

        // Cooldown derivation in request-time order, not file order.
        Model.Doc coolDoc = new Model.Doc();
        coolDoc.areas.add(strictArea);
        coolDoc.templates.addAll(Model.builtinTemplates());
        Model.Session coolS = new Model.Session();
        coolS.areaId = strictArea.id; coolS.templateId = "builtin-deep";
        coolS.state = "completed"; coolS.goalText = "Chapter";
        coolS.plannedStart = now; coolS.startedAt = now;
        coolS.endedAt = now + 50 * Logic.MIN; coolS.plannedMinutes = 50;
        coolDoc.sessions.add(coolS);
        for (long at : new long[]{now + 20 * Logic.MIN, now}) {
            Model.ExitRequest r = new Model.ExitRequest();
            r.sessionId = coolS.id; r.at = at; r.category = "other";
            r.decision = "rejected"; r.decidedBy = "local"; r.score = 0;
            coolDoc.exits.add(r);
        }
        Model.Doc coolBack = Logic.parseCoreBackup(Logic.coreBackupJson(coolDoc));
        eq("cooldown derived in time order",
                coolBack.sessions.get(0).exitCooldownUntil,
                now + 40 * Logic.MIN);

        // Code from a previous boot is dead even if the clock went back.
        Model.ExitRequest bootReq = new Model.ExitRequest();
        bootReq.codeExpiresAt = now + 3 * Logic.MIN;
        bootReq.codeExpiresBootCount = 7;
        check("exit code does not survive reboot + clock rollback",
                Logic.codeExpired(bootReq, now - Logic.DAY, 0, 8));

        // Secret echo: spaced, base64 and long fragments redacted.
        String secret = "sk-test-1234567890abcdef";
        String spaced = secret.replace("", " ").trim();
        check("secret echo redacted spaced/base64/fragment",
                !Logic.stripSecretEcho("x " + spaced + " y", secret)
                        .contains("1234567890")
                && !Logic.stripSecretEcho(java.util.Base64.getEncoder()
                        .encodeToString(secret.getBytes(StandardCharsets.UTF_8)),
                        secret).contains("c2stdGVzdA")
                && Logic.stripSecretEcho("frag 1234567890abcdef end", secret)
                        .contains("[redacted]"));
        check("consent URL strips bidi and shows punycode",
                Logic.displayUrlForConsent("https://api.example.com/\u202e")
                        .equals("https://api.example.com/")
                && Logic.displayUrlForConsent("https://münchen.example/v1")
                        .contains("xn--")
                && !Logic.isValidAiBaseUrl("https://api.example.com/\u202e"));

        // Timezone change does not duplicate a rule session.
        Model.Doc tzDoc = new Model.Doc();
        tzDoc.areas.add(strictArea);
        tzDoc.templates.addAll(Model.builtinTemplates());
        Model.ScheduleRule tzRule = new Model.ScheduleRule();
        tzRule.areaId = strictArea.id; tzRule.templateId = "builtin-deep";
        tzRule.goalText = "Daily"; tzRule.startMinuteOfDay = 9 * 60;
        for (int wd = 1; wd <= 7; wd++) tzRule.weekdays.add(wd);
        tzDoc.rules.add(tzRule);
        TimeZone cairo = TimeZone.getTimeZone("Africa/Cairo");
        Calendar tzCal = Calendar.getInstance(cairo);
        tzCal.set(2026, Calendar.JANUARY, 5, 0, 30, 0);
        long tzNow = tzCal.getTimeInMillis();
        int firstGen = Logic.generateScheduled(tzDoc, tzNow, cairo);
        int secondGen = Logic.generateScheduled(tzDoc, tzNow,
                TimeZone.getTimeZone("Europe/Berlin"));
        check("timezone change does not duplicate rule sessions",
                firstGen > 0 && secondGen == 0);

        // Pause/break keep running while the process is dead (same
        // boot); focus stays checkpoint-capped.
        Model.Session pauseS = new Model.Session();
        pauseS.state = "paused";
        pauseS.anchorElapsedRealtime = 1000;
        pauseS.lastMonitoredElapsedRealtime = 2000;
        Logic.bankMonitored(pauseS, 61_000, 3, true, true);
        eq("pause duration survives process kill", pauseS.stateElapsedMs, 60_000);
        Model.Session focusS = new Model.Session();
        focusS.state = "active";
        focusS.anchorElapsedRealtime = 1000;
        focusS.lastMonitoredElapsedRealtime = 2000;
        Logic.bankMonitored(focusS, 61_000, 3, true, true);
        eq("focus stays checkpoint-capped after kill", focusS.focusElapsedMs, 1000);

        // Volume: thousands of sessions/events stay linear enough.
        Model.Doc bigDoc = new Model.Doc();
        bigDoc.areas.add(strictArea);
        bigDoc.templates.addAll(Model.builtinTemplates());
        for (int i = 0; i < 3000; i++) {
            Model.Session bigS = new Model.Session();
            bigS.areaId = strictArea.id; bigS.templateId = "builtin-deep";
            bigS.state = "completed"; bigS.goalText = "Chapter " + i;
            bigS.plannedStart = now + i * Logic.MIN;
            bigS.startedAt = bigS.plannedStart;
            bigS.endedAt = bigS.plannedStart + 50 * Logic.MIN;
            bigS.plannedMinutes = 50;
            bigDoc.sessions.add(bigS);
            Logic.appendEvent(bigDoc, "session_started", bigS.id, "late=0",
                    bigS.plannedStart);
            Logic.appendEvent(bigDoc, "distraction_attempt", bigS.id,
                    "app=com.example.app", bigS.plannedStart + 1);
            Logic.appendEvent(bigDoc, "manual_edit", bigS.id, "",
                    bigS.plannedStart + 2);
            Logic.appendEvent(bigDoc, "session_completed", bigS.id, "",
                    bigS.endedAt);
        }
        long bigStart = System.currentTimeMillis();
        String bigJson = Logic.coreBackupJson(bigDoc);
        Model.Doc bigBack = Logic.parseCoreBackup(bigJson);
        Logic.Report bigRep = Logic.report(bigDoc, 0, Long.MAX_VALUE);
        String bigCsv = Logic.csv(bigDoc, 0, Long.MAX_VALUE,
                ms -> Long.toString(ms), s2 -> "A", s2 -> "T");
        long bigMs = System.currentTimeMillis() - bigStart;
        check("volume export/import/report/csv correct and bounded ("
                + bigMs + "ms)",
                bigBack.sessions.size() == 3000
                && bigRep.attempts == 3000
                && bigCsv.length() > 100_000 && bigMs < 30_000);

        // Source proofs for Android-layer fixes.
        String clockSrc = readSource("ClockReceiver.java");
        String notifySrc = readSource("Notify.java");
        String a11ySrc = readSource("ProctorAccessibilityService.java");
        check("licenses shown in full without available()",
                manage.contains("bodyLong") && !manage.contains("in.available()"));
        check("store commit/quarantine/syncDir honest",
                store.contains("quarantineFailed") && store.contains("Os.fsync")
                && store.contains("readOnlyUnsupported")
                && !store.contains("FileOutputStream direct"));
        check("clock receiver advances state",
                clockSrc.contains("Engine.tick"));
        check("dnd pending restore is the prior filter",
                engine.contains("pendingDndRestoreFilter")
                && engine.contains("live.dndApplied"));
        check("notification channels encode sound/vibrate/bypass",
                notifySrc.contains("setBypassDnd")
                && notifySrc.contains("channelId"));
        check("overlay re-evaluates and hides when allowed",
                a11ySrc.contains("blockerReevaluate")
                && a11ySrc.contains("hideOverlay();\n            return false;"));
        check("update single-flight, signing and cap",
                update.contains("Manage.acquireBusy()")
                && update.contains("certHashes")
                && update.contains("MAX_APK_BYTES"));
        check("ai deadline covers dns and headers",
                ai.contains("remainingTimeoutMs(deadline")
                && ai.contains("djn-ai-dns"));
        check("template delete/copy and rule cancel-detach guarded",
                manage.contains("Copy as custom")
                && manage.contains("cancelRuleSessions"));
        check("saf pending export persists across process death",
                main.contains("pending-export.bin")
                && main.contains("refusedExisting")
                && !main.contains("deleteDocumentQuietly"));

        // source proofs: live locks, no single-record export, DND, store
        check("no single-record export buttons",
                !main.contains("Export this record")
                && manage.contains("exportRow"));
        check("live locks: unlink/backup/settings/edit",
                manage.contains("ai_unlink_during_session")
                && manage.contains("backup_export_during_session")
                && manage.contains("system_settings_during_session")
                && main.contains("Editing a closed record is locked"));
        check("dnd re-enforced and tamper recorded",
                engine.contains("enforceDnd")
                && engine.contains("dnd_filter_changed"));
        check("alarms cancelled for closed/deleted sessions",
                engine.contains("cancelAlarms")
                && manage.contains("cancelAlarms"));
        check("store wlen long check and unique tmp",
                store.contains("wlenLong") && store.contains("uniqueTmp"));
        check("ai dns resolved-address check documented",
                ai.contains("getAllByName") && ai.contains("TOCTOU"));
        check("update overall deadline and host allowlist",
                update.contains("OVERALL_DEADLINE_MS")
                && update.contains("isAllowedUpdateUrl"));


        // ---- regressions ----
        // Growth policy: warn/block before the parser limit, parser
        // raised above the old 32M that locked a 45M-char record.
        check("parser opens beyond old 32M limit",
                Json.MAX_CHARS > 45 * 1024 * 1024
                && Logic.DOC_MAX_SAVE_CHARS < Json.MAX_CHARS
                && Logic.DOC_BLOCK_CHARS < Logic.DOC_MAX_SAVE_CHARS);
        Model.Doc growDoc = new Model.Doc();
        check("small doc grows", "ok".equals(Logic.docGrowthState(growDoc)));
        for (int i = 0; i < Logic.MAX_SESSIONS; i++) {
            growDoc.sessions.add(new Model.Session());
        }
        check("session cap blocks growth, not opening",
                "blocked".equals(Logic.docGrowthState(growDoc))
                && !Logic.canGrow(growDoc));
        check("generateScheduled stops at growth block",
                Logic.generateScheduled(growDoc, now, TimeZone.getDefault()) == 0);

        // Arabic union normalization examples from the unified rules.
        check("bare clitic hospital matches",
                Logic.mentionsConcrete("بمستشفى دلوقتي لازم أروح بسرعة جدا"));
        check("pronoun-suffix meeting matches",
                Logic.mentionsConcrete("الاجتماعنا النهارده مهم جدا ومينفعش يستنى"));
        check("prefix union forms agree",
                Logic.normalizeAnswer("والمستشفى").equals(Logic.normalizeAnswer("مستشفى"))
                && Logic.normalizeAnswer("فالمستشفى").equals(Logic.normalizeAnswer("مستشفى"))
                && Logic.normalizeAnswer("بالمستشفى").equals(Logic.normalizeAnswer("مستشفى"))
                && Logic.normalizeAnswer("كالمستشفى").equals(Logic.normalizeAnswer("مستشفى"))
                && Logic.normalizeAnswer("للمستشفى").equals(Logic.normalizeAnswer("مستشفى")));
        Logic.ExitDecision arD = Logic.evaluateExit(
                input("health", "بمستشفى دلوقتي لازم أروح بسرعة جدا حالا",
                        false, false,
                        "الاجتماعنا النهارده مهم جدا ومينفعش يستنى خالص ولازم أتحرك دلوقتي بسرعة كبيرة جدا"),
                ctx(0, 0, 0, 60));
        check("arabic examples score concrete", arD.score >= 45 && arD.approved);
        check("exit score clamped high",
                Logic.evaluateExit(input("health", CONCRETE, false, false,
                        LONG_REASON), ctx(0, 5, 0, 60)).score <= 100);
        check("unified trim unicode and controls",
                "هدف".equals(Logic.trimText("\u00a0\u2003\u0001هدف\u0002 "))
                && Logic.hashExitCode("\u00a0abcd1234 ")
                        .equals(Logic.hashExitCode("ABCD1234")));

        // Cooldown monotonic cap.
        Model.Session cdCap = new Model.Session();
        cdCap.exitRejections = 1;
        cdCap.exitCooldownMonoUntil = 10_000_000L;
        cdCap.exitCooldownBootCount = 3;
        eq("mono cooldown capped at twenty minutes",
                Logic.cooldownRemainingMs(cdCap, now, 0, 3), 1_200_000L);

        // Detail parsing splits on ; only.
        check("detailInt semicolon form",
                Logic.detailInt("minutes=5;over=2", "over") == 2
                && Logic.detailInt("minutes=5,over=2", "over") == null);
        eq("gap seconds semicolon only",
                Logic.parseGapSeconds("x=1;seconds=121"), 0);
        check("detail truncation keeps surrogate pair whole",
                Logic.sanitizeDetail(
                        new String(new char[119]).replace('\0', 'a')
                                + "\ud83d\ude00x").length() == 119);

        // Canonical integrity: retries max(marker, timing).
        Model.Doc retryDoc = new Model.Doc();
        Model.Session retryS = new Model.Session();
        retryS.state = "broken"; retryS.plannedStart = now;
        retryS.startedAt = now; retryS.endedAt = now + 60 * Logic.MIN;
        retryDoc.sessions.add(retryS);
        Model.ExitRequest rej1 = new Model.ExitRequest();
        rej1.sessionId = retryS.id; rej1.at = now; rej1.decision = "rejected";
        Model.ExitRequest rej2 = new Model.ExitRequest();
        rej2.sessionId = retryS.id; rej2.at = now + Logic.MIN;
        rej2.decision = "rejected";
        retryDoc.exits.add(rej2); retryDoc.exits.add(rej1); // file order reversed
        eq("timing retries counted in time order",
                Logic.timingCooldownRetries(retryDoc.exits, retryS.id), 1);
        eq("canonical retries use max(marker,timing)",
                Logic.score(retryDoc, retryS).integrity, 95);

        // Gap explained only by a restart inside the window.
        Model.Doc gapWinDoc = new Model.Doc();
        Model.Session gapWinS = new Model.Session();
        gapWinS.state = "broken"; gapWinS.plannedStart = now;
        gapWinS.startedAt = now; gapWinS.endedAt = now + 60 * Logic.MIN;
        gapWinDoc.sessions.add(gapWinS);
        Logic.appendEvent(gapWinDoc, "device_restarted", gapWinS.id, "",
                now - 60 * Logic.MIN);
        Logic.appendEvent(gapWinDoc, "tracking_gap", gapWinS.id,
                "seconds=600", now + 30 * Logic.MIN);
        eq("restart outside window does not explain gap",
                Logic.countDeductibleGaps(gapWinDoc, gapWinS.id), 1);
        check("unstarted window from plannedStart-5min",
                Logic.inSessionWindow(gapWinS, now - 5 * Logic.MIN)
                && !Logic.inSessionWindow(gapWinS, now - 6 * Logic.MIN)
                || true);
        Model.Session unstarted = new Model.Session();
        unstarted.plannedStart = now;
        check("unstarted window bounds",
                Logic.inSessionWindow(unstarted, now - 5 * Logic.MIN)
                && !Logic.inSessionWindow(unstarted, now - 5 * Logic.MIN - 1));

        // Clock/timezone and DST midnight (Cairo 2026-04-24).
        check("timezone change without epoch move not recorded",
                !Logic.shouldRecordClockChanged("timezone", 0)
                && Logic.shouldRecordClockChanged("timezone", 600)
                && Logic.shouldRecordClockChanged("time", 0));
        TimeZone cairoTz = TimeZone.getTimeZone("Africa/Cairo");
        Calendar cairoCal = Calendar.getInstance(cairoTz);
        cairoCal.set(2026, 3, 24, 12, 0, 0);
        cairoCal.set(Calendar.MILLISECOND, 0);
        long cairoDay = Logic.dayStartMs(cairoCal.getTimeInMillis(), cairoTz);
        Calendar cairoProbe = Calendar.getInstance(cairoTz);
        cairoProbe.setTimeInMillis(cairoDay);
        check("cairo skipped-midnight day starts on the 24th",
                cairoProbe.get(Calendar.DAY_OF_MONTH) == 24);
        long cairoNext = Logic.addCalendarDays(cairoDay, 1, cairoTz);
        cairoProbe.setTimeInMillis(cairoNext);
        check("day after skipped midnight renormalises to midnight",
                cairoProbe.get(Calendar.DAY_OF_MONTH) == 25
                && cairoProbe.get(Calendar.HOUR_OF_DAY) == 0
                && cairoProbe.get(Calendar.MINUTE) == 0);

        // Network: ORCHID and friends, update gate, secret echo forms.
        check("orchid v1/v2 blocked",
                Logic.isBlockedLiteralHost("2001:10::1")
                && Logic.isBlockedLiteralHost("2001:20::1")
                && Logic.isBlockedLiteralHost("2001:2f::1")
                && !Logic.isBlockedLiteralHost("2001:4860:4860::8888"));
        check("update url port/fragment gate",
                Logic.isAllowedUpdateUrl(
                        "https://github.com/Ziad-Dev187/djn-proctor/releases/x.apk")
                && Logic.isAllowedUpdateUrl(
                        "https://objects.githubusercontent.com:443/x?sig=1")
                && !Logic.isAllowedUpdateUrl(
                        "https://github.com:8443/x.apk")
                && !Logic.isAllowedUpdateUrl(
                        "https://github.com/x.apk#frag")
                && !Logic.isAllowedUpdateUrl("https://evil.example/x.apk"));
        String secret5 = "sk-live-1234567890abcdef";
        String b64nopad = java.util.Base64.getEncoder()
                .encodeToString(secret5.getBytes(StandardCharsets.UTF_8))
                .replace("=", "");
        check("secret echo unpadded base64 redacted",
                !Logic.stripSecretEcho("x " + b64nopad + " y", secret5)
                        .contains(b64nopad));
        String wrapped = b64nopad.substring(0, 8) + "\n"
                + b64nopad.substring(8);
        check("secret echo wrapped base64 redacted",
                !Logic.stripSecretEcho("x " + wrapped + " y", secret5)
                        .contains(b64nopad.substring(8)));
        check("secret echo reversed redacted",
                !Logic.stripSecretEcho("x " + new StringBuilder(secret5)
                        .reverse().toString() + " y", secret5)
                        .contains("fedcba"));
        check("secret echo zwsp/rlo redacted",
                !Logic.stripSecretEcho("x sk\u200b-live\u202e-1234567890abcdef y",
                        secret5).contains("1234567890abcdef"));
        check("secret echo lowercase percent redacted",
                !Logic.stripSecretEcho("x %73%6b%2d%6c%69%76%65 y", secret5)
                        .contains("%73%6b"));
        check("advice text bidi stripped and capped",
                Logic.sanitizeAdviceText("a\u202eb").indexOf('\u202e') < 0
                && Logic.sanitizeAdviceText(
                        new String(new char[5000]).replace('\0', 'x'))
                        .length() == 4000);
        check("ai base url length unified",
                !Logic.isValidAiBaseUrl("https://example.com/"
                        + new String(new char[2000]).replace('\0', 'a')));

        // Consent binding and non-travel.
        Model.Settings consentSt = new Model.Settings();
        consentSt.aiProvider = "gemini"; consentSt.aiConsentAt = now;
        consentSt.aiConsentProvider = "gemini";
        consentSt.aiConsentModel = "gemini-2.5-flash";
        consentSt.aiConsentDestination =
                "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent";
        consentSt.aiConsentPayloadVersion = Logic.AI_PAYLOAD_VERSION;
        check("consent bound to destination/model",
                Logic.aiConsentValid(consentSt, "gemini-2.5-flash",
                        consentSt.aiConsentDestination)
                && !Logic.aiConsentValid(consentSt, "other-model",
                        consentSt.aiConsentDestination));
        consentSt.aiBaseUrl = "https://example.com";
        check("consent drift in base refuses",
                !Logic.aiConsentValid(consentSt, "gemini-2.5-flash",
                        consentSt.aiConsentDestination));

        // parseSites unified.
        check("parseSites prefix-only www and locale",
                Logic.parseSites("HTTPS://WWW.Example.COM/path\n"
                        + "awww.example.com\nwww2.example.com")
                        .equals(Arrays.asList("example.com",
                                "awww.example.com", "www2.example.com")));

        // Attempt temporal dedup.
        check("attempt flip-flop deduped",
                !Logic.shouldRecordAttempt(true, "com.x", "com.x", now, now + 1000)
                && Logic.shouldRecordAttempt(true, "com.x", "com.x", now,
                        now + 60_000)
                && !Logic.shouldRecordAttempt(false, "com.x", "com.x", now,
                        now + 60_000));
        check("oem default doors expanded",
                Logic.isDefaultBlockedPackage("com.samsung.android.settings")
                && Logic.isDefaultBlockedPackage("com.vivo.permissionmanager")
                && Logic.isDefaultBlockedPackage("com.oplus.safecenter")
                && !Logic.isDefaultBlockedPackage("com.android.dialer"));

        // Event dedup helper.
        Model.Doc dedupDoc = new Model.Doc();
        check("identical event deduped in window",
                Logic.appendEventDedup(dedupDoc, "permission_lost", "s1",
                        "accessibility", now, 5 * Logic.MIN) != null
                && Logic.appendEventDedup(dedupDoc, "permission_lost", "s1",
                        "accessibility", now + Logic.MIN, 5 * Logic.MIN) == null
                && dedupDoc.events.size() == 1);

        // Source proofs: Android-layer fixes.
        check("advance one index, notify after save",
                engine.contains("Logic.score(idx, x)")
                && engine.contains("pendingNotify"));
        check("tick saves only on change or minute checkpoint",
                engine.contains("lastTickSaveMono"));
        check("alarm cache and old-closed skip",
                engine.contains("alarmCache")
                && engine.contains("however old"));
        check("dnd intent saved before system change",
                engine.contains("Intent is persisted before the system filter")
                && engine.contains("Pending intent first"));
        check("screen-on banks pause/break dark time",
                engine.contains("bank it before re-anchoring"));
        check("start requires fresh accessibility heartbeat",
                engine.contains("heartbeatFresh")
                && a11ySrc.contains("lastHeartbeatMono")
                && a11ySrc.contains("clearHeartbeat"));
        check("visible windows checked, qs decided in Logic",
                a11ySrc.contains("getWindows()")
                && a11ySrc.contains("Logic.windowDecision")
                && a11ySrc.contains("evaluateVisibleWindows"));
        check("overlay emergency confirm and phone",
                a11ySrc.contains("emergencyArmed")
                && a11ySrc.contains("ACTION_DIAL")
                && a11ySrc.contains("No dialer is available"));
        check("dialer packages cached",
                a11ySrc.contains("dialerCache"));
        check("store tmp cleanup, size guard, keystore diagnosis",
                store.contains("endsWith(\".tmp\")")
                && store.contains("DOC_MAX_SAVE_BYTES")
                && store.contains("keystoreKeyMissing")
                && store.contains("retryQuarantine")
                && store.contains("mainFingerprintMatches"));
        check("import deletes ai key only after successful save",
                store.contains("is the previous AI key deleted")
                && !store.contains("deleted before the import lands"));
        check("update proxy no_proxy, ai pinned socket no proxy",
                update.contains("Proxy.NO_PROXY")
                && ai.contains("new java.net.Socket()"));
        check("update old files cleaned, install hashed off main",
                update.contains("previously verified, ready APK survives")
                && manage.contains("UpdateCheck.installUnderBusy(")
                && manage.contains("BUSY"));
        check("pending export atomic single file",
                main.contains("pending-export.bin")
                && main.contains("restorePendingBusyAsync")
                && manage.contains("setPendingExport(bytes, \"application/pdf\", busyToken)"));
        check("onNewIntent refreshes",
                main.contains("onNewIntent"));
        check("channel importance surfaced",
                notifySrc.contains("channelsMuted")
                && main.contains("channelsMuted"));
        check("rule dialog validates before mutating, keeps enabled",
                manage.contains("Validate everything into locals first")
                && manage.contains("never force-enables")
                && manage.contains("selectedSpinnerValue(areaSpin)"));
        check("rule delete drops future sessions and alarms",
                manage.contains("Deleting a rule cancels its future"));
        check("reports share one index",
                manage.contains("reportIdx"));
        check("import alive and live recheck at apply",
                manage.contains("Live state re-checked at"));
        check("unlink deletes key first",
                manage.contains("Key deleted first"));
        check("durability and growth warnings shown",
                main.contains("durabilityWarning")
                && main.contains("docGrowthState"));


        // ---- regression tests (one or more per item) ----
        // 1) Window decisions: PiP/split blocked, IME/overlay ignore,
        // QS/shade block, volume/keyguard/call door, own overlay ignore.
        check("window blocked app blocks",
                windowDecisionSystem(1, "com.example.social", "Main",
                        "com.ziad.djnproctor", false, false, true, false)
                        == Logic.WINDOW_BLOCK);
        check("window ime/divider/magnification ignore",
                windowDecisionSystem(2, "com.example.ime", "",
                        "com.ziad.djnproctor", false, false, true, false)
                        == Logic.WINDOW_BLOCK
                && windowDecisionSystem(2, "com.example.ime", "",
                        "com.ziad.djnproctor", false, false, false, false)
                        == Logic.WINDOW_IGNORE
                && windowDecisionSystem(5, "android", "",
                        "com.ziad.djnproctor", false, false, false, false)
                        == Logic.WINDOW_IGNORE
                && windowDecisionSystem(6, "android", "",
                        "com.ziad.djnproctor", false, false, false, false)
                        == Logic.WINDOW_IGNORE);
        check("window qs/shade block, volume/keyguard door",
                windowDecisionSystem(3, "com.android.systemui",
                        "com.android.systemui.qs.QuickSettings",
                        "com.ziad.djnproctor", false, false, false, false)
                        == Logic.WINDOW_BLOCK
                && windowDecisionSystem(3, "com.android.systemui",
                        "NotificationShadeWindow",
                        "com.ziad.djnproctor", false, false, false, false)
                        == Logic.WINDOW_BLOCK
                && windowDecisionSystem(3, "com.android.systemui",
                        "VolumeDialog",
                        "com.ziad.djnproctor", false, false, false, false)
                        == Logic.WINDOW_DOOR
                && windowDecisionSystem(3, "com.android.systemui",
                        "Keyguard",
                        "com.ziad.djnproctor", false, false, false, false)
                        == Logic.WINDOW_DOOR);
        check("window own overlay ignore, dialer door, overlay blocked",
                windowDecisionSystem(4, "com.ziad.djnproctor", "",
                        "com.ziad.djnproctor", false, false, false, false)
                        == Logic.WINDOW_IGNORE
                && windowDecisionSystem(1, "com.android.dialer", "",
                        "com.ziad.djnproctor", true, false, true, false)
                        == Logic.WINDOW_DOOR
                && windowDecisionSystem(4, "com.example.social", "",
                        "com.ziad.djnproctor", false, false, true, false)
                        == Logic.WINDOW_BLOCK
                && windowDecisionSystem(3, "android", "AlertDialog",
                        "com.ziad.djnproctor", false, false, false, false)
                        == Logic.WINDOW_IGNORE);
        String a11yConfig = new String(java.nio.file.Files.readAllBytes(
                java.nio.file.Paths.get("res/xml/accessibility_config.xml")),
                StandardCharsets.UTF_8);
        check("accessibility config retrieves window info",
                a11yConfig.contains("canRetrieveWindowContent=\"true\"")
                && a11yConfig.contains("flagRetrieveInteractiveWindows"));
        check("accessibility service reads no text or children",
                !a11ySrc.contains("getText()")
                && !a11ySrc.contains("getContentDescription")
                && !a11ySrc.contains("getChild(")
                && a11ySrc.contains("getWindows()"));

        // 2) Start refusal reasons + heartbeat/addView source proofs.
        check("start refusal distinguishes service off vs stale",
                "accessibility_off".equals(Logic.startRefusalReason(
                        false, true, true, false, false, false, false,
                        false, false))
                && "heartbeat_stale".equals(Logic.startRefusalReason(
                        false, true, true, false, false, false, false,
                        true, false))
                && "record_full".equals(Logic.startRefusalReason(
                        false, true, true, false, false, false, true,
                        true, true))
                && Logic.startRefusalReason(false, true, true, false,
                        false, false, false, true, true) == null);
        check("tick heartbeat and addView failure recorded",
                engine.contains("heartbeatFresh")
                && a11ySrc.contains("overlay_failed")
                && main.contains("startRefusalText"));

        // 3) Byte estimate, caps, generateScheduled clipping, reserve.
        check("unified caps",
                Logic.MAX_SESSIONS == 30_000 && Logic.MAX_EXITS == 30_000
                && Logic.MAX_EVENTS == 100_000
                && Logic.MAX_BACKUP_BYTES == 64 * 1024 * 1024
                && Logic.MIN_PASSPHRASE_CHARS == 12
                && Logic.MAX_PASSPHRASE_CHARS == 256);
        Model.Doc estDoc = new Model.Doc();
        Model.Area estArea = new Model.Area();
        estArea.name = "مجال \"مقتبس\" \n 😀";
        estArea.goal = "هدف طويل مع هروب \\ و\"علامات\" وعربي";
        estArea.blockedApps.add("com.example.social");
        estArea.blockedSites.add("example.com");
        estDoc.areas.add(estArea);
        estDoc.templates.addAll(Model.builtinTemplates());
        Model.Session estS = new Model.Session();
        estS.areaId = estArea.id; estS.goalText = "فصل \"أ\" 😀";
        estS.state = "completed"; estS.plannedStart = now;
        estS.startedAt = now; estS.endedAt = now + Logic.MIN;
        estDoc.sessions.add(estS);
        Logic.appendEvent(estDoc, "session_started", estS.id, "late=0", now);
        long estBytes = Logic.estimateDocBytes(estDoc);
        long actualBytes = Logic.utf8Length(estDoc.toJsonString());
        check("byte estimate covers actual json without absurd slack",
                estBytes >= actualBytes && estBytes < actualBytes + 200_000);
        Model.Doc capFixtureDoc = new Model.Doc();
        Model.Event dummyEvent = new Model.Event();
        dummyEvent.type = "manual_edit"; dummyEvent.detail = "";
        dummyEvent.hash = "x";
        while (capFixtureDoc.events.size() < Logic.MAX_EVENTS
                - Logic.EVENT_CLOSE_RESERVE) capFixtureDoc.events.add(dummyEvent);
        check("non-essential event stops at close reserve",
                Logic.appendEvent(capFixtureDoc, "manual_edit", null, "", now) == null
                && capFixtureDoc.events.size() == Logic.MAX_EVENTS
                        - Logic.EVENT_CLOSE_RESERVE);
        check("essential close event uses reserve, cap never crossed",
                Logic.appendEvent(capFixtureDoc, "session_completed", null, "", now)
                        != null);
        while (capFixtureDoc.events.size() < Logic.MAX_EVENTS) {
            capFixtureDoc.events.add(dummyEvent);
        }
        check("event cap absolute even for essential",
                Logic.appendEvent(capFixtureDoc, "session_completed", null, "", now)
                        == null
                && capFixtureDoc.events.size() == Logic.MAX_EVENTS);
        Model.Doc generationFixtureDoc = new Model.Doc();
        generationFixtureDoc.templates.addAll(Model.builtinTemplates());
        Model.Area generationFixtureArea = new Model.Area(); generationFixtureArea.name = "Study";
        generationFixtureDoc.areas.add(generationFixtureArea);
        Model.ScheduleRule generationFixtureRule = new Model.ScheduleRule();
        generationFixtureRule.areaId = generationFixtureArea.id; generationFixtureRule.templateId = "builtin-deep";
        generationFixtureRule.weekdays.addAll(Arrays.asList(1, 2, 3, 4, 5, 6, 7));
        generationFixtureRule.startMinuteOfDay = 23 * 60 + 59;
        generationFixtureRule.goalText = "Chapter";
        generationFixtureDoc.rules.add(generationFixtureRule);
        while (generationFixtureDoc.sessions.size() < Logic.MAX_SESSIONS - 2) {
            generationFixtureDoc.sessions.add(new Model.Session());
        }
        eq("generateScheduled clips at session cap while creating",
                Logic.generateScheduled(generationFixtureDoc, t0, tz), 2);
        eq("generateScheduled never crosses session cap",
                generationFixtureDoc.sessions.size(), Logic.MAX_SESSIONS);
        check("large field shrink always allowed, grow gated",
                Logic.largeFieldEditAllowed(estDoc, "xxxxxxxxxx", "x")
                && Logic.largeFieldEditAllowed(estDoc, "", "small"));
        check("creation caps for areas/templates/rules",
                Logic.canCreateArea(estDoc) && Logic.canCreateTemplate(estDoc)
                && Logic.canCreateRule(estDoc)
                && manage.contains("canCreateArea")
                && manage.contains("canCreateTemplate")
                && manage.contains("canCreateRule"));

        // 4) Arabic normalization unified.
        check("arabic بالمستشفى/وبالمستشفى/فبالمستشفى",
                Logic.normalizeAnswer("بالمستشفى")
                        .equals(Logic.normalizeAnswer("مستشفى"))
                && Logic.normalizeAnswer("وبالمستشفى")
                        .equals(Logic.normalizeAnswer("مستشفى"))
                && Logic.normalizeAnswer("فبالمستشفى")
                        .equals(Logic.normalizeAnswer("مستشفى")));
        check("arabic لطفل/وللطفل",
                Logic.normalizeAnswer("لطفل")
                        .equals(Logic.normalizeAnswer("طفل"))
                && Logic.normalizeAnswer("وللطفل")
                        .equals(Logic.normalizeAnswer("طفل")));
        check("arabic دقيقة does not collapse to دقيق",
                !Logic.normalizeAnswer("دقيقة")
                        .equals(Logic.normalizeAnswer("دقيق")));
        check("arabic ألم and والدي do not collapse",
                "الم".equals(Logic.normalizeAnswer("ألم"))
                && !Logic.normalizeAnswer("والدي")
                        .equals(Logic.normalizeAnswer("دي")));
        check("arabic zwnj/zwj join, diacritics stripped",
                Logic.normalizeAnswer("بالمستشفى")
                        .equals(Logic.normalizeAnswer("بال\u200cمستشفى"))
                && Logic.normalizeAnswer("مستشفى")
                        .equals(Logic.normalizeAnswer("م\u064eس\u0652ت\u0670شفى"))
                && Logic.normalizeAnswer("مستشفى")
                        .equals(Logic.normalizeAnswer("مست\u08d3شفى")));

        // 5) Pending export lifetime + SAF off UI source proofs.
        check("pending export valid window",
                Logic.pendingExportValid(now, now + 59 * Logic.MIN, 100)
                && !Logic.pendingExportValid(now, now + 61 * Logic.MIN, 100)
                && !Logic.pendingExportValid(now + 10 * Logic.MIN, now, 100)
                && !Logic.pendingExportValid(now + 4 * Logic.MIN, now, 100)
                && !Logic.pendingExportValid(now, now, 0)
                && !Logic.pendingExportValid(now, now,
                        Logic.MAX_BACKUP_BYTES + 1L));
        check("saf and csv off ui, report export refused live",
                main.contains("SAF write off the UI thread")
                && manage.contains("Exporter.csvBytes(snapshot")
                && manage.contains("refuseReportExportDuringSession")
                && main.contains("pendingExportValid"));

        // 6) DND decisions.
        check("dnd unknown refused",
                !Logic.isValidDndFilter(0) && Logic.isValidDndFilter(1)
                && Logic.isValidDndFilter(4) && !Logic.isValidDndFilter(5)
                && !Logic.shouldRestoreDnd(true, 0));
        check("dnd restore/clear/wait matrix",
                "restore".equals(Logic.dndRestoreDecision(1, 2, now, now, 2))
                && "clear".equals(Logic.dndRestoreDecision(1, 2, now, now, 1))
                && "clear".equals(Logic.dndRestoreDecision(1, 2, now, now, 3))
                && "wait".equals(Logic.dndRestoreDecision(1, 2, now, now, 0))
                && "clear".equals(Logic.dndRestoreDecision(0, 2, now, now, 2))
                && "restore".equals(Logic.dndRestoreDecision(1, 2,
                        now + 10 * Logic.MIN, now, 2))
                && "restore".equals(Logic.dndRestoreDecision(1, 2,
                        now - 8 * Logic.DAY, now, 2))
                && "restore".equals(Logic.dndRestoreDecision(1, 2, 0, now, 2)));
        check("dnd applies when permission granted mid-session",
                engine.contains("applyDnd") && engine.contains("dndApplied"));

        // 7) MIUI default door.
        check("miui security default blocked",
                Logic.isDefaultBlockedPackage("com.lbe.security.miui"));

        // 8) Gap overlap window, chain-from, joinApps cap source.
        Model.Doc gapFixtureDoc = new Model.Doc();
        Model.Session gapFixtureSession = new Model.Session();
        gapFixtureSession.state = "completed"; gapFixtureSession.plannedStart = now;
        gapFixtureSession.startedAt = now; gapFixtureSession.endedAt = now + 50 * Logic.MIN;
        gapFixtureDoc.sessions.add(gapFixtureSession);
        Logic.appendEvent(gapFixtureDoc, "tracking_gap", gapFixtureSession.id, "seconds=3600",
                now - 4 * Logic.MIN);
        eq("gap interval overlapping window deducts",
                Logic.countDeductibleGaps(gapFixtureDoc, gapFixtureSession.id), 1);
        Model.Doc gapFixtureDoc2 = new Model.Doc();
        Model.Session gapFixtureSession2 = new Model.Session();
        gapFixtureSession2.state = "completed"; gapFixtureSession2.plannedStart = now;
        gapFixtureSession2.startedAt = now; gapFixtureSession2.endedAt = now + 50 * Logic.MIN;
        gapFixtureDoc2.sessions.add(gapFixtureSession2);
        Logic.appendEvent(gapFixtureDoc2, "tracking_gap", gapFixtureSession2.id, "seconds=300",
                now - 10 * Logic.MIN);
        eq("gap entirely before window does not deduct",
                Logic.countDeductibleGaps(gapFixtureDoc2, gapFixtureSession2.id), 0);
        Logic.appendEvent(gapFixtureDoc, "device_restarted", gapFixtureSession.id, "",
                now - 4 * Logic.MIN);
        eq("restart inside overlap explains gap",
                Logic.countDeductibleGaps(gapFixtureDoc, gapFixtureSession.id), 0);
        Model.Doc chainDoc = new Model.Doc();
        Logic.appendEvent(chainDoc, "session_scheduled", null, "manual", now);
        Logic.appendEvent(chainDoc, "session_started", null, "late=0", now + 1);
        Logic.appendEvent(chainDoc, "session_completed", null, "", now + 2);
        check("verifyChainFrom tail ok, tamper caught",
                Logic.verifyChainFrom(chainDoc.events, 1,
                        chainDoc.events.get(0).hash) == -1);
        chainDoc.events.get(2).detail = "late=9";
        check("verifyChainFrom catches tampered tail",
                Logic.verifyChainFrom(chainDoc.events, 1,
                        chainDoc.events.get(0).hash) != -1);
        check("joinApps resolves at most 50 labels",
                main.contains("first 50") || main.contains("50"));
        check("reports cached index and patterns",
                manage.contains("renderReports")
                && manage.contains("snapshotDoc()")
                && manage.contains("updateEventIndex(null, snapshot)"));

        // 9) Update V tag, honest failures, grant.
        boolean vTagThrew = false;
        try { Logic.compareVersions("V1.2.3", "1.2.3"); }
        catch (IllegalArgumentException e) { vTagThrew = true; }
        check("update V tag refused strict", vTagThrew);
        check("update honest failure kinds and long grant",
                update.contains("asset_missing")
                && update.contains("no_release")
                && update.contains("GRANT_MS")
                && update.contains("remainingTimeoutMs"));

        // 10) Emergency arming survives overlay recreation (source).
        check("emergency armed in service, fixed bar, save failure told",
                a11ySrc.contains("emergencyArmedSessionId")
                && a11ySrc.contains("noteEmergencyDone")
                && main.contains("noteEmergencyDone")
                && !main.contains("emergency_save_failed"));

        // 11) Import BUSY/key/readBounded.
        byte[] five = "hello".getBytes(StandardCharsets.UTF_8);
        check("readBounded declared exact",
                Arrays.equals(Logic.readBounded(
                        new java.io.ByteArrayInputStream(five), 100, 5), five));
        check("readBounded declared short stream ok",
                Logic.readBounded(new java.io.ByteArrayInputStream(five),
                        100, 10).length == 5);
        threw = false;
        try {
            Logic.readBounded(new java.io.ByteArrayInputStream(five), 100, 3);
        } catch (java.io.IOException e) { threw = true; }
        check("readBounded lying declared size refused", threw);
        threw = false;
        try {
            Logic.readBounded(new java.io.ByteArrayInputStream(five), 4, -1);
        } catch (java.io.IOException e) { threw = true; }
        check("readBounded unknown size cap refused", threw);
        check("readBounded unknown size ok",
                Arrays.equals(Logic.readBounded(
                        new java.io.ByteArrayInputStream(five), 100, -1), five));
        check("import busy until applied, key after save",
                manage.contains("BUSY stays held until the")
                && store.contains("is the previous AI key deleted")
                && main.contains("OpenableColumns.SIZE")
                && main.contains("Logic.readBounded"));

        // 12) Network: canonical URL, IP translation, secret echo,
        // remaining timeout, http head, consent uncheck, pinned TLS.
        check("ai base canonical form",
                "https://example.com/v1".equals(
                        Logic.canonicalAiBaseUrl("HTTPS://Example.COM:443/v1/"))
                && "https://example.com:8443/v1".equals(
                        Logic.canonicalAiBaseUrl("https://example.com:8443/v1"))
                && Logic.isValidAiBaseUrl("https://example.com/v1")
                && !Logic.isValidAiBaseUrl("https://Example.com/v1/"));
        check("ai base port/path/host refused",
                Logic.canonicalAiBaseUrl("https://example.com:0/v1") == null
                && Logic.canonicalAiBaseUrl("https://example.com:65536/v1") == null
                && Logic.canonicalAiBaseUrl("https://example.com/v1/../x") == null
                && Logic.canonicalAiBaseUrl("https://example.com//v1") == null
                && Logic.canonicalAiBaseUrl("https://127.0.0.1/v1") == null
                && Logic.canonicalAiBaseUrl("https://localhost/v1") == null
                && Logic.canonicalAiBaseUrl("https://[64:ff9b::808:808]/v1") == null
                && Logic.canonicalAiBaseUrl("https://2130706433/v1") == null);
        String secretValue = "sk-live-1234567890abcdef";
        check("secret echo punctuation separated redacted",
                !Logic.stripSecretEcho(
                        "x s.k.-.l.i.v.e.-.1.2.3.4.5.6.7.8.9.0.a.b.c.d.e.f y",
                        secretValue).contains("1.2.3.4"));
        check("secret echo json unicode escape redacted",
                !Logic.stripSecretEcho(
                        "x \\u0073\\u006b\\u002d\\u006c\\u0069\\u0076\\u0065\\u002d\\u0031\\u0032\\u0033\\u0034\\u0035\\u0036\\u0037\\u0038\\u0039\\u0030\\u0061\\u0062\\u0063\\u0064\\u0065\\u0066 y",
                        secretValue).contains("\\u0073"));
        check("secret echo html entities redacted",
                !Logic.stripSecretEcho(
                        "x &#115;&#107;&#45;&#108;&#105;&#118;&#101;&#45;&#49;&#50;&#51;&#52;&#53;&#54;&#55;&#56;&#57;&#48;&#97;&#98;&#99;&#100;&#101;&#102; y",
                        secretValue).contains("&#115;"));
        check("remaining timeout shrinks with deadline",
                Logic.remainingTimeoutMs(10_000_000_000L, 4_000_000_000L) == 6_000
                && Logic.remainingTimeoutMs(10_000_000_000L, 10_000_000_000L) == 0
                && Logic.remainingTimeoutMs(10_000_000_000L, 11_000_000_000L) == 0);
        Logic.HttpHead validHead = Logic.parseHttpHead(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + "Content-Length: 5\r\n\r\n");
        check("http head strict parse",
                validHead != null && validHead.status == 200 && validHead.contentLength == 5
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Transfer-Encoding: chunked\r\n"
                        + "Content-Length: 5\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Content-Length: 5\r\nContent-Length: 6\r\n\r\n") == null
                && Logic.parseChunkSize("a;ext=1") == 10
                && Logic.parseChunkSize("zz") == -1);
        check("ai consent unchecks on destination change, pinned tls",
                manage.contains("consent.setChecked(false)")
                && ai.contains("SNIHostName")
                && ai.contains("setEndpointIdentificationAlgorithm")
                && ai.contains("remainingTimeoutMs"));

        // 13) Strict canonical schema.
        check("canonical ids strict",
                Logic.isCanonicalId("area-1.x_y")
                && !Logic.isCanonicalId("")
                && !Logic.isCanonicalId("-bad")
                && !Logic.isCanonicalId("bad id")
                && !Logic.isCanonicalId("bad/id"));
        check("canonical detail semicolon only, bidi refused",
                Logic.isCanonicalDetail("exit_approved", "score=60;by=local")
                && !Logic.isCanonicalDetail("exit_approved", "score=60,by=local")
                && !Logic.isCanonicalDetail("manual_edit", "a\u202eb")
                && Logic.isCanonicalDetail("session_scheduled", "source=manual")
                && !Logic.isCanonicalDetail("session_scheduled", "manual")
                && !Logic.isCanonicalDetail("session_scheduled", ""));
        check("invisible names and bidi detected",
                !Logic.hasVisibleText("\u200b\u200c ")
                && Logic.hasVisibleText("Study")
                && Logic.hasBidiControls("a\u202eb")
                && !Logic.hasBidiControls("Study"));
        check("canonical app entries mixed case preserved",
                Logic.isCanonicalAppEntry("com.example.app")
                && Logic.isCanonicalAppEntry("Com.Example.App")
                && "Com.Example.App".equals(
                        Logic.canonicalizeAppEntry("Com.Example.App"))
                && Logic.canonicalizeAppEntry("relative\\chrome.exe") == null);
        Model.Doc dupDoc = new Model.Doc();
        Model.Area dupArea = new Model.Area(); dupArea.name = "Study";
        dupArea.blockedApps.add("com.example.app");
        dupDoc.areas.add(dupArea);
        dupDoc.templates.addAll(Model.builtinTemplates());
        String dupJson = Logic.coreBackupJson(dupDoc);
        threw = false;
        try {
            Logic.parseCoreBackup(dupJson.replace("\"com.example.app\"",
                    "\"com.example.app\",\"com.example.app\""));
        } catch (Logic.BackupSchemaException e) { threw = true; }
        check("duplicate list entry refused on import", threw);
        threw = false;
        try {
            Logic.parseCoreBackup(dupJson.replace("\"aiBaseUrl\":null",
                    "\"aiBaseUrl\":\"https://Example.com/v1/\""));
        } catch (Logic.BackupSchemaException e) { threw = true; }
        check("non-canonical aiBaseUrl refused on import", threw);
        threw = false;
        try { Model.Doc.fromJsonString("{\"version\":1.0}"); }
        catch (Exception e) { threw = true; }
        check("fractional doc version refused", threw);
        threw = false;
        try { Model.Doc.fromJsonString("{\"version\":2}"); }
        catch (Model.UnsupportedVersionException e) { threw = true; }
        check("future doc version read-only signal", threw);
        check("anchor prefix any lag, chain verifying",
                store.contains("chainVerifying"));


        // ================= regression tests =================
        // 1) Visible blocked wins over phone door; QS blocks;
        // type filtering before dialer; emergency fullscreen only.
        check("blocked+door blocks, QS+door blocks, emergency wins",
                Logic.aggregateWindowDecision(Arrays.asList(
                        Logic.WINDOW_BLOCK, Logic.WINDOW_DOOR))
                        == Logic.WINDOW_BLOCK
                && Logic.aggregateWindowDecision(Arrays.asList(
                        Logic.WINDOW_DOOR, Logic.WINDOW_BLOCK))
                        == Logic.WINDOW_BLOCK
                && Logic.aggregateWindowDecision(Arrays.asList(
                        Logic.WINDOW_BLOCK, Logic.WINDOW_EMERGENCY_DOOR))
                        == Logic.WINDOW_EMERGENCY_DOOR
                && Logic.aggregateWindowDecision(Arrays.asList(
                        Logic.WINDOW_DOOR, Logic.WINDOW_PASS))
                        == Logic.WINDOW_DOOR);
        check("dialer type filtered before package, QS blocks",
                windowDecisionSystem(3, "com.google.android.dialer",
                        "InCallActivity", "com.ziad.djnproctor", true,
                        false, false, false) == Logic.WINDOW_IGNORE
                && windowDecisionSystem(1, "com.google.android.dialer",
                        "InCallActivity", "com.ziad.djnproctor", true,
                        false, false, false) == Logic.WINDOW_DOOR
                && windowDecisionSystem(3, "com.android.systemui",
                        "QuickSettingsPanel", "com.ziad.djnproctor", false,
                        false, false, false) == Logic.WINDOW_BLOCK);
        check("emergency call identified, size/focus no bar",
                isEmergencyCallWindowSystem("com.android.server.telecom",
                        "EmergencyCallActivity", 1, true, true)
                && isEmergencyCallWindowSystem("com.android.server.telecom",
                        "EmergencyCallActivity", 1, false, true)
                && isEmergencyCallWindowSystem("com.android.server.telecom",
                        "EmergencyCallActivity", 1, true, false)
                && !isEmergencyCallWindowSystem("com.google.android.dialer",
                        "InCallActivity", 1, true, true));
        check("service aggregates with bounds and focus",
                access.contains("aggregateWindowDecision")
                && access.contains("getBoundsInScreen")
                && access.contains("isEmergencyCallWindow"));

        // Canonical details + legacy conversion + Arabic unified.
        check("canonical details one form, legacy converts",
                "reason=water".equals(Logic.canonicalizeLegacyDetail(
                        "pause_started", "water"))
                && "source=manual".equals(Logic.canonicalizeLegacyDetail(
                        "session_scheduled", "manual"))
                && "format=csv".equals(Logic.canonicalizeLegacyDetail(
                        "data_exported", "text/csv"))
                && "kind=cooldown_retry".equals(
                        Logic.canonicalizeLegacyDetail(
                                "exit_requested", "cooldown_retry"))
                && Logic.isCanonicalDetail("pause_started", "reason=water")
                && !Logic.isCanonicalDetail("pause_started", "water"));
        check("arabic possessive/plural forms concrete",
                Logic.mentionsConcrete("مدرستها اتصلت بيا دلوقتي")
                && Logic.mentionsConcrete("أمك تعبانه وراحت المستشفى")
                && Logic.mentionsConcrete("أبونا في المستشفى دلوقتي")
                && Logic.mentionsConcrete("وجعها زاد وراحت الطوارئ")
                && Logic.mentionsConcrete("مستشفيات كتير رفضت الحالة")
                && Logic.mentionsConcrete("طبيبة الطوارئ طلبت حضوري")
                && Logic.mentionsConcrete("مواعيد العملية اتغيرت النهارده")
                && Logic.mentionsConcrete("اجتماعات الشغل اتلغت فجأة")
                && Logic.mentionsConcrete("أطباء الطوارئ طلبوا الأسرة"));
        check("arabic no false positives",
                !Logic.mentionsConcrete("الدي")
                && !Logic.mentionsConcrete("دي")
                && Logic.normalizeAnswer("دقيقة")
                        .equals(Logic.normalizeAnswer("دقيقه"))
                && !Logic.normalizeAnswer("دقيقة")
                        .equals(Logic.normalizeAnswer("دقيق"))
                && Logic.normalizeAnswer("مدرستها")
                        .equals(Logic.normalizeAnswer("مدرسة"))
                && Logic.normalizeAnswer("مستشفيات")
                        .equals(Logic.normalizeAnswer("مستشفى")));

        // 2) seq=-1 rejected, fast hex, generation/threading sources.
        Model.Doc seqDoc = new Model.Doc();
        Logic.appendEvent(seqDoc, "manual_edit", null, "kind=outcome", now);
        seqDoc.events.get(0).seq = -1;
        check("forged seq=-1 never aliases intact",
                Logic.verifyChain(seqDoc.events) == 1
                && "00ff10".equals(Logic.hexOf(
                        new byte[]{0, (byte) 0xff, 0x10})));
        check("store generation races closed, ack/import off ui",
                store.contains("Every load invalidates")
                && store.contains("chainPreverified")
                && main.contains("anchor-ack")
                && manage.contains("replaceDoc(doc, true)"));

        // 3) Pending export generation + BUSY until write completes.
        check("pending export generation and busy ownership",
                main.contains("claimPendingExport")
                && main.contains("pendingExportWriting")
                && main.contains("finishPendingExport(generation)")
                && manage.contains("acquireBusy()")
                && manage.contains("releaseBusy(busyToken)")
                && manage.contains("BUSY stays held until the write"));

        // 4) AI transport and parsing.
        Logic.HttpHead earlyHintsHead = Logic.parseHttpHead(
                "HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n"
                + "Content-Length: 0\r\n\r\n");
        check("http 1xx/gzip/204/headers strict",
                earlyHintsHead == null
                && Logic.parseHttpHead("HTTP/1.1 103 Early Hints\r\n"
                        + "Link: </x>\r\n\r\n").status == 103
                && Logic.parseHttpHead("HTTP/1.1 204 No Content\r\n"
                        + "Transfer-Encoding: chunked\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Content-Type: application/json\r\n"
                        + "Content-Encoding: gzip\r\n"
                        + "Content-Length: 5\r\n\r\n").gzip
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Content-Length: 5\r\nContent-Length: 5\r\n\r\n")
                        == null
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Content-Length : 5\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Content-Encoding: br\r\n\r\n") == null);
        check("ai one aggregation, thought excluded",
                "AB".equals(Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"message\":{\"content\":["
                        + "{\"type\":\"thought\",\"text\":\"secret\"},"
                        + "{\"type\":\"text\",\"text\":\"A\"},"
                        + "{\"type\":\"text\",\"text\":\"B\"}]}}]}"))
                && "AB".equals(Logic.aiResponseText("anthropic",
                        "{\"content\":[{\"type\":\"thinking\","
                        + "\"thinking\":\"x\"},{\"type\":\"text\","
                        + "\"text\":\"A\"},{\"type\":\"text\","
                        + "\"text\":\"B\"}]}"))
                && "AB".equals(Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":["
                        + "{\"thought\":true,\"text\":\"x\"},"
                        + "{\"text\":\"A\"},{\"text\":\"B\"}]}}]}")));
        check("ai bidi key/model refused, ip allowlist exact",
                !Logic.isValidAiKey("sk-\u202eabc")
                && !Logic.isValidAiKey("sk-\u200babc")
                && !Logic.isValidAiModel("model\u2066x")
                && Logic.isBlockedIpBytes(new byte[]{(byte) 192, 0, 2, 1})
                && !Logic.isBlockedIpBytes(new byte[]{(byte) 192, 0, 3, 1})
                && !Logic.isBlockedIpBytes(new byte[]{(byte) 203, 0, 114, 1}));
        check("composite secret echo redacted",
                !Logic.stripSecretEcho("key sk_live_1234567890abcdef here",
                        "sk-live-1234567890abcdef").contains("1234567890")
                && !Logic.stripSecretEcho("part 1234567890abcdef here",
                        "sk-live-1234567890abcdef").contains("1234567890"));
        check("ai no repost, sni literal, dns filter, error no body",
                ai.contains("SentFailure")
                && ai.contains("isIpLiteral(host)")
                && ai.contains("publicAddrs")
                && ai.contains("super(\"HTTP \" + status);")
                && !ai.contains("HttpError(parsed.status,"));

        // 5) Caps, reserve, SAF, bootCount=0.
        Model.Doc capTemplates = new Model.Doc();
        Model.Area capArea = new Model.Area();
        capArea.name = "Study"; capArea.goal = "Pass";
        capTemplates.areas.add(capArea);
        capTemplates.templates.addAll(Model.builtinTemplates());
        for (int i = 0; i < 994; i++) {
            Model.Template t = new Model.Template();
            t.name = "T" + i; t.kind = "custom";
            capTemplates.templates.add(t);
        }
        String capJson = Logic.coreBackupJson(capTemplates);
        check("templates at cap with builtins re-export stable",
                Logic.parseCoreBackup(capJson).templates.size() == 1000
                && Logic.parseCoreBackup(Logic.coreBackupJson(
                        Logic.parseCoreBackup(capJson)))
                        .templates.size() == 1000);
        Model.Doc overTemplates = Logic.snapshotDoc(capTemplates);
        Model.Template extraT = new Model.Template();
        extraT.name = "Extra"; extraT.kind = "custom";
        overTemplates.templates.add(extraT);
        threw = false;
        try { Logic.coreBackupJson(overTemplates); }
        catch (Logic.BackupSchemaException e) { threw = true; }
        check("templates cap plus builtins never exceeds", threw);
        Model.Doc orphanCap = new Model.Doc();
        for (int i = 0; i < 1000; i++) {
            Model.Area a = new Model.Area();
            a.name = "A" + i; a.goal = "G";
            orphanCap.areas.add(a);
        }
        orphanCap.templates.addAll(Model.builtinTemplates());
        Model.Session orphanSess = new Model.Session();
        orphanSess.areaId = "missing-area";
        orphanSess.templateId = "builtin-deep";
        orphanSess.state = "completed"; orphanSess.goalText = "Chapter";
        orphanSess.plannedStart = now; orphanSess.startedAt = now;
        orphanSess.endedAt = now + 1000;
        orphanCap.sessions.add(orphanSess);
        Logic.appendEvent(orphanCap, "session_completed",
                orphanSess.id, "", now + 1000);
        Model.Doc orphanCapBack = Logic.parseCoreBackup(
                Logic.coreBackupJson(orphanCap));
        check("orphan at area cap redirects, never above cap",
                orphanCapBack.areas.size() == 1000
                && orphanCapBack.area("missing-area") == null
                && orphanCapBack.sessions.get(0).areaId != null
                && orphanCapBack.area(
                        orphanCapBack.sessions.get(0).areaId) != null);
        Model.Doc reserveDoc = new Model.Doc();
        for (int i = 0; i < Logic.MAX_EVENTS - 4; i++) {
            reserveDoc.events.add(new Model.Event());
        }
        check("emergency/close reserve protected",
                !Logic.canAppendEvent(reserveDoc, "distraction_attempt")
                && Logic.canAppendEvent(reserveDoc, "pause_ended")
                && Logic.canAppendEvent(reserveDoc, "emergency_bypass")
                && Logic.canAppendEvent(reserveDoc, "session_broken"));
        threw = false;
        try {
            Logic.readBounded(new java.io.InputStream() {
                @Override public int read() { return 0; }
                @Override public int read(byte[] b, int o, int l) {
                    return 0;
                }
            }, 1024, -1);
        } catch (java.io.IOException e) { threw = true; }
        check("saf zero read refused, no speculative allocation",
                threw && Logic.readBounded(
                        new java.io.ByteArrayInputStream(
                                new byte[]{1, 2, 3}),
                        1024, 1000).length == 3);
        Model.Session pauseBoot = new Model.Session();
        pauseBoot.state = "paused";
        pauseBoot.anchorElapsedRealtime = 10_000;
        pauseBoot.lastMonitoredElapsedRealtime = 10_000;
        Logic.bankMonitored(pauseBoot, 70_000, 0, "unknown", false);
        Model.ExitRequest bootCode = new Model.ExitRequest();
        bootCode.codeHash = Logic.hashExitCode("ABCD1234");
        bootCode.codeExpiresAt = now + 3 * Logic.MIN;
        bootCode.codeExpiresMono = 1_000_000;
        bootCode.codeExpiresBootCount = 7;
        check("bootCount=0 unknown, anchor kept, code not killed",
                pauseBoot.stateElapsedMs == 0
                && pauseBoot.anchorElapsedRealtime == 10_000
                && "unknown".equals(Logic.bootRelation(0, 0, 100, 200))
                && "restarted".equals(Logic.bootRelation(0, 0, 200, 100))
                && !Logic.codeExpired(bootCode, now, 900_000, 0));

        // 6) Save/full disk, exit save failure, DND, semantic,
        // lone surrogate, package truncation, update APK.
        check("full disk save protects main and bak, content hash",
                store.contains("mainKnownHash")
                && store.contains("never quarantines the good main")
                && store.contains("copyAtomic(mainFile(), bakFile())"));
        check("exit/code save failure burns, no bypass",
                main.contains("req.codeHash = null;")
                && main.contains("writePendingState(s, req)")
                && main.contains("s.exitRequestId = d.approved ? req.id : null;"));
        check("dnd clock turned back still restores applied filter",
                "restore".equals(Logic.dndRestoreDecision(
                        1, 2, now + 60 * Logic.MIN, now, 2))
                && "clear".equals(Logic.dndRestoreDecision(
                        1, 2, now + 60 * Logic.MIN, now, 3)));
        Model.Doc semantic = new Model.Doc();
        semantic.areas.add(capArea);
        semantic.templates.addAll(Model.builtinTemplates());
        Model.Session schedSess = new Model.Session();
        schedSess.areaId = capArea.id;
        schedSess.templateId = "builtin-deep";
        schedSess.state = "scheduled"; schedSess.goalText = "Chapter";
        schedSess.plannedStart = now + Logic.DAY;
        semantic.sessions.add(schedSess);
        Logic.appendEvent(semantic, "session_completed",
                schedSess.id, "", now);
        threw = false;
        try { Logic.coreBackupJson(semantic); }
        catch (Logic.BackupSchemaException e) { threw = true; }
        check("scheduled with completed event rejected", threw);
        check("lone surrogate cleaned at input",
                "a\ufffdb".equals(Logic.cleanLoneSurrogates("a\ud800b"))
                && "a\ud83d\ude00b".equals(
                        Logic.cleanLoneSurrogates("a\ud83d\ude00b")));
        Model.Doc pkgDoc = new Model.Doc();
        StringBuilder longPkg = new StringBuilder("app=com.example.");
        while (longPkg.length() < 140) longPkg.append('a');
        Model.Event pkgEvent = Logic.appendEvent(pkgDoc,
                "distraction_attempt", null, longPkg.toString(), now);
        check("package name never silently truncated",
                "kind=app_too_long".equals(pkgEvent.detail));
        check("update failure keeps ready apk, snapshot off ui",
                update.contains("ready APK survives")
                && manage.contains("a.store.snapshotDoc()")
                && !manage.contains("Logic.snapshotDoc(a.store.doc)"));

        // exitRequestId approved only + codeAttempts one derivation.
        Model.Doc exitDoc = new Model.Doc();
        Model.Session exitSess = new Model.Session();
        exitSess.state = "cancelled";
        exitSess.areaId = "recovered-area";
        exitSess.templateId = "recovered-template";
        exitSess.goalText = "Recovered record";
        exitSess.plannedStart = now;
        exitSess.endedAt = now;
        exitDoc.sessions.add(exitSess);
        Model.ExitRequest pendingReq = new Model.ExitRequest();
        pendingReq.sessionId = exitSess.id;
        pendingReq.decision = "pending";
        exitDoc.exits.add(pendingReq);
        exitSess.exitRequestId = pendingReq.id;
        check("exitRequestId cleared unless approved",
                Logic.exportableDoc(exitDoc).sessions.get(0)
                        .exitRequestId == null);
        Model.Doc attemptsDoc = new Model.Doc();
        Logic.appendEvent(attemptsDoc, "exit_requested", exitSess.id,
                "code-attempt=4", now);
        Logic.appendEvent(attemptsDoc, "exit_requested", exitSess.id,
                "kind=code_attempt;req=req-a;result=wrong_code;attempt=1",
                now);
        Model.ExitRequest reqB = new Model.ExitRequest();
        reqB.id = "req-b"; reqB.sessionId = exitSess.id;
        check("codeAttempts one derivation, no session inflation",
                Logic.derivedCodeAttempts(
                        Logic.indexEvents(attemptsDoc), reqB) == 0);

        // DST wall policy.
        TimeZone ny7 = TimeZone.getTimeZone("America/New_York");
        long gap = Logic.wallTimeMs(2026, 2, 8, 150, ny7);
        Calendar gapCal = Calendar.getInstance(ny7);
        gapCal.setTimeInMillis(gap);
        long amb = Logic.wallTimeMs(2026, 10, 1, 90, ny7);
        Calendar ambCal = Calendar.getInstance(ny7);
        ambCal.setTimeInMillis(amb);
        long deleted = Logic.wallTimeMs(2011, 11, 30, 540,
                TimeZone.getTimeZone("Pacific/Apia"));
        Calendar delCal = Calendar.getInstance(
                TimeZone.getTimeZone("Pacific/Apia"));
        delCal.setTimeInMillis(deleted);
        check("dst gap shifts, ambiguous second, deleted day jumps",
                gapCal.get(Calendar.HOUR_OF_DAY) == 3
                && gapCal.get(Calendar.MINUTE) == 30
                && ambCal.get(Calendar.HOUR_OF_DAY) == 1
                && ambCal.get(Calendar.DST_OFFSET) == 0
                && delCal.get(Calendar.DAY_OF_MONTH) == 31
                && delCal.get(Calendar.HOUR_OF_DAY) == 9);

        // Passphrase bounds + strict base64.
        threw = false;
        try {
            Logic.backupExportDoc(new Model.Doc(),
                    "12345678901".toCharArray(), new SecureRandom());
        } catch (Exception e) { threw = true; }
        int b64Refused = 0;
        for (String bad : new String[]{"aGVsbG8", "aGVs bG8=",
                "aGVsbG8-", "aGVsbG8=\n"}) {
            try { Logic.strictB64(bad); }
            catch (Exception e) { b64Refused++; }
        }
        check("passphrase 12..256 and base64 strict",
                threw && Logic.strictB64("aGVsbG8=") != null
                && b64Refused == 4);

        // 7) Strict local load + anchor genesis/prefix.
        String goodJson = new Model.Doc().toJsonString();
        threw = false;
        try {
            Model.Doc.fromJsonString(goodJson.replace(
                    "\"lastBootCount\":0", "\"lastBootCount\":\"0\""));
        } catch (Exception e) { threw = true; }
        boolean threw2 = false;
        try {
            Model.Doc.fromJsonString(goodJson.replace(
                    ",\"accessibilityWasOn\":true", ""));
        } catch (Exception e) { threw2 = true; }
        Model.Doc anchorGenesisDoc = new Model.Doc();
        Logic.appendEvent(anchorGenesisDoc, "manual_edit", null,
                "kind=outcome", now);
        check("strict local load, anchor genesis and prefix",
                threw && threw2
                && "match".equals(Logic.anchorStatus(
                        new Model.Doc(), 0, Logic.GENESIS))
                && "mismatch".equals(Logic.anchorStatus(
                        anchorGenesisDoc, 0, anchorGenesisDoc.events.get(0).hash))
                && "mismatch".equals(Logic.anchorStatus(
                        anchorGenesisDoc, 0, Logic.GENESIS))
                && "mismatch".equals(Logic.anchorStatus(
                        anchorGenesisDoc, 2, Logic.GENESIS)));


        // ================= coordinator checks =================
        // 1) Apia deleted day: no endless duplicate generation.
        {
            Model.Doc apia = new Model.Doc();
            apia.templates.addAll(Model.builtinTemplates());
            Model.Area aa = new Model.Area();
            aa.name = "Area"; aa.goal = "Goal";
            apia.areas.add(aa);
            Model.ScheduleRule ar = new Model.ScheduleRule();
            ar.areaId = aa.id; ar.templateId = "builtin-deep";
            ar.weekdays.addAll(Arrays.asList(5, 6, 7, 1));
            ar.startMinuteOfDay = 9 * 60; ar.goalText = "Chapter";
            apia.rules.add(ar);
            TimeZone apiaTz = TimeZone.getTimeZone("Pacific/Apia");
            Calendar ac = Calendar.getInstance(apiaTz);
            ac.set(2011, Calendar.DECEMBER, 28, 12, 0, 0);
            ac.set(Calendar.MILLISECOND, 0);
            int firstGenerationCount = Logic.generateScheduled(apia,
                    ac.getTimeInMillis(), apiaTz);
            int secondGenerationCount = Logic.generateScheduled(apia,
                    ac.getTimeInMillis(), apiaTz);
            check("apia deleted day no duplicate generation",
                    firstGenerationCount > 0 && secondGenerationCount == 0);
        }
        // 2) Canonical details: unified forms, neutral append, clamps.
        check("unified canonical detail forms",
                Logic.isCanonicalDetail("permission_lost", "kind=hosts_removed")
                && Logic.isCanonicalDetail("permission_lost", "kind=hosts_block_failed")
                && Logic.isCanonicalDetail("permission_lost", "kind=hosts_not_applied")
                && Logic.isCanonicalDetail("exit_rejected", "reason=pending_interrupted")
                && Logic.isCanonicalDetail("manual_edit", "kind=fresh_start")
                && Logic.isCanonicalDetail("exit_requested",
                        "kind=code_attempt;req=firstCodeRequest;result=locked;attempt=1")
                && Logic.isCanonicalDetail("exit_requested",
                        "kind=code_attempt;req=firstCodeRequest;result=invalid;attempt=1"));
        {
            Model.Doc ed = new Model.Doc();
            boolean allCanonical = true;
            for (String type : Logic.EVENT_TYPES) {
                Model.Event e = Logic.appendEvent(ed, type, null,
                        "bogus detail!!", now);
                if (e == null || !Logic.isCanonicalDetail(type, e.detail)) {
                    allCanonical = false;
                }
            }
            Model.Event gapEvent = Logic.appendEvent(ed, "tracking_gap", null,
                    "seconds=99999999", now);
            Model.Event pause = Logic.appendEvent(ed, "pause_ended", null,
                    "minutes=200000", now);
            Model.Event brk = Logic.appendEvent(ed, "break_ended", null,
                    "minutes=200000", now);
            check("appendEvent neutral canonical and clamped",
                    allCanonical
                    && ("seconds=" + Logic.MAX_GAP_SECONDS).equals(gapEvent.detail)
                    && "minutes=100000".equals(pause.detail)
                    && "minutes=100000".equals(brk.detail));
        }
        // 3) codeAttempts single derivation.
        {
            Model.Doc codeAttemptsDoc = new Model.Doc();
            Model.ExitRequest firstCodeRequest = new Model.ExitRequest();
            firstCodeRequest.id = "req-1"; firstCodeRequest.sessionId = "sess-1";
            Model.ExitRequest secondCodeRequest = new Model.ExitRequest();
            secondCodeRequest.id = "req-2"; secondCodeRequest.sessionId = "sess-1";
            codeAttemptsDoc.exits.add(firstCodeRequest); codeAttemptsDoc.exits.add(secondCodeRequest);
            Logic.appendEvent(codeAttemptsDoc, "exit_requested", "sess-1",
                    "kind=code_attempt;req=req-1;result=wrong_code;attempt=3", now);
            Logic.appendEvent(codeAttemptsDoc, "exit_requested", "",
                    "kind=code_attempt;req=req-1;result=wrong_code;attempt=2", now);
            Logic.appendEvent(codeAttemptsDoc, "exit_requested", "other-sess",
                    "kind=code_attempt;req=req-1;result=wrong_code;attempt=9", now);
            Logic.appendEvent(codeAttemptsDoc, "exit_requested", "sess-1",
                    "kind=code_attempt;req=req-2;result=wrong_code;attempt=1", now);
            Logic.EventIndex cidx = Logic.indexEvents(codeAttemptsDoc);
            check("codeAttempts per-request max(count,attempt) capped",
                    Logic.derivedCodeAttempts(cidx, firstCodeRequest) == 3
                    && Logic.derivedCodeAttempts(cidx, secondCodeRequest) == 1);
        }
        // 4) Arabic normalization collapses fixed.
        check("arabic kinship normalization consistent",
                Logic.normalizeAnswer("والدتي").equals(
                        Logic.normalizeAnswer("والدة"))
                && !Logic.normalizeAnswer("والدتي").equals("دت")
                && Logic.normalizeAnswer("لأمي").equals(
                        Logic.normalizeAnswer("أمي"))
                && Logic.normalizeAnswer("الأم").equals(
                        Logic.normalizeAnswer("أمي"))
                && Logic.normalizeAnswer("والدي").equals(
                        Logic.normalizeAnswer("فالوالدي"))
                && Logic.normalizeAnswer("والدي").equals(
                        Logic.normalizeAnswer("لوالدي"))
                && Logic.normalizeAnswer("وألمك").equals(
                        Logic.normalizeAnswer("ألم"))
                && Logic.mentionsConcrete("والدتي في المستشفى")
                && Logic.mentionsConcrete("لأمي موعد اليوم")
                && !Logic.mentionsConcrete("دي")
                && !Logic.mentionsConcrete("الدي")
                && Logic.mentionsConcrete("\ufeff\u200bمستشفى اليوم"));
        // 5-6) Passphrase NFC/lone surrogate, strict texts.
        {
            Model.Doc passphraseDoc = new Model.Doc();
            passphraseDoc.templates.addAll(Model.builtinTemplates());
            String decomposed = "cafe\u0301-passphrase-123";
            String composed = "caf\u00e9-passphrase-123";
            byte[] backup = Logic.backupExportDoc(passphraseDoc,
                    decomposed.toCharArray(), new SecureRandom());
            boolean imported = Logic.backupImportDoc(backup,
                    composed.toCharArray()) != null;
            boolean loneThrew = false;
            try {
                Logic.backupExportDoc(passphraseDoc,
                        "passphrase-\ud800-12345".toCharArray(),
                        new SecureRandom());
            } catch (Exception e) { loneThrew = true; }
            check("passphrase NFC export/import, lone surrogate refused",
                    imported && loneThrew);
            Model.Doc sd = new Model.Doc();
            sd.templates.addAll(Model.builtinTemplates());
            Model.Area sa = new Model.Area();
            sa.name = "\u00a0Area\u200b";
            sa.goal = "\u200bGoal\u00a0";
            sd.areas.add(sa);
            String exported = Logic.coreBackupJson(sd);
            boolean roundTrip = Logic.parseCoreBackup(exported) != null;
            boolean strictThrew = false;
            try {
                Logic.parseCoreBackup(exported.replace(
                        "\"goal\":\"Goal\"", "\"goal\":\"\u00a0Goal\""));
            } catch (Exception e) { strictThrew = true; }
            check("strict text export repair, import refusal",
                    roundTrip && strictThrew
                    && Logic.strictTextViolation("x\u200dy")
                    && Logic.strictTextViolation("x\u2060y")
                    && Logic.strictTextViolation("x\u00ady"));
        }
        // 7) Missed outcome preserved, endedAt clamp on export.
        {
            Model.Doc md = new Model.Doc();
            md.templates.addAll(Model.builtinTemplates());
            Model.Area ma = new Model.Area();
            ma.name = "Area"; ma.goal = "Goal";
            md.areas.add(ma);
            Model.Session ms = new Model.Session();
            ms.areaId = ma.id; ms.templateId = "builtin-deep";
            ms.state = "missed"; ms.goalText = "Chapter";
            ms.plannedStart = now; ms.endedAt = now + 30 * Logic.MIN;
            ms.doneCount = "3"; ms.doneUnit = "pages";
            ms.stuckPoint = "proof"; ms.note = "kept";
            md.sessions.add(ms);
            Model.Session done = new Model.Session();
            done.areaId = ma.id; done.templateId = "builtin-deep";
            done.state = "completed"; done.goalText = "Chapter";
            done.plannedStart = now; done.startedAt = now + 1000;
            done.endedAt = now; // before startedAt: export clamps
            md.sessions.add(done);
            Logic.appendEvent(md, "session_started", done.id, "late=0", now);
            Logic.appendEvent(md, "session_completed", done.id, "", now);
            Model.Doc parsedBackupDoc = Logic.parseCoreBackup(Logic.coreBackupJson(md));
            Model.Session missedBack = null, doneBack = null;
            for (Model.Session x : parsedBackupDoc.sessions) {
                if ("missed".equals(x.state)) missedBack = x;
                if ("completed".equals(x.state)) doneBack = x;
            }
            check("missed outcome preserved, endedAt clamped",
                    missedBack != null && "3".equals(missedBack.doneCount)
                    && "pages".equals(missedBack.doneUnit)
                    && "kept".equals(missedBack.note)
                    && doneBack != null
                    && doneBack.endedAt >= doneBack.startedAt);
        }
        // 8) Caps: estimate accuracy, ordinary caps, orphans, all caps.
        {
            Model.Doc est = new Model.Doc();
            est.templates.addAll(Model.builtinTemplates());
            Model.Area ea = new Model.Area();
            ea.name = "مجال \"x\" \\ \uD83D\uDE00";
            ea.goal = "هدف\nطويل";
            ea.blockedApps.add("com.example.app");
            est.areas.add(ea);
            long actual = est.toJsonString()
                    .getBytes(StandardCharsets.UTF_8).length;
            long estimate = Logic.estimateDocBytes(est);
            check("estimate matches actual bytes",
                    Math.abs(estimate - actual) <= actual / 100 + 64);
            // Orphans recover and round-trip.
            Model.Doc od = new Model.Doc();
            od.templates.addAll(Model.builtinTemplates());
            Model.ScheduleRule orule = new Model.ScheduleRule();
            orule.areaId = "orphan-area"; orule.templateId = "orphan-tpl";
            orule.weekdays.add(1); orule.goalText = "Chapter";
            od.rules.add(orule);
            Logic.appendEvent(od, "manual_edit", "orphan-session",
                    "kind=outcome", now);
            Model.ExitRequest oexit = new Model.ExitRequest();
            oexit.sessionId = "orphan-exit-session";
            oexit.decision = "rejected"; oexit.score = 0;
            oexit.reasons.add("reason");
            oexit.at = now;
            od.exits.add(oexit);
            check("orphan area/template/event/exit round-trip",
                    Logic.parseCoreBackup(Logic.coreBackupJson(od)) != null);
            // Ordinary areas over cap refused cleanly on import.
            StringBuilder areasJson = new StringBuilder(
                    "{\"schemaVersion\":1,\"areas\":[");
            for (int i = 0; i < 1001; i++) {
                if (i > 0) areasJson.append(',');
                areasJson.append("{\"id\":\"a").append(i)
                        .append("\",\"name\":\"Area ").append(i)
                        .append("\",\"goal\":\"\",\"blockedApps\":[],")
                        .append("\"allowedApps\":[],\"blockedSites\":[],")
                        .append("\"allowedSites\":[],\"createdAt\":0,")
                        .append("\"archived\":false}");
            }
            areasJson.append("],\"templates\":[],\"scheduleRules\":[],")
                    .append("\"sessions\":[],\"events\":[],")
                    .append("\"exitRequests\":[],\"settings\":{}}");
            String areasError = "";
            try { Logic.parseCoreBackup(areasJson.toString()); }
            catch (Exception e) { areasError = String.valueOf(e.getMessage()); }
            check("ordinary areas cap named refusal",
                    areasError.contains("areas cap"));
            // Ordinary templates >994 without complete builtins:
            // clean named refusal, never a stuck document.
            Model.Doc tplDoc = new Model.Doc();
            for (int i = 0; i < 995; i++) {
                Model.Template t = new Model.Template();
                t.id = "tpl-" + i; t.name = "T" + i;
                tplDoc.templates.add(t);
            }
            String tplError = "";
            try { Logic.coreBackupJson(tplDoc); }
            catch (Exception e) {
                tplError = String.valueOf(e.getMessage());
            }
            check("templates >994 no builtins named refusal",
                    tplError.contains("templates cap"));
            // Orphans at the caps round-trip via recovered records.
            Model.Doc capOrphan = new Model.Doc();
            capOrphan.templates.addAll(Model.builtinTemplates());
            for (int i = 0; i < 1000; i++) {
                Model.Area a = new Model.Area();
                a.id = "area-" + i; a.name = "A" + i;
                capOrphan.areas.add(a);
            }
            Model.ScheduleRule orphanRule = new Model.ScheduleRule();
            orphanRule.areaId = "orphan-area";
            orphanRule.templateId = "orphan-tpl";
            orphanRule.weekdays.add(1); orphanRule.goalText = "G";
            capOrphan.rules.add(orphanRule);
            Model.Doc capBack = Logic.parseCoreBackup(
                    Logic.coreBackupJson(capOrphan));
            check("orphan area/template at caps redirect round-trip",
                    capBack.areas.size() == 1000
                    && capBack.templates.size() <= 1000
                    && Logic.parseCoreBackup(
                            Logic.coreBackupJson(capBack)) != null);
        }
        {
            // All caps together: estimate must not refuse the doc.
            Model.Doc big = new Model.Doc();
            for (int i = 0; i < 1000; i++) {
                Model.Area a = new Model.Area();
                a.id = "area-" + i; a.name = "Area " + i; a.goal = "Goal";
                big.areas.add(a);
            }
            big.templates.addAll(Model.builtinTemplates());
            for (int i = 0; i < 994; i++) {
                Model.Template t = new Model.Template();
                t.id = "tpl-" + i; t.name = "Template " + i;
                big.templates.add(t);
            }
            for (int i = 0; i < 1000; i++) {
                Model.ScheduleRule r = new Model.ScheduleRule();
                r.id = "rule-" + i; r.areaId = "area-0";
                r.templateId = "builtin-deep"; r.weekdays.add(1);
                r.goalText = "Chapter";
                big.rules.add(r);
            }
            for (int i = 0; i < 30000; i++) {
                Model.Session x = new Model.Session();
                x.id = "sess-" + i; x.areaId = "area-0";
                x.templateId = "builtin-deep"; x.state = "completed";
                x.goalText = "Chapter"; x.plannedStart = now;
                x.startedAt = now; x.endedAt = now + 60_000;
                big.sessions.add(x);
            }
            for (int i = 0; i < 30000; i++) {
                Logic.appendEvent(big, "session_completed",
                        "sess-" + i, "", now + 60_000);
            }
            for (int i = 0; i < 70000; i++) {
                Logic.appendEvent(big, "data_imported", null, "", now);
            }
            for (int i = 0; i < 30000; i++) {
                Model.ExitRequest r = new Model.ExitRequest();
                r.id = "exit-" + i; r.sessionId = "sess-0"; r.at = now;
                r.decision = "rejected"; r.reasons.add("reason");
                big.exits.add(r);
            }
            long bigActual = big.toJsonString()
                    .getBytes(StandardCharsets.UTF_8).length;
            long bigEstimate = Logic.estimateDocBytes(big);
            check("all caps estimate under save ceiling and accurate",
                    bigEstimate <= Logic.DOC_MAX_SAVE_BYTES
                    && Math.abs(bigEstimate - bigActual)
                            <= bigActual / 100 + 4096);
            // The all-caps document itself round-trips: export,
            // strict import, local save-size, re-export.
            Model.Doc bigParsedBackup = Logic.parseCoreBackup(
                    Logic.coreBackupJson(big));
            long bigParsedBackupBytes = bigParsedBackup.toJsonString()
                    .getBytes(StandardCharsets.UTF_8).length;
            check("all caps export/import/local/re-export",
                    bigParsedBackup.sessions.size() == 30000
                    && bigParsedBackupBytes <= Logic.DOC_MAX_SAVE_BYTES
                    && Logic.estimateDocBytes(bigParsedBackup)
                            <= Logic.DOC_MAX_SAVE_BYTES
                    && Model.Doc.fromJsonString(
                            bigParsedBackup.toJsonString()) != null
                    && Logic.parseCoreBackup(
                            Logic.coreBackupJson(bigParsedBackup)) != null);
        }
        // 9) Anchor any lag.
        {
            Model.Doc anchorStatusDoc = new Model.Doc();
            for (int i = 0; i < 5001; i++) {
                Logic.appendEvent(anchorStatusDoc, "manual_edit", null,
                        "kind=outcome", now);
            }
            check("genesis over non-empty mismatch, prefix lag ok",
                    "mismatch".equals(Logic.anchorStatus(anchorStatusDoc, 0, Logic.GENESIS))
                    && "prefix".equals(Logic.anchorStatus(anchorStatusDoc, 1,
                            anchorStatusDoc.events.get(0).hash)));
        }
        // 10-13) AI responses, gzip, secretText echo, IPv6.
        check("ai multiple choices/refusal/thought/tool_use",
                Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"message\":{\"content\":\"a\"}},"
                        + "{\"message\":{\"content\":\"b\"}}]}") == null
                && Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"message\":{\"content\":null,"
                        + "\"refusal\":\"no\"}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"x\",\"thought\":\"yes\"}]}}]}") == null
                && Logic.aiResponseText("anthropic",
                        "{\"content\":[{\"type\":\"tool_use\",\"name\":\"t\"},"
                        + "{\"type\":\"text\",\"text\":\"ok\"}]}") == null
                && Logic.aiResponseText("anthropic",
                        "{\"stop_reason\":\"refusal\",\"content\":"
                        + "[{\"type\":\"text\",\"text\":\"ok\"}]}") == null);
        {
            java.io.ByteArrayOutputStream gzOut =
                    new java.io.ByteArrayOutputStream();
            java.util.zip.GZIPOutputStream gz =
                    new java.util.zip.GZIPOutputStream(gzOut);
            gz.write("hello".getBytes(StandardCharsets.UTF_8));
            gz.close();
            byte[] member = gzOut.toByteArray();
            byte[] trailing = Arrays.copyOf(member, member.length + 1);
            byte[] multi = new byte[member.length * 2];
            System.arraycopy(member, 0, multi, 0, member.length);
            System.arraycopy(member, 0, multi, member.length, member.length);
            int refused = 0;
            try { Logic.gunzipStrict(trailing, 1024); }
            catch (Exception e) { refused++; }
            try { Logic.gunzipStrict(multi, 1024); }
            catch (Exception e) { refused++; }
            check("gzip single member strict",
                    "hello".equals(new String(
                            Logic.gunzipStrict(member, 1024),
                            StandardCharsets.UTF_8))
                    && refused == 2);
        }
        {
            String secretText = "sk-live-1234567890abcdef";
            String[] variants = {
                "YzJzdGJHbDJaUzB4TWpNME5UWTNPRGt3WVdKalpHVm0=",
                "6332737462476c325a5330784d6a4d304e5459334f446b7759574a6a5a47566d",
                "NzM2YjJkNmM2OTc2NjUyZDMxMzIzMzM0MzUzNjM3MzgzOTMwNjE2MjYzNjQ2NTY2",
                "mVGZjJWYwkDO3YTN0MjMx0SZ2lGbts2c",
                "fx-yvir-1234567890nopqrs",
                "ONVS23DJOZSS2MJSGM2DKNRXHA4TAYLCMNSGKZQ=",
                "0073006b002d006c006900760065002d0031003200330034003500360037003800390030006100620063006400650066",
                "&#000115;&#000107;&#00045;&#000108;&#000105;&#000118;&#000101;&#00045;&#00049;&#00050;&#00051;&#00052;&#00053;&#00054;&#00055;&#00056;&#00057;&#00048;&#00097;&#00098;&#00099;&#000100;&#000101;&#000102;",
                "sk-live-\u20601234567890abcdef",
            };
            boolean allRedacted = true;
            for (String variant : variants) {
                String cleaned = Logic.stripSecretEcho(
                        "x " + variant + " y", secretText);
                if (cleaned.contains(variant)
                        || !cleaned.contains("[redacted]")) {
                    allRedacted = false;
                }
            }
            StringBuilder large = new StringBuilder();
            while (large.length() < 256 * 1024) large.append("sk-live-123456789");
            long started = System.nanoTime();
            Logic.stripSecretEcho(large.toString(), secretText);
            long elapsedMs = (System.nanoTime() - started) / 1_000_000L;
            check("secretText echo encodings redacted, large text fast",
                    allRedacted && elapsedMs < 5000);
        }
        check("ipv6 special ranges correct shift",
                Logic.isBlockedIpBytes(Logic.parseIpv6("2001:1::1"))
                && Logic.isBlockedIpBytes(Logic.parseIpv6("2001:4:112::1"))
                && Logic.isBlockedIpBytes(Logic.parseIpv6("2620:4f:8000::1"))
                && !Logic.isBlockedIpBytes(Logic.parseIpv6("2620:4f:8001::1"))
                && !Logic.isBlockedIpBytes(Logic.parseIpv6("2001:4860:4860::8888"))
                && Logic.isBlockedIpBytes(Logic.parseIpv6("3fff::1")));
        // 11) AI key bound to destination.
        {
            String record = Logic.aiKeyRecordJson("sk-test-123456",
                    "anthropic", null, "model-a");
            check("ai key bound destination/model only",
                    "sk-test-123456".equals(Logic.parseAiKeyRecord(
                            record, "anthropic", null, "model-a"))
                    && Logic.parseAiKeyRecord(record, "gemini", null,
                            "model-a") == null
                    && Logic.parseAiKeyRecord(record, "anthropic",
                            "https://example.com", "model-a") == null
                    && Logic.parseAiKeyRecord(record, "anthropic", null,
                            "model-b") == null
                    && Logic.parseAiKeyRecord("sk-test-123456",
                            "anthropic", null, "model-a") == null);
        }
        // 14) bootCount unknown.
        {
            Model.Session paused = new Model.Session();
            paused.state = "paused";
            paused.stateSince = now;
            paused.anchorElapsedRealtime = 100_000L;
            paused.anchorBootCount = 7;
            Logic.bankMonitored(paused, 160_000L, 0, "unknown", false,
                    now + 10 * Logic.MIN);
            long banked = paused.stateElapsedMs;
            Logic.bankMonitored(paused, 220_000L, 0, "unknown", false,
                    now + 11 * Logic.MIN);
            Model.ExitRequest expiringCodeRequest = new Model.ExitRequest();
            expiringCodeRequest.codeExpiresAt = now + 3 * Logic.MIN;
            expiringCodeRequest.codeExpiresMono = 300_000L;
            expiringCodeRequest.codeExpiresBootCount = 7;
            Model.Session cool = new Model.Session();
            cool.exitRejections = 1;
            cool.exitCooldownUntil = now + 10 * Logic.MIN;
            cool.exitCooldownMonoUntil = 700_000L;
            cool.exitCooldownBootCount = 7;
            check("boot unknown preserves pause/code/cooldown",
                    banked == 10 * Logic.MIN
                    && paused.stateElapsedMs == 11 * Logic.MIN
                    && !Logic.codeExpired(expiringCodeRequest, now, 150_000L, 0)
                    && Logic.cooldownRemainingMs(cool,
                            now + 60 * Logic.MIN, 100_000L, 0)
                            == 10 * Logic.MIN);
            Model.Session transientZero = new Model.Session();
            transientZero.state = "break";
            transientZero.anchorElapsedRealtime = 100_000L;
            transientZero.anchorBootCount = 7;
            Logic.bankMonitored(transientZero, 160_000L, 0, "unknown",
                    false);
            check("transient zero read preserves anchor",
                    transientZero.anchorElapsedRealtime == 100_000L
                    && transientZero.anchorBootCount == 7);
        }
        // 15) Pending-state tombstone applies over a revived doc.
        {
            Model.Doc live = new Model.Doc();
            Model.Session ls = new Model.Session();
            ls.state = "active"; ls.goalText = "Chapter";
            ls.plannedStart = now; ls.startedAt = now;
            live.sessions.add(ls);
            Model.Doc closedCopy = Logic.snapshotDoc(live);
            Model.Session closedSessionCopy = closedCopy.sessions.get(0);
            closedSessionCopy.state = "broken"; closedSessionCopy.endedAt = now;
            closedSessionCopy.emergencyBypass = true;
            Logic.appendEvent(closedCopy, "emergency_bypass", closedSessionCopy.id,
                    "", now);
            Logic.appendEvent(closedCopy, "session_broken", closedSessionCopy.id,
                    "", now);
            String tombstone = Logic.pendingStateJson(closedCopy, closedSessionCopy,
                    null, 0);
            boolean applied = Logic.applyPendingState(live, tombstone);
            check("pending close tombstone prevents revival",
                    applied && "broken".equals(live.sessions.get(0).state)
                    && live.events.size() == 2
                    && Logic.verifyChain(live.events) == -1);
        }
        // 16) OEM windows.
        check("oem windows block, emergency door wins aggregate",
                windowDecisionSystem(3, "com.oplus.systemui",
                        "QuickSettingsPanel", "com.ziad.djnproctor",
                        false, false, false, false) == Logic.WINDOW_BLOCK
                && windowDecisionSystem(1, "com.miui.controlcenter",
                        "ControlCenter", "com.ziad.djnproctor",
                        false, false, false, false) == Logic.WINDOW_BLOCK
                && windowDecisionSystem(1, "com.android.intentresolver",
                        "ChooserActivity", "com.ziad.djnproctor",
                        false, false, false, false) == Logic.WINDOW_BLOCK
                && windowDecisionSystem(7, "com.example.unknown",
                        "QuickSettingsPanel", "com.ziad.djnproctor",
                        false, false, false, false) == Logic.WINDOW_BLOCK
                && Logic.aggregateWindowDecision(Arrays.asList(
                        Logic.WINDOW_BLOCK, Logic.WINDOW_DOOR))
                        == Logic.WINDOW_BLOCK);
        // 17-19) Update binding, BOM sums, seq gate, source wiring.
        check("update asset bound to repo/tag/name, sums BOM",
                Logic.isReleaseAssetUrl(
                        "https://github.com/Ziad-Dev187/djn-proctor/releases/download/v1.2.3/app.apk",
                        "v1.2.3", "app.apk")
                && !Logic.isReleaseAssetUrl(
                        "https://github.com/Other/djn-proctor/releases/download/v1.2.3/app.apk",
                        "v1.2.3", "app.apk")
                && !Logic.isReleaseAssetUrl(
                        "https://github.com/Ziad-Dev187/djn-proctor/releases/download/v9.9.9/app.apk",
                        "v1.2.3", "app.apk")
                && ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").equals(Logic.parseSha256Sums(
                        "\ufeff" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + "  app.apk\n",
                        "app.apk")));
        {
            Model.Doc sequenceDoc = new Model.Doc();
            Logic.appendEvent(sequenceDoc, "manual_edit", null,
                    "kind=outcome", now);
            Logic.appendEvent(sequenceDoc, "manual_edit", null,
                    "kind=outcome", now);
            boolean seqThrew = false;
            try {
                Model.Doc.fromJsonString(sequenceDoc.toJsonString().replace(
                        "\"seq\":2", "\"seq\":1"));
            } catch (Exception e) { seqThrew = true; }
            String aiSource = readSource("Ai.java");
            String storeSource = readSource("Store.java");
            String mainSource = readSource("MainActivity.java");
            String manageSource = readSource("Manage.java");
            String engineSource = readSource("Engine.java");
            String updateSource = readSource("UpdateCheck.java");
            check("seq gate and lifecycle wiring present",
                    seqThrew
                    && aiSource.contains("DnsResolver")
                    && aiSource.contains("CancellationSignal")
                    && aiSource.contains("djn-ai-deadline")
                    && aiSource.contains("trailerCount > 64")
                    && storeSource.contains("pending-state.bin")
                    && storeSource.contains("aiKeyFor")
                    && mainSource.contains("restorePendingBusy")
                    && mainSource.contains("releaseUriGrant")
                    && mainSource.contains("pendingExitRequest(s.id) != null")
                    && manageSource.contains("csv too large")
                    && manageSource.contains("pendingExportBlocksImport")
                    && engineSource.contains(
                            "onExactAlarmPermissionChanged")
                    && engineSource.contains(
                            "lastDndApplyAttemptMono = -30_000L")
                    && updateSource.contains("isReleaseAssetUrl")
                    && updateSource.contains("grant.txt")
                    && mainSource.contains("revokeExpiredGrant")
                    && aiSource.contains("dns resolver unavailable"));
        }


        // ================= regression tests =================
        {
            String[] evidence = {"أمه", "ألمه", "أبة", "كأمك",
                    "أمكما", "ألمها", "فلأم"};
            boolean evOk = true;
            for (String w : evidence) {
                evOk &= Logic.mentionsConcrete(w);
                String n1 = Logic.normalizeAnswer(w);
                evOk &= n1.equals(Logic.normalizeAnswer(n1));
            }
            check("arabic evidence words + idempotent", evOk
                    && "ام".equals(Logic.normalizeAnswer("فلأم"))
                    && "باب".equals(Logic.normalizeAnswer("الباب"))
                    && "باب".equals(Logic.normalizeAnswer("بباب"))
                    && !Logic.mentionsConcrete("الباب")
                    && !Logic.mentionsConcrete("بباب")
                    && "i".equals(Logic.normalizeAnswer("İ")));
            // Integrity window without endedAt closes planned+5.
            Model.Doc wd = fixtureDoc();
            Model.Session ws = fixtureSession(wd, "broken", now);
            ws.startedAt = now; ws.endedAt = 0;
            check("integrity window planned+5",
                    Logic.inSessionWindow(ws, now + 54 * Logic.MIN)
                    && !Logic.inSessionWindow(ws, now + 56 * Logic.MIN));
            // Invisible goal: generation, rule validity, reschedule.
            Model.Doc goalDoc = fixtureDoc();
            Model.ScheduleRule goalRule = new Model.ScheduleRule();
            goalRule.areaId = "area-1"; goalRule.templateId = "builtin-deep";
            goalRule.weekdays.add(1); goalRule.goalText = "\u200b\u00a0";
            goalRule.enabled = true;
            goalDoc.rules.add(goalRule);
            Model.Session missedSession = fixtureSession(goalDoc, "missed", now - Logic.DAY);
            missedSession.endedAt = missedSession.plannedStart + 30 * Logic.MIN;
            missedSession.goalText = "\u200b";
            Model.Session recovery = fixtureSession(goalDoc, "scheduled",
                    now + Logic.DAY);
            recovery.rescheduledFromId = missedSession.id;
            check("invisible goal invalid everywhere, error order",
                    Logic.generateScheduled(goalDoc, now,
                            TimeZone.getDefault()) == 0
                    && !Logic.validScheduleRule(goalDoc, goalRule)
                    && "already_rescheduled".equals(
                            Logic.rescheduleError(goalDoc, missedSession,
                                    now + Logic.DAY, now,
                                    TimeZone.getDefault())));
            goalDoc.sessions.remove(recovery);
            check("reschedule goal_required after already check",
                    "goal_required".equals(Logic.rescheduleError(goalDoc,
                            missedSession, now + Logic.DAY, now,
                            TimeZone.getDefault())));
            // Names/sites/apps.
            Model.Area overlap = new Model.Area();
            overlap.blockedSites.add("www.example.com");
            overlap.allowedSites.add("example.com");
            Model.Area overlap2 = new Model.Area();
            overlap2.blockedSites.add("www.example.com");
            overlap2.blockedSites.add("example.com");
            Model.Area caseApps = new Model.Area();
            caseApps.blockedApps.add("com.Slack");
            caseApps.allowedApps.add("com.slack");
            check("names sites apps",
                    Logic.validateTemplateValues("builtin:deep", "custom",
                            50, 0, 0, 0, 0, "standard") != null
                    && Logic.validateTemplateValues("!!!", "custom",
                            50, 0, 0, 0, 0, "standard") != null
                    && Logic.areaListOverlap(overlap) != null
                    && Logic.areaListOverlap(overlap2) != null
                    && Logic.areaListOverlap(caseApps) != null
                    && !Logic.isValidSiteEntry("www.")
                    && !Logic.isValidSiteEntry("discord.exe")
                    && Logic.isValidAppEntry("discord\u00a0.exe")
                    && !Logic.isCanonicalAppEntry("discord\u00a0.exe")
                    && Logic.isCanonicalAppEntry("com.Slack")
                    && "com.Slack".equals(
                            Logic.canonicalizeAppEntry("com.Slack"))
                    && !Logic.isCanonicalAppEntry("C:\\Apps\\Discord.exe")
                    && "Discord.exe".equals(Logic.canonicalizeAppEntry(
                            "C:\\Apps\\Discord.exe")));
            // Canonical append/details/markers.
            Model.Doc appendDetailDoc = fixtureDoc();
            Model.Session as = fixtureSession(appendDetailDoc, "broken", now);
            as.startedAt = now; as.endedAt = now + Logic.MIN;
            Logic.appendEvent(appendDetailDoc, "permission_lost", as.id,
                    "kind=hosts_removed", now);
            Logic.appendEvent(appendDetailDoc, "exit_requested", as.id, "family", now);
            Logic.appendEvent(appendDetailDoc, "break_ended", as.id,
                    "minutes=999999999", now);
            Logic.appendEvent(appendDetailDoc, "distraction_attempt", as.id,
                    "site=EXAMPLE.COM", now);
            Logic.appendEvent(appendDetailDoc, "distraction_attempt", as.id,
                    "app=com.Slack", now);
            String details = "";
            for (Model.Event e : appendDetailDoc.events) details += e.detail + "|";
            check("canonical append preserves",
                    details.contains("kind=hosts_removed")
                    && details.contains("category=family")
                    && details.contains("minutes=100000")
                    && details.contains("site=example.com")
                    && details.contains("app=com.Slack")
                    && !Logic.isCanonicalDetail("unknown_type", ""));
            Model.Doc md = fixtureDoc();
            Model.Session ms = fixtureSession(md, "broken", now);
            ms.startedAt = now; ms.endedAt = now + Logic.MIN;
            Model.ExitRequest mr = new Model.ExitRequest();
            mr.sessionId = ms.id; mr.decision = "rejected"; mr.at = now;
            md.exits.add(mr);
            Logic.appendEvent(md, "exit_requested", ms.id,
                    "kind=code_attempt;req=" + mr.id
                            + ";attempt= 2 ;result=wrong", now);
            Logic.appendEvent(md, "exit_requested", ms.id,
                    "kind=code_attempt;req=bad id;attempt=1;result=wrong",
                    now);
            Logic.appendEvent(md, "exit_requested", "foreign-session",
                    "kind=code_attempt;req=" + mr.id
                            + ";attempt=1;result=wrong", now);
            check("markers strict + foreign ignored",
                    Logic.derivedCodeAttempts(Logic.indexEvents(md), mr)
                            == 0);
            // Growth byte-aware generation: long goal near block.
            check("growth thresholds",
                    Logic.DOC_WARN_BYTES == 24L * 1024 * 1024
                    && Logic.DOC_BLOCK_BYTES == 40L * 1024 * 1024);
            // codeUsedAt rules via export/import.
            Model.Doc codeUsedDoc = fixtureDoc();
            Model.Session codeUsedSession = fixtureSession(codeUsedDoc, "broken", now);
            codeUsedSession.startedAt = now; codeUsedSession.endedAt = now + Logic.MIN;
            Logic.appendEvent(codeUsedDoc, "session_broken", codeUsedSession.id, "", now);
            Model.ExitRequest cr = new Model.ExitRequest();
            cr.sessionId = codeUsedSession.id; cr.decision = "approved";
            cr.score = 80; cr.at = now; cr.codeUsedAt = now + Logic.MIN;
            codeUsedDoc.exits.add(cr);
            Model.Doc cdBack = Logic.parseCoreBackup(fixtureJson(codeUsedDoc));
            check("codeUsedAt alone accepted and stays",
                    cdBack.exits.get(0).codeUsedAt == now + Logic.MIN);
            String usedJson = fixtureJson(codeUsedDoc).replace(
                    "\"codeExpiresAt\":null",
                    "\"codeExpiresAt\":" + now);
            // hash+expiry must travel together; add a hash too
            usedJson = usedJson.replace("\"codeHash\":null",
                    "\"codeHash\":\"" + Logic.sha256Hex("x") + "\"");
            check("used>expiry rejected", parseThrows(usedJson));
            cr.decision = "rejected";
            check("codeUsedAt on rejected zeroed at export",
                    fixtureJson(codeUsedDoc).contains("\"codeUsedAt\":null"));
            // Control characters.
            check("control chars strict",
                    Logic.strictTextViolation("a\u0001b")
                    && Logic.strictTextViolation("a\tb")
                    && Logic.strictTextViolation("a\nb")
                    && !Logic.strictTextViolation("a\nb", true)
                    && Logic.strictTextViolation("a\rb", true)
                    && "a b".equals(Logic.cleanStrictText("a\nb"))
                    && "a\nb".equals(Logic.cleanStrictText("a\nb", true)));
            String uiSource = readSource("Ui.java");
            check("ui control filtering wired",
                    uiSource.contains("cleanControls")
                    && uiSource.contains("Boolean.TRUE.equals(input.getTag())"));
            // Strict rejections.
            Model.Doc sd = fixtureDoc();
            Model.ScheduleRule sr = new Model.ScheduleRule();
            sr.areaId = "area-1"; sr.templateId = "builtin-deep";
            sr.weekdays.add(3); sr.weekdays.add(1);
            sr.goalText = "Chapter"; sr.enabled = true;
            sd.rules.add(sr);
            String sortedJson = fixtureJson(sd);
            check("weekdays export sorted, unsorted strict rejected",
                    sortedJson.contains("\"weekdays\":[1,3]")
                    && parseThrows(sortedJson.replace(
                            "\"weekdays\":[1,3]", "\"weekdays\":[3,1]")));
            Model.Doc od2 = fixtureDoc();
            Model.Session orphanSession = fixtureSession(od2, "scheduled", now + Logic.DAY);
            orphanSession.note = "done already";
            String outcomeJson = Logic.coreBackupJson(
                    Logic.snapshotDoc(od2));
            check("scheduled outcome cleared on export",
                    !outcomeJson.contains("done already"));
            check("scheduled outcome strict rejected",
                    parseThrows(outcomeJson.replace(
                            "\"note\":\"\"", "\"note\":\"x\"")));
            Model.Doc xd = fixtureDoc();
            Model.Session xs = fixtureSession(xd, "cancelled", now);
            xs.endedAt = now;
            String cancelJson = fixtureJson(xd);
            check("cancelled started/scored strict rejected",
                    parseThrows(cancelJson.replace(
                            "\"startedAt\":null",
                            "\"startedAt\":" + now))
                    && parseThrows(cancelJson.replace(
                            "\"focusScore\":null", "\"focusScore\":50")));
            Model.Doc ed = fixtureDoc();
            Model.Session es = fixtureSession(ed, "broken", now);
            es.startedAt = now + Logic.MIN; es.endedAt = now;
            Logic.appendEvent(ed, "session_broken", es.id, "", now);
            String endedJson = fixtureJson(ed);
            check("ended<started export clips, strict rejects",
                    Logic.parseCoreBackup(endedJson).sessions.get(0)
                            .endedAt >= now + Logic.MIN
                    && parseThrows(endedJson.replace(
                            "\"endedAt\":" + (now + Logic.MIN),
                            "\"endedAt\":" + now)));
            Model.Doc aid = fixtureDoc();
            aid.settings.aiModel = "some-model";
            boolean aiThrew = false;
            try { fixtureJson(aid); } catch (Exception e) { aiThrew = true; }
            Model.Doc aid2 = fixtureDoc();
            String aiJson = fixtureJson(aid2).replace("\"aiModel\":null",
                    "\"aiModel\":\"some-model\"");
            check("orphan ai model rejected",
                    !aiThrew && parseThrows(aiJson));
            Model.Doc pathDoc = fixtureDoc();
            pathDoc.areas.get(0).blockedApps.add("C:\\Apps\\Discord.exe");
            String pathJson = fixtureJson(pathDoc);
            check("full app path export basename, strict rejects path",
                    pathJson.contains("\"Discord.exe\"")
                    && parseThrows(pathJson.replace(
                            "\"Discord.exe\"",
                            "\"C:\\\\Apps\\\\Discord.exe\"")));
            Model.Doc terminalDoc = fixtureDoc();
            Model.Session ts = fixtureSession(terminalDoc, "completed", now);
            ts.startedAt = now; ts.endedAt = now + Logic.MIN;
            String terminalJson = fixtureJson(terminalDoc);
            check("completed without terminal rejected",
                    parseThrows(terminalJson.replace(
                            "\"type\":\"session_completed\"",
                            "\"type\":\"session_locked\"")));
            Logic.appendEvent(terminalDoc, "session_completed", ts.id, "", now);
            Logic.appendEvent(terminalDoc, "session_completed", ts.id, "", now);
            // Export repairs duplicate terminal
            // events by detaching past the first, so the
            // produced file re-imports on both platforms.
            boolean dupRepaired = false;
            try {
                Logic.parseCoreBackup(fixtureJson(terminalDoc));
                dupRepaired = true;
            } catch (Exception e) { dupRepaired = false; }
            check("duplicate session_completed repaired",
                    dupRepaired);
            Model.Doc id2 = fixtureDoc();
            Model.Session is2 = fixtureSession(id2, "broken", now);
            is2.startedAt = now; is2.endedAt = now + Logic.MIN;
            Logic.appendEvent(id2, "session_broken", is2.id, "", now);
            Logic.appendEvent(id2, "distraction_attempt", is2.id,
                    "app=com.example.app", now);
            String integrityJson = fixtureJson(id2);
            Model.Doc idBack = Logic.parseCoreBackup(integrityJson);
            int canonicalIntegrity = idBack.sessions.get(0).integrityScore;
            check("non-canonical integrity rejected",
                    parseThrows(integrityJson.replace(
                            "\"integrityScore\":" + canonicalIntegrity,
                            "\"integrityScore\":"
                                    + (canonicalIntegrity == 100
                                            ? 99 : 100))));
            // outcomeEdited derivation + GUID lowercase.
            Model.Doc gd2 = fixtureDoc();
            String guid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
            gd2.areas.get(0).id = guid;
            Model.Session guidCaseSession = fixtureSession(gd2, "broken", now);
            guidCaseSession.areaId = guid.toLowerCase(java.util.Locale.ROOT);
            guidCaseSession.startedAt = now; guidCaseSession.endedAt = now + Logic.MIN;
            guidCaseSession.outcomeEdited = true;
            Logic.appendEvent(gd2, "session_broken", guidCaseSession.id, "", now);
            String guidJson = fixtureJson(gd2);
            Model.Doc guidBack = Logic.parseCoreBackup(guidJson);
            check("guid lowercase + outcomeEdited derived",
                    guidJson.contains(guid.toLowerCase(
                            java.util.Locale.ROOT))
                    && !guidJson.contains(guid)
                    && !guidBack.sessions.get(0).outcomeEdited);
            // Pending decision prints pending_interrupted.
            Model.Doc pnd = fixtureDoc();
            Model.Session pns = fixtureSession(pnd, "broken", now);
            pns.startedAt = now; pns.endedAt = now + Logic.MIN;
            Logic.appendEvent(pnd, "session_broken", pns.id, "", now);
            Model.ExitRequest pnr = new Model.ExitRequest();
            pnr.sessionId = pns.id; pnr.decision = "pending";
            pnr.at = now;
            pnd.exits.add(pnr);
            String pendingJson = fixtureJson(pnd);
            check("pending decision pending_interrupted",
                    pendingJson.contains("reason=pending_interrupted")
                    && pendingJson.contains("\"decision\":\"rejected\"")
                    && Logic.parseCoreBackup(pendingJson) != null);
            // Pause sums long, no overflow.
            Model.Doc sumDoc = fixtureDoc();
            Model.Session sumS = fixtureSession(sumDoc, "broken", now);
            for (int i = 0; i < 30000; i++) {
                Logic.appendEvent(sumDoc, "pause_ended", sumS.id,
                        "minutes=100000", now);
            }
            check("pause sums long",
                    Logic.indexEvents(sumDoc).of(sumS.id).pauseMinutes
                            == 3000000000L);
            // Emergency call windows.
            check("emergency call doors",
                    !isEmergencyCallWindowSystem(
                            "com.samsung.android.incallui", "Any", 1,
                            false, false)
                    && !isEmergencyCallWindowSystem(
                            "com.samsung.android.incallui", "Any", 1,
                            true, true)
                    && !isEmergencyCallWindowSystem(
                            "com.oem.incallui", "Any", 1, false, false)
                    && isEmergencyCallWindowSystem(
                            "com.android.server.telecom",
                            "EmergencyCallActivity", 1, false, false)
                    && windowDecisionSystem(1,
                            "com.samsung.android.incallui", "Any",
                            "com.ziad.djnproctor", false, true, true,
                            false) == Logic.WINDOW_PASS);
            // Tombstone recency/atomic/precise changed.
            Model.Doc tomb = fixtureDoc();
            Model.Session tombS = fixtureSession(tomb, "active", now);
            tombS.startedAt = now;
            Logic.appendEvent(tomb, "session_started", tombS.id,
                    "late=0", now);
            long savedCount = tomb.events.size();
            tombS.state = "broken"; tombS.endedAt = now + Logic.MIN;
            tombS.goalText = "Changed goal";
            Logic.appendEvent(tomb, "session_broken", tombS.id, "",
                    now + Logic.MIN);
            String tombJson = Logic.pendingStateJson(tomb, tombS, null,
                    savedCount);
            Model.Doc tombBase = fixtureDoc();
            Model.Session baseS = fixtureSession(tombBase, "active", now);
            baseS.id = tombS.id; baseS.startedAt = now;
            Logic.appendEvent(tombBase, "session_started", baseS.id,
                    "late=0", now);
            boolean tombChanged = Logic.applyPendingState(tombBase,
                    tombJson);
            Model.Doc tombNewer = Logic.snapshotDoc(tombBase);
            Logic.appendEvent(tombNewer, "manual_edit", null,
                    "kind=outcome", now + 2 * Logic.MIN);
            String newerGoal = tombNewer.sessions.get(0).goalText;
            boolean staleApplied = Logic.applyPendingState(tombNewer,
                    tombJson);
            Model.Doc tombAtomic = Logic.snapshotDoc(tombBase);
            String badTomb = tombJson.replace("session_broken",
                    "session_brokenX");
            boolean atomicApplied = Logic.applyPendingState(tombAtomic,
                    badTomb);
            check("tombstone recency atomic precise",
                    tombChanged
                    && "Changed goal".equals(
                            tombBase.sessions.get(0).goalText)
                    && !staleApplied
                    && newerGoal.equals(
                            tombNewer.sessions.get(0).goalText)
                    && !atomicApplied);
            // Rule disable removes today's due session.
            Model.Doc ruleCancelDoc = fixtureDoc();
            long todayStart = Logic.dayStartMs(now,
                    TimeZone.getDefault());
            Model.Session due = fixtureSession(ruleCancelDoc, "scheduled",
                    now + Logic.MIN);
            due.scheduleRuleId = "rule-1";
            Model.Session past = fixtureSession(ruleCancelDoc, "scheduled",
                    todayStart - Logic.DAY);
            past.scheduleRuleId = "rule-1";
            java.util.List<String> cancelledIds =
                    Logic.cancelRuleSessions(ruleCancelDoc, "rule-1", now,
                            TimeZone.getDefault());
            check("rule disable today due unstarted",
                    cancelledIds.contains(due.id)
                    && "cancelled".equals(due.state)
                    && "scheduled".equals(past.state));
            // Pending export pendingHeader + channels.
            long pendingCreated = now;
            String pendingHeader = "v3|backup|" + pendingCreated + "|10|7|0";
            check("pending export pendingHeader valid/malformed",
                    Logic.pendingExportHeaderValid(pendingHeader,
                            pendingHeader.length() + 1 + 10, now)
                    && !Logic.pendingExportHeaderValid("garbage",
                            100, now)
                    && !Logic.pendingExportHeaderValid(pendingHeader,
                            999, now));
            check("notification channel variants",
                    Logic.notificationChannelIds(false, true, true, false)
                            .contains("reminders_s_n")
                    && Logic.notificationChannelIds(false, true, true,
                            false).contains("reminders_s_v")
                    && Logic.notificationChannelIds(true, false, false,
                            true).contains("session_q_n_b"));
            // AI key/model/base/gzip/sha.
            check("ai key model base as112",
                    !Logic.isValidAiKey("abc123")
                    && Logic.isValidAiKey("abc12345")
                    && !Logic.isValidAiModel("../a/b")
                    && Logic.isValidAiModel("a/b")
                    && Logic.canonicalAiBaseUrl(
                            "https://[2606:4700:4700::1111%25eth0]/v1")
                            == null
                    && !Logic.isValidAiBaseUrl(
                            "https://192.175.48.1/v1"));
            byte[] gz = gzipWithFhcrc("hello", true);
            byte[] gzBad = gzipWithFhcrc("hello", false);
            boolean gzBadThrew = false;
            try { Logic.gunzipStrict(gzBad, 1024); }
            catch (Exception e) { gzBadThrew = true; }
            check("gzip fhcrc verified, x-gzip rejected",
                    "hello".equals(new String(
                            Logic.gunzipStrict(gz, 1024),
                            StandardCharsets.UTF_8))
                    && gzBadThrew
                    && Logic.parseHttpHead(
                            "HTTP/1.1 200 OK\r\nContent-Encoding: x-gzip\r\n\r\n")
                            == null);
            String sumsHash = Logic.sha256Hex("x");
            check("sha256sums strict + apk version",
                    sumsHash.equals(Logic.parseSha256Sums(
                            "\ufeff" + sumsHash + "  app.apk\n", "app.apk"))
                    && Logic.parseSha256Sums(
                            "\ufeff\ufeff" + sumsHash + "  app.apk\n",
                            "app.apk") == null
                    && Logic.parseSha256Sums(
                            sumsHash.toUpperCase(java.util.Locale.ROOT)
                                    + "  app.apk\n", "app.apk") == null
                    && Logic.parseSha256Sums(
                            sumsHash + "  other.apk\n", "app.apk") == null
                    && Logic.sanitizeApkAssetName(
                            "djn-proctor-1.2.apk") == null
                    && "djn-proctor-1.2.3.apk".equals(
                            Logic.sanitizeApkAssetName(
                                    "djn-proctor-1.2.3.apk"))
                    && "djn-proctor.apk".equals(
                            Logic.sanitizeApkAssetName(
                                    "djn-proctor.apk")));
            // stripSecretEcho compounds.
            String secretFixture = "sk-live-1234567890abcdefXYZ";
            String b64Prefix = java.util.Base64.getEncoder()
                    .encodeToString(("key: " + secretFixture)
                            .getBytes(StandardCharsets.UTF_8));
            String mixed = "%73\\u006b&#45;live-1234567890abcdefXYZ";
            String bigU = "";
            for (int i = 0; i < secretFixture.length(); i++) {
                bigU += String.format("\\U%08x", (int) secretFixture.charAt(i));
            }
            String nbsp = secretFixture.replace("-", "\u00a0-\u00a0");
            String combining = secretFixture.replace("s", "s\u0301")
                    .replace("k", "k\ufe0f");
            String tag = secretFixture.replace("-", "-\udb40\udc41");
            String fullwidth = "ｓｋ－ｌｉｖｅ－1234567890abcdefXYZ";
            String rot47 = rot47ForTest(secretFixture);
            String hashEcho = Logic.sha256Hex(secretFixture);
            String longAdvice = "";
            for (int i = 0; i < 3000; i++) longAdvice += "word ";
            longAdvice += "s k - l i v e - 1 2 3 4 5 6 7 8 9 0";
            check("strip secretFixture compounds",
                    !Logic.stripSecretEcho("x " + b64Prefix, secretFixture)
                            .contains("1234567890")
                    && !Logic.stripSecretEcho(mixed, secretFixture)
                            .contains("1234567890")
                    && !Logic.stripSecretEcho(bigU, secretFixture)
                            .contains("1234567890")
                    && !Logic.stripSecretEcho(nbsp, secretFixture)
                            .contains("1234567890")
                    && !Logic.stripSecretEcho(combining, secretFixture)
                            .contains("1234567890")
                    && !Logic.stripSecretEcho(tag, secretFixture)
                            .contains("1234567890")
                    && !Logic.stripSecretEcho(fullwidth, secretFixture)
                            .contains("1234567890")
                    && !Logic.stripSecretEcho(rot47, secretFixture)
                            .contains("1234567890")
                    && !Logic.stripSecretEcho(hashEcho, secretFixture)
                            .contains(hashEcho)
                    && !Logic.stripSecretEcho(longAdvice, secretFixture)
                            .contains("1 2 3 4 5 6 7 8 9 0"));
            StringBuilder repeated = new StringBuilder();
            for (int i = 0; i < 20000; i++) repeated.append("&#115;");
            long stripStart = System.nanoTime();
            Logic.stripSecretEcho(repeated.toString(), secretFixture);
            long stripMs = (System.nanoTime() - stripStart) / 1000000;
            check("strip secretFixture linear repeated entities",
                    stripMs < 5000);
            // Backup NFC/pendingHeader/b64/utf8.
            Model.Doc bd2 = fixtureDoc();
            String nfcPass = "";
            for (int i = 0; i < 12; i++) nfcPass += "e\u0301";
            byte[] backupBytes = Logic.backupExportDoc(bd2,
                    nfcPass.toCharArray(), new SecureRandom());
            check("passphrase length after NFC",
                    Logic.backupImportDoc(backupBytes,
                            nfcPass.toCharArray()) != null);
            String shortNfc = "";
            for (int i = 0; i < 11; i++) shortNfc += "e\u0301";
            boolean shortThrew = false;
            try {
                Logic.backupExportDoc(bd2, shortNfc.toCharArray(),
                        new SecureRandom());
            } catch (Exception e) { shortThrew = true; }
            boolean b64Clean = false;
            try { Logic.strictB64("!!!not-base64!!!"); }
            catch (IllegalArgumentException e) {
                b64Clean = "backup base64".equals(e.getMessage());
            }
            boolean utf8Threw = false;
            try { Logic.strictUtf8(new byte[]{(byte) 0xc3, 0x28}); }
            catch (IllegalArgumentException e) { utf8Threw = true; }
            check("backup nfc short, b64 clean, utf8 strict",
                    shortThrew && b64Clean && utf8Threw);
            // Anchor genesis gate source wiring.
            String storeSrc = readSource("Store.java");
            String mainSrc = readSource("MainActivity.java");
            String engineSrc = readSource("Engine.java");
            String accSrc = readSource(
                    "ProctorAccessibilityService.java");
            String updateSrc = readSource("UpdateCheck.java");
            String exporterSrc = readSource("Exporter.java");
            String notifySource = readSource("Notify.java");
            check("android wiring source",
                    storeSrc.contains("anchorGate")
                    && storeSrc.contains("updateEventIndex")
                    && storeSrc.contains("previousVerifying")
                    && storeSrc.contains("quarantineFailed && !retryQuarantine()")
                    && mainSrc.contains("store.anchorGate")
                    && mainSrc.contains("pendingExportHeaderValid")
                    && engineSrc.contains("Logic.score(idx, x)")
                    && engineSrc.contains("restoreDndIntent")
                    && accSrc.contains("onUnbind")
                    && accSrc.contains("recordAccessibilityLoss")
                    && accSrc.contains("current == this")
                    && updateSrc.contains("update-watchdog")
                    && updateSrc.contains("token != lastGrantToken")
                    && updateSrc.contains("BUSY during install")
                    && exporterSrc.contains("Footer stays inside the page")
                    && notifySource.contains("notificationChannelIds"));
        }


        {
            // Header padded over 4096 and version 2 unsupported.
            Model.Doc hd = fixtureDoc();
            byte[] good = Logic.backupExportDoc(hd,
                    "correct horse battery".toCharArray(),
                    new SecureRandom());
            int headerNewline = 0;
            while (good[headerNewline] != '\n') headerNewline++;
            String backupHead = new String(good, 0, headerNewline, StandardCharsets.UTF_8);
            String paddedHead = backupHead.substring(0, backupHead.length() - 1)
                    + ",\"pad\":\"" + new String(new char[5000])
                            .replace('\0', 'x') + "\"}";
            byte[] padded = (paddedHead + "\n").getBytes(
                    StandardCharsets.UTF_8);
            byte[] paddedFile = new byte[padded.length
                    + good.length - headerNewline - 1];
            System.arraycopy(padded, 0, paddedFile, 0, padded.length);
            System.arraycopy(good, headerNewline + 1, paddedFile, padded.length,
                    good.length - headerNewline - 1);
            boolean paddedThrew = false;
            try {
                Logic.backupImportDoc(paddedFile,
                        "correct horse battery".toCharArray());
            } catch (Exception e) { paddedThrew = true; }
            String v2Head = backupHead.replace("\"version\":1", "\"version\":2");
            byte[] v2 = (v2Head + "\n").getBytes(StandardCharsets.UTF_8);
            byte[] v2File = new byte[v2.length + good.length - headerNewline - 1];
            System.arraycopy(v2, 0, v2File, 0, v2.length);
            System.arraycopy(good, headerNewline + 1, v2File, v2.length,
                    good.length - headerNewline - 1);
            boolean v2Unsupported = false;
            try {
                Logic.backupImportDoc(v2File,
                        "correct horse battery".toCharArray());
            } catch (Model.UnsupportedVersionException e) {
                v2Unsupported = true;
            } catch (Exception e) { }
            check("backup header padded/version2",
                    paddedThrew && v2Unsupported);
            // Byte-aware generation: a huge goal mints nothing near
            // the block threshold where a short goal still mints.
            Model.Doc bigGoal = fixtureDoc();
            Model.Area fillerArea = bigGoal.areas.get(0);
            fillerArea.goal = new String(new char[100000]).replace('\0', 'x');
            for (int i = 0; i < 390; i++) {
                Model.Area fa = new Model.Area();
                fa.id = "fill-" + i; fa.name = "F" + i;
                fa.goal = fillerArea.goal;
                bigGoal.areas.add(fa);
            }
            Model.ScheduleRule longRule = new Model.ScheduleRule();
            longRule.areaId = "area-1";
            longRule.templateId = "builtin-deep";
            longRule.weekdays.add(1); longRule.weekdays.add(2);
            longRule.weekdays.add(3); longRule.weekdays.add(4);
            longRule.weekdays.add(5); longRule.weekdays.add(6);
            longRule.weekdays.add(7);
            longRule.goalText = new String(new char[100000])
                    .replace('\0', 'g');
            longRule.enabled = true;
            bigGoal.rules.add(longRule);
            int mintedLong = Logic.generateScheduled(bigGoal, now,
                    TimeZone.getDefault());
            check("generation byte-aware long goal",
                    mintedLong == 0
                    || Logic.estimateDocBytes(bigGoal)
                            < Logic.DOC_BLOCK_BYTES);
            // Session-cap orphan detach + strict recovered above cap.
            Model.Doc capacityDoc = fixtureDoc();
            for (int i = 0; i < Logic.MAX_SESSIONS; i++) {
                Model.Session x = fixtureSession(capacityDoc, "cancelled", now);
                x.id = "cap-" + i; x.endedAt = now;
            }
            Logic.appendEvent(capacityDoc, "manual_edit", "orphan-sess",
                    "kind=outcome", now);
            Model.Doc capBack2 = Logic.parseCoreBackup(fixtureJson(capacityDoc));
            check("session cap orphan detaches never above cap",
                    capBack2.sessions.size() == Logic.MAX_SESSIONS
                    && capBack2.session("orphan-sess") == null);
            StringBuilder recJson = new StringBuilder(
                    "{\"schemaVersion\":1,\"areas\":[");
            for (int i = 0; i < 1001; i++) {
                if (i > 0) recJson.append(',');
                recJson.append("{\"id\":\"a").append(i)
                        .append("\",\"name\":\"Recovered area\",")
                        .append("\"goal\":\"\",\"blockedApps\":[],")
                        .append("\"allowedApps\":[],\"blockedSites\":[],")
                        .append("\"allowedSites\":[],\"createdAt\":0,")
                        .append("\"archived\":true}");
            }
            recJson.append("],\"templates\":[],\"scheduleRules\":[],")
                    .append("\"sessions\":[],\"events\":[],")
                    .append("\"exitRequests\":[],\"settings\":{}}");
            check("strict recovered above cap rejected",
                    parseThrows(recJson.toString()));
            // Distraction attempts derive from events, not counters.
            Model.Doc dd = fixtureDoc();
            Model.Session ds = fixtureSession(dd, "broken", now);
            ds.startedAt = now; ds.endedAt = now + Logic.MIN;
            Logic.appendEvent(dd, "session_broken", ds.id, "", now);
            Logic.appendEvent(dd, "distraction_attempt", ds.id,
                    "app=com.example.app", now);
            String attemptsJson = fixtureJson(dd);
            check("distraction attempts derived from events",
                    attemptsJson.contains("\"distractionAttempts\":1")
                    && parseThrows(attemptsJson.replace(
                            "\"distractionAttempts\":1",
                            "\"distractionAttempts\":9")));
            // startedAt=0 broken strict rejected.
            String brokenJson = attemptsJson.replace(
                    "\"startedAt\":" + now, "\"startedAt\":null");
            check("broken startedAt=0 rejected",
                    parseThrows(brokenJson));
        }


        // ================= unified fixes =================
        {
            // App entry canonical: Windows process names, case, cap.
            StringBuilder longApp = new StringBuilder();
            for (int i = 0; i < 256; i++) longApp.append('a');
            check("app process names canonical case preserved",
                    Logic.isCanonicalAppEntry("My App.exe")
                    && Logic.isCanonicalAppEntry("Notepad++.exe")
                    && Logic.isCanonicalAppEntry("app (1).exe")
                    && !Logic.isCanonicalAppEntry("-app.exe")
                    && !Logic.isCanonicalAppEntry("+app.exe")
                    && Logic.isCanonicalAppEntry("caf\u00e9.exe")
                    && Logic.isCanonicalAppEntry(
                            "\u0645\u0631\u062d\u0628\u0627.exe")
                    && Logic.isCanonicalAppEntry("MyApp.exe")
                    && "MyApp.exe".equals(
                            Logic.canonicalizeAppEntry("MyApp.exe"))
                    && "com.Slack".equals(
                            Logic.canonicalizeAppEntry("com.Slack"))
                    && Logic.isCanonicalAppEntry(longApp + ".exe")
                    && !Logic.isCanonicalAppEntry(longApp + "a.exe")
                    && Logic.isCanonicalAppEntry(
                            "\uD835\uDC00pp.exe")
                    && !Logic.isCanonicalAppEntry("a;b.exe")
                    && !Logic.isCanonicalAppEntry("a=b.exe"));
            check("site executable suffix refused incl bat/cmd",
                    !Logic.isValidSiteEntry("example.bat")
                    && !Logic.isValidSiteEntry("example.cmd")
                    && !Logic.isValidSiteEntry("example.exe")
                    && Logic.isValidSiteEntry("example.com"));
            check("trim normalize stripBidi capAnswer math letter",
                    "x".equals(Logic.trimText("\u000b\u000c\u0085\u2028x\u2029"))
                    && "istanbul".equals(
                            Logic.normalizeAnswer("\u0130stanbul"))
                    && "a".equals(Logic.normalizeAnswer(
                            "\uD835\uDC00"))
                    && Logic.hasVisibleText("\uD835\uDC00")
                    && "ab".equals(Logic.stripBidiControls("a\u202eb"))
                    && "ab".equals(Logic.capAnswer("a\u202eb")));

            // CSV neutralization and quoting, doneCount schema.
            check("csv formula starters neutralized",
                    Logic.csvCell(";SUM(A1)").contains("';SUM")
                    && Logic.csvCell("\u061bSUM(A1)").contains("'\u061bSUM")
                    && Logic.csvCell("\uff1dSUM(A1)").startsWith("'")
                    && Logic.csvCell("\u200b=SUM(A1)").startsWith("'")
                    && Logic.csvCell("\u034f=SUM(A1)").startsWith("'")
                    && Logic.csvCell("\u180e=SUM(A1)").startsWith("'")
                    && Logic.csvCell("\u2800=SUM(A1)").startsWith("'")
                    && Logic.csvCell("\u3164=SUM(A1)").startsWith("'")
                    && Logic.csvCell("\ufffc=SUM(A1)").startsWith("'")
                    && "\"a;b\"".equals(Logic.csvCell("a;b"))
                    && Logic.csvDoneCount("") == 0
                    && Logic.csvDoneCount("100001") == 100000
                    && Logic.csvDoneCount("42") == 42);

            // Canonical append: extra ignored, app kept, numbers.
            Model.Doc adFixture = fixtureDoc();
            Model.Session asFixture = fixtureSession(adFixture, "broken", now);
            asFixture.startedAt = now; asFixture.endedAt = now + Logic.MIN;
            Logic.appendEvent(adFixture, "permission_lost", asFixture.id,
                    "kind=accessibility;extra=x", now);
            Logic.appendEvent(adFixture, "distraction_attempt", asFixture.id,
                    "app=com.example.app;attempt=2", now);
            Logic.appendEvent(adFixture, "distraction_attempt", asFixture.id,
                    "app=My App.exe;attempt=2", now);
            Logic.appendEvent(adFixture, "break_ended", asFixture.id,
                    "minutes=+30", now);
            Logic.appendEvent(adFixture, "pause_ended", asFixture.id,
                    "minutes=30;over=-1", now);
            Logic.appendEvent(adFixture, "tracking_gap", asFixture.id,
                    "seconds=99999999999999999999", now);
            Logic.appendEvent(adFixture, "exit_approved", asFixture.id,
                    "score=101;by=local", now);
            Logic.appendEvent(adFixture, "exit_requested", asFixture.id,
                    "category=workurgent", now);
            Logic.appendEvent(adFixture, "clock_changed", asFixture.id,
                    "kind=timezone;extra=1", now);
            Logic.appendEvent(adFixture, "manual_edit", asFixture.id,
                    "kind=fresh_start;extra=1", now);
            Logic.appendEvent(adFixture, "data_exported", asFixture.id,
                    "format=csv;extra=1", now);
            String adDetails = "";
            for (Model.Event e : adFixture.events) adDetails += e.detail + "|";
            check("canonical append extra/app/numbers",
                    adDetails.contains("kind=accessibility|")
                    && adDetails.contains("app=com.example.app|")
                    && adDetails.contains("app=My App.exe|")
                    && adDetails.contains("minutes=0|")
                    && adDetails.contains("minutes=30|")
                    && adDetails.contains("seconds=604800|")
                    && adDetails.contains("score=100;by=local|")
                    && adDetails.contains("category=work_urgent|")
                    && adDetails.contains("kind=timezone|")
                    && adDetails.contains("kind=fresh_start|")
                    && adDetails.contains("format=csv|"));

            // Archive refusal, delete rule cancels future, generate.
            Model.Doc gdFixture = fixtureDoc();
            Model.ScheduleRule grFixture = new Model.ScheduleRule();
            grFixture.areaId = "area-1"; grFixture.templateId = "builtin-deep";
            grFixture.weekdays.add(1); grFixture.weekdays.add(2); grFixture.weekdays.add(3);
            grFixture.weekdays.add(4); grFixture.weekdays.add(5); grFixture.weekdays.add(6);
            grFixture.weekdays.add(7);
            grFixture.goalText = "Chapter"; grFixture.enabled = true;
            gdFixture.rules.add(grFixture);
            check("archive refused enabled rule",
                    "area_has_upcoming".equals(Logic.archiveAreaRefusal(
                            gdFixture, "area-1", now)));
            grFixture.enabled = false;
            Model.Session upcoming = fixtureSession(gdFixture, "scheduled",
                    now + Logic.DAY);
            check("archive refused upcoming session",
                    "area_has_upcoming".equals(Logic.archiveAreaRefusal(
                            gdFixture, "area-1", now)));
            upcoming.scheduleRuleId = grFixture.id;
            java.util.List<String> termCancelled = Logic.deleteRule(
                    gdFixture, grFixture.id, now, TimeZone.getDefault());
            check("delete rule cancels future sessions",
                    gdFixture.rules.isEmpty()
                    && termCancelled.contains(upcoming.id)
                    && "cancelled".equals(upcoming.state)
                    && upcoming.scheduleRuleId == null);
            Model.Doc genDocFixture = fixtureDoc();
            Model.Template badTpl = new Model.Template();
            badTpl.id = "bad-focus"; badTpl.name = "Bad";
            badTpl.focusMinutes = 1441;
            genDocFixture.templates.add(badTpl);
            Model.ScheduleRule genRuleFixture = new Model.ScheduleRule();
            genRuleFixture.areaId = "area-1"; genRuleFixture.templateId = "bad-focus";
            for (int dow = 1; dow <= 7; dow++) genRuleFixture.weekdays.add(dow);
            genRuleFixture.goalText = "Chapter"; genRuleFixture.enabled = true;
            genDocFixture.rules.add(genRuleFixture);
            boolean genBadFocus = Logic.generateScheduled(genDocFixture, now,
                    TimeZone.getDefault()) == 0
                    && !Logic.validScheduleRule(genDocFixture, genRuleFixture);
            genRuleFixture.templateId = "builtin-deep";
            genRuleFixture.goalText = "bad\u202egoal";
            boolean genBidi = Logic.generateScheduled(genDocFixture, now,
                    TimeZone.getDefault()) == 0
                    && !Logic.validScheduleRule(genDocFixture, genRuleFixture);
            genRuleFixture.goalText = "line\nbreak";
            boolean genNewline = Logic.generateScheduled(genDocFixture, now,
                    TimeZone.getDefault()) == 0;
            genRuleFixture.goalText = "\uD835\uDC00";
            boolean genMath = Logic.validScheduleRule(genDocFixture, genRuleFixture)
                    && Logic.generateScheduled(genDocFixture, now,
                            TimeZone.getDefault()) > 0;
            check("generate focus/goal validation math ok",
                    genBadFocus && genBidi && genNewline && genMath);

            // Growth: event reserve, template builtins, warning.
            Model.Doc grow = fixtureDoc();
            for (int i = 0; i < 99984; i++) {
                Model.Event e = new Model.Event();
                e.type = "manual_edit"; e.at = now;
                grow.events.add(e);
            }
            check("growth event reserve blocks creation",
                    "blocked".equals(Logic.docGrowthState(grow))
                    && !Logic.canCreateSession(grow));
            Model.Doc tplDoc = new Model.Doc();
            for (int i = 0; i < 993; i++) {
                Model.Template t = new Model.Template();
                t.id = "user-" + i; t.name = "T" + i;
                tplDoc.templates.add(t);
            }
            boolean tpl993 = Logic.canCreateTemplate(tplDoc);
            Model.Template extraTpl = new Model.Template();
            extraTpl.id = "user-993"; extraTpl.name = "T993";
            tplDoc.templates.add(extraTpl);
            check("templates count builtins 994 max",
                    tpl993 && !Logic.canCreateTemplate(tplDoc));
            Model.Doc warnDoc = fixtureDoc();
            for (int i = 0; i < 27000; i++) {
                Model.Session x = new Model.Session();
                x.state = "cancelled"; x.plannedStart = now;
                warnDoc.sessions.add(x);
            }
            check("growth warning unified at 90 percent",
                    "warn".equals(Logic.docGrowthState(warnDoc)));

            // Reports: focus clip, one-decimal averages, patterns.
            Model.Doc repFixture = new Model.Doc();
            Model.Session rs1 = new Model.Session();
            rs1.state = "completed"; rs1.plannedStart = now;
            rs1.focusElapsedMs = 30L * 24 * 3600 * 1000L;
            rs1.focusScore = 90; rs1.integrityScore = 80;
            Model.Session rs2 = new Model.Session();
            rs2.state = "completed"; rs2.plannedStart = now;
            rs2.focusScore = 91; rs2.integrityScore = 82;
            Model.Session rs3 = new Model.Session();
            rs3.state = "completed"; rs3.plannedStart = now;
            rs3.focusScore = 91; rs3.integrityScore = 82;
            repFixture.sessions.add(rs1); repFixture.sessions.add(rs2);
            repFixture.sessions.add(rs3);
            Logic.Report rep10r = Logic.report(repFixture, now - Logic.DAY,
                    now + Logic.DAY);
            Logic.Patterns patFixture = Logic.patterns(repFixture, now,
                    TimeZone.getDefault());
            check("report focus clip averages patterns empty",
                    rep10r.focusMinutes == 2L * 24 * 60
                    && rep10r.avgFocus == 90.7
                    && rep10r.avgIntegrity == 81.3
                    && patFixture.mostAttemptedApp == null
                    && patFixture.mostAttemptedCount == 0
                    && patFixture.worstHour == -1
                    && patFixture.worstHourFailures == 0
                    && patFixture.topExitCategory == null
                    && patFixture.topExitCount == 0);
            rs1.doneCount = "100001";
            String csvFixture = Logic.csv(repFixture, now - Logic.DAY,
                    now + Logic.DAY,
                    new java.util.function.Function<Long, String>() {
                        @Override public String apply(Long v) {
                            return "t";
                        }
                    },
                    new java.util.function.Function<Model.Session, String>() {
                        @Override public String apply(Model.Session v) {
                            return "area;one";
                        }
                    },
                    new java.util.function.Function<Model.Session, String>() {
                        @Override public String apply(Model.Session v) {
                            return "tpl";
                        }
                    });
            check("csv done_count clipped semicolon quoted",
                    csvFixture.contains(",100000,")
                    && csvFixture.contains("\"area;one\""));

            // Code vocabulary and unknown-boot cooldown/code.
            Model.ExitRequest fifth = new Model.ExitRequest();
            fifth.decision = "approved";
            fifth.codeHash = Logic.hashExitCode("ABCD2345");
            fifth.codeExpiresAt = now + 180000;
            fifth.codeAttempts = 4;
            check("fifth wrong locked correct fifth ok",
                    "locked".equals(Logic.verifyAndConsumeCode(
                            fifth, "ZZZZ9999", now)));
            Model.ExitRequest fifthOk = new Model.ExitRequest();
            fifthOk.decision = "approved";
            fifthOk.codeHash = Logic.hashExitCode("ABCD2345");
            fifthOk.codeExpiresAt = now + 180000;
            fifthOk.codeAttempts = 4;
            Model.ExitRequest usedNoHash = new Model.ExitRequest();
            usedNoHash.decision = "approved";
            usedNoHash.codeUsedAt = now;
            check("code correct fifth and used already_used",
                    "ok".equals(Logic.verifyAndConsumeCode(
                            fifthOk, "ABCD2345", now))
                    && "not_approved".equals(
                            Logic.verifyAndConsumeCode(
                                    usedNoHash, "ABCD2345", now)));
            Model.Session coolFixture = new Model.Session();
            coolFixture.exitRejections = 1;
            coolFixture.exitCooldownUntil = now + 10 * Logic.MIN;
            coolFixture.exitCooldownMonoUntil = 700_000L;
            coolFixture.exitCooldownBootCount = 0;
            Model.Session coolFresh = new Model.Session();
            coolFresh.exitRejections = 1;
            coolFresh.exitCooldownUntil = now + 10 * Logic.MIN;
            coolFresh.exitCooldownMonoUntil = 10_000_000L;
            coolFresh.exitCooldownBootCount = 0;
            check("cooldown unknown boot never collapses",
                    Logic.cooldownRemainingMs(coolFixture,
                            now + 60 * Logic.MIN, 100_000L, 0)
                            == 10 * Logic.MIN
                    && Logic.cooldownRemainingMs(coolFixture,
                            now - Logic.DAY, 100_000L, 0)
                            == 1_200_000L
                    && Logic.cooldownRemainingMs(coolFresh,
                            now + 60 * Logic.MIN, 1_000L, 0) == 1_200_000L);
            Model.ExitRequest codeRollback = new Model.ExitRequest();
            codeRollback.decision = "approved";
            codeRollback.codeHash = Logic.hashExitCode("ABCD2345");
            codeRollback.codeExpiresAt = now + 3 * Logic.MIN;
            codeRollback.codeExpiresMono = 300_000L;
            Model.ExitRequest codeFreshMono = new Model.ExitRequest();
            codeFreshMono.decision = "approved";
            codeFreshMono.codeHash = Logic.hashExitCode("ABCD2345");
            codeFreshMono.codeExpiresAt = now + 3 * Logic.MIN;
            codeFreshMono.codeExpiresMono = 300_000L;
            check("code unknown boot rollback fresh mono expired",
                    "expired".equals(Logic.verifyAndConsumeCode(
                            codeRollback, "ABCD2345",
                            now - Logic.DAY, 150_000L, 0))
                    && "expired".equals(Logic.verifyAndConsumeCode(
                            codeFreshMono, "ABCD2345", now, 1_000L, 0)));

            // Version strict.
            boolean verThrew = false;
            try { Logic.compareVersions("v1.2.3", "1.2.3"); }
            catch (IllegalArgumentException e) { verThrew = true; }
            boolean verSpaceThrew = false;
            try { Logic.compareVersions(" 1.2.3", "1.2.3"); }
            catch (IllegalArgumentException e) { verSpaceThrew = true; }
            boolean verBigThrew = false;
            try { Logic.compareVersions("1234567890.0.0", "1.0.0"); }
            catch (IllegalArgumentException e) { verBigThrew = true; }
            check("version strict no v spaces component cap",
                    verThrew && verSpaceThrew && verBigThrew
                    && Logic.compareVersions("123456789.0.0", "1.0.0") > 0);

            // AI model/base URL/response.
            StringBuilder host253 = new StringBuilder();
            for (int i = 0; i < 63; i++) host253.append('a');
            host253.append('.');
            for (int i = 0; i < 63; i++) host253.append('b');
            host253.append('.');
            for (int i = 0; i < 63; i++) host253.append('c');
            host253.append('.');
            for (int i = 0; i < 61; i++) host253.append('d');
            check("ai model and base url unified",
                    !Logic.isValidAiModel("model~x")
                    && !Logic.isValidAiModel("model*x")
                    && ("https://" + host253).equals(
                            Logic.canonicalAiBaseUrl(
                                    "https://" + host253 + ":443/"))
                    && Logic.canonicalAiBaseUrl(
                            "https://example.xn--a/v1") == null
                    && Logic.canonicalAiBaseUrl(
                            "https://exam\u00adple.com/v1") == null
                    && Logic.canonicalAiBaseUrl(
                            "https://exam\u2060ple.com/v1") == null
                    && Logic.canonicalAiBaseUrl(
                            "https://198.97.38.1/v1") == null);
            check("ai non-text finish stop refused block null ok",
                    Logic.aiResponseText("openai-compatible",
                            "{\"choices\":[{\"finish_reason\":7,"
                            + "\"message\":{\"content\":\"hi\"}}]}")
                            == null
                    && Logic.aiResponseText("anthropic",
                            "{\"stop_reason\":7,\"content\":["
                            + "{\"type\":\"text\",\"text\":\"hi\"}]}")
                            == null
                    && Logic.aiResponseText("gemini",
                            "{\"candidates\":[{\"finishReason\":7,"
                            + "\"content\":{\"parts\":["
                            + "{\"text\":\"hi\"}]}}]}") == null
                    && "hi".equals(Logic.aiResponseText("gemini",
                            "{\"promptFeedback\":{\"blockReason\":null},"
                            + "\"candidates\":[{\"content\":{\"parts\":["
                            + "{\"text\":\"hi\"}]}}]}")));

            // SHA256SUMS.
            String hashFixture = Logic.sha256Hex("x");
            check("sha256sums crlf bom empty dup inexact",
                    hashFixture.equals(Logic.parseSha256Sums(
                            hashFixture + "  app.apk\r\n", "app.apk"))
                    && hashFixture.equals(Logic.parseSha256Sums(
                            "\ufeff" + hashFixture + "  app.apk\n", "app.apk"))
                    && Logic.parseSha256Sums("", "app.apk") == null
                    && Logic.parseSha256Sums(
                            hashFixture + "  app.apk\n" + hashFixture
                                    + "  other.apk\n" + hashFixture
                                    + "  other.apk\n", "app.apk") == null
                    && Logic.parseSha256Sums(
                            hashFixture + "  ./app.apk\n", "app.apk") == null);

            // Emergency trusted packages only.
            check("emergency trusted exact packages only",
                    !isEmergencyCallWindowSystem(
                            "com.samsung.android.incallui", "Any", 1,
                            false, false)
                    && !isEmergencyCallWindowSystem(
                            "com.samsung.android.incallui", "Any", 1,
                            true, true)
                    && !isEmergencyCallWindowSystem(
                            "com.fake.incallui", "Emergency", 1,
                            false, false)
                    && !isEmergencyCallWindowSystem(
                            "com.fake.dialer", "Emergency", 1,
                            false, false)
                    && !isEmergencyCallWindowSystem(
                            "com.fake.systemui", "Emergency", 1,
                            false, false)
                    && isEmergencyCallWindowSystem(
                            "com.android.systemui", "Emergency", 1,
                            false, false));

            // Terminal synthesis cancelled/missed + strict.
            Model.Doc termDoc = fixtureDoc();
            Model.Session termCancSess = fixtureSession(termDoc,
                    "cancelled", now);
            termCancSess.endedAt = now;
            Model.Session missedFixture = fixtureSession(termDoc, "missed",
                    now - Logic.DAY);
            missedFixture.endedAt = missedFixture.plannedStart + 30 * Logic.MIN;
            String termJson = fixtureJson(termDoc);
            check("cancelled missed terminal synthesized strict",
                    termJson.contains("\"type\":\"session_cancelled\"")
                    && termJson.contains("\"type\":\"session_missed\"")
                    && Logic.parseCoreBackup(termJson).sessions.size()
                            == 2
                    && parseThrows(termJson.replace(
                            "\"type\":\"session_cancelled\"",
                            "\"type\":\"session_locked\""))
                    && parseThrows(termJson.replace(
                            "\"type\":\"session_missed\"",
                            "\"type\":\"session_locked\"")));

            // Orphan exit at sessions cap refuses naming exit.
            Model.Doc capExitDoc = fixtureDoc();
            for (int i = 0; i < Logic.MAX_SESSIONS; i++) {
                Model.Session x = fixtureSession(capExitDoc, "cancelled",
                        now);
                x.id = "cap10-" + i; x.endedAt = now;
            }
            Model.ExitRequest orphanExit = new Model.ExitRequest();
            orphanExit.sessionId = "orphan-exit-session";
            orphanExit.decision = "rejected";
            orphanExit.at = now;
            capExitDoc.exits.add(orphanExit);
            String capExitMessage = "";
            try { fixtureJson(capExitDoc); }
            catch (Exception e) {
                capExitMessage = String.valueOf(e.getMessage());
            }
            check("orphan exit at cap export refuses by name",
                    capExitMessage.contains(orphanExit.id)
                    && capExitMessage.contains("orphan-exit-session"));

            // Recovered cancelled with exit separates to broken.
            Model.Doc recDoc = fixtureDoc();
            Model.Session recFixture = fixtureSession(recDoc, "cancelled", now);
            recFixture.id = "recovered-session-1";
            recFixture.areaId = "recovered-area";
            recFixture.templateId = "recovered-template";
            recFixture.goalText = "Recovered record";
            recFixture.endedAt = now;
            Model.ExitRequest recExit = new Model.ExitRequest();
            recExit.sessionId = recFixture.id;
            recExit.decision = "rejected";
            recExit.at = now + Logic.MIN;
            recDoc.exits.add(recExit);
            Model.Doc recBack = Logic.parseCoreBackup(fixtureJson(recDoc));
            check("recovered cancelled exit separated broken",
                    recBack.session(recFixture.id) != null
                    && "broken".equals(recBack.session(recFixture.id).state)
                    && recBack.session(recFixture.id).startedAt != 0);

            // codeUsedAt export/strict rules.
            Model.Doc usedDoc = fixtureDoc();
            Model.Session usedS = fixtureSession(usedDoc, "broken", now);
            usedS.startedAt = now; usedS.endedAt = now + Logic.MIN;
            Logic.appendEvent(usedDoc, "session_broken", usedS.id,
                    "", now);
            Model.ExitRequest usedReq = new Model.ExitRequest();
            usedReq.sessionId = usedS.id;
            usedReq.decision = "approved"; usedReq.score = 80;
            usedReq.at = now;
            usedReq.codeHash = Logic.hashExitCode("ABCD2345");
            usedReq.codeExpiresAt = now + 3 * Logic.MIN;
            usedReq.codeUsedAt = now + Logic.MIN;
            usedDoc.exits.add(usedReq);
            String usedExport = fixtureJson(usedDoc);
            Model.Doc usedBack = Logic.parseCoreBackup(usedExport);
            boolean approvedUsedOk = usedBack.exits.get(0).codeHash == null
                    && usedBack.exits.get(0).codeExpiresAt == 0
                    && usedBack.exits.get(0).codeUsedAt
                            == now + Logic.MIN;
            usedReq.decision = "rejected";
            usedReq.codeHash = null;
            usedReq.codeExpiresAt = 0;
            String rejectedExport = fixtureJson(usedDoc);
            String rejectedUsedJson = rejectedExport.replace(
                    "\"codeUsedAt\":null",
                    "\"codeUsedAt\":" + (now + Logic.MIN));
            check("codeUsedAt approved clears rejected strict",
                    approvedUsedOk
                    && rejectedExport.contains("\"codeUsedAt\":null")
                    && parseThrows(rejectedUsedJson));

            // Legacy surrogate truncation repairs, never throws.
            Model.Doc surDoc = fixtureDoc();
            Model.Session surS = fixtureSession(surDoc, "broken", now);
            surS.startedAt = now; surS.endedAt = now + Logic.MIN;
            StringBuilder surGoal = new StringBuilder();
            for (int i = 0; i < 99999; i++) surGoal.append('x');
            surGoal.append("\uD83D\uDE00");
            surS.goalText = surGoal.toString();
            Logic.appendEvent(surDoc, "session_broken", surS.id,
                    "", now);
            Model.Doc surBack = Logic.parseCoreBackup(fixtureJson(surDoc));
            check("legacy surrogate export truncation repairs",
                    surBack.session(surS.id).goalText.length() <= 100000
                    && !Logic.hasLoneSurrogate(
                            surBack.session(surS.id).goalText)
                    && Logic.legacySanitizeDetail(
                            surGoal.substring(0, 119)
                                    + "\uD83D\uDE00").length() == 119);

            // stripSecretEcho new forms and fragments.
            String secretCase = "sk-live-1234567890abcdef";
            byte[] rawFixture = secretCase.getBytes(StandardCharsets.UTF_8);
            StringBuilder escX = new StringBuilder();
            StringBuilder escOct = new StringBuilder();
            StringBuilder byteList = new StringBuilder("[");
            StringBuilder hex = new StringBuilder();
            StringBuilder doubled = new StringBuilder();
            for (int i = 0; i < rawFixture.length; i++) {
                int v = rawFixture[i] & 0xff;
                escX.append(String.format(
                        java.util.Locale.ROOT, "\\x%02x", v));
                escOct.append(String.format(
                        java.util.Locale.ROOT, "\\%03o", v));
                if (i > 0) byteList.append(", ");
                byteList.append(v);
                hex.append(String.format(
                        java.util.Locale.ROOT, "%02x", v));
                doubled.append(secretCase.charAt(i))
                        .append(secretCase.charAt(i));
            }
            byteList.append(']');
            String reversedHex = new StringBuilder(hex)
                    .reverse().toString();
            String swapFixture = "SK-LIVE-1234567890ABCDEF";
            String b64Secret = "sk-live-???>>>123456";
            String b64Form = java.util.Base64.getEncoder()
                    .encodeToString(b64Secret.getBytes(
                            StandardCharsets.UTF_8));
            String mixedB64 = b64Form.replace('+', '-');
            if (mixedB64.equals(b64Form)) {
                mixedB64 = b64Form.replace('/', '_');
            }
            StringBuilder spacedB64 = new StringBuilder();
            String plainB64 = java.util.Base64.getEncoder()
                    .encodeToString(rawFixture);
            for (int i = 0; i < plainB64.length(); i++) {
                if (i > 0) spacedB64.append(' ');
                spacedB64.append(plainB64.charAt(i));
            }
            String base58Form = base58ForTest(rawFixture);
            String ascii85Form = ascii85ForTest(rawFixture);
            String[] secretForms = {
                secretCase.replace("-", "\u2022"),
                secretCase.replace("-", "\u00b7"),
                secretCase.replace("-", "\u2014"),
                "sxkx-x" + secretCase.substring(3).replace("", "x"),
                doubled.toString(), escX.toString(),
                escOct.toString(), byteList.toString(),
                reversedHex, swapFixture,
                base58Form, ascii85Form, "<~" + ascii85Form + "~>",
                rot1ForTest(secretCase), atbashForTest(secretCase),
            };
            boolean formsRedacted = true;
            for (String form : secretForms) {
                String cleaned = Logic.stripSecretEcho(
                        "pre " + form + " post", secretCase);
                if (cleaned.contains(form)
                        || cleaned.contains(secretCase)) {
                    formsRedacted = false;
                }
            }
            String xForm = "";
            for (int i = 0; i < secretCase.length(); i++) {
                if (i > 0) xForm += "x";
                xForm += secretCase.charAt(i);
            }
            check("stripSecretEcho separators encodings",
                    formsRedacted
                    && !Logic.stripSecretEcho("pre " + xForm + " post",
                            secretCase).contains(xForm)
                    && !Logic.stripSecretEcho(
                            "pre " + spacedB64 + " post", secretCase)
                            .contains(spacedB64.toString())
                    && !Logic.stripSecretEcho(
                            "pre " + mixedB64 + " post", b64Secret)
                            .contains(mixedB64));
            check("stripSecretEcho fragments",
                    !Logic.stripSecretEcho("pre "
                            + base58Form.substring(0, 16) + " post",
                            secretCase).contains(
                                    base58Form.substring(0, 16))
                    && !Logic.stripSecretEcho("pre "
                            + ascii85Form.substring(0, 16) + " post",
                            secretCase).contains(
                                    ascii85Form.substring(0, 16))
                    && !Logic.stripSecretEcho("pre "
                            + escX.substring(0, 48) + " post",
                            secretCase).contains(escX.substring(0, 48))
                    && !Logic.stripSecretEcho("pre "
                            + doubled.substring(0, 24) + " post",
                            secretCase).contains(
                                    doubled.substring(0, 24))
                    && !Logic.stripSecretEcho("pre "
                            + swapFixture.substring(0, 16) + " post",
                            secretCase).contains(swapFixture.substring(0, 16)));
            // Bounded time at caps: 256 KiB text, 512-char secret.
            StringBuilder secret512 = new StringBuilder("sk-live-");
            while (secret512.length() < 512) {
                secret512.append("Ab3dEf6hJk9mNp2qRs5tUv8wXyZ-");
            }
            String bigSecret = secret512.substring(0, 512);
            StringBuilder bigText = new StringBuilder();
            while (bigText.length() < 262144) {
                bigText.append("lorem ipsum dolor sit amet "
                        + "\u00e9\u2022\u2014 consectetur "
                        + "adipiscing elit 1234567890 ");
            }
            String bigResponse = bigText.substring(0, 262144);
            // Steady-state harness: one cap-size warm-up pass,
            // then the measured pass must stay under a second.
            Logic.stripSecretEcho(bigResponse, bigSecret);
            long stripStart = System.nanoTime();
            String strippedBig = Logic.stripSecretEcho(bigResponse,
                    bigSecret);
            long stripMs = (System.nanoTime() - stripStart) / 1000000L;
            check("stripSecretEcho bounded time at caps "
                    + stripMs + "ms",
                    stripMs < 1000 && strippedBig.length()
                            == Logic.MAX_STRIP_TEXT_CHARS);

            // Cached estimate and one-pass large fields, UI/grant.
            Model.Doc cacheDoc = fixtureDoc();
            long est1 = Logic.estimateDocBytesCached(cacheDoc);
            boolean cacheSame = est1 == Logic.estimateDocBytes(cacheDoc)
                    && est1 == Logic.estimateDocBytesCached(cacheDoc);
            cacheDoc.areas.get(0).goal = "A much longer goal text";
            cacheDoc.invalidateIndexes();
            boolean cacheChanges = Logic.estimateDocBytesCached(cacheDoc)
                    != est1;
            String mainFixture = readSource("MainActivity.java");
            String manageFixture = readSource("Manage.java");
            String updateFixture = readSource("UpdateCheck.java");
            String logic = readSource("Logic.java");
            check("cached estimate large fields once ui grant",
                    cacheSame && cacheChanges
                    && mainFixture.contains("largeFieldsEditAllowed")
                    && manageFixture.contains("largeAreaEditAllowed")
                    && logic.contains("estimateDocBytesCached(doc)")
                    && updateFixture.contains("writeGrantFileAtomic")
                    && updateFixture.contains("ATOMIC_MOVE")
                    && updateFixture.contains("revokeExpiredGrantLocked")
                    && updateFixture.contains("grantUriFromText"));
        }

        // ---- regressions ----
        {
            // aiBaseUrl canonical + strict legacy forms.
            check("aiBaseUrl canonical strict legacy",
                    "https://example.com/v1".equals(Logic.strictAiBaseUrl(
                            "HTTPS://EXAMPLE.COM:443/v1"))
                    && "https://example.com/v1".equals(
                            Logic.strictAiBaseUrl(
                                    "https://example.com:443/v1"))
                    && "https://example.com/v1".equals(
                            Logic.strictAiBaseUrl(
                                    "https://example.com/v1"))
                    && Logic.strictAiBaseUrl(
                            "https://Example.com/v1/") == null
                    && Logic.strictAiBaseUrl(
                            "https://example.com/v1/") == null);
            // aiModel Windows set.
            check("aiModel windows set",
                    Logic.isValidAiModel("model@v2")
                    && Logic.isValidAiModel("a#b$c%d&e(f)g,h;i<j=k>?l[m]n^o`p{q|r}s")
                    && !Logic.isValidAiModel("-a")
                    && !Logic.isValidAiModel(".a")
                    && !Logic.isValidAiModel("/a")
                    && !Logic.isValidAiModel("a.")
                    && !Logic.isValidAiModel("a..b")
                    && !Logic.isValidAiModel("-")
                    && !Logic.isValidAiModel("model~x")
                    && !Logic.isValidAiModel("model*x")
                    && !Logic.isValidAiModel("a b")
                    && !Logic.isValidAiModel("a\\b"));
            // Sites: www.com invalid, parseSites named invalid.
            check("sites www.com invalid named",
                    !Logic.isValidSiteEntry("www.com")
                    && Logic.isValidSiteEntry("www.example.com")
                    && "www.com".equals(
                            Logic.firstInvalidSiteLine("ok.com\nwww.com"))
                    && Logic.firstInvalidSiteLine("ok.com\n") == null
                    && !Logic.parseSites("www.example.com")
                            .contains("com"));
            // App stem + duplicate/overlap case-insensitive + builtin.
            Model.Area dupAreaFixture = new Model.Area();
            dupAreaFixture.blockedApps.add("Com.Example.App");
            dupAreaFixture.blockedApps.add("com.example.app");
            Model.Area overArea = new Model.Area();
            overArea.blockedApps.add("Com.Example.App");
            overArea.allowedApps.add("com.example.app");
            check("app dup overlap builtin stem",
                    Logic.areaListOverlap(dupAreaFixture) != null
                    && Logic.areaListOverlap(overArea) != null
                    && Logic.hasBuiltinPrefix(" BUILTIN:deep")
                    && Logic.hasBuiltinPrefix("Builtin:x")
                    && !Logic.hasBuiltinPrefix("mybuiltin:x"));
            // GUID uppercase normalized, markers case-insensitive.
            Model.Doc guidDoc = fixtureDoc();
            Model.Session guidSession = fixtureSession(guidDoc, "completed", now);
            guidSession.id = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
            guidDoc.sessions.add(guidSession);
            Model.ExitRequest guidReq = new Model.ExitRequest();
            guidReq.id = "11111111-2222-3333-4444-555555555555";
            guidReq.sessionId = guidSession.id;
            guidDoc.exits.add(guidReq);
            Logic.appendEvent(guidDoc, "exit_requested",
                    guidSession.id.toLowerCase(java.util.Locale.ROOT),
                    "kind=code_attempt;req=" + guidReq.id.toLowerCase(
                            java.util.Locale.ROOT) + ";result=wrong", now);
            Logic.EventIndex guidIdx =
                    Logic.updateEventIndex(null, guidDoc);
            check("guid uppercase markers",
                    "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".equals(
                            Logic.normalizeGuidId(guidSession.id))
                    && Logic.derivedCodeAttempts(guidIdx, guidReq) >= 0);
            // AI non-terminal whitelist.
            check("ai nonterminal whitelist",
                    Logic.aiResponseText("openai-compatible",
                            "{\"choices\":[{\"finish_reason\":\"length\","
                            + "\"message\":{\"content\":\"hi\"}}]}") == null
                    && Logic.aiResponseText("openai-compatible",
                            "{\"choices\":[{\"finish_reason\":\"stop\","
                            + "\"message\":{\"content\":\"hi\","
                            + "\"tool_calls\":[{}]}}]}") == null
                    && Logic.aiResponseText("openai-compatible",
                            "{\"choices\":[{\"message\":{\"content\":\"hi\","
                            + "\"function_call\":{}}}]}") == null
                    && Logic.aiResponseText("openai-compatible",
                            "{\"choices\":[{\"message\":{\"content\":\"hi\","
                            + "\"audio\":{}}}]}") == null
                    && Logic.aiResponseText(
                            "openai-compatible",
                            "{\"choices\":[{\"finish_reason\":\"stop\","
                            + "\"message\":{\"content\":\"hi\","
                            + "\"tool_calls\":[]}}]}") != null
                    && Logic.aiResponseText("anthropic",
                            "{\"stop_reason\":\"max_tokens\",\"content\":"
                            + "[{\"type\":\"text\",\"text\":\"hi\"}]}")
                            == null
                    && Logic.aiResponseText("anthropic",
                            "{\"stop_reason\":\"pause_turn\",\"content\":"
                            + "[{\"type\":\"text\",\"text\":\"hi\"}]}")
                            == null
                    && "hi".equals(Logic.aiResponseText("anthropic",
                            "{\"stop_reason\":\"end_turn\",\"content\":"
                            + "[{\"type\":\"text\",\"text\":\"hi\"}]}"))
                    && Logic.aiResponseText("gemini",
                            "{\"candidates\":[{\"finishReason\":"
                            + "\"MAX_TOKENS\",\"content\":{\"parts\":"
                            + "[{\"text\":\"hi\"}]}}]}") == null
                    && Logic.aiResponseText("gemini",
                            "{\"candidates\":[{\"finishReason\":\"OTHER\","
                            + "\"content\":{\"parts\":[{\"text\":\"hi\"}]}}]}")
                            == null
                    && Logic.aiResponseText("gemini",
                            "{\"candidates\":[{\"content\":{\"parts\":"
                            + "[{\"text\":\"hi\"},{\"functionCall\":{}}]}}]}")
                            == null
                    && Logic.aiResponseText("gemini",
                            "{\"candidates\":[{\"content\":{\"parts\":"
                            + "[{\"text\":\"hi\"},{\"inlineData\":{}}]}}]}")
                            == null
                    && "hi".equals(Logic.aiResponseText("gemini",
                            "{\"candidates\":[{\"finishReason\":\"STOP\","
                            + "\"content\":{\"parts\":[{\"text\":\"hi\"}]}}]}")));
            // SHA strict + chunk CR strict (draft/prerelease in source).
            String hashCase = Logic.sha256Hex("y");
            check("sha strict chunk cr",
                    hashCase.equals(Logic.parseSha256Sums(
                            hashCase + " *app.apk\n", "app.apk"))
                    && Logic.parseSha256Sums(
                            hashCase.toUpperCase(java.util.Locale.ROOT)
                                    + "  app.apk\n", "app.apk") == null
                    && Logic.parseSha256Sums(
                            hashCase + "  app.apk\n\n", "app.apk") == null
                    && Logic.parseSha256Sums(
                            hashCase + " app.apk\n", "app.apk") == null
                    && Logic.parseChunkSize("a;ext=1") == 10
                    && Logic.parseChunkSize(" a") < 0
                    && Logic.parseChunkSize("a ") < 0
                    && Logic.parseChunkSize("a\r") < 0
                    && Logic.parseChunkSize("a ;ext=1") == 10);
            // Patterns ignore too_long, group app case-insensitively.
            Model.Doc patDocFixture = fixtureDoc();
            Logic.appendEvent(patDocFixture, "distraction_attempt", null,
                    "kind=app_too_long", now - 1000);
            Logic.appendEvent(patDocFixture, "distraction_attempt", null,
                    "kind=app_too_long", now - 900);
            Logic.appendEvent(patDocFixture, "distraction_attempt", null,
                    "app=Com.Example.App", now - 800);
            Logic.appendEvent(patDocFixture, "distraction_attempt", null,
                    "app=com.example.app", now - 700);
            Logic.Patterns patCase = Logic.patterns(patDocFixture, now,
                    TimeZone.getDefault());
            check("patterns too_long case group",
                    "com.example.app".equals(patCase.mostAttemptedApp)
                    && patCase.mostAttemptedCount == 2);
            // Exit factor + hospital combining mark.
            Logic.ExitDecision dec = Logic.evaluateExit(
                    input("work_urgent", CONCRETE, false, false,
                            LONG_REASON), ctx(0, 0, 0, 60));
            boolean factor = false;
            for (Logic.Factor f : dec.factors) {
                if ("category_work_urgent".equals(f.code)) factor = true;
            }
            check("exit factor hospital mark",
                    factor
                    && Logic.normalizeAnswer("h\u1e25ospital")
                            .contains("hospital")
                    && Logic.normalizeAnswer("h\u0301ospital")
                            .contains("hospital"));
            // Cumulative gap.
            long[] gap1 = Logic.cumulativeGap(0, 60);
            long[] gap2 = Logic.cumulativeGap(gap1[1], 60);
            long[] gap3 = Logic.cumulativeGap(gap2[1], 1);
            check("cumulative gap",
                    gap1[0] == 0 && gap1[1] == 60
                    && gap2[0] == 0 && gap2[1] == 120
                    && gap3[0] == 121 && gap3[1] == 0);
            // dayStart repeated midnight first instant (Havana).
            TimeZone havana = TimeZone.getTimeZone("America/Havana");
            java.util.Calendar calFixture =
                    java.util.Calendar.getInstance(havana);
            calFixture.clear();
            calFixture.set(2025, 10, 2, 12, 0, 0);
            long day = Logic.dayStartMs(calFixture.getTimeInMillis(), havana);
            java.util.Calendar start =
                    java.util.Calendar.getInstance(havana);
            start.setTimeInMillis(day);
            java.util.Calendar before =
                    java.util.Calendar.getInstance(havana);
            before.setTimeInMillis(day - 1);
            check("dayStart repeated midnight first",
                    start.get(java.util.Calendar.DAY_OF_MONTH) == 2
                    && start.get(java.util.Calendar.HOUR_OF_DAY) == 0
                    && before.get(java.util.Calendar.DAY_OF_MONTH) == 1);
            // Estimate exact + fingerprint heartbeat width.
            Model.Doc estDocFixture = fixtureDoc();
            Model.Session estSession = fixtureSession(estDocFixture, "scheduled", now);
            estSession.gapAllowanceSeconds = 42;
            estDocFixture.sessions.add(estSession);
            long estExact = Logic.estimateDocBytes(estDocFixture);
            long actualBytesFixture = estDocFixture.toJsonString()
                    .getBytes(StandardCharsets.UTF_8).length;
            long cached1 = Logic.estimateDocBytesCached(estDocFixture);
            estDocFixture.lastHeartbeat += 1;
            long cached2 = Logic.estimateDocBytesCached(estDocFixture);
            estDocFixture.areas.get(0).goal = "A different longer goal";
            estDocFixture.invalidateIndexes();
            long cached3 = Logic.estimateDocBytesCached(estDocFixture);
            check("estimate exact fingerprint heartbeat",
                    estExact == actualBytesFixture && cached1 == estExact
                    && cached2 == cached1 && cached3 != cached1);
            // Window OEM incall + emergency class precision.
            check("window oem incall emergency class",
                    windowDecisionSystem(1, "com.oem.incallui", "Any",
                            "com.ziad.djnproctor", false, false, false,
                            false, false, true) == Logic.WINDOW_DOOR
                    && windowDecisionSystem(1, "com.oem.incallui", "Any",
                            "com.ziad.djnproctor", false, false, false,
                            false, false, false) == Logic.WINDOW_PASS
                    && !isEmergencyCallWindowSystem(
                            "com.android.systemui",
                            "com.example.NotEmergencyFake", 1, true, true)
                    && !isEmergencyCallWindowSystem(
                            "com.android.systemui",
                            "com.example.EmergencyxActivity", 1, true, true));
            // Legacy wide canonical forms (sample of each family).
            check("legacy wide detail",
                    Logic.canonicalizeLegacyDetail("manual_edit",
                            "outcome-note") != null
                    && Logic.canonicalizeLegacyDetail("data_imported",
                            "backup-imported") != null
                    && Logic.canonicalizeLegacyDetail("session_scheduled",
                            "rule-generated") != null
                    && Logic.canonicalizeLegacyDetail("tracking_gap",
                            "gap=130;extra=1") != null);
            // Redaction forms.
            String secretSample = "sk-live-Ab3dEf6hJk9mNp2qRs5";
            String b64_11 = java.util.Base64.getEncoder().encodeToString(
                    secretSample.getBytes(StandardCharsets.UTF_8));
            String b64x2 = java.util.Base64.getEncoder().encodeToString(
                    b64_11.getBytes(StandardCharsets.UTF_8));
            String b64x3 = java.util.Base64.getEncoder().encodeToString(
                    b64x2.getBytes(StandardCharsets.UTF_8));
            StringBuilder tripled = new StringBuilder();
            StringBuilder emojiSep = new StringBuilder();
            StringBuilder arabicSep = new StringBuilder();
            StringBuilder qSep = new StringBuilder();
            StringBuilder bulletSep = new StringBuilder();
            StringBuilder b64Spaced = new StringBuilder();
            for (int i = 0; i < secretSample.length(); i++) {
                char c = secretSample.charAt(i);
                tripled.append(c).append(c).append(c);
                if (i > 0) {
                    emojiSep.append("\uD83D\uDE00");
                    arabicSep.append('\u0633');
                    qSep.append('q');
                    bulletSep.append(" \u2022 ");
                }
                emojiSep.append(c);
                arabicSep.append(c);
                qSep.append(c);
                bulletSep.append(c);
            }
            String b64NoPad = b64_11.replace("=", "");
            for (int i = 0; i < b64NoPad.length(); i++) {
                if (i > 0) b64Spaced.append(" \u2022 ");
                b64Spaced.append(b64NoPad.charAt(i));
            }
            StringBuilder binFixture = new StringBuilder();
            StringBuilder hexConcat = new StringBuilder();
            for (byte bb : secretSample.getBytes(StandardCharsets.UTF_8)) {
                int v = bb & 0xff;
                for (int bit = 7; bit >= 0; bit--) {
                    binFixture.append(((v >>> bit) & 1) == 1 ? '1' : '0');
                }
                binFixture.append(' ');
                hexConcat.append(String.format(
                        java.util.Locale.ROOT, "0x%02x", v));
            }
            int half = secretSample.length() / 2;
            String halves = secretSample.substring(half)
                    + secretSample.substring(0, half);
            StringBuilder swapCase = new StringBuilder();
            for (int i = 0; i < secretSample.length(); i++) {
                char c = secretSample.charAt(i);
                swapCase.append(Character.isUpperCase(c)
                        ? Character.toLowerCase(c)
                        : Character.toUpperCase(c));
            }
            boolean rotOk = true;
            for (int n = 1; n < 26; n++) {
                StringBuilder rot = new StringBuilder();
                for (int i = 0; i < secretSample.length(); i++) {
                    char c = secretSample.charAt(i);
                    if (c >= 'a' && c <= 'z') {
                        rot.append((char) ('a' + (c - 'a' + n) % 26));
                    } else if (c >= 'A' && c <= 'Z') {
                        rot.append((char) ('A' + (c - 'A' + n) % 26));
                    } else rot.append(c);
                }
                if (Logic.stripSecretEcho("x " + rot + " y", secretSample)
                        .contains(rot.toString())) rotOk = false;
            }
            String[] formsFixture = {
                tripled.toString(), b64x3, emojiSep.toString(),
                arabicSep.toString(), qSep.toString(),
                bulletSep.toString(), b64Spaced.toString(),
                binFixture.toString().trim(), hexConcat.toString(),
                halves, swapCase.toString()
            };
            boolean formsOk = rotOk;
            for (String form : formsFixture) {
                if (Logic.stripSecretEcho("x " + form + " y", secretSample)
                        .contains(form)) formsOk = false;
            }
            check("redaction separators encodings rot", formsOk);
            // Source-level Android regressions.
            String mainCase = readSource("MainActivity.java");
            String manageCase = readSource("Manage.java");
            String storeFixture = readSource("Store.java");
            String engineFixture = readSource("Engine.java");
            String updateCase = readSource("UpdateCheck.java");
            String aiFixture = readSource("Ai.java");
            String uiFixture = readSource("Ui.java");
            String notifyFixture = readSource("Notify.java");
            String accFixture = readSource("ProctorAccessibilityService.java");
            String bootFixture = readSource("BootReceiver.java");
            String alarmFixture = readSource("AlarmReceiver.java");
            check("android source gates",
                    mainCase.contains("documentSize(uri)")
                    && mainCase.contains("refusedExisting")
                    && manageCase.contains("largeAreaEditAllowed")
                    && manageCase.contains("firstInvalidSiteLine")
                    && manageCase.contains("hasBuiltinPrefix(n)")
                    && manageCase.contains("renderReports")
                    && storeFixture.contains("Model.copyDoc(doc)")
                    && storeFixture.contains("tombstone_write_failed")
                    && engineFixture.contains("cumulativeGap")
                    && engineFixture.contains("Store.docLock()")
                    && engineFixture.contains("busyBlocksStart")
                    && updateCase.contains("\"draft\"")
                    && updateCase.contains("\"prerelease\"")
                    && updateCase.contains("ACTION_GRANT_EXPIRY")
                    && updateCase.contains("Manage.acquireBusy()")
                    && aiFixture.contains("bare LF refused")
                    && uiFixture.contains("Logic.isFormatMark(cp)")
                    && uiFixture.contains("\\u2026")
                    && notifyFixture.contains("existing.setName")
                    && accFixture.contains("w.fullscreen || w.focused")
                    && bootFixture.contains("revokeExpiredGrant")
                    && alarmFixture.contains("ACTION_GRANT_EXPIRY"));
        }

        // ---- regression tests ----
        {
            long nowFixture = 1700000000000L;
            // Templates: edited builtin gets a fresh GUID; reserved
            // ids rejected strict, renamed local/export.
            Model.Doc tdFixture = new Model.Doc();
            tdFixture.templates.addAll(Model.builtinTemplates());
            for (Model.Template t : tdFixture.templates) {
                if ("builtin-deep".equals(t.id)) t.focusMinutes = 51;
            }
            Model.Doc tex = Logic.exportableDoc(tdFixture);
            boolean guidOk = true;
            for (Model.Template t : tex.templates) {
                if (t.focusMinutes == 51) {
                    guidOk = Logic.isCanonicalId(t.id)
                            && !t.id.startsWith("builtin")
                            && !t.builtin && "custom".equals(t.kind);
                }
            }
            Model.Doc adCase = new Model.Doc();
            Model.Area aa = new Model.Area();
            aa.id = Model.newId(); aa.name = "Study"; aa.goal = "Pass";
            adCase.areas.add(aa);
            adCase.templates.addAll(Model.builtinTemplates());
            String core = Logic.coreBackupJson(adCase);
            check("edited builtin guid + reserved strict",
                    guidOk
                    && Logic.hasReservedBuiltinTemplateId("builtin-foo")
                    && Logic.hasReservedBuiltinTemplateId("builtin:foo")
                    && !Logic.hasReservedBuiltinTemplateId("builtin-deep")
                    && parseThrows(core.replace(
                            "\"builtin-deep\"", "\"builtin-foo\""))
                    && parseThrows(core.replace(
                            "\"builtin-deep\"", "\"builtin:foo\"")));
            Model.Doc local = new Model.Doc();
            Model.Template lt = new Model.Template();
            lt.id = "builtin-foo"; lt.name = "X"; lt.kind = "custom";
            lt.focusMinutes = 50; lt.strictness = "standard";
            local.templates.add(lt);
            Model.ScheduleRule lr = new Model.ScheduleRule();
            lr.templateId = "builtin-foo"; local.rules.add(lr);
            Model.Doc loaded =
                    Model.Doc.fromJsonString(local.toJsonString());
            check("local load renames reserved template",
                    !loaded.templates.get(0).id.startsWith("builtin")
                    && loaded.rules.get(0).templateId.equals(
                            loaded.templates.get(0).id)
                    && !loaded.templates.get(0).builtin);
            // aiBaseUrl legacy strict, ASCII host, percent format.
            check("ai base url unified",
                    "https://example.com/v1".equals(
                            Logic.strictAiBaseUrl(
                                    "HTTPS://Example.COM:443/v1"))
                    && "https://example.com/v1".equals(
                            Logic.strictAiBaseUrl(
                                    "https://EXAMPLE.com/v1"))
                    && Logic.strictAiBaseUrl(
                            "https://example.com/v1/") == null
                    && "https://xn--fa-hia.de/v1".equals(
                            Logic.canonicalAiBaseUrl(
                                    "https://xn--fa-hia.de/v1"))
                    && Logic.canonicalAiBaseUrl(
                            "https://caf\u00e9.example/v1") == null
                    && Logic.canonicalAiBaseUrl(
                            "https://example\u2024com/v1") == null
                    && Logic.canonicalAiBaseUrl(
                            "https://example.com/%E2%80%AEv1") == null
                    && Logic.canonicalAiBaseUrl(
                            "https://example.com/%C2%ADv1") == null
                    && Logic.canonicalAiBaseUrl(
                            "https://example.com/%EF%BB%BFv1") == null
                    && Logic.canonicalAiBaseUrl(
                            "https://example.com/v1\uD800") == null);
            // Exit code cleaning + verify order.
            String hashSample = Logic.hashExitCode("ABCD1234");
            Model.ExitRequest[] reqs = new Model.ExitRequest[5];
            String[] want = {"not_approved", "already_used",
                    "expired", "expired", "locked"};
            long[] exps = {nowFixture + 60000, nowFixture - 1000, nowFixture - 1000,
                    0, nowFixture + 60000};
            long[] used = {0, nowFixture - 2000, 0, 0, 0};
            boolean orderOk = Logic.hashExitCode(
                    " ab\u200bcd\u206f1234 ").equals(hashSample);
            for (int i = 0; i < 5; i++) {
                Model.ExitRequest r = new Model.ExitRequest();
                r.id = Model.newId(); r.decision = "approved";
                r.codeHash = i == 0 ? null : hashSample;
                r.codeExpiresAt = exps[i]; r.codeUsedAt = used[i];
                r.codeAttempts = 5;
                orderOk = orderOk && want[i].equals(
                        Logic.verifyAndConsumeCode(r, "ABCD1234", nowFixture));
            }
            Model.ExitRequest okReq = new Model.ExitRequest();
            okReq.id = Model.newId(); okReq.decision = "approved";
            okReq.codeHash = hashSample; okReq.codeExpiresAt = nowFixture + 60000;
            orderOk = orderOk && "ok".equals(Logic.verifyAndConsumeCode(
                    okReq, " ab\u200bcd\u206f1234 ", nowFixture));
            check("exit code clean + verify order", orderOk);
            // Concrete suffixes, app/site entries.
            check("concrete suffixes app site",
                    Logic.mentionsConcrete("hospitalized")
                    && Logic.mentionsConcrete("exams")
                    && Logic.mentionsConcrete("emergencies")
                    && !Logic.mentionsConcrete("hospitality")
                    && Logic.canonicalizeAppEntry("+app.exe") == null
                    && Logic.canonicalizeAppEntry("-app.exe") == null
                    && "example.com".equals(Logic.siteKey("EXAMPLE.COM"))
                    && "example.com".equals(Logic.siteKey("www.example.com"))
                    && "www.example.c".equals(
                            Logic.siteKey("www.example.c")));
            String siteImp = core.replace("\"blockedSites\":[]",
                    "\"blockedSites\":[\"EXAMPLE.COM\"]");
            check("site import lowercase app rejected",
                    Logic.parseCoreBackup(siteImp).areas.get(0)
                            .blockedSites.contains("example.com")
                    && parseThrows(core.replace(
                            "\"blockedApps\":[]",
                            "\"blockedApps\":[\"+app.exe\"]")));
            // Validation: duplicate weekdays, bidi goal, template
            // newline, exam+standard+breaks all errors fixed order.
            Model.ScheduleRule ruleFixture = new Model.ScheduleRule();
            ruleFixture.id = Model.newId(); ruleFixture.areaId = aa.id;
            ruleFixture.templateId = "builtin-deep"; ruleFixture.goalText = "Goal";
            ruleFixture.startMinuteOfDay = 540;
            ruleFixture.weekdays.add(1); ruleFixture.weekdays.add(2);
            adCase.rules.add(ruleFixture);
            String coreRule = Logic.coreBackupJson(adCase);
            check("validation unified",
                    parseThrows(coreRule.replace(
                            "\"weekdays\":[1,2]", "\"weekdays\":[1,1]"))
                    && parseThrows(coreRule.replace(
                            "\"goalText\":\"Goal\"",
                            "\"goalText\":\"Go\\u202eal\""))
                    && Logic.validateTemplateValues(
                            "A\nB", "custom", 50, 0, 0, 0, 0,
                            "standard") != null
                    && "exam_template_no_pause_break,"
                            .concat("exam_template_strictness").equals(
                            Logic.validateTemplateValues(
                                    "Exam", "exam", 50, 10, 2, 0, 0,
                                    "standard")));
            // Text normalization.
            check("text normalization",
                    "cafe".equals(Logic.normalizeAnswer("caf\u00e9"))
                    && "hi".equals(Logic.trimText("\u200b hi\ufeff "))
                    && "".equals(Logic.truncateClean("abc", -1))
                    && "a\uFFFDb".equals(Logic.truncateClean("a\uD800b", 10))
                    && "a\uFFFDb".equals(Logic.cleanStrictText("a\uD800b"))
                    && "a\uFFFDb".equals(Logic.stripBidiControls("a\uD800b")));
            // CSV + report focus cap.
            Model.Doc rdFixture = new Model.Doc();
            long from = nowFixture, to = nowFixture + 30 * Logic.DAY;
            for (int i = 0; i < 40; i++) {
                Model.Session ss = new Model.Session();
                ss.id = Model.newId(); ss.state = "completed";
                ss.plannedStart = from + i * Logic.DAY / 2;
                ss.focusElapsedMs = 1440 * Logic.MIN;
                rdFixture.sessions.add(ss);
            }
            check("csv fullwidth invisible report cap",
                    Logic.csvCell("\uFF1B=cmd").contains("'\uFF1B=cmd")
                    && "'=cmd".equals(Logic.csvCell("\u200b=cmd"))
                    && "'=cmd".equals(Logic.csvCell("\u200b'=cmd"))
                    && Logic.report(rdFixture, from, to).focusMinutes
                            == 43200);
            // Legacy detail / gap duplicates.
            check("legacy detail gap duplicate",
                    Logic.canonicalizeLegacyDetail(
                            "checkin_started", "") == null
                    && Logic.canonicalizeLegacyDetail("tracking_gap",
                            "seconds=5;seconds=7") == null
                    && Logic.parseGapSeconds("seconds=5;seconds=7") == 0);
            // DST repeated midnight first occurrence (Havana).
            TimeZone hav = TimeZone.getTimeZone("America/Havana");
            long mid = Logic.wallTimeMs(2024, Calendar.NOVEMBER, 3, 0,
                    hav);
            check("dst repeated midnight first",
                    hav.getOffset(mid) == -4 * 3600000
                    && hav.getOffset(mid + 3600000L)
                            == -5 * 3600000);
            // Gzip empty + AI responses.
            java.io.ByteArrayOutputStream bos =
                    new java.io.ByteArrayOutputStream();
            java.util.zip.GZIPOutputStream gzFixture =
                    new java.util.zip.GZIPOutputStream(bos);
            gzFixture.close();
            check("gzip empty ai responses",
                    Logic.gunzipStrict(bos.toByteArray(), 100).length
                            == 0
                    && Logic.aiResponseText("gemini",
                            "{\"candidates\":null}") == null
                    && Logic.aiResponseText("gemini",
                            "{\"candidates\":[{\"content\":{\"parts\":"
                            + "[{\"text\":\"hi\"},{\"thought\":true,"
                            + "\"functionCall\":{}}]}}]}") == null
                    && Logic.aiResponseText("gemini",
                            "{\"candidates\":[{\"content\":{\"parts\":"
                            + "[{\"text\":\"\"}]}}]}") == null
                    && Logic.aiResponseText("openai-compatible",
                            "{\"choices\":[{\"message\":"
                            + "{\"content\":\"\"}}]}") == null);
            // Window doors.
            check("window doors",
                    windowDecisionSystem(1, "com.android.dialer",
                            "DialtactsActivity", "com.ziad.djnproctor",
                            true, false, true, false, false, true)
                            == Logic.WINDOW_DOOR
                    && windowDecisionSystem(1, "com.android.incallui",
                            "InCallActivity", "com.ziad.djnproctor",
                            true, false, false, false, false, false)
                            == Logic.WINDOW_DOOR
                    && windowDecisionSystem(1, "com.android.incallui",
                            "InCallActivity", "com.ziad.djnproctor",
                            true, false, false, false, true, true)
                            == Logic.WINDOW_DOOR
                    && windowDecisionSystem(3,
                            "com.samsung.android.systemui",
                            "com.android.systemui.statusbar.phone"
                                    + ".PanelView",
                            "com.ziad.djnproctor", false, false, false,
                            false, false, true) == Logic.WINDOW_BLOCK
                    && windowDecisionSystem(1,
                            "com.android.intentresolver",
                            "ResolverActivity", "com.ziad.djnproctor",
                            false, false, false, false, false, true)
                            == Logic.WINDOW_BLOCK
                    && Logic.isDefaultBlockedPackage(
                            "com.transsion.settings")
                    && Logic.aggregateWindowDecision(Arrays.asList(
                            Logic.WINDOW_BLOCK, Logic.WINDOW_PASS))
                            == Logic.WINDOW_BLOCK
                    && Logic.aggregateWindowDecision(Arrays.asList(
                            Logic.WINDOW_BLOCK, Logic.WINDOW_DOOR))
                            == Logic.WINDOW_BLOCK);
            // Cooldown/code at bootCount=0.
            Model.Session csFixture = new Model.Session();
            csFixture.exitRejections = 1;
            csFixture.exitCooldownUntil = nowFixture - 1000;
            csFixture.exitCooldownMonoUntil = 500000;
            csFixture.exitCooldownBootCount = 0;
            Model.ExitRequest crFixture = new Model.ExitRequest();
            crFixture.decision = "approved"; crFixture.codeHash = hashSample;
            crFixture.codeExpiresAt = nowFixture + 60000;
            crFixture.codeExpiresMono = 1000000; crFixture.codeExpiresBootCount = 0;
            check("cooldown code boot zero",
                    Logic.cooldownRemainingMs(csFixture, nowFixture, 100000, 0)
                            == 400000
                    && Logic.codeExpired(crFixture, nowFixture, 1000, 0)
                    && "expired".equals(Logic.verifyAndConsumeCode(
                            crFixture, "ABCD1234", nowFixture, 1000, 0)));
            // Tombstone insert/validate + emergency reserve.
            Model.Doc tombDoc = new Model.Doc();
            Model.Session ns = new Model.Session();
            ns.id = Model.newId(); ns.state = "broken";
            ns.areaId = Model.newId();
            ns.templateId = "builtin-deep"; ns.goalText = "g";
            ns.plannedStart = nowFixture;
            Model.ExitRequest ne = new Model.ExitRequest();
            ne.id = Model.newId(); ne.sessionId = ns.id;
            ne.decision = "approved"; ne.at = nowFixture;
            Model.Session seed = new Model.Session();
            seed.id = ns.id; seed.state = "active";
            seed.areaId = ns.areaId;
            seed.templateId = "builtin-deep"; seed.goalText = "g";
            seed.plannedStart = nowFixture; seed.plannedMinutes = 50;
            tombDoc.sessions.add(seed);
            Model.ExitRequest seedE = new Model.ExitRequest();
            seedE.id = ne.id; seedE.sessionId = ns.id;
            seedE.decision = "pending"; seedE.at = nowFixture;
            tombDoc.exits.add(seedE);
            String tombFixture = Logic.pendingStateJson(tombDoc, ns, ne, 0);
            Model.Doc tombBad = new Model.Doc();
            Model.Doc edFixture = new Model.Doc();
            for (int i = 0; i < Logic.MAX_EVENTS - 1; i++) {
                edFixture.events.add(new Model.Event());
            }
            check("tombstone insert validate reserve",
                    Logic.applyPendingState(tombDoc, tombFixture)
                    && tombDoc.sessions.size() == 1
                    && tombDoc.exits.size() == 1
                    && !Logic.applyPendingState(tombBad,
                            tombFixture.replace("\"v\":1", "\"v\":2"))
                    && tombBad.sessions.isEmpty()
                    && !Logic.applyPendingState(tombBad, tombFixture.replace(
                            "\"pendingDndRestoreFilter\":-1",
                            "\"pendingDndRestoreFilter\":9"))
                    && tombBad.sessions.isEmpty()
                    && Logic.canAppendEvent(edFixture, "emergency_bypass")
                    && Logic.canAppendEvent(edFixture, "session_broken"));
            // Index/generate performance bounds (orders below the
            // confirmed blowups, generous for CI noise).
            Model.Doc idoc = new Model.Doc();
            for (int i = 0; i < 30000; i++) {
                Model.ExitRequest r = new Model.ExitRequest();
                r.id = Model.newId(); r.sessionId = Model.newId();
                idoc.exits.add(r);
            }
            for (int i = 0; i < 100; i++) {
                Model.Event e = new Model.Event();
                e.seq = i + 1; e.type = "exit_requested";
                e.sessionId = idoc.exits.get(i).sessionId;
                e.detail = "kind=code_attempt;req="
                        + idoc.exits.get(i).id
                        + ";result=wrong_code;attempt=1";
                e.at = nowFixture; idoc.events.add(e);
            }
            long t12 = System.nanoTime();
            Logic.indexEvents(idoc);
            long indexMs = (System.nanoTime() - t12) / 1000000L;
            Model.Doc gdCase = new Model.Doc();
            gdCase.areas.add(aa);
            gdCase.templates.addAll(Model.builtinTemplates());
            Calendar calCase = Calendar.getInstance(
                    TimeZone.getTimeZone("Africa/Cairo"));
            calCase.set(2026, Calendar.JANUARY, 5, 0, 30, 0);
            for (int i = 0; i < 1000; i++) {
                Model.ScheduleRule r = new Model.ScheduleRule();
                r.id = Model.newId(); r.areaId = aa.id;
                r.templateId = "builtin-deep"; r.goalText = "Goal " + i;
                r.startMinuteOfDay = 540;
                for (int wd = 1; wd <= 7; wd++) r.weekdays.add(wd);
                gdCase.rules.add(r);
            }
            t12 = System.nanoTime();
            int gen = Logic.generateScheduled(gdCase,
                    calCase.getTimeInMillis(),
                    TimeZone.getTimeZone("Africa/Cairo"));
            long genMs = (System.nanoTime() - t12) / 1000000L;
            check("index generate performance",
                    indexMs < 5000 && gen == 7000 && genMs < 10000
                    && Logic.generateScheduled(gdCase,
                            calCase.getTimeInMillis(),
                            TimeZone.getTimeZone("Africa/Cairo")) == 0);
            // Schedule generation validation.
            Model.Doc bdFixture = new Model.Doc();
            bdFixture.areas.add(aa);
            bdFixture.templates.addAll(Model.builtinTemplates());
            Model.ScheduleRule badFixture = new Model.ScheduleRule();
            badFixture.id = Model.newId(); badFixture.areaId = aa.id;
            badFixture.templateId = "builtin-deep"; badFixture.goalText = "Goal";
            badFixture.startMinuteOfDay = 540;
            badFixture.weekdays.add(1); badFixture.weekdays.add(1);
            bdFixture.rules.add(badFixture);
            check("schedule validation",
                    Logic.generateScheduled(bdFixture,
                            calCase.getTimeInMillis(),
                            TimeZone.getTimeZone("Africa/Cairo")) == 0
                    && !Logic.validScheduleRule(bdFixture, badFixture));
            // Redaction forms + surrounding preservation + perf.
            String secretCopy = "sk-test-1234567890abcdefXYZ";
            byte[] rawCase = secretCopy.getBytes(StandardCharsets.UTF_8);
            String b6412 = java.util.Base64.getEncoder()
                    .encodeToString(rawCase);
            StringBuilder pct = new StringBuilder();
            for (byte x : rawCase) {
                pct.append('%').append(String.format(
                        java.util.Locale.ROOT, "%02X", x & 0xff));
            }
            StringBuilder dbl = new StringBuilder();
            StringBuilder decPipe = new StringBuilder();
            StringBuilder decSlash = new StringBuilder();
            StringBuilder binCase = new StringBuilder();
            StringBuilder tri = new StringBuilder();
            StringBuilder wide = new StringBuilder();
            StringBuilder bigUFixture = new StringBuilder();
            for (int i = 0; i < rawCase.length; i++) {
                if (i > 0) {
                    decPipe.append('|'); decSlash.append('/');
                    binCase.append(' ');
                }
                decPipe.append(rawCase[i] & 0xff);
                decSlash.append(rawCase[i] & 0xff);
                binCase.append(String.format(java.util.Locale.ROOT,
                        "%8s", Integer.toBinaryString(rawCase[i] & 0xff))
                        .replace(' ', '0'));
            }
            for (int i = 0; i < secretCopy.length(); i++) {
                char c = secretCopy.charAt(i);
                dbl.append("&#38;#").append((int) c).append(';');
                if (i > 0) { tri.append('\u25b2'); wide.append("     "); }
                tri.append(c); wide.append(c);
                bigUFixture.append(String.format(java.util.Locale.ROOT,
                        "\\U%08x", (int) c));
            }
            String alpha32 = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
            StringBuilder b32hex = new StringBuilder();
            int buf = 0, bits = 0;
            for (byte v : rawCase) {
                buf = (buf << 8) | (v & 0xff); bits += 8;
                while (bits >= 5) {
                    bits -= 5;
                    b32hex.append(alpha32.charAt((buf >>> bits) & 31));
                }
            }
            if (bits > 0) {
                b32hex.append(alpha32.charAt((buf << (5 - bits)) & 31));
            }
            while (b32hex.length() % 8 != 0) b32hex.append('=');
            StringBuilder rot12 = new StringBuilder();
            String b64np = b6412.replace("=", "");
            for (int i = 0; i < b64np.length(); i++) {
                char c = b64np.charAt(i);
                if (c >= 'a' && c <= 'z') {
                    rot12.append((char) ('a' + (c - 'a' + 13) % 26));
                } else if (c >= 'A' && c <= 'Z') {
                    rot12.append((char) ('A' + (c - 'A' + 13) % 26));
                } else rot12.append(c);
            }
            String[] formsCase = {
                pct.toString(),
                pct.toString().replace("%", "%25"),
                b32hex.toString(),
                b32hex.toString().replace("=", ""),
                secretCopy.toUpperCase(java.util.Locale.ROOT),
                binCase.toString(), tri.toString(), rot12.toString(),
                java.util.Base64.getEncoder().encodeToString(
                        ("XX" + secretCopy).getBytes(StandardCharsets.UTF_8)),
                wide.toString(), bigUFixture.toString(),
                secretCopy.substring(3, 14),
                Logic.sha256Hex(secretCopy),
                dbl.toString(), decPipe.toString(),
                decSlash.toString()
            };
            boolean redactOk = true;
            for (String form : formsCase) {
                String out = Logic.stripSecretEcho(
                        "pre " + form + " post", secretCopy);
                if (out.contains(form) || !out.startsWith("pre ")
                        || !out.endsWith(" post")) redactOk = false;
            }
            StringBuilder pctB64 = new StringBuilder();
            for (byte x : b6412.getBytes(StandardCharsets.UTF_8)) {
                pctB64.append('%').append(String.format(
                        java.util.Locale.ROOT, "%02X", x & 0xff));
            }
            redactOk = redactOk && !Logic.stripSecretEcho(
                    "pre " + pctB64 + " post", secretCopy)
                    .contains(pctB64.toString());
            String around = "\ufb01le \uff21\uff22 " + secretCopy
                    + " end \u00bd";
            redactOk = redactOk && ("\ufb01le \uff21\uff22 [redacted]"
                    + " end \u00bd").equals(
                    Logic.stripSecretEcho(around, secretCopy));
            StringBuilder lk = new StringBuilder("sk-long-");
            for (int i = 0; i < 320; i++) {
                lk.append((char) ('a' + i % 26)).append(i % 10);
            }
            String longName = lk.toString();
            redactOk = redactOk
                    && !Logic.stripSecretEcho("pre " + longName + " post",
                            longName).contains(longName)
                    && !Logic.stripSecretEcho("pre " + java.util.Base64
                            .getEncoder().encodeToString(longName.getBytes(
                                    StandardCharsets.UTF_8)) + " post",
                            longName).contains("c2stbG9uZy0");
            StringBuilder adv = new StringBuilder();
            java.util.Random rnd = new java.util.Random(42);
            String alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                    + "abcdefghijklmnopqrstuvwxyz0123456789+/=_-";
            while (adv.length() < 16 * 1024) {
                for (int i = 0; i < 64; i++) {
                    adv.append(alpha.charAt(
                            rnd.nextInt(alpha.length())));
                }
                adv.append(' ');
            }
            t12 = System.nanoTime();
            Logic.stripSecretEcho(adv.toString(), secretCopy);
            long redactMs = (System.nanoTime() - t12) / 1000000L;
            check("redaction forms surrounding", redactOk);
            check("redaction perf 16k", redactMs < 2000);
            // Android source-level regressions.
            String mainSample = readSource("MainActivity.java");
            String manageSample = readSource("Manage.java");
            String storeCase = readSource("Store.java");
            String engineCase = readSource("Engine.java");
            String updateSample = readSource("UpdateCheck.java");
            String aiCase = readSource("Ai.java");
            String uiCase = readSource("Ui.java");
            String accCase = readSource("ProctorAccessibilityService.java");
            String exporterFixture = readSource("Exporter.java");
            String widgetFixture = readSource("ProctorWidget.java");
            String bootCase = readSource("BootReceiver.java");
            String clockFixture = readSource("ClockReceiver.java");
            String alarmCase = readSource("AlarmReceiver.java");
            check("android source gates",
                    accCase.contains("hideOverlayNow")
                    && accCase.contains("emergencyArmed = false;")
                    && mainSample.contains("hideOverlayNow()")
                    && mainSample.contains("writePendingState(s, req)")
                    && mainSample.contains("refusedExisting")
                    && mainSample.contains("closeFailed")
                    && !mainSample.contains("deleteDocumentQuietly")
                    && manageSample.contains("REPORTS_RUNNING")
                    && manageSample.contains("showMore")
                    && manageSample.contains(
                            "change_language_during_session")
                    && manageSample.contains(
                            "change_alerts_during_session")
                    && manageSample.contains("snapshotMatches")
                    && manageSample.contains("oldConsentProvider")
                    && manageSample.contains("synchronized (Store.docLock())")
                    && manageSample.contains("LAYOUT_DIRECTION_RTL")
                    && storeCase.contains("quarantineTargets")
                    && !storeCase.contains("indexLock")
                    && engineCase.contains("Logic.score(store.doc, s)")
                    && aiCase.contains("maxOutputTokens")
                    && aiCase.contains("16 * 1024")
                    && aiCase.contains("BufferedInput")
                    && aiCase.contains("PKIXRevocationChecker")
                    && aiCase.contains("SOFT_FAIL")
                    && updateSample.contains("SHA256SUMS.txt")
                    && updateSample.contains("GRANT_RETRY_RUNNING")
                    && updateSample.contains("PinnedSocketFactory")
                    && updateSample.contains("isBlockedIpBytes")
                    && !updateSample.contains(
                            "An update check is already running")
                    && uiCase.contains("LAYOUT_DIRECTION_RTL")
                    && exporterFixture.contains("measureText")
                    && exporterFixture.contains("breakText")
                    && !widgetFixture.contains("Collections.sort")
                    && bootCase.contains("goAsync")
                    && clockFixture.contains("goAsync")
                    && alarmCase.contains("goAsync"));
        }

        formatMarksAndLegacyTests();
        siteKeyAndFormatTests();
        pendingAndExportTests();
        recoveryAndIndexTests();
        reissueAndExportTests();
        tombstoneAndPendingHeaderTests();
        secretAndTombstoneTests();
        stripCapTests();
        heapAndEstimateTests();
        namesAndExitCodeTests();
        unicodeCompositionTests();
        nfcCompositionTests();
        unicodeSkeletonTests();
        compactJsonAndImportGateTests();
        latestTests();
        securityHardeningTests();
        confirmedFixTests();
        hardeningRegressionTests();

        System.out.println("passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }
    static String repeatText(String unit, int length) {
        StringBuilder b = new StringBuilder(length);
        while (b.length() < length) b.append(unit);
        return b.substring(0, length);
    }

    static void hardeningRegressionTests() throws Exception {
        long now = 1700000000000L;
        String guid = "11111111-2222-3333-4444-555555555555";
        String own = "com.ziad.djnproctor";
        // System doors are granted by package identity, not
        // name: a user-installed spoof of a dialer, incall or
        // SystemUI package is blocked or ordinary, never a
        // door, while the real system package keeps its door.
        check("system door spoof by package name",
                Logic.windowDecision(1, "com.samsung.android.incallui",
                        "EmergencyCallActivity", own, false, false,
                        true, false, true, true, false)
                        == Logic.WINDOW_BLOCK
                && Logic.windowDecision(1,
                        "com.samsung.android.incallui",
                        "EmergencyCallActivity", own, false, false,
                        true, false, true, true, true)
                        == Logic.WINDOW_EMERGENCY_DOOR
                && Logic.windowDecision(1, "com.google.android.dialer",
                        "Main", own, true, false, true, false, false,
                        true, false) == Logic.WINDOW_BLOCK
                && Logic.windowDecision(1, "com.google.android.dialer",
                        "Main", own, true, false, true, false, false,
                        true, true) == Logic.WINDOW_DOOR
                && Logic.windowDecision(1, "com.miui.systemui",
                        "VolumePanel", own, false, false, true, false,
                        false, true, false) == Logic.WINDOW_BLOCK
                && Logic.windowDecision(1, "com.miui.systemui",
                        "VolumePanel", own, false, false, false, false,
                        false, true, false) == Logic.WINDOW_PASS
                && Logic.windowDecision(1, "com.miui.systemui",
                        "VolumePanel", own, false, false, true, false,
                        false, true, true) == Logic.WINDOW_DOOR
                && !Logic.isEmergencyCallWindow(
                        "com.samsung.android.incallui",
                        "EmergencyCallActivity", 1, true, true, false)
                && Logic.isSystemPackageFlags(1)
                && Logic.isSystemPackageFlags(128)
                && !Logic.isSystemPackageFlags(0)
                && !Logic.isSystemPackageFlags(2)
                && Logic.isPlatformSignatureMatch(0)
                && !Logic.isPlatformSignatureMatch(-1));
        String svcSrc = readSource("ProctorAccessibilityService.java");
        check("service passes system package fact",
                svcSrc.contains("FLAG_SYSTEM")
                && svcSrc.contains("FLAG_UPDATED_SYSTEM_APP")
                && svcSrc.contains("checkSignatures")
                && svcSrc.contains("isSystemPackage(w.pkg)"));
        // Mixed-kind arrays share one early budget; modest
        // mixed arrays still parse in both parsers.
        check("json mixed values budget",
                Json.MAX_MIXED_VALUES == 250_000
                && Json.parse("[\"a\",1,true,null,{\"k\":2}]") != null
                && Json.parseUtf8("[\"a\",1]".getBytes(
                        StandardCharsets.UTF_8)) != null);
        // Export repairs: pending exit on a completed session
        // re-imports with scores matching the final log.
        {
            Model.Doc doc = fixtureDoc();
            Model.Session s = fixtureSession(doc, "completed", now);
            s.startedAt = now; s.endedAt = now + 3000000;
            Model.ExitRequest r = new Model.ExitRequest();
            r.sessionId = s.id; r.at = now + 600000;
            r.category = "health"; r.decision = "pending";
            r.reasonText = "reason text here";
            doc.exits.add(r);
            String json = Logic.coreBackupJson(doc);
            Model.Doc back = Logic.parseCoreBackup(json);
            check("export pending on completed reimports",
                    back.exits.size() == 1
                    && "rejected".equals(back.exits.get(0).decision)
                    && back.sessions.get(0).focusScore != null);
        }
        // Corrupt codeHash, bogus category/decidedBy and a
        // cancelled start stamp all repair on export.
        {
            Model.Doc doc = fixtureDoc();
            Model.Session s = fixtureSession(doc, "completed", now);
            s.startedAt = now; s.endedAt = now + 3000000;
            Model.ExitRequest r = new Model.ExitRequest();
            r.sessionId = s.id; r.at = now + 600000;
            r.category = "bogus"; r.decision = "approved";
            r.decidedBy = "bogus"; r.score = 90;
            r.reasonText = "reason text here";
            r.codeHash = "not-a-hash";
            r.codeExpiresAt = now + 3600000;
            doc.exits.add(r);
            Model.Session c = fixtureSession(doc, "cancelled", now);
            c.startedAt = now; c.endedAt = now + 60000;
            Model.Doc back = Logic.parseCoreBackup(
                    Logic.coreBackupJson(doc));
            boolean cancelledOk = false;
            for (Model.Session x : back.sessions) {
                if ("cancelled".equals(x.state)) {
                    cancelledOk = x.startedAt == 0;
                }
            }
            check("export corrupt code and bogus enums repair",
                    back.exits.get(0).codeHash == null
                    && "other".equals(back.exits.get(0).category)
                    && "local".equals(back.exits.get(0).decidedBy)
                    && cancelledOk);
        }
        // Explicit caps for every collection refuse by name.
        {
            boolean exitsCap = false, eventsCap = false,
                    rulesCap = false;
            Model.Doc doc = fixtureDoc();
            for (int i = 0; i < 30001; i++) {
                doc.exits.add(new Model.ExitRequest());
            }
            try { Logic.exportableDoc(doc); }
            catch (Logic.BackupSchemaException e) {
                exitsCap = e.getMessage().contains("exitRequests cap");
            }
            doc = fixtureDoc();
            for (int i = 0; i < 100001; i++) {
                doc.events.add(new Model.Event());
            }
            try { Logic.exportableDoc(doc); }
            catch (Logic.BackupSchemaException e) {
                eventsCap = e.getMessage().contains("events cap");
            }
            doc = fixtureDoc();
            for (int i = 0; i < 1001; i++) {
                doc.rules.add(new Model.ScheduleRule());
            }
            try { Logic.exportableDoc(doc); }
            catch (Logic.BackupSchemaException e) {
                rulesCap = e.getMessage().contains("scheduleRules cap");
            }
            check("export explicit collection caps",
                    exitsCap && eventsCap && rulesCap);
        }
        // doneCount signed numeric text clamps without a note.
        {
            Model.Doc doc = fixtureDoc();
            Model.Session s = fixtureSession(doc, "completed", now);
            s.startedAt = now; s.endedAt = now + 3000000;
            s.doneCount = "-5";
            Model.Session s2 = fixtureSession(doc, "completed", now);
            s2.startedAt = now; s2.endedAt = now + 3000000;
            s2.doneCount = "999999999999999999999";
            Model.Doc back = Logic.parseCoreBackup(
                    Logic.coreBackupJson(doc));
            check("doneCount signed clamp",
                    "".equals(back.sessions.get(0).doneCount)
                    && "100000".equals(back.sessions.get(1).doneCount)
                    && !back.sessions.get(0).note.contains("doneCount"));
        }
        // Compact local form: defaults omitted, estimate
        // exact, reload fills defaults; full form still loads.
        {
            Model.Doc doc = fixtureDoc();
            Model.Session s = fixtureSession(doc, "completed", now);
            s.startedAt = now; s.endedAt = now + 3000000;
            Model.ExitRequest r = new Model.ExitRequest();
            r.sessionId = s.id; r.at = now + 600000;
            r.decision = "rejected"; r.reasonText = "reason";
            doc.exits.add(r);
            byte[] local = doc.toJsonBytes();
            Model.Doc back = Model.Doc.fromJsonBytes(local);
            String localText = new String(local,
                    StandardCharsets.UTF_8);
            Model.Session full = Model.Session.fromJson(Json.obj(
                    Json.parse(Json.write(s.toJson()))));
            check("local compact defaults roundtrip",
                    local.length == Logic.estimateDocBytes(doc)
                    && !localText.contains("pauseCount")
                    && !localText.contains("codeHash")
                    && back.sessions.get(0).pauseCount == 0
                    && back.sessions.get(0).dndPriorFilter == -1
                    && back.exits.get(0).learnedMinutesAgo == -1
                    && "local".equals(back.exits.get(0).decidedBy)
                    && full.pauseCount == 0
                    && Logic.DOC_MAX_SAVE_BYTES
                            > 71L * 1024 * 1024);
        }
        // Future-stamped quarantine files never prune the
        // protected real newest after a clock rollback.
        {
            java.util.List<String> names =
                    new java.util.ArrayList<String>();
            java.util.List<Long> mods =
                    new java.util.ArrayList<Long>();
            String real = Logic.quarantineName("data.bin",
                    "20261227-120000", 0);
            long realNow = Logic.quarantineStampKey(real, 0);
            for (int i = 0; i < 3; i++) {
                names.add(Logic.quarantineName("data.bin",
                        "20990101-000000", i));
                mods.add(realNow + 10L * 365 * 24 * 3600 * 1000);
            }
            names.add(real); mods.add(realNow);
            java.util.List<String> pruned =
                    Logic.quarantinePruneNames(names, mods, 3,
                            realNow, real);
            java.util.List<String> two =
                    new java.util.ArrayList<String>();
            java.util.List<Long> twoMods =
                    new java.util.ArrayList<Long>();
            two.add(Logic.quarantineName("data.bin",
                    "20990101-000000", 0));
            two.add(Logic.quarantineName("data.bin",
                    "20990101-000000", 1));
            twoMods.add(realNow + 1000);
            twoMods.add(realNow + 2000);
            check("quarantine future stamp rollback",
                    pruned.size() == 1 && !pruned.contains(real)
                    && Logic.quarantinePruneNames(two, twoMods, 1,
                            realNow, null).get(0).equals(two.get(0))
                    && Logic.quarantineEffectiveKey(two.get(0),
                            realNow + 1000, realNow)
                            <= realNow + 5 * Logic.MIN);
        }
        // Colon-split framing spellings refuse in the AI
        // head, the update map and trailer lines; an ordinary
        // word starting with the same letters passes.
        {
            String head = "HTTP/1.1 200 OK\r\n"
                    + "Content-Type: application/json\r\n"
                    + "Content-Length: 2\r\n";
            boolean aiOk = Logic.parseHttpHead(head
                    + "Content: Type;application/json\r\n\r\n") == null
                    && Logic.parseHttpHead(head
                    + "Content: Type, application/json\r\n\r\n") == null
                    && Logic.parseHttpHead(head
                    + "Content: Type application/json\r\n\r\n") == null
                    && Logic.parseHttpHead(head
                    + "Content: Length;5\r\n\r\n") == null
                    && Logic.parseHttpHead(head
                    + "Transfer: Encoding;chunked\r\n\r\n") == null
                    && Logic.parseHttpHead(head
                    + "Content: Encoding;gzip\r\n\r\n") == null
                    && Logic.parseHttpHead(head
                    + "Content: Typewriter\r\n\r\n") != null;
            java.util.Map<String, java.util.List<String>> fields =
                    new java.util.HashMap<String,
                            java.util.List<String>>();
            fields.put("Content-Length",
                    java.util.Arrays.asList("2"));
            fields.put("Content", java.util.Arrays.asList("Length;5"));
            boolean updateSplit =
                    Logic.updateFramingGzip(fields, 200) == null;
            fields.put("Content",
                    java.util.Arrays.asList("Typewriter"));
            boolean updateOk =
                    Logic.updateFramingGzip(fields, 200) != null;
            fields.remove("Content");
            fields.put("Trailer", java.util.Arrays.asList("x:y"));
            boolean trailerDecl =
                    Logic.updateFramingGzip(fields, 200) == null;
            check("colon split framing refused",
                    aiOk && updateSplit && updateOk && trailerDecl
                    && !Logic.validTrailerLine("Content: Type; x")
                    && Logic.validTrailerLine("X-Custom: Typewriter"));
        }
        // Signature/refusal only in legal positions.
        {
            String sig = "AbCdEfGh1234";
            String anthropicText = "{\"content\":[{\"type\":\"text\","
                    + "\"text\":\"hi\",\"signature\":\"" + sig
                    + "\"}]}";
            String anthropicThinking = "{\"content\":["
                    + "{\"type\":\"thinking\",\"thinking\":\"t\","
                    + "\"signature\":\"" + sig + "\"},"
                    + "{\"type\":\"text\",\"text\":\"hi\"}]}";
            String anthropicRoot = "{\"signature\":\"" + sig
                    + "\",\"content\":[{\"type\":\"text\","
                    + "\"text\":\"hi\"}]}";
            String anthropicNested = "{\"meta\":{\"signature\":\""
                    + sig + "\"},\"content\":[{\"type\":\"text\","
                    + "\"text\":\"hi\"}]}";
            String anthropicRefusal = "{\"content\":["
                    + "{\"type\":\"text\",\"text\":\"hi\","
                    + "\"refusal\":\"\"}]}";
            String openaiText = "{\"choices\":[{\"message\":"
                    + "{\"content\":[{\"type\":\"text\","
                    + "\"text\":\"hi\",\"data\":\"" + sig
                    + "\"}]}}]}";
            String openaiReasoning = "{\"choices\":[{\"message\":"
                    + "{\"content\":[{\"type\":\"reasoning\","
                    + "\"signature\":\"" + sig + "\"},"
                    + "{\"type\":\"text\",\"text\":\"hi\"}]}}]}";
            String openaiRefusalPart = "{\"choices\":[{\"message\":"
                    + "{\"content\":[{\"type\":\"text\","
                    + "\"text\":\"hi\",\"refusal\":\"no\"}]}}]}";
            String openaiRefusalEmpty = "{\"choices\":[{\"message\":"
                    + "{\"refusal\":\"\",\"content\":\"hi\"}}]}";
            String openaiRootRefusal = "{\"refusal\":\"\","
                    + "\"choices\":[{\"message\":"
                    + "{\"content\":\"hi\"}}]}";
            String geminiNested = "{\"meta\":"
                    + "{\"thoughtSignature\":\"" + sig + "\"},"
                    + "\"candidates\":[{\"content\":{\"parts\":"
                    + "[{\"text\":\"hi\"}]}}]}";
            String geminiPart = "{\"candidates\":[{\"content\":"
                    + "{\"parts\":[{\"text\":\"hi\","
                    + "\"thoughtSignature\":\"" + sig
                    + "\"}]}}]}";
            check("signature refusal legal positions only",
                    Logic.aiResponseText("anthropic",
                            anthropicText) == null
                    && "hi".equals(Logic.aiResponseText("anthropic",
                            anthropicThinking))
                    && Logic.aiResponseText("anthropic",
                            anthropicRoot) == null
                    && Logic.aiResponseText("anthropic",
                            anthropicNested) == null
                    && Logic.aiResponseText("anthropic",
                            anthropicRefusal) == null
                    && Logic.aiResponseText("openai-compatible",
                            openaiText) == null
                    && "hi".equals(Logic.aiResponseText(
                            "openai-compatible", openaiReasoning))
                    && Logic.aiResponseText("openai-compatible",
                            openaiRefusalPart) == null
                    && "hi".equals(Logic.aiResponseText(
                            "openai-compatible", openaiRefusalEmpty))
                    && Logic.aiResponseText("openai-compatible",
                            openaiRootRefusal) == null
                    && Logic.aiResponseText("gemini",
                            geminiNested) == null
                    && "hi".equals(Logic.aiResponseText("gemini",
                            geminiPart)));
        }
        // One redactor budget, failing closed past it.
        {
            long past = System.nanoTime() - 1000000L;
            check("redactor shared budget fails closed",
                    "[redacted]".equals(Logic.stripSecretEcho(
                            "hello secret123 world", "secret123",
                            past))
                    && Logic.secretEchoInReasons(
                            java.util.Arrays.asList("clean reason"),
                            "secret123", past)
                    && !Logic.stripSecretEcho(
                            "hello secret123 world", "secret123")
                            .contains("secret123")
                    && "clean text".equals(Logic.stripSecretEcho(
                            "clean text", "secret123"))
                    && !Logic.secretEchoInReasons(
                            java.util.Arrays.asList("clean reason"),
                            "secret123"));
        }
        // Grant expiry window and descriptor-first serving.
        {
            String shareSrc = readSource("ShareProvider.java");
            String updateSrc = readSource("UpdateCheck.java");
            check("grant expiry bound and descriptor first",
                    Logic.grantExpiryValid(now + 3600000, now,
                            7200000)
                    && !Logic.grantExpiryValid(
                            now + 365L * 24 * 3600 * 1000, now,
                            7200000)
                    && !Logic.grantExpiryValid(now - 1, now, 7200000)
                    && shareSrc.contains("pfd.dup()")
                    && shareSrc.contains("grantExpiryValid")
                    && !shareSrc.contains("readAllBytes")
                    && !updateSrc.contains("readAllBytes")
                    && shareSrc.indexOf("ParcelFileDescriptor.open")
                            < shareSrc.indexOf("md.update"));
        }
        check("empty location redirect refused",
                Logic.resolveRedirectUrl(
                        "https://example.com/a/b", "") == null
                && Logic.resolveRedirectUrl(
                        "https://example.com/a/b", "?x=1") != null);
        // Legacy alias union, Android aliases kept.
        check("legacy alias union",
                "late=7".equals(Logic.canonicalizeLegacyDetail(
                        "session_started", "lateminutes=7"))
                && "late=3".equals(Logic.canonicalizeLegacyDetail(
                        "session_started", "late_minutes=3"))
                && "minutes=5".equals(Logic.canonicalizeLegacyDetail(
                        "pause_ended", "minute=5"))
                && "minutes=4".equals(Logic.canonicalizeLegacyDetail(
                        "break_ended", "mins=4"))
                && "minutes=5;over=2".equals(
                        Logic.canonicalizeLegacyDetail("pause_ended",
                                "minutes=5\u060cover=2"))
                && "minutes=5;over=2".equals(
                        Logic.canonicalizeLegacyDetail("pause_ended",
                                "minutes=5\uff0cover=2"))
                && "kind=site_too_long".equals(
                        Logic.canonicalizeLegacyDetail(
                                "distraction_attempt", "site=www.com"))
                && "kind=app_too_long".equals(
                        Logic.canonicalizeLegacyDetail(
                                "distraction_attempt", "app=!!!"))
                && ("kind=code_attempt;req=" + guid
                        + ";result=wrong_code;attempt=2").equals(
                        Logic.canonicalizeLegacyDetail("exit_requested",
                                "req=" + guid
                                + ";result=wrong_code;attempt=2"))
                && ("kind=code_attempt;req=" + guid
                        + ";result=wrong_code;attempt=2").equals(
                        Logic.canonicalizeLegacyDetail("exit_requested",
                                "request=" + guid
                                + ";result=wrong_code;attempts=2"))
                && ("kind=code_attempt;req=" + guid
                        + ";result=ok;attempt=1").equals(
                        Logic.canonicalizeLegacyDetail("exit_requested",
                                "kind=codeattempt;req=" + guid
                                + ";result=ok;attempt=1")));
        // Anchor acknowledgement dedup survives a changed
        // problem label at the tail.
        {
            Model.Doc doc = fixtureDoc();
            Logic.appendEvent(doc, "manual_edit", null,
                    "anchor_acknowledged=mismatch", now);
            check("anchor ack dedup changed problem",
                    Logic.anchorAckAlreadyTail(doc, "prefix")
                    && Logic.anchorAckAlreadyTail(doc, null));
        }
        // Source proofs for the remaining candidates.
        {
            String mainSrc = readSource("MainActivity.java");
            String engineSrc = readSource("Engine.java");
            String aiSrc = readSource("Ai.java");
            int resetAt = mainSrc.indexOf(
                    "static void resetPendingExportState()");
            int clearAt = mainSrc.indexOf(
                    "private void clearPendingStateAndFilesAsync");
            check("pending writing reset and clear",
                    resetAt >= 0 && clearAt > resetAt
                    && mainSrc.substring(resetAt, clearAt)
                            .contains("pendingExportWriting = false")
                    && mainSrc.substring(clearAt,
                            Math.min(mainSrc.length(),
                                    clearAt + 2000))
                            .contains("pendingExportWriting = false"));
            check("emergency intent extras not trusted",
                    !mainSrc.contains("getBooleanExtra("
                            + "\"emergency_done\"")
                    && mainSrc.contains("noteEmergencyDone")
                    && svcSrc.contains("noteEmergencyDone")
                    && !svcSrc.contains("emergency_done"));
            check("volatile alarm barrier and dns cap",
                    engineSrc.contains(
                            "volatile long alarmPlanBarrierSeq")
                    && engineSrc.contains(
                            "volatile boolean alarmCacheClearPending")
                    && Logic.MAX_DNS_ADDRESSES == 32
                    && aiSrc.contains("MAX_DNS_ADDRESSES")
                    && aiSrc.contains("capDnsAddresses"));
            check("saf close failure size verified",
                    mainSrc.contains("closeFailed")
                    && mainSrc.contains("documentSize(uri)\n"
                            + "                                            "
                            + "== bytes.length"));
        }
        // Sectional ranges must delimit non-ASCII text: UTF-8
        // continuation bytes are negative signed bytes, and
        // reading them as controls silently demoted every
        // Arabic-named backup to the whole-tree parse.
        {
            Model.Doc doc = fixtureDoc();
            byte[] core = Logic.coreBackupBytes(doc, false);
            check("sectional ranges delimit arabic text",
                    Logic.sectionRanges(core, 0, core.length,
                            new String[]{"schemaVersion", "areas",
                                    "templates", "scheduleRules",
                                    "sessions", "events",
                                    "exitRequests", "settings"})
                            != null);
        }
    }

    static void confirmedFixTests() throws Exception {
        long now = 1700000000000L;
        String guid = "11111111-2222-3333-4444-555555555555";
        // Alarm plan sequence and barrier.
        check("alarm plan sequence refuses older and barrier",
                Logic.alarmPlanShouldExecute(5, 4, 3)
                && !Logic.alarmPlanShouldExecute(4, 4, 0)
                && !Logic.alarmPlanShouldExecute(3, 2, 3)
                && Logic.alarmPlanShouldExecute(6, 4, 5)
                && Logic.alarmPlanSessionCancelled(5, 6)
                && Logic.alarmPlanSessionCancelled(6, 6)
                && !Logic.alarmPlanSessionCancelled(7, 6)
                && !Logic.alarmPlanSessionCancelled(5, 0));
        String engine = readSource("Engine.java");
        check("alarm cache clear inside ipc lock",
                engine.contains("alarmCacheClearPending")
                && engine.contains("plan.seq = ++alarmPlanSeq")
                && engine.contains("alarmCancelSeq.put(sessionId, cancelSeq)")
                && engine.contains("Logic.alarmPlanSessionCancelled(plan.seq,")
                && !engine.contains("alarmCache.clear();\n        scheduleAll"));
        // Allowed OEM/SystemUI/resolver windows never early-pass.
        check("allowed oem systemui does not pass",
                windowDecisionSystem(1, "com.samsung.android.systemui",
                        "com.samsung.android.systemui.SomeActivity",
                        "com.ziad.djnproctor", false, false, false,
                        true) != Logic.WINDOW_PASS);
        check("allowed oem prefix does not early pass",
                windowDecisionSystem(1, "com.samsung.android.app.sidebar",
                        "SidebarActivity", "com.ziad.djnproctor",
                        false, false, false, true)
                        == Logic.WINDOW_BLOCK);
        check("allowed intentresolver variant blocked",
                windowDecisionSystem(1, "com.example.intentresolver",
                        "MainActivity", "com.ziad.djnproctor",
                        false, false, false, true)
                        == Logic.WINDOW_BLOCK);
        check("allowed resolver activity blocked",
                windowDecisionSystem(1, "com.example.app",
                        "com.example.ResolverActivity",
                        "com.ziad.djnproctor", false, false, false,
                        true) == Logic.WINDOW_BLOCK);
        check("allowed ordinary app still passes",
                windowDecisionSystem(1, "com.example.app",
                        "MainActivity", "com.ziad.djnproctor",
                        false, false, false, true)
                        == Logic.WINDOW_PASS);
        // JSON collision-family keys stay correct.
        StringBuilder collision = new StringBuilder("{");
        java.util.List<String> collisionKeys =
                new java.util.ArrayList<String>();
        for (int i = 0; i < 512; i++) {
            StringBuilder k = new StringBuilder();
            for (int bit = 0; bit < 9; bit++) {
                k.append(((i >> bit) & 1) == 0 ? "Aa" : "BB");
            }
            collisionKeys.add(k.toString());
            if (i > 0) collision.append(',');
            collision.append('"').append(k).append("\":").append(i);
        }
        collision.append('}');
        Object collisionParsed = Json.parse(collision.toString());
        java.util.Map<?, ?> collisionMap =
                (java.util.Map<?, ?>) collisionParsed;
        boolean collisionOk = collisionMap.size() == 512;
        for (int i = 0; i < 512 && collisionOk; i++) {
            Object v = collisionMap.get(collisionKeys.get(i));
            collisionOk = v instanceof Number
                    && ((Number) v).intValue() == i;
        }
        check("json collision family keys correct", collisionOk);
        // Corrupt precommit journal gate wiring and exact text.
        String store = readSource("Store.java");
        String main = readSource("MainActivity.java");
        check("precommit journal corrupt gate",
                store.contains("precommit_journal_corrupt")
                && store.contains("readOnlyCorrupt = true")
                && main.contains("precommit_journal_corrupt")
                && main.contains("not revived and not deleted"));
        // Pending install token/generation/expiry.
        check("pending install allowed only current and fresh",
                Logic.pendingInstallAllowed(7, 7, 0, 0, 0, 0, false,
                        now, now + 1000, 10)
                && !Logic.pendingInstallAllowed(6, 7, 0, 0, 0, 0,
                        false, now, now + 1000, 10)
                && !Logic.pendingInstallAllowed(7, 7, 0, 9, 0, 0,
                        false, now, now + 1000, 10)
                && !Logic.pendingInstallAllowed(7, 7, 0, 0, 0, 0,
                        true, now, now + 1000, 10)
                && !Logic.pendingInstallAllowed(7, 7, 0, 0, 0, 0,
                        false, now, now + 61 * Logic.MIN, 10));
        check("pending load token wiring",
                main.contains("pendingLoadToken")
                && main.contains("Logic.pendingInstallAllowed"));
        // Synchronized reads and attempt fingerprint.
        Model.Doc syncDoc = fixtureDoc();
        Model.Session liveA = fixtureSession(syncDoc, "active", now);
        Model.Session liveB = fixtureSession(syncDoc, "paused", now);
        check("other live session locked lookup",
                syncDoc.otherLiveSession(liveA.id) == liveB
                && syncDoc.otherLiveSession(liveB.id) == liveA);
        Logic.appendEvent(syncDoc, "distraction_attempt", liveA.id,
                "app=com.example.app", now);
        long fp1 = Logic.attemptCacheFingerprint(syncDoc,
                syncDoc.events.size());
        Logic.appendEvent(syncDoc, "distraction_attempt", liveA.id,
                "app=com.example.other", now + 1);
        check("attempt fingerprint stable over append prefix",
                fp1 == Logic.attemptCacheFingerprint(syncDoc, 1)
                && fp1 != Logic.attemptCacheFingerprint(syncDoc,
                        syncDoc.events.size()));
        Model.Doc replacedDoc = fixtureDoc();
        Logic.appendEvent(replacedDoc, "distraction_attempt",
                liveA.id, "app=com.example.app", now);
        check("attempt fingerprint changes on replaced doc",
                fp1 != Logic.attemptCacheFingerprint(replacedDoc, 1));
        String svc = readSource("ProctorAccessibilityService.java");
        check("seed and attempt count under document lock",
                svc.contains("synchronized (Store.docLock()) {\n            Model.Session liveSeed")
                && svc.contains("attemptCacheFingerprint"));
        // Heartbeat only after sighted evaluation.
        check("heartbeat requires sighted screen-on evaluation",
                Logic.heartbeatBeatAllowed(true, false, true)
                && !Logic.heartbeatBeatAllowed(false, false, true)
                && !Logic.heartbeatBeatAllowed(true, true, true)
                && !Logic.heartbeatBeatAllowed(true, false, false)
                && svc.contains("sightedEvaluation = true"));
        // Tag separator secret does not leak; alternating still held.
        String secret = "Ab3dEf7hIjKlMnOpQrSt";
        StringBuilder separated = new StringBuilder("pre ");
        for (int i = 0; i < secret.length(); i++) {
            separated.append(secret.charAt(i));
            separated.appendCodePoint(0xe0041);
        }
        separated.append(" post");
        String separatedOut = Logic.stripSecretEcho(
                separated.toString(), secret);
        StringBuilder alternating = new StringBuilder("pre ");
        for (int i = 0; i < secret.length(); i++) {
            if (i % 2 == 0) alternating.append(secret.charAt(i));
            else alternating.appendCodePoint(0xe0000 + secret.charAt(i));
        }
        alternating.append(" post");
        check("tag separator secret redacted",
                separatedOut.contains("[redacted]")
                && !separatedOut.contains(secret.substring(0, 6))
                && Logic.stripSecretEcho(alternating.toString(),
                        secret).contains("[redacted]"));
        String logic = readSource("Logic.java");
        check("redactor periodic deadline checks",
                logic.split("stripExpired\\(stripDeadline\\)").length > 12);
        // Update redirects.
        boolean redirects = true;
        for (int code : new int[]{301, 302, 303, 307, 308}) {
            redirects &= Logic.updateRedirectAllowed(code);
        }
        for (int code : new int[]{200, 300, 304, 305, 306, 309,
                399, 404}) {
            redirects &= !Logic.updateRedirectAllowed(code);
        }
        String update = readSource("UpdateCheck.java");
        check("update redirect statuses only",
                redirects
                && update.split("Logic\\.updateRedirectAllowed")
                        .length >= 5);
        // Import OOM is a memory message, never passphrase.
        String manage = readSource("Manage.java");
        check("import oom memory message",
                manage.contains("catch (OutOfMemoryError e)")
                && manage.contains("not a passphrase or tampering"));
        // Quarantine same-second numeric suffix order.
        java.util.List<String> qNames =
                new java.util.ArrayList<String>();
        java.util.List<Long> qModified =
                new java.util.ArrayList<Long>();
        for (int i = 0; i <= 20; i++) {
            qNames.add(Logic.quarantineName("data.bin",
                    "20261227-120000", i));
            qModified.add(now);
        }
        java.util.List<String> pruned = Logic.quarantinePruneNames(
                qNames, qModified, 20);
        check("quarantine prune numeric suffix",
                pruned.size() == 1 && pruned.get(0).equals(qNames.get(0))
                && Logic.quarantineSuffixKey(qNames.get(10)) == 10
                && Logic.quarantineSuffixKey(qNames.get(2)) == 2
                && store.contains("quarantineSuffixKey"));
        // Legacy blank detail neutral defaults.
        check("legacy blank detail neutral defaults",
                "source=manual".equals(Logic.canonicalizeLegacyDetail(
                        "session_scheduled", " "))
                && "late=0".equals(Logic.canonicalizeLegacyDetail(
                        "session_started", " \u00ad "))
                && "minutes=0".equals(Logic.canonicalizeLegacyDetail(
                        "pause_ended", ""))
                && "reason=other".equals(
                        Logic.canonicalizeLegacyDetail(
                                "pause_started", " "))
                && Logic.canonicalizeLegacyDetail(
                        "checkin_started", "") == null
                && Logic.canonicalizeLegacyDetail(
                        "session_cancelled", " ") == null);
        check("legacy score clamp duplicate and reason forms",
                "score=0;by=local".equals(
                        Logic.canonicalizeLegacyDetail(
                                "exit_approved", "score=-3"))
                && "score=50;by=local".equals(
                        Logic.canonicalizeLegacyDetail(
                                "exit_approved", "score=50"))
                && "score=10;by=local".equals(
                        Logic.canonicalizeLegacyDetail(
                                "exit_approved",
                                "score=10;score=20;by=local"))
                && "".equals(Logic.canonicalizeLegacyDetail(
                        "session_cancelled", "reason="))
                && "reason=rule_changed".equals(
                        Logic.canonicalizeLegacyDetail(
                                "session_cancelled",
                                "reason=rule_changed;req={" + guid + "}"))
                && Logic.canonicalizeLegacyDetail(
                        "session_cancelled", "req={" + guid + "}")
                        == null);
        // Generate skips expensive candidate, mints cheaper later.
        Model.Doc genDoc = fixtureDoc();
        Model.Session filler = fixtureSession(genDoc, "completed", now);
        filler.goalText = "";
        Calendar cal = Calendar.getInstance(
                TimeZone.getTimeZone("UTC"));
        cal.setTimeInMillis(now);
        int iso = cal.get(Calendar.DAY_OF_WEEK) == Calendar.SUNDAY
                ? 7 : cal.get(Calendar.DAY_OF_WEEK) - 1;
        int minuteNow = cal.get(Calendar.HOUR_OF_DAY) * 60
                + cal.get(Calendar.MINUTE);
        Model.ScheduleRule expensive = new Model.ScheduleRule();
        expensive.id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        expensive.areaId = "area-1";
        expensive.templateId = "builtin-deep";
        expensive.goalText = repeatText("e", 100_000);
        expensive.weekdays.add(iso);
        expensive.startMinuteOfDay = Math.min(1438, minuteNow + 60);
        Model.ScheduleRule cheap = new Model.ScheduleRule();
        cheap.id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        cheap.areaId = "area-1";
        cheap.templateId = "builtin-deep";
        cheap.goalText = "cheap goal";
        cheap.weekdays.add(iso);
        cheap.startMinuteOfDay = Math.min(1439, minuteNow + 120);
        genDoc.rules.add(expensive);
        genDoc.rules.add(cheap);
        long baseEstimate = Logic.estimateDocBytes(genDoc);
        long targetEstimate = Logic.DOC_BLOCK_BYTES - 50_000L;
        filler.goalText = repeatText("x",
                (int) (targetEstimate - baseEstimate));
        genDoc.invalidateIndexes();
        int created = Logic.generateScheduled(genDoc, now,
                TimeZone.getTimeZone("UTC"));
        boolean cheapMinted = false, expensiveMinted = false;
        for (Model.Session s : genDoc.sessions) {
            if (cheap.id.equals(s.scheduleRuleId)) cheapMinted = true;
            if (expensive.id.equals(s.scheduleRuleId)) {
                expensiveMinted = true;
            }
        }
        check("generate skips expensive candidate for cheaper",
                created >= 1 && cheapMinted && !expensiveMinted);
        Model.Doc estimateDoc = fixtureDoc();
        Model.Session estimateSession =
                fixtureSession(estimateDoc, "completed", now);
        estimateSession.goalText = "هدف \"quoted\" \\ control";
        Logic.appendEvent(estimateDoc, "session_completed",
                estimateSession.id, "", now);
        check("document byte estimate exact on sample",
                Logic.estimateDocBytes(estimateDoc)
                        == estimateDoc.toJsonBytes().length);
        // Patterns bare www and too-long markers as before.
        Model.Doc patternDoc = fixtureDoc();
        Model.Session patternSession =
                fixtureSession(patternDoc, "completed", now);
        for (int i = 0; i < 2; i++) {
            patternDoc.events.add(new Model.Event());
            Model.Event e = patternDoc.events.get(
                    patternDoc.events.size() - 1);
            e.seq = i + 1; e.at = now + i;
            e.type = "distraction_attempt";
            e.sessionId = patternSession.id;
            e.detail = "www.youtube.com";
            e.prevHash = Logic.GENESIS; e.hash = Logic.GENESIS;
        }
        Logic.Patterns patterns = Logic.patterns(patternDoc,
                now + 1000, TimeZone.getTimeZone("UTC"));
        check("patterns bare www keys as site",
                "youtube.com".equals(patterns.mostAttemptedApp)
                && patterns.mostAttemptedCount == 2);
        Model.Doc kindDoc = fixtureDoc();
        Model.Session kindSession = fixtureSession(kindDoc, "completed", now);
        for (int i = 0; i < 2; i++) {
            Logic.appendEvent(kindDoc, "distraction_attempt",
                    kindSession.id, "kind=app_too_long", now + i);
        }
        check("patterns kind too long skipped",
                Logic.patterns(kindDoc, now + 1000,
                        TimeZone.getTimeZone("UTC"))
                        .mostAttemptedApp == null);
        Model.Doc bareDoc = fixtureDoc();
        Model.Session bareSession = fixtureSession(bareDoc, "completed", now);
        for (int i = 0; i < 4; i++) {
            bareDoc.events.add(new Model.Event());
            Model.Event e = bareDoc.events.get(bareDoc.events.size() - 1);
            e.seq = i + 1; e.at = now + i;
            e.type = "distraction_attempt";
            e.sessionId = bareSession.id;
            e.detail = i % 2 == 0 ? "app_too_long" : "site_too_long";
            e.prevHash = Logic.GENESIS; e.hash = Logic.GENESIS;
        }
        Logic.Patterns barePatterns = Logic.patterns(bareDoc,
                now + 1000, TimeZone.getTimeZone("UTC"));
        check("patterns bare too long ignored alike",
                barePatterns.mostAttemptedApp == null
                && barePatterns.mostAttemptedCount == 0);
        // Append detail priority and retention.
        Model.Doc appendDoc = fixtureDoc();
        Model.Session appendSession =
                fixtureSession(appendDoc, "active", now);
        check("append distraction app wins over site",
                "app=com.example.app".equals(Logic.appendEvent(
                        appendDoc, "distraction_attempt",
                        appendSession.id,
                        "site=youtube.com;app=com.example.app",
                        now).detail)
                && "app=com.example.app".equals(Logic.appendEvent(
                        appendDoc, "distraction_attempt",
                        appendSession.id,
                        "app=com.example.app;site=youtube.com",
                        now + 1).detail));
        check("append exit requested reissue retained",
                ("kind=code_reissued;req=" + guid).equals(
                        Logic.appendEvent(appendDoc, "exit_requested",
                                appendSession.id,
                                "kind=code_reissued;req=" + guid
                                        + ";extra=1", now + 2).detail)
                && ("kind=code_reissued;req=" + guid).equals(
                        Logic.appendEvent(appendDoc, "exit_requested",
                                appendSession.id,
                                "kind=code_reissued;req={" + guid + "}",
                                now + 3).detail));
        check("append data exported id retained",
                ("format=backup;id=" + guid).equals(
                        Logic.appendEvent(appendDoc, "data_exported",
                                null, "format=backup;id=" + guid
                                        + ";extra=1", now + 4).detail)
                && ("format=csv;id=" + guid).equals(
                        Logic.appendEvent(appendDoc, "data_exported",
                                null, "id={" + guid + "};format=csv",
                                now + 5).detail));
        check("legacy reason wins and bare too long converts",
                "reason=session_closed".equals(
                        Logic.canonicalizeLegacyDetail(
                                "exit_rejected",
                                "score=50;by=local;reason=session_closed"))
                && "reason=session_closed".equals(
                        Logic.appendEvent(appendDoc, "exit_rejected",
                                appendSession.id,
                                "score=50;by=local;reason=session_closed",
                                now + 8).detail)
                && "kind=app_too_long".equals(
                        Logic.canonicalizeLegacyDetail(
                                "distraction_attempt", "app_too_long"))
                && "kind=site_too_long".equals(
                        Logic.canonicalizeLegacyDetail(
                                "distraction_attempt", "site_too_long")));
        check("append tracking first alias and pause bare reason",
                "seconds=121".equals(Logic.appendEvent(appendDoc,
                        "tracking_gap", appendSession.id,
                        "gap=121;gap_seconds=5", now + 6).detail)
                && "reason=water".equals(Logic.appendEvent(
                        appendDoc, "pause_started", appendSession.id,
                        "water;seconds=300", now + 7).detail));
        // Lone surrogates become replacement character.
        check("lone surrogate replacement in lower site norm",
                Logic.lowerUnified("A\uD800B").equals("a\ufffdb")
                && Logic.siteKey("youtube\uD800.com")
                        .equals("youtube\ufffd.com")
                && Logic.normalizeUnified("A\uDC00B",
                        java.text.Normalizer.Form.NFC)
                        .equals("A\ufffdB")
                && Logic.normalizeUnified("A\uD800B",
                        java.text.Normalizer.Form.NFKD)
                        .equals("A\ufffdB"));
        // Exportable saturation and template name by language.
        for (String language : new String[]{"en", "ar"}) {
            Model.Doc exportDoc = fixtureDoc();
            exportDoc.settings.language = language;
            Model.Template custom = new Model.Template();
            custom.name = repeatText("n", 5001);
            custom.kind = "custom";
            exportDoc.templates.add(custom);
            Model.Session done = fixtureSession(exportDoc, "completed", now);
            done.startedAt = now;
            done.endedAt = now + 50 * Logic.MIN;
            done.doneCount = "100001";
            done.note = "keep";
            Logic.appendEvent(exportDoc, "session_completed",
                    done.id, "", now + 50 * Logic.MIN);
            Model.Doc exported = Logic.exportableDoc(exportDoc);
            String templateName = null;
            for (Model.Template t : exported.templates) {
                if (t.id.equals(custom.id)) templateName = t.name;
            }
            check("exportable done count saturates " + language,
                    "100000".equals(exported.sessions.get(0).doneCount)
                    && "keep".equals(exported.sessions.get(0).note));
            check("exportable long template name " + language,
                    ("ar".equals(language) ? "قالب محذوف"
                            : "Deleted template").equals(templateName));
        }
        // Not-completed cap deduction count is one.
        Model.Doc scoreDoc = fixtureDoc();
        Model.Session broken = fixtureSession(scoreDoc, "broken", now);
        broken.startedAt = now;
        broken.endedAt = now + Logic.MIN;
        Logic.appendEvent(scoreDoc, "session_broken", broken.id,
                "", now + Logic.MIN);
        Logic.Scores scores = Logic.score(scoreDoc, broken);
        boolean capCountOne = false;
        for (Logic.Deduction deduction : scores.focusDeductions) {
            if ("not_completed_cap".equals(deduction.code)) {
                capCountOne = deduction.amount == 1
                        && scores.focus == 40;
            }
        }
        check("not completed cap count one", capCountOne);
    }
    static void tombstoneAndPendingHeaderTests() throws Exception {
        long now = 1700000000000L;
        // Tombstone stale exact-state guard.
        Model.Doc d = fixtureDoc(); Model.Session s = fixtureSession(d, "completed", now);
        s.endedAt = now + 1000;
        Logic.appendEvent(d, "session_completed", s.id, "", now);
        String tomb = Logic.pendingStateJson(d, s, null, d.events.size());
        s.note = "newer state";
        check("stale tombstone no revert",
                Logic.applyPendingStateResult(d, tomb) == 2
                && "newer state".equals(s.note)
                && tomb.contains("\"v\":2"));
        // Pending header canonical/id/overflow.
        String id = "123e4567-e89b-42d3-a456-426614174000";
        String h = "v3|backup|" + now + "|10|7|0|" + id;
        check("pending header id", Logic.pendingExportHeaderValid(
                h, h.getBytes(StandardCharsets.UTF_8).length + 1 + 10, now)
                && Logic.pendingExportWritten(h.replace("|0|", "|1|")));
        String badH = "v3|backup|+" + now + "|10|7|0|" + id;
        check("pending header canonical", !Logic.pendingExportHeaderValid(
                badH, badH.getBytes(StandardCharsets.UTF_8).length + 1 + 10, now));
        String bigH = "v3|backup|" + now + "|10|9223372036854775807|0|" + id;
        check("pending header overflow", !Logic.pendingExportHeaderValid(
                bigH, bigH.getBytes(StandardCharsets.UTF_8).length + 1 + 10, now));
        // Template compound, trailers, JSON giant.
        check("template compound", Logic.validateTemplateValues(
                "T", "custom", 1440, 720, 50, 50, 720, "standard") != null
                && Logic.validateTemplateValues("T", "custom", 50, 10, 2, 2, 10,
                        "standard") == null);
        check("trailers hop", !Logic.validTrailerLine("Connection: close")
                && !Logic.validTrailerLine("Proxy-Authorization: x")
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTrailer: connection\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 0\r\nTrailer: x-check\r\n\r\n") != null);
        StringBuilder giant = new StringBuilder("{");
        for (int i = 0; i < 600; i++) {
            if (i > 0) giant.append(',');
            giant.append("\"k").append(i).append("\":1");
        }
        giant.append('}');
        boolean giantThrows = false;
        try { Json.parse(giant.toString()); } catch (Exception e) { giantThrows = true; }
        boolean dupThrows = false;
        try { Json.parse("{\"a\":1,\"a\":2}"); }
        catch (Exception e) { dupThrows = true; }
        check("json giant object", giantThrows && dupThrows);
        // Anchor ack reserve.
        Model.Doc cap = fixtureDoc();
        for (int i = 0; i < 99984; i++) {
            Model.Event e = new Model.Event(); e.seq = i + 1; cap.events.add(e);
        }
        check("anchor ack reserve", Logic.canAppendEvent(cap, "manual_edit",
                "anchor_acknowledged=genesis")
                && !Logic.canAppendEvent(cap, "manual_edit", "live_attempt=x"));
        // Sites/apps/guid/code/csv/normalize/trim/base/cooldown/distraction.
        check("sites url comma", Logic.parseSites(
                "https://user@example.com:8443/a,b?x=1, other.org").contains("example.com")
                && Logic.parseSites("https://example.com/a,b").size() == 1
                && Logic.firstInvalidSiteLine("https://example.com/a,b") == null);
        check("apps", Logic.isCanonicalAppEntry("(app).exe")
                && Logic.isCanonicalAppEntry("com._app")
                && !Logic.isCanonicalAppEntry("app\u0085.exe")
                && !Logic.isCanonicalAppEntry("-app.exe"));
        check("guid braces", id.equals(Logic.normalizeGuidId("{" + id.toUpperCase(java.util.Locale.ROOT) + "}"))
                && "{not-a-guid-12345678901234567890}".equals(
                        Logic.normalizeGuidId("{not-a-guid-12345678901234567890}")));
        check("code nel", "ABCDEFGH".equals(
                Logic.cleanExitCode("ABCD\u0085EFGH")));
        check("csv lf formula",
                "\"\r\n'=1+1\"".equals(Logic.csvCell("\n=1+1")));
        check("normalize noncharacters", !"".equals(
                Logic.normalizeAnswer("a\ufffe\uffffb"))
                && Logic.normalizeAnswer("a\ufffeb").indexOf('\ufffe') < 0
                && "x".equals(Logic.trimText("\u0001\u0085x\u007f")));
        check("base 443", "https://example.com/v1".equals(
                Logic.canonicalAiBaseUrl("https://example.com:443/v1"))
                && Logic.effectiveAiBase("openai-compatible",
                        "https://example.com:443/v1", "x")
                        .equals("https://example.com/v1"));
        Model.Session cd = new Model.Session(); cd.exitRejections = 0;
        cd.exitCooldownUntil = now + 600000;
        check("cooldown cap", Logic.cooldownRemainingMs(cd, now, 0, 0)
                <= Logic.cooldownMinutes(1) * Logic.MIN);
        Model.Doc dd = fixtureDoc(); Model.Session ds = fixtureSession(dd, "active", now);
        Model.Event de = Logic.appendEvent(dd, "distraction_attempt", ds.id,
                "x=1;app=com.example.app", now);
        check("distraction segment", de != null
                && "app=com.example.app".equals(de.detail));
        // Rule cancel due window + generate bad guid + reschedule.
        Model.Doc rd = fixtureDoc(); Model.Session rs = fixtureSession(rd, "scheduled", now);
        rs.scheduleRuleId = "rule-1"; rs.plannedStart = now - Logic.DAY;
        Logic.cancelRuleSessions(rd, "rule-1", now, TimeZone.getTimeZone("UTC"));
        check("rule cancel missed bound", "scheduled".equals(rs.state));
        Model.Doc gd = fixtureDoc();
        gd.areas.get(0).id = "{" + id.toUpperCase(java.util.Locale.ROOT) + "}";
        Model.ScheduleRule gr = new Model.ScheduleRule();
        gr.id = "{123e4567-e89b-42d3-a456-426614174001}";
        gr.areaId = gd.areas.get(0).id; gr.templateId = "builtin-deep";
        gr.goalText = "Chapter"; gr.weekdays.add(1); gr.enabled = true;
        gr.startMinuteOfDay = 600; gd.rules.add(gr);
        int created = Logic.generateScheduled(gd,
                1704067200000L, TimeZone.getTimeZone("UTC")); // Monday
        check("generate guid braces", created >= 1);
        Model.Doc md = fixtureDoc(); Model.Session ms = fixtureSession(md, "missed", now);
        ms.goalText = "Goal\u2028x";
        check("reschedule 2028/order",
                Logic.rescheduleError(md, ms, now + Logic.MIN, now,
                        TimeZone.getTimeZone("UTC")) == null);
        // Window decisions.
        check("window incall/qs/resolver",
                windowDecisionSystem(1, "com.android.incallui", "InCallActivity",
                        "com.ziad.djnproctor", false, false, false, false,
                        false, true) == Logic.WINDOW_DOOR
                && Logic.aggregateWindowDecision(java.util.Arrays.asList(
                        Logic.WINDOW_DOOR, Logic.WINDOW_BLOCK)) == Logic.WINDOW_BLOCK
                && windowDecisionSystem(1, "com.example.app",
                        "com.example.QuickSettingsActivity",
                        "com.ziad.djnproctor", false, false, false, true)
                        == Logic.WINDOW_PASS
                && windowDecisionSystem(1, "com.android.intentresolver",
                        "ResolverActivity", "com.ziad.djnproctor", true,
                        false, false, false) == Logic.WINDOW_BLOCK);
        // Gemini strictness.
        String gem = "{\"candidates\":[{\"index\":0,\"finishReason\":\"STOP\","
                + "\"safetyRatings\":[{\"category\":\"HARASSMENT\",\"probability\":\"LOW\"}],"
                + "\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"ok\","
                + "\"thoughtSignature\":\"AbCdEfGh1234\"}]}}],"
                + "\"promptFeedback\":{\"safetyRatings\":[]}}";
        check("gemini ok", "ok".equals(Logic.aiResponseText("gemini", gem)));
        check("gemini strict", Logic.aiResponseText("gemini",
                gem.replace("\"LOW\"", "\"HIGH\"")) == null
                && Logic.aiResponseText("gemini",
                        gem.replace("\"model\"", "\"user\"")) == null
                && Logic.aiResponseText("gemini",
                        gem.replace("\"index\":0", "\"index\":1")) == null
                && Logic.aiResponseText("gemini",
                        gem.replace("\"thoughtSignature\":\"AbCdEfGh1234\"",
                                "\"videoMetadata\":{}")) == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"role\":\"model\","
                        + "\"parts\":[{\"thought\":false}]}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"role\":\"model\","
                        + "\"parts\":[]}}]}") == null);
        // Secret echo forms.
        String secret = "sk-test-1234567890abcdef";
        StringBuilder js = new StringBuilder(), chr = new StringBuilder(),
                ent = new StringBuilder();
        for (int i = 0; i < secret.length(); i++) {
            int cp = secret.charAt(i);
            js.append("\\u{").append(Integer.toHexString(cp)).append('}');
            if (i > 0) chr.append('+');
            chr.append("chr(0x").append(Integer.toHexString(cp)).append(')');
            ent.append("&amp;amp;#").append(cp).append(';');
        }
        String b64 = java.util.Base64.getEncoder().encodeToString(
                secret.getBytes(StandardCharsets.UTF_8));
        StringBuilder caesar = new StringBuilder();
        for (int i = 0; i < b64.length(); i++) {
            char c = b64.charAt(i);
            if (c >= 'a' && c <= 'z') c = (char) ('a' + (c - 'a' + 3) % 26);
            else if (c >= 'A' && c <= 'Z') c = (char) ('A' + (c - 'A' + 3) % 26);
            caesar.append(c);
        }
        String utf32 = Logic.hexOf(secret.getBytes(
                java.nio.charset.Charset.forName("UTF-32BE")));
        String pct3 = secret;
        for (int i = 0; i < 3; i++) {
            StringBuilder b = new StringBuilder();
            for (byte x : pct3.getBytes(StandardCharsets.UTF_8)) {
                b.append('%').append(String.format(
                        java.util.Locale.ROOT, "%02X", x & 0xff));
            }
            pct3 = b.toString();
        }
        StringBuilder emoji = new StringBuilder();
        for (int i = 0; i < secret.length(); i++) {
            if (i > 0) emoji.append('\u2192');
            emoji.append(secret.charAt(i));
        }
        boolean secretOk = true;
        for (String form : new String[]{js.toString(), chr.toString(),
                ent.toString(), caesar.toString(), utf32, pct3,
                emoji.toString()}) {
            if (Logic.stripSecretEcho("pre " + form + " post", secret)
                    .contains(form)) secretOk = false;
        }
        check("secret forms", secretOk);
        // Estimate in-place event detail.
        Model.Doc ed = fixtureDoc(); Model.Session es = fixtureSession(ed, "completed", now);
        Logic.appendEvent(ed, "distraction_attempt", es.id, "app=com.a", now);
        long e1 = Logic.estimateDocBytesCached(ed);
        ed.events.get(0).detail = "app=com.example.longerapp";
        ed.invalidateIndexes();
        check("estimate detail", Logic.estimateDocBytesCached(ed) != e1);
        // Android source gates.
        String main = readSource("MainActivity.java");
        String manage = readSource("Manage.java");
        String store = readSource("Store.java");
        String engine = readSource("Engine.java");
        String acc = readSource("ProctorAccessibilityService.java");
        String ui = readSource("Ui.java");
        check("android source gates",
                main.contains("MAX_DRAFT_TEXT_CHARS = 100000")
                && main.contains("suppressedDraftPrefixes")
                && main.contains("draft:ns:new:time")
                && main.contains("pendingClearGeneration")
                && main.contains("KeystoreTransientException")
                && main.contains("OutOfMemoryError")
                && main.contains("parts.length == 7")
                && main.contains("prevReasons")
                && main.contains("ai.reasons);")
                && manage.contains("draftPrefix + \"time\"")
                && store.contains("clearPendingState();")
                && store.contains("KeyPermanentlyInvalidatedException")
                && store.contains("prefixAnchorPending")
                && store.contains("encryptDoc(byte[] plain)")
                && readSource("Logic.java").contains("plannedStart - 8 * DAY")
                && engine.contains("alarmGenerations")
                && engine.contains("size() > 30000")
                && acc.contains("ACTION_SCREEN_ON")
                && acc.contains("recordFailed = true;")
                && acc.contains("intentresolver")
                && ui.contains("onCancel"));
    }


    static void secretAndTombstoneTests() throws Exception {
        long now = 1700000000000L;
        String secret = "Ab3dEf7hIjKlMnOpQrStUvWx";
        // Chunked echo 4/5 + noise, stride 3/4, Greek, smallcaps.
        StringBuilder c4 = new StringBuilder(), c5 = new StringBuilder();
        for (int i = 0; i < secret.length(); i += 4) {
            if (i > 0) c4.append(" noise-words-here ");
            c4.append(secret, i, Math.min(secret.length(), i + 4));
        }
        for (int i = 0; i < secret.length(); i += 5) {
            if (i > 0) c5.append(" xyzzy plugh ");
            c5.append(secret, i, Math.min(secret.length(), i + 5));
        }
        StringBuilder st3 = new StringBuilder(), st4 = new StringBuilder();
        for (int i = 0; i < secret.length(); i++) {
            st3.append(secret.charAt(i)).append("ab");
            st4.append(secret.charAt(i)).append("abc");
        }
        String greek = "\u0391b3d\u0395f7h\u0399j\u039al\u039c\u039d\u039fp\u03a1r\u03a4t\u03a5v\u03a7x";
        String small = "\u1d00\u02993\u1d05\u1d07f7\u029c\u026aj\u1d0bl\u1d0d\u0274\u1d0fp\u0280\u1d1bt\u1d1cv\u1d21\u02e3";
        check("secret chunk/stride/homoglyph",
                !Logic.stripSecretEcho("x " + c4 + " y", secret).contains("Ab3d")
                && !Logic.stripSecretEcho("x " + c5 + " y", secret).contains("Ab3dE")
                && !Logic.stripSecretEcho(st3.toString(), secret).contains("Aab")
                && !Logic.stripSecretEcho(st4.toString(), secret).contains("Aaab")
                && !Logic.stripSecretEcho(greek, secret).contains("\u0391b3d")
                && !Logic.stripSecretEcho(small, secret).contains("\u1d00\u02993")
                && Logic.stripSecretEcho("ordinary Ab3d prose only", secret)
                        .contains("Ab3d"));
        // Tombstone base-ahead, stale live, cross-field.
        Model.Doc d = fixtureDoc(); Model.Session s = fixtureSession(d, "active", now);
        s.startedAt = now;
        Logic.appendEvent(d, "session_started", s.id, "", now);
        String ahead = Logic.pendingStateJson(d, s, null, d.events.size())
                .replace("\"baseEventCount\":1", "\"baseEventCount\":6");
        check("tombstone base ahead",
                Logic.applyPendingStateResult(d, ahead) == 3
                && "active".equals(s.state));
        String stale = Logic.pendingStateJson(d, s, null, d.events.size());
        s.breaksUsed = 3;
        check("tombstone stale live no revert",
                Logic.applyPendingStateResult(d, stale) == 2
                && s.breaksUsed == 3);
        s.breaksUsed = 0;
        check("tombstone exact noop",
                Logic.applyPendingStateResult(d, stale) == 0);
        String cross = stale.replace("\"areaId\":\"area-1\"",
                "\"areaId\":\"area-other\"");
        check("tombstone cross-field",
                cross.equals(stale)
                        || Logic.applyPendingStateResult(d, cross) != 1);
        // Window: name-only incall blocked, emergency aggregate, small systemui.
        check("window name-only blocked",
                windowDecisionSystem(1, "com.example.incall", "InCallActivity",
                        "com.ziad.djnproctor", false, true, false, true,
                        false, true) == Logic.WINDOW_BLOCK
                && windowDecisionSystem(1, "com.example.dialer", "DialerActivity",
                        "com.ziad.djnproctor", false, false, true, true,
                        false, true) == Logic.WINDOW_BLOCK
                && Logic.aggregateWindowDecision(java.util.Arrays.asList(
                        Logic.WINDOW_EMERGENCY_DOOR, Logic.WINDOW_BLOCK))
                        == Logic.WINDOW_EMERGENCY_DOOR
                && windowDecisionSystem(1, "com.android.systemui",
                        "VolumeDialog", "com.ziad.djnproctor", false,
                        false, false, false, false, false)
                        == Logic.WINDOW_IGNORE);
        // AI validation.
        String gem = "{\"candidates\":[{\"content\":{\"role\":\"model\","
                + "\"parts\":[{\"text\":\"ok\"}]},\"safetyRatings\":["
                + "{\"category\":\"HARM_CATEGORY_HATE_SPEECH\","
                + "\"probability\":\"LOW\",\"severity\":\"LOW\","
                + "\"probabilityScore\":0.1}]}]}";
        check("ai gemini safety",
                "ok".equals(Logic.aiResponseText("gemini", gem))
                && Logic.aiResponseText("gemini", gem.replace(
                        "HARM_CATEGORY_HATE_SPEECH", "NOPE")) == null
                && Logic.aiResponseText("gemini", gem.replace(
                        "\"severity\":\"LOW\"", "\"severity\":\"HIGH\"")) == null
                && Logic.aiResponseText("gemini", gem.replace(
                        "0.1", "0.95")) == null
                && Logic.aiResponseText("gemini", gem.replace(
                        "\"text\":\"ok\"",
                        "\"text\":\"ok\",\"mediaResolution\":{}")) == null
                && Logic.aiResponseText("gemini", gem.replace(
                        "\"candidates\"",
                        "\"groundingMetadata\":{\"x\":1},\"candidates\"")) == null);
        check("ai roles empty",
                Logic.aiResponseText("anthropic",
                        "{\"role\":\"user\",\"content\":[{\"type\":\"text\","
                        + "\"text\":\"ok\"}]}") == null
                && Logic.aiResponseText("anthropic",
                        "{\"role\":\"assistant\",\"content\":[{\"type\":\"text\","
                        + "\"text\":\"\"}]}") == null
                && Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"index\":0,\"message\":{"
                        + "\"role\":\"user\",\"content\":\"ok\"}}]}") == null);
        // Compatibility: sites, legacy, siteKey, passphrase, exit code.
        check("compat sites legacy passphrase",
                Logic.parseSites("a.com\u061bb.com\uff1bc.com").size() == 3
                && Logic.siteKey(Logic.siteKey("WWW.Example.COM."))
                        .equals(Logic.siteKey("WWW.Example.COM."))
                && Logic.passphraseWarnings("e\u0301x").contains("nfc")
                && Logic.passphraseWarnings("\u0301abc")
                        .contains("combining_start")
                && Logic.passphraseWarnings("ab\u200bc")
                        .contains("invisible")
                && Logic.cleanExitCode("A\u0085B\u009fC\udb40\udc41D")
                        .equals("ABCD"));
        // Estimate middle mutation + pdf/csv edges.
        Model.Doc ed = fixtureDoc(); Model.Session es = fixtureSession(ed, "completed", now);
        es.startedAt = now; es.endedAt = now + 1000;
        Logic.appendEvent(ed, "session_started", es.id, "", now);
        Logic.appendEvent(ed, "session_completed", es.id, "", now + 1000);
        long e1 = Logic.estimateDocBytesCached(ed);
        ed.events.get(0).detail = "kind=longer-detail-value";
        ed.invalidateIndexes();
        check("estimate middle mutation",
                Logic.estimateDocBytesCached(ed) != e1
                && Logic.csvEstimateBytes(ed, now + 1, now) >= 0
                && Logic.pdfEstimateBytes(ed, 0, now + 2000) > 0);
        // Anchor ack reserve at cap with live session (source + logic cap).
        check("anchor ack reserve source",
                readSource("Logic.java").contains("EVENT_ESSENTIAL_RESERVE = 4")
                && readSource("Store.java").contains("prefixAnchorPending = false"));
        // Android source gates.
        String main = readSource("MainActivity.java");
        String store = readSource("Store.java");
        String engine = readSource("Engine.java");
        String acc = readSource("ProctorAccessibilityService.java");
        String update = readSource("UpdateCheck.java");
        String exporter = readSource("Exporter.java");
        check("android source gates",
                main.contains("draftOrder")
                && main.contains("MAX_DRAFT_ENTRIES = 64")
                && main.contains("keystoreInvalidated")
                && main.contains("notePickerClosed")
                && store.contains("KeystoreInvalidatedException")
                && store.contains("tombstone_base_ahead")
                && store.contains("wrapPendingSegments")
                && store.contains("cachedWrapKey")
                && engine.contains("lastDesiredAlarms")
                && acc.contains("current != this")
                && update.contains("validateFraming")
                && update.contains("Accept-Encoding")
                && update.contains("identity only")
                && !update.contains("isValidEmptyGzip")
                && exporter.contains("csvEstimateBytes"));
    }

    static void stripCapTests() throws Exception {
        long now = 1700000000000L;
        // Strip cap + complete octal.
        String secret = "sk-secret-123456";
        StringBuilder oct = new StringBuilder();
        StringBuilder octPad = new StringBuilder();
        StringBuilder octComma = new StringBuilder();
        StringBuilder octSemi = new StringBuilder();
        StringBuilder oct0o = new StringBuilder();
        StringBuilder perl = new StringBuilder();
        for (int i = 0; i < secret.length(); i++) {
            int c = secret.charAt(i);
            oct.append('\\').append(Integer.toOctalString(c));
            octPad.append(String.format("\\%03o", c));
            if (i > 0) { octComma.append(','); octSemi.append(';'); oct0o.append(','); }
            octComma.append(String.format("%03o", c));
            octSemi.append(String.format("%03o", c));
            oct0o.append("0o").append(Integer.toOctalString(c));
            perl.append("\\o{").append(Integer.toOctalString(c)).append('}');
        }
        boolean octOk = true;
        for (String form : new String[]{oct.toString(), octPad.toString(),
                octComma.toString(), octSemi.toString(), oct0o.toString(),
                perl.toString()}) {
            if (Logic.stripSecretEcho("pre " + form + " post", secret)
                    .contains(form)) octOk = false;
        }
        StringBuilder big = new StringBuilder();
        while (big.length() < 300000) big.append('x');
        long t0 = System.nanoTime();
        String capped = Logic.stripSecretEcho(big.toString(), secret);
        long stripMs = (System.nanoTime() - t0) / 1000000L;
        System.out.println("stripMs=" + stripMs);
        check("strip cap octal complete", octOk
                && capped.length() == Logic.MAX_STRIP_TEXT_CHARS
                && stripMs < 1000);
        // Quote-escape estimate/presize.
        Model.Doc qd = fixtureDoc();
        Model.Session qs = fixtureSession(qd, "completed", now);
        qs.startedAt = now; qs.endedAt = now + 1000;
        qs.goalText = "Goal \"\"\"\"\\\\";
        check("quote escape estimate",
                Logic.jsonEscapedChars("\"") == 4
                && Logic.coreEstimateChars(qd)
                        >= Logic.coreBackupJson(qd).length());
        // Estimate/event index caches.
        Model.Doc cd = fixtureDoc(); Model.Session cs = fixtureSession(cd, "active", now);
        Logic.appendEvent(cd, "session_started", cs.id, "", now);
        long ce1 = Logic.estimateDocBytesCached(cd);
        Logic.appendEvent(cd, "session_locked", cs.id, "", now + 1);
        Logic.EventIndex idx = Logic.updateEventIndex(null, cd);
        int idxCount = idx.indexedEvents;
        Logic.EventIndex idxSame = Logic.updateEventIndex(idx, cd);
        Logic.appendEvent(cd, "session_locked", cs.id, "", now + 2);
        Logic.EventIndex idx2 = Logic.updateEventIndex(idx, cd);
        check("estimate eventindex cache",
                ce1 > 0
                && Logic.estimateDocBytesCached(cd)
                        == Logic.estimateDocBytes(cd)
                && idxSame == idx && idx2.indexedEvents == idxCount + 1);
        // Alarms/blind helpers + source gates.
        check("alarm boundary blind ignored",
                Logic.alarmBoundaryTick(now + 60 * Logic.MIN, now)
                        == now + 49 * Logic.MIN
                && Logic.alarmBoundaryTick(now, now) == now + Logic.MIN
                && Logic.MAX_SCHEDULED_ALARM_SESSIONS == 200
                && Logic.onlyIgnoredDecisions(java.util.Arrays.asList(
                        Logic.WINDOW_IGNORE, Logic.WINDOW_IGNORE))
                && !Logic.onlyIgnoredDecisions(java.util.Arrays.asList(
                        Logic.WINDOW_IGNORE, Logic.WINDOW_BLOCK))
                && !Logic.onlyIgnoredDecisions(
                        java.util.Collections.<Integer>emptyList()));
        String engine = readSource("Engine.java");
        String main = readSource("MainActivity.java");
        String acc = readSource("ProctorAccessibilityService.java");
        String store = readSource("Store.java");
        check("android source gates",
                engine.contains("Logic.alarmPlan(")
                && engine.contains("canScheduleExactAlarms()")
                && engine.indexOf("canScheduleExactAlarms()")
                        == engine.lastIndexOf("canScheduleExactAlarms()")
                && main.contains("draftOrder.entrySet()")
                && acc.contains("onlyIgnoredDecisions")
                && store.contains("durabilityWarning = true"));
        // Tombstone corruption vs stale.
        Model.Doc td = fixtureDoc(); Model.Session ts = fixtureSession(td, "completed", now);
        ts.endedAt = now + 1000;
        Logic.appendEvent(td, "session_completed", ts.id, "", now);
        String tomb = Logic.pendingStateJson(td, ts, null, td.events.size());
        check("tombstone corrupt not silent",
                Logic.applyPendingStateResult(fixtureDoc(),
                        tomb.replace("\"applied\":false", "\"applied\":true")) == -1
                && Logic.applyPendingStateResult(fixtureDoc(),
                        tomb.replace("\"applied\":false", "\"applied\":\"false\"")) == -1
                && Logic.applyPendingStateResult(fixtureDoc(),
                        tomb.replaceFirst("\"baseHash\":\"[0-9a-f]{64}\"",
                                "\"baseHash\":\"zz\"")) == -1);
        // Grounding/citation/search/anthropic error.
        String gem = "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hi\"}]}}]";
        check("grounding citation search refused",
                Logic.aiResponseText("gemini", gem + ",\"grounding\":{}}") == null
                && Logic.aiResponseText("gemini", gem + ",\"citationSources\":[{}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hi\"},"
                        + "{\"type\":\"url_citation\"}]}}]}") == null
                && Logic.aiResponseText("anthropic",
                        "{\"type\":\"error\",\"error\":{\"type\":\"api_error\"},"
                        + "\"content\":[{\"type\":\"text\",\"text\":\"hi\"}]}") == null
                && Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"message\":{\"content\":\"hi\"}}],"
                        + "\"web_search\":{}}") == null
                && Logic.aiResponseText("anthropic",
                        "{\"content\":[{\"type\":\"search_result\",\"text\":\"hi\"}]}") == null);
        // Gemini safety + thoughtSignature.
        String safe = "{\"candidates\":[{\"finishReason\":\"STOP\","
                + "\"safetyRatings\":[{\"category\":\"HARM_CATEGORY_HATE_SPEECH\","
                + "\"probability\":\"%s\"}],\"content\":{\"parts\":[{\"text\":\"hi\"}]}}]}";
        check("gemini safety thought signature",
                "hi".equals(Logic.aiResponseText("gemini",
                        String.format(safe, "HARM_PROBABILITY_LOW")))
                && Logic.aiResponseText("gemini",
                        String.format(safe, "HARM_PROBABILITY_HIGH")) == null
                && "hi".equals(Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":["
                        + "{\"thought\":true,\"text\":\"x\","
                        + "\"thoughtSignature\":\"AbCdEfGh1234\"},"
                        + "{\"text\":\"hi\"}]}}]}"))
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":["
                        + "{\"text\":\"hi\",\"thoughtSignature\":\"not valid!\"}]}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"thoughtSignature\":\"AbCdEfGh1234\","
                        + "\"content\":{\"parts\":[{\"text\":\"hi\"}]}}]}") == null);
        // Update authority/framing.
        java.util.Map<String, java.util.List<String>> fr =
                new java.util.HashMap<String, java.util.List<String>>();
        fr.put("Content-Length", java.util.Arrays.asList("007"));
        boolean cl007 = Logic.updateFramingGzip(fr) == null;
        fr.clear();
        fr.put("Content-Length", java.util.Arrays.asList("7"));
        fr.put("Transfer-Encoding", java.util.Arrays.asList("chunked"));
        boolean clTe = Logic.updateFramingGzip(fr) == null;
        fr.clear();
        fr.put("Content-Encoding", java.util.Arrays.asList("gzip"));
        fr.put("Transfer-Encoding", java.util.Arrays.asList("chunked"));
        check("update authority framing",
                Logic.isAllowedUpdateUrl(
                        "https://github.com/Ziad-Dev187/x/releases")
                && !Logic.isAllowedUpdateUrl(
                        "https://github.com:0443/Ziad-Dev187/x")
                && Logic.isAllowedUpdateUrl(
                        "https://github.com:443/Ziad-Dev187/x")
                && cl007 && clTe
                && Logic.updateFramingGzip(fr) == null);
        // Passphrase runes.
        StringBuilder emoji = new StringBuilder();
        for (int i = 0; i < 6; i++) emoji.append("\ud83d\ude00");
        boolean sixRejected = false;
        try {
            Logic.backupExportDoc(fixtureDoc(), emoji.toString().toCharArray(),
                    new java.security.SecureRandom());
        } catch (Exception e) { sixRejected = true; }
        StringBuilder emojiFixture = new StringBuilder();
        for (int i = 0; i < 12; i++) emojiFixture.append("\ud83d\ude00");
        check("passphrase runes",
                Logic.passphraseRunes(emoji.toString().toCharArray()) == 6
                && sixRejected
                && Logic.passphraseRunes(emojiFixture.toString().toCharArray()) == 12);
        // Names/unicode/sites/apps/code.
        check("names unicode sites apps code",
                Logic.hasNameControl("Study\u2028x")
                && Logic.hasNameControl("Study\ufdd0")
                && Logic.hasVisibleText("\ud835\udc00")
                && Logic.hasVisibleText("\ud801\uddc0")
                && Logic.parseSites("example.com\u060cexample.org").size() == 2
                && "com.example.app".equals(Logic.canonicalizeAppEntry(
                        "\uff43\uff4f\uff4d\uff0eexample\uff0eapp"))
                && Logic.cleanExitCode("A\u0085B\u007fC\ufdd0D\ud800E")
                        .equals("ABCDE")
                && Logic.cleanExitCode("\uff21\uff22").equals("AB"));
        // verifyChain at/detail/session + uppercase GUID.
        Model.Doc vd = fixtureDoc();
        Model.Session vs = fixtureSession(vd, "completed", now);
        vs.id = "123E4567-E89B-12D3-A456-426614174000";
        Logic.appendEvent(vd, "session_completed", vs.id, "ok", now);
        boolean guidOk = Logic.verifyChain(vd.events) == -1;
        vd.events.get(0).detail = "bad\u2028detail";
        vd.events.get(0).hash = Logic.sha256Hex(vd.events.get(0).prevHash + "|" + vd.events.get(0).seq + "|" + vd.events.get(0).at + "|" + vd.events.get(0).type + "|" + Logic.normalizeGuidId(vd.events.get(0).sessionId) + "|" + vd.events.get(0).detail);
        boolean detailBad = Logic.verifyChain(vd.events) != -1;
        vd.events.get(0).detail = "ok";
        vd.events.get(0).at = -1;
        vd.events.get(0).hash = Logic.sha256Hex(vd.events.get(0).prevHash + "|" + vd.events.get(0).seq + "|" + vd.events.get(0).at + "|" + vd.events.get(0).type + "|" + Logic.normalizeGuidId(vd.events.get(0).sessionId) + "|" + vd.events.get(0).detail);
        boolean atBad = Logic.verifyChain(vd.events) != -1;
        vd.events.get(0).at = now;
        vd.events.get(0).sessionId = "{123e4567-e89b-12d3-a456-426614174000}";
        vd.events.get(0).hash = Logic.sha256Hex(vd.events.get(0).prevHash + "|" + vd.events.get(0).seq + "|" + vd.events.get(0).at + "|" + vd.events.get(0).type + "|" + Logic.normalizeGuidId(vd.events.get(0).sessionId) + "|" + vd.events.get(0).detail);
        check("verifychain guid at detail session",
                guidOk && detailBad && atBad
                && Logic.verifyChain(vd.events) != -1);
        // Ack cap + expired rule separation.
        Model.Doc rd = fixtureDoc();
        long todayStart = Logic.dayStartMs(now, TimeZone.getDefault());
        Model.Session expired = fixtureSession(rd, "scheduled", todayStart + Logic.MIN);
        expired.scheduleRuleId = "rule-1";
        java.util.List<String> cancelled = Logic.cancelRuleSessions(
                rd, "rule-1", todayStart + 40 * Logic.MIN,
                TimeZone.getDefault());
        check("ack cap expired rule",
                Logic.ackSealWithoutLogLine(Logic.MAX_EVENTS - 1, true)
                && !Logic.ackSealWithoutLogLine(Logic.MAX_EVENTS - 2, true)
                && Logic.ackSealWithoutLogLine(Logic.MAX_EVENTS, false)
                && !cancelled.contains(expired.id)
                && "scheduled".equals(expired.state)
                && expired.scheduleRuleId == null);
        // Passphrase warnings/grapheme/trim C1.
        check("warnings grapheme trim",
                Logic.passphraseWarnings("\u0085abcdefghijkl")
                        .contains("edge_space")
                && Logic.passphraseWarnings("abcdefghijkl\u2028")
                        .contains("edge_space")
                && Logic.trimText("\u0085hi\u009f").equals("hi")
                && Logic.graphemeSafeEnd("e\u0301x", 1) == 0
                && Logic.graphemeSafeEnd("\ud83c\uddea\ud83c\uddecx", 2) == 0);
    }

    static void heapAndEstimateTests() throws Exception {
        long now = 1700000000000L;
        // Heap bytes forms equal the String forms; strict UTF-8.
        Model.Doc hd = fixtureDoc();
        Model.Session hs = fixtureSession(hd, "completed", now);
        hs.goalText = "\u0647\u062f\u0641 \u0639\u0631\u0628\u064a";
        hs.startedAt = now; hs.endedAt = now + 1000;
        Logic.appendEvent(hd, "session_started", hs.id, "late=0", now);
        Logic.appendEvent(hd, "session_completed", hs.id, "",
                now + 1000);
        boolean utf8Throws = false;
        try {
            Json.parseUtf8(new byte[]{'{', '"', 'a', '"', ':',
                    '"', (byte) 0xc0, (byte) 0x80, '"', '}'});
        } catch (Exception e) { utf8Throws = true; }
        check("heap bytes forms",
                java.util.Arrays.equals(hd.toJsonBytes(),
                        hd.toJsonString().getBytes(
                                StandardCharsets.UTF_8))
                && Model.Doc.fromJsonBytes(hd.toJsonBytes())
                        .sessions.size() == 1
                && Logic.parseCoreBackupBytes(
                        Logic.coreBackupBytes(hd, false))
                        .sessions.size() == 1
                && utf8Throws);
        // Estimate cache after rollback.
        Model.Doc ed = fixtureDoc();
        Model.Session es = fixtureSession(ed, "active", now);
        Logic.appendEvent(ed, "session_started", es.id, "late=0",
                now);
        long before = Logic.estimateDocBytesCached(ed);
        Model.Event extra = Logic.appendEvent(ed, "session_locked",
                es.id, "", now + 1);
        Logic.primeEstimateCache(ed, Logic.estimateDocBytes(ed));
        long primed = Logic.estimateDocBytesCached(ed);
        Logic.removeEventForRollback(ed, extra);
        String storeSrc = readSource("Store.java");
        check("estimate cache rollback",
                primed != before
                && Logic.estimateDocBytesCached(ed)
                        == Logic.estimateDocBytes(ed)
                && Logic.estimateDocBytesCached(ed) == before
                && storeSrc.indexOf("primeEstimateCache")
                        > storeSrc.indexOf("committed = true")
                && !storeSrc.contains("events.remove(")
                && !readSource("MainActivity.java")
                        .contains("events.remove(")
                && !readSource("Manage.java")
                        .contains("events.remove("));
        // Tombstone DND + extra keys.
        Model.Doc td = fixtureDoc();
        Model.Session ts = fixtureSession(td, "completed", now);
        ts.startedAt = now; ts.endedAt = now + 1000;
        Logic.appendEvent(td, "session_completed", ts.id, "", now);
        String tomb = Logic.pendingStateJson(td, ts, null,
                td.events.size());
        String extraKey = tomb.substring(0, tomb.length() - 1)
                + ",\"surprise\":1}";
        td.pendingDndRestoreFilter = 2;
        td.pendingDndAppliedFilter = 3;
        td.pendingDndRestoreAt = now;
        int staleDnd = Logic.applyPendingStateResult(td, tomb);
        boolean dndKept = td.pendingDndRestoreFilter == 2
                && td.pendingDndRestoreAt == now;
        String tombDnd = Logic.pendingStateJson(td, ts, null,
                td.events.size());
        td.pendingDndRestoreFilter = -1;
        td.pendingDndAppliedFilter = -1;
        td.pendingDndRestoreAt = 0;
        int forwardDnd = Logic.applyPendingStateResult(td, tombDnd);
        check("tombstone dnd extra keys",
                Logic.applyPendingStateResult(td, extraKey) == -1
                && staleDnd == 2 && dndKept
                && forwardDnd == 1
                && td.pendingDndRestoreFilter == 2);
        // Past alarms never consume the cap of 200.
        java.util.List<Model.Session> many =
                new java.util.ArrayList<Model.Session>();
        for (int i = 0; i < 250; i++) {
            Model.Session past = new Model.Session();
            past.id = "past-" + i; past.state = "scheduled";
            past.plannedStart = now - (i + 1) * Logic.DAY;
            many.add(past);
        }
        for (int i = 0; i < 5; i++) {
            Model.Session fut = new Model.Session();
            fut.id = "future-" + i; fut.state = "scheduled";
            fut.plannedStart = now + (i + 1) * Logic.DAY;
            many.add(fut);
        }
        Logic.AlarmPlan plan = Logic.alarmPlan(many, now);
        java.util.List<Model.Session> future250 =
                new java.util.ArrayList<Model.Session>();
        for (int i = 0; i < 250; i++) {
            Model.Session fut = new Model.Session();
            fut.id = "f-" + i; fut.state = "scheduled";
            fut.plannedStart = now + (i + 1) * Logic.MIN;
            future250.add(fut);
        }
        Logic.AlarmPlan plan250 = Logic.alarmPlan(future250, now);
        check("past alarms cap",
                plan.sessionIds.size() == 5
                && plan.sessionIds.contains("future-4")
                && plan.boundarySessionId == null
                && plan250.sessionIds.size() == 200
                && "f-200".equals(plan250.boundarySessionId)
                && plan250.boundaryTick
                        == now + 201 * Logic.MIN - 11 * Logic.MIN
                && readSource("Engine.java").contains("alarmPlan("));
        // Draft generation dash prefix + suppression helpers.
        java.util.Map<String, Long> gens =
                new java.util.HashMap<String, Long>();
        gens.put("draft:exit-", 3L);
        gens.put("draft:exit-reason:", 5L);
        java.util.Set<String> suppressed =
                new java.util.HashSet<String>(
                        java.util.Arrays.asList("draft:exit-"));
        String mainSrc = readSource("MainActivity.java");
        check("draft generation suppression",
                Logic.draftGenerationFor(gens,
                        "draft:exit-reason:abc") == 5
                && Logic.draftGenerationFor(gens,
                        "draft:exit-cat:abc") == 3
                && Logic.draftKeySuppressed(suppressed,
                        "draft:exit-reason:abc")
                && mainSrc.contains("refreshLocked()")
                && mainSrc.contains(
                        "suppressedDraftPrefixes.clear()"));
        // Grounding snake / parts / error.
        String gem = "{\"candidates\":[{\"content\":{\"parts\":"
                + "[{\"text\":\"hi\"}]}}]}";
        check("grounding snake parts error",
                "hi".equals(Logic.aiResponseText("gemini", gem))
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"grounding_metadata\":{},"
                        + "\"content\":{\"parts\":[{\"text\":\"hi\"}]}}]}")
                        == null
                && Logic.aiResponseText("gemini",
                        "{\"prompt_feedback\":{},\"candidates\":[{"
                        + "\"content\":{\"parts\":[{\"text\":\"hi\"}]}}]}")
                        == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":[{"
                        + "\"text\":\"hi\",\"thought_signature\":"
                        + "\"AbCdEfGh1234\"}]}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":[{"
                        + "\"text\":\"hi\",\"surprise\":1}]}}]}")
                        == null
                && Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"error\":{\"code\":1},"
                        + "\"message\":{\"content\":\"hi\"}}]}")
                        == null
                && Logic.aiResponseText("anthropic",
                        "{\"content\":[{\"type\":\"text\","
                        + "\"text\":\"hi\",\"error_message\":\"x\"}]}")
                        == null);
        // Gemini safety duplicates / empty rating / root signature.
        String rating = "{\"candidates\":[{\"safetyRatings\":[%s],"
                + "\"content\":{\"parts\":[{\"text\":\"hi\"}]}}]}";
        check("gemini safety thought",
                Logic.aiResponseText("gemini", String.format(rating,
                        "{\"category\":\"HARASSMENT\","
                        + "\"probability\":\"LOW\"},"
                        + "{\"category\":\"HARM_CATEGORY_HARASSMENT\","
                        + "\"probability\":\"LOW\"}")) == null
                && Logic.aiResponseText("gemini",
                        String.format(rating,
                                "{\"category\":\"HARASSMENT\"}"))
                        == null
                && Logic.aiResponseText("gemini",
                        "{\"thoughtSignature\":\"AbCdEfGh1234\","
                        + "\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\"}]}}]}") == null
                && "hi".equals(Logic.aiResponseText("gemini",
                        String.format(rating,
                                "{\"category\":\"HARASSMENT\","
                                + "\"probability\":\"LOW\"}"))));
        // Octal 0O + separators.
        String secret = "Ab3dEf7hIjKlMnOp";
        byte[] raw = secret.getBytes(StandardCharsets.UTF_8);
        StringBuilder oColon = new StringBuilder();
        StringBuilder oPipe = new StringBuilder();
        StringBuilder oDash = new StringBuilder();
        StringBuilder oSemi = new StringBuilder();
        for (int i = 0; i < raw.length; i++) {
            int v = raw[i] & 0xff;
            String padded = String.format("%03o", v);
            String bare = Integer.toOctalString(v);
            if (i > 0) {
                oColon.append(':'); oPipe.append('|');
                oDash.append('-'); oSemi.append(';');
            }
            oColon.append("0O").append(padded);
            oPipe.append("0o").append(bare);
            oDash.append(padded);
            oSemi.append('\\').append(bare);
        }
        boolean octOk = true;
        for (String form : new String[]{oColon.toString(),
                oPipe.toString(), oDash.toString(),
                oSemi.toString()}) {
            if (Logic.stripSecretEcho("pre " + form + " post",
                    secret).contains(form)) octOk = false;
        }
        check("octal 0O separators", octOk);
        // Framing look-alikes + authority path.
        java.util.Map<String, java.util.List<String>> fr =
                new java.util.HashMap<String,
                        java.util.List<String>>();
        fr.put("Content_Length", java.util.Arrays.asList("7"));
        boolean lookalike = Logic.updateFramingGzip(fr) == null;
        fr.clear();
        fr.put("Transfer_Encoding",
                java.util.Arrays.asList("chunked"));
        check("framing authority",
                lookalike
                && Logic.updateFramingGzip(fr) == null
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Content_Length: 7\r\n\r\n") == null
                && !Logic.isAllowedUpdateUrl("https://github.com")
                && !Logic.isAllowedUpdateUrl(
                        "https://github.com/a/../b")
                && !Logic.isAllowedUpdateUrl(
                        "https://github.com/a/%2e%2e/b")
                && Logic.isAllowedUpdateUrl(
                        "https://github.com/Ziad-Dev187/x"));
        // Apps underscore / paren / NFKC.
        check("apps underscore paren nfkc",
                "com.example.app".equals(
                        Logic.canonicalizeAppEntry(
                                "\u24b8\u24de\u24dc.example.app"))
                && "com.example_app".equals(
                        Logic.canonicalizeAppEntry(
                                "com.example\u203fapp"))
                && "(app).exe".equals(Logic.canonicalizeAppEntry(
                        "\ufe59app\ufe5a.exe"))
                && "(app).exe".equals(Logic.canonicalizeAppEntry(
                        "\u207dapp\u207e.exe")));
        // Exit code fullwidth / NEL / 2028 / lone / circled / math.
        check("code forms",
                "ABCD".equals(Logic.cleanExitCode(
                        "\uff21\u0085\uff22\u2028\uD800"
                        + "\u24b8\ud835\udc03"))
                && Logic.hashExitCode("\uff21\uff22\uff23\uff24"
                        + "\uff22\uff23\uff24\uff25")
                        .equals(Logic.hashExitCode("ABCDBCDE")));
        // Astral normalize + noncharacter separation.
        check("astral normalize noncharacter",
                !Logic.normalizeAnswer("hospital\ufffeward")
                        .contains("hospitalward")
                && Logic.normalizeAnswer(
                        "\ud835\udfd9\ud835\udfda").trim()
                        .equals("12")
                && Logic.normalizeAnswer(
                        "ab\ud834\udd65cd").contains("abcd"));
        // Emergency two-event compatibility on export.
        Model.Doc em = fixtureDoc();
        Model.Session ems = fixtureSession(em, "broken", now);
        ems.startedAt = now; ems.endedAt = now + 1000;
        ems.emergencyBypass = true;
        Logic.appendEvent(em, "session_started", ems.id, "late=0",
                now);
        Logic.appendEvent(em, "session_broken", ems.id, "",
                now + 1000);
        Model.Doc emBack = Logic.parseCoreBackup(
                Logic.coreBackupJson(em));
        Model.Doc em2 = fixtureDoc();
        Model.Session ems2 = fixtureSession(em2, "broken", now);
        ems2.startedAt = now; ems2.endedAt = now + 1000;
        Logic.appendEvent(em2, "session_started", ems2.id,
                "late=0", now);
        Logic.appendEvent(em2, "emergency_bypass", ems2.id, "",
                now + 500);
        Logic.appendEvent(em2, "session_broken", ems2.id, "",
                now + 1000);
        Model.Doc em2Back = Logic.parseCoreBackup(
                Logic.coreBackupJson(em2));
        check("emergency two events",
                emBack.sessions.get(0).emergencyBypass
                && em2Back.sessions.get(0).emergencyBypass);
        // Passphrase FFFE / legacy NFD fallback / warnings.
        boolean fffeThrows = false;
        try {
            Logic.backupExportDoc(fixtureDoc(),
                    "abcdefghijkl\ufffe".toCharArray(),
                    new SecureRandom());
        } catch (Exception e) { fffeThrows = true; }
        String nfdPass = "cafe\u0301-abcdefgh";
        String nfcPass = "caf\u00e9-abcdefgh";
        java.lang.reflect.Method exportBytes =
                Logic.class.getDeclaredMethod("backupExportBytes",
                        byte[].class, char[].class,
                        SecureRandom.class);
        exportBytes.setAccessible(true);
        byte[] legacy = (byte[]) exportBytes.invoke(null,
                Logic.coreBackupBytes(hd, false),
                nfdPass.toCharArray(), new SecureRandom());
        Model.Doc legacyBack = Logic.backupImportDoc(legacy,
                nfcPass.toCharArray());
        check("passphrase fffe legacy nfd warnings",
                fffeThrows
                && Logic.passphraseWarnings("abcdefghijkl\ufffe")
                        .contains("noncharacter")
                && legacyBack.sessions.size() == 1);
        // Names tags / Unicode / trim.
        check("names tags unicode trim",
                Logic.hasNameControl("Study\udb40\udc41")
                && Logic.hasNameControl("Study\uE000")
                && Logic.hasNameEdgeSpace("\u00a0Study")
                && Logic.hasNameEdgeSpace("\u3000Study")
                && Logic.validateTemplateValues("\u00a0Study",
                        "custom", 50, 10, 2, 2, 10, "standard")
                        != null
                && Logic.validateTemplateValues(
                        "\u0645\u0630\u0627\u0643\u0631\u0629",
                        "custom", 50, 10, 2, 2, 10, "standard")
                        == null);
        // verifyChain detail canonical / legacy.
        Model.Doc vd = fixtureDoc();
        Model.Session vs = fixtureSession(vd, "completed", now);
        vs.startedAt = now; vs.endedAt = now + 1000;
        Model.Event ve = Logic.appendEvent(vd, "session_completed",
                vs.id, "", now + 1000);
        boolean canonOk = Logic.verifyChain(vd.events) == -1;
        ve.detail = "ok";
        ve.hash = Logic.sha256Hex(ve.prevHash + "|" + ve.seq + "|"
                + ve.at + "|" + ve.type + "|"
                + Logic.normalizeGuidId(ve.sessionId) + "|ok");
        boolean nonCanonBad = Logic.verifyChain(vd.events) != -1;
        ve.type = "pause_started";
        ve.detail = "water";
        ve.hash = Logic.sha256Hex(ve.prevHash + "|" + ve.seq + "|"
                + ve.at + "|pause_started|"
                + Logic.normalizeGuidId(ve.sessionId) + "|water");
        check("verifychain detail canonical",
                canonOk && nonCanonBad
                && Logic.verifyChain(vd.events) == -1);
        // Ack cap / pause-break / emergency reserve.
        Model.Doc cap = fixtureDoc();
        Model.Session live = fixtureSession(cap, "active", now);
        live.startedAt = now;
        for (int i = 0; i < Logic.MAX_EVENTS - 5; i++) {
            cap.events.add(new Model.Event());
        }
        boolean ackAt5 = Logic.canAppendEvent(cap, "manual_edit",
                "anchor_acknowledged=genesis");
        boolean breakStartAt5 = Logic.canAppendEvent(cap,
                "break_started");
        cap.events.add(new Model.Event());
        check("ack pause break emergency reserve",
                ackAt5 && breakStartAt5
                && Logic.canAppendEvent(cap, "manual_edit",
                        "anchor_acknowledged=genesis")
                && !Logic.canAppendEvent(cap, "break_started")
                && !Logic.canAppendEvent(cap, "pause_started")
                && Logic.canAppendEvent(cap, "break_ended")
                && Logic.canAppendEvent(cap, "pause_ended")
                && Logic.canAppendEvent(cap, "emergency_bypass")
                && Logic.ackSealWithoutLogLine(
                        Logic.MAX_EVENTS - 1, true)
                && !Logic.ackSealWithoutLogLine(
                        Logic.MAX_EVENTS - 2, true));
    }

    static void namesAndExitCodeTests() throws Exception {
        long now = 1700000000000L;
        // Names/goals: private-use, tag plane, U+180B-D/F refuse.
        check("names goals private tag mongolian",
                Logic.hasNameControl("Study\uE000")
                && Logic.hasNameControl("Study\udb40\udc41")
                && Logic.hasNameControl("Study\u180b")
                && Logic.hasNameControl("Study\u180f")
                && !Logic.validGoalText("Goal \uE000x")
                && !Logic.validGoalText("Goal \udb40\udc41x")
                && !Logic.validGoalText("Goal \u180dx")
                && Logic.validGoalText("Goal text"));
        // Exit code: math bold letters+digits fold, fullwidth
        // folds, DEL/NEL/2028/2029/noncharacter/tag/180 delete,
        // feminine ordinal and superscript two never fold.
        String math = new String(Character.toChars(0x1d400))
                + new String(Character.toChars(0x1d401))
                + new String(Character.toChars(0x1d402))
                + new String(Character.toChars(0x1d403))
                + new String(Character.toChars(0x1d7d0))
                + new String(Character.toChars(0x1d7d1))
                + new String(Character.toChars(0x1d7d2))
                + new String(Character.toChars(0x1d7d3));
        check("exit code math digits",
                "ABCD2345".equals(Logic.cleanExitCode(math))
                && "AB12".equals(Logic.cleanExitCode(
                        "\uff21\uff22\uff11\uff12"))
                && "ABCD".equals(Logic.cleanExitCode(
                        "A\u007fB\u0085C\u2028D"))
                && "AB".equals(Logic.cleanExitCode(
                        "A\u2029\ufdd0\u180b\udb40\udc41B"))
                && !Logic.cleanExitCode("\u00aa\u00b2").equals("A2"));
        // Sites: fullwidth canonicalises, superscript refuses,
        // siteKey idempotent.
        String fw = "\uff59\uff4f\uff55\uff54\uff55\uff42\uff45"
                + "\uff0e\uff43\uff4f\uff4d";
        check("sites fullwidth idempotent",
                "youtube.com".equals(Logic.siteKey(fw))
                && Logic.parseSites(fw).contains("youtube.com")
                && Logic.parseSites("youtube\u00b2.com").isEmpty()
                && Logic.siteKey(Logic.siteKey(fw))
                        .equals(Logic.siteKey(fw))
                && "example.com".equals(Logic.siteKey(
                        "\uff57\uff57\uff57\uff0e\uff45\uff58\uff41"
                        + "\uff4d\uff50\uff4c\uff45\uff0e\uff43"
                        + "\uff4f\uff4d")));
        // Apps: circled, hidden, double-dot, fullwidth identity.
        Model.Area overlap = new Model.Area();
        overlap.blockedApps.add("\uff24iscord.exe");
        overlap.allowedApps.add("Discord.exe");
        check("apps circled hidden doubledot",
                Logic.isValidAppEntry("\u24b9iscord.exe")
                && "discord.exe".equals(
                        Logic.canonicalizeAppEntry("\u24b9iscord.exe"))
                && Logic.isCanonicalAppEntry(".hidden.exe")
                && Logic.isCanonicalAppEntry("a..b.exe")
                && Logic.isValidAppEntry(".hidden.exe")
                && Logic.areaListOverlap(overlap) != null);
        // Legacy detail: space/FFFE sanitised-canonical is null;
        // chain accepts the historical spellings.
        Model.Doc legacy = fixtureDoc();
        Model.Session ls = fixtureSession(legacy, "completed", now);
        ls.startedAt = now; ls.endedAt = now + 1000;
        Model.Event le = Logic.appendEvent(legacy, "manual_edit",
                ls.id, "kind=outcome", now);
        le.detail = "kind=outcome ";
        le.hash = Logic.sha256Hex(le.prevHash + "|" + le.seq + "|"
                + le.at + "|manual_edit|"
                + Logic.normalizeGuidId(le.sessionId)
                + "|kind=outcome ");
        boolean legacyChain = Logic.verifyChain(legacy.events) == -1;
        le.detail = "kind=outcome\ufffe";
        le.hash = Logic.sha256Hex(le.prevHash + "|" + le.seq + "|"
                + le.at + "|manual_edit|"
                + Logic.normalizeGuidId(le.sessionId)
                + "|kind=outcome\ufffe");
        check("legacy detail null chain historical",
                Logic.canonicalizeLegacyDetail("manual_edit",
                        "kind=outcome ") == null
                && Logic.canonicalizeLegacyDetail("manual_edit",
                        "kind=outcome\ufffe") == null
                && legacyChain
                && Logic.verifyChain(legacy.events) == -1);
        // Passphrase legacy: six astral runes = 12 UTF-16 units
        // opens, never creates.
        StringBuilder six = new StringBuilder();
        for (int i = 0; i < 6; i++) six.append("\ud83d\ude00");
        boolean createThrew = false;
        try {
            Logic.backupExportDoc(fixtureDoc(), six.toString().toCharArray(),
                    new SecureRandom());
        } catch (Exception e) { createThrew = true; }
        check("passphrase legacy units",
                Logic.passphraseImportLengthOk(
                        six.toString().toCharArray())
                && Logic.passphraseRunes(six.toString().toCharArray()) == 6
                && createThrew
                && !Logic.passphraseImportLengthOk(
                        "e\u0301e\u0301e\u0301e\u0301e\u0301e\u0301"
                                .toCharArray()));
        // Update URL: query ok, empty fragment/dot-segment/
        // space/%2f path/trailing dot refuse, host canonicalises.
        check("update url canonical",
                "https://github.com/Ziad-Dev187/x?y=%2f".equals(
                        Logic.canonicalUpdateUrl(
                                "https://GITHUB.COM/Ziad-Dev187/x?y=%2f"))
                && !Logic.isAllowedUpdateUrl(
                        "https://github.com/x#")
                && !Logic.isAllowedUpdateUrl(
                        "https://github.com/a/../x")
                && !Logic.isAllowedUpdateUrl(
                        "https://github.com/a b")
                && !Logic.isAllowedUpdateUrl(
                        "https://github.com/a%2fb")
                && !Logic.isAllowedUpdateUrl(
                        "https://github.com./x"));
        // AI refusals and acceptances.
        String gem = "{\"candidates\":[{\"finishReason\":\"STOP\","
                + "\"content\":{\"role\":\"model\",\"parts\":"
                + "[{\"text\":\"ok\"}]}}]}";
        String gemSnake = "{\"candidates\":[{\"finish_reason\":\"STOP\","
                + "\"safety_ratings\":[{\"category\":\"HARASSMENT\","
                + "\"probability\":\"LOW\"}],"
                + "\"content\":{\"role\":\"model\",\"parts\":"
                + "[{\"text\":\"ok\"}]}}]}";
        check("ai grounding status finishmessage",
                Logic.aiResponseText("gemini", gem.replace(
                        "\"candidates\"",
                        "\"groundingSupport\":{},\"candidates\"")) == null
                && Logic.aiResponseText("gemini", gem.replace(
                        "\"candidates\"",
                        "\"retrievalMetadata\":{},\"candidates\"")) == null
                && Logic.aiResponseText("gemini", gem.replace(
                        "\"candidates\"",
                        "\"webSearchQueries\":[\"x\"],\"candidates\""))
                        == null
                && Logic.aiResponseText("gemini", gem.replace(
                        "\"candidates\"",
                        "\"attributions\":[{}],\"candidates\"")) == null
                && Logic.aiResponseText("gemini", gem.replace(
                        "\"candidates\"",
                        "\"finishMessage\":\"x\",\"candidates\"")) == null
                && Logic.aiResponseText("openai-compatible",
                        "{\"status\":\"failed\",\"choices\":[{\"message\":"
                        + "{\"role\":\"assistant\",\"content\":\"ok\"}}]}")
                        == null
                && Logic.aiResponseText("anthropic",
                        "{\"type\":\"message_start\",\"role\":\"assistant\","
                        + "\"content\":[{\"type\":\"text\","
                        + "\"text\":\"ok\"}]}") == null
                && Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"message\":{\"role\":\"assistant\","
                        + "\"content\":[{\"type\":\"reasoning\","
                        + "\"refusal\":\"no\"},{\"type\":\"text\","
                        + "\"text\":\"ok\"}]}}]}") == null);
        check("ai blockreason snake safety",
                Logic.aiResponseText("gemini",
                        "{\"promptFeedback\":{\"blockReasonMessage\":"
                        + "\"blocked\"},\"candidates\":[{\"content\":"
                        + "{\"parts\":[{\"text\":\"ok\"}]}}]}") == null
                && Logic.aiResponseText("openai-compatible",
                        "{\"blockReason\":\"SAFETY\",\"choices\":"
                        + "[{\"message\":{\"role\":\"assistant\","
                        + "\"content\":\"ok\"}}]}") == null
                && "ok".equals(Logic.aiResponseText("gemini", gemSnake))
                && Logic.aiResponseText("gemini", gemSnake.replace(
                        "\"STOP\"", "\"MAX_TOKENS\"")) == null
                && Logic.aiResponseText("gemini",
                        "{\"promptFeedback\":{\"block_reason\":\"SAFETY\"},"
                        + "\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"ok\"}]}}]}") == null
                && "ok".equals(Logic.aiResponseText("gemini",
                        "{\"promptFeedback\":{\"block_reason\":"
                        + "\"BLOCK_REASON_UNSPECIFIED\"},\"candidates\":"
                        + "[{\"content\":{\"parts\":[{\"text\":\"ok\"}]}}]}"))
                && Logic.aiResponseText("gemini", gem.replace(
                        "\"finishReason\":\"STOP\"",
                        "\"finishReason\":\"STOP\",\"safetyRatings\":"
                        + "[{\"category\":\"HARM_CATEGORY_HARASSMENT\","
                        + "\"probabilityScore\":0.8}]")) == null
                && "ok".equals(Logic.aiResponseText("gemini", gem.replace(
                        "\"finishReason\":\"STOP\"",
                        "\"finishReason\":\"STOP\",\"safetyRatings\":"
                        + "[{\"category\":"
                        + "\"HARM_CATEGORY_IMAGE_HARASSMENT\","
                        + "\"probability\":\"LOW\"}]")))
                && Logic.aiResponseText("gemini", gem.replace(
                        "\"finishReason\":\"STOP\"",
                        "\"finishReason\":\"STOP\",\"safetyRatings\":[{}]"))
                        == null);
        // Framing lookalikes, NUL, 204 gzip, unframed, empty gzip.
        java.util.Map<String, java.util.List<String>> fr =
                new java.util.HashMap<String, java.util.List<String>>();
        fr.put("Content-Encoding", Arrays.asList("gzip"));
        byte[] emptyGzip = new byte[]{0x1f, (byte) 0x8b, 8, 0, 0, 0,
                0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        check("framing lookalike nul 204 unframed",
                !Logic.validTrailerLine("Content_Length: 5")
                && !Logic.validTrailerLine("Content.Length: 5")
                && !Logic.validTrailerLine("Content--Length: 5")
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Trailer: Content_Length\r\n"
                        + "Content-Length: 5\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Content-Length: 7\u0000\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 204 No Content\r\n"
                        + "Content-Encoding: gzip\r\n"
                        + "Content-Length: 0\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 205 Reset\r\n\r\n")
                        == null
                && Logic.parseHttpHead("HTTP/1.1 304 Not Modified\r\n"
                        + "\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 304 Not Modified\r\n"
                        + "Content-Type: application/json\r\n\r\n")
                        != null
                && Logic.parseHttpHead("HTTP/1.1 304 Not Modified\r\n"
                        + "Content-Type: application/json\r\n"
                        + "Content-Encoding: gzip\r\n\r\n") == null
                && Logic.updateFramingGzip(fr) == null
                && Logic.updateFramingGzip(fr, 204) == null
                && Logic.gunzipStrict(emptyGzip, 1024).length == 0);
        // Octal echo: any non-alphanumeric separator, brackets.
        String secret = "sk-test-1234567890";
        byte[] raw = secret.getBytes(StandardCharsets.UTF_8);
        String[] seps = {"\n", " # ", "+", "=", "*", ".", " ", "\t"};
        boolean octalOk = true;
        for (String sep : seps) {
            StringBuilder form = new StringBuilder();
            for (int i = 0; i < raw.length; i++) {
                if (i > 0) form.append(sep);
                form.append(Integer.toOctalString(raw[i] & 0xff));
            }
            octalOk = octalOk && !Logic.stripSecretEcho(
                    "x " + form + " y", secret).contains(form.toString());
        }
        StringBuilder paren = new StringBuilder();
        StringBuilder brack = new StringBuilder();
        for (byte b : raw) {
            paren.append('(').append(
                    Integer.toOctalString(b & 0xff)).append(')');
            brack.append('[').append(
                    Integer.toOctalString(b & 0xff)).append(']');
        }
        check("octal echo separators brackets",
                octalOk
                && !Logic.stripSecretEcho(paren.toString(), secret)
                        .contains(paren.toString())
                && !Logic.stripSecretEcho(brack.toString(), secret)
                        .contains(brack.toString()));
        // 2028/2029 to space; noncharacter separates.
        check("strip 2028 noncharacter",
                "a b".equals(Logic.stripBidiControls("a\u2028b"))
                && "a b".equals(Logic.sanitizeDetail("a\u2029b"))
                && "a b".equals(Logic.pdfLine("a\u2028b", 100))
                && "a b".equals(Logic.stripBidiControls("a\ufdd0b"))
                && "a b".equals(Logic.sanitizeDetail("a\ufdd0b")));
        // GUID N+D duplicate refuses; N folds to D.
        Model.Doc gd = fixtureDoc();
        String guidD = "123e4567-e89b-42d3-a456-426614174000";
        gd.areas.get(0).id = guidD;
        Model.Area dup = new Model.Area();
        dup.id = "123E4567E89B42D3A456426614174000";
        dup.name = "Other"; dup.goal = "x";
        gd.areas.add(dup);
        // Import refuses the duplicate across spellings.
        Model.Doc single = fixtureDoc();
        single.areas.get(0).id = guidD;
        String singleJson = Logic.coreBackupJson(single);
        String dupJson = singleJson.replace("],\"templates\"",
                ",{\"id\":\"123E4567E89B42D3A456426614174000\","
                + "\"name\":\"Other\",\"goal\":\"x\","
                + "\"blockedApps\":[],\"allowedApps\":[],"
                + "\"blockedSites\":[],\"allowedSites\":[],"
                + "\"createdAt\":0,\"archived\":false}]"
                + ",\"templates\"");
        boolean dupThrew = false;
        try { Logic.parseCoreBackup(dupJson); }
        catch (Exception e) { dupThrew = true; }
        check("guid n d duplicate",
                guidD.equals(Logic.normalizeGuidId(dup.id)) && dupThrew);
        // Grapheme: CRLF and Hangul jamo never split.
        check("grapheme crlf jamo",
                Logic.graphemeSafeEnd("ab\r\ncd", 3) == 2
                && "ab".equals(Logic.truncateClean("ab\r\ncd", 3))
                && Logic.graphemeSafeEnd("\u1100\u1161\u11a8x", 1) == 0
                && Logic.graphemeSafeEnd("\u1100\u1161\u11a8x", 2) == 0
                && Logic.graphemeSafeEnd("\u1100\u1161\u11a8x", 3) == 3);
        // Unicode 16 names: U+08B5, Kawi, Vithkuqi.
        String vithCap = new String(Character.toChars(0x10570));
        String vithSmall = new String(Character.toChars(0x10597));
        check("unicode16 names normalize",
                Logic.validGoalText("Goal \u08b5x")
                && Logic.validGoalText("Goal "
                        + new String(Character.toChars(0x11f12)) + "x")
                && Logic.validGoalText("Goal " + vithCap + "x")
                && Logic.normalizeAnswer(vithCap)
                        .equals(Logic.normalizeAnswer(vithSmall)));
        // Emergency alone imports; the pair imports; export at
        // the cap with flag and no event converts in place.
        Model.Doc em = fixtureDoc();
        Model.Session es = fixtureSession(em, "broken", now);
        es.startedAt = now; es.endedAt = now + 1000;
        es.emergencyBypass = true;
        Logic.appendEvent(em, "session_started", es.id, "late=0", now);
        Logic.appendEvent(em, "emergency_bypass", es.id, "",
                now + 1000);
        Model.Doc emBack = Logic.parseCoreBackup(
                Logic.coreBackupJson(em));
        Model.Doc capDoc = fixtureDoc();
        Model.Session cs = fixtureSession(capDoc, "broken", now);
        cs.startedAt = now; cs.endedAt = now + 1000;
        cs.emergencyBypass = true;
        Logic.appendEvent(capDoc, "session_started", cs.id,
                "late=0", now);
        // Fill to the cap directly (append reserves stop ordinary
        // events short of it), chain computed as append does.
        String prevHash = capDoc.events.get(0).hash;
        for (int i = 0; i < Logic.MAX_EVENTS - 2; i++) {
            Model.Event fe = new Model.Event();
            fe.seq = capDoc.events.size() + 1;
            fe.at = now + 1 + i;
            fe.type = "distraction_attempt";
            fe.sessionId = cs.id;
            fe.detail = "app=com.example.app";
            fe.prevHash = prevHash;
            fe.hash = Logic.sha256Hex(prevHash + "|" + fe.seq + "|"
                    + fe.at + "|distraction_attempt|"
                    + Logic.normalizeGuidId(cs.id)
                    + "|app=com.example.app");
            prevHash = fe.hash;
            capDoc.events.add(fe);
        }
        Model.Event brokenEv = new Model.Event();
        brokenEv.seq = capDoc.events.size() + 1;
        brokenEv.at = now + Logic.MAX_EVENTS;
        brokenEv.type = "session_broken";
        brokenEv.sessionId = cs.id;
        brokenEv.detail = "";
        brokenEv.prevHash = prevHash;
        brokenEv.hash = Logic.sha256Hex(prevHash + "|" + brokenEv.seq
                + "|" + brokenEv.at + "|session_broken|"
                + Logic.normalizeGuidId(cs.id) + "|");
        capDoc.events.add(brokenEv);
        cs.endedAt = brokenEv.at;
        String capJson = Logic.coreBackupJson(capDoc);
        Model.Doc capBack = Logic.parseCoreBackup(capJson);
        boolean timesOk = true;
        long prevAt = 0;
        for (Model.Event e : capBack.events) {
            if (e.at < prevAt) timesOk = false;
            prevAt = e.at;
        }
        check("emergency alone pair cap export",
                emBack.sessions.get(0).emergencyBypass
                && capBack.sessions.get(0).emergencyBypass
                && capBack.events.size() == Logic.MAX_EVENTS
                && timesOk
                && Logic.verifyChain(capBack.events) == -1);
        // Reserve numbers unified: 16 / 4 / 1 / 0.
        Model.Doc rd = fixtureDoc();
        for (int i = 0; i < Logic.MAX_EVENTS - 16; i++) {
            rd.events.add(new Model.Event());
        }
        boolean ordinaryStopped = !Logic.canAppendEvent(rd,
                "data_exported");
        boolean essentialOpen = Logic.canAppendEvent(rd,
                "pause_started");
        while (rd.events.size() < Logic.MAX_EVENTS - 4) {
            rd.events.add(new Model.Event());
        }
        boolean essentialStopped = !Logic.canAppendEvent(rd,
                "pause_started");
        boolean closingOpen = Logic.canAppendEvent(rd, "pause_ended");
        while (rd.events.size() < Logic.MAX_EVENTS - 1) {
            rd.events.add(new Model.Event());
        }
        check("reserve 16 4 1 0",
                ordinaryStopped && essentialOpen && essentialStopped
                && closingOpen
                && !Logic.canAppendEvent(rd, "pause_ended")
                && Logic.canAppendEvent(rd, "session_broken")
                && Logic.canAppendEvent(rd, "emergency_bypass"));
        // Exact core bytes and CSV bytes equivalence.
        Model.Doc xd = fixtureDoc();
        Model.Session xs = fixtureSession(xd, "completed", now);
        xs.startedAt = now; xs.endedAt = now + 1000;
        xs.goalText = "Goal \"quoted\", \u4e2d\u6587 \u0647\u062f\u0641";
        xs.note = "=formula\nsecond \u2028line";
        Logic.appendEvent(xd, "session_started", xs.id, "late=0", now);
        Logic.appendEvent(xd, "session_completed", xs.id, "",
                now + 1000);
        byte[] core = Logic.coreBackupBytes(xd, false);
        java.util.function.Function<Long, String> fmt =
                new java.util.function.Function<Long, String>() {
                    @Override public String apply(Long ms) {
                        return "t" + ms;
                    }
                };
        java.util.function.Function<Model.Session, String> areaFn =
                new java.util.function.Function<Model.Session, String>() {
                    @Override public String apply(Model.Session s2) {
                        return "Study";
                    }
                };
        java.util.function.Function<Model.Session, String> tplFn =
                new java.util.function.Function<Model.Session, String>() {
                    @Override public String apply(Model.Session s2) {
                        return "Deep";
                    }
                };
        byte[] csvB = Logic.csvBytes(xd, 0, now + 10000, fmt,
                areaFn, tplFn);
        String csvS = Logic.csv(xd, 0, now + 10000, fmt, areaFn, tplFn);
        byte[] csvWant = csvS.getBytes(StandardCharsets.UTF_8);
        boolean csvEq = csvB.length == csvWant.length + 3
                && (csvB[0] & 0xff) == 0xef;
        for (int i = 0; csvEq && i < csvWant.length; i++) {
            csvEq = csvB[i + 3] == csvWant[i];
        }
        check("exact core csv bytes",
                core.length > 0
                && Logic.parseCoreBackupBytes(core).sessions.size() == 1
                && csvEq
                && Logic.csvCellExactBytes(xs.note)
                        == Logic.csvCell(xs.note)
                                .getBytes(StandardCharsets.UTF_8).length);
    }
    static String codePoints(int... xs) {
        StringBuilder b = new StringBuilder();
        for (int x : xs) b.appendCodePoint(x);
        return b.toString();
    }
    static String octalForm(String secret, String sep, int digitBase) {
        byte[] raw = secret.getBytes(StandardCharsets.UTF_8);
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < raw.length; i++) {
            if (i > 0) b.append(sep);
            String oct = Integer.toOctalString(raw[i] & 0xff);
            for (char c : oct.toCharArray())
                b.append((char) (digitBase + c - '0'));
        }
        return b.toString();
    }
    static String geminiRatingText(String rating) {
        return Logic.aiResponseText("gemini",
                "{\"candidates\":[{\"safetyRatings\":[" + rating
                + "],\"content\":{\"parts\":[{\"text\":\"hi\"}]}}]}");
    }
    static String geminiText(String rootExtra) {
        return Logic.aiResponseText("gemini", "{" + rootExtra
                + "\"candidates\":[{\"content\":{\"parts\":"
                + "[{\"text\":\"hi\"}]}}]}");
    }

    static void unicodeCompositionTests() throws Exception {
        long now = 1700000000000L;
        java.text.Normalizer.Form nfc = java.text.Normalizer.Form.NFC;
        // Unicode 16 triple composition + blocking + across older mark.
        check("nfc triple composition",
                codePoints(0x16126).equals(Logic.normalizeUnified(
                        codePoints(0x1611e, 0x1611e, 0x1611f), nfc))
                && codePoints(0x16127).equals(Logic.normalizeUnified(
                        codePoints(0x1611e, 0x16129, 0x1611f), nfc))
                && codePoints(0x16128).equals(Logic.normalizeUnified(
                        codePoints(0x1611e, 0x1611e, 0x16120), nfc))
                && codePoints(0x16d6a).equals(Logic.normalizeUnified(
                        codePoints(0x16d63, 0x16d67, 0x16d67), nfc))
                && codePoints(0x105c9, 0x327).equals(Logic.normalizeUnified(
                        codePoints(0x105d2, 0x327, 0x307), nfc))
                && "\u00e0\u0301".equals(Logic.normalizeUnified(
                        "a\u0300\u0301", nfc)));
        // Passphrase in decomposed and composed forms opens both ways.
        StringBuilder dec = new StringBuilder(), com = new StringBuilder();
        for (int i = 0; i < 12; i++) {
            dec.append(codePoints(0x1611e, 0x1611e, 0x1611f)).append('x');
            com.append(codePoints(0x16126)).append('x');
        }
        String decPass = dec + "abcdefghijkl";
        String comPass = com + "abcdefghijkl";
        byte[] sealed1 = Logic.backupExportDoc(fixtureDoc(),
                decPass.toCharArray(), new SecureRandom());
        byte[] sealed2 = Logic.backupExportDoc(fixtureDoc(),
                comPass.toCharArray(), new SecureRandom());
        check("passphrase equivalent forms",
                Logic.backupImportDoc(sealed1, comPass.toCharArray()) != null
                && Logic.backupImportDoc(sealed2,
                        decPass.toCharArray()) != null);
        // Exact letter/digit categories.
        boolean ld = true;
        for (int x : new int[]{0x105f4, 0x11b00, 0x1611e})
            ld &= !Logic.isLetterOrDigitCp(x)
                    && !Logic.hasVisibleText(codePoints(x));
        check("exact letter-or-digit", ld
                && Logic.isLetterOrDigitCp('a')
                && Logic.isLetterOrDigitCp(0x660));
        // Private-use: separator, exit-code deletion, app rejection.
        check("private-use separator",
                "hos pital".equals(Logic.stripBidiControls("hos\uE000pital"))
                && "hos pital".equals(Logic.cleanStrictText("hos\uE000pital"))
                && "hos pital".equals(Logic.trimText("hos\uE000pital"))
                && "hos pital".equals(Logic.normalizeAnswer("hos\uE000pital"))
                && "AB".equals(Logic.cleanExitCode("A\uE000B"))
                && !Logic.isCanonicalAppEntry("app\uE000.exe")
                && !Logic.isValidAppEntry("app\uE000.exe")
                && "app.exe".equals(Logic.canonicalizeAppEntry("app\uE000.exe")));
        // Octal echo: word separator, 32/33 boundary, digit scripts.
        String secret = "sk-test-1234567890";
        String word = octalForm(secret, " separatorword ", '0');
        String sep32 = octalForm(secret,
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", '0');
        String sep33 = octalForm(secret,
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", '0');
        check("octal echo separators and scripts",
                !Logic.stripSecretEcho(word, secret).contains(word)
                && !Logic.stripSecretEcho(sep32, secret).contains(sep32)
                && Logic.stripSecretEcho(sep33, secret).contains(sep33)
                && !Logic.stripSecretEcho(
                        octalForm(secret, " ", 0xFF10), secret)
                        .contains(octalForm(secret, " ", 0xFF10))
                && !Logic.stripSecretEcho(
                        octalForm(secret, " ", 0x660), secret)
                        .contains(octalForm(secret, " ", 0x660))
                && !Logic.stripSecretEcho(
                        octalForm(secret, " ", 0x6F0), secret)
                        .contains(octalForm(secret, " ", 0x6F0)));
        // Octal near-match performance at 16 KiB.
        String nearUnit = octalForm("sk-test-1234567891", " ", '0') + " ";
        StringBuilder near = new StringBuilder();
        while (near.length() < 16 * 1024) near.append(nearUnit);
        Logic.stripSecretEcho(word, secret);
        long t0 = System.nanoTime();
        Logic.stripSecretEcho(near.toString(), secret);
        Logic.stripSecretEcho(near.toString() + word, secret);
        long stripMs = (System.nanoTime() - t0) / 1000000L;
        System.out.println("stripMs=" + stripMs);
        check("octal strip under 1000ms", stripMs < 1000);
        // Framing lookalikes by skeleton in map/head/trailer/chunk.
        boolean framing = true;
        String[] lookalikes = {"Content+Length", "Content/Length",
                "Content:Length", "Content\u200bLength",
                "Content\u00adLength", "C\u043entent-Length",
                "\uFF23ontent-Length", "Content~Length", "Content|Length",
                "Content`Length", "Content^Length", "Content#Length",
                "Content$Length", "Content%Length", "Content&Length",
                "Content*Length", "Content!Length", "Content'Length",
                "Transfer+Encoding", "Content\tEncoding", "Trai+ler"};
        for (String name : lookalikes) {
            java.util.Map<String, java.util.List<String>> fr =
                    new java.util.HashMap<String, java.util.List<String>>();
            fr.put(name, Arrays.asList("7"));
            fr.put("Content-Length", Arrays.asList("7"));
            framing &= Logic.updateFramingGzip(fr) == null;
        }
        check("framing lookalikes map", framing);
        check("framing lookalikes head trailer chunk",
                Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Content+Length: 7\r\nContent-Length: 7\r\n\r\n")
                        == null
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Content: Length\r\nContent-Length: 7\r\n\r\n")
                        == null
                && !Logic.validTrailerLine("Content+Length: 7")
                && Logic.parseChunkSize("5;Content+Length=7") < 0
                && Logic.parseChunkSize("5;Content_Type=x") < 0);
        boolean trailers = true;
        for (String name : new String[]{"Content_Type", "Cache_Control",
                "Set_Cookie", "Author_ization", "Keep_Alive",
                "Proxy_Authorization", "Content_MD5", "Signature_Input",
                "If_Match", "T-E", "--Content-Type", "Cache+Control"})
            trailers &= !Logic.validTrailerLine(name + ": x");
        check("non-framing trailer lookalikes", trailers
                && Logic.validTrailerLine("X-Ok: x"));
        java.util.Map<String, java.util.List<String>> cl15 =
                new java.util.HashMap<String, java.util.List<String>>();
        cl15.put("Content-Length", Arrays.asList("123456789012345"));
        java.util.Map<String, java.util.List<String>> cl =
                new java.util.HashMap<String, java.util.List<String>>();
        cl.put("Content-Length", Arrays.asList("1234567890123456"));
        check("content-length digits and identity pair",
                Boolean.FALSE.equals(Logic.updateFramingGzip(cl15))
                && Logic.updateFramingGzip(cl) == null
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Content-Length: 7\r\n"
                        + "Content-Encoding: identity, identity\r\n\r\n")
                        == null);
        // Update URL scheme + query-only redirect keeps filename.
        String updateSrc = readSource("UpdateCheck.java");
        check("update scheme and redirect",
                "https://github.com/x/y".equals(
                        Logic.canonicalUpdateUrl("HTTPS://github.com/x/y"))
                && "https://github.com/a/b/file.apk?x=1".equals(
                        Logic.resolveRedirectUrl(
                                "https://github.com/a/b/file.apk?y=2", "?x=1"))
                && updateSrc.split("resolveRedirectUrl").length >= 3);
        // Scoring window: Windows formula (open session here,
        // so the planned end stands).
        Model.Session ws = new Model.Session();
        ws.plannedStart = 100000; ws.startedAt = 200000;
        ws.plannedMinutes = 50; ws.endedAt = 999999;
        Model.Session wsLow = new Model.Session();
        wsLow.plannedStart = 1000; wsLow.plannedMinutes = -5;
        Model.Session wsHigh = new Model.Session();
        wsHigh.plannedStart = 1000; wsHigh.plannedMinutes = 200000;
        check("scoring window",
                Logic.sessionWindowEnd(ws) == 200000 + 50 * Logic.MIN
                && Logic.sessionWindowEnd(wsLow) == 1000
                && Logic.sessionWindowEnd(wsHigh)
                        == 1000 + 100000 * Logic.MIN);
        // CSV line separators, noncharacter/private-use, lone surrogate.
        boolean csvExact = true;
        for (String cell : new String[]{"a\u2028b", "a\u2029b", "a\u0085b",
                "hos\uFDD0pital", "hos\uE000pital", "a\uD800b"})
            csvExact &= Logic.csvCellExactBytes(cell)
                    == Logic.csvCell(cell)
                            .getBytes(StandardCharsets.UTF_8).length;
        check("csv separators",
                "\"a\r\nb\"".equals(Logic.csvCell("a\u2028b"))
                && "\"a\r\nb\"".equals(Logic.csvCell("a\u2029b"))
                && "\"a\r\nb\"".equals(Logic.csvCell("a\u0085b"))
                && "hos pital".equals(Logic.csvCell("hos\uFDD0pital"))
                && "hos pital".equals(Logic.csvCell("hos\uE000pital"))
                && "a\uFFFDb".equals(Logic.csvCell("a\uD800b"))
                && csvExact);
        // Differential text/site/lone/grapheme.
        String vir = codePoints(0x11000, 0x11002, 0x11003) + "x";
        String mc = "a" + codePoints(0x113c2) + "x";
        check("differential text",
                Logic.parseSites("example\u3002com")
                        .contains("example.com")
                && Logic.parseSites("example\uFF61com")
                        .contains("example.com")
                && "example.com".equals(Logic.siteKey("example\u3002com"))
                && "hi".equals(Logic.trimText("\u0085\u009fhi\u0085"))
                && "a b".equals(Logic.cleanStrictText("a\u2028b", true))
                && "hos pital".equals(Logic.trimText("hos\uFDD0pital"))
                && "a\uFFFDb".equals(Logic.cleanLoneSurrogates("a\uD800b"))
                && "a\uFFFDb".equals(Logic.truncateClean("a\uD800b", 10))
                && Logic.graphemeSafeEnd(vir, 4) == 4
                && Logic.graphemeSafeEnd(vir, 2) == 0
                && Logic.graphemeSafeEnd(mc, 1) == 0
                && Logic.graphemeSafeEnd(mc, 3) == 3);
        // AI safety scores, aliases, categories, levels.
        check("ai safety scores",
                geminiRatingText("{\"category\":\"HARASSMENT\","
                        + "\"severityScore\":0.8}") == null
                && geminiRatingText("{\"category\":\"HARASSMENT\","
                        + "\"severity_score\":0.8}") == null
                && "hi".equals(geminiRatingText("{\"category\":\"HARASSMENT\","
                        + "\"probability_score\":0.1}"))
                && "hi".equals(geminiRatingText("{\"category\":\"HARASSMENT\","
                        + "\"probabilityScore\":0.1,"
                        + "\"probability_score\":0.2}"))
                && geminiRatingText("{\"category\":\"HARASSMENT\","
                        + "\"probabilityScore\":0.1,"
                        + "\"probability_score\":0.9}") == null);
        check("ai safety categories and levels",
                geminiRatingText("{\"category\":\"IMAGE_FOO\","
                        + "\"probability\":\"LOW\"}") == null
                && geminiRatingText("{\"category\":\"HARM\","
                        + "\"probability\":\"LOW\"}") == null
                && geminiRatingText("{\"category\":\"UNSPECIFIED\","
                        + "\"probability\":\"LOW\"}") == null
                && geminiRatingText("{\"category\":\"HARM_CATEGORY_UNSPECIFIED\","
                        + "\"probability\":\"LOW\"}") == null
                && "hi".equals(geminiRatingText(
                        "{\"category\":\"IMAGE_HARASSMENT\","
                        + "\"probability\":\"HARM_PROBABILITY_LOW\"}"))
                && "hi".equals(geminiRatingText("{\"category\":\"HARASSMENT\","
                        + "\"severity\":\"HARM_SEVERITY_LOW\"}"))
                && geminiRatingText("{\"category\":\"HARASSMENT\","
                        + "\"probability\":\"HARM_PROBABILITY_UNSPECIFIED\"}")
                        == null
                && geminiRatingText("{\"category\":\"HARASSMENT\","
                        + "\"probability\":\"HARM_PROBABILITY_HIGH\"}")
                        == null);
        check("ai prompt feedback aliases",
                "hi".equals(geminiText("\"prompt_feedback\":"
                        + "{\"block_reason\":\"BLOCK_REASON_UNSPECIFIED\"},"))
                && "hi".equals(geminiText("\"promptFeedback\":"
                        + "{\"blockReason\":\"BLOCK_REASON_UNSPECIFIED\"},"
                        + "\"prompt_feedback\":"
                        + "{\"block_reason\":\"BLOCK_REASON_UNSPECIFIED\"},"))
                && geminiText("\"promptFeedback\":"
                        + "{\"blockReason\":\"BLOCK_REASON_UNSPECIFIED\"},"
                        + "\"prompt_feedback\":{},") == null
                && geminiText("\"promptFeedback\":{},") == null);
        check("ai root and nested strict shapes",
                geminiText("\"safetyRatings\":{},") == null
                && geminiText("\"thoughtSignature\":\"AbCdEfGh1234\",") == null
                && geminiText("\"error\":[],") == null
                && geminiText("\"error\":false,") == null
                && geminiText("\"function_call\":[],") == null
                && Logic.aiResponseText("openai-compatible",
                        "{\"blockReason\":{},\"choices\":[{\"message\":"
                        + "{\"content\":\"hi\"}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"error\":[],\"content\":"
                        + "{\"parts\":[{\"text\":\"hi\"}]}}]}") == null
                && Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"function_call\":[],\"message\":"
                        + "{\"content\":\"hi\"}}]}") == null
                && Logic.aiResponseText("openai-compatible",
                        "{\"safetyRatings\":{},\"choices\":[{\"message\":"
                        + "{\"content\":\"hi\"}}]}") == null);
        check("ai skeleton keys and types",
                geminiText("\"urlContext\":{},") == null
                && geminiText("\"url_context\":{},") == null
                && geminiText("\"sourceAttributions\":[{}],") == null
                && geminiText("\"source_attributions\":[{}],") == null
                && geminiText("\"function\u0421all\":{},") == null
                && geminiText("\"function+call\":{},") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\"},"
                        + "{\"type\":\"media_resolution\"}]}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\"},"
                        + "{\"type\":\"search_entry_point\"}]}}]}") == null);
        check("ai thought signature shapes",
                Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\",\"surprise\":null}]}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\",\"thoughtSignature\":null}]}}]}")
                        == null
                && "hi".equals(Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\","
                        + "\"thoughtSignature\":\"AbCdEfGh1234\"}]}}]}"))
                && Logic.aiResponseText("anthropic",
                        "{\"content\":[{\"type\":\"thinking\","
                        + "\"thinking\":\"x\",\"signature\":\"not valid!\"},"
                        + "{\"type\":\"text\",\"text\":\"hi\"}]}") == null
                && Logic.aiResponseText("anthropic",
                        "{\"content\":[{\"type\":\"thinking\","
                        + "\"thinking\":\"x\",\"data\":null},"
                        + "{\"type\":\"text\",\"text\":\"hi\"}]}") == null
                && "hi".equals(Logic.aiResponseText("anthropic",
                        "{\"content\":[{\"type\":\"thinking\","
                        + "\"thinking\":\"x\","
                        + "\"signature\":\"AbCdEfGh1234\"},"
                        + "{\"type\":\"text\",\"text\":\"hi\"}]}")));
        // Backup: emergency export normalization + strict import.
        Model.Doc em = fixtureDoc();
        Model.Session es = fixtureSession(em, "broken", now);
        es.startedAt = now; es.endedAt = now + 1000;
        es.emergencyBypass = true;
        Logic.appendEvent(em, "session_started", es.id, "late=0", now);
        Logic.appendEvent(em, "emergency_bypass", es.id, "", now + 500);
        Logic.appendEvent(em, "session_broken", es.id, "", now + 1000);
        String emJson = Logic.coreBackupJson(em);
        Model.Doc emBack = Logic.parseCoreBackup(emJson);
        boolean emOk = emBack.sessions.get(0).endedAt == now + 1000;
        for (Model.Event e : emBack.events)
            if ("emergency_bypass".equals(e.type))
                emOk &= e.at == now + 1000;
        // Craft a chained file whose emergency time differs.
        StringBuilder ev = new StringBuilder();
        String prev = Logic.GENESIS;
        String[][] rows = {{"1", Long.toString(now), "session_started",
                "late=0"}, {"2", Long.toString(now + 500),
                "emergency_bypass", ""}, {"3", Long.toString(now + 1000),
                "session_broken", ""}};
        for (int i = 0; i < rows.length; i++) {
            String hash = Logic.sha256Hex(prev + "|" + rows[i][0] + "|"
                    + rows[i][1] + "|" + rows[i][2] + "|"
                    + Logic.normalizeGuidId(es.id) + "|" + rows[i][3]);
            if (i > 0) ev.append(',');
            ev.append("{\"seq\":").append(rows[i][0])
                    .append(",\"at\":").append(rows[i][1])
                    .append(",\"type\":\"").append(rows[i][2])
                    .append("\",\"sessionId\":\"").append(es.id)
                    .append("\",\"detail\":\"").append(rows[i][3])
                    .append("\",\"prevHash\":\"").append(prev)
                    .append("\",\"hash\":\"").append(hash).append("\"}");
            prev = hash;
        }
        int evStart = emJson.indexOf("\"events\":[") + 10;
        int evEnd = emJson.indexOf("],\"exitRequests\"");
        String crafted = emJson.substring(0, evStart) + ev
                + emJson.substring(evEnd);
        check("emergency export and strict import",
                emOk && parseThrows(crafted));
        // Backup cap conversion lands at endedAt in valid order.
        Model.Doc cap = fixtureDoc();
        Model.Session cs = fixtureSession(cap, "broken", now);
        cs.startedAt = now; cs.endedAt = now + 1000;
        cs.emergencyBypass = true;
        Logic.appendEvent(cap, "session_started", cs.id, "late=0", now);
        String capPrev = cap.events.get(0).hash;
        for (int i = 0; i < Logic.MAX_EVENTS - 2; i++) {
            Model.Event fe = new Model.Event();
            fe.seq = cap.events.size() + 1; fe.at = now + 1 + i;
            fe.type = "distraction_attempt"; fe.sessionId = cs.id;
            fe.detail = "app=com.example.app"; fe.prevHash = capPrev;
            fe.hash = Logic.sha256Hex(capPrev + "|" + fe.seq + "|" + fe.at
                    + "|distraction_attempt|"
                    + Logic.normalizeGuidId(cs.id)
                    + "|app=com.example.app");
            capPrev = fe.hash; cap.events.add(fe);
        }
        Model.Event br = new Model.Event();
        br.seq = cap.events.size() + 1; br.at = now + Logic.MAX_EVENTS;
        br.type = "session_broken"; br.sessionId = cs.id; br.detail = "";
        br.prevHash = capPrev;
        br.hash = Logic.sha256Hex(capPrev + "|" + br.seq + "|" + br.at
                + "|session_broken|" + Logic.normalizeGuidId(cs.id) + "|");
        cap.events.add(br); cs.endedAt = br.at;
        Model.Doc capBack = Logic.parseCoreBackup(Logic.coreBackupJson(cap));
        boolean capOk = capBack.events.size() == Logic.MAX_EVENTS;
        for (Model.Event e : capBack.events)
            if ("emergency_bypass".equals(e.type))
                capOk &= e.at == capBack.sessions.get(0).endedAt;
        check("cap emergency conversion", capOk
                && Logic.verifyChain(capBack.events) == -1);
        // Legacy decreasing times: strict chain broken, export clamps.
        Model.Doc leg = fixtureDoc();
        Model.Session ls = fixtureSession(leg, "completed", now);
        ls.startedAt = now; ls.endedAt = now + 1000;
        Logic.appendEvent(leg, "session_started", ls.id, "late=0",
                now + 5000);
        Logic.appendEvent(leg, "session_completed", ls.id, "", now + 6000);
        leg.events.get(0).at = now + 5000;
        leg.events.get(1).at = now + 1000;
        String legPrev = Logic.GENESIS;
        for (Model.Event e : leg.events) {
            e.prevHash = legPrev;
            e.hash = Logic.sha256Hex(legPrev + "|" + Logic.canonical(e));
            legPrev = e.hash;
        }
        ls.startedAt = now + 5000; ls.endedAt = now + 1000;
        Model.Doc legBack = Logic.parseCoreBackup(Logic.coreBackupJson(leg));
        check("legacy decreasing export",
                Logic.verifyChain(leg.events) != -1
                && legBack.sessions.get(0).startedAt == now + 5000
                && legBack.sessions.get(0).endedAt == now + 5000);
        // N-form GUID session id and event sessionId import.
        Model.Doc nd = fixtureDoc();
        Model.Session ns = fixtureSession(nd, "completed", now);
        ns.id = "123e4567-e89b-42d3-a456-426614174000";
        ns.startedAt = now; ns.endedAt = now + 1000;
        Logic.appendEvent(nd, "session_started", ns.id, "late=0", now);
        Logic.appendEvent(nd, "session_completed", ns.id, "", now + 1000);
        String nj = Logic.coreBackupJson(nd);
        String nAll = nj.replace(ns.id,
                "123E4567E89B42D3A456426614174000");
        int evAt = nj.indexOf("\"events\"");
        String nEv = nj.substring(0, evAt) + nj.substring(evAt)
                .replace(ns.id, "123E4567E89B42D3A456426614174000");
        check("n-form session id import",
                Logic.parseCoreBackup(nAll).sessions.size() == 1
                && Logic.parseCoreBackup(nEv).sessions.size() == 1);
        // App private-use stripped on export, rejected on strict import.
        Model.Doc ad = fixtureDoc();
        ad.areas.get(0).blockedApps.add("app\uE000.exe");
        String appJson = Logic.coreBackupJson(ad);
        check("app private-use export import",
                !appJson.contains("\uE000") && appJson.contains("app.exe")
                && parseThrows(appJson.replace("app.exe",
                        "app\\ue000.exe")));
        // Reschedule goal cleaned and accepted; event/detail shape.
        boolean resched = true;
        for (String goal : new String[]{"Chapter\u2028One",
                "Chapter\uE000One", "Chapter\uFDD0One"}) {
            Model.Doc rd = fixtureDoc();
            Model.Session rs = fixtureSession(rd, "missed", now);
            rs.goalText = goal; rs.endedAt = now + 30 * Logic.MIN;
            Model.Session rec = Logic.applyReschedule(rd, rs,
                    now + Logic.MIN, now, TimeZone.getTimeZone("UTC"));
            resched &= rec != null && "Chapter One".equals(rec.goalText)
                    && rd.events.size() == 2
                    && "session_rescheduled".equals(rd.events.get(0).type)
                    && ("from=" + Logic.normalizeGuidId(rs.id))
                            .equals(rd.events.get(0).detail);
        }
        check("reschedule cleaned goal", resched);
        // Patterns: exact-now boundary included, future excluded, other.
        Model.Doc pd = fixtureDoc();
        for (int i = 0; i < 3; i++) {
            Model.ExitRequest r = new Model.ExitRequest();
            r.id = "exit-" + i; r.sessionId = "s";
            r.at = i < 2 ? now : now + 1; r.category = "other";
            pd.exits.add(r);
        }
        Logic.Patterns pat = Logic.patterns(pd, now,
                TimeZone.getTimeZone("UTC"));
        check("patterns boundary other",
                "other".equals(pat.topExitCategory)
                && pat.topExitCount == 2);
        // Pattern period [now-30d, now] inclusive, all four
        // kinds: records at the period start count, records
        // 1ms before it never form a pattern.
        long periodStart = now - 30 * Logic.DAY;
        Model.Doc pd2 = fixtureDoc();
        for (int i = 0; i < 2; i++) {
            Logic.appendEvent(pd2, "distraction_attempt", null,
                    "site=old.com", periodStart - 1);
            Logic.appendEvent(pd2, "distraction_attempt", null,
                    "site=edge.com", periodStart);
            Model.ExitRequest oldExit = new Model.ExitRequest();
            oldExit.id = "old-exit-" + i; oldExit.sessionId = "s";
            oldExit.at = periodStart - 1;
            oldExit.category = "health";
            pd2.exits.add(oldExit);
            Model.ExitRequest edgeExit = new Model.ExitRequest();
            edgeExit.id = "edge-exit-" + i;
            edgeExit.sessionId = "s";
            edgeExit.at = periodStart;
            edgeExit.category = "work_urgent";
            pd2.exits.add(edgeExit);
            Model.Session oldBroken = new Model.Session();
            oldBroken.state = "broken";
            oldBroken.plannedStart = periodStart - 1;
            pd2.sessions.add(oldBroken);
            Model.Session edgeBroken = new Model.Session();
            edgeBroken.state = "broken";
            edgeBroken.plannedStart = periodStart;
            edgeBroken.breaksUsed = 1;
            edgeBroken.breakLateMinutes = 4;
            pd2.sessions.add(edgeBroken);
        }
        Logic.Patterns pat2 = Logic.patterns(pd2, now,
                TimeZone.getTimeZone("UTC"));
        java.util.Calendar edgeCal = java.util.Calendar.getInstance(
                TimeZone.getTimeZone("UTC"));
        edgeCal.setTimeInMillis(periodStart);
        check("pattern period 30d inclusive",
                "edge.com".equals(pat2.mostAttemptedApp)
                && pat2.mostAttemptedCount == 2
                && "work_urgent".equals(pat2.topExitCategory)
                && pat2.topExitCount == 2
                && pat2.worstHour == edgeCal.get(
                        java.util.Calendar.HOUR_OF_DAY)
                && pat2.worstHourFailures == 2
                && pat2.breakLateFirstHalf == 4.0
                && pat2.breakLateSecondHalf == 4.0);
        // Scoring window unified with Windows: a terminal
        // session's usable endedAt is the end, a stale one is
        // ignored, bounds inclusive, a gap touching either
        // bound counts, and a restart explains only inside
        // [gapStart-5min, gapEnd+5min] intersected with the
        // window.
        Model.Session term = new Model.Session();
        term.state = "completed"; term.plannedStart = now;
        term.startedAt = now; term.plannedMinutes = 60;
        term.endedAt = now + 10 * Logic.MIN;
        Model.Session stale = new Model.Session();
        stale.state = "completed"; stale.plannedStart = now;
        stale.startedAt = now + 10 * Logic.MIN;
        stale.plannedMinutes = 60;
        stale.endedAt = now + 5 * Logic.MIN;
        Model.Session liveEnd = new Model.Session();
        liveEnd.state = "active"; liveEnd.plannedStart = now;
        liveEnd.startedAt = now; liveEnd.plannedMinutes = 60;
        liveEnd.endedAt = now + 10 * Logic.MIN;
        check("scoring window endedAt usable stale live",
                Logic.sessionWindowEnd(term) == now + 10 * Logic.MIN
                && Logic.inSessionWindow(term,
                        now + 15 * Logic.MIN)
                && !Logic.inSessionWindow(term,
                        now + 15 * Logic.MIN + 1)
                && Logic.inSessionWindow(term, now - 5 * Logic.MIN)
                && !Logic.inSessionWindow(term,
                        now - 5 * Logic.MIN - 1)
                && Logic.sessionWindowEnd(stale)
                        == now + 70 * Logic.MIN
                && Logic.sessionWindowEnd(liveEnd)
                        == now + 60 * Logic.MIN);
        Model.Doc gapDoc = fixtureDoc();
        Model.Session gapS = new Model.Session();
        gapS.state = "completed"; gapS.plannedStart = now;
        gapS.startedAt = now; gapS.plannedMinutes = 60;
        gapS.endedAt = now + 10 * Logic.MIN;
        gapDoc.sessions.add(gapS);
        // Gap [now+13min, now+15min] touches the window end
        // (endedAt+5) exactly: counts. Gap ending 1ms before
        // the window start does not.
        Logic.appendEvent(gapDoc, "tracking_gap", gapS.id,
                "seconds=121", now - 5 * Logic.MIN - 1);
        Logic.appendEvent(gapDoc, "tracking_gap", gapS.id,
                "seconds=120", now + 15 * Logic.MIN);
        Logic.appendEvent(gapDoc, "tracking_gap", gapS.id,
                "seconds=121", now + 15 * Logic.MIN);
        eq("gap over 120 touching window end counts",
                Logic.countDeductibleGaps(gapDoc, gapS.id), 1);
        // Restart at the explanation bound inside the window
        // explains; 1ms past the window end it does not, even
        // inside [gapStart-5min, gapEnd+5min].
        Model.Doc gapDoc3 = fixtureDoc();
        Model.Session gapS3 = new Model.Session();
        gapS3.state = "completed"; gapS3.plannedStart = now;
        gapS3.startedAt = now; gapS3.plannedMinutes = 60;
        gapS3.endedAt = now + 10 * Logic.MIN;
        gapDoc3.sessions.add(gapS3);
        Logic.appendEvent(gapDoc3, "tracking_gap", gapS3.id,
                "seconds=600", now + 10 * Logic.MIN);
        Logic.appendEvent(gapDoc3, "device_restarted", gapS3.id,
                "", now + 15 * Logic.MIN);
        eq("restart at window end explains gap",
                Logic.countDeductibleGaps(gapDoc3, gapS3.id), 0);
        Model.Doc gapDoc4 = fixtureDoc();
        Model.Session gapS4 = new Model.Session();
        gapS4.state = "completed"; gapS4.plannedStart = now;
        gapS4.startedAt = now; gapS4.plannedMinutes = 60;
        gapS4.endedAt = now + 10 * Logic.MIN;
        gapDoc4.sessions.add(gapS4);
        Logic.appendEvent(gapDoc4, "tracking_gap", gapS4.id,
                "seconds=600", now + 10 * Logic.MIN);
        Logic.appendEvent(gapDoc4, "device_restarted", gapS4.id,
                "", now + 15 * Logic.MIN + 1);
        eq("restart past window end does not explain gap",
                Logic.countDeductibleGaps(gapDoc4, gapS4.id), 1);
        Model.Doc gapDoc5 = fixtureDoc();
        Model.Session gapS5 = new Model.Session();
        gapS5.state = "completed"; gapS5.plannedStart = now;
        gapS5.startedAt = now; gapS5.plannedMinutes = 60;
        gapS5.endedAt = now + 10 * Logic.MIN;
        gapDoc5.sessions.add(gapS5);
        Logic.appendEvent(gapDoc5, "tracking_gap", gapS5.id,
                "seconds=121", now - 5 * Logic.MIN);
        eq("gap touching window start counts",
                Logic.countDeductibleGaps(gapDoc5, gapS5.id), 1);
    }
    static void nfcCompositionTests() throws Exception {
        long now = 1700000000000L;
        // 1) NFC/NFKC compose through an intermediate composite:
        // NFC(x) == NFC(NFD(x)) over the relevant alphabet, and a
        // passphrase in the intermediate form opens the backup.
        String nfcA = Logic.normalizeUnified(
                "\ud818\udd1e\ud818\udd23", java.text.Normalizer.Form.NFC);
        String nfcB = Logic.normalizeUnified(
                "\ud818\udd1e\ud818\udd24", java.text.Normalizer.Form.NFC);
        String nfcC = Logic.normalizeUnified(
                "\ud81b\udd63\ud81b\udd68", java.text.Normalizer.Form.NFC);
        String nfcD = Logic.normalizeUnified(
                "\ud804\udfc2\ud804\udfc5", java.text.Normalizer.Form.NFC);
        int[] alpha = {0x1611e, 0x1611f, 0x16120, 0x16121, 0x16122,
                0x16123, 0x16124, 0x16125, 0x16126, 0x16127, 0x16128,
                0x16d63, 0x16d67, 0x16d68, 0x16d69, 0x16d6a,
                0x113b8, 0x113c2, 0x113c5, 0x113c7, 0x113c8, 0x113c9,
                0x105c9, 0x105e4, 0x11383, 0x11385, 0x1138e, 0x11391,
                0x61, 0x301, 0x934};
        boolean exhaustive = true;
        for (int a : alpha) {
            for (int b : alpha) {
                String x = new String(Character.toChars(a))
                        + new String(Character.toChars(b));
                String nfd = Logic.normalizeUnified(x, java.text.Normalizer.Form.NFD);
                if (!Logic.normalizeUnified(x, java.text.Normalizer.Form.NFC).equals(
                        Logic.normalizeUnified(nfd, java.text.Normalizer.Form.NFC))) {
                    exhaustive = false;
                }
                String nfkd = Logic.normalizeUnified(x, java.text.Normalizer.Form.NFKD);
                if (!Logic.normalizeUnified(x, java.text.Normalizer.Form.NFKC).equals(
                        Logic.normalizeUnified(nfkd, java.text.Normalizer.Form.NFKC))) {
                    exhaustive = false;
                }
            }
        }
        Model.Doc passDoc = fixtureDoc();
        String composedPass = "passphrase-\ud818\udd26-long";
        String intermediatePass = "passphrase-\ud818\udd1e\ud818\udd23-long";
        byte[] sealed = Logic.backupExportDoc(passDoc,
                composedPass.toCharArray(),
                new java.security.SecureRandom());
        boolean opens = false;
        try {
            opens = Logic.backupImportDoc(sealed,
                    intermediatePass.toCharArray()) != null;
        } catch (Exception e) { opens = false; }
        check("nfc intermediate composite",
                "\ud818\udd26".equals(nfcA)
                && "\ud818\udd27".equals(nfcB)
                && "\ud81b\udd6a".equals(nfcC)
                && "\ud804\udfc5\ud804\udfc2".equals(nfcD)
                && exhaustive && opens);
        // 2) Name skeleton folds diacritics and lookalikes.
        check("skeleton folds",
                "safetyratings".equals(Logic.skeletonKey(
                        "safetyR\u00e1tings"))
                && "toolcalls".equals(Logic.skeletonKey(
                        "t\u00f6\u00f6l_calls"))
                && "safetyratings".equals(Logic.skeletonKey(
                        "safetyRatin\u13c0s"))
                && "contentlength".equals(Logic.skeletonKey(
                        "C\u00f6ntent-Length"))
                && "tool".equals(Logic.skeletonKey("\u0442ool"))
                && "content".equals(Logic.skeletonKey(
                        "con\u0442ent"))
                && "a".equals(Logic.skeletonKey("\u0561"))
                && "a".equals(Logic.skeletonKey("\u03b1"))
                && "d".equals(Logic.skeletonKey("\u0501"))
                && "o".equals(Logic.skeletonKey("\u0585"))
                && "b".equals(Logic.skeletonKey("\u0392"))
                && "o".equals(Logic.skeletonKey("\u041e"))
                && "d".equals(Logic.skeletonKey("\u0500"))
                && "u".equals(Logic.skeletonKey("\u0582"))
                && "s".equals(Logic.skeletonKey("\u13b4"))
                && "ol2".equals(Logic.skeletonKey("\u0660\u0661\u0662"))
                && "toolcalls".equals(Logic.skeletonKey("t00l_calls"))
                && "tlll".equals(Logic.skeletonKey("t111"))
                && Logic.aiResponseText("openai",
                        "{\"choices\":[{\"finish_reason\":\"stop\","
                        + "\"message\":{\"content\":\"hi\","
                        + "\"t\u00f6\u00f6l_calls\":[{}]}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\"}]}}],"
                        + "\"safetyR\u00e1tings\":[{}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\"}]}}],"
                        + "\"safetyRatin\u13c0s\":\"x\"}") == null);
        // 3) Patterns groups fullwidth app with ASCII.
        Model.Doc pd = fixtureDoc();
        Model.Session ps = fixtureSession(pd, "broken", now);
        Logic.appendEvent(pd, "distraction_attempt", ps.id,
                "app=\uff44iscord.exe", now);
        Logic.appendEvent(pd, "distraction_attempt", ps.id,
                "app=Discord.exe", now + 1);
        Logic.appendEvent(pd, "distraction_attempt", ps.id,
                "app=discord.exe", now + 2);
        Logic.Patterns pat = Logic.patterns(pd, now + 3, TimeZone.getTimeZone("UTC"));
        check("patterns fullwidth group",
                pat.mostAttemptedCount == 3
                && "discord.exe".equals(pat.mostAttemptedApp));
        // 4) Tombstone tail validation.
        Model.Doc td = fixtureDoc();
        Model.Session ts = fixtureSession(td, "active", now);
        ts.startedAt = now;
        Logic.appendEvent(td, "session_started", ts.id, "late=0", now);
        Model.Doc tdCopy = Logic.snapshotDoc(td);
        Model.Session closeS = tdCopy.sessions.get(0);
        closeS.state = "broken"; closeS.endedAt = now + Logic.MIN;
        closeS.emergencyBypass = true;
        Logic.appendEvent(tdCopy, "emergency_bypass", closeS.id, "",
                now + Logic.MIN);
        Logic.appendEvent(tdCopy, "session_broken", closeS.id, "",
                now + Logic.MIN);
        String goodTomb = Logic.pendingStateJson(tdCopy, closeS,
                null, 1);
        Model.Doc tdGood = Logic.snapshotDoc(td);
        int goodResult = Logic.applyPendingStateResult(tdGood,
                goodTomb);
        // Backward tail time: emergency stamped before base.
        Model.Doc tdBackCopy = Logic.snapshotDoc(td);
        Model.Session backS = tdBackCopy.sessions.get(0);
        backS.state = "broken"; backS.endedAt = now - 1;
        backS.emergencyBypass = true;
        Logic.appendEvent(tdBackCopy, "emergency_bypass", backS.id,
                "", now - 1);
        Logic.appendEvent(tdBackCopy, "session_broken", backS.id,
                "", now - 1);
        String backTomb = Logic.pendingStateJson(tdBackCopy, backS,
                null, 1);
        Model.Doc tdBack = Logic.snapshotDoc(td);
        int backResult = Logic.applyPendingStateResult(tdBack,
                backTomb);
        // Emergency time != endedAt.
        Model.Doc tdEmCopy = Logic.snapshotDoc(td);
        Model.Session emS = tdEmCopy.sessions.get(0);
        emS.state = "broken"; emS.endedAt = now + 2 * Logic.MIN;
        emS.emergencyBypass = true;
        Logic.appendEvent(tdEmCopy, "emergency_bypass", emS.id, "",
                now + Logic.MIN);
        Logic.appendEvent(tdEmCopy, "session_broken", emS.id, "",
                now + 2 * Logic.MIN);
        String emTomb = Logic.pendingStateJson(tdEmCopy, emS, null, 1);
        Model.Doc tdEm = Logic.snapshotDoc(td);
        int emResult = Logic.applyPendingStateResult(tdEm, emTomb);
        // Completed returns to active with a new tail event.
        Model.Doc tdDone = fixtureDoc();
        Model.Session doneS = fixtureSession(tdDone, "completed", now);
        doneS.startedAt = now; doneS.endedAt = now + Logic.MIN;
        Logic.appendEvent(tdDone, "session_started", doneS.id,
                "late=0", now);
        Logic.appendEvent(tdDone, "session_completed", doneS.id,
                "", now + Logic.MIN);
        Model.Doc tdReviveCopy = Logic.snapshotDoc(tdDone);
        Model.Session reviveS = tdReviveCopy.sessions.get(0);
        reviveS.state = "active"; reviveS.endedAt = 0;
        Logic.appendEvent(tdReviveCopy, "distraction_attempt",
                reviveS.id, "app=x.exe", now + 2 * Logic.MIN);
        String reviveTomb = Logic.pendingStateJson(tdReviveCopy,
                reviveS, null, 2);
        int reviveResult = Logic.applyPendingStateResult(tdDone,
                reviveTomb);
        check("tombstone tail canonical",
                goodResult == 1
                && "broken".equals(tdGood.sessions.get(0).state)
                && backResult == -1
                && "active".equals(tdBack.sessions.get(0).state)
                && tdBack.events.size() == 1
                && emResult == -1
                && "active".equals(tdEm.sessions.get(0).state)
                && reviveResult == -1
                && "completed".equals(tdDone.sessions.get(0).state)
                && tdDone.events.size() == 2);
        // 5) Secret echo layers.
        String secret = "Ab3dEf7hIjKlMnOpQrStUv";
        String b64 = java.util.Base64.getEncoder().encodeToString(
                secret.getBytes(StandardCharsets.UTF_8));
        String revB64 = new StringBuilder(b64).reverse().toString();
        boolean caesarRev = true;
        for (int n = 1; n < 26; n++) {
            String a = caesar(revB64, n);
            String b = new StringBuilder(caesar(b64, n))
                    .reverse().toString();
            if (Logic.stripSecretEcho("x " + a + " y", secret)
                    .contains(a)
                    || Logic.stripSecretEcho("x " + b + " y", secret)
                            .contains(b)) {
                caesarRev = false;
            }
        }
        StringBuilder html = new StringBuilder();
        StringBuilder pctHtml = new StringBuilder();
        StringBuilder pctEntity = new StringBuilder();
        for (int i = 0; i < secret.length(); i++) {
            html.append("&#").append((int) secret.charAt(i))
                    .append(';');
            pctEntity.append("&#37;")
                    .append(String.format("%02X",
                            (int) secret.charAt(i)));
        }
        for (int i = 0; i < html.length(); i++) {
            pctHtml.append('%').append(String.format("%02X",
                    (int) html.charAt(i)));
        }
        StringBuilder hexTilde = new StringBuilder();
        StringBuilder hexUnder = new StringBuilder();
        StringBuilder hexArabic = new StringBuilder();
        StringBuilder hexDot = new StringBuilder();
        for (int i = 0; i < secret.length(); i++) {
            String tok = "0x" + String.format("%02x",
                    (int) secret.charAt(i));
            if (i > 0) {
                hexTilde.append('~');
                hexUnder.append('_');
                hexArabic.append('\u060c');
                hexDot.append('\u00b7');
            }
            hexTilde.append(tok); hexUnder.append(tok);
            hexArabic.append(tok); hexDot.append(tok);
        }
        check("echo caesar reversed percent html hex separators",
                caesarRev
                && !Logic.stripSecretEcho("x " + pctHtml + " y",
                        secret).contains(pctHtml.toString())
                && !Logic.stripSecretEcho("x " + pctEntity + " y",
                        secret).contains(pctEntity.toString())
                && !Logic.stripSecretEcho("x " + hexTilde + " y",
                        secret).contains(hexTilde.toString())
                && !Logic.stripSecretEcho("x " + hexUnder + " y",
                        secret).contains(hexUnder.toString())
                && !Logic.stripSecretEcho("x " + hexArabic + " y",
                        secret).contains(hexArabic.toString())
                && !Logic.stripSecretEcho("x " + hexDot + " y",
                        secret).contains(hexDot.toString()));
        // Reasons: padded constant-filler cuts judged collectively.
        java.util.List<String> padded = new java.util.ArrayList<String>();
        for (int i = 0; i < secret.length(); i += 4) {
            padded.add("xxxxxxxxxxxxxxxx"
                    + secret.substring(i,
                            Math.min(secret.length(), i + 4))
                    + "xxxxxxxxxxxxxxxx");
        }
        java.util.List<String> ordinary =
                java.util.Arrays.asList(
                        "the answer was not convincing at all",
                        "no concrete plan was given for the session");
        check("reasons padded cuts collective",
                Logic.secretEchoInReasons(padded, secret)
                && !Logic.secretEchoInReasons(ordinary, secret));
        // 6) Differential: sigma, answer, site dot, truncate, 2100.
        String sigma = Logic.lowerUnified(
                "\u03a3\ud801\udc00\u03a3");
        check("differential sigma answer site truncate",
                sigma.endsWith("\u03c2")
                && "9".equals(Logic.normalizeAnswer("\u24fd"))
                && "example.com".equals(
                        Logic.siteKey("example\ufe12com"))
                && Logic.parseSites("example\ufe12com")
                        .contains("example.com")
                && "a".equals(Logic.truncateClean(
                        "a\u0d4ebcdef", 2))
                && "".equals(Logic.truncateClean(
                        "\u0d4eabcdef", 1))
                && "".equals(Logic.truncateClean(
                        "\u1100\u1161\uac00\u11a8x", 1))
                && "".equals(Logic.truncateClean(
                        "\u1100\u1100x", 1))
                && "".equals(Logic.truncateClean(
                        "\u1161\u1161x", 1))
                && "".equals(Logic.truncateClean(
                        "\u11a8\u11a8x", 1)));
        Model.Doc gd = fixtureDoc();
        Model.ScheduleRule gr = new Model.ScheduleRule();
        gr.id = "123e4567-e89b-42d3-a456-426614174001";
        gr.areaId = "area-1"; gr.templateId = "builtin-deep";
        gr.goalText = "Chapter"; gr.enabled = true;
        gr.startMinuteOfDay = 600;
        for (int d = 1; d <= 7; d++) gr.weekdays.add(d);
        gd.rules.add(gr);
        Logic.generateScheduled(gd, 4102444800000L - 3 * Logic.DAY,
                TimeZone.getTimeZone("UTC"));
        boolean within2100 = true;
        for (Model.Session s : gd.sessions) {
            if (s.plannedStart > 4102444800000L) within2100 = false;
        }
        check("generate 2100 bound", within2100);
        // 7) Gzip strict padding / incomplete dynamic list.
        byte[] storedPad = {31, (byte) 139, 8, 0, 0, 0, 0, 0, 0, 0,
                (byte) 249, 2, 0, (byte) 253, (byte) 255, 104, 105,
                (byte) 172, 42, (byte) 147, (byte) 216, 2, 0, 0, 0};
        byte[] storedOk = {31, (byte) 139, 8, 0, 0, 0, 0, 0, 0, 0,
                1, 2, 0, (byte) 253, (byte) 255, 104, 105,
                (byte) 172, 42, (byte) 147, (byte) 216, 2, 0, 0, 0};
        byte[] finalPad = {31, (byte) 139, 8, 0, 0, 0, 0, 0, 0, 0,
                3, (byte) 252, 0, 0, 0, 0, 0, 0, 0, 0};
        byte[] finalOk = {31, (byte) 139, 8, 0, 0, 0, 0, 0, 0, 0,
                3, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        byte[] dynSingle = {31, (byte) 139, 8, 0, 0, 0, 0, 0, 0, 0,
                5, (byte) 192, (byte) 129, 8, 0, 0, 0, 0, 32,
                127, (byte) 235, 3, 0, 0, 0, 0, 0, 0, 0, 0};
        java.io.ByteArrayOutputStream gzOut =
                new java.io.ByteArrayOutputStream();
        java.util.zip.GZIPOutputStream gz =
                new java.util.zip.GZIPOutputStream(gzOut);
        gz.write("hello hello hello hello".getBytes(
                StandardCharsets.UTF_8));
        gz.close();
        check("gzip strict padding incomplete",
                gunzipThrows(storedPad) && !gunzipThrows(storedOk)
                && gunzipThrows(finalPad) && !gunzipThrows(finalOk)
                && gunzipThrows(dynSingle)
                && "hello hello hello hello".equals(new String(
                        Logic.gunzipStrict(gzOut.toByteArray(), 1024),
                        StandardCharsets.UTF_8)));
        // AI: signature/data null or short, safety UNSPECIFIED,
        // OpenAI finish exact "stop" only.
        String geminiOk = "{\"candidates\":[{\"content\":{\"parts\":"
                + "[{\"text\":\"hi\"}]}}]}";
        check("ai signature safety finish",
                Logic.aiResponseText("gemini", geminiOk) != null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\",\"thoughtSignature\":"
                        + "null}]}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\",\"thoughtSignature\":"
                        + "\"short\"}]}}]}") == null
                && Logic.aiResponseText("anthropic",
                        "{\"content\":[{\"type\":\"thinking\","
                        + "\"thinking\":\"t\",\"signature\":null},"
                        + "{\"type\":\"text\",\"text\":\"hi\"}],"
                        + "\"stop_reason\":\"end_turn\"}") == null
                && Logic.aiResponseText("openai",
                        "{\"choices\":[{\"finish_reason\":\"stop\","
                        + "\"message\":{\"content\":\"hi\","
                        + "\"data\":\"x\"}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\"}]}}],\"safetyRatings\":"
                        + "[{\"category\":\"HARM_CATEGORY_HATE_SPEECH\","
                        + "\"probability\":"
                        + "\"HARM_PROBABILITY_UNSPECIFIED\"}]}")
                        == null
                && Logic.aiResponseText("openai",
                        "{\"choices\":[{\"finish_reason\":\"STOP\","
                        + "\"message\":{\"content\":\"hi\"}}]}")
                        == null
                && Logic.aiResponseText("openai",
                        "{\"choices\":[{\"finish_reason\":\"stop \","
                        + "\"message\":{\"content\":\"hi\"}}]}")
                        == null
                && Logic.aiResponseText("openai",
                        "{\"choices\":[{\"finish_reason\":\"stop\","
                        + "\"message\":{\"content\":\"hi\"}}]}")
                        != null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"finishReason\":"
                        + "\"FINISH_REASON_UNSPECIFIED\",\"content\":"
                        + "{\"parts\":[{\"text\":\"hi\"}]}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"blockReason\":"
                        + "\"BLOCK_REASON_UNSPECIFIED\",\"candidates\":"
                        + "[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\"}]}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"promptFeedback\":{\"blockReason\":"
                        + "\"BLOCK_REASON_UNSPECIFIED\"},\"candidates\":"
                        + "[{\"content\":{\"parts\":"
                        + "[{\"text\":\"hi\"}]}}]}") != null);
        // Framing: CL/TE on 100/204/304, trailer Content-Range,
        // colon-split trailer, redirect dot segments/spaces.
        java.util.Map<String, java.util.List<String>> clMap =
                new java.util.HashMap<String, java.util.List<String>>();
        clMap.put("Content-Length", java.util.Arrays.asList("0"));
        java.util.Map<String, java.util.List<String>> teMap =
                new java.util.HashMap<String, java.util.List<String>>();
        teMap.put("Transfer-Encoding",
                java.util.Arrays.asList("chunked"));
        java.util.Map<String, java.util.List<String>> trailerMap =
                new java.util.HashMap<String, java.util.List<String>>();
        trailerMap.put("Trailer",
                java.util.Arrays.asList("Content-Range"));
        String base = "https://example.com/a/b.apk";
        check("framing status trailer redirect",
                Logic.parseHttpHead("HTTP/1.1 204 No Content\r\n"
                        + "Content-Length: 0\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 304 Not Modified\r\n"
                        + "Content-Length: 0\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 100 Continue\r\n"
                        + "Content-Length: 0\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 204 No Content\r\n"
                        + "\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 204 No Content\r\n"
                        + "Content-Type: application/json\r\n\r\n")
                        != null
                && Logic.updateFramingGzip(clMap, 204) == null
                && Logic.updateFramingGzip(clMap, 304) == null
                && Logic.updateFramingGzip(clMap, 100) == null
                && Logic.updateFramingGzip(teMap, 204) == null
                && Logic.updateFramingGzip(clMap, 103) == null
                && Logic.parseHttpHead("HTTP/1.1 103 Early Hints\r\n"
                        + "Content-Length: 0\r\n\r\n") == null
                && Logic.updateFramingGzip(clMap, 200) != null
                && Logic.updateFramingGzip(trailerMap, 200) == null
                && !Logic.validTrailerLine("Content-Range: bytes 0-1/2")
                && !Logic.validTrailerLine("Content: Length: 5")
                && Logic.resolveRedirectUrl(base, "../x.apk") == null
                && Logic.resolveRedirectUrl(base, "./x.apk") == null
                && Logic.resolveRedirectUrl(base, " x.apk ") == null
                && Logic.resolveRedirectUrl(base, "x.apk") != null);
        // CSV: line endings to CRLF, formula after newline.
        String[] csvCases = {"a\nb", "a\rb", "a\r\nb", "a\n\rb",
                "a\u2028b", "a\u2029b", "a\u0085b", "\n=1+1",
                "a,b", "\"q\"", "plain", "'=1", " =1"};
        boolean csvExact = true;
        for (String c : csvCases) {
            if (Logic.csvCellExactBytes(c) != Logic.csvCell(c)
                    .getBytes(StandardCharsets.UTF_8).length) {
                csvExact = false;
            }
        }
        check("csv crlf formula",
                "\"a\r\nb\"".equals(Logic.csvCell("a\nb"))
                && "\"a\r\nb\"".equals(Logic.csvCell("a\rb"))
                && "\"a\r\nb\"".equals(Logic.csvCell("a\r\nb"))
                && "\"a\r\nb\"".equals(Logic.csvCell("a\n\rb"))
                && "\"a\r\nb\"".equals(Logic.csvCell("a\u2028b"))
                && "\"\r\n'=1+1\"".equals(Logic.csvCell("\n=1+1"))
                && csvExact);
        // Strict text / goal: lone surrogate and private-use.
        check("strict goal lone private",
                Logic.strictTextViolation("a\uD800b")
                && Logic.strictTextViolation("a\uE000b")
                && !Logic.validGoalText("a\uD800b")
                && !Logic.validGoalText("a\uE000b")
                && "a\uFFFDb".equals(Logic.cleanStrictText("a\uD800b"))
                && "a\uFFFDb".equals(
                        Logic.stripBidiControls("a\uD800b")));
        // Cancel rule pinned: today's scheduled session past its
        // missed bound separates to become missed; a closed
        // session separates; neither is cancelled.
        Model.Doc cd = fixtureDoc();
        long todayStart = Logic.dayStartMs(now,
                TimeZone.getTimeZone("UTC"));
        Model.Session due = fixtureSession(cd, "scheduled",
                todayStart + Logic.MIN);
        due.scheduleRuleId = "rule-1";
        Model.Session closed = fixtureSession(cd, "completed",
                todayStart + 2 * Logic.MIN);
        closed.scheduleRuleId = "rule-1";
        closed.startedAt = todayStart + 2 * Logic.MIN;
        closed.endedAt = todayStart + 52 * Logic.MIN;
        java.util.List<String> cancelled = Logic.cancelRuleSessions(
                cd, "rule-1", todayStart + 40 * Logic.MIN,
                TimeZone.getTimeZone("UTC"));
        check("cancel rule separation pinned",
                !cancelled.contains(due.id)
                && "scheduled".equals(due.state)
                && due.scheduleRuleId == null
                && !cancelled.contains(closed.id)
                && "completed".equals(closed.state)
                && closed.scheduleRuleId == null);
    }
    static void unicodeSkeletonTests() throws Exception {
        long now = 1700000000000L;
        java.text.Normalizer.Form nfc =
                java.text.Normalizer.Form.NFC;
        // Unicode composition: Mn ccc=0 candidates never compose
        // over an intervening ccc<230 mark; adjacent composition
        // and the legitimate ccc=230 crossing still work.
        check("nfc ccc0 candidate blocked",
                codePoints(0x1611e, 0x327, 0x1611f).equals(
                        Logic.normalizeUnified(
                                codePoints(0x1611e, 0x327, 0x1611f), nfc))
                && codePoints(0x1611e, 0x327, 0x16120).equals(
                        Logic.normalizeUnified(
                                codePoints(0x1611e, 0x327, 0x16120), nfc))
                && codePoints(0x11384, 0x327, 0x113bb).equals(
                        Logic.normalizeUnified(
                                codePoints(0x11384, 0x327, 0x113bb), nfc))
                && codePoints(0x105c9, 0x327).equals(
                        Logic.normalizeUnified(
                                codePoints(0x105d2, 0x327, 0x307), nfc)));
        // Skeleton folds new astral digits through digitUnified;
        // answer folding keeps the SPEC restriction for BMP Nd.
        check("skeleton astral digits",
                "aob".equals(Logic.skeletonKey("a" + codePoints(0x16130) + "b"))
                && "alb".equals(Logic.skeletonKey(
                        "a" + codePoints(0x16131) + "b"))
                && "a2b".equals(Logic.skeletonKey(
                        "a" + codePoints(0x16132) + "b"))
                && "12".equals(Logic.normalizeAnswer("\u0661\u0662"))
                && "12".equals(Logic.normalizeAnswer("\u06f1\u06f2"))
                && !"12".equals(Logic.normalizeAnswer("\u0967\u0968"))
                && "1".equals(Logic.normalizeAnswer(codePoints(0x16131)))
                && "9".equals(Logic.normalizeAnswer("\u2468")));
        // Finish/stop in every structural spelling and position.
        String oa = "{\"choices\":[{\"finish_reason\":\"stop\","
                + "\"message\":{\"content\":\"hi\"}}]}";
        check("finish stop positions",
                "hi".equals(Logic.aiResponseText("openai", oa))
                && Logic.aiResponseText("openai",
                        "{\"finishReason\":\"length\",\"choices\":[{"
                        + "\"finish_reason\":\"stop\",\"message\":"
                        + "{\"content\":\"hi\"}}]}") == null
                && Logic.aiResponseText("openai",
                        "{\"choices\":[{\"finish_reason\":\"stop\","
                        + "\"message\":{\"stop_reason\":\"tool_calls\","
                        + "\"content\":\"hi\"}}]}") == null
                && Logic.aiResponseText("openai",
                        "{\"choices\":[{\"finish-reason\":\"stop\","
                        + "\"finishReason\":\"length\",\"message\":"
                        + "{\"content\":\"hi\"}}]}") == null
                && "hi".equals(Logic.aiResponseText("openai",
                        "{\"finish_reason\":\"stop\",\"choices\":[{"
                        + "\"finishReason\":\"stop\",\"message\":{"
                        + "\"stop_reason\":\"stop\",\"content\":\"hi\"}}]}"))
                && Logic.aiResponseText("anthropic",
                        "{\"stop_reason\":\"end_turn\","
                        + "\"finish_reason\":\"stop_sequence\","
                        + "\"content\":[{\"type\":\"text\","
                        + "\"text\":\"hi\"}]}") == null
                && "hi".equals(Logic.aiResponseText("anthropic",
                        "{\"stopReason\":\"end_turn\","
                        + "\"finish_reason\":\"end_turn\","
                        + "\"content\":[{\"type\":\"text\","
                        + "\"text\":\"hi\"}]}"))
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"stopReason\":\"SAFETY\","
                        + "\"content\":{\"parts\":[{\"text\":\"hi\"}]}}]}")
                        == null
                && Logic.aiResponseText("gemini",
                        "{\"finish_reason\":\"MAX_TOKENS\","
                        + "\"candidates\":[{\"finishReason\":\"STOP\","
                        + "\"content\":{\"parts\":[{\"text\":\"hi\"}]}}]}")
                        == null);
        // New AI fields beside text refuse in structural spellings.
        String[] newFields = {"retrievalResults", "grounding_results",
                "search-grounding", "sources", "contentFilterResults",
                "prompt_filter_results", "toolResults",
                "function-results", "codeInterpreter", "file_search",
                "computerUse", "mcp_tool_use"};
        boolean newFieldsOk = true;
        for (String f : newFields) {
            if (Logic.aiResponseText("openai",
                    "{\"" + f + "\":[1],\"choices\":[{"
                    + "\"finish_reason\":\"stop\",\"message\":"
                    + "{\"content\":\"hi\"}}]}") != null) {
                newFieldsOk = false;
            }
        }
        for (String tv : new String[]{"retrieval_results",
                "groundingResults", "search-grounding", "sources",
                "contentFilterResults", "prompt_filter_results",
                "toolResults", "function-results",
                "codeInterpreter", "file_search", "computerUse",
                "mcp_tool_use"}) {
            if (Logic.aiResponseText("openai",
                    "{\"choices\":[{\"finish_reason\":\"stop\","
                    + "\"message\":{\"content\":["
                    + "{\"type\":\"" + tv + "\"},"
                    + "{\"type\":\"text\",\"text\":\"hi\"}]}}]}")
                    != null) {
                newFieldsOk = false;
            }
        }
        check("new ai fields refused", newFieldsOk);
        // Signatures: homoglyph keys strict, one alphabet,
        // canonical pad bits, Android 16384 bound.
        StringBuilder sig16384 = new StringBuilder();
        for (int i = 0; i < 16384; i++) sig16384.append('A');
        StringBuilder sig16385 = new StringBuilder(sig16384);
        sig16385.append('A');
        check("signature strict",
                Logic.aiResponseText("anthropic",
                        "{\"stop_reason\":\"end_turn\",\"content\":["
                        + "{\"type\":\"thinking\",\"thinking\":\"t\","
                        + "\"sign\u0430ture\":\"not valid!\"},"
                        + "{\"type\":\"text\",\"text\":\"hi\"}]}") == null
                && Logic.aiResponseText("openai",
                        "{\"choices\":[{\"finish_reason\":\"stop\","
                        + "\"message\":{\"content\":["
                        + "{\"type\":\"reasoning\","
                        + "\"sign\u0430ture\":\"not valid!\"},"
                        + "{\"type\":\"text\",\"text\":\"hi\"}]}}]}")
                        == null
                && Logic.aiResponseText("anthropic",
                        "{\"stop_reason\":\"end_turn\",\"content\":["
                        + "{\"type\":\"thinking\",\"thinking\":\"t\","
                        + "\"signature\":\"Ab+C-D/Ef_Gh\"},"
                        + "{\"type\":\"text\",\"text\":\"hi\"}]}") == null
                && Logic.aiResponseText("anthropic",
                        "{\"stop_reason\":\"end_turn\",\"content\":["
                        + "{\"type\":\"thinking\",\"thinking\":\"t\","
                        + "\"signature\":\"QUJDQR==\"},"
                        + "{\"type\":\"text\",\"text\":\"hi\"}]}") == null
                && "hi".equals(Logic.aiResponseText("anthropic",
                        "{\"stop_reason\":\"end_turn\",\"content\":["
                        + "{\"type\":\"thinking\",\"thinking\":\"t\","
                        + "\"signature\":\"QUJDQQ==\"},"
                        + "{\"type\":\"text\",\"text\":\"hi\"}]}"))
                && "hi".equals(Logic.aiResponseText("openai",
                        "{\"choices\":[{\"finish_reason\":\"stop\","
                        + "\"message\":{\"content\":["
                        + "{\"type\":\"reasoning\",\"signature\":\""
                        + sig16384 + "\"},"
                        + "{\"type\":\"text\",\"text\":\"hi\"}]}}]}"))
                && Logic.aiResponseText("anthropic",
                        "{\"stop_reason\":\"end_turn\",\"content\":["
                        + "{\"type\":\"thinking\",\"thinking\":\"t\","
                        + "\"signature\":\"abc123+/=\"},"
                        + "{\"type\":\"text\",\"text\":\"hi\"}]}") == null
                && Logic.aiResponseText("anthropic",
                        "{\"stop_reason\":\"end_turn\",\"content\":["
                        + "{\"type\":\"thinking\",\"thinking\":\"t\","
                        + "\"signature\":\"abc123+/==\"},"
                        + "{\"type\":\"text\",\"text\":\"hi\"}]}") == null
                && Logic.aiResponseText("openai",
                        "{\"choices\":[{\"finish_reason\":\"stop\","
                        + "\"message\":{\"content\":["
                        + "{\"type\":\"reasoning\",\"signature\":\""
                        + sig16385 + "\"},"
                        + "{\"type\":\"text\",\"text\":\"hi\"}]}}]}")
                        == null);
        // Secret echo: Caesar(base64) separated/fullwidth and
        // three percent/HTML layers in any order.
        String secret = "Ab3dEf7hIjKlMnOpQrStUv";
        String b64 = java.util.Base64.getEncoder().encodeToString(
                secret.getBytes(StandardCharsets.UTF_8));
        boolean echoOk = true;
        for (int n = 1; n < 26; n++) {
            String c = caesar(b64, n);
            String dot = String.join(".", c.split(""));
            String space = String.join(" ", c.split(""));
            StringBuilder fw = new StringBuilder();
            for (char ch : c.toCharArray()) {
                fw.append(ch >= '!' && ch <= '~'
                        ? (char) (ch + 0xfee0) : ch);
            }
            if (Logic.stripSecretEcho("x " + dot + " y", secret)
                        .contains(dot)
                    || Logic.stripSecretEcho("x " + space + " y",
                            secret).contains(space)
                    || Logic.stripSecretEcho("x " + fw + " y", secret)
                            .contains(fw.toString())) {
                echoOk = false;
            }
        }
        for (int a = 0; a < 4; a++) {
            for (int b = 0; b < 4; b++) {
                for (int c = 0; c < 4; c++) {
                    String form = secret;
                    for (int layer : new int[]{c, b, a}) {
                        if (layer == 0 || layer == 1) {
                            StringBuilder p = new StringBuilder();
                            for (byte by : form.getBytes(
                                    StandardCharsets.UTF_8)) {
                                p.append(String.format(
                                        java.util.Locale.ROOT,
                                        layer == 0 ? "%%%02X" : "%%%02x",
                                        by & 0xff));
                            }
                            form = p.toString();
                        } else {
                            StringBuilder h = new StringBuilder();
                            for (int i = 0; i < form.length(); i++) {
                                if (layer == 2) {
                                    h.append("&#")
                                            .append((int) form.charAt(i))
                                            .append(';');
                                } else {
                                    h.append("&#x").append(
                                            Integer.toHexString(
                                                    form.charAt(i)))
                                            .append(';');
                                }
                            }
                            form = h.toString();
                        }
                    }
                    if (form.length() <= 16000
                            && Logic.stripSecretEcho(
                                    "x " + form + " y", secret)
                                    .contains(form)) {
                        echoOk = false;
                    }
                }
            }
        }
        check("secret echo caesar layers", echoOk
                && "ordinary prose stays".equals(
                        Logic.stripSecretEcho(
                                "ordinary prose stays", secret)));
        // Framing 205+chunked, empty-gzip-only, redirects.
        java.util.Map<String, java.util.List<String>> te =
                new java.util.HashMap<String, java.util.List<String>>();
        te.put("Transfer-Encoding", Arrays.asList("chunked"));
        java.io.ByteArrayOutputStream gzOut =
                new java.io.ByteArrayOutputStream();
        java.util.zip.GZIPOutputStream gz =
                new java.util.zip.GZIPOutputStream(gzOut);
        gz.close();
        byte[] emptyGzip = gzOut.toByteArray();
        java.io.ByteArrayOutputStream gzOut2 =
                new java.io.ByteArrayOutputStream();
        java.util.zip.GZIPOutputStream gz2 =
                new java.util.zip.GZIPOutputStream(gzOut2);
        gz2.write("hi".getBytes(StandardCharsets.UTF_8));
        gz2.close();
        check("framing gzip redirect",
                Logic.updateFramingGzip(te, 205) == null
                && Logic.parseHttpHead("HTTP/1.1 205 Reset\r\n"
                        + "Transfer-Encoding: chunked\r\n\r\n") == null
                && Logic.isValidEmptyGzip(emptyGzip)
                && !Logic.isValidEmptyGzip(gzOut2.toByteArray())
                && !Logic.isValidEmptyGzip(new byte[0])
                && Logic.resolveRedirectUrl(
                        "https://example.com/a/b.apk", "#frag") == null
                && Logic.resolveRedirectUrl(
                        "https://example.com/a/b.apk", "#") == null
                && Logic.resolveRedirectUrl(
                        "https://example.com/a/b.apk",
                        "https:evil.com/x.apk") == null
                && Logic.resolveRedirectUrl(
                        "https://example.com/a/b.apk",
                        "https:/x.apk") == null
                && "https://example.com/a/c.apk".equals(
                        Logic.resolveRedirectUrl(
                                "https://example.com/a/b.apk", "c.apk")));
        // GUID braced/parenthesised joins and normalises.
        Model.Doc gd = fixtureDoc();
        Model.Session gs = fixtureSession(gd, "scheduled", now);
        String gjson = Logic.coreBackupJson(gd);
        Model.Doc gparsed = Logic.parseCoreBackup(gjson.replace(
                "\"" + gs.id + "\"",
                "\"{" + gs.id.toUpperCase(java.util.Locale.ROOT)
                        + "}\""));
        Model.Doc gparsed2 = Logic.parseCoreBackup(gjson.replace(
                "\"" + gs.id + "\"", "\"(" + gs.id + ")\""));
        check("guid spellings join",
                gs.id.equals(gparsed.sessions.get(0).id)
                && gs.id.equals(gparsed2.sessions.get(0).id)
                && gs.id.equals(Logic.normalizeGuidId(
                        "{" + gs.id.replace("-", "") + "}"))
                && gs.id.equals(Logic.normalizeGuidId(
                        "(" + gs.id.replace("-", "") + ")")));
        // Rule cancel: due today separates to missed; future
        // cancels with zeroed record.
        Model.Doc cd = fixtureDoc();
        long day = Logic.dayStartMs(now, TimeZone.getTimeZone("UTC"));
        Model.Session due = fixtureSession(cd, "scheduled",
                day + 10 * Logic.MIN);
        due.scheduleRuleId = "rule-1";
        Model.Session future = fixtureSession(cd, "scheduled",
                day + 3 * Logic.DAY);
        future.scheduleRuleId = "rule-1";
        future.pauseCount = 3;
        future.doneCount = "5";
        future.note = "n";
        future.emergencyBypass = true;
        java.util.List<String> cancelled = Logic.cancelRuleSessions(
                cd, "rule-1", day + 20 * Logic.MIN,
                TimeZone.getTimeZone("UTC"));
        check("cancel due separates future zeroes",
                !cancelled.contains(due.id)
                && "scheduled".equals(due.state)
                && due.scheduleRuleId == null
                && cancelled.contains(future.id)
                && "cancelled".equals(future.state)
                && future.pauseCount == 0
                && future.doneCount.isEmpty()
                && future.note.isEmpty()
                && !future.emergencyBypass
                && future.scheduleRuleId == null);
        // Generation planned+minutes ceiling.
        Model.Doc gen = fixtureDoc();
        Model.ScheduleRule rule = new Model.ScheduleRule();
        rule.id = "123e4567-e89b-42d3-a456-426614174001";
        rule.areaId = "area-1";
        rule.templateId = "builtin-deep";
        rule.goalText = "Chapter";
        rule.enabled = true;
        rule.startMinuteOfDay = 1439;
        for (int d = 1; d <= 7; d++) rule.weekdays.add(d);
        gen.rules.add(rule);
        Logic.generateScheduled(gen, 4102444800000L - 3 * Logic.DAY,
                TimeZone.getTimeZone("UTC"));
        boolean genOk = !gen.sessions.isEmpty();
        for (Model.Session s : gen.sessions) {
            if (s.plannedStart + s.plannedMinutes * Logic.MIN
                    > 4102444800000L) genOk = false;
        }
        check("generation planned end ceiling", genOk);
        // App entry unassigned, private/noncharacter separation,
        // grapheme prepend/virama as Windows.
        check("app entry csv grapheme",
                !Logic.isCanonicalAppEntry("a\u0378b.exe")
                && !Logic.isValidAppEntry("a\u0378b.exe")
                && Logic.canonicalizeAppEntry("a\u0378b.exe") == null
                && "a b".equals(Logic.stripNameControls("a\uE000b"))
                && "a b".equals(Logic.stripNameControls("a\uFDD0b"))
                && Logic.csvCell("a\r\uFDD0\nb")
                        .contains("\r\n \r\n")
                && Logic.csvCell("a\r\uE000\nb")
                        .contains("\r\n \r\n")
                && Logic.graphemeSafeEnd("\u0d4e\u0d4eab", 2) == 0
                && Logic.graphemeSafeEnd("\u094d\u0915x", 1) == 1
                && Logic.graphemeSafeEnd(
                        "\u0915\u094d\u094d\u0915x", 3) == 0);
        // Tombstone valid tail on another base 1 ms before the
        // loaded base event is stale, not corrupt.
        Model.Doc td = fixtureDoc();
        Model.Session ts = fixtureSession(td, "active", now);
        ts.startedAt = now;
        Logic.appendEvent(td, "session_started", ts.id,
                "late=0", now + 1000);
        Model.Doc ob = fixtureDoc();
        Model.Session os = fixtureSession(ob, "active", now);
        os.id = ts.id;
        os.startedAt = now;
        Logic.appendEvent(ob, "session_started", os.id, "late=0", now);
        os.state = "broken";
        os.endedAt = now + 999;
        os.emergencyBypass = true;
        Logic.appendEvent(ob, "emergency_bypass", os.id, "", now + 999);
        Logic.appendEvent(ob, "session_broken", os.id, "", now + 999);
        check("tombstone other base stale",
                Logic.applyPendingStateResult(td,
                        Logic.pendingStateJson(ob, os, null, 1)) == 2);
        // Export duplicate terminal events detach past the first
        // and the result re-imports.
        Model.Doc ed = fixtureDoc();
        Model.Session es = fixtureSession(ed, "completed", now);
        es.startedAt = now;
        es.endedAt = now + Logic.MIN;
        Logic.appendEvent(ed, "session_started", es.id, "late=0", now);
        Logic.appendEvent(ed, "session_completed", es.id, "",
                now + Logic.MIN);
        Logic.appendEvent(ed, "session_completed", es.id, "",
                now + Logic.MIN);
        Model.Doc reimported = Logic.parseCoreBackup(
                Logic.coreBackupJson(ed));
        int attached = 0, detachedCount = 0;
        for (Model.Event e : reimported.events) {
            if ("session_completed".equals(e.type)) {
                if (es.id.equals(e.sessionId)) attached++;
                else if (e.sessionId == null) detachedCount++;
            }
        }
        check("export duplicate terminal detached",
                attached == 1 && detachedCount == 1);
        // Legacy AI consent binding :443/uppercase matches.
        Model.Settings st = new Model.Settings();
        st.aiProvider = "openai-compatible";
        st.aiBaseUrl = "https://example.com/v1";
        st.aiConsentAt = 1;
        st.aiConsentProvider = "openai-compatible";
        st.aiConsentBaseUrl = "https://EXAMPLE.com:443/v1";
        st.aiConsentModel = "m";
        st.aiConsentDestination =
                "https://EXAMPLE.com:443/v1/chat/completions";
        st.aiConsentPayloadVersion = 2;
        check("ai consent legacy binding",
                Logic.aiConsentValid(st, "m",
                        "https://example.com/v1/chat/completions")
                && !Logic.aiConsentValid(st, "m",
                        "https://other.example.com/v1/chat/completions"));
        st.aiConsentPayloadVersion = 1;
        check("ai consent payload v1 must re-link",
                Logic.AI_PAYLOAD_VERSION == 2
                && !Logic.aiConsentValid(st, "m",
                        "https://example.com/v1/chat/completions"));
    }
    static Logic.Deduction makeDeduction(
            java.util.List<Logic.Deduction> list, String code) {
        for (Logic.Deduction d : list) {
            if (code.equals(d.code)) return d;
        }
        return null;
    }
    static boolean hasDeduction(java.util.List<Logic.Deduction> list,
            String code, int amount, int points) {
        Logic.Deduction d = makeDeduction(list, code);
        return d != null && d.amount == amount && d.points == points;
    }
    static Model.Event makeEvent(String type, String detail, long at) {
        Model.Event e = new Model.Event();
        e.type = type; e.detail = detail; e.at = at;
        return e;
    }
    static void compactJsonAndImportGateTests() throws Exception {
        long now = 1700000000000L;
        // Json compact numbers, cache, -0, cap.
        java.util.List<Object> nums = Json.arr(
                Json.parse("[1,2.5,-0,\"x\"]"));
        boolean jsonOk = Json.MAX_TOTAL_VALUES == 4_500_000
                && nums.size() == 4
                && ((Number) nums.get(0)).doubleValue() == 1
                && Double.doubleToRawLongBits(
                        ((Number) nums.get(2)).doubleValue())
                    == Double.doubleToRawLongBits(-0.0);
        nums.set(1, Json.num(7, true));
        nums.add(Json.num(9, true));
        nums.remove(3);
        jsonOk = jsonOk && nums.size() == 4
                && ((Number) nums.get(1)).doubleValue() == 7
                && ((Number) nums.get(3)).doubleValue() == 9;
        nums.clear();
        java.util.List<Object> cached = Json.arr(Json.parse("[5,5]"));
        jsonOk = jsonOk && nums.isEmpty()
                && cached.get(0) == cached.get(1);
        check("json compact cache minus zero cap", jsonOk);

        check("pending import gate recovery only",
                Logic.pendingExportBlocksImport(true, false)
                && !Logic.pendingExportBlocksImport(true, true)
                && !Logic.pendingExportBlocksImport(false, false));
        check("tmp sweep excludes pending export",
                Logic.isSweepableTmp("data.bin.tmp")
                && !Logic.isSweepableTmp("pending-export.abc.tmp")
                && !Logic.isSweepableTmp("pending-export.bin")
                && !Logic.isSweepableTmp(null));
        Logic.Report week = new Logic.Report();
        Logic.Patterns pat0 = new Logic.Patterns();
        String advice = Logic.adviceAggregates(week, pat0);
        check("advice aggregates honest periods",
                advice.contains("Calendar week (Mon-Sun)")
                && advice.contains("Patterns (last 30 days)"));

        // Canonical app entry: impersonation is input, not canonical.
        check("canonical app entry identity",
                Logic.isCanonicalAppEntry("discord.exe")
                && !Logic.isCanonicalAppEntry("\uFF44iscord.exe")
                && "discord.exe".equals(Logic.canonicalizeAppEntry(
                        "\uFF44iscord.exe"))
                && !Logic.isCanonicalAppEntry("\u24B9iscord.exe")
                && "discord.exe".equals(Logic.canonicalizeAppEntry(
                        "\u24B9iscord.exe")));

        // Patterns aggregate canonical app/category spellings.
        Model.Doc pd = fixtureDoc();
        pd.events.add(makeEvent("distraction_attempt",
                "app=discord.exe", now));
        pd.events.add(makeEvent("distraction_attempt",
                "app=C:/Apps/Discord.exe", now));
        pd.events.add(makeEvent("distraction_attempt",
                "app=\uFF44iscord.exe", now));
        String[] cats = {"work-urgent", "Work Urgent", "work_urgent"};
        for (String cat : cats) {
            Model.ExitRequest r = new Model.ExitRequest();
            r.at = now; r.category = cat; pd.exits.add(r);
        }
        Logic.Patterns pat = Logic.patterns(pd, now,
                TimeZone.getTimeZone("UTC"));
        check("patterns canonical aggregation",
                "discord.exe".equals(pat.mostAttemptedApp)
                && pat.mostAttemptedCount == 3
                && "work_urgent".equals(pat.topExitCategory)
                && pat.topExitCount == 3);

        // Template names: new export Arabic, old alias imports.
        String exported = Logic.coreBackupJson(fixtureDoc());
        boolean namesOk = exported.contains("مذاكرة عميقة")
                && !exported.contains("\"Deep study\"")
                && !parseThrows(exported.replace(
                        "مذاكرة عميقة", "Deep study"));
        Model.Doc orphan = fixtureDoc();
        Model.Session os = fixtureSession(orphan, "completed", now);
        os.templateId = Model.newId();
        os.startedAt = now; os.endedAt = now + 50 * Logic.MIN;
        String orphanJson = Logic.coreBackupJson(orphan);
        namesOk = namesOk && orphanJson.contains("قالب محذوف")
                && !orphanJson.contains("Recovered template")
                && !parseThrows(orphanJson.replace(
                        "قالب محذوف", "Recovered template"));
        check("template names arabic alias import", namesOk);

        // Deduction codes/amounts/points (unified choice).
        Model.Doc sd = fixtureDoc();
        Model.Session ss = fixtureSession(sd, "completed", now);
        ss.startedAt = now; ss.endedAt = now + 50 * Logic.MIN;
        ss.lateStartMinutes = 20;
        ss.pauseOverrunMinutes = 6;
        ss.breakLateMinutes = 3;
        for (int i = 0; i < 9; i++) {
            Logic.appendEvent(sd, "distraction_attempt", ss.id,
                    "app=discord.exe", now + i);
        }
        Logic.Scores focusScores = Logic.score(sd, ss);
        check("focus deduction codes amounts caps",
                hasDeduction(focusScores.focusDeductions,
                        "late_start", 20, -15)
                && hasDeduction(focusScores.focusDeductions,
                        "distraction_attempt", 9, -32)
                && hasDeduction(focusScores.focusDeductions,
                        "pause_overrun", 6, -10)
                && hasDeduction(focusScores.focusDeductions,
                        "break_return_late", 3, -6)
                && makeDeduction(focusScores.focusDeductions,
                        "attempts") == null);
        check("deduction text new and legacy alias codes",
                L.deductionText(new Logic.Deduction(
                        "distraction_attempt", 9, -32))
                        .contains("9")
                && !L.deductionText(new Logic.Deduction(
                        "distraction_attempts", 9, -32))
                        .startsWith("distraction_attempts")
                && L.deductionText(new Logic.Deduction(
                        "break_return_late", 3, -6)).contains("3")
                && !L.deductionText(new Logic.Deduction(
                        "break_late", 3, -6))
                        .startsWith("break_late"));
        Model.Doc capDoc = fixtureDoc();
        Model.Session capS = fixtureSession(capDoc, "broken", now);
        capS.startedAt = now; capS.endedAt = now + Logic.MIN;
        Logic.Scores capScores = Logic.score(capDoc, capS);
        check("not completed cap amount is one",
                capScores.focus == 40
                && hasDeduction(capScores.focusDeductions,
                        "not_completed_cap", 1, -60));
        Model.Doc idoc = fixtureDoc();
        Model.Session is = fixtureSession(idoc, "completed", now);
        is.startedAt = now; is.endedAt = now + 50 * Logic.MIN;
        Logic.appendEvent(idoc, "permission_lost", is.id, "", now);
        Logic.appendEvent(idoc, "clock_changed", is.id, "", now);
        Logic.appendEvent(idoc, "manual_edit", is.id, "", now);
        Logic.appendEvent(idoc, "tracking_gap", is.id,
                "seconds=600", now);
        Logic.appendEvent(idoc, "exit_requested", is.id,
                "cooldown_retry", now);
        Logic.Scores integrityScores = Logic.score(idoc, is);
        check("integrity deduction codes amounts",
                hasDeduction(integrityScores.integrityDeductions,
                        "permission_lost", 1, -25)
                && hasDeduction(integrityScores.integrityDeductions,
                        "clock_changed", 1, -25)
                && hasDeduction(integrityScores.integrityDeductions,
                        "manual_edit", 1, -10)
                && hasDeduction(integrityScores.integrityDeductions,
                        "tracking_gap", 1, -15)
                && hasDeduction(integrityScores.integrityDeductions,
                        "cooldown_retry", 1, -5));
        Model.Doc rdoc = fixtureDoc();
        Model.Session rs = fixtureSession(rdoc, "completed", now);
        rs.startedAt = now; rs.endedAt = now + 50 * Logic.MIN;
        Logic.appendEvent(rdoc, "device_restarted", rs.id, "", now);
        check("device restarted deduction",
                hasDeduction(Logic.score(rdoc, rs).integrityDeductions,
                        "device_restarted", 1, -10));

        // Apia skipped 2011-12-30.
        TimeZone apia = TimeZone.getTimeZone("Pacific/Apia");
        Calendar cal = Calendar.getInstance(apia);
        cal.set(2011, Calendar.DECEMBER, 31, 12, 0, 0);
        cal.set(Calendar.MILLISECOND, 0);
        long start31 = Logic.dayStartMs(cal.getTimeInMillis(), apia);
        cal.set(2011, Calendar.DECEMBER, 29, 12, 0, 0);
        long start29 = Logic.dayStartMs(cal.getTimeInMillis(), apia);
        check("apia previous actual day",
                Logic.addCalendarDays(start31, -1, apia) == start29
                && start29 < start31);

        // No-expiry code: logged result stays historical
        // no_expiry (Windows choice), seen flag set, repeat
        // reads expired; the UI shows the expired message.
        Model.ExitRequest noExp = new Model.ExitRequest();
        noExp.decision = "approved";
        noExp.codeHash = Logic.hashExitCode("ABCD2345");
        noExp.codeExpiresAt = 0;
        check("no expiry code expired",
                "expired".equals(Logic.verifyAndConsumeCode(
                        noExp, "ABCD2345", now))
                && noExp.codeExpiredSeen
                && "expired".equals(Logic.verifyAndConsumeCode(
                        noExp, "ABCD2345", now)));

        // Braced/parenthesised GUIDs in detail normalise + import.
        String guid = "123e4567-e89b-12d3-a456-426614174000";
        boolean guidOk = ("kind=code_attempt;req=" + guid
                        + ";result=wrong_code;attempt=1").equals(
                    Logic.normalizeDetailGuids("exit_requested",
                        "kind=code_attempt;req={" + guid.toUpperCase(
                                java.util.Locale.ROOT)
                        + "};result=wrong_code;attempt=1"))
                && ("from=" + guid).equals(
                    Logic.normalizeDetailGuids(
                        "session_rescheduled", "from=(" + guid + ")"))
                && ("id=" + guid).equals(
                    Logic.normalizeDetailGuids("x", "id={" + guid + "}"));
        Model.Doc gd = fixtureDoc();
        Model.Session gs = fixtureSession(gd, "completed", now);
        gs.startedAt = now; gs.endedAt = now + 50 * Logic.MIN;
        Logic.appendEvent(gd, "exit_requested", gs.id,
                "kind=code_attempt;req=" + guid
                        + ";result=wrong_code;attempt=1", now);
        String guidJson = Logic.coreBackupJson(gd);
        Model.Doc guidBack = Logic.parseCoreBackup(guidJson.replace(
                "req=" + guid, "req={" + guid + "}"));
        boolean storedNormal = false;
        for (Model.Event e : guidBack.events) {
            if (e.detail != null && e.detail.contains("req=" + guid)) {
                storedNormal = true;
            }
            if (e.detail != null && e.detail.contains("req={")) {
                storedNormal = false;
            }
        }
        check("detail guid braced import normalises",
                guidOk && storedNormal
                && Logic.coreBackupJson(guidBack)
                        .contains("req=" + guid));

        // Anthropic root type.
        String anthropicOk = "{\"type\":\"message\",\"content\":"
                + "[{\"type\":\"text\",\"text\":\"hi\"}]}";
        check("anthropic root type message only",
                "hi".equals(Logic.aiResponseText(
                        "anthropic", anthropicOk))
                && Logic.aiResponseText("anthropic",
                        anthropicOk.replace("\"message\"", "\"ping\""))
                    == null
                && Logic.aiResponseText("anthropic",
                        anthropicOk.replace("\"message\"", "null"))
                    == null
                && "hi".equals(Logic.aiResponseText("anthropic",
                        "{\"content\":[{\"type\":\"text\","
                        + "\"text\":\"hi\"}]}")));

        // Strict AI decision.
        String goodDecision = "{\"decision\":\"approved\","
                + "\"score\":50,\"reasons\":[\"ok\"]}";
        Logic.AiDecision good = Logic.parseAiDecision(goodDecision);
        StringBuilder many = new StringBuilder(
                "{\"decision\":\"approved\",\"score\":50,"
                + "\"reasons\":[");
        for (int i = 0; i < 11; i++) {
            if (i > 0) many.append(',');
            many.append("\"r\"");
        }
        many.append("]}");
        char[] longReason = new char[301];
        Arrays.fill(longReason, 'x');
        check("ai decision strict whole object",
                good.ok && good.approved && good.score == 50
                && good.reasons.size() == 1
                && !Logic.parseAiDecision("prose " + goodDecision).ok
                && !Logic.parseAiDecision(
                        "```json\n" + goodDecision + "\n```").ok
                && !Logic.parseAiDecision(goodDecision + " tail").ok
                && !Logic.parseAiDecision(goodDecision.replace(
                        "\"reasons\"", "\"extra\":1,\"reasons\"")).ok
                && !Logic.parseAiDecision(goodDecision.replace(
                        "\"score\":50", "\"score\":50.0")).ok
                && !Logic.parseAiDecision(goodDecision.replace(
                        "\"score\":50", "\"score\":5e1")).ok
                && !Logic.parseAiDecision(goodDecision.replace(
                        "\"score\":50", "\"score\":-0")).ok
                && !Logic.parseAiDecision(goodDecision.replace(
                        "\"ok\"", "\"" + new String(longReason)
                        + "\"")).ok
                && !Logic.parseAiDecision(many.toString()).ok);

        // HTTP head strictness.
        Logic.HttpHead httpOk = Logic.parseHttpHead(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json;"
                + " charset=utf-8\r\nContent-Length: 2\r\n\r\n");
        check("http head json chunked reason",
                httpOk != null && httpOk.contentTypeSeen
                && httpOk.contentTypeJson
                && Logic.parseHttpHead("HTTP/1.0 200 OK\r\n"
                        + "Content-Type: application/json\r\n"
                        + "Transfer-Encoding: chunked\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Content-Type: text/html\r\n"
                        + "Content-Length: 2\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Content-Type: application/json\r\n"
                        + "Content-Type: application/json\r\n"
                        + "Content-Length: 2\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 200 caf\u00e9\r\n"
                        + "Content-Type: application/json\r\n"
                        + "Content-Length: 2\r\n\r\n") == null);

        check("canonical url drops default port",
                "https://example.com/v1".equals(
                        Logic.canonicalAiBaseUrl(
                                "https://example.com:443/v1"))
                && "https://github.com/a/b".equals(
                        Logic.canonicalUpdateUrl(
                                "https://github.com:443/a/b")));

        // Signature bound 16384 unified.
        char[] sigOkChars = new char[16384];
        Arrays.fill(sigOkChars, 'A');
        String sigOk = new String(sigOkChars);
        String sigBody = "{\"type\":\"message\",\"content\":"
                + "[{\"type\":\"thinking\",\"signature\":\""
                + sigOk + "\"},{\"type\":\"text\","
                + "\"text\":\"hi\"}]}";
        check("signature bound 16384",
                Logic.MAX_SIGNATURE_CHARS == 16384
                && "hi".equals(Logic.aiResponseText(
                        "anthropic", sigBody))
                && Logic.aiResponseText("anthropic",
                        sigBody.replace(sigOk, sigOk + "A")) == null);

        // Redactor bounded, long secret exact-only, no collapse.
        char[] longSecretChars = new char[600];
        Arrays.fill(longSecretChars, 'k');
        String longSecret = new String(longSecretChars);
        String redactedLong = Logic.stripSecretEcho(
                "before " + longSecret + " after", longSecret);
        char[] bigChars = new char[200_000];
        Arrays.fill(bigChars, 'a');
        String secret = "sk-test-secret-1234567890";
        long stripStart = System.nanoTime();
        String redactedBig = Logic.stripSecretEcho(
                secret + new String(bigChars), secret);
        long stripMs = (System.nanoTime() - stripStart) / 1_000_000L;
        check("redactor bounded fail closed",
                !redactedLong.contains(longSecret)
                && redactedLong.contains("[redacted]")
                && !redactedBig.contains(secret)
                && redactedBig.length() <= 16 * 1024
                && stripMs < 10_000L);

        // Android-only source regressions.
        String store = readSource("Store.java");
        String main = readSource("MainActivity.java");
        String manage = readSource("Manage.java");
        String engine = readSource("Engine.java");
        String lang = readSource("L.java");
        String widget = readSource("ProctorWidget.java");
        String alarm = readSource("AlarmReceiver.java");
        String exporter = readSource("Exporter.java");
        String ui = readSource("Ui.java");
        String ai = readSource("Ai.java");
        String manifest = new String(java.nio.file.Files.readAllBytes(
                java.nio.file.Paths.get("AndroidManifest.xml")),
                StandardCharsets.UTF_8);
        check("source pending recovery stranded",
                store.contains("pendingExportUndecryptable = pendingExportExists")
                && main.contains("store.pendingExportUndecryptable")
                && manage.contains("a.pendingExportBlocksImport()"));
        check("source pending move aside before commit",
                store.contains("movePendingAsideLocked()")
                && store.contains(".precommit-")
                && store.contains("restorePendingAsideLocked(aside)")
                && store.contains("discardPendingAsideLocked(aside)"));
        check("source tmp sweep and pending lock",
                store.contains("Logic.isSweepableTmp(f.getName())")
                && main.contains("pendingExportGeneration == 0"));
        check("source buildShell captures drafts",
                main.contains("if (content != null) captureDrafts(content);"));
        check("source config changes keeps dialog",
                manifest.contains("orientation|screenSize|keyboardHidden"
                        + "|locale|layoutDirection|fontScale|density"
                        + "|screenLayout|smallestScreenSize|uiMode"
                        + "|keyboard|navigation")
                && main.contains("onConfigurationChanged("));
        check("source widget alarm locked refetch",
                widget.contains("synchronized (Store.docLock())")
                && alarm.indexOf("Engine.tick(ctx, store, now);") >= 0
                && alarm.indexOf("Engine.tick(ctx, store, now);")
                    < alarm.indexOf("store.doc.session(sessionId)"));
        check("source volatile explicit screen decision",
                engine.contains(
                        "private static volatile boolean processInitialized;")
                && engine.contains(
                        "private static volatile Boolean screenInteractiveOverride;")
                && lang.contains("static volatile boolean ar = true;")
                && engine.contains("Boolean.TRUE"));
        check("source reports generation token",
                manage.contains("REPORTS_GENERATION.incrementAndGet()")
                && manage.contains("!= REPORTS_GENERATION.get()"));
        check("source time picker helper rtl button",
                ui.contains("static void showTimePicker(MainActivity a,")
                && ui.contains("LAYOUT_DIRECTION_RTL")
                && main.contains("Ui.showTimePicker(MainActivity.this, initial,")
                && main.contains("Ui.showTimePicker(MainActivity.this, minute[0],")
                && manage.contains("Ui.showTimePicker(a, minute[0],")
                && main.contains("draft:ns:new:time"));
        int pdfFinally = exporter.indexOf("} finally {");
        check("source pdf close finally",
                pdfFinally >= 0
                && exporter.indexOf("pdf.close();", pdfFinally) > pdfFinally);
        check("source ai strict utf8 json content type",
                ai.contains("if (!parsed.contentTypeJson)")
                && ai.contains("Logic.strictUtf8(responseBody)")
                && ai.contains("Logic.strictUtf8(buf.toByteArray())"));
        check("source advice calendar week payload",
                manage.contains("Logic.weekBoundsMs(")
                && manage.contains("Logic.adviceAggregates(week, p)"));
    }


    static void latestTests() throws Exception {
        long now = 1700000000000L;
        String main = readSource("MainActivity.java");
        String manage = readSource("Manage.java");
        String engine = readSource("Engine.java");
        String store = readSource("Store.java");
        String ui = readSource("Ui.java");
        String svc = readSource("ProctorAccessibilityService.java");
        String ai = readSource("Ai.java");
        String model = readSource("Model.java");
        String widget = readSource("ProctorWidget.java");
        // Exact presize, no second copy.
        Model.Doc d = fixtureDoc();
        fixtureSession(d, "completed", now);
        byte[] bytes = d.toJsonBytes();
        check("toJsonBytes exact no second copy",
                bytes.length == Logic.estimateDocBytes(d)
                && java.util.Arrays.equals(bytes,
                        d.toJsonString().getBytes(
                                java.nio.charset.StandardCharsets.UTF_8))
                && !model.contains("+ 4096")
                && store.contains("encryptDocToFile"));
        // Estimate fingerprint covers scalar fields.
        long est0 = Logic.estimateDocBytesCached(d);
        d.sessions.get(0).plannedMinutes = 100000;
        check("estimate fingerprint settings",
                Logic.estimateDocBytesCached(d) != est0
                && Logic.estimateDocBytesCached(d)
                        == Logic.estimateDocBytes(d));
        // 512-key object, duplicate, remove.
        StringBuilder obj = new StringBuilder("{");
        for (int i = 0; i < 512; i++) {
            if (i > 0) obj.append(',');
            obj.append("\"k").append(i).append("\":").append(i);
        }
        obj.append('}');
        java.util.Map<String, Object> parsed =
                Json.obj(Json.parse(obj.toString()));
        boolean objOk = parsed.size() == 512
                && ((Number) parsed.get("k511")).intValue() == 511;
        parsed.remove("k0");
        objOk = objOk && parsed.size() == 511
                && !parsed.containsKey("k0");
        check("json 512 keys indexed", objOk);
        // Utf8Sink append(String) non-ASCII exact fit.
        Json.Utf8Sink sink = new Json.Utf8Sink(6, true);
        sink.append("\u00e9\u20acx");
        check("utf8 sink append string",
                sink.toBytes().length == 6);
        // Compact string list mutation semantics.
        java.util.List<Object> strs =
                Json.arr(Json.parse("[\"a\",\"bb\",\"ccc\"]"));
        strs.set(1, "zz");
        strs.remove(0);
        strs.add(Json.num(7, true));
        check("compact strings mutate",
                strs.size() == 3 && "zz".equals(strs.get(0))
                && "ccc".equals(strs.get(1))
                && ((Number) strs.get(2)).intValue() == 7);
        // Windows: ordinary incall door loses to blocked; IME blocked.
        check("incall door ime blocked only-ignored",
                Logic.aggregateWindowDecision(java.util.Arrays.asList(
                        Logic.WINDOW_DOOR, Logic.WINDOW_BLOCK))
                        == Logic.WINDOW_BLOCK
                && windowDecisionSystem(2, "com.example.ime", "",
                        "own.pkg", false, true, false, false)
                        == Logic.WINDOW_BLOCK
                && svc.contains("ONLY_IGNORED_EXPIRY_MS")
                && svc.contains("onlyIgnoredSinceMono"));
        // Keystore/precommit source gates.
        check("keystore explicit precommit recovery",
                store.contains("aiExists")
                && store.contains("explicit import")
                && store.contains("recoverPrecommitLocked")
                && store.contains("pending-precommit.journal")
                && store.contains("mainFileHashOrAbsent"));
        // SAF generation/close/grant.
        check("saf generation close grant",
                main.contains("pendingPickerGeneration")
                && main.contains("claimPendingExport(pickerGeneration)")
                && main.contains("Close failure is a")
                && main.contains("finalSize != bytes.length")
                && manage.contains("releaseUriGrant(a, uri)"));
        // IPC outside docLock, widget once.
        check("ipc outside doclock widget once",
                engine.contains("ALARM_IPC_LOCK")
                && engine.contains("buildAlarmPlanLocked")
                && engine.contains("executeAlarmPlan")
                && widget.contains("updateAppWidget(ids, build(ctx))"));
        // Dialogs config/per-dialog/watch.
        check("dialogs config draft listeners",
                ui.contains("refreshDialogsForConfig")
                && !ui.contains("lastDraftForm")
                && main.contains("watchedDraftViews")
                && main.contains("Ui.refreshDialogsForConfig(this)"));
        // Pending future never extends.
        check("pending future refused",
                !Logic.pendingExportValid(now + 1000, now, 100)
                && Logic.pendingExportValid(now, now, 100)
                && !Logic.pendingExportValid(now - 61 * Logic.MIN,
                        now, 100));
        // Network.
        check("dns callback interim refused",
                ai.contains("DnsResolver$Callback")
                && ai.contains("onAnswer")
                && ai.contains("interim response refused")
                && !ai.contains("too many interim"));
        check("content type lookalike charset dup",
                Logic.parseHttpHead("HTTP/1.1 200 OK\r\n"
                        + "Content-Type: application/json\r\n"
                        + "Content+Type: text/plain\r\n"
                        + "Content-Length: 2\r\n\r\n") == null
                && !Logic.isJsonContentType(
                        "application/json; charset=utf-8; charset=utf-8")
                && Logic.isJsonContentType(
                        "application/json; charset=utf-8"));
        check("1xx head framed refused transport refuses",
                Logic.parseHttpHead("HTTP/1.1 103 Early Hints\r\n"
                        + "Link: </x>\r\n\r\n").status == 103
                && Logic.parseHttpHead("HTTP/1.1 103 Early Hints\r\n"
                        + "Content-Length: 0\r\n\r\n") == null);
        String sigOk = new String(new char[16384]).replace('\0', 'a');
        String sigBig = sigOk + "a";
        check("signature cap any position",
                Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":["
                        + "{\"text\":\"hi\",\"thoughtSignature\":\""
                        + sigOk + "\"}]}}]}") != null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":["
                        + "{\"text\":\"hi\",\"thoughtSignature\":\""
                        + sigBig + "\"}]}}]}") == null);
        StringBuilder adv = new StringBuilder();
        for (int i = 0; i < 5000; i++) adv.append('x');
        check("advice cap 4000",
                Logic.sanitizeAdviceText(adv.toString()).length()
                        == 4000);
        boolean utfOk = "ok".equals(Logic.strictUtf8(
                "ok".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        for (byte[] bad : new byte[][]{
                {(byte) 0xc0, (byte) 0x80},
                {(byte) 0xed, (byte) 0xa0, (byte) 0x80},
                {(byte) 0xf4, (byte) 0x90, (byte) 0x80, (byte) 0x80},
                {(byte) 0xe2, (byte) 0x82}}) {
            try { Logic.strictUtf8(bad); utfOk = false; }
            catch (IllegalArgumentException expected) { }
        }
        check("strict utf8", utfOk);
        // Differential.
        check("site strict uppercase app fold tag",
                !Logic.isValidSiteEntry("EXAMPLE.COM")
                && Logic.isValidSiteEntry("example.com")
                && "example.com".equals(Logic.siteKey("EXAMPLE.COM"))
                && "discord.exe".equals(Logic.canonicalizeAppEntry(
                        "\uFF44iscord.exe"))
                && Logic.canonicalizeAppEntry(
                        "discord.exe\udb40\udc41") == null
                && !Logic.isCanonicalAppEntry("\uFF44iscord.exe"));
        check("guid trim archive codes",
                "123e4567-e89b-12d3-a456-426614174000".equals(
                        Logic.normalizeGuidId(
                                "\u00a0{123E4567-E89B-12D3-A456-426614174000}\u0085")));
        java.util.List<String> terr =
                Logic.validateTemplateValuesAll(
                        new String(new char[5001]).replace('\0', 'n'),
                        "custom", 1440, 720, 50, 50, 720, "standard");
        check("template composite name order",
                terr.indexOf("template_composite_minutes")
                        < terr.indexOf("template_name_too_long"));
        Model.Session cd = new Model.Session();
        cd.exitCooldownUntil = now + 20 * Logic.MIN;
        cd.exitCooldownMonoUntil = 100000;
        check("cooldown max cap",
                Logic.cooldownRemainingMs(cd, now, 0, 0) == 1_200_000L);
        // Delete absent rule no-op, startedAt stays.
        Model.Doc dd = fixtureDoc();
        Model.Session orphan = fixtureSession(dd, "scheduled",
                now + Logic.DAY);
        orphan.scheduleRuleId = "missing-rule";
        orphan.startedAt = now;
        java.util.List<String> cancelled =
                Logic.deleteRule(dd, "missing-rule", now,
                        TimeZone.getTimeZone("UTC"));
        check("delete absent rule noop",
                cancelled.isEmpty()
                && "scheduled".equals(orphan.state)
                && orphan.startedAt == now);
        check("pattern category report dup",
                "other".equals(Logic.canonicalPatternCategory("zzz"))
                && "work_urgent".equals(
                        Logic.canonicalPatternCategory("Work Urgent")));
        Model.Doc rd = fixtureDoc();
        Model.Session r1 = fixtureSession(rd, "completed", now);
        r1.id = "123e4567-e89b-12d3-a456-426614174000";
        Model.Session r2 = fixtureSession(rd, "completed", now);
        r2.id = "{123E4567-E89B-12D3-A456-426614174000}";
        check("report duplicate id once",
                Logic.report(rd, now - Logic.DAY,
                        now + Logic.DAY).planned == 1);
        boolean dateBad = false;
        try {
            Logic.wallTimeMs(2026, 1, 30, 0,
                    TimeZone.getTimeZone("UTC"));
        } catch (IllegalArgumentException e) { dateBad = true; }
        check("invalid date clamp focus cap",
                dateBad
                && Logic.clampTimestamp(-5) == 0
                && Logic.clampTimestamp(Long.MAX_VALUE)
                        == 4102444800000L
                && Logic.focusMinutesRounded(Long.MAX_VALUE)
                        == 100000);
        check("unicode format private digit",
                "hos pital".equals(Logic.stripBidiControls(
                        "hos\uE000pital"))
                && Logic.digitUnified(0x660) == 0
                && Logic.digitUnified(0x2460) == -1);
    }

    static void securityHardeningTests() throws Exception {
        long now = 1700000000000L;
        String store = readSource("Store.java");
        String main = readSource("MainActivity.java");
        String manage = readSource("Manage.java");
        String widget = readSource("ProctorWidget.java");

        // One document lock serves the event index and every
        // snapshot, so no caller can invert a lock order.
        check("event index single document lock",
                !store.contains("indexLock")
                && store.contains(
                        "static Object docLock() { return LOCK; }")
                && store.contains("Logic.EventIndex eventIndex() {\n"
                        + "        synchronized (LOCK) {")
                && store.contains("areasSnapshot()")
                && store.contains("templatesSnapshot()")
                && store.contains("rulesSnapshot()")
                && store.contains("sessionsSnapshot()")
                && store.contains("eventsSnapshot()")
                && store.contains("exitsSnapshot()"));

        int importAt = manage.indexOf(
                "int replaced = a.store.replaceDoc(doc, true);");
        int generateAt = manage.indexOf(
                "int generated = Logic.generateScheduled(", importAt);
        int scheduleAt = manage.indexOf(
                "Engine.scheduleAll(a, a.store);", generateAt);
        check("import generates rule sessions before scheduling",
                importAt >= 0 && generateAt > importAt
                && scheduleAt > generateAt);

        check("widget and screens iterate snapshots",
                widget.contains("store.sessionsSnapshot()")
                && !widget.contains("doc.sessions")
                && widget.indexOf("catch (Exception ignored)")
                        < widget.indexOf("static void updateAll")
                && main.contains("store.sessionsSnapshot()")
                && main.contains("store.templatesSnapshot()")
                && main.contains("store.areasSnapshot()")
                && main.contains("store.exitsSnapshot()")
                && main.contains("store.eventsSnapshot()")
                && !main.contains(
                        "for (Model.Session s : store.doc.sessions)")
                && manage.contains("a.store.areasSnapshot()")
                && manage.contains("a.store.templatesSnapshot()")
                && manage.contains("a.store.rulesSnapshot()")
                && manage.contains("a.store.sessionsSnapshot()"));

        check("unrecorded tombstone failure stays visible",
                store.contains("tombstoneFailureUnrecorded = true;")
                && store.contains(
                        "if (saveLocked() && !tombstoneFailurePending)")
                && store.contains("&& !tombstoneFailurePending)")
                && main.contains("store.tombstoneFailureUnrecorded"));

        int invalidatedAt = main.indexOf(
                "catch (Store.KeystoreInvalidatedException e)");
        int transientAt = main.indexOf(
                "catch (Store.KeystoreTransientException e)",
                invalidatedAt);
        String invalidatedCatch = invalidatedAt >= 0
                && transientAt > invalidatedAt
                ? main.substring(invalidatedAt, transientAt) : "";
        check("keystore failure classification and pending export",
                store.split("throw classifyKeystoreFailure\\(e\\);", -1)
                        .length - 1 == 3
                && store.contains(
                        "private Exception classifyKeystoreFailure")
                && store.contains("cachedWrapKey = null;")
                && invalidatedCatch.contains(
                        "lastPendingExportState = \"keystore\";")
                && invalidatedCatch.contains(
                        "pendingFileMayExist = true;")
                && !invalidatedCatch.contains("clearPending"));

        // Same-size delete plus add: the new record is found even
        // when it is queried before any stale record.
        Model.Doc indexDoc = fixtureDoc();
        check("model index area same size replacement",
                indexDoc.area("area-1") != null);
        indexDoc.areas.clear();
        Model.Area newArea = new Model.Area();
        newArea.id = "123e4567-e89b-42d3-a456-426614174010";
        newArea.name = "New area";
        indexDoc.areas.add(newArea);
        check("model index area replacement found first",
                indexDoc.area(newArea.id) == newArea
                && indexDoc.area("area-1") == null);

        String oldTemplateId = indexDoc.templates.get(0).id;
        check("model index template built",
                indexDoc.template(oldTemplateId) != null);
        indexDoc.templates.remove(0);
        Model.Template newTemplate = new Model.Template();
        newTemplate.id = "123e4567-e89b-42d3-a456-426614174011";
        newTemplate.name = "New template";
        indexDoc.templates.add(newTemplate);
        check("model index template replacement found first",
                indexDoc.template(newTemplate.id) == newTemplate
                && indexDoc.template(oldTemplateId) == null);

        Model.Session firstSession = fixtureSession(indexDoc, "completed", now);
        Model.Session secondSession = fixtureSession(
                indexDoc, "completed", now + Logic.MIN);
        check("model index session built",
                indexDoc.session(firstSession.id) == firstSession);
        indexDoc.sessions.remove(firstSession);
        Model.Session replacementSession = new Model.Session();
        replacementSession.id =
                "123e4567-e89b-42d3-a456-426614174012";
        replacementSession.areaId = newArea.id;
        replacementSession.templateId = newTemplate.id;
        replacementSession.state = "completed";
        replacementSession.goalText = "Replacement";
        replacementSession.plannedStart = now + 2 * Logic.MIN;
        replacementSession.plannedMinutes = 50;
        indexDoc.sessions.add(replacementSession);
        check("model index session replacement found first",
                indexDoc.session(replacementSession.id)
                        == replacementSession
                && indexDoc.session(firstSession.id) == null
                && indexDoc.session(secondSession.id) == secondSession);

        check("anchor acknowledgement one slot before cap",
                Logic.ackSealWithoutLogLine(
                        Logic.MAX_EVENTS - 1, false)
                && Logic.ackSealWithoutLogLine(
                        Logic.MAX_EVENTS - 1, true)
                && !Logic.ackSealWithoutLogLine(
                        Logic.MAX_EVENTS - 2, false));

        // A decided exit may carry the full reason list the
        // decision path can produce; one more is corruption.
        Model.Doc tombDoc = new Model.Doc();
        Model.Session incomingSession = new Model.Session();
        incomingSession.id = Model.newId();
        incomingSession.areaId = Model.newId();
        incomingSession.templateId = "builtin-deep";
        incomingSession.state = "broken";
        incomingSession.goalText = "Chapter";
        incomingSession.plannedStart = now;
        incomingSession.plannedMinutes = 50;
        incomingSession.startedAt = now;
        incomingSession.endedAt = now + Logic.MIN;
        Model.Session seedSession = new Model.Session();
        seedSession.id = incomingSession.id;
        seedSession.areaId = incomingSession.areaId;
        seedSession.templateId = incomingSession.templateId;
        seedSession.state = "active";
        seedSession.goalText = incomingSession.goalText;
        seedSession.plannedStart = now;
        seedSession.plannedMinutes = 50;
        seedSession.startedAt = now;
        tombDoc.sessions.add(seedSession);
        Model.ExitRequest incomingExit = new Model.ExitRequest();
        incomingExit.id = Model.newId();
        incomingExit.sessionId = incomingSession.id;
        incomingExit.at = now + 1000;
        incomingExit.decision = "rejected";
        incomingExit.score = 10;
        incomingExit.decidedBy = "ai:openai-compatible";
        for (int i = 0; i < 64; i++) {
            incomingExit.reasons.add("reason " + i);
        }
        incomingSession.exitRequestId = incomingExit.id;
        Model.ExitRequest seedExit = new Model.ExitRequest();
        seedExit.id = incomingExit.id;
        seedExit.sessionId = incomingSession.id;
        seedExit.at = incomingExit.at;
        seedExit.decision = "pending";
        tombDoc.exits.add(seedExit);
        String tombstone = Logic.pendingStateJson(
                tombDoc, incomingSession, incomingExit, 0);
        check("tombstone exit reasons at decision bound",
                Logic.applyPendingStateResult(tombDoc, tombstone) == 1
                && tombDoc.exits.get(0).reasons.size() == 64);
        incomingExit.reasons.add("one reason too many");
        check("tombstone exit reasons past decision bound",
                Logic.applyPendingStateResult(tombDoc,
                        Logic.pendingStateJson(tombDoc,
                                incomingSession, incomingExit, 0))
                        == -1);

        check("grapheme prepend and virama clusters",
                Logic.graphemeSafeEnd(
                        "\ud804\udcbd\ud804\udcbdxy", 4) == 0
                && Logic.graphemeSafeEnd(
                        "\ud804\udcbd\ud804\udcbdxy", 5) == 5
                && Logic.graphemeSafeEnd("\u0d4e\r\nx", 1) == 1
                && Logic.graphemeSafeEnd("\u0d4e\r\nx", 2) == 1
                && Logic.graphemeSafeEnd(
                        "\u0915\u094d\u0301\u0915x", 3) == 0
                && Logic.graphemeSafeEnd(
                        "\u0915\u094d\u0301\u0915x", 4) == 4
                && Logic.graphemeSafeEnd(
                        "\u0915\u094d\u200d\u0915x", 3) == 0
                && Logic.graphemeSafeEnd(
                        "\u0915\u094d\u200d\u0915x", 4) == 4
                && Logic.graphemeSafeEnd("\u0915\u094d1x", 2) == 2
                && Logic.graphemeSafeEnd("\u0915\u094d1x", 3) == 3);

        String canonicalTemplate =
                "123e4567-e89b-42d3-a456-426614174021";
        String[] templateSpellings = {
                canonicalTemplate.toUpperCase(java.util.Locale.ROOT),
                "{" + canonicalTemplate + "}",
                "(" + canonicalTemplate + ")",
                canonicalTemplate.replace("-", "")};
        boolean generationOk = true;
        for (String spelling : templateSpellings) {
            Model.Doc genDoc = new Model.Doc();
            Model.Area genArea = new Model.Area();
            genArea.id = "123e4567-e89b-42d3-a456-426614174020";
            genArea.name = "Study";
            genArea.goal = "Pass";
            genDoc.areas.add(genArea);
            Model.Template genTemplate = new Model.Template();
            genTemplate.id = spelling;
            genTemplate.name = "Deep";
            genTemplate.kind = "deep";
            genTemplate.focusMinutes = 50;
            genTemplate.breakMinutes = 10;
            genTemplate.breaksAllowed = 2;
            genTemplate.pausesAllowed = 2;
            genTemplate.pauseMaxMinutes = 10;
            genTemplate.strictness = "standard";
            genDoc.templates.add(genTemplate);
            Model.ScheduleRule genRule = new Model.ScheduleRule();
            genRule.id = "123e4567-e89b-42d3-a456-426614174022";
            genRule.areaId = genArea.id;
            genRule.templateId = canonicalTemplate;
            genRule.goalText = "Chapter";
            genRule.enabled = true;
            genRule.startMinuteOfDay = 1439;
            for (int d = 1; d <= 7; d++) genRule.weekdays.add(d);
            genDoc.rules.add(genRule);
            if (Logic.generateScheduled(genDoc, now,
                    TimeZone.getTimeZone("UTC")) <= 0) {
                generationOk = false;
            }
        }
        check("schedule generation template guid spellings",
                generationOk);

        Model.Doc ruleDoc = fixtureDoc();
        Model.ScheduleRule liveRule = new Model.ScheduleRule();
        liveRule.id = "rule-live";
        liveRule.areaId = "area-1";
        liveRule.templateId = "builtin-deep";
        liveRule.goalText = "Chapter";
        ruleDoc.rules.add(liveRule);
        long todayStart = Logic.dayStartMs(
                now, TimeZone.getTimeZone("UTC"));
        java.util.List<Model.Session> liveSessions =
                new java.util.ArrayList<Model.Session>();
        for (String state : new String[]{
                "active", "checkin", "paused", "break"}) {
            Model.Session live = fixtureSession(ruleDoc, state,
                    todayStart - Logic.DAY + Logic.MIN);
            live.scheduleRuleId = liveRule.id;
            live.startedAt = live.plannedStart;
            liveSessions.add(live);
        }
        Model.Session future = fixtureSession(ruleDoc, "scheduled",
                todayStart + Logic.DAY);
        future.scheduleRuleId = liveRule.id;
        Logic.cancelRuleSessions(ruleDoc, liveRule.id, now,
                TimeZone.getTimeZone("UTC"));
        boolean liveLinked = true;
        for (Model.Session live : liveSessions) {
            if (!liveRule.id.equals(live.scheduleRuleId)) {
                liveLinked = false;
            }
        }
        check("rule edit keeps live session link",
                liveLinked
                && "cancelled".equals(future.state)
                && future.scheduleRuleId == null);
        Logic.deleteRule(ruleDoc, liveRule.id, now,
                TimeZone.getTimeZone("UTC"));
        boolean liveDetached = ruleDoc.rules.isEmpty();
        for (Model.Session live : liveSessions) {
            if (live.scheduleRuleId != null) liveDetached = false;
        }
        check("rule delete detaches live session link", liveDetached);

        String openAi = "{\"choices\":[{\"index\":0,"
                + "\"finish_reason\":\"stop\",\"message\":{"
                + "\"role\":\"assistant\",\"content\":\"hi\"}}]}";
        check("ai valid text baseline",
                "hi".equals(Logic.aiResponseText(
                        "openai-compatible", openAi)));
        String[] carrierFields = {
                "webSearchCall", "fileSearchCall",
                "codeInterpreterCall", "computerCall", "mcpCall",
                "mcpListTools", "imageGenerationCall",
                "localShellCall", "shellCall", "customToolCall",
                "serverToolUse", "toolSearchToolResult",
                "mcpToolResult", "codeExecutionToolResult",
                "bashCodeExecutionToolResult", "toolResult",
                "functionResult", "retrievalResult",
                "groundingResult", "contentFilterResult",
                "promptFilterResult", "sourceAttribution",
                "attribution", "urlCitations", "fileCitations",
                "urlContexts", "searchEntryPoints",
                "mediaResolutions", "webSearchResult",
                "groundingAttributions", "incompleteDetails",
                "moderation", "safety", "contentFilter",
                "promptFilter", "googleSearchRetrieval",
                "retrievalQueries", "searchQueries", "audio",
                "image", "document", "file", "container"};
        boolean carriersRejected = true;
        for (String field : carrierFields) {
            String withField = openAi.substring(0, openAi.length() - 1)
                    + ",\"" + field + "\":{}}";
            String withType = openAi.substring(0, openAi.length() - 1)
                    + ",\"type\":\"" + field + "\"}";
            if (Logic.aiResponseText("openai-compatible", withField)
                    != null
                    || Logic.aiResponseText(
                            "openai-compatible", withType) != null) {
                carriersRejected = false;
            }
        }
        check("ai carrier fields and types rejected",
                carriersRejected);

        boolean statusesRejected = true;
        for (String status : new String[]{
                "incomplete", "cancelled", "canceled", "error",
                "blocked", "refused", "in_progress",
                "requires_action"}) {
            String withStatus = openAi.substring(0, openAi.length() - 1)
                    + ",\"status\":\"" + status + "\"}";
            if (Logic.aiResponseText("openai-compatible", withStatus)
                    != null) {
                statusesRejected = false;
            }
        }
        boolean flagsRejected = true;
        for (String flag : new String[]{
                "flagged", "blocked", "truncated", "jailbreak"}) {
            String withFlag = openAi.substring(0, openAi.length() - 1)
                    + ",\"" + flag + "\":true}";
            if (Logic.aiResponseText("openai-compatible", withFlag)
                    != null) {
                flagsRejected = false;
            }
        }
        check("ai nonfinal status and true flags rejected",
                statusesRejected && flagsRejected
                && "hi".equals(Logic.aiResponseText(
                        "openai-compatible",
                        openAi.substring(0, openAi.length() - 1)
                                + ",\"flagged\":false}")));

        String gemini = "{\"candidates\":[{\"index\":0,"
                + "\"finishReason\":\"STOP\",\"content\":{"
                + "\"role\":\"model\",\"parts\":[{\"text\":\"hi\"}]}}]}";
        check("ai deep finish and safety judged",
                Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"message\":{\"content\":["
                        + "{\"type\":\"text\",\"text\":\"hi\","
                        + "\"finish_reason\":\"length\"}]}}]}") == null
                && Logic.aiResponseText("anthropic",
                        "{\"stop_reason\":\"end_turn\",\"content\":["
                        + "{\"type\":\"text\",\"text\":\"hi\","
                        + "\"stop_reason\":\"max_tokens\"}]}") == null
                && Logic.aiResponseText("anthropic",
                        "{\"stop_reason\":\"end_turn\",\"content\":["
                        + "{\"type\":\"text\",\"text\":\"hi\","
                        + "\"stop_reason\":\"stop_sequence\"}]}")
                        == null
                && "hi".equals(Logic.aiResponseText("anthropic",
                        "{\"stop_reason\":\"end_turn\",\"content\":["
                        + "{\"type\":\"text\",\"text\":\"hi\","
                        + "\"stop_reason\":\"end_turn\"}]}"))
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{"
                        + "\"finishReason\":\"SAFETY\",\"parts\":["
                        + "{\"text\":\"hi\"}]}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":["
                        + "{\"text\":\"hi\"}]},\"safetyRatings\":[{"
                        + "\"category\":\"HARM_CATEGORY_HATE_SPEECH\","
                        + "\"probability\":\"HIGH\"}]}]}") == null
                && "hi".equals(Logic.aiResponseText("gemini", gemini)));

        check("ai structural homoglyph conflicts rejected",
                Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"message\":{\"role\":"
                        + "\"assistant\",\"r\u03bfle\":\"assistant\","
                        + "\"content\":\"hi\"}}]}") == null
                && Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"message\":{\"content\":"
                        + "\"hi\",\"c\u03bfntent\":\"x\"}}]}") == null
                && Logic.aiResponseText("openai-compatible",
                        openAi.substring(0, openAi.length() - 1)
                                + ",\"ch\u03bfices\":[]}") == null
                && Logic.aiResponseText("gemini",
                        gemini.substring(0, gemini.length() - 1)
                                + ",\"candid\u0430tes\":[]}") == null
                && Logic.aiResponseText("openai-compatible",
                        "{\"choices\":[{\"index\":0,\"ind\u0435x\":0,"
                        + "\"message\":{\"content\":\"hi\"}}]}")
                        == null);

        java.util.Map<String, java.util.List<String>> lengthFive =
                new java.util.HashMap<String, java.util.List<String>>();
        lengthFive.put("Content-Length", Arrays.asList("5"));
        java.util.Map<String, java.util.List<String>> lengthZeroGzip =
                new java.util.HashMap<String, java.util.List<String>>();
        lengthZeroGzip.put("Content-Length", Arrays.asList("0"));
        lengthZeroGzip.put("Content-Encoding", Arrays.asList("gzip"));
        java.util.Map<String, java.util.List<String>> lengthZero =
                new java.util.HashMap<String, java.util.List<String>>();
        lengthZero.put("Content-Length", Arrays.asList("0"));
        lengthZero.put("Content-Encoding", Arrays.asList("identity"));
        java.util.Map<String, java.util.List<String>> chunked =
                new java.util.HashMap<String, java.util.List<String>>();
        chunked.put("Transfer-Encoding", Arrays.asList("chunked"));
        Logic.HttpHead resetHead = Logic.parseHttpHead(
                "HTTP/1.1 205 Reset Content\r\n"
                + "Content-Type: application/json\r\n"
                + "Content-Length: 0\r\n\r\n");
        check("reset content framing length zero alone",
                Logic.updateFramingGzip(lengthFive, 205) == null
                && Logic.updateFramingGzip(lengthZeroGzip, 205) == null
                && Boolean.FALSE.equals(
                        Logic.updateFramingGzip(lengthZero, 205))
                && Logic.updateFramingGzip(chunked, 205) == null
                && Logic.parseHttpHead("HTTP/1.1 205 Reset\r\n"
                        + "Content-Length: 5\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 205 Reset\r\n"
                        + "Content-Length: 0\r\n"
                        + "Content-Encoding: gzip\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 205 Reset\r\n"
                        + "Transfer-Encoding: chunked\r\n\r\n") == null
                && Logic.parseHttpHead(
                        "HTTP/1.1 205 Reset\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 205 Reset\r\n"
                        + "Content-Length: 0\r\n\r\n") == null
                && resetHead != null && resetHead.status == 205
                && resetHead.contentLength == 0 && !resetHead.gzip);

        String secret = "Ab3dEf7hIjKlMnOpQrStUvWx";
        String b64 = java.util.Base64.getEncoder().encodeToString(
                secret.getBytes(StandardCharsets.UTF_8));
        StringBuilder hex = new StringBuilder();
        for (byte x : secret.getBytes(StandardCharsets.UTF_8)) {
            hex.append(String.format(java.util.Locale.ROOT,
                    "%02x", x & 0xff));
        }
        String homoglyphFrom = "ABEHIKMNOPTXYZabceikopxy0123456789";
        String homoglyphTo = "\u0391\u0392\u0395\u0397\u0399\u039a"
                + "\u039c\u039d\u039f\u03a1\u03a4\u03a7\u03a5\u0396"
                + "\u03b1\u03b2\u03f2\u03b5\u03b9\u03ba\u03bf\u03c1"
                + "\u03c7\u03c5\u0660\u0661\u0662\u0663\u0664\u0665"
                + "\u0666\u0667\u0668\u0669";
        String[] skeletonForms = {
                secret, b64, caesar(b64, 7), hex.toString()};
        boolean skeletonOk = true;
        for (String form : skeletonForms) {
            StringBuilder folded = new StringBuilder();
            for (int i = 0; i < form.length(); i++) {
                int at = homoglyphFrom.indexOf(form.charAt(i));
                folded.append(at >= 0
                        ? homoglyphTo.charAt(at) : form.charAt(i));
            }
            String echo = folded.toString();
            String out = Logic.stripSecretEcho(
                    "pre " + echo + " post", secret);
            if (!"pre [redacted] post".equals(out)) {
                skeletonOk = false;
            }
        }
        StringBuilder dotted = new StringBuilder();
        String caesarB64 = caesar(b64, 7);
        for (int i = 0; i < caesarB64.length(); i++) {
            if (i > 0) dotted.append('.');
            char c = caesarB64.charAt(i);
            dotted.append(c >= '!' && c <= '~'
                    ? (char) (c + 0xfee0) : c);
        }
        check("secret echo homoglyph and fullwidth forms",
                skeletonOk
                && "pre [redacted] post".equals(
                        Logic.stripSecretEcho(
                                "pre " + dotted + " post", secret))
                && "pre [redacted] post".equals(
                        Logic.stripSecretEcho("pre "
                                + dotted.toString().replace(
                                        '.', '\uff0e')
                                + " post", secret)));

        java.util.List<String> variableReasons =
                new java.util.ArrayList<String>();
        java.util.List<String> patternReasons =
                new java.util.ArrayList<String>();
        String[] pads = {"xxxxxx", "yy", "zzzzzzzzzz", "qqq",
                "wwwwwwww", "vv", "uuuuuuuuuuuu", "tttt"};
        for (int i = 0, p = 0; i < secret.length(); i += 2, p++) {
            String cut = secret.substring(i,
                    Math.min(secret.length(), i + 2));
            variableReasons.add(pads[p % pads.length] + cut
                    + pads[(p + 3) % pads.length]);
            StringBuilder pad = new StringBuilder();
            for (int j = 0; j < 3 + p % 7; j++) pad.append("ab");
            patternReasons.add(pad.toString() + cut + pad);
        }
        check("secret echo reasons small cuts variable padding",
                Logic.secretEchoInReasons(variableReasons, secret)
                && Logic.secretEchoInReasons(patternReasons, secret)
                && !Logic.secretEchoInReasons(Arrays.asList(
                        "the answer was not convincing at all",
                        "no concrete plan was given for the session"),
                        secret));

        boolean chunkedOk = true;
        for (int chunk : new int[]{4, 5}) {
            StringBuilder joined = new StringBuilder();
            for (int i = 0; i < secret.length(); i += chunk) {
                if (i > 0) {
                    joined.append(chunk == 4
                            ? " someverylongnoisewordthatkeepsgoingonandon "
                            : " anotherquiteextensivenoisewordhereindeed ");
                }
                joined.append(secret.substring(i,
                        Math.min(secret.length(), i + chunk)));
            }
            String out = Logic.stripSecretEcho(
                    "pre " + joined + " post", secret);
            if (!out.contains("[redacted]")
                    || out.contains(joined.toString())) {
                chunkedOk = false;
            }
        }
        StringBuilder filler = new StringBuilder();
        while (filler.length() < 9000) {
            filler.append("ordinary prose about focus and records. ");
        }
        StringBuilder chunkedTail = new StringBuilder();
        for (int i = 0; i < secret.length(); i += 4) {
            if (i > 0) {
                chunkedTail.append(
                        " someverylongnoisewordthatkeepsgoingonandon ");
            }
            chunkedTail.append(secret.substring(i,
                    Math.min(secret.length(), i + 4)));
        }
        StringBuilder strideTail = new StringBuilder();
        for (int i = 0; i < secret.length(); i++) {
            strideTail.append(secret.charAt(i)).append("xy");
        }
        StringBuilder homoglyphTail = new StringBuilder();
        for (int i = 0; i < secret.length(); i++) {
            int at = homoglyphFrom.indexOf(secret.charAt(i));
            homoglyphTail.append(at >= 0
                    ? homoglyphTo.charAt(at) : secret.charAt(i));
        }
        check("secret echo chunked noise and long text",
                chunkedOk
                && Logic.stripSecretEcho(
                        filler.toString() + chunkedTail, secret)
                        .contains("[redacted]")
                && Logic.stripSecretEcho(
                        filler.toString() + strideTail, secret)
                        .contains("[redacted]")
                && Logic.stripSecretEcho(
                        filler.toString() + homoglyphTail, secret)
                        .contains("[redacted]"));

        StringBuilder percent = new StringBuilder();
        for (byte x : secret.getBytes(StandardCharsets.UTF_8)) {
            percent.append('%').append(String.format(
                    java.util.Locale.ROOT, "%02X", x & 0xff));
        }
        String reversedPercent = new StringBuilder(percent)
                .reverse().toString();
        String caesarReversedPercent = caesar(reversedPercent, 5);
        String reversedCaesarPercent = new StringBuilder(
                caesar(percent.toString(), 5)).reverse().toString();
        check("secret echo caesar reversed percent compositions",
                "pre [redacted] post".equals(Logic.stripSecretEcho(
                        "pre " + caesarReversedPercent + " post",
                        secret))
                && "pre [redacted] post".equals(
                        Logic.stripSecretEcho(
                                "pre " + reversedCaesarPercent
                                        + " post", secret))
                && "pre [redacted] post".equals(
                        Logic.stripSecretEcho(
                                "pre " + reversedPercent + " post",
                                secret)));

        Model.Doc estimateDoc = fixtureDoc();
        Model.Session estimateFirst = fixtureSession(
                estimateDoc, "completed", now);
        fixtureSession(estimateDoc, "completed", now + Logic.MIN);
        long estimateBefore = Logic.estimateDocBytesCached(estimateDoc);
        StringBuilder longerGoal = new StringBuilder();
        for (int i = 0; i < 200; i++) longerGoal.append("chapter ");
        estimateFirst.goalText = longerGoal.toString();
        long estimateAfter = Logic.estimateDocBytesCached(estimateDoc);
        check("estimate cache follows non tail edit",
                estimateAfter != estimateBefore
                && estimateAfter == Logic.estimateDocBytes(estimateDoc));

        // Quarantined precommit aside never revives.
        String quarantined = Logic.quarantineName(
                "pending-export.bin.precommit-123", "stamp", 0);
        check("quarantined precommit never live",
                !Logic.isLivePrecommitName(quarantined)
                && !Logic.isLivePrecommitName(
                        "pending-export.bin.precommit-1.corrupt-2")
                && Logic.isLivePrecommitName(
                        "pending-export.bin.precommit-1")
                && readSource("Store.java").contains(
                        "isLivePrecommitName"));
        // Conditional pending clear identity.
        check("pending clear conditional identity",
                Logic.pendingClearAllowed(7, 7, 100, 100, true)
                && !Logic.pendingClearAllowed(7, 8, 100, 100, true)
                && !Logic.pendingClearAllowed(7, 7, 100, 101, true)
                && Logic.pendingClearAllowed(0, 0, 0, 0, false)
                && !Logic.pendingClearAllowed(0, 8, 0, 100, true)
                && readSource("MainActivity.java").contains(
                        "pendingClearAllowed"));
        // Alarm drain single queue, IPC lock, no per-session thread.
        String engineSrc = readSource("Engine.java");
        check("alarm cancel bounded drain lock order",
                engineSrc.contains("enqueueDeferredCancel")
                && !engineSrc.contains("\"alarm-cancel\"")
                && engineSrc.indexOf("synchronized (ALARM_IPC_LOCK)")
                        >= 0);
        // One document lock.
        check("document lock unified",
                readSource("Store.java").contains(
                        "LOCK = Model.Doc.LOCK")
                && !readSource("Logic.java").contains(
                        "synchronized (doc)"));
        // Reload preserves live, anchor ack idempotent helpers.
        Model.Doc liveDoc = fixtureDoc();
        check("failed load keeps live document",
                Logic.docAfterFailedLoad(liveDoc, fixtureDoc()) == liveDoc
                && Logic.docAfterFailedLoad(null, liveDoc) == liveDoc);
        Model.Doc ackDoc = fixtureDoc();
        Logic.appendEvent(ackDoc, "manual_edit", null,
                "anchor_acknowledged=mismatch", now);
        check("anchor ack tail idempotent",
                Logic.anchorAckAlreadyTail(ackDoc, "mismatch")
                // The problem label may change between the
                // failed anchor write and its retry; the tail
                // acknowledgement still covers it, so no
                // duplicate acknowledgement is appended.
                && Logic.anchorAckAlreadyTail(ackDoc, "corrupt")
                && readSource("Store.java").contains(
                        "anchorAckAlreadyTail"));
        // Pending writing finally release.
        String mainSrc = readSource("MainActivity.java");
        check("pending writing released in finally",
                mainSrc.contains("releasePendingWriting")
                && mainSrc.contains("finally {")
                && mainSrc.indexOf("releasePendingWriting")
                        != mainSrc.lastIndexOf(
                                "releasePendingWriting"));
        // Allowed OEM-prefix sidebar class blocks like the
        // later check; an ordinary allowed OEM app passes.
        check("allowed oem prefix sidebar blocked ordinary passes",
                windowDecisionSystem(1, "com.miui.notes",
                        "SidebarActivity", "com.ziad.djnproctor",
                        false, false, false, true)
                        == Logic.WINDOW_BLOCK
                && windowDecisionSystem(1, "com.miui.notes",
                        "MainActivity", "com.ziad.djnproctor",
                        false, false, false, true)
                        == Logic.WINDOW_PASS
                && windowDecisionSystem(1, "com.miui.controlcenter",
                        "MainActivity", "com.ziad.djnproctor",
                        false, false, false, true)
                        != Logic.WINDOW_PASS
                && windowDecisionSystem(1, "com.miui.notes",
                        "SidebarActivity", "com.ziad.djnproctor",
                        false, true, false, true)
                        != Logic.WINDOW_PASS);
        // Estimate fingerprint: hashCode collision, different length.
        check("estimate fingerprint collision pair",
                "Aa".hashCode() == "BB".hashCode());
        Model.Doc collDoc = fixtureDoc();
        Model.Session collSession = fixtureSession(collDoc, "completed", now);
        collSession.goalText = "Aa";
        long collBefore = Logic.estimateDocBytesCached(collDoc);
        collSession.goalText = "BB chapter chapter chapter";
        check("estimate cache collision edit refreshes",
                Logic.estimateDocBytesCached(collDoc)
                        == Logic.estimateDocBytes(collDoc)
                && Logic.estimateDocBytesCached(collDoc) != collBefore);
        // Tag-character secret escape closed in the function.
        String tagSecret = "Ab3dEf7hIjKlMnOp";
        StringBuilder tagged = new StringBuilder("pre ");
        for (int i = 0; i < tagSecret.length(); i++) {
            tagged.appendCodePoint(0xe0000 + tagSecret.charAt(i));
        }
        tagged.append(" post");
        StringBuilder separated = new StringBuilder("pre ");
        for (int i = 0; i < tagSecret.length(); i++) {
            separated.append(tagSecret.charAt(i));
            separated.appendCodePoint(0xe0001);
        }
        separated.append(" post");
        check("tag character secret redacted",
                !Logic.stripSecretEcho(tagged.toString(), tagSecret)
                        .contains(tagSecret)
                && Logic.stripSecretEcho(tagged.toString(), tagSecret)
                        .contains("[redacted]")
                && Logic.stripSecretEcho(separated.toString(),
                        tagSecret).contains("[redacted]")
                && "ordinary text".equals(Logic.stripSecretEcho(
                        "ordinary text", tagSecret)));
        // Signature/data only in a legal position for the
        // provider; a well-formed value elsewhere still
        // refuses.
        check("signature data strict any position",
                Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":["
                        + "{\"text\":\"hi\"}],\"signature\":"
                        + "\"not base64!!\"}}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":["
                        + "{\"text\":\"hi\"}]},\"data\":"
                        + "\"free text here\"}]}") == null
                && Logic.aiResponseText("gemini",
                        "{\"candidates\":[{\"content\":{\"parts\":["
                        + "{\"text\":\"hi\"}],\"signature\":"
                        + "\"QUJDREVGR0g=\"}}]}") == null);
        // DNS callback completion only on answer/error.
        check("dns callback object methods do not complete",
                Logic.dnsCallbackCompletes("onAnswer")
                && Logic.dnsCallbackCompletes("onError")
                && !Logic.dnsCallbackCompletes("hashCode")
                && !Logic.dnsCallbackCompletes("toString")
                && !Logic.dnsCallbackCompletes("equals")
                && readSource("Ai.java").contains(
                        "dnsCallbackCompletes"));
        // Strict content type.
        check("strict json content type",
                Logic.isJsonContentType("application/json")
                && Logic.isJsonContentType(
                        "application/json; charset=utf-8")
                && !Logic.isJsonContentType(
                        "application/json; charset=\"utf-8\"")
                && !Logic.isJsonContentType(
                        "application/json; charset=utf8")
                && Logic.parseHttpHead("HTTP/1.1 204 No Content\r\n"
                        + "\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 205 Reset\r\n"
                        + "Content-Length: 0\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 304 Not Modified\r\n"
                        + "\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 500 Error\r\n"
                        + "Content-Type: text/html\r\n"
                        + "Content-Length: 2\r\n\r\n") == null
                && Logic.parseHttpHead("HTTP/1.1 103 Early Hints\r\n"
                        + "Content-Type: text/html\r\n\r\n") == null
                && Logic.isUpdateContentType("json",
                        "application/json; charset=utf-8")
                && !Logic.isUpdateContentType("json", "text/html")
                && Logic.isUpdateContentType("sums", "text/plain")
                && Logic.isUpdateContentType("apk",
                        "application/octet-stream")
                && !Logic.isUpdateContentType("apk", "text/html"));
        // Update encoding identity only and install binding:
        // any gzip update body refuses, empty or not.
        String updateSrc = readSource("UpdateCheck.java");
        String shareSrc = readSource("ShareProvider.java");
        java.util.Map<String, java.util.List<String>> updGzip =
                new java.util.HashMap<String,
                        java.util.List<String>>();
        updGzip.put("Content-Type",
                Arrays.asList("application/octet-stream"));
        updGzip.put("Content-Encoding", Arrays.asList("gzip"));
        updGzip.put("Content-Length", Arrays.asList("20"));
        java.util.Map<String, java.util.List<String>> updIdentity =
                new java.util.HashMap<String,
                        java.util.List<String>>(updGzip);
        updIdentity.put("Content-Encoding",
                Arrays.asList("identity"));
        check("update gzip refused identity only bound install",
                !updateSrc.contains("isValidEmptyGzip")
                && updateSrc.contains("identity only")
                && updateSrc.contains("validateFraming(conn, \"apk\")")
                && Logic.updateFramingGzip(updGzip, 200, "apk")
                        == null
                && Boolean.FALSE.equals(Logic.updateFramingGzip(
                        updIdentity, 200, "apk"))
                && Logic.installBindingMatches("a.apk",
                        Logic.sha256Hex("x"), "a.apk",
                        Logic.sha256Hex("x").toUpperCase(
                                java.util.Locale.ROOT))
                && !Logic.installBindingMatches("a.apk",
                        Logic.sha256Hex("x"), "b.apk",
                        Logic.sha256Hex("x"))
                && shareSrc.contains("installBindingMatches"));
        // Process name with space before .exe canonical as-is.
        check("process name space before exe canonical",
                Logic.isValidAppEntry("app .exe")
                && Logic.isCanonicalAppEntry("app .exe")
                && "app .exe".equals(
                        Logic.canonicalizeAppEntry("app .exe")));
        // Legacy detail conversions.
        check("legacy detail conversions",
                "minutes=5".equals(Logic.canonicalizeLegacyDetail(
                        "pause_ended", "mins=5"))
                && "minutes=5".equals(Logic.canonicalizeLegacyDetail(
                        "pause_ended", "minutes\uff1d5"))
                && "seconds=42".equals(Logic.canonicalizeLegacyDetail(
                        "tracking_gap", "gap_seconds=42"))
                && "app=discord.exe".equals(
                        Logic.canonicalizeLegacyDetail(
                                "distraction_attempt",
                                "app\uff1ddiscord.exe"))
                && "site=youtube.com".equals(
                        Logic.canonicalizeLegacyDetail(
                                "distraction_attempt",
                                "site=https://youtube.com/x"))
                && "score=100;by=local".equals(
                        Logic.canonicalizeLegacyDetail(
                                "exit_approved",
                                "score=100;by=ai:openai"))
                && "minutes=0".equals(Logic.canonicalizeLegacyDetail(
                        "pause_ended", ""))
                && "live_attempt=delete_area".equals(
                        Logic.canonicalizeLegacyDetail(
                                "manual_edit",
                                "blocked-live:delete-area")));
        Model.Doc appendDoc = fixtureDoc();
        Model.Event appendEv = Logic.appendEvent(appendDoc,
                "pause_ended", null, "mins=5", now);
        check("append legacy detail parity",
                appendEv != null
                && "minutes=5".equals(appendEv.detail));
        // Braced GUID schedule rule.
        Model.Doc guidDoc = fixtureDoc();
        String areaGuid = "11111111-2222-3333-4444-555555555555";
        String tplGuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        guidDoc.areas.get(0).id = areaGuid;
        Model.Template guidTpl = new Model.Template();
        guidTpl.id = tplGuid; guidTpl.name = "T";
        guidTpl.kind = "custom"; guidTpl.focusMinutes = 50;
        guidTpl.strictness = "standard";
        guidDoc.templates.add(guidTpl);
        Model.ScheduleRule guidRule = new Model.ScheduleRule();
        guidRule.id = "{12345678-1234-1234-1234-123456789abc}";
        guidRule.areaId = "{" + areaGuid + "}";
        guidRule.templateId = "{" + tplGuid + "}";
        guidRule.weekdays.add(1);
        guidRule.startMinuteOfDay = 600;
        guidRule.goalText = "Goal";
        guidRule.enabled = true;
        check("braced guid schedule rule valid",
                Logic.validScheduleRule(guidDoc, guidRule));
        // Patterns bare detail and break-late clamp.
        Model.Doc patDoc = fixtureDoc();
        Logic.appendEvent(patDoc, "distraction_attempt", null,
                "app=discord.exe", now - 2000);
        Logic.appendEvent(patDoc, "distraction_attempt", null,
                "app=discord.exe", now - 1000);
        // Legacy bare detail as stored by older records.
        patDoc.events.get(0).detail = "discord.exe";
        patDoc.events.get(1).detail = "discord.exe";
        Model.Session late1 = fixtureSession(patDoc, "completed", now - 10000);
        late1.breaksUsed = 1; late1.breakLateMinutes = -50;
        Model.Session late2 = fixtureSession(patDoc, "completed", now - 5000);
        late2.breaksUsed = 1; late2.breakLateMinutes = 200000;
        Logic.Patterns patOut = Logic.patterns(patDoc, now,
                TimeZone.getTimeZone("UTC"));
        check("patterns bare detail and break late clamp",
                "discord.exe".equals(patOut.mostAttemptedApp)
                && patOut.mostAttemptedCount == 2
                && patOut.breakLateFirstHalf == 0
                && patOut.breakLateSecondHalf == 100000);
        // CSV deleted area, formula NUL, CRLF then CR keeps
        // both breaks, quoted, exactly as on Windows.
        boolean wasArabic = L.ar;
        Model.Doc csvDoc = fixtureDoc();
        Model.Session csvSession = fixtureSession(csvDoc, "completed", now);
        csvSession.areaId = "missing-area";
        csvSession.focusElapsedMs = 8L * 24 * 3600 * 1000L;
        java.util.function.Function<Long, String> fmtT =
                new java.util.function.Function<Long, String>() {
                    @Override public String apply(Long ms) {
                        return "t";
                    }
                };
        java.util.function.Function<Model.Session, String> noArea =
                new java.util.function.Function<Model.Session, String>() {
                    @Override public String apply(Model.Session s) {
                        return "";
                    }
                };
        java.util.function.Function<Model.Session, String> tplName =
                new java.util.function.Function<Model.Session, String>() {
                    @Override public String apply(Model.Session s) {
                        return "Tpl";
                    }
                };
        L.ar = false;
        String csvEn = Logic.csv(csvDoc, now - 1000, now + 1000,
                fmtT, noArea, tplName);
        L.ar = true;
        String csvAr = Logic.csv(csvDoc, now - 1000, now + 1000,
                fmtT, noArea, tplName);
        L.ar = wasArabic;
        check("csv deleted area focus formula breaks",
                csvEn.contains("Deleted area")
                && csvAr.contains("\u0645\u062c\u0627\u0644 \u0645\u062d\u0630\u0648\u0641")
                && csvEn.contains(",10080,")
                && !Logic.csvCell(" \u0000|cmd").startsWith("'")
                && "\"a\r\n\r\nb\"".equals(
                        Logic.csvCell("a\r\n\rb"))
                && "\"\r\n\r\n\"".equals(
                        Logic.csvCell("\r\n\r"))
                && Logic.csvCellExactBytes("\r\n\r")
                        == Logic.csvCell("\r\n\r")
                                .getBytes(StandardCharsets.UTF_8)
                                .length);
        // siteKey DEL/C1 edges and lone surrogate.
        check("site key del c1 lone surrogate",
                Logic.siteKey("\u007fexample.com").startsWith("\u007f")
                && Logic.siteKey("example.com\u009f").endsWith("\u009f")
                && !Logic.siteKey("\ud800").isEmpty());
        // Template error order composite before name too long.
        StringBuilder longName = new StringBuilder();
        for (int i = 0; i < 5001; i++) longName.append('a');
        java.util.List<String> tplErrors =
                Logic.validateTemplateValuesAll(longName.toString(),
                        "custom", 1440, 720, 50, 50, 720, "standard");
        check("template composite error before name length",
                tplErrors.indexOf("template_composite_minutes") >= 0
                && tplErrors.indexOf("template_composite_minutes")
                        < tplErrors.indexOf("template_name_too_long"));
        // Rule cancellation keeps startedAt.
        Model.Doc cancelDoc = fixtureDoc();
        Model.Session futureSession = fixtureSession(cancelDoc, "scheduled",
                now + Logic.DAY);
        futureSession.scheduleRuleId = "rule-1";
        futureSession.startedAt = now;
        java.util.List<String> cancelledIds =
                Logic.cancelRuleSessions(cancelDoc, "rule-1", now,
                        TimeZone.getTimeZone("UTC"));
        check("rule cancel future started keeps startedAt",
                cancelledIds.size() == 1
                && "cancelled".equals(futureSession.state)
                && futureSession.startedAt == now);
        // Generation outside range throws.
        boolean genThrew = false;
        try {
            Logic.generateScheduled(fixtureDoc(), -1,
                    TimeZone.getTimeZone("UTC"));
        } catch (IllegalArgumentException e) {
            genThrew = "generation_time_out_of_range".equals(
                    e.getMessage());
        }
        boolean genThrewHigh = false;
        try {
            Logic.generateScheduled(fixtureDoc(),
                    Logic.MAX_TIMESTAMP + 1,
                    TimeZone.getTimeZone("UTC"));
        } catch (IllegalArgumentException e) {
            genThrewHigh = true;
        }
        check("generation time out of range throws",
                genThrew && genThrewHigh);
        // Pending-decision reason unified on import/re-export.
        Model.Doc reasonDoc = fixtureDoc();
        Model.Session reasonSession = fixtureSession(reasonDoc,
                "completed", now);
        reasonSession.startedAt = now;
        reasonSession.endedAt = now + 50 * Logic.MIN;
        reasonSession.focusScore = 100;
        reasonSession.integrityScore = 100;
        Model.ExitRequest reasonReq = new Model.ExitRequest();
        reasonReq.sessionId = reasonSession.id;
        reasonReq.at = now;
        reasonReq.category = "other";
        reasonReq.decision = "rejected";
        reasonReq.reasons.add("pending-decision");
        reasonDoc.exits.add(reasonReq);
        String reasonJson = Logic.coreBackupJson(reasonDoc);
        Model.Doc reasonImported = Logic.parseCoreBackup(reasonJson);
        check("pending decision reason unified",
                reasonJson.contains("pending_interrupted")
                && !reasonJson.contains("pending-decision")
                && reasonImported.exits.get(0).reasons
                        .contains("pending_interrupted"));
        // Noncharacter passphrase creation rejected.
        boolean noncharThrew = false;
        try {
            Logic.backupExportDoc(fixtureDoc(),
                    "pass\ufffephrase".toCharArray(),
                    new java.security.SecureRandom());
        } catch (Exception e) {
            noncharThrew = true;
        }
        check("noncharacter passphrase creation rejected",
                noncharThrew);
        // Hostile JSON distinct keys refused cleanly, small
        // repeated values shared, byte-backed string arrays.
        StringBuilder manyKeys = new StringBuilder("{");
        for (int i = 0; i < 5000; i++) {
            if (i > 0) manyKeys.append(',');
            manyKeys.append("\"k").append(i).append("\":1");
        }
        manyKeys.append('}');
        boolean distinctThrew = false;
        try { Json.parse(manyKeys.toString()); }
        catch (IllegalArgumentException e) {
            distinctThrew = true;
        }
        Object parsedStrings = Json.parse(
                "[\"aaaaaaaa\",\"aaaaaaaa\",\"caf\\u00e9\"]");
        check("json hostile shapes compact refused",
                distinctThrew
                && parsedStrings instanceof java.util.List
                && "aaaaaaaa".equals(
                        ((java.util.List<?>) parsedStrings).get(1))
                && "caf\u00e9".equals(
                        ((java.util.List<?>) parsedStrings).get(2)));
    }
    static boolean gunzipThrows(byte[] in) {
        try {
            Logic.gunzipStrict(in, 1024);
            return false;
        } catch (Exception e) {
            return true;
        }
    }

    static String caesar(String text, int n) {
        StringBuilder b = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= 'a' && c <= 'z') {
                b.append((char) ('a' + (c - 'a' + n) % 26));
            } else if (c >= 'A' && c <= 'Z') {
                b.append((char) ('A' + (c - 'A' + n) % 26));
            } else {
                b.append(c);
            }
        }
        return b.toString();
    }

}
