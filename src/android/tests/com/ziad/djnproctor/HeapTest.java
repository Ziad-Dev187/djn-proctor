package com.ziad.djnproctor;

import java.nio.charset.StandardCharsets;

/** Bounded-heap regression: a near-cap document (100k events)
 *  must serialise, parse, export as core backup and re-import
 *  inside the heap run.sh gives it (-Xmx256m). Guards the
 *  streaming event writer and presized buffers against OOM
 *  regressions at the caps. */
public class HeapTest {
    public static void main(String[] args) throws Exception {
        // 23 arrays x 250k one-digit numbers
        // (11.5 MB) OOMed a 128-192 MB heap as boxed values.
        // It must now be refused cleanly by the value cap,
        // and a just-under-cap number document must parse
        // compactly inside this same bounded heap.
        for (int arrays : new int[]{23, 17}) {
            StringBuilder sb = new StringBuilder(
                    arrays * 500_000 + 64);
            sb.append('[');
            for (int a = 0; a < arrays; a++) {
                if (a > 0) sb.append(',');
                sb.append('[');
                for (int i = 0; i < 250_000; i++) {
                    if (i > 0) sb.append(',');
                    sb.append((char) ('0' + (i % 10)));
                }
                sb.append(']');
            }
            sb.append(']');
            byte[] hostile = sb.toString()
                    .getBytes(StandardCharsets.UTF_8);
            sb = null;
            if (arrays == 23 && hostile.length < 11_000_000) {
                throw new IllegalStateException(
                        "hostile shape too small");
            }
            try {
                Object parsed = Json.parseUtf8(hostile);
                if (arrays == 23) {
                    throw new IllegalStateException(
                            "hostile shape parsed: " + parsed);
                }
                java.util.List<?> outer =
                        (java.util.List<?>) parsed;
                java.util.List<?> first =
                        (java.util.List<?>) outer.get(0);
                if (outer.size() != 17
                        || first.size() != 250_000
                        || ((Number) first.get(249_999))
                                .intValue() != 9) {
                    throw new IllegalStateException(
                            "compact numbers lost");
                }
                parsed = null;
            } catch (IllegalArgumentException refused) {
                if (arrays != 23) throw refused;
            }
            hostile = null;
        }
        // Small strings: 18x250k must refuse cleanly by the
        // value cap inside 256m, 17x250k must parse compactly.
        for (int arrays : new int[]{18, 17}) {
            StringBuilder sb = new StringBuilder(arrays * 1000000);
            sb.append('[');
            for (int a = 0; a < arrays; a++) {
                if (a > 0) sb.append(',');
                sb.append('[');
                for (int i = 0; i < 250_000; i++) {
                    if (i > 0) sb.append(',');
                    sb.append("\"a\"");
                }
                sb.append(']');
            }
            sb.append(']');
            byte[] hostile = sb.toString()
                    .getBytes(StandardCharsets.UTF_8);
            sb = null;
            try {
                Object parsed = Json.parseUtf8(hostile);
                if (arrays == 18) {
                    throw new IllegalStateException(
                            "small strings parsed over cap");
                }
                java.util.List<?> outer =
                        (java.util.List<?>) parsed;
                java.util.List<?> first =
                        (java.util.List<?>) outer.get(0);
                if (outer.size() != 17 || first.size() != 250_000
                        || !"a".equals(first.get(249_999))) {
                    throw new IllegalStateException(
                            "compact strings lost");
                }
                parsed = null;
            } catch (IllegalArgumentException refused) {
                if (arrays != 18) throw refused;
            }
            hostile = null;
        }
        // Hostile eight-char strings: 17x250k inside the caps
        // must parse compactly at this heap. Built as bytes
        // directly so construction itself holds one copy.
        {
            byte[] hostile = hostileEightCharStrings();
            Object parsed = Json.parseUtf8(hostile);
            java.util.List<?> outer = (java.util.List<?>) parsed;
            java.util.List<?> first =
                    (java.util.List<?>) outer.get(16);
            if (outer.size() != 17 || first.size() != 250_000
                    || !"aaaaaaaa".equals(first.get(249_999))) {
                throw new IllegalStateException(
                        "eight-char strings lost");
            }
            parsed = null; hostile = null;
        }
        // Mixed kinds: 17x250k alternating distinct eight-char
        // strings and numbers (about 28 MB, inside every other
        // cap) materialises Object[] entries plus one String
        // per element. It must refuse cleanly by the mixed
        // budget at this heap, never by OOM.
        {
            byte[] hostile = hostileMixedStringsNumbers();
            boolean refused = false;
            try {
                Json.parseUtf8(hostile);
            } catch (IllegalArgumentException e) {
                refused = e.getMessage() != null
                        && e.getMessage().contains("mixed");
            }
            hostile = null;
            if (!refused) {
                throw new IllegalStateException(
                        "mixed shape not refused cleanly");
            }
            System.gc();
        }
        // Many-key objects: thousands of 512-key objects with
        // the same keys and repeated small values, inside the
        // caps, must parse at this heap.
        {
            byte[] hostile = hostileManyKeyObjects();
            Object parsed = Json.parseUtf8(hostile);
            java.util.List<?> outer = (java.util.List<?>) parsed;
            java.util.Map<?, ?> last =
                    (java.util.Map<?, ?>) outer.get(5999);
            if (outer.size() != 6000 || last.size() != 512
                    || !"aaaaaaaa".equals(last.get("k511"))) {
                throw new IllegalStateException(
                        "many-key objects lost");
            }
            parsed = null; hostile = null;
        }
        // json-only: the numeric shape alone, for a 128 MiB
        // heap run; the near-cap document below is the 256 MiB
        // run.sh guard and is not claimed at 128 MiB.
        if (args.length > 0 && "json-only".equals(args[0])) {
            System.out.println("heap json ok");
            return;
        }
        Model.Doc d = new Model.Doc();
        Model.Area ar = new Model.Area();
        ar.id = "area-1"; ar.name = "Study"; ar.goal = "Pass";
        d.areas.add(ar);
        d.templates.addAll(Model.builtinTemplates());
        Model.Session s = new Model.Session();
        s.areaId = "area-1"; s.templateId = "builtin-deep";
        s.state = "completed"; s.plannedStart = 1700000000000L;
        s.plannedMinutes = 50; s.startedAt = s.plannedStart;
        s.endedAt = s.plannedStart + 3000000;
        StringBuilder g = new StringBuilder();
        for (int i = 0; i < 1000; i++) g.append('x');
        s.goalText = g.toString();
        s.focusScore = 100; s.integrityScore = 100;
        d.sessions.add(s);
        Logic.appendEvent(d, "session_started", s.id, "late=0",
                s.plannedStart);
        for (int i = 1; i < 99999; i++) {
            Logic.appendEvent(d, "distraction_attempt", s.id,
                    "app=com.example.app" + (i % 100),
                    s.plannedStart + i);
        }
        Logic.appendEvent(d, "session_completed", s.id, "",
                s.endedAt);
        int events = d.events.size();
        String json = d.toJsonString();
        d = null;
        Model.Doc back = Model.Doc.fromJsonString(json);
        json = null;
        if (back.events.size() != events) {
            throw new IllegalStateException("parse lost events");
        }
        Model.Doc[] holder = new Model.Doc[] { back };
        back = null;
        Model.Doc ownedDoc = holder[0]; holder[0] = null;
        byte[] core = Logic.coreBackupBytes(ownedDoc, true);
        ownedDoc = null;
        Model.Doc imp = Logic.parseCoreBackupBytes(core);
        if (imp.events.size() != events) {
            throw new IllegalStateException("import lost events");
        }
        // Quote-heavy 32 MiB document: escaped presize + export
        // self-verify must stay inside the same 256 MiB heap.
        Model.Doc td = new Model.Doc();
        Model.Area ta = new Model.Area();
        ta.id = "area-1"; ta.name = "Study"; ta.goal = "Pass";
        td.areas.add(ta);
        td.templates.addAll(Model.builtinTemplates());
        StringBuilder big = new StringBuilder();
        big.append('x');
        for (int i = 0; i < 99999; i++) big.append('"');
        String bigText = big.toString(); big = null;
        for (int i = 0; i < 170; i++) {
            Model.Session ts = new Model.Session();
            ts.areaId = "area-1"; ts.templateId = "builtin-deep";
            ts.state = "completed"; ts.plannedStart = 1700000000000L + i;
            ts.plannedMinutes = 50; ts.startedAt = ts.plannedStart;
            ts.endedAt = ts.plannedStart + 3000000;
            ts.goalText = bigText; ts.focusScore = 100;
            ts.integrityScore = 100;
            td.sessions.add(ts);
        }
        byte[] plain = td.toJsonBytes();
        if (plain.length < 32 * 1024 * 1024) {
            throw new IllegalStateException("text doc too small");
        }
        java.util.Arrays.fill(plain, (byte) 0); plain = null;
        byte[] exported = Logic.backupExportDoc(td,
                "correct horse battery".toCharArray(),
                new java.security.SecureRandom());
        if (exported.length < 32 * 1024 * 1024) {
            throw new IllegalStateException("export too small");
        }
        exported = null;
        td = null; imp = null; core = null; bigText = null;
        // Distinct Arabic text per session (no shared string to
        // hide behind): save bytes, load bytes, owned export
        // and import must all stay inside the same heap. Each
        // goal is a different 100k-char Arabic text, so the
        // document really holds ~34 MiB of UTF-16 text and
        // serialises to ~34 MiB of UTF-8.
        Model.Doc ad = new Model.Doc();
        Model.Area aa = new Model.Area();
        aa.id = "area-1"; aa.name = "Study"; aa.goal = "Pass";
        ad.areas.add(aa);
        ad.templates.addAll(Model.builtinTemplates());
        for (int i = 0; i < 170; i++) {
            Model.Session as = new Model.Session();
            as.areaId = "area-1"; as.templateId = "builtin-deep";
            as.state = "completed";
            as.plannedStart = 1700000000000L + i;
            as.plannedMinutes = 50;
            as.startedAt = as.plannedStart;
            as.endedAt = as.plannedStart + 3000000;
            StringBuilder ag = new StringBuilder(100000);
            ag.append("\u0647\u062f\u0641").append(i).append(' ');
            while (ag.length() < 100000) {
                ag.append((char) (0x0627
                        + ((i + ag.length()) % 28)));
            }
            as.goalText = ag.toString();
            as.focusScore = 100; as.integrityScore = 100;
            ad.sessions.add(as);
        }
        byte[] saved = ad.toJsonBytes();
        if (saved.length < 32 * 1024 * 1024) {
            throw new IllegalStateException("arabic save too small");
        }
        Model.Doc loaded = Model.Doc.fromJsonBytes(saved);
        if (loaded.sessions.size() != 170
                || loaded.sessions.get(0).goalText.equals(
                        loaded.sessions.get(1).goalText)) {
            throw new IllegalStateException("arabic load lost text");
        }
        saved = null; loaded = null;
        Model.Doc[] aholder = new Model.Doc[] { ad };
        ad = null;
        byte[] aexported = Logic.backupExportDocOwned(aholder,
                "correct horse battery".toCharArray(),
                new java.security.SecureRandom());
        if (aholder[0] != null
                || aexported.length < 32 * 1024 * 1024) {
            throw new IllegalStateException("arabic export bad");
        }
        Model.Doc aimported = Logic.backupImportDoc(aexported,
                "correct horse battery".toCharArray());
        if (aimported.sessions.size() != 170) {
            throw new IllegalStateException("arabic import lost");
        }
        int arabicSessions = aimported.sessions.size();
        long arabicExport = aexported.length;
        aimported = null; aexported = null;
        // CJK three-byte text, 170 x 100k distinct goals: the
        // export that used to fail deterministically (chars*2
        // presize) and the Manage sequence -- live document
        // held beside its snapshot while CSV bytes and the
        // backup are produced from the snapshot -- inside the
        // same 256 MiB heap, twice over.
        long cjkExport = 0;
        int cjkCsv = 0;
        for (int round = 0; round < 2; round++) {
            Model.Doc cd = new Model.Doc();
            Model.Area ca = new Model.Area();
            ca.id = "area-1"; ca.name = "Study"; ca.goal = "Pass";
            cd.areas.add(ca);
            for (int i = 2; i <= 1000; i++) {
                Model.Area x = new Model.Area();
                x.id = "area-" + i; x.name = "Area " + i;
                x.goal = "Goal " + i;
                cd.areas.add(x);
            }
            cd.templates.addAll(Model.builtinTemplates());
            for (int i = cd.templates.size() + 1; i <= 1000; i++) {
                Model.Template t = new Model.Template();
                t.id = "tpl-" + i; t.name = "Template " + i;
                t.kind = "custom"; t.focusMinutes = 50;
                t.breakMinutes = 10; t.strictness = "standard";
                cd.templates.add(t);
            }
            for (int i = 1; i <= 1000; i++) {
                Model.ScheduleRule r = new Model.ScheduleRule();
                r.id = "rule-" + i; r.areaId = "area-1";
                r.templateId = "builtin-deep";
                r.weekdays.add(1); r.startMinuteOfDay = 540;
                r.goalText = "Rule goal " + i;
                cd.rules.add(r);
            }
            for (int i = 0; i < 170; i++) {
                Model.Session cs = new Model.Session();
                cs.areaId = "area-1"; cs.templateId = "builtin-deep";
                cs.state = "completed";
                cs.plannedStart = 1700000000000L + i;
                cs.plannedMinutes = 50;
                cs.startedAt = cs.plannedStart;
                cs.endedAt = cs.plannedStart + 3000000;
                StringBuilder cg = new StringBuilder(100000);
                cg.append("\u76ee\u6807").append(i).append(' ');
                while (cg.length() < 100000) {
                    cg.append((char) (0x4e00
                            + ((i * 131 + cg.length()) % 2000)));
                }
                cs.goalText = cg.toString();
                cs.focusScore = 100; cs.integrityScore = 100;
                cd.sessions.add(cs);
            }
            // Live + snapshot together, as Manage holds them.
            Model.Doc snapshot = Model.copyDoc(cd);
            byte[] csv = Logic.csvBytes(snapshot, 0,
                    Long.MAX_VALUE,
                    new java.util.function.Function<Long, String>() {
                        @Override public String apply(Long ms) {
                            return "t" + ms;
                        }
                    },
                    new java.util.function.Function<Model.Session,
                            String>() {
                        @Override public String apply(
                                Model.Session s2) {
                            return "Study";
                        }
                    },
                    new java.util.function.Function<Model.Session,
                            String>() {
                        @Override public String apply(
                                Model.Session s2) {
                            return "Deep";
                        }
                    });
            cjkCsv = csv.length;
            if (cjkCsv < 48 * 1024 * 1024) {
                throw new IllegalStateException("cjk csv too small");
            }
            csv = null;
            Model.Doc[] cholder = new Model.Doc[] { snapshot };
            snapshot = null;
            byte[] cexported = Logic.backupExportDocOwned(cholder,
                    "correct horse battery".toCharArray(),
                    new java.security.SecureRandom());
            cjkExport = cexported.length;
            if (cjkExport < 48 * 1024 * 1024) {
                throw new IllegalStateException("cjk export bad");
            }
            cd = null;
            Model.Doc cimported = Logic.backupImportDoc(cexported,
                    "correct horse battery".toCharArray());
            if (cimported.sessions.size() != 170
                    || cimported.sessions.get(0).goalText.length()
                            != 100000) {
                throw new IllegalStateException("cjk import lost");
            }
            cimported = null; cexported = null;
        }
        // Arabic CSV at the same size, live + snapshot.
        Model.Doc rd = new Model.Doc();
        Model.Area ra = new Model.Area();
        ra.id = "area-1"; ra.name = "Study"; ra.goal = "Pass";
        rd.areas.add(ra);
        rd.templates.addAll(Model.builtinTemplates());
        for (int i = 0; i < 170; i++) {
            Model.Session rs = new Model.Session();
            rs.areaId = "area-1"; rs.templateId = "builtin-deep";
            rs.state = "completed";
            rs.plannedStart = 1700000000000L + i;
            rs.plannedMinutes = 50;
            rs.startedAt = rs.plannedStart;
            rs.endedAt = rs.plannedStart + 3000000;
            StringBuilder rg = new StringBuilder(100000);
            rg.append("\u0647\u062f\u0641").append(i).append(' ');
            while (rg.length() < 100000) {
                rg.append((char) (0x0627
                        + ((i + rg.length()) % 28)));
            }
            rs.goalText = rg.toString();
            rs.focusScore = 100; rs.integrityScore = 100;
            rd.sessions.add(rs);
        }
        Model.Doc rsnapshot = Model.copyDoc(rd);
        byte[] arabicCsv = Logic.csvBytes(rsnapshot, 0,
                Long.MAX_VALUE,
                new java.util.function.Function<Long, String>() {
                    @Override public String apply(Long ms) {
                        return "t" + ms;
                    }
                },
                new java.util.function.Function<Model.Session,
                        String>() {
                    @Override public String apply(Model.Session s2) {
                        return "Study";
                    }
                },
                new java.util.function.Function<Model.Session,
                        String>() {
                    @Override public String apply(Model.Session s2) {
                        return "Deep";
                    }
                });
        if (arabicCsv.length < 32 * 1024 * 1024) {
            throw new IllegalStateException("arabic csv too small");
        }
        int arabicCsvLen = arabicCsv.length;
        arabicCsv = null; rsnapshot = null; rd = null;
        // Near-cap backup: 660 sessions with 100k goals export
        // and re-import inside this heap, in place, with no
        // second plaintext copy beside the parsed document.
        int nearCapExport = 0;
        {
            Model.Doc nd = new Model.Doc();
            Model.Area na = new Model.Area();
            na.id = "area-1"; na.name = "Study"; na.goal = "Pass";
            nd.areas.add(na);
            nd.templates.addAll(Model.builtinTemplates());
            for (int i = 0; i < 660; i++) {
                Model.Session ns = new Model.Session();
                ns.areaId = "area-1";
                ns.templateId = "builtin-deep";
                ns.state = "completed";
                ns.plannedStart = 1700000000000L + i;
                ns.plannedMinutes = 50;
                ns.startedAt = ns.plannedStart;
                ns.endedAt = ns.plannedStart + 3000000;
                StringBuilder ng = new StringBuilder(100000);
                ng.append("goal").append(i).append(' ');
                while (ng.length() < 100000) {
                    ng.append((char) ('a'
                            + ((i + ng.length()) % 26)));
                }
                ns.goalText = ng.toString();
                ns.focusScore = 100; ns.integrityScore = 100;
                nd.sessions.add(ns);
            }
            Model.Doc[] nholder = new Model.Doc[] { nd };
            nd = null;
            System.gc();
            byte[] nexported = Logic.backupExportDocOwned(nholder,
                    "correct horse battery".toCharArray(),
                    new java.security.SecureRandom());
            nearCapExport = nexported.length;
            if (nearCapExport < 66_000_000) {
                throw new IllegalStateException(
                        "near-cap export too small "
                                + nearCapExport);
            }
            System.gc();
            Model.Doc nimported = Logic.backupImportDoc(nexported,
                    "correct horse battery".toCharArray());
            if (nimported.sessions.size() != 660
                    || nimported.sessions.get(659).goalText
                            .length() != 100000
                    || !nimported.sessions.get(659).goalText
                            .startsWith("goal659 ")) {
                throw new IllegalStateException(
                        "near-cap import lost");
            }
            nimported = null; nexported = null;
        }
        // Composite caps together: 1000 areas, 1000 templates,
        // 1000 rules, 30k sessions, 100k events and 30k exits
        // in one backup file, exported, re-imported, saved in
        // the local form and reloaded inside this heap.
        int compositeExport = 0;
        {
            Model.Doc cd = new Model.Doc();
            Model.Area ca = new Model.Area();
            ca.id = "area-1"; ca.name = "Study"; ca.goal = "Pass";
            cd.areas.add(ca);
            for (int i = 2; i <= 1000; i++) {
                Model.Area x = new Model.Area();
                x.id = "area-" + i; x.name = "Area " + i;
                x.goal = "Goal " + i;
                cd.areas.add(x);
            }
            cd.templates.addAll(Model.builtinTemplates());
            for (int i = cd.templates.size() + 1; i <= 1000; i++) {
                Model.Template t = new Model.Template();
                t.id = "tpl-" + i; t.name = "Template " + i;
                t.kind = "custom"; t.focusMinutes = 50;
                t.breakMinutes = 10; t.strictness = "standard";
                cd.templates.add(t);
            }
            for (int i = 1; i <= 1000; i++) {
                Model.ScheduleRule r = new Model.ScheduleRule();
                r.id = "rule-" + i; r.areaId = "area-1";
                r.templateId = "builtin-deep";
                r.weekdays.add(1); r.startMinuteOfDay = 540;
                r.goalText = "Rule goal " + i;
                cd.rules.add(r);
            }
            StringBuilder cg = new StringBuilder();
            for (int i = 0; i < 135; i++) {
                cg.append((char) ('a' + i % 26));
            }
            String compositeGoal = cg.toString();
            long compositeBase = 1700000000000L;
            for (int i = 0; i < 30000; i++) {
                Model.Session cs = new Model.Session();
                cs.areaId = "area-1";
                cs.templateId = "builtin-deep";
                cs.state = "completed";
                cs.plannedStart = compositeBase + i * 1000L;
                cs.plannedMinutes = 50;
                cs.startedAt = cs.plannedStart;
                cs.endedAt = cs.plannedStart + 3000000;
                cs.goalText = compositeGoal;
                cd.sessions.add(cs);
            }
            for (int i = 0; i < 70000; i++) {
                Logic.appendEvent(cd, "distraction_attempt",
                        cd.sessions.get(i % 30000).id,
                        "app=com.example.app",
                        compositeBase + i);
            }
            for (int i = 0; i < 30000; i++) {
                Logic.appendEvent(cd, "session_completed",
                        cd.sessions.get(i).id, "",
                        compositeBase + 100000L + i);
            }
            for (int i = 0; i < 30000; i++) {
                Model.ExitRequest cr = new Model.ExitRequest();
                cr.sessionId = cd.sessions.get(i).id;
                cr.category = "health";
                cr.reasonText = "reason text here";
                cr.decision = "rejected";
                cr.decidedBy = "local";
                cr.at = compositeBase + i;
                cd.exits.add(cr);
            }
            if (cd.areas.size() != 1000
                    || cd.templates.size() != 1000
                    || cd.rules.size() != 1000
                    || cd.sessions.size() != 30000
                    || cd.events.size() != 100000
                    || cd.exits.size() != 30000) {
                throw new IllegalStateException(
                        "composite shape " + cd.sessions.size()
                        + "/" + cd.events.size()
                        + "/" + cd.exits.size());
            }
            Model.Doc[] cholder = new Model.Doc[] { cd };
            cd = null;
            System.gc();
            byte[] cexported = Logic.backupExportDocOwned(cholder,
                    "correct horse battery".toCharArray(),
                    new java.security.SecureRandom());
            compositeExport = cexported.length;
            if (compositeExport < 60_000_000) {
                throw new IllegalStateException(
                        "composite export too small "
                                + compositeExport);
            }
            System.gc();
            Model.Doc cimported = Logic.backupImportDoc(cexported,
                    "correct horse battery".toCharArray());
            if (cimported.areas.size() != 1000
                    || cimported.templates.size() != 1000
                    || cimported.rules.size() != 1000
                    || cimported.sessions.size() != 30000
                    || cimported.events.size() != 100000
                    || cimported.exits.size() != 30000) {
                throw new IllegalStateException(
                        "composite import lost "
                        + cimported.sessions.size() + "/"
                        + cimported.events.size() + "/"
                        + cimported.exits.size());
            }
            cexported = null;
            System.gc();
            // The full composite also saves and reloads in the
            // local form inside this heap, under the local
            // save ceiling.
            long estimate = Logic.estimateDocBytes(cimported);
            if (estimate > Logic.DOC_MAX_SAVE_BYTES) {
                throw new IllegalStateException(
                        "composite local estimate over ceiling "
                                + estimate);
            }
            byte[] local = cimported.toJsonBytes();
            if (local.length != estimate
                    || local.length > Logic.DOC_MAX_SAVE_BYTES) {
                throw new IllegalStateException(
                        "composite local size " + local.length
                                + " estimate " + estimate);
            }
            cimported = null;
            System.gc();
            Model.Doc localBack = Model.Doc.fromJsonBytes(local);
            local = null;
            if (localBack.areas.size() != 1000
                    || localBack.templates.size() != 1000
                    || localBack.rules.size() != 1000
                    || localBack.sessions.size() != 30000
                    || localBack.events.size() != 100000
                    || localBack.exits.size() != 30000) {
                throw new IllegalStateException(
                        "composite local reload lost");
            }
            localBack = null;
        }
        System.out.println("heap ok events=" + events
                + " textExport=" + arabicExport
                + " arabicSessions=" + arabicSessions
                + " cjkExport=" + cjkExport
                + " cjkCsv=" + cjkCsv
                + " arabicCsv=" + arabicCsvLen
                + " nearCapExport=" + nearCapExport
                + " compositeExport=" + compositeExport);
    }

    private static int put(byte[] out, int at, String text) {
        for (int i = 0; i < text.length(); i++) {
            out[at++] = (byte) text.charAt(i);
        }
        return at;
    }
    private static byte[] hostileEightCharStrings() {
        int arrayLen = 2 + 250_000 * 10 + 249_999;
        byte[] out = new byte[2 + 17 * arrayLen + 16];
        int at = 0;
        out[at++] = '[';
        for (int a = 0; a < 17; a++) {
            if (a > 0) out[at++] = ',';
            out[at++] = '[';
            for (int i = 0; i < 250_000; i++) {
                if (i > 0) out[at++] = ',';
                at = put(out, at, "\"aaaaaaaa\"");
            }
            out[at++] = ']';
        }
        out[at++] = ']';
        if (at != out.length) {
            throw new IllegalStateException("hostile length");
        }
        return out;
    }
    private static byte[] hostileMixedStringsNumbers() {
        int arrayLen = 2 + 125_000 * 12 + 124_999;
        byte[] out = new byte[2 + 17 * arrayLen + 16];
        int at = 0;
        int counter = 0;
        out[at++] = '[';
        for (int a = 0; a < 17; a++) {
            if (a > 0) out[at++] = ',';
            out[at++] = '[';
            for (int i = 0; i < 125_000; i++) {
                if (i > 0) out[at++] = ',';
                out[at++] = '"';
                int v = counter++;
                char[] digits = new char[8];
                for (int k = 7; k >= 0; k--) {
                    int d = v % 36;
                    digits[k] = (char) (d < 10 ? '0' + d
                            : 'a' + d - 10);
                    v /= 36;
                }
                for (int k = 0; k < 8; k++) {
                    out[at++] = (byte) digits[k];
                }
                out[at++] = '"';
                out[at++] = ',';
                out[at++] = '7';
            }
            out[at++] = ']';
        }
        out[at++] = ']';
        if (at != out.length) {
            throw new IllegalStateException(
                    "mixed length " + at + "/" + out.length);
        }
        return out;
    }
    private static byte[] hostileManyKeyObjects() {
        int objectLen = 9107;
        byte[] out = new byte[2 + 6000 * objectLen + 5999];
        int at = 0;
        out[at++] = '[';
        for (int o = 0; o < 6000; o++) {
            if (o > 0) out[at++] = ',';
            out[at++] = '{';
            for (int k = 0; k < 512; k++) {
                if (k > 0) out[at++] = ',';
                at = put(out, at, "\"k");
                at = put(out, at, Integer.toString(k));
                at = put(out, at, "\":\"aaaaaaaa\"");
            }
            out[at++] = '}';
        }
        out[at++] = ']';
        if (at != out.length) {
            throw new IllegalStateException(
                    "many-key length " + at + "/" + out.length);
        }
        return out;
    }
}
