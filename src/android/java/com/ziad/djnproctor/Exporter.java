package com.ziad.djnproctor;

import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.pdf.PdfDocument;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;

/** CSV and PDF export of records. PDF is a plain printable proctor
 *  record: seal header, session table, scores, closing line.
 *  No charts that need colour to read. */
final class Exporter {
    private Exporter() {}

    private static String fit(Paint paint, String text, float width) {
        String clean = Logic.pdfLine(text, 100000);
        if (paint.measureText(clean) <= width) return clean;
        String ellipsis = "\u2026";
        float avail = Math.max(0, width - paint.measureText(ellipsis));
        int n = paint.breakText(clean, true, avail, null);
        if (n > 0 && Character.isHighSurrogate(clean.charAt(n - 1))) {
            n--;
        }
        return clean.substring(0, Math.max(0, n)) + ellipsis;
    }

    /** CSV from a caller-made snapshot, generated off the UI thread. */
    static String csv(final Model.Doc doc, long from, long to) {
        final java.util.Map<String, Model.Area> areas =
                new java.util.HashMap<String, Model.Area>(
                        Math.max(16, doc.areas.size() * 2));
        for (Model.Area a : doc.areas) {
            areas.put(Logic.normalizeGuidId(a.id), a);
        }
        final java.util.Map<String, Model.Template> templates =
                new java.util.HashMap<String, Model.Template>(
                        Math.max(16, doc.templates.size() * 2));
        for (Model.Template t : doc.templates) {
            templates.put(Logic.normalizeGuidId(t.id), t);
        }
        java.util.function.Function<Model.Session, String> areaName =
                new java.util.function.Function<Model.Session, String>() {
                    @Override public String apply(Model.Session s) {
                        Model.Area a = areas.get(
                                Logic.normalizeGuidId(s.areaId));
                        return a != null && a.name != null
                                && !a.name.trim().isEmpty()
                                ? a.name
                                : L.s("\u0645\u062c\u0627\u0644 \u0645\u062d\u0630\u0648\u0641",
                                        "Deleted area");
                    }
                };
        java.util.function.Function<Model.Session, String> templateName =
                new java.util.function.Function<Model.Session, String>() {
                    @Override public String apply(Model.Session s) {
                        return L.templateName(templates.get(
                                Logic.normalizeGuidId(s.templateId)));
                    }
                };
        if (Logic.csvEstimateBytes(doc, from, to, areaName, templateName)
                > Logic.MAX_BACKUP_BYTES) {
            throw new IllegalStateException("csv too large");
        }
        return Logic.csv(doc, from, to,
                new java.util.function.Function<Long, String>() {
                    @Override public String apply(Long ms) {
                        return Engine.fmtDateTimeSeconds(ms);
                    }
                }, areaName, templateName);
    }

    /** CSV bytes (BOM included) straight from the snapshot:
     *  no String, getBytes or BOM copy beside the document. */
    static byte[] csvBytes(final Model.Doc doc, long from, long to) {
        final java.util.Map<String, Model.Area> areas =
                new java.util.HashMap<String, Model.Area>(
                        Math.max(16, doc.areas.size() * 2));
        for (Model.Area a : doc.areas) {
            areas.put(Logic.normalizeGuidId(a.id), a);
        }
        final java.util.Map<String, Model.Template> templates =
                new java.util.HashMap<String, Model.Template>(
                        Math.max(16, doc.templates.size() * 2));
        for (Model.Template t : doc.templates) {
            templates.put(Logic.normalizeGuidId(t.id), t);
        }
        java.util.function.Function<Model.Session, String> areaName =
                new java.util.function.Function<Model.Session, String>() {
                    @Override public String apply(Model.Session s) {
                        Model.Area a = areas.get(
                                Logic.normalizeGuidId(s.areaId));
                        return a != null && a.name != null
                                && !a.name.trim().isEmpty()
                                ? a.name
                                : L.s("\u0645\u062c\u0627\u0644 \u0645\u062d\u0630\u0648\u0641",
                                        "Deleted area");
                    }
                };
        java.util.function.Function<Model.Session, String> templateName =
                new java.util.function.Function<Model.Session, String>() {
                    @Override public String apply(Model.Session s) {
                        return L.templateName(templates.get(
                                Logic.normalizeGuidId(s.templateId)));
                    }
                };
        if (Logic.csvEstimateBytes(doc, from, to, areaName, templateName)
                > Logic.MAX_BACKUP_BYTES) {
            throw new IllegalStateException("csv too large");
        }
        return Logic.csvBytes(doc, from, to,
                new java.util.function.Function<Long, String>() {
                    @Override public String apply(Long ms) {
                        return Engine.fmtDateTimeSeconds(ms);
                    }
                }, areaName, templateName);
    }

    /** Takes a document snapshot (deep copy made by the caller) so
     *  background rendering never iterates the live document. */
    static byte[] pdf(Model.Doc doc, long chainBrokenSeq,
                      long from, long to, String heading) throws Exception {
        return pdf(doc, chainBrokenSeq,
                Logic.chainState(false, chainBrokenSeq),
                from, to, heading);
    }
    static byte[] pdf(Model.Doc doc, long chainBrokenSeq,
                      String chainState,
                      long from, long to, String heading) throws Exception {
        if (Logic.pdfEstimateBytes(doc, from, to)
                > Logic.MAX_BACKUP_BYTES) {
            throw new IllegalStateException("pdf too large");
        }
        List<Model.Session> rows = new ArrayList<Model.Session>(
                Math.min(doc.sessions.size(), 30000));
        for (Model.Session s : doc.sessions) {
            if (s.plannedStart >= from && s.plannedStart < to) rows.add(s);
        }
        java.util.Collections.sort(rows, new java.util.Comparator<Model.Session>() {
            @Override public int compare(Model.Session a, Model.Session b) {
                return Long.compare(a.plannedStart, b.plannedStart);
            }
        });
        Logic.EventIndex pdfIdx = Logic.indexEvents(doc);
        Logic.Report rep = Logic.report(pdfIdx, doc, from, to);

        PdfDocument pdf = new PdfDocument();
        try {
            int pageW = 595, pageH = 842; // A4 at 72dpi
            Paint ink = new Paint(Paint.ANTI_ALIAS_FLAG);
            ink.setColor(Color.rgb(20, 27, 46));
            Paint gold = new Paint(Paint.ANTI_ALIAS_FLAG);
            gold.setColor(Color.rgb(201, 162, 39));
            Paint muted = new Paint(Paint.ANTI_ALIAS_FLAG);
            muted.setColor(Color.rgb(90, 100, 120));

            int pageNo = 1;
            PdfDocument.Page page = pdf.startPage(
                    new PdfDocument.PageInfo.Builder(pageW, pageH, pageNo).create());
            Canvas c = page.getCanvas();
            float y = 56;
            // seal: gold ring with clock hands
            gold.setStyle(Paint.Style.STROKE);
            gold.setStrokeWidth(3);
            c.drawCircle(72, y + 6, 26, gold);
            gold.setStrokeWidth(2);
            c.drawCircle(72, y + 6, 20, gold);
            c.drawLine(72, y + 6, 72, y - 8, gold);
            c.drawLine(72, y + 6, 84, y + 12, gold);
            ink.setTextSize(22);
            ink.setFakeBoldText(true);
            c.drawText("Djn Proctor", 112, y, ink);
            ink.setFakeBoldText(false);
            ink.setTextSize(13);
            muted.setTextSize(12);
            c.drawText(fit(muted, heading, pageW - 112 - 48), 112, y + 20, muted);
            c.drawText(Engine.fmtDateTime(from) + "  —  " + Engine.fmtDateTime(to - 1),
                    112, y + 38, muted);
            y += 72;
            gold.setStrokeWidth(1.5f);
            c.drawLine(48, y, pageW - 48, y, gold);
            y += 26;

            ink.setTextSize(12.5f);
            String summary = L.s("مخطط ", "Planned ") + rep.planned
                    + L.s(" · اكتمل ", " · completed ") + rep.completed
                    + L.s(" · انقطع ", " · broken ") + rep.broken
                    + L.s(" · فات ", " · missed ") + rep.missed
                    + L.s(" · تركيز ", " · focus ") + rep.focusMinutes
                    + L.s(" دقيقة · محاولات ", " min · attempts ") + rep.attempts;
            c.drawText(fit(ink, summary, pageW - 96), 48, y, ink);
            y += 18;
            if (rep.avgFocus >= 0 || rep.avgIntegrity >= 0) {
                StringBuilder avg = new StringBuilder();
                if (rep.avgFocus >= 0) {
                    avg.append(L.s("متوسط التركيز ", "Average focus "))
                       .append(Math.round(rep.avgFocus));
                }
                if (rep.avgIntegrity >= 0) {
                    if (avg.length() > 0) avg.append(" · ");
                    avg.append(L.s("متوسط النزاهة ", "Average integrity "))
                       .append(Math.round(rep.avgIntegrity));
                }
                c.drawText(fit(ink, avg.toString(), pageW - 96), 48, y, ink);
                y += 18;
            }
            y += 10;

            // table header
            float[] cols = {48, 150, 262, 330, 392, 452, 505};
            String[] heads = {
                L.s("المخطط", "Planned"), L.s("المجال", "Area"),
                L.s("الحالة", "State"), L.s("التركيز", "Focus"),
                L.s("المحاولات", "Attempts"), L.s("تركيز", "Score F"),
                L.s("نزاهة", "Score I")};
            ink.setFakeBoldText(true);
            ink.setTextSize(11);
            for (int i = 0; i < heads.length; i++) {
                float w = (i + 1 < cols.length ? cols[i + 1]
                        : pageW - 48) - cols[i] - 4;
                c.drawText(fit(ink, heads[i], w), cols[i], y, ink);
            }
            ink.setFakeBoldText(false);
            y += 8;
            muted.setStrokeWidth(0.7f);
            muted.setStyle(Paint.Style.STROKE);
            c.drawLine(48, y, pageW - 48, y, muted);
            muted.setStyle(Paint.Style.FILL);
            y += 18;

            java.util.Map<String, Model.Area> areasById =
                    new java.util.HashMap<String, Model.Area>(
                            Math.max(16, doc.areas.size() * 2));
            for (Model.Area a : doc.areas) areasById.put(a.id, a);
            Logic.EventIndex idx = pdfIdx;
            ink.setTextSize(11);
            for (Model.Session s : rows) {
                if (y > pageH - 90) {
                    pdf.finishPage(page);
                    pageNo++;
                    page = pdf.startPage(new PdfDocument.PageInfo.Builder(
                            pageW, pageH, pageNo).create());
                    c = page.getCanvas();
                    y = 64;
                }
                Model.Area area = areasById.get(s.areaId);
                String[] cells = {
                    Engine.fmtDateTime(s.plannedStart),
                    area != null ? area.name : "",
                    L.stateName(s.state),
                    Logic.focusMinutesRounded(s.focusElapsedMs)
                            + "/" + s.plannedMinutes + L.s("د", "m"),
                    Integer.toString(idx.of(s.id).count("distraction_attempt")),
                    s.focusScore == null ? "—" : s.focusScore.toString(),
                    s.integrityScore == null ? "—" : s.integrityScore.toString()
                };
                for (int i = 0; i < cells.length; i++) {
                    float w = (i + 1 < cols.length ? cols[i + 1]
                            : pageW - 48) - cols[i] - 4;
                    c.drawText(fit(ink, Ui.clean(cells[i]), w),
                            cols[i], y, ink);
                }
                y += 15;
                if (s.goalText != null && !s.goalText.isEmpty()) {
                    muted.setTextSize(10);
                    c.drawText(fit(muted, "    " + Ui.clean(s.goalText),
                            pageW - 96), 48, y, muted);
                    y += 14;
                }
                if (s.doneCount != null && !s.doneCount.isEmpty()) {
                    muted.setTextSize(10);
                    c.drawText(fit(muted, "    " + L.s("أُنجز: ", "done: ")
                            + Ui.clean(s.doneCount + " " + s.doneUnit),
                            pageW - 96), 48, y, muted);
                    y += 14;
                }
            }
            if (rows.isEmpty()) {
                c.drawText(L.s("لا جلسات في هذه الفترة.", "No sessions in this period."), 48, y, ink);
                y += 18;
            }
            // Footer stays inside the page: break before it when the
            // closing block would cross the bottom margin.
            if (y + 16 + 24 + 18 > pageH - 48) {
                pdf.finishPage(page);
                pageNo++;
                page = pdf.startPage(new PdfDocument.PageInfo.Builder(
                        pageW, pageH, pageNo).create());
                c = page.getCanvas();
                y = 64;
            }
            y += 16;
            gold.setStyle(Paint.Style.STROKE);
            c.drawLine(48, y, pageW - 48, y, gold);
            y += 24;
            ink.setTextSize(12);
            ink.setFakeBoldText(true);
            c.drawText(L.s("المحضر قائم كما كُتب. — المراقب",
                    "The record stands as written. — Djn Proctor"), 48, y, ink);
            ink.setFakeBoldText(false);
            muted.setTextSize(10);
            c.drawText(L.s("أُنشئ على الجهاز. سلسلة سجل النزاهة: ",
                            "Generated on-device. Integrity log chain: ")
                    + ("broken".equals(chainState)
                            ? L.s("مكسورة عند الحدث ", "BROKEN at event ")
                                    + chainBrokenSeq
                            : "verifying".equals(chainState)
                            ? L.s("فحصها جارٍ ولم تثبت سلامتها بعد",
                                    "verification still running; intactness not yet proven")
                            : L.s("سليمة (", "intact (") + doc.events.size()
                                    + L.s(" حدثًا)", " events)")),
                    48, y + 18, muted);
            pdf.finishPage(page);
            ByteArrayOutputStream out = new ByteArrayOutputStream(
                    (int) Math.min(8_388_608L, Math.max(65536L,
                            Logic.pdfEstimateBytes(doc, from, to))));
            pdf.writeTo(out);
            return out.toByteArray();
        } finally {
            pdf.close();
        }
    }

}
