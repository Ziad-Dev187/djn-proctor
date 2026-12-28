using System.Globalization;
using DjnProctor.Core;
using PdfSharp.Drawing;
using PdfSharp.Pdf;

namespace DjnProctor.App;

/// Plain printable proctor record: header with seal, session table, scores.
/// Headings and summary follow the UI language. PDFsharp has no Arabic
/// shaping or bidi, so Arabic text is shaped to presentation forms and
/// put in visual order by Core (ArabicPdfText) before drawing; the CSV
/// export remains the exact-text record, and the export UI says so.
public static class Pdf
{
    private static string Shape(string text) => ArabicPdfText.Shape(text);

    public static void ExportPdf(List<Session> sessions,
        Dictionary<string, string> areaNames, string path,
        long fromMs, long toMs, string title,
        List<IntegrityEvent>? events = null)
    {
        using var doc = new PdfDocument();
        doc.Info.Title = Validation.StripBidi(title);
        var page = doc.AddPage();
        var gfx = XGraphics.FromPdfPage(page);
        try
        {
        var navy = XColor.FromArgb(14, 22, 38); var gold = XColor.FromArgb(201, 162, 39);
        var titleFont = new XFont("Arial", 18, XFontStyleEx.Bold);
        var font = new XFont("Arial", 10); var small = new XFont("Arial", 8.5);
        var bold = new XFont("Arial", 10, XFontStyleEx.Bold);
        double margin = 48;
        double contentW = page.Width.Point - 2 * margin;

        // Logical-order wrapping by measured width; shaping happens
        // per finished line, never before the split, so mixed
        // Arabic/Latin/digit words keep their order.
        List<string> WrapLine(string text, XFont f, double maxWidth)
        {
            var lines = new List<string>();
            string current = "";
            void Push(string line) { if (line.Length > 0) lines.Add(line); }
            // A single word wider than the column is cut by text
            // element (never inside a surrogate pair or before a
            // combining mark) into pieces that each fit.
            IEnumerable<string> Pieces(string word)
            {
                if (gfx.MeasureString(Shape(word), f).Width <= maxWidth)
                {
                    yield return word;
                    yield break;
                }
                // Grapheme clusters: ZWJ emoji,
                // flags, modifiers, combining marks never
                // split across pieces.
                var elements = TextUtil.GraphemeClusters(word)
                    .Select(c => word.Substring(
                        c.Start, c.Length)).ToList();
                string piece = "";
                foreach (string element in elements)
                {
                    string candidate = piece + element;
                    if (piece.Length > 0
                        && gfx.MeasureString(Shape(candidate), f).Width
                            > maxWidth)
                    {
                        yield return piece;
                        piece = element;
                    }
                    else piece = candidate;
                }
                if (piece.Length > 0) yield return piece;
            }
            foreach (string word in text.Split(' ',
                         StringSplitOptions.RemoveEmptyEntries))
            foreach (string piece in Pieces(word))
            {
                string candidate = current.Length == 0
                    ? piece : current + " " + piece;
                if (gfx.MeasureString(Shape(candidate), f).Width
                        <= maxWidth || current.Length == 0)
                    current = candidate;
                else { Push(current); current = piece; }
            }
            Push(current);
            if (lines.Count == 0) lines.Add("");
            return lines;
        }

        double y = margin;
        // seal: gold ring + clock hands
        var goldPen = new XPen(gold, 2.5);
        var navyBrush = new XSolidBrush(navy);
        gfx.DrawEllipse(goldPen, 48, y - 6, 44, 44);
        gfx.DrawLine(goldPen, 70, y + 16, 70, y + 2);
        gfx.DrawLine(goldPen, 70, y + 16, 82, y + 22);
        // Arabic record: title/summary/closing right-align
        // to the content edge; English stays left.
        double AlignedX(string shaped, XFont f, double left) =>
            PdfTableLayout.TextX(left, contentW - (left - margin),
                gfx.MeasureString(shaped, f).Width, L.Ar);
        gfx.DrawString("Djn Proctor", titleFont, navyBrush, 106, y + 14);
        string subtitle = Shape(title) + "  ·  "
            + DateTime.Now.ToString("yyyy-MM-dd",
                CultureInfo.InvariantCulture);
        gfx.DrawString(subtitle, font, XBrushes.Gray,
            L.Ar ? AlignedX(subtitle, font, 106) : 106, y + 32);
        y += 64;
        var report = Reports.Build(sessions, fromMs, toMs, events);
        string Avg(double? v) => v?.ToString("0.0",
            CultureInfo.InvariantCulture) ?? "-";
        string summary = L.T(
            $"مخططة {report.Planned} · اكتملت {report.Completed} · انقطعت {report.Broken} · فاتت {report.Missed} · محاولات {report.DistractionAttempts} · تركيز {report.FocusMinutes} دقيقة · متوسط التركيز {Avg(report.AverageFocusScore)} · متوسط النزاهة {Avg(report.AverageIntegrityScore)}",
            $"Planned {report.Planned} · Completed {report.Completed} · Broken {report.Broken} · Missed {report.Missed} · Attempts {report.DistractionAttempts} · Focus {report.FocusMinutes} min · Avg focus {Avg(report.AverageFocusScore)} · Avg integrity {Avg(report.AverageIntegrityScore)}");
        foreach (string part in WrapLine(summary, font, contentW))
        {
            string shaped = Shape(part);
            gfx.DrawString(shaped, font, XBrushes.Black,
                AlignedX(shaped, font, margin), y);
            y += 16;
        }
        y += 8;
        string[] heads = L.Ar
            ? new[] { "التاريخ", "المجال", "الحالة", "دقائق", "محاولات", "تركيز", "نزاهة" }
            : new[] { "Date", "Area", "State", "Min", "Attempts", "Focus", "Integrity" };
        // Logical column widths; Arabic lays the first
        // logical column (date) at the right edge and reads
        // right-to-left, English left-to-right.
        double[] widths = PdfTableLayout.FitWidths(
            new double[] { 102, 150, 90, 40, 60, 40, 47 },
            contentW);
        double[] xs = PdfTableLayout.ColumnLefts(
            page.Width.Point, margin, widths, L.Ar);
        double ColWidth(int i) => widths[i] - 4;
        double CellX(int i, string shaped, XFont f) =>
            PdfTableLayout.TextX(xs[i], ColWidth(i),
                gfx.MeasureString(shaped, f).Width, L.Ar);
        void DrawHeader()
        {
            for (int i = 0; i < heads.Length; i++)
            {
                string shaped = Shape(heads[i]);
                gfx.DrawString(shaped, bold, XBrushes.Black,
                    CellX(i, shaped, bold), y);
            }
            y += 6;
            gfx.DrawLine(XPens.Gray, margin, y, page.Width.Point - margin, y);
            y += 16;
        }
        DrawHeader();
        // Attempts aggregate once over the log, never a
        // rescan per session row.
        var attemptsBySession = events is null ? null
            : Scoring.AttemptsBySession(events);
        foreach (var s in sessions
                     .Where(s => s.PlannedStart >= fromMs && s.PlannedStart < toMs)
                     .OrderBy(s => s.PlannedStart))
        {
            string area = L.AreaName(
                areaNames.GetValueOrDefault(
                    Validation.NormalizedIdKey(s.AreaId), ""));
            string[] row =
            {
                Time.Fmt(s.PlannedStart), area, L.StateName(s.State),
                s.PlannedMinutes.ToString(CultureInfo.InvariantCulture),
                (attemptsBySession is null ? s.DistractionAttempts
                    : attemptsBySession.GetValueOrDefault(
                        Validation.NormalizedIdKey(s.Id)))
                    .ToString(CultureInfo.InvariantCulture),
                s.FocusScore?.ToString(CultureInfo.InvariantCulture) ?? "-",
                s.IntegrityScore?.ToString(CultureInfo.InvariantCulture) ?? "-",
            };
            // Cells wrap by measured column width and the row grows;
            // a fixed character count no longer truncates names.
            var wrapped = row.Select((c, i) =>
                WrapLine(c, small, ColWidth(i))).ToArray();
            // A row taller than the remaining page (or than a whole
            // page) is drawn in slices across pages; no line is
            // drawn off-page or dropped.
            int totalLines = Math.Max(1, wrapped.Max(w => w.Count));
            int drawn = 0;
            while (drawn < totalLines)
            {
                double available = page.Height.Point - 70 - y;
                int fit = (int)(available / 12);
                if (fit < 1)
                {
                    page = doc.AddPage();
                    gfx.Dispose();
                    gfx = XGraphics.FromPdfPage(page);
                    y = 56;
                    DrawHeader();
                    continue;
                }
                int slice = Math.Min(fit, totalLines - drawn);
                for (int i = 0; i < row.Length; i++)
                    for (int li = 0; li < slice
                             && drawn + li < wrapped[i].Count; li++)
                    {
                        string shaped =
                            Shape(wrapped[i][drawn + li]);
                        gfx.DrawString(shaped, small,
                            XBrushes.Black,
                            CellX(i, shaped, small),
                            y + li * 12);
                    }
                y += Math.Max(15, slice * 12);
                drawn += slice;
                if (drawn < totalLines)
                {
                    page = doc.AddPage();
                    gfx.Dispose();
                    gfx = XGraphics.FromPdfPage(page);
                    y = 56;
                    DrawHeader();
                }
            }
        }
        y += 14;
        foreach (string part in WrapLine(L.T(
                     "المحضر كما سُجّل، بلا تجميل.",
                     "The record as it was kept, without decoration."),
                 font, contentW))
        {
            string shaped = Shape(part);
            gfx.DrawString(shaped, font, navyBrush,
                AlignedX(shaped, font, margin), y);
            y += 16;
        }
        // Huge exports stream through AtomicFile: temp in
        // the orphan pattern beside the destination,
        // restrictive ACL before bytes, target ACL kept,
        // read-only refused, link replaced atomically,
        // landed bytes hash-verified.
        AtomicFile.WriteExportStream(path, stream =>
            doc.Save(stream));
        }
        finally { gfx.Dispose(); }
    }
}
