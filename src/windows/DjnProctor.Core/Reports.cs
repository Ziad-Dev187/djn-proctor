using System.Globalization;
using System.Text;

namespace DjnProctor.Core;

public sealed record PeriodReport(
    long FromMs, long ToMs,
    int Planned, int Completed, int Broken, int Missed, int Cancelled,
    int FocusMinutes, int DistractionAttempts,
    double? AverageFocusScore, double? AverageIntegrityScore)
{
    /// <summary>Total done count over the period's scored
    /// sessions, each clamped to the unified ceiling.</summary>
    public int DoneCount { get; init; }
}

public static class Reports
{
    private static double HalfUp1(double v) => Math.Floor(v * 10 + 0.5) / 10;

    // DST-gap exact (Asuncion midnight jumps, Apia's skipped day):
    // the first valid instant of the local day, idempotent so
    // consecutive day boundaries chain exactly.
    private static long LocalMidnightMs(DateTime localDay, TimeZoneInfo tz) =>
        TimeUtil.LocalMidnightMs(localDay, tz);

    /// <summary>Planned vs completed, focus minutes, average scores, attempts,
    /// missed, broken — for any period. Sessions count by planned start.</summary>
    public static PeriodReport Build(IEnumerable<Session> sessions, long fromMs, long toMs,
        IEnumerable<IntegrityEvent>? events = null)
    {
        fromMs = Math.Clamp(fromMs, 0,
            DocumentBounds.MaxTimestampMs);
        toMs = Math.Clamp(toMs, 0,
            DocumentBounds.MaxTimestampMs);
        if (toMs < fromMs) toMs = fromMs;
        var inPeriod = sessions
            .Where(s => s.PlannedStart >= fromMs && s.PlannedStart < toMs)
            .ToList();
        var inPeriodIds = new HashSet<string>(inPeriod.Select(
            s => Validation.NormalizedIdKey(s.Id)));
        // Cancelled sessions are excluded from averages (SPEC), and
        // scores clamp to 0..100 before averaging (as on Android).
        var scored = inPeriod.Where(s => s.FocusScore is not null
            && s.State != SessionState.Cancelled).ToList();
        var integrityScored = inPeriod.Where(s => s.IntegrityScore is not null
            && s.State != SessionState.Cancelled).ToList();
        return new PeriodReport(
            fromMs, toMs,
            Planned: inPeriod.Count(s => s.State != SessionState.Cancelled),
            Completed: inPeriod.Count(s => s.State == SessionState.Completed),
            Broken: inPeriod.Count(s => s.State == SessionState.Broken),
            Missed: inPeriod.Count(s => s.State == SessionState.Missed),
            Cancelled: inPeriod.Count(s => s.State == SessionState.Cancelled),
            // Focus minutes: banked milliseconds summed, then
            // rounded half-up once (unified with Android).
            // Focus cannot exceed the period itself: a 30-day
            // period caps at 43200 minutes (unified).
            FocusMinutes: (int)Math.Clamp(
                (inPeriod.Aggregate(0L, (sum, s) => sum > long.MaxValue / 2
                    ? sum
                    : sum + Math.Clamp(s.FocusElapsedMs, 0,
                        7L * 24 * 3600 * 1000)) + 30000) / 60000,
                0, Math.Max(0, (long)Math.Ceiling(
                    (toMs - fromMs) / 60000.0))),
            // Attempts come from the events when they are given,
            // never from the session field.
            DistractionAttempts: (int)Math.Clamp(
                events is null
                    ? inPeriod.Sum(s => (long)Math.Clamp(s.DistractionAttempts, 0, 100000))
                    : events.Count(e => e.Type == EventTypes.DistractionAttempt
                        && e.SessionId is not null
                        && inPeriodIds.Contains(
                            Validation.NormalizedIdKey(e.SessionId))),
                0, int.MaxValue),
            AverageFocusScore: scored.Count == 0 ? null
                : HalfUp1(scored.Average(s => Math.Clamp(s.FocusScore!.Value, 0, 100))),
            AverageIntegrityScore: integrityScored.Count == 0 ? null
                : HalfUp1(integrityScored.Average(
                    s => Math.Clamp(s.IntegrityScore!.Value, 0, 100))))
        {
            DoneCount = (int)Math.Clamp(
                inPeriod.Where(s => s.State
                        is SessionState.Completed
                        or SessionState.Broken)
                    .Sum(s => (long)Math.Clamp(
                        s.Outcome?.DoneCount ?? 0, 0,
                        DocumentBounds.MaxDoneCount)),
                0, int.MaxValue),
        };
    }

    /// <summary>Nightly report for one local day (generated on open after
    /// 21:00 or on demand; the timing decision belongs to the app).</summary>
    public static PeriodReport Nightly(
        IEnumerable<Session> sessions, DateTime localDay, TimeZoneInfo tz,
        IEnumerable<IntegrityEvent>? events = null) =>
        // Calendar boundaries, not +24h: a DST day is 23 or 25 hours.
        Build(sessions, LocalMidnightMs(localDay, tz),
            LocalMidnightMs(localDay.Date.AddDays(1), tz), events);

    /// <summary>Monday of the week containing the given local day.</summary>
    public static DateTime WeekStartMonday(DateTime localDay)
    {
        if (localDay.Year is < 1970 or > 2100)
            throw new ArgumentOutOfRangeException(
                nameof(localDay));
        int weekday = localDay.DayOfWeek == DayOfWeek.Sunday
            ? 7 : (int)localDay.DayOfWeek;
        return localDay.Date.AddDays(1 - weekday);
    }

    /// <summary>Weekly board: Monday to Sunday of the week containing
    /// <paramref name="localDayInWeek"/>.</summary>
    public static PeriodReport Weekly(
        IEnumerable<Session> sessions, DateTime localDayInWeek, TimeZoneInfo tz,
        IEnumerable<IntegrityEvent>? events = null)
    {
        var monday = WeekStartMonday(localDayInWeek);
        // The full calendar week, Monday 00:00 to next Monday 00:00.
        return Build(sessions, LocalMidnightMs(monday, tz),
            LocalMidnightMs(monday.AddDays(7), tz), events);
    }

    public static bool NightlyDue(DateTimeOffset localNow) => localNow.Hour >= 21;
}

/// <summary>One locally computed pattern, shown with its numbers and one
/// practical suggestion (SuggestionCode is localized by ProctorText).</summary>
public sealed record Pattern(
    string Code, string Subject, int Count, string SuggestionCode, string Detail = "");

public static class Patterns
{
    /// <summary>Most attempted app/site, hour with most failures, most
    /// repeated exit category, break-late trend — computed as on
    /// Android: future-dated records never form a pattern, attempted
    /// names are grouped normalised (lower-case, www/trailing dot
    /// stripped), ties break deterministically, and the break-late
    /// trend compares average late minutes in the first and second
    /// halves of closed sessions that took breaks, in planned order.</summary>
    public static List<Pattern> Analyze(
        IEnumerable<Session> sessions,
        IEnumerable<IntegrityEvent> events,
        IEnumerable<ExitRequest> exitRequests,
        long nowMs, TimeZoneInfo tz)
    {
        // Pattern period: the last 30 days inclusive
        // [now-30d, now]; older records never form a pattern.
        nowMs = Math.Clamp(nowMs, 0,
            DocumentBounds.MaxTimestampMs);
        long periodStart = Math.Max(0,
            nowMs - 30L * 24 * 3600 * 1000);
        var sessionList = sessions.ToList();
        var eventList = events.ToList();
        var patterns = new List<Pattern>();

        var attempts = eventList
            .Where(e => e.Type == EventTypes.DistractionAttempt
                && e.At <= nowMs && e.At >= periodStart)
            .Select(e => ParseDetailValue(e.Detail, "app") is { } app
                ? NormalizeAttempted(app, isSite: false)
                : ParseDetailValue(e.Detail, "site") is { } site
                ? NormalizeAttempted(site, isSite: true)
                // A bare detail names the attempt itself
                // (discord.exe, youtube.com), as on
                // Android: it counts, never vanishes for
                // lacking a key. The too-long markers name
                // no app/site and form no named pattern in
                // either spelling (kind=app_too_long and a
                // bare app_too_long judge alike), exactly
                // as on Android.
                : ParseDetailValue(e.Detail, "kind") is { } kind
                    && kind is "app_too_long" or "site_too_long"
                    ? ""
                    : BareAttempted(e.Detail) is { } bare
                        && bare is "app_too_long"
                            or "site_too_long"
                        ? ""
                        : BareAttempted(e.Detail))
            .Where(v => v.Length > 0)
            .GroupBy(v => v, StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g => g.Count())
            .ThenBy(g => g.Key, StringComparer.Ordinal)
            .FirstOrDefault();
        if (attempts is not null && attempts.Count() >= 2)
            patterns.Add(new Pattern("most_attempted", attempts.Key, attempts.Count(),
                "suggest_block_earlier"));

        var failureHour = sessionList
            .Where(s => s.State is SessionState.Broken or SessionState.Missed
                        && s.PlannedStart <= nowMs
                        && s.PlannedStart >= periodStart)
            .GroupBy(s => TimeUtil.Local(s.PlannedStart, tz).Hour)
            .OrderByDescending(g => g.Count())
            .ThenBy(g => g.Key)
            .FirstOrDefault();
        if (failureHour is not null && failureHour.Count() >= 2)
            patterns.Add(new Pattern("failure_hour",
                failureHour.Key.ToString("00", CultureInfo.InvariantCulture) + ":00", failureHour.Count(),
                "suggest_move_session"));

        var exitCategory = exitRequests
            .Where(r => Enum.IsDefined(r.Category)
                && r.At <= nowMs && r.At >= periodStart)
            .GroupBy(r => r.Category)
            .OrderByDescending(g => g.Count())
            .ThenBy(g => g.Key.ToString(), StringComparer.Ordinal)
            .FirstOrDefault();
        if (exitCategory is not null && exitCategory.Count() >= 2)
            patterns.Add(new Pattern("exit_category",
                exitCategory.Key switch
                {
                    ExitCategory.Health => "health",
                    ExitCategory.Family => "family",
                    ExitCategory.WorkUrgent => "work_urgent",
                    ExitCategory.Technical => "technical",
                    _ => "other",
                }, exitCategory.Count(),
                "suggest_plan_for_category"));

        var withBreaks = sessionList
            .Where(s => s.IsTerminal && s.State != SessionState.Cancelled
                        && s.PlannedStart <= nowMs
                        && s.PlannedStart >= periodStart
                        && s.BreakCount > 0)
            .OrderBy(s => s.PlannedStart).ThenBy(s => Validation.NormalizedIdKey(s.Id), StringComparer.Ordinal)
            .ToList();
        if (withBreaks.Count >= 2)
        {
            int half = withBreaks.Count / 2;
            double first = withBreaks.Take(half).Average(s =>
                Math.Clamp(s.BreakLateMinutes, 0,
                    DocumentBounds.MaxCounter));
            double second = withBreaks.Skip(half).Average(s =>
                Math.Clamp(s.BreakLateMinutes, 0,
                    DocumentBounds.MaxCounter));
            string trend = second > first ? "worsening"
                : second < first ? "improving" : "steady";
            patterns.Add(new Pattern("break_late_trend", trend,
                withBreaks.Skip(half).Count(),
                trend == "worsening" ? "suggest_break_alarm" : "suggest_keep_break_routine",
                string.Create(CultureInfo.InvariantCulture,
                    $"firstHalfAvg={first:0.0};secondHalfAvg={second:0.0}")));
        }

        return patterns;
    }

    private static string BareAttempted(string? detail)
    {
        string bare = (detail ?? "").Trim();
        if (bare.Length == 0 || bare.Contains('='))
            return "";
        bool isSite = !bare.EndsWith(".exe",
                StringComparison.OrdinalIgnoreCase)
            && Validation.IsBareDomain(
                Validation.NormalizeSiteInput(bare));
        return NormalizeAttempted(bare, isSite);
    }

    private static string NormalizeAttempted(
        string? value, bool isSite)
    {
        string v = Validation.JavaLower((value ?? "").Trim());
        if (v.EndsWith('.')) v = v[..^1];
        // www folds for sites only: an app named
        // www.something.exe is not something.exe.
        if (isSite)
            return Validation.SiteKey(
                Validation.NormalizeSiteInput(v));
        // Apps group by canonical entry (unified): fullwidth,
        // circled and path spellings of one image are one
        // subject, never separate patterns.
        string? canonical = Validation.CanonicalizeAppEntry(
            (value ?? "").Trim());
        return canonical is not null
            ? Validation.JavaLower(canonical) : v;
    }

    public static string? ParseDetailValue(string detail, string key)
    {
        // ';' separates detail fields; a process name may contain commas
        // and '=' is forbidden in one, so the first '=' splits key/value
        // and the value runs to the next ';' intact.
        foreach (var part in (detail ?? "").Split(';'))
        {
            var kv = part.Split('=', 2);
            if (kv.Length == 2 && kv[0].Trim().Equals(key, StringComparison.OrdinalIgnoreCase))
                return kv[1].Trim();
        }
        return null;
    }
}

/// <summary>CSV export of the record. Plain, printable, no colour needed.
/// (PDF rendering belongs to the app layer; the data it prints is this.)</summary>
public static class CsvExport
{
    /// <summary>Session CSV with the canonical (Android) columns:
    /// session_id, area, template, state, planned/started/ended, minutes,
    /// attempts, pauses, breaks, scores, goal and outcome.</summary>
    public static string SessionsCsv(
        IEnumerable<Session> sessions, Func<string, string> areaName,
        TimeZoneInfo tz, Func<Session, string>? templateName = null,
        IEnumerable<IntegrityEvent>? events = null)
    {
        var attemptsBySession = events?
            .Where(e => e.Type == EventTypes.DistractionAttempt
                && e.SessionId is not null)
            .GroupBy(e => Validation.NormalizedIdKey(e.SessionId))
            .ToDictionary(g => g.Key, g => g.Count());
        var sb = new StringBuilder();
        sb.Append("session_id,area,template,state,planned_start,started_at,ended_at," +
            "planned_minutes,focus_minutes,late_start_minutes,attempts,pauses," +
            "pause_minutes,break_minutes,break_late_minutes,focus_score," +
            "integrity_score,goal,done_count,done_unit,stuck_point,note\r\n");
        string Fmt(long? ms) => ms is null ? ""
            : TimeUtil.Local(ms.Value, tz).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        foreach (var s in sessions.OrderBy(s => s.PlannedStart)
            .ThenBy(s => Validation.NormalizedIdKey(s.Id), StringComparer.Ordinal))
        {
            sb.Append(string.Join(',', new[]
            {
                Field(Validation.NormalizedIdKey(s.Id)),
                Field(string.IsNullOrWhiteSpace(areaName(s.AreaId))
                    ? "Deleted area" : areaName(s.AreaId)),
                Field(templateName?.Invoke(s)
                    ?? "Deleted template"),
                Field(StateName(s.State)),
                Field(Fmt(s.PlannedStart)),
                Field(Fmt(s.StartedAt)),
                Field(Fmt(s.EndedAt)),
                s.PlannedMinutes.ToString(CultureInfo.InvariantCulture),
                s.ActualFocusMinutes.ToString(CultureInfo.InvariantCulture),
                s.LateStartMinutes.ToString(CultureInfo.InvariantCulture),
                (attemptsBySession is null
                    ? s.DistractionAttempts
                    : attemptsBySession.GetValueOrDefault(
                        Validation.NormalizedIdKey(s.Id), 0))
                    .ToString(CultureInfo.InvariantCulture),
                s.PauseCount.ToString(CultureInfo.InvariantCulture),
                s.PauseMinutesTotal.ToString(CultureInfo.InvariantCulture),
                s.BreakMinutesTotal.ToString(CultureInfo.InvariantCulture),
                s.BreakLateMinutes.ToString(CultureInfo.InvariantCulture),
                s.FocusScore?.ToString(CultureInfo.InvariantCulture) ?? "",
                s.IntegrityScore?.ToString(CultureInfo.InvariantCulture) ?? "",
                Field(s.GoalText ?? ""),
                Math.Clamp(s.Outcome?.DoneCount ?? 0, 0, DocumentBounds.MaxDoneCount).ToString(CultureInfo.InvariantCulture),
                Field(s.Outcome?.DoneUnit ?? ""),
                Field(s.Outcome?.StuckPoint ?? ""),
                Field(s.Outcome?.Note ?? ""),
            })).Append("\r\n");
        }
        return sb.ToString();
    }

    public static string EventsCsv(IEnumerable<IntegrityEvent> events, TimeZoneInfo tz)
    {
        var sb = new StringBuilder();
        sb.Append("seq,at_local,type,session_id,detail,hash\r\n");
        foreach (var e in events.OrderBy(e => e.Seq))
        {
            sb.Append(string.Join(',', new[]
            {
                e.Seq.ToString(CultureInfo.InvariantCulture),
                Field(TimeUtil.Local(e.At, tz).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)),
                Field(e.Type),
                Field(Validation.NormalizedIdKey(e.SessionId)),
                Field(e.Detail),
                Field(e.Hash),
            })).Append("\r\n");
        }
        return sb.ToString();
    }

    public static string StateName(SessionState state) => state switch
    {
        SessionState.Scheduled => "scheduled",
        SessionState.Checkin => "checkin",
        SessionState.Active => "active",
        SessionState.Paused => "paused",
        SessionState.Break => "break",
        SessionState.Completed => "completed",
        SessionState.Broken => "broken",
        SessionState.Missed => "missed",
        SessionState.Cancelled => "cancelled",
        _ => state.ToString().ToLowerInvariant(),
    };

    /// <summary>Canonical export file name: whitelisted kind and an
    /// invariant-culture date stamp, whatever the system culture
    /// or calendar. Anything else is refused, never interpolated.</summary>
    public static string ExportFileName(string kind, DateTimeOffset now) =>
        kind switch
        {
            "backup" => "djn-proctor-backup-"
                + now.ToString("yyyyMMdd", CultureInfo.InvariantCulture)
                + Backup.Extension,
            "csv" => "djn-proctor-sessions-"
                + now.ToString("yyyyMMdd", CultureInfo.InvariantCulture)
                + ".csv",
            "pdf" => "djn-proctor-report-"
                + now.ToString("yyyyMMdd", CultureInfo.InvariantCulture)
                + ".pdf",
            _ => throw new ArgumentException(
                "Unknown export kind.", nameof(kind)),
        };

    private static string Field(string value)
    {
        // Judged on the original padding, before cleaning
        // turns private-use/noncharacter code points into
        // plain spaces: a Unicode space (NBSP, U+2000..,
        // U+3000, kin) or a private-use mark before a
        // separator starter still neutralises, as on
        // Android, because a spreadsheet that trims that
        // padding would meet the ';' or '|' at the cell
        // start. Plain ASCII space padding alone earns no
        // apostrophe, as before.
        bool unicodePaddedEdge = false;
        {
            string raw = value ?? "";
            bool padded = false;
            for (int i = 0; i < raw.Length;)
            {
                int cp;
                if (char.IsHighSurrogate(raw[i])
                    && i + 1 < raw.Length
                    && char.IsLowSurrogate(raw[i + 1]))
                {
                    cp = char.ConvertToUtf32(raw[i], raw[i + 1]);
                    i += 2;
                }
                else if (char.IsSurrogate(raw[i]))
                {
                    // A lone surrogate cleans to U+FFFD, a
                    // visible first character: no formula.
                    padded = false;
                    cp = -1;
                    i++;
                    break;
                }
                else { cp = raw[i]; i++; }
                if (cp is ';' or '|' or '\u061B' or '\uFF1B')
                {
                    unicodePaddedEdge = padded;
                    break;
                }
                if (Validation.IsPrivateUseRune(cp)
                    || Validation.IsNoncharacterRune(cp))
                { padded = true; continue; }
                if (Validation.IsFormatRune(cp)) continue;
                if (cp > ' ' && char.IsWhiteSpace((char)cp))
                { padded = true; continue; }
                if (cp is ' ' or '\t' or '\r' or '\n')
                    continue;
                break;
            }
        }
        // Invisibles are removed first (expanded format marks,
        // U+2060 included, plus object replacement), and only
        // then is the formula apostrophe decided: an invisible
        // before "=" must not survive in front of the quote,
        // and an invisible before an existing apostrophe must
        // not cause a second one.
        value = Validation.StripFormatMarks(
                Validation.CleanLoneSurrogates(value ?? ""))
            .Replace("\uFFFC", "");
        // Unified CRLF: every line ending inside a field is
        // CRLF exactly once (CR, LF, CRLF, LFCR all fold),
        // so a bare CR can never split a spreadsheet row.
        // Unicode line separators fold too: U+2028/U+2029
        // and NEL split rows in some spreadsheets even
        // inside a quoted field.
        value = value.Replace('\u2028', '\n')
            .Replace('\u2029', '\n')
            .Replace('\u0085', '\n');
        // One scan, not chained replaces: CRLF and LFCR
        // are one break each, but CRLF followed by CR is
        // two breaks and both stand.
        if (value.Contains('\r') || value.Contains('\n'))
        {
            var folded = new StringBuilder(value.Length + 8);
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (c is '\r' or '\n')
                {
                    if (i + 1 < value.Length
                        && value[i + 1] is '\r' or '\n'
                        && value[i + 1] != c)
                        i++;
                    folded.Append("\r\n");
                }
                else folded.Append(c);
            }
            value = folded.ToString();
        }
        int first = 0;
        while (first < value.Length
            && char.IsWhiteSpace(value[first])) first++;
        // Formula starters judge after whitespace; the
        // separator starters (| and ;) are only a formula
        // risk as the very first character, so a cell like
        // " \0|text" (the NUL cleaned to a space) carries
        // no apostrophe it did not earn.
        const string starters = "=+-@\uFF1D\uFF0B\uFF0D\uFF20";
        const string edgeStarters = "|;\u061B\uFF1B";
        bool alreadyNeutralised = first < value.Length
            && value[first] == '\''
            && value.Length > first + 1;
        // A separator starter behind NBSP padding still
        // neutralises (unified with Android): a
        // spreadsheet that trims the NBSPs would meet
        // the ';' at the cell start. Plain ASCII space
        // padding earns no apostrophe, as before.
        bool nbspPaddedEdge = unicodePaddedEdge
            && first < value.Length
            && edgeStarters.Contains(value[first]);
        if (!alreadyNeutralised && first < value.Length
            && (starters.Contains(value[first])
                || nbspPaddedEdge
                || (first == 0
                    && edgeStarters.Contains(value[first]))))
            // A formula after a line break is neutralised at
            // the formula itself, not at the field start:
            // the quoted cell must not carry a formula at a
            // line start inside it.
            value = value[..first].Contains('\n')
                ? value[..first] + "'" + value[first..]
                : "'" + value;
        if (value.Contains(',') || value.Contains('"')
            || value.Contains(';') || value.Contains('\u061B')
            || value.Contains('\uFF1B') || value.Contains('\u2028')
            || value.Contains('\u2029')
            || value.Contains('\n') || value.Contains('\r'))
            return "\"" + value.Replace("\"", "\"\"") + "\"";
        return value;
    }
}
