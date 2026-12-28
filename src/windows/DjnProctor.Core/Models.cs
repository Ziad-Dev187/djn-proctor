using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DjnProctor.Core;

// Data model per SPEC.md v1. All timestamps are epoch milliseconds UTC.
// Ids are UUIDv4 strings. The whole document is stored encrypted at rest
// (see Crypto.cs); API keys are never part of this document.

public enum TemplateKind { Exam, Deep, Review, Work, Code, Read, Custom }
public enum Strictness { Standard, Strict, Exam }
public enum SessionState { Scheduled, Checkin, Active, Paused, Break, Completed, Broken, Missed, Cancelled }
public enum ExitCategory { Health, Family, WorkUrgent, Technical, Other }
public enum ExitDecision { Approved, Rejected }
public enum AiProviderKind { OpenAiCompatible, Anthropic, Gemini }
public enum PauseReason { Water, Bathroom, Prayer, Stretch, Other }

public static class Ids
{
    public static string New() => Guid.NewGuid().ToString("D");

    /// <summary>A fresh id that cannot collide with an
    /// existing record (a collision on creation would
    /// silently replace that record).</summary>
    public static string NewUnique(IEnumerable<string> existing)
    {
        var taken = new HashSet<string>(existing.Select(
            Validation.NormalizedIdKey));
        string id;
        do { id = New(); } while (taken.Contains(id));
        return id;
    }

    /// <summary>Only the canonical lowercase D spelling is a
    /// valid generated id; braces, no-hyphen and uppercase
    /// spellings are not.</summary>
    public static bool IsValid(string? id) =>
        id is not null
        && Guid.TryParseExact(id, "D", out var g)
        && id == g.ToString("D");
}

public static class TimeUtil
{
    /// <summary>Every wall-clock reading is clamped into the
    /// unified timestamp range, so an out-of-range system clock
    /// can never poison a save or a record.</summary>
    public static long ClampMs(long ms) =>
        Math.Clamp(ms, 0, DocumentBounds.MaxTimestampMs);
    public static long ToEpochMs(DateTimeOffset t) =>
        ClampMs(t.ToUnixTimeMilliseconds());
    public static DateTimeOffset FromEpochMs(long ms) =>
        DateTimeOffset.FromUnixTimeMilliseconds(ClampMs(ms));
    public static long NowMs() =>
        ClampMs(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());

    /// <summary>Weekday number per spec: 1 = Monday .. 7 = Sunday, in the given local time.</summary>
    public static int WeekdayNumber(DateTimeOffset local) =>
        local.DayOfWeek == DayOfWeek.Sunday ? 7 : (int)local.DayOfWeek;

    public static DateTimeOffset Local(long epochMs, TimeZoneInfo tz) =>
        TimeZoneInfo.ConvertTime(FromEpochMs(epochMs), tz);

    /// <summary>Epoch ms of a local wall time in a zone, unified
    /// DST-wall semantics on both platforms: a wall time inside a
    /// spring-forward gap is shifted forward by the gap (02:30 in
    /// a 02:00→03:00 jump resolves to 03:30 local), an ambiguous
    /// fall-back wall time resolves to its second occurrence
    /// (local midnight is the exception: a repeated midnight
    /// resolves to its first occurrence, so a calendar day
    /// starts at the first 00:00 in zones such as Azores/Gaza), and
    /// a wholly skipped day (Pacific/Apia) jumps to the same wall
    /// time on the next day. Applying it to the local date of the
    /// result is idempotent, so day boundaries chain without
    /// drift.</summary>
    public static long LocalWallToEpochMs(DateTime wall, TimeZoneInfo tz)
    {
        // Invalid/out-of-range wall dates are rejected, never
        // clamped into a different day. The unified record
        // range is 1970..2100; one day of zone slack at each
        // end keeps boundary midnights representable.
        if (tz is null) throw new ArgumentNullException(nameof(tz));
        if (wall.Year is < 1969 or > 2101)
            throw new ArgumentOutOfRangeException(nameof(wall),
                "Local date is outside the supported range.");
        wall = DateTime.SpecifyKind(wall, DateTimeKind.Unspecified);
        if (tz.IsAmbiguousTime(wall))
        {
            // Only offsets that actually map back to this wall
            // time are occurrences of it: a base-offset jump
            // (Pacific/Apia's skipped 2011-12-30) makes .NET
            // call 2011-12-29 23:59 ambiguous with a phantom
            // -11 offset whose instant lands on 12-31 00:59,
            // while the real -10 occurrence is the session
            // Android schedules at 23:59.
            var real = tz.GetAmbiguousTimeOffsets(wall)
                .Where(offset => TimeZoneInfo.ConvertTime(
                        new DateTimeOffset(wall, offset), tz)
                    .DateTime == wall)
                .ToList();
            if (real.Count > 0)
            {
                // Repeated midnight: first occurrence (larger
                // UTC offset). Other ambiguous wall times keep
                // the unified second-occurrence rule (smaller
                // offset).
                var offset = wall.TimeOfDay == TimeSpan.Zero
                    ? real.Max() : real.Min();
                return new DateTimeOffset(wall, offset)
                    .ToUnixTimeMilliseconds();
            }
        }
        // Candidate offsets sampled around the wall time cover the
        // pre- and post-transition offsets even when the gap is a
        // base-offset change the zone does not flag invalid
        // (Pacific/Apia's skipped day).
        var offsets = new HashSet<TimeSpan> { tz.GetUtcOffset(wall) };
        var centre = new DateTimeOffset(wall, TimeSpan.Zero);
        for (int h = -72; h <= 72; h += 3)
            offsets.Add(tz.GetUtcOffset(centre.AddHours(h)));
        long? exact = null;
        long? shifted = null;
        DateTime shiftedBack = DateTime.MaxValue;
        foreach (var offset in offsets)
        {
            long candidate = new DateTimeOffset(wall, offset)
                .ToUnixTimeMilliseconds();
            var back = TimeZoneInfo.ConvertTime(
                DateTimeOffset.FromUnixTimeMilliseconds(candidate), tz)
                .DateTime;
            if (back == wall)
            {
                // Hidden ambiguity: midnight takes the first
                // occurrence, other wall times the second.
                if (exact is null
                    || (wall.TimeOfDay == TimeSpan.Zero
                        ? candidate < exact : candidate > exact))
                    exact = candidate;
            }
            else if (back > wall && back < shiftedBack)
            {
                // The pre-gap offset shifts the wall time forward
                // by exactly the gap; the smallest such landing is
                // that shift, never a jump past it.
                shifted = candidate;
                shiftedBack = back;
            }
        }
        if (exact is not null) return exact.Value;
        if (shifted is not null) return shifted.Value;
        return new DateTimeOffset(wall, tz.GetUtcOffset(wall))
            .ToUnixTimeMilliseconds();
    }

    /// <summary>Epoch ms of local midnight starting a calendar day,
    /// DST-gap exact (see <see cref="LocalWallToEpochMs"/>).</summary>
    public static long LocalMidnightMs(DateTime localDay, TimeZoneInfo tz) =>
        LocalWallToEpochMs(localDay.Date, tz);

    /// <summary>Calendar-day arithmetic on actual local days:
    /// adding -1 from Pacific/Apia 2011-12-31 lands on
    /// 2011-12-29, because 2011-12-30 never existed there;
    /// adding +1 from 2011-12-29 lands on 2011-12-31. The
    /// wall time of day is preserved (DST-gap semantics of
    /// <see cref="LocalWallToEpochMs"/> apply).</summary>
    public static long AddCalendarDays(long epochMs, int days,
        TimeZoneInfo tz)
    {
        if (tz is null) throw new ArgumentNullException(nameof(tz));
        if (epochMs is < 0 or > DocumentBounds.MaxTimestampMs)
            throw new ArgumentOutOfRangeException(nameof(epochMs));
        if (days == 0) return epochMs;
        var local = Local(epochMs, tz).DateTime;
        int step = days > 0 ? 1 : -1;
        int remaining = Math.Abs(days);
        var cursor = local;
        while (remaining > 0)
        {
            cursor = cursor.AddDays(step);
            long candidate = LocalWallToEpochMs(cursor, tz);
            var landed = Local(candidate, tz).DateTime;
            if (landed.Date == cursor.Date)
            {
                remaining--;
                if (remaining == 0) return candidate;
                cursor = landed;
            }
            else
            {
                // Skipped date: keep stepping from the
                // nonexistent date without consuming a day.
                cursor = cursor.Date.Add(local.TimeOfDay);
            }
        }
        return epochMs;
    }
}

public sealed class Area
{
    public string Id { get; set; } = Ids.New();
    public string Name { get; set; } = "";
    public string Goal { get; set; } = "";
    /// <summary>Windows: process image names, e.g. "Discord.exe".</summary>
    public List<string> BlockedApps { get; set; } = new();
    public List<string> AllowedApps { get; set; } = new();
    /// <summary>Bare domains, e.g. "youtube.com".</summary>
    public List<string> BlockedSites { get; set; } = new();
    public List<string> AllowedSites { get; set; } = new();
    public long CreatedAt { get; set; }
    public bool Archived { get; set; }
}

public sealed class Template
{
    public string Id { get; set; } = Ids.New();
    public string Name { get; set; } = "";
    public TemplateKind Kind { get; set; } = TemplateKind.Custom;
    public int FocusMinutes { get; set; } = 50;
    public int BreakMinutes { get; set; } = 10;
    public int BreaksAllowed { get; set; } = 2;
    public int PausesAllowed { get; set; } = 2;
    public int PauseMaxMinutes { get; set; } = 10;
    public Strictness Strictness { get; set; } = Strictness.Standard;
    public bool IsBuiltIn { get; set; }
}

public static class BuiltInTemplates
{
    // Spec: Exam simulation 120/0/0 pauses 0 exam; Deep study 50/10;
    // Review 25/5; Work 90/15; Programming 50/10; Reading 45/10.
    // The canonical set is private and never handed out
    // by reference: All and ById return fresh copies, so
    // no caller can mutate a shared built-in (or cast
    // the list and clear it) and corrupt every later
    // lookup in the process.
    private static readonly Template[] Canonical =
    {
        new() { Id = "builtin-exam", Name = "Exam simulation", Kind = TemplateKind.Exam,
            FocusMinutes = 120, BreakMinutes = 0, BreaksAllowed = 0,
            PausesAllowed = 0, PauseMaxMinutes = 0, Strictness = Strictness.Exam, IsBuiltIn = true },
        new() { Id = "builtin-deep", Name = "مذاكرة عميقة", Kind = TemplateKind.Deep,
            FocusMinutes = 50, BreakMinutes = 10, BreaksAllowed = 2,
            PausesAllowed = 2, PauseMaxMinutes = 10, Strictness = Strictness.Strict, IsBuiltIn = true },
        new() { Id = "builtin-review", Name = "Review", Kind = TemplateKind.Review,
            FocusMinutes = 25, BreakMinutes = 5, BreaksAllowed = 2,
            PausesAllowed = 1, PauseMaxMinutes = 5, Strictness = Strictness.Standard, IsBuiltIn = true },
        new() { Id = "builtin-work", Name = "Work", Kind = TemplateKind.Work,
            FocusMinutes = 90, BreakMinutes = 15, BreaksAllowed = 2,
            PausesAllowed = 2, PauseMaxMinutes = 10, Strictness = Strictness.Standard, IsBuiltIn = true },
        new() { Id = "builtin-code", Name = "Programming", Kind = TemplateKind.Code,
            FocusMinutes = 50, BreakMinutes = 10, BreaksAllowed = 2,
            PausesAllowed = 2, PauseMaxMinutes = 10, Strictness = Strictness.Strict, IsBuiltIn = true },
        new() { Id = "builtin-read", Name = "Reading", Kind = TemplateKind.Read,
            FocusMinutes = 45, BreakMinutes = 10, BreaksAllowed = 1,
            PausesAllowed = 1, PauseMaxMinutes = 10, Strictness = Strictness.Standard, IsBuiltIn = true },
    };

    private static Template Copy(Template t) => new()
    {
        Id = t.Id, Name = t.Name, Kind = t.Kind,
        FocusMinutes = t.FocusMinutes,
        BreakMinutes = t.BreakMinutes,
        BreaksAllowed = t.BreaksAllowed,
        PausesAllowed = t.PausesAllowed,
        PauseMaxMinutes = t.PauseMaxMinutes,
        Strictness = t.Strictness, IsBuiltIn = t.IsBuiltIn,
    };

    /// <summary>Fresh copies of the six built-ins, in a
    /// read-only list: mutating a returned template or
    /// list changes nothing canonical.</summary>
    public static IReadOnlyList<Template> All =>
        Array.AsReadOnly(
            Canonical.Select(Copy).ToArray());

    /// <summary>Built-in identity is case-insensitive: a
    /// stored or referenced BUILTIN-DEEP is the canonical
    /// builtin-deep and can never shadow its values. The
    /// returned template is a fresh copy.</summary>
    public static Template? ById(string? id) =>
        id is null ? null
        : Canonical.FirstOrDefault(t => string.Equals(
            t.Id, id, StringComparison.OrdinalIgnoreCase))
            is { } found ? Copy(found) : null;

    /// <summary>Canonical stored name, with the one legacy
    /// English alias for builtin-deep accepted on import and
    /// normalised to «مذاكرة عميقة» on export. The Arabic
    /// name never branches identity.</summary>
    public static bool IsCanonicalName(Template canonical,
        string? name) =>
        name == canonical.Name
        || (canonical.Id == "builtin-deep"
            && name == "Deep study");
}

public sealed class ScheduleRule
{
    public string Id { get; set; } = Ids.New();
    public string AreaId { get; set; } = "";
    public string TemplateId { get; set; } = "";
    /// <summary>1 = Monday .. 7 = Sunday.</summary>
    public List<int> Weekdays { get; set; } = new();
    /// <summary>Local minute of day, 0..1439.</summary>
    public int StartMinuteOfDay { get; set; }
    public string GoalText { get; set; } = "";
    public bool Enabled { get; set; } = true;
}

public sealed class SessionOutcome
{
    public int DoneCount { get; set; }
    public string DoneUnit { get; set; } = "";
    public string StuckPoint { get; set; } = "";
    public string Note { get; set; } = "";
}

public sealed class Session
{
    public string Id { get; set; } = Ids.New();
    public string AreaId { get; set; } = "";
    public string TemplateId { get; set; } = "";
    public string? ScheduleRuleId { get; set; }
    public SessionState State { get; set; } = SessionState.Scheduled;
    public string GoalText { get; set; } = "";
    public long PlannedStart { get; set; }
    public int PlannedMinutes { get; set; }
    public long? StartedAt { get; set; }
    public long? EndedAt { get; set; }
    public int BreakMinutesTotal { get; set; }
    public int PauseCount { get; set; }
    public int PauseMinutesTotal { get; set; }
    public int LateStartMinutes { get; set; }
    public SessionOutcome Outcome { get; set; } = new();
    public int? FocusScore { get; set; }
    public int? IntegrityScore { get; set; }
    public string? ExitRequestId { get; set; }
    public string? RescheduledFromId { get; set; }

    // Counters the scoring rules read; kept on the session so a closed
    // record shows its own deductions without replaying the event log.
    public int DistractionAttempts { get; set; }
    public int PauseOverrunMinutes { get; set; }
    public int BreakLateMinutes { get; set; }
    public int BreakCount { get; set; }
    public long? PauseStartedAt { get; set; }
    public long? BreakStartedAt { get; set; }
    public bool EmergencyBypass { get; set; }

    // Monotonic accounting (SPEC canonical): focus time is banked from a
    // monotonic clock while the session is monitored, never derived from
    // wall-clock timestamps. Advancing the device clock or killing the app
    // therefore cannot complete a session; unmonitored time is not credited.
    /// <summary>Banked monitored focus milliseconds, excluding pauses/breaks.</summary>
    [JsonIgnore]
    public long FocusElapsedMs { get; set; }
    /// <summary>Banked monitored focus milliseconds in the current block.</summary>
    [JsonIgnore]
    public long BlockFocusMs { get; set; }
    /// <summary>Monotonic milliseconds spent in the current pause / break.</summary>
    [JsonIgnore]
    public long PauseElapsedMs { get; set; }
    [JsonIgnore]
    public long BreakElapsedMs { get; set; }

    [JsonIgnore]
    public bool IsTerminal => State is SessionState.Completed or SessionState.Broken
        or SessionState.Missed or SessionState.Cancelled;
    [JsonIgnore]
    public bool IsLive => State is SessionState.Checkin or SessionState.Active
        or SessionState.Paused or SessionState.Break;

    /// <summary>Minutes of monitored focus actually banked on the monotonic
    /// clock, excluding pauses and breaks. Wall-clock time never counts.</summary>
    [JsonIgnore]
    public int ActualFocusMinutes =>
        (int)Math.Clamp(
            (Math.Clamp(FocusElapsedMs, 0,
                7L * 24 * 3600 * 1000) + 30000) / 60000,
            0, int.MaxValue); // half-up, unified with Android
}

/// <summary>One integrity-log entry. Detail is short and factual; user free
/// text (goal/outcome) lives on the session, never here.</summary>
public sealed class IntegrityEvent
{
    public long Seq { get; set; }
    public long At { get; set; }
    public string Type { get; set; } = "";
    public string? SessionId { get; set; }
    public string Detail { get; set; } = "";
    public string PrevHash { get; set; } = "";
    public string Hash { get; set; } = "";
}

public sealed class ExitAnswers
{
    public ExitCategory Category { get; set; } = ExitCategory.Other;
    /// <summary>"What happens if this waits until the session ends?" min 20 chars.</summary>
    public string ConsequenceText { get; set; } = "";
    public bool SomeoneElseCanHandle { get; set; }
    public string DelegateNote { get; set; } = "";
    public bool KnewBeforeSession { get; set; }
    public int? LearnedMinutesAgo { get; set; }
    /// <summary>Free reason text, min 40 chars.</summary>
    public string ReasonText { get; set; } = "";
}

public sealed class ExitRequest
{
    public string Id { get; set; } = Ids.New();
    public string SessionId { get; set; } = "";
    public long At { get; set; }
    public ExitCategory Category { get; set; }
    public ExitAnswers Answers { get; set; } = new();
    public string ReasonText { get; set; } = "";
    public ExitDecision Decision { get; set; }
    public int Score { get; set; }
    public List<string> Reasons { get; set; } = new();
    /// <summary>"local" or "ai:&lt;provider&gt;".</summary>
    public string DecidedBy { get; set; } = "local";
    /// <summary>SHA-256 hex of the exit code. The code itself is never stored.</summary>
    public string? CodeHash { get; set; }
    public long? CodeExpiresAt { get; set; }
    public long? CodeUsedAt { get; set; }
    /// <summary>Code entry attempts so far; entry locks after 5.</summary>
    public int CodeAttempts { get; set; }
}

public sealed class Settings
{
    /// <summary>"ar", "en", or null to follow the system.</summary>
    public string? Language { get; set; }
    public bool AlertsSound { get; set; } = true;
    public bool AlertsEscalate { get; set; } = true;
    public AiProviderKind? AiProvider { get; set; }
    public string? AiModel { get; set; }
    /// <summary>Custom base URL for an OpenAI-compatible endpoint. HTTPS only.</summary>
    public string? AiBaseUrl { get; set; }
    public long? AiConsentAt { get; set; }
    public bool StrongerLock { get; set; }
    public bool DndDuringSession { get; set; } = true;
    // Note: no API key field anywhere in this document, by design.
}

/// <summary>The single encrypted data document stored per device.</summary>
public sealed class DataDocument
{
    public int SchemaVersion { get; set; } = 1;
    public List<Area> Areas { get; set; } = new();
    public List<Template> Templates { get; set; } = new();
    public List<ScheduleRule> ScheduleRules { get; set; } = new();
    public List<Session> Sessions { get; set; } = new();
    public List<IntegrityEvent> Events { get; set; } = new();
    public List<ExitRequest> ExitRequests { get; set; } = new();
    public Settings Settings { get; set; } = new();

    public Template? FindTemplate(string id) =>
        // A stored modified built-in never shadows the
        // canonical built-in identity.
        BuiltInTemplates.ById(id)
        ?? Templates.FirstOrDefault(t =>
            Validation.NormalizedIdKey(t.Id)
                == Validation.NormalizedIdKey(id));
}

/// <summary>Deep copy of a document and its settings, cheap enough
/// to take on the UI thread so validation, serialization,
/// encryption, and file IO can run off it against a stable
/// snapshot. Monotonic session accounting travels with the copy.</summary>
public static class DocumentClone
{
    private static Area CloneArea(Area a) => new()
    {
        Id = a.Id, Name = a.Name, Goal = a.Goal,
        BlockedApps = new(a.BlockedApps),
        AllowedApps = new(a.AllowedApps),
        BlockedSites = new(a.BlockedSites),
        AllowedSites = new(a.AllowedSites),
        CreatedAt = a.CreatedAt, Archived = a.Archived,
    };

    private static Template CloneTemplate(Template t) => new()
    {
        Id = t.Id, Name = t.Name, Kind = t.Kind,
        FocusMinutes = t.FocusMinutes,
        BreakMinutes = t.BreakMinutes,
        BreaksAllowed = t.BreaksAllowed,
        PausesAllowed = t.PausesAllowed,
        PauseMaxMinutes = t.PauseMaxMinutes,
        Strictness = t.Strictness, IsBuiltIn = t.IsBuiltIn,
    };

    private static ScheduleRule CloneRule(ScheduleRule r) => new()
    {
        Id = r.Id, AreaId = r.AreaId, TemplateId = r.TemplateId,
        Weekdays = new(r.Weekdays),
        StartMinuteOfDay = r.StartMinuteOfDay,
        GoalText = r.GoalText, Enabled = r.Enabled,
    };

    private static Settings CloneSettings(Settings s) => new()
    {
        Language = s.Language, AlertsSound = s.AlertsSound,
        AlertsEscalate = s.AlertsEscalate,
        AiProvider = s.AiProvider, AiModel = s.AiModel,
        AiBaseUrl = s.AiBaseUrl, AiConsentAt = s.AiConsentAt,
        StrongerLock = s.StrongerLock,
        DndDuringSession = s.DndDuringSession,
    };

    public static Session CloneSession(Session s) => new()
    {
        Id = s.Id, AreaId = s.AreaId, TemplateId = s.TemplateId,
        ScheduleRuleId = s.ScheduleRuleId, State = s.State,
        GoalText = s.GoalText, PlannedStart = s.PlannedStart,
        PlannedMinutes = s.PlannedMinutes,
        StartedAt = s.StartedAt, EndedAt = s.EndedAt,
        BreakMinutesTotal = s.BreakMinutesTotal,
        PauseCount = s.PauseCount,
        PauseMinutesTotal = s.PauseMinutesTotal,
        LateStartMinutes = s.LateStartMinutes,
        Outcome = new SessionOutcome
        {
            DoneCount = s.Outcome.DoneCount,
            DoneUnit = s.Outcome.DoneUnit,
            StuckPoint = s.Outcome.StuckPoint,
            Note = s.Outcome.Note,
        },
        FocusScore = s.FocusScore,
        IntegrityScore = s.IntegrityScore,
        ExitRequestId = s.ExitRequestId,
        RescheduledFromId = s.RescheduledFromId,
        DistractionAttempts = s.DistractionAttempts,
        PauseOverrunMinutes = s.PauseOverrunMinutes,
        BreakLateMinutes = s.BreakLateMinutes,
        BreakCount = s.BreakCount,
        PauseStartedAt = s.PauseStartedAt,
        BreakStartedAt = s.BreakStartedAt,
        EmergencyBypass = s.EmergencyBypass,
        FocusElapsedMs = s.FocusElapsedMs,
        BlockFocusMs = s.BlockFocusMs,
        PauseElapsedMs = s.PauseElapsedMs,
        BreakElapsedMs = s.BreakElapsedMs,
    };

    public static IntegrityEvent CloneEvent(IntegrityEvent e) => new()
    {
        Seq = e.Seq, At = e.At, Type = e.Type,
        SessionId = e.SessionId, Detail = e.Detail,
        PrevHash = e.PrevHash, Hash = e.Hash,
    };

    public static ExitRequest CloneExitRequest(ExitRequest r) => new()
    {
        Id = r.Id, SessionId = r.SessionId, At = r.At,
        Category = r.Category,
        Answers = new ExitAnswers
        {
            Category = r.Answers.Category,
            ConsequenceText = r.Answers.ConsequenceText,
            SomeoneElseCanHandle = r.Answers.SomeoneElseCanHandle,
            DelegateNote = r.Answers.DelegateNote,
            KnewBeforeSession = r.Answers.KnewBeforeSession,
            LearnedMinutesAgo = r.Answers.LearnedMinutesAgo,
            ReasonText = r.Answers.ReasonText,
        },
        ReasonText = r.ReasonText, Decision = r.Decision,
        Score = r.Score, Reasons = new(r.Reasons),
        DecidedBy = r.DecidedBy, CodeHash = r.CodeHash,
        CodeExpiresAt = r.CodeExpiresAt,
        CodeUsedAt = r.CodeUsedAt, CodeAttempts = r.CodeAttempts,
    };

    /// <summary>What SaveSoon captures on the UI thread: the
    /// small collections deep-cloned and every ceiling-sized
    /// record copied by value into flat arrays. The capture is
    /// atomic with respect to later UI mutation (a torn
    /// session/event/exit can never mix two states), while
    /// avoiding 160k object allocations on the UI thread;
    /// object materialisation finishes in the background.</summary>
    public sealed class BackgroundCapture
    {
        public required DataDocument Doc { get; init; }
        public required Session[] Sessions { get; init; }
        public required IntegrityEvent[] Events { get; init; }
        public required ExitRequest[] ExitRequests { get; init; }
        public required SessionOutcome[] Outcomes { get; init; }
        public required ExitAnswers[] Answers { get; init; }
        public required string[][] Reasons { get; init; }
    }

    public static BackgroundCapture CaptureForBackground(
        DataDocument doc)
    {
        var sessions = new Session[doc.Sessions.Count];
        var outcomes = new SessionOutcome[doc.Sessions.Count];
        for (int i = 0; i < sessions.Length; i++)
        {
            var s = doc.Sessions[i];
            // Value-copy every field now; strings are immutable.
            // Outcome is flattened separately so replacing or
            // mutating s.Outcome later cannot tear the snapshot.
            sessions[i] = new Session
            {
                Id = s.Id, AreaId = s.AreaId,
                TemplateId = s.TemplateId,
                ScheduleRuleId = s.ScheduleRuleId, State = s.State,
                GoalText = s.GoalText,
                PlannedStart = s.PlannedStart,
                PlannedMinutes = s.PlannedMinutes,
                StartedAt = s.StartedAt, EndedAt = s.EndedAt,
                BreakMinutesTotal = s.BreakMinutesTotal,
                PauseCount = s.PauseCount,
                PauseMinutesTotal = s.PauseMinutesTotal,
                LateStartMinutes = s.LateStartMinutes,
                FocusScore = s.FocusScore,
                IntegrityScore = s.IntegrityScore,
                ExitRequestId = s.ExitRequestId,
                RescheduledFromId = s.RescheduledFromId,
                DistractionAttempts = s.DistractionAttempts,
                PauseOverrunMinutes = s.PauseOverrunMinutes,
                BreakLateMinutes = s.BreakLateMinutes,
                BreakCount = s.BreakCount,
                PauseStartedAt = s.PauseStartedAt,
                BreakStartedAt = s.BreakStartedAt,
                EmergencyBypass = s.EmergencyBypass,
                FocusElapsedMs = s.FocusElapsedMs,
                BlockFocusMs = s.BlockFocusMs,
                PauseElapsedMs = s.PauseElapsedMs,
                BreakElapsedMs = s.BreakElapsedMs,
            };
            var o = s.Outcome ?? new SessionOutcome();
            outcomes[i] = new SessionOutcome
            {
                DoneCount = o.DoneCount, DoneUnit = o.DoneUnit,
                StuckPoint = o.StuckPoint, Note = o.Note,
            };
        }
        var events = new IntegrityEvent[doc.Events.Count];
        for (int i = 0; i < events.Length; i++)
        {
            var e = doc.Events[i];
            events[i] = new IntegrityEvent
            {
                Seq = e.Seq, At = e.At, Type = e.Type,
                SessionId = e.SessionId, Detail = e.Detail,
                PrevHash = e.PrevHash, Hash = e.Hash,
            };
        }
        var exits = new ExitRequest[doc.ExitRequests.Count];
        var answers = new ExitAnswers[doc.ExitRequests.Count];
        var reasons = new string[doc.ExitRequests.Count][];
        for (int i = 0; i < exits.Length; i++)
        {
            var r = doc.ExitRequests[i];
            exits[i] = new ExitRequest
            {
                Id = r.Id, SessionId = r.SessionId, At = r.At,
                Category = r.Category, ReasonText = r.ReasonText,
                Decision = r.Decision, Score = r.Score,
                DecidedBy = r.DecidedBy, CodeHash = r.CodeHash,
                CodeExpiresAt = r.CodeExpiresAt,
                CodeUsedAt = r.CodeUsedAt,
                CodeAttempts = r.CodeAttempts,
            };
            var a = r.Answers ?? new ExitAnswers();
            answers[i] = new ExitAnswers
            {
                Category = a.Category,
                ConsequenceText = a.ConsequenceText,
                SomeoneElseCanHandle = a.SomeoneElseCanHandle,
                DelegateNote = a.DelegateNote,
                KnewBeforeSession = a.KnewBeforeSession,
                LearnedMinutesAgo = a.LearnedMinutesAgo,
                ReasonText = a.ReasonText,
            };
            reasons[i] = r.Reasons?.ToArray() ?? Array.Empty<string>();
        }
        return new BackgroundCapture
        {
            Doc = new DataDocument
            {
                SchemaVersion = doc.SchemaVersion,
                Areas = doc.Areas.Select(CloneArea).ToList(),
                Templates = doc.Templates
                    .Select(CloneTemplate).ToList(),
                ScheduleRules = doc.ScheduleRules
                    .Select(CloneRule).ToList(),
                Settings = CloneSettings(doc.Settings),
            },
            Sessions = sessions, Events = events,
            ExitRequests = exits, Outcomes = outcomes,
            Answers = answers, Reasons = reasons,
        };
    }

    /// <summary>Finishes a capture off the UI thread, chunk
    /// by chunk. <paramref name="stillCurrent"/> is checked
    /// between chunks; a superseded generation abandons the
    /// clone and returns null instead of burning the whole
    /// ceiling-sized copy for a snapshot nobody will save.</summary>
    public static DataDocument? CloneChunked(
        BackgroundCapture capture, Func<bool> stillCurrent,
        int chunkSize = 4096)
    {
        if (chunkSize < 1) chunkSize = 1;
        var doc = capture.Doc;
        doc.Sessions.EnsureCapacity(capture.Sessions.Length);
        doc.Events.EnsureCapacity(capture.Events.Length);
        doc.ExitRequests.EnsureCapacity(capture.ExitRequests.Length);
        for (int i = 0; i < capture.Sessions.Length; i++)
        {
            if (i % chunkSize == 0 && !stillCurrent()) return null;
            var s = CloneSession(capture.Sessions[i]);
            var o = capture.Outcomes[i];
            s.Outcome = new SessionOutcome
            {
                DoneCount = o.DoneCount, DoneUnit = o.DoneUnit,
                StuckPoint = o.StuckPoint, Note = o.Note,
            };
            doc.Sessions.Add(s);
        }
        for (int i = 0; i < capture.Events.Length; i++)
        {
            if (i % chunkSize == 0 && !stillCurrent()) return null;
            doc.Events.Add(CloneEvent(capture.Events[i]));
        }
        for (int i = 0; i < capture.ExitRequests.Length; i++)
        {
            if (i % chunkSize == 0 && !stillCurrent()) return null;
            var r = CloneExitRequest(capture.ExitRequests[i]);
            var a = capture.Answers[i];
            r.Answers = new ExitAnswers
            {
                Category = a.Category,
                ConsequenceText = a.ConsequenceText,
                SomeoneElseCanHandle = a.SomeoneElseCanHandle,
                DelegateNote = a.DelegateNote,
                KnewBeforeSession = a.KnewBeforeSession,
                LearnedMinutesAgo = a.LearnedMinutesAgo,
                ReasonText = a.ReasonText,
            };
            r.Reasons = new List<string>(capture.Reasons[i]);
            doc.ExitRequests.Add(r);
        }
        return stillCurrent() ? doc : null;
    }

    public static DataDocument Clone(DataDocument doc) =>
        CloneChunked(CaptureForBackground(doc), () => true,
            int.MaxValue)!;
}

/// <summary>The document was written by a newer schema version, or
/// carries fields this build does not know. It opens read-only and
/// distinct from corruption: never quarantined, never replaced, and
/// its unknown fields are never silently stripped by a save.</summary>
public sealed class FutureSchemaException : Exception
{
    public FutureSchemaException(string message) : base(message) { }
}

public static class DocumentJson
{
    public static JsonSerializerOptions Options { get; } = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters =
        {
            // Provider converter first: the generic enum converter would
            // otherwise claim AiProviderKind and write open_ai_compatible.
            new AiProviderKindConverter(),
            new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower, allowIntegerValues: false),
        },
        WriteIndented = false,
        // Arabic text stays Arabic in exports/backups, not \uXXXX
        // escapes (unified explicit text handling with Android).
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private static JsonSerializerOptions StrictOptions { get; } = new(Options)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    public static string Serialize(DataDocument doc) => JsonSerializer.Serialize(doc, Options);
    public static byte[] SerializeToUtf8(DataDocument doc) =>
        JsonSerializer.SerializeToUtf8Bytes(doc, Options);

    /// <summary>Serializes into one exact-size buffer
    /// (the counted size), never the doubling buffer
    /// growth SerializeToUtf8Bytes walks through at the
    /// backup ceiling.</summary>
    public static byte[] SerializeToUtf8Exact(
        DataDocument doc, long exactBytes)
    {
        if (exactBytes < 0 || exactBytes > int.MaxValue)
            throw new ArgumentOutOfRangeException(
                nameof(exactBytes),
                "Exact byte count is outside the allocatable range.");
        var buffer = new byte[exactBytes];
        using var stream = new MemoryStream(
            buffer, 0, buffer.Length, writable: true,
            publiclyVisible: true);
        JsonSerializer.Serialize(stream, doc, Options);
        if (stream.Position != buffer.Length)
            throw new InvalidDataException(
                "Serialized size does not match the count.");
        return buffer;
    }

    /// <summary>Exact UTF-8 byte count of the serialized document,
    /// counted through a saturating stream so an oversized document
    /// is measured without allocating its full serialization. The
    /// count stops just past <paramref name="cap"/>: a result above
    /// the cap means "over", never an estimate that can be wrong in
    /// either direction at the ceilings.</summary>
    public static long CountUtf8Bytes(DataDocument doc, long cap)
    {
        if (cap < 0)
            throw new ArgumentOutOfRangeException(
                nameof(cap), "Byte cap must not be negative.");
        using var stream = new CountingStream(cap);
        try { JsonSerializer.Serialize(stream, doc, Options); }
        catch (CountingStream.OverCapException) { return cap + 1; }
        return stream.Count;
    }

    /// <summary>Exact UTF-8 byte count of one record serialized
    /// with the document options, for actual edit-delta checks.</summary>
    public static long CountUtf8Bytes<T>(T value, long cap)
    {
        if (cap < 0)
            throw new ArgumentOutOfRangeException(
                nameof(cap), "Byte cap must not be negative.");
        using var stream = new CountingStream(cap);
        try { JsonSerializer.Serialize(stream, value, Options); }
        catch (CountingStream.OverCapException) { return cap + 1; }
        return stream.Count;
    }

    private sealed class CountingStream(long cap) : Stream
    {
        public sealed class OverCapException : Exception { }
        public long Count { get; private set; }
        public override bool CanWrite => true;
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override long Length => Count;
        public override long Position
        {
            get => Count;
            set => throw new NotSupportedException();
        }
        public override void Write(byte[] buffer, int offset, int count)
        {
            // Stop the serializer at the cap: a 71 MiB document
            // is never walked/escaped in full just to learn it
            // is over, and no full serialization is allocated.
            if (count > cap - Count) throw new OverCapException();
            Count += count;
        }
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (buffer.Length > cap - Count)
                throw new OverCapException();
            Count += buffer.Length;
        }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) =>
            throw new NotSupportedException();
        public override void SetLength(long value) =>
            throw new NotSupportedException();
    }

    /// <summary>Local document load. A future schema version or
    /// unknown (future) fields throw <see cref="FutureSchemaException"/>
    /// so the caller opens read-only without quarantining or
    /// stripping them; duplicated keys are refused; bounds apply.</summary>
    public static DataDocument Deserialize(string json) =>
        DeserializeUtf8(new UTF8Encoding(false, true)
            .GetBytes(json ?? ""));

    /// <summary>Local load straight from UTF-8 bytes: no
    /// UTF-16 copy of a ceiling-sized document beside the
    /// plaintext and the DOM.</summary>
    public static DataDocument DeserializeUtf8(
        ReadOnlyMemory<byte> utf8)
    {
        using (var parsed = JsonDocument.Parse(utf8))
        {
            var root = parsed.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                throw new InvalidDataException(
                    "Data document is not a JSON object.");
            if (AiGuard.HasDuplicateKeys(root))
                throw new InvalidDataException(
                    "Data document repeats a JSON key.");
            // A missing version is corruption, never a silent
            // default to the current schema (unified local load).
            if (!root.TryGetProperty("schemaVersion", out var version)
                || version.ValueKind != JsonValueKind.Number
                || !version.TryGetInt32(out int v))
                throw new InvalidDataException(
                    "Data document carries no readable schema version.");
            if (v > 1)
                throw new FutureSchemaException(
                    $"Schema version {v} is newer than this build.");
            StrictSchema.CheckNoUnknownFields(root);
            StrictSchema.CheckLocalRequired(root);
        }
        var doc = JsonSerializer.Deserialize<DataDocument>(
                utf8.Span, Options)
            ?? throw new InvalidDataException("Empty data document.");
        if (doc.SchemaVersion != 1)
            throw new InvalidDataException($"Unsupported schema version {doc.SchemaVersion}.");
        DocumentBounds.RepairLocalLoad(doc);
        // Local load normalises GUID spellings exactly as
        // strict import does: an uppercase/braced/N-form id
        // or reference must not stand beside its canonical
        // form, or pending-exit conversion and every id
        // comparison would judge one identity as two and
        // re-record the same rejection on every load. The
        // Event session ids/details stay exactly as
        // written on local load: rechaining them here
        // would move the tail hash away from the anchor
        // that seals the file as it stands. Event-side
        // comparisons judge by NormalizedIdKey instead;
        // export performs the event normalisation with
        // its rechain, as strict import does.
        NormalizeGuidSpellings(doc, normalizeEvents: false);
        DocumentBounds.ValidateLocal(doc);
        return doc;
    }

    /// <summary>Strict backup-import parse: exactly the canonical schema,
    /// no unknown or missing field at any level ({} is rejected), then
    /// bounds and the strict semantic rules. Nothing is partially imported.</summary>
    public static DataDocument DeserializeStrict(string json) =>
        DeserializeStrictUtf8(new UTF8Encoding(false, true)
            .GetBytes(json ?? ""));

    /// <summary>Strict import straight from the decrypted
    /// UTF-8 bytes: the DOM reads the plaintext in place
    /// and no UTF-16 copy of the whole document is made.</summary>
    public static DataDocument DeserializeStrictUtf8(
        ReadOnlyMemory<byte> utf8)
    {
        using (var parsed = JsonDocument.Parse(utf8))
        {
            // Version first (unified): a newer document carrying
            // fields this build does not know is classified as
            // newer, never as merely invalid.
            var root = parsed.RootElement;
            if (root.ValueKind == JsonValueKind.Object
                && root.TryGetProperty("schemaVersion", out var version)
                && version.ValueKind == JsonValueKind.Number
                && version.TryGetInt32(out int v) && v > 1)
                throw new FutureSchemaException(
                    $"Schema version {v} is newer than this build.");
            StrictSchema.CheckDocument(root);
        }
        var doc = JsonSerializer.Deserialize<DataDocument>(
            utf8.Span, StrictOptions)
            ?? throw new InvalidDataException("Empty data document.");
        if (doc.SchemaVersion > 1)
            throw new FutureSchemaException(
                $"Schema version {doc.SchemaVersion} is newer than this build.");
        if (doc.SchemaVersion != 1)
            throw new InvalidDataException($"Unsupported schema version {doc.SchemaVersion}.");
        DocumentBounds.Validate(doc);
        NormalizeGuidSpellings(doc);
        DocumentBounds.ValidateStrict(doc);
        return doc;
    }
    /// <summary>Strict import GUID printing (SPEC): braced,
    /// parenthesised, bare, or uppercase GUID spellings in
    /// ids, references, event session ids and req=/from=/id=
    /// detail segments print as lowercase D. The chain is
    /// verified as written first (hash evidence over any
    /// GUID spelling counts); only a verifying chain is
    /// normalised and rechained, so normalisation can never
    /// wash a broken chain into a clean one.</summary>
    private static void NormalizeGuidSpellings(
        DataDocument doc, bool normalizeEvents = true)
    {
        static string Norm(string? id) =>
            Validation.IsGuidSpelling(id)
                ? Validation.NormalizedIdKey(id) : id ?? "";
        static string? NormOrNull(string? id) =>
            id is null ? null : Norm(id);
        foreach (var a in doc.Areas) a.Id = Norm(a.Id);
        foreach (var t in doc.Templates) t.Id = Norm(t.Id);
        foreach (var r in doc.ScheduleRules)
        {
            r.Id = Norm(r.Id);
            r.AreaId = Norm(r.AreaId);
            r.TemplateId = Norm(r.TemplateId);
        }
        foreach (var x in doc.Sessions)
        {
            x.Id = Norm(x.Id);
            x.AreaId = Norm(x.AreaId);
            x.TemplateId = Norm(x.TemplateId);
            x.ScheduleRuleId = NormOrNull(x.ScheduleRuleId);
            x.ExitRequestId = NormOrNull(x.ExitRequestId);
            x.RescheduledFromId = NormOrNull(x.RescheduledFromId);
        }
        foreach (var r in doc.ExitRequests)
        {
            r.Id = Norm(r.Id);
            r.SessionId = Norm(r.SessionId);
        }
        if (!normalizeEvents) return;
        if (!IntegrityLog.Verify(doc.Events).Ok) return;
        bool eventChanged = false;
        foreach (var e in doc.Events)
        {
            string? sessionId = NormOrNull(e.SessionId);
            string detail = IntegrityLog.NormalizeGuidDetail(
                e.Detail ?? "");
            if (sessionId != e.SessionId
                || detail != e.Detail)
                eventChanged = true;
            e.SessionId = sessionId;
            e.Detail = detail;
        }
        if (!eventChanged) return;
        string prev = IntegrityLog.GenesisHash;
        foreach (var e in doc.Events)
        {
            e.PrevHash = prev;
            e.Hash = IntegrityLog.ComputeHash(e);
            prev = e.Hash;
        }
    }
}

/// <summary>aiProvider values are exactly openai-compatible|anthropic|gemini
/// on both platforms; the generic snake-case enum converter would write
/// "open_ai_compatible", which Android rejects.</summary>
public sealed class AiProviderKindConverter : JsonConverter<AiProviderKind>
{
    public override AiProviderKind Read(
        ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        reader.GetString() switch
        {
            "openai-compatible" => AiProviderKind.OpenAiCompatible,
            "anthropic" => AiProviderKind.Anthropic,
            "gemini" => AiProviderKind.Gemini,
            var other => throw new JsonException($"Unknown aiProvider '{other}'."),
        };

    public override void Write(
        Utf8JsonWriter writer, AiProviderKind value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value switch
        {
            AiProviderKind.OpenAiCompatible => "openai-compatible",
            AiProviderKind.Anthropic => "anthropic",
            AiProviderKind.Gemini => "gemini",
            _ => throw new JsonException("Unknown aiProvider."),
        });
}

/// <summary>Exact-key schema check for backup import: every object must
/// carry exactly its canonical fields — no unknown, missing, or duplicated
/// field at any level.</summary>
internal static class StrictSchema
{
    private static void Exact(JsonElement obj, string field, params string[] keys)
    {
        if (obj.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException($"Backup field '{field}' is not an object.");
        var seen = new HashSet<string>();
        foreach (var prop in obj.EnumerateObject())
            if (!seen.Add(prop.Name))
                throw new InvalidDataException($"Backup field '{field}.{prop.Name}' is duplicated.");
        if (!seen.SetEquals(keys))
            throw new InvalidDataException(
                $"Backup field '{field}' must carry exactly: {string.Join(",", keys)}.");
    }

    private static void Subset(JsonElement obj, string field, params string[] keys)
    {
        if (obj.ValueKind != JsonValueKind.Object) return;
        foreach (var prop in obj.EnumerateObject())
            if (!keys.Contains(prop.Name))
                throw new FutureSchemaException(
                    $"Data field '{field}.{prop.Name}' is from a newer version.");
    }

    /// <summary>Local load: unknown fields at any known level are
    /// future fields. They are reported, never silently stripped
    /// by the next save. Missing fields stay tolerated.</summary>
    public static void CheckNoUnknownFields(JsonElement root)
    {
        Subset(root, "root", "schemaVersion", "areas", "templates",
            "scheduleRules", "sessions", "events", "exitRequests", "settings");
        void EachSubset(string name, params string[] keys)
        {
            if (!root.TryGetProperty(name, out var arr)
                || arr.ValueKind != JsonValueKind.Array) return;
            foreach (var item in arr.EnumerateArray())
                Subset(item, name + "[]", keys);
        }
        EachSubset("areas", "id", "name", "goal", "blockedApps",
            "allowedApps", "blockedSites", "allowedSites", "createdAt",
            "archived");
        EachSubset("templates", "id", "name", "kind", "focusMinutes",
            "breakMinutes", "breaksAllowed", "pausesAllowed",
            "pauseMaxMinutes", "strictness", "isBuiltIn");
        EachSubset("scheduleRules", "id", "areaId", "templateId",
            "weekdays", "startMinuteOfDay", "goalText", "enabled");
        EachSubset("sessions", "id", "areaId", "templateId",
            "scheduleRuleId", "state", "goalText", "plannedStart",
            "plannedMinutes", "startedAt", "endedAt", "breakMinutesTotal",
            "pauseCount", "pauseMinutesTotal", "lateStartMinutes",
            "outcome", "focusScore", "integrityScore", "exitRequestId",
            "rescheduledFromId", "distractionAttempts",
            "pauseOverrunMinutes", "breakLateMinutes", "breakCount",
            "pauseStartedAt", "breakStartedAt", "emergencyBypass");
        EachSubset("events", "seq", "at", "type", "sessionId", "detail",
            "prevHash", "hash");
        EachSubset("exitRequests", "id", "sessionId", "at", "category",
            "answers", "reasonText", "decision", "score", "reasons",
            "decidedBy", "codeHash", "codeExpiresAt", "codeUsedAt",
            "codeAttempts");
        if (root.TryGetProperty("sessions", out var sessions)
            && sessions.ValueKind == JsonValueKind.Array)
            foreach (var session in sessions.EnumerateArray())
                if (session.ValueKind == JsonValueKind.Object
                    && session.TryGetProperty("outcome", out var outcome))
                    Subset(outcome, "sessions[].outcome", "doneCount",
                        "doneUnit", "stuckPoint", "note");
        if (root.TryGetProperty("exitRequests", out var exits)
            && exits.ValueKind == JsonValueKind.Array)
            foreach (var exit in exits.EnumerateArray())
                if (exit.ValueKind == JsonValueKind.Object
                    && exit.TryGetProperty("answers", out var answers))
                    Subset(answers, "exitRequests[].answers", "category",
                        "consequenceText", "someoneElseCanHandle",
                        "delegateNote", "knewBeforeSession",
                        "learnedMinutesAgo", "reasonText");
        if (root.TryGetProperty("settings", out var settings))
            Subset(settings, "settings", "language", "alertsSound",
                "alertsEscalate", "aiProvider", "aiModel", "aiBaseUrl",
                "aiConsentAt", "strongerLock", "dndDuringSession");
    }

    /// <summary>Local load: essential nested fields must be
    /// present with the right shape. A missing name/state/hash/
    /// detail/language/weekdays/decision/outcome is corruption,
    /// never a silent default (unified). Only presence and basic
    /// type are required here; values are judged by ValidateLocal.</summary>
    public static void CheckLocalRequired(JsonElement root)
    {
        void Require(JsonElement obj, string field, string name,
            params JsonValueKind[] kinds)
        {
            if (obj.ValueKind != JsonValueKind.Object
                || !obj.TryGetProperty(name, out var value)
                || !kinds.Contains(value.ValueKind))
                throw new InvalidDataException(
                    $"Data field '{field}.{name}' is missing or malformed.");
        }
        foreach (string name in new[]
                 { "areas", "templates", "scheduleRules", "sessions",
                   "events", "exitRequests" })
            Require(root, "root", name, JsonValueKind.Array);
        Require(root, "root", "settings", JsonValueKind.Object);
        void EachLocal(string name, Action<JsonElement> check)
        {
            foreach (var item in root.GetProperty(name).EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                    throw new InvalidDataException(
                        $"Data field '{name}[]' is not an object.");
                check(item);
            }
        }
        EachLocal("areas", a => Require(a, "areas[]", "name",
            JsonValueKind.String));
        EachLocal("templates", t => Require(t, "templates[]", "name",
            JsonValueKind.String));
        EachLocal("scheduleRules", r => Require(r, "scheduleRules[]",
            "weekdays", JsonValueKind.Array));
        EachLocal("sessions", s =>
        {
            Require(s, "sessions[]", "state", JsonValueKind.String);
            Require(s, "sessions[]", "outcome", JsonValueKind.Object);
        });
        EachLocal("events", e =>
        {
            Require(e, "events[]", "hash", JsonValueKind.String);
            Require(e, "events[]", "prevHash", JsonValueKind.String);
            Require(e, "events[]", "detail", JsonValueKind.String);
        });
        EachLocal("exitRequests", r => Require(r, "exitRequests[]",
            "decision", JsonValueKind.String));
        Require(root.GetProperty("settings"), "settings", "language",
            JsonValueKind.String, JsonValueKind.Null);
    }

    // Type checks unified with Android's reqString/reqLong/reqBool:
    // a number where text belongs, text where a number belongs, a
    // fractional or exponent lexeme for an integer field, or null in a
    // required field is rejected, never coerced.
    private static JsonElement Field(JsonElement obj, string name) =>
        obj.GetProperty(name);
    private static void Str(JsonElement obj, string name, string field)
    {
        if (Field(obj, name).ValueKind != JsonValueKind.String)
            throw new InvalidDataException($"Backup field '{field}.{name}' is not text.");
    }
    private static void StrOrNull(JsonElement obj, string name, string field)
    {
        var v = Field(obj, name);
        if (v.ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
            throw new InvalidDataException($"Backup field '{field}.{name}' is not text or null.");
    }
    private static void Int(JsonElement obj, string name, string field)
    {
        var v = Field(obj, name);
        if (v.ValueKind != JsonValueKind.Number
            || !IsIntegralLexeme(v.GetRawText())
            || !v.TryGetInt64(out _))
            throw new InvalidDataException($"Backup field '{field}.{name}' is not an integer.");
    }
    private static void IntOrNull(JsonElement obj, string name, string field)
    {
        var v = Field(obj, name);
        if (v.ValueKind == JsonValueKind.Null) return;
        if (v.ValueKind != JsonValueKind.Number
            || !IsIntegralLexeme(v.GetRawText())
            || !v.TryGetInt64(out _))
            throw new InvalidDataException($"Backup field '{field}.{name}' is not an integer or null.");
    }
    private static bool IsIntegralLexeme(string raw) =>
        raw.Length > 0 && raw.All(c => char.IsAsciiDigit(c) || c == '-')
        && raw.Count(c => c == '-') == (raw.StartsWith('-') ? 1 : 0);
    private static void Bool(JsonElement obj, string name, string field)
    {
        if (Field(obj, name).ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            throw new InvalidDataException($"Backup field '{field}.{name}' is not a boolean.");
    }
    private static void StrList(JsonElement obj, string name, string field)
    {
        var v = Field(obj, name);
        if (v.ValueKind != JsonValueKind.Array
            || v.EnumerateArray().Any(x => x.ValueKind != JsonValueKind.String))
            throw new InvalidDataException($"Backup field '{field}.{name}' is not a list of text.");
    }
    private static void EnumStr(JsonElement obj, string name, string field,
        params string[] values)
    {
        var v = Field(obj, name);
        if (v.ValueKind != JsonValueKind.String
            || !values.Contains(v.GetString()))
            throw new InvalidDataException($"Backup field '{field}.{name}' is not a known value.");
    }

    private static void Each(JsonElement root, string name, Action<JsonElement> check)
    {
        if (!root.TryGetProperty(name, out var arr) || arr.ValueKind != JsonValueKind.Array)
            throw new InvalidDataException($"Backup field '{name}' is not a list.");
        foreach (var item in arr.EnumerateArray()) check(item);
    }

    public static void CheckDocument(JsonElement root)
    {
        Exact(root, "root", "schemaVersion", "areas", "templates", "scheduleRules",
            "sessions", "events", "exitRequests", "settings");
        Int(root, "schemaVersion", "root");
        Each(root, "areas", a =>
        {
            Exact(a, "areas[]", "id", "name", "goal",
                "blockedApps", "allowedApps", "blockedSites", "allowedSites",
                "createdAt", "archived");
            Str(a, "id", "areas[]"); Str(a, "name", "areas[]"); Str(a, "goal", "areas[]");
            StrList(a, "blockedApps", "areas[]"); StrList(a, "allowedApps", "areas[]");
            StrList(a, "blockedSites", "areas[]"); StrList(a, "allowedSites", "areas[]");
            Int(a, "createdAt", "areas[]"); Bool(a, "archived", "areas[]");
        });
        Each(root, "templates", t =>
        {
            Exact(t, "templates[]", "id", "name", "kind",
                "focusMinutes", "breakMinutes", "breaksAllowed", "pausesAllowed",
                "pauseMaxMinutes", "strictness", "isBuiltIn");
            Str(t, "id", "templates[]"); Str(t, "name", "templates[]");
            EnumStr(t, "kind", "templates[]",
                "exam", "deep", "review", "work", "code", "read", "custom");
            Int(t, "focusMinutes", "templates[]"); Int(t, "breakMinutes", "templates[]");
            Int(t, "breaksAllowed", "templates[]"); Int(t, "pausesAllowed", "templates[]");
            Int(t, "pauseMaxMinutes", "templates[]");
            EnumStr(t, "strictness", "templates[]", "standard", "strict", "exam");
            Bool(t, "isBuiltIn", "templates[]");
        });
        Each(root, "scheduleRules", r =>
        {
            Exact(r, "scheduleRules[]", "id", "areaId",
                "templateId", "weekdays", "startMinuteOfDay", "goalText", "enabled");
            Str(r, "id", "scheduleRules[]"); Str(r, "areaId", "scheduleRules[]");
            Str(r, "templateId", "scheduleRules[]");
            var days = Field(r, "weekdays");
            if (days.ValueKind != JsonValueKind.Array
                || days.EnumerateArray().Any(d => d.ValueKind != JsonValueKind.Number
                    || !IsIntegralLexeme(d.GetRawText())))
                throw new InvalidDataException(
                    "Backup field 'scheduleRules[].weekdays' is not a list of integers.");
            Int(r, "startMinuteOfDay", "scheduleRules[]");
            Str(r, "goalText", "scheduleRules[]"); Bool(r, "enabled", "scheduleRules[]");
        });
        Each(root, "sessions", s =>
        {
            Exact(s, "sessions[]", "id", "areaId", "templateId", "scheduleRuleId",
                "state", "goalText", "plannedStart", "plannedMinutes", "startedAt",
                "endedAt", "breakMinutesTotal", "pauseCount", "pauseMinutesTotal",
                "lateStartMinutes", "outcome", "focusScore", "integrityScore",
                "exitRequestId", "rescheduledFromId", "distractionAttempts",
                "pauseOverrunMinutes", "breakLateMinutes", "breakCount",
                "pauseStartedAt", "breakStartedAt", "emergencyBypass");
            Str(s, "id", "sessions[]"); Str(s, "areaId", "sessions[]");
            Str(s, "templateId", "sessions[]"); StrOrNull(s, "scheduleRuleId", "sessions[]");
            EnumStr(s, "state", "sessions[]", "scheduled", "checkin", "active",
                "paused", "break", "completed", "broken", "missed", "cancelled");
            Str(s, "goalText", "sessions[]");
            Int(s, "plannedStart", "sessions[]"); Int(s, "plannedMinutes", "sessions[]");
            IntOrNull(s, "startedAt", "sessions[]"); IntOrNull(s, "endedAt", "sessions[]");
            Int(s, "breakMinutesTotal", "sessions[]"); Int(s, "pauseCount", "sessions[]");
            Int(s, "pauseMinutesTotal", "sessions[]"); Int(s, "lateStartMinutes", "sessions[]");
            IntOrNull(s, "focusScore", "sessions[]"); IntOrNull(s, "integrityScore", "sessions[]");
            StrOrNull(s, "exitRequestId", "sessions[]");
            StrOrNull(s, "rescheduledFromId", "sessions[]");
            Int(s, "distractionAttempts", "sessions[]");
            Int(s, "pauseOverrunMinutes", "sessions[]");
            Int(s, "breakLateMinutes", "sessions[]"); Int(s, "breakCount", "sessions[]");
            IntOrNull(s, "pauseStartedAt", "sessions[]");
            IntOrNull(s, "breakStartedAt", "sessions[]");
            Bool(s, "emergencyBypass", "sessions[]");
            var outcome = s.GetProperty("outcome");
            Exact(outcome, "sessions[].outcome",
                "doneCount", "doneUnit", "stuckPoint", "note");
            Int(outcome, "doneCount", "sessions[].outcome");
            Str(outcome, "doneUnit", "sessions[].outcome");
            Str(outcome, "stuckPoint", "sessions[].outcome");
            Str(outcome, "note", "sessions[].outcome");
        });
        Each(root, "events", e =>
        {
            Exact(e, "events[]", "seq", "at", "type",
                "sessionId", "detail", "prevHash", "hash");
            Int(e, "seq", "events[]"); Int(e, "at", "events[]");
            Str(e, "type", "events[]"); StrOrNull(e, "sessionId", "events[]");
            Str(e, "detail", "events[]"); Str(e, "prevHash", "events[]");
            Str(e, "hash", "events[]");
        });
        Each(root, "exitRequests", r =>
        {
            Exact(r, "exitRequests[]", "id", "sessionId", "at", "category",
                "answers", "reasonText", "decision", "score", "reasons",
                "decidedBy", "codeHash", "codeExpiresAt", "codeUsedAt", "codeAttempts");
            Str(r, "id", "exitRequests[]"); Str(r, "sessionId", "exitRequests[]");
            Int(r, "at", "exitRequests[]");
            EnumStr(r, "category", "exitRequests[]",
                "health", "family", "work_urgent", "technical", "other");
            Str(r, "reasonText", "exitRequests[]");
            EnumStr(r, "decision", "exitRequests[]", "approved", "rejected");
            Int(r, "score", "exitRequests[]");
            StrList(r, "reasons", "exitRequests[]");
            Str(r, "decidedBy", "exitRequests[]");
            StrOrNull(r, "codeHash", "exitRequests[]");
            IntOrNull(r, "codeExpiresAt", "exitRequests[]");
            IntOrNull(r, "codeUsedAt", "exitRequests[]");
            Int(r, "codeAttempts", "exitRequests[]");
            var answers = r.GetProperty("answers");
            Exact(answers, "exitRequests[].answers", "category",
                "consequenceText", "someoneElseCanHandle", "delegateNote",
                "knewBeforeSession", "learnedMinutesAgo", "reasonText");
            EnumStr(answers, "category", "exitRequests[].answers",
                "health", "family", "work_urgent", "technical", "other");
            Str(answers, "consequenceText", "exitRequests[].answers");
            Bool(answers, "someoneElseCanHandle", "exitRequests[].answers");
            Str(answers, "delegateNote", "exitRequests[].answers");
            Bool(answers, "knewBeforeSession", "exitRequests[].answers");
            IntOrNull(answers, "learnedMinutesAgo", "exitRequests[].answers");
            Str(answers, "reasonText", "exitRequests[].answers");
        });
        var settings = root.GetProperty("settings");
        Exact(settings, "settings", "language", "alertsSound",
            "alertsEscalate", "aiProvider", "aiModel", "aiBaseUrl", "aiConsentAt",
            "strongerLock", "dndDuringSession");
        StrOrNull(settings, "language", "settings");
        Bool(settings, "alertsSound", "settings");
        Bool(settings, "alertsEscalate", "settings");
        var provider = Field(settings, "aiProvider");
        if (provider.ValueKind != JsonValueKind.Null)
            EnumStr(settings, "aiProvider", "settings",
                "openai-compatible", "anthropic", "gemini");
        StrOrNull(settings, "aiModel", "settings");
        StrOrNull(settings, "aiBaseUrl", "settings");
        IntOrNull(settings, "aiConsentAt", "settings");
        Bool(settings, "strongerLock", "settings");
        Bool(settings, "dndDuringSession", "settings");
    }
}

public static class Validation
{
    /// <summary>Unified trim (both platforms): ordinary whitespace plus
    /// NBSP and the zero-width/format spaces .NET Trim leaves behind,
    /// so a name or goal of invisible characters is blank everywhere.</summary>
    /// <summary>Format/invisible characters removed by the
    /// unified trim/clean/strip paths: Unicode format category,
    /// bidi marks, variation selectors, and the combining
    /// grapheme joiner / Mongolian vowel separator spellings.</summary>
    public static bool IsFormatChar(char c) =>
        IsBidiMark(c)
        || System.Globalization.CharUnicodeInfo
            .GetUnicodeCategory(c)
            == System.Globalization.UnicodeCategory.Format
        || c is '\u034F' or '\u115F' or '\u1160'
            or '\u17B4' or '\u17B5' or '\u180E'
            or '\u2065' or '\u2800' or '\u3164'
            or >= '\u180B' and <= '\u180D' or '\u180F'
            or '\uFFA0'
            // Private-use is a name control, never identity
            // (unified): a name carrying it must not export
            // into a backup the other platform refuses.
            or >= '\uE000' and <= '\uF8FF'
            or >= '\uFE00' and <= '\uFE0F';

    /// <summary>Expanded format/invisible mark test by code
    /// point, including astral variation selectors, tags,
    /// musical begin/end marks, and shorthand format controls.
    /// A char-only test cannot see those surrogate pairs.</summary>
    public static bool IsFormatRune(int codePoint) =>
        codePoint <= 0xFFFF
            ? IsFormatChar((char)codePoint)
            : codePoint is >= 0xE0100 and <= 0xE01EF
                // The whole tag plane (E0000, E0002-E001F and
                // E0080-E00FF gaps and E01F0-E0FFF included)
                // and both astral private-use planes are name
                // controls exactly as the BMP private-use area.
                or >= 0xE0000 and <= 0xE0FFF
                or >= 0xF0000 and <= 0xFFFFD
                or >= 0x100000 and <= 0x10FFFD
                or >= 0x1D173 and <= 0x1D17A
                or >= 0x1BCA0 and <= 0x1BCA3
                // Every astral Cf (Egyptian format controls and
                // kin), as Android's expanded set covers them.
                || (codePoint <= 0x10FFFF
                    && System.Text.Rune.GetUnicodeCategory(
                        new System.Text.Rune(codePoint))
                        == System.Globalization.UnicodeCategory.Format);

    public static bool IsFormatRune(System.Text.Rune rune) =>
        IsFormatRune(rune.Value);

    public static bool IsPrivateUseRune(int cp) =>
        cp is >= 0xE000 and <= 0xF8FF
            or >= 0xF0000 and <= 0xFFFFD
            or >= 0x100000 and <= 0x10FFFD;

    // Separator controls: private-use and noncharacters never
    // delete-join neighbouring text in strip/clean/trim paths.
    public static bool IsSeparatorControlRune(int cp) =>
        IsPrivateUseRune(cp) || IsNoncharacterRune(cp);

    /// <summary>Removes every expanded format mark, astral
    /// marks included, without leaving lone surrogates.</summary>
    public static string StripFormatMarks(string? s)
    {
        string input = s ?? "";
        // Fast path: text with nothing to strip or replace
        // stands as itself. Rebuilding every long goal on
        // every validation pass was the import memory peak.
        bool clean = true;
        for (int i = 0; i < input.Length; i++)
        {
            char c = input[i];
            if (c < 0x80) continue;
            if (char.IsSurrogate(c)
                || IsSeparatorControlRune(c)
                || IsFormatChar(c))
            { clean = false; break; }
        }
        if (clean) return input;
        var sb = new System.Text.StringBuilder(input.Length);
        for (int i = 0; i < input.Length;)
        {
            char c = input[i];
            if (char.IsHighSurrogate(c)
                && i + 1 < input.Length
                && char.IsLowSurrogate(input[i + 1]))
            {
                int cp = char.ConvertToUtf32(c, input[i + 1]);
                if (IsSeparatorControlRune(cp)) sb.Append(' ');
                else if (!IsFormatRune(cp)) sb.Append(c).Append(input[i + 1]);
                i += 2;
                continue;
            }
            // Cleaning a lone surrogate yields U+FFFD,
            // never deletion (which would join neighbours).
            if (char.IsSurrogate(c)) sb.Append('\uFFFD');
            else if (IsSeparatorControlRune(c))
                sb.Append(' ');
            else if (!IsFormatChar(c))
                sb.Append(c);
            i++;
        }
        return sb.ToString();
    }

    /// <summary>String.Normalize that never throws on
    /// U+FFFE or a lone surrogate: .NET refuses both, so the
    /// text normalises in segments around them and they pass
    /// through unchanged (callers that must refuse them check
    /// separately). A passphrase or name carrying U+FFFE is
    /// judged, never an escaping ArgumentException.</summary>
    public static string NormalizeSafe(string? s,
        System.Text.NormalizationForm form) =>
        Unicode16.Normalize(s ?? "", form);

    public static string CleanLoneSurrogates(string? s) =>
        Unicode16.CleanLone(s ?? "");

    public static string TrimUnified(string? s)
    {
        // Every C0 control trims from the ends (Java trim
        // parity), plus DEL, NEL/BOM and the Unicode spaces.
        string t = StripFormatMarks(s);
        int start = 0, end = t.Length;
        while (start < end && IsTrimChar(t[start])) start++;
        while (end > start && IsTrimChar(t[end - 1])) end--;
        return start == 0 && end == t.Length
            ? t : t[start..end];
    }

    private static bool IsTrimChar(char c) =>
        c <= ' ' || c is >= '\u007F' and <= '\u009F' or '\u00A0'
            or '\u1680' or '\u2028' or '\u2029' or '\u202F'
            or '\u205F' or '\u3000' or '\uFEFF'
            || (c >= '\u2000' && c <= '\u200A');

    public static bool IsBlankUnified(string? s) => TrimUnified(s).Length == 0;

    /// <summary>At least one letter or digit: punctuation-only or
    /// invisible-only text is not a visible goal or name.</summary>
    public static bool HasLetterOrDigit(string? s) =>
        s is not null && s.EnumerateRunes().Any(r =>
            !IsFormatRune(r.Value)
            && Unicode16.IsLetterOrDigit(r.Value));

    public static bool IsVisibleGoal(string? s) =>
        !IsBlankUnified(s) && HasLetterOrDigit(s)
        && !HasUnpairedSurrogate(s)
        && s!.EnumerateRunes().All(r =>
            !IsPrivateUseRune(r.Value))
        && !HasBidiOrControl(s)
        && s!.EnumerateRunes().All(r =>
            r.Value == ' '
            // The expanded unified format set, not the raw
            // Cf category alone (variation selectors and kin
            // are format marks here too).
            || (!IsFormatRune(r.Value)
                && Unicode16.Category(r.Value)
                    is not (System.Globalization.UnicodeCategory.Control
                        or System.Globalization.UnicodeCategory.LineSeparator
                        or System.Globalization.UnicodeCategory.ParagraphSeparator)));

    /// <summary>Entity name rule (template/area, unified): visible
    /// letter or digit required, no bidi/control, length capped,
    /// and the reserved "builtin:" prefix is refused.</summary>
    public static bool IsValidEntityName(string? name) =>
        name is not null
        // Canonical form only: Unicode-space/format padding
        // is not part of a name (the UI trims before here,
        // strict import refuses padded names the same way).
        && name == TrimUnified(name)
        && !HasUnpairedSurrogate(name)
        && name.EnumerateRunes().All(r =>
            !IsPrivateUseRune(r.Value))
        && HasLetterOrDigit(name) && !HasBidiOrControl(name)
        // U+2028/U+2029 are line/paragraph separators, not
        // single-line name text (unified with Android).
        && !name.Contains('\u2028') && !name.Contains('\u2029')
        && !TrimUnified(name).StartsWith("builtin:",
            StringComparison.OrdinalIgnoreCase);

    /// <summary>Multiline note cleaning: bidi/format marks are
    /// removed and CRLF/CR fold to LF, which is preserved; every
    /// other control character becomes a space. Single-line fields
    /// keep using StripBidi, where newline is a space.</summary>
    public static string CleanMultiline(string? s)
    {
        if (s is null) return "";
        var sb = new System.Text.StringBuilder(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (char.IsHighSurrogate(c)
                && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])
                && IsSeparatorControlRune(
                    char.ConvertToUtf32(c, s[i + 1])))
            { sb.Append(' '); i++; continue; }
            if (char.IsHighSurrogate(c)
                && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])
                && IsFormatRune(char.ConvertToUtf32(c, s[i + 1])))
            { i++; continue; }
            if (IsSeparatorControlRune(c))
            { sb.Append(' '); continue; }
            if (IsFormatChar(c)) continue;
            if (c is '\u2028' or '\u2029')
            { sb.Append(' '); continue; }
            if (c == '\r')
            {
                sb.Append('\n');
                if (i + 1 < s.Length && s[i + 1] == '\n') i++;
                continue;
            }
            if (char.IsHighSurrogate(c)
                && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
            {
                sb.Append(c).Append(s[++i]);
                continue;
            }
            if (char.IsSurrogate(c))
            { sb.Append('\uFFFD'); continue; }
            sb.Append(c == '\n' ? '\n'
                : char.IsControl(c) ? ' ' : c);
        }
        return TrimUnified(sb.ToString());
    }

    /// <summary>True when the text carries a lone (unpaired)
    /// surrogate: not valid Unicode text, and silently encoding
    /// it would collapse distinct strings onto U+FFFD.</summary>
    public static bool HasUnpairedSurrogate(string? s)
    {
        if (s is null) return false;
        for (int i = 0; i < s.Length; i++)
        {
            if (char.IsHighSurrogate(s[i]))
            {
                if (i + 1 >= s.Length
                    || !char.IsLowSurrogate(s[i + 1])) return true;
                i++;
            }
            else if (char.IsLowSurrogate(s[i])) return true;
        }
        return false;
    }

    /// <summary>Strict id, unified with Android: 1..128 chars,
    /// first alphanumeric, then [A-Za-z0-9._-], or a GUID in
    /// any spelling (D/N/B/P, braced or parenthesised bare
    /// form, any letter case) per SPEC: a braced or
    /// parenthesised GUID joins its record and prints as
    /// lowercase D on import, in joins and on export.
    /// Arabic, a colon, a leading dot, malformed braces, or
    /// a 200-char id is refused.</summary>
    public static bool IsStrictId(string? id) =>
        IsGuidSpelling(id)
        || (id is { Length: >= 1 and <= 128 }
            && char.IsAsciiLetterOrDigit(id[0])
            && id.All(c => char.IsAsciiLetterOrDigit(c)
                || c is '.' or '_' or '-'));

    /// <summary>A GUID exactly as written in D, N, B or P
    /// form, or the braced/parenthesised bare form {N}/(N),
    /// in any letter case. Padding is not a spelling.</summary>
    public static bool IsGuidSpelling(string? id)
    {
        if (id is null) return false;
        // Exact lengths: TryParseExact alone tolerates
        // surrounding whitespace, which is not a spelling.
        if ((id.Length == 36
                && Guid.TryParseExact(id, "D", out _))
            || (id.Length == 32
                && Guid.TryParseExact(id, "N", out _))
            || (id.Length == 38
                && (Guid.TryParseExact(id, "B", out _)
                    || Guid.TryParseExact(id, "P", out _))))
            return true;
        return id.Length == 34
            && ((id[0] == '{' && id[^1] == '}')
                || (id[0] == '(' && id[^1] == ')'))
            && Guid.TryParseExact(id[1..^1], "N", out _);
    }

    /// <summary>Duplicate-detection key for an id: a GUID in any
    /// case is the same id; anything else is itself.</summary>
    public static string NormalizedIdKey(string? id)
    {
        // Padding (including NEL) never makes two spellings
        // of one GUID different keys.
        string t = TrimUnified(id);
        // Every GUID spelling (D/N/B/P, any case) is the
 // Same id: an uppercase or braced GUID
        // never forms a second identity beside its
        // lowercase D form.
        if (Guid.TryParseExact(t, "D", out var guid)
            || Guid.TryParseExact(t, "N", out guid)
            || Guid.TryParseExact(t, "B", out guid)
            || Guid.TryParseExact(t, "P", out guid))
            return guid.ToString("D");
        // Braced or parenthesised bare form ({N} / (N))
        // joins the same record, as on Android.
        if (t.Length > 2
            && ((t[0] == '{' && t[^1] == '}')
                || (t[0] == '(' && t[^1] == ')'))
            && Guid.TryParseExact(t[1..^1], "N", out guid))
            return guid.ToString("D");
        return t;
    }

    /// <summary>Unicode noncharacters: U+FDD0..U+FDEF and
 /// Every plane-ending U+xFFFE/U+xFFFF.</summary>
    public static bool IsNoncharacterRune(int cp) =>
        cp is >= 0xFDD0 and <= 0xFDEF
        || (cp >= 0xFFFE && (cp & 0xFFFE) == 0xFFFE);

    /// <summary>Bare domain like "youtube.com" or "music.youtube.com": no scheme,
    /// no path, no port, no wildcard, at least one dot.</summary>
    public static bool IsBareDomain(string? s)
    {
        if (s is null || s != TrimUnified(s) || s.Length > 253) return false;
        s = JavaLower(s);
        if (s.Contains("://") || s.Contains('/') || s.Contains(':') || s.Contains('*')
            || s.Contains(' ') || s.StartsWith('.') || s.EndsWith('.')) return false;
        var labels = s.Split('.');
        if (labels.Length < 2) return false;
        foreach (var l in labels)
        {
            if (l.Length is 0 or > 63 || l.StartsWith('-') || l.EndsWith('-')) return false;
            if (!l.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')) return false;
        }
        // www.<tld> alone is not a site: the www prefix needs a
        // real domain behind it (www.com is invalid, unified).
        if (labels.Length == 2 && labels[0] == "www") return false;
        // An executable/file name is not a site: Discord.exe is a
        // process, never a domain, however TLD-shaped "exe" looks.
        // The full Android list, unified: js/bin/deb/rpm/dmg/pkg/
        // sys/reg/lnk/vb/wsh/xll and the rest refuse too.
        if (FileNameTlds.Contains(labels[^1])) return false;
        return labels[^1].Length >= 2 && labels[^1].All(char.IsAsciiLetter);
    }

    private static readonly HashSet<string> FileNameTlds = new()
    {
        "exe", "dll", "bat", "cmd", "scr", "msi", "apk", "jar",
        "ps1", "vbs", "js", "mjs", "bin", "deb", "rpm", "dmg",
        "pkg", "sys", "ocx", "cpl", "hta", "wsf", "jse", "vbe",
        "gadget", "ins", "isp", "jnlp", "lib", "lnk", "mde",
        "msc", "msp", "nsh", "pif", "reg", "rgs", "sct", "shb",
        "shs", "u3p", "vb", "vxd", "wsc", "wsh", "xbap", "xll",
    };

    /// <summary>Java String.trim(): only chars &lt;= 0x20. Site
    /// spelling never silently sheds NBSP/invisible padding
    /// into acceptance (unified with Android siteKey).</summary>
    public static string JavaTrim(string? s)
    {
        string v = s ?? "";
        int a = 0, b = v.Length;
        while (a < b && v[a] <= ' ') a++;
        while (b > a && v[b - 1] <= ' ') b--;
        return v[a..b];
    }

    /// <summary>Java toLowerCase(Locale.ROOT) for the one
    /// expansion that matters here: İ lowers to i + combining
    /// dot above, never to a bare ASCII i.</summary>
    public static string JavaLower(string s) =>
        Unicode16.Lower(s);

    public static string NormalizeDomain(string s)
    {
        string t = JavaTrim(s);
        // Only the unified fold list, never general FormKC:
        // fullwidth ASCII and the dot spellings (ideographic,
        // small, vertical and halfwidth full stops) fold to
        // the ASCII site they spell, so a fullwidth entry is
        // accepted and stored canonical. A superscript,
        // circled, squared or ligature spelling does not
        // fold: youtube².com is refused as written, never
        // rewritten youtube2.com. The fold output carries no
        // foldable character, so SiteKey is idempotent
        // (a<U+FE12>b, a<U+3002>b and a.b are one key at once,
        // not a chain of rewrites).
        var sb = new System.Text.StringBuilder(t.Length);
        foreach (char c in t)
        {
            if (c is >= '\uFF01' and <= '\uFF5E')
                sb.Append((char)(c - 0xFEE0));
            else if (c is '\u3002' or '\uFE52' or '\uFE12'
                    or '\uFF61')
                sb.Append('.');
            else sb.Append(c);
        }
        return JavaLower(JavaTrim(sb.ToString()).TrimEnd('.'));
    }

    /// <summary>Comparison/storage key for a site: unified
    /// trim, lower case, every trailing dot removed, and a
    /// www prefix folded only when the remainder is itself a
    /// valid bare domain. Applying it to its own output is a
    /// no-op (idempotent), including "www.example.com..".</summary>
    public static string SiteKey(string? s)
    {
        string d = NormalizeDomain(s ?? "");
        // Repeated www. folds fully: siteKey is idempotent.
        while (d.StartsWith("www.", StringComparison.Ordinal)
            && IsBareDomain(d[4..]))
            d = d[4..];
        return d;
    }

    /// <summary>Bidi/format controls that must never appear in a process
    /// name or an event detail: they can disguise what the record says.</summary>
    // Unified bidi/format set (both platforms): directional marks and
    // embeddings/isolates, zero-width characters, word joiner, soft
    // hyphen, Arabic letter mark, and the BOM. None may disguise a
    // name, a process, or a record.
    private static bool IsBidiMark(char c) =>
        c is '\u00AD' or '\u061C' or '\u180E'
            or '\u200B' or '\u200C' or '\u200D' or '\u200E' or '\u200F'
            or '\u202A' or '\u202B' or '\u202C' or '\u202D' or '\u202E'
            or '\u2060' or '\u2061' or '\u2062' or '\u2063' or '\u2064'
            or '\u2066' or '\u2067' or '\u2068' or '\u2069'
            or '\u206A' or '\u206B' or '\u206C' or '\u206D' or '\u206E' or '\u206F'
            or '\uFEFF' or '\uFFFE' or '\uFFFF';

    public static bool HasBidiOrControl(string? s) =>
        // A lone surrogate enumerates as U+FFFD, so it is
        // checked explicitly: invalid text is flagged, never
        // waved through as a replacement character.
        s is not null && (HasUnpairedSurrogate(s)
            || s.EnumerateRunes().Any(r =>
            r.Value is 0x2028 or 0x2029
            || IsNoncharacterRune(r.Value)
            || (r.Value <= 0xFFFF
                ? char.IsControl((char)r.Value)
                    || IsFormatChar((char)r.Value)
                : IsFormatRune(r.Value))));

    /// <summary>Bidi/format marks (U+061C included) are removed; every
    /// control character — newline and tab included — becomes a space, so
    /// cleaned text can never break a line-based record or disguise one.</summary>
    public static string StripBidi(string? s)
    {
        if (s is null) return "";
        var sb = new System.Text.StringBuilder(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (char.IsHighSurrogate(c)
                && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])
                && IsSeparatorControlRune(
                    char.ConvertToUtf32(c, s[i + 1])))
            { sb.Append(' '); i++; continue; }
            if (char.IsHighSurrogate(c)
                && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])
                && IsFormatRune(char.ConvertToUtf32(c, s[i + 1])))
            { i++; continue; }
            if (IsSeparatorControlRune(c))
            { sb.Append(' '); continue; }
            if (IsFormatChar(c)) continue;
            if (c is '\u2028' or '\u2029')
            { sb.Append(' '); continue; }
            // CRLF is one line break, one space: never two.
            if (c == '\r')
            {
                sb.Append(' ');
                if (i + 1 < s.Length && s[i + 1] == '\n') i++;
                continue;
            }
            if (char.IsHighSurrogate(c)
                && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
            {
                sb.Append(c).Append(s[++i]);
                continue;
            }
            // Cleaning a lone surrogate yields U+FFFD,
            // never deletion.
            if (char.IsSurrogate(c))
            { sb.Append('\uFFFD'); continue; }
            sb.Append(char.IsControl(c) ? ' ' : c);
        }
        return sb.ToString();
    }

    /// <summary>Android package name, e.g. "com.discord": dot-separated
    /// segments starting with a letter. Backups cross platforms, so an
    /// area's app list may hold a package name or a Windows .exe name.</summary>
    public static bool IsPackageName(string? s)
    {
        if (s is null || s != TrimUnified(s) || s.Length > 260) return false;
        if (HasBidiOrControl(s) || s.Contains(' ') || s.Contains(';')
            || s.Contains('=') || s.Contains('/') || s.Contains('\\')) return false;
        var parts = s.Split('.');
        if (parts.Length < 2) return false;
        foreach (var p in parts)
        {
            if (p.Length == 0
                || !(char.IsAsciiLetter(p[0]) || p[0] == '_'))
                return false;
            if (!p.All(c => char.IsAsciiLetterOrDigit(c) || c == '_')) return false;
        }
        return true;
    }

    public static bool IsAppIdentifier(string? s) =>
        IsProcessImageName(s) || IsPackageName(s);

    /// <summary>Canonical app entry (unified): a package name or
    /// an .exe image name with its case preserved exactly
    /// (com.Slack, Discord.exe) — including names with '+',
    /// spaces, parentheses, hyphens, é, or Arabic letters
    /// (notepad++.exe, my app.exe, a+b.exe). Paths are never
    /// canonical: a backup entry is an image name, and strict
    /// validation refuses paths. Length is capped at 260.</summary>
    public static bool IsCanonicalAppEntry(string? entry) =>
        IsCanonicalAppEntryCore(entry)
        // Identity is folded, unified with Android: the
        // canonical form is the folded ASCII entry, so a
        // fullwidth, ligature, underscore-lookalike or
        // circled spelling is accepted as an entry but is
        // not itself canonical and never travels in a
        // backup the other platform would refuse. An NFD
        // spelling stays itself (its fold is not ASCII).
        && CanonicalizeAppEntry(entry) == entry;

    private static bool IsCanonicalAppEntryCore(string? entry)
    {
        if (entry is null || entry.Length is 0 or > 260
            || entry != TrimUnified(entry) || HasBidiOrControl(entry)
            || entry.Contains('\\') || entry.Contains('/'))
            return false;
        if (HasUnpairedSurrogate(entry))
            return false;
        if (IsPackageName(entry)) return true;
        return IsProcessImageName(entry)
            && entry.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Fullwidth ASCII, Latin ligatures and underscore
    /// look-alikes fold to the ASCII entry they impersonate,
    /// exactly as Android foldAppEntry: a blocked app typed
    /// in those forms still matches its real name. Other
    /// scripts (Arabic, accented, NFD) pass through.</summary>
    private static string FoldAppEntry(string e)
    {
        System.Text.StringBuilder? b = null;
        for (int i = 0; i < e.Length; i++)
        {
            char c = e[i];
            string? folded = null;
            if (c is >= '\uFF01' and <= '\uFF5E')
                folded = ((char)(c - 0xFEE0)).ToString();
            else if (c == '\u3000') folded = " ";
            else if (c == '\uFB00') folded = "ff";
            else if (c == '\uFB01') folded = "fi";
            else if (c == '\uFB02') folded = "fl";
            else if (c == '\uFB03') folded = "ffi";
            else if (c == '\uFB04') folded = "ffl";
            else if (c is '\uFB05' or '\uFB06') folded = "st";
            else if (c is '\u02CD' or '\u2017' or '\u203F'
                    or '\u2054' or '\uFE33' or '\uFE34'
                    or '\uFE4D' or '\uFE4E' or '\uFE4F')
                folded = "_";
            else if (c is '\uFE59' or '\u207D' or '\u208D')
                folded = "(";
            else if (c is '\uFE5A' or '\u207E' or '\u208E')
                folded = ")";
            if (folded is null)
            {
                b?.Append(c);
            }
            else
            {
                b ??= new System.Text.StringBuilder(e.Length)
                    .Append(e, 0, i);
                b.Append(folded);
            }
        }
        return b?.ToString() ?? e;
    }

    /// <summary>Best canonical form of a locally stored app entry, or
    /// null when it cannot be canonicalised without losing meaning
    /// (export then refuses with a report instead of silently
    /// dropping or flattening it). A stored Windows path
    /// canonicalises to its image name alone.</summary>
    /// <summary>App-entry name controls: soft hyphen,
    /// private-use, the tag plane, a lone surrogate and any
    /// unassigned codepoint. They refuse the entry outright
    /// in ValidateArea (UI) and on import alike, never
    /// stripped or folded into a different process name.
    /// Assigned-ness is judged by the Unicode 16 table, so
    /// a newer-script name is not unassigned here.</summary>
    public static bool HasAppNameControl(string? entry) =>
        entry is not null
        && (HasUnpairedSurrogate(entry)
            || entry.EnumerateRunes().Any(r =>
                r.Value == 0x00AD
                || IsPrivateUseRune(r.Value)
                || r.Value is >= 0xE0000 and <= 0xE0FFF
                || Unicode16.Category(r.Value)
                    == System.Globalization.UnicodeCategory
                        .OtherNotAssigned));

    public static string? CanonicalizeAppEntry(string? entry)
    {
        if (entry is null || HasAppNameControl(entry))
            return null;
        // NEL / noncharacters are never silently trimmed or
        // stripped into a different process name.
        if (entry.Any(c => c is '\u0085' or '\uFFFE' or '\uFFFF')
            || entry.EnumerateRunes().Any(r =>
                IsNoncharacterRune(r.Value)
                || r.Value is 0x2028 or 0x2029))
            return null;
        string e = FoldAppEntry(TrimUnified(entry));
        if (HasUnpairedSurrogate(e)) return null;
        if (IsCanonicalAppEntryCore(e)) return e;
        // NFKC impersonations (circled, squared, superscript
        // forms) fold when the whole result is the ASCII
        // entry they impersonate (Ⓓiscord.exe is accepted
        // as discord.exe); other scripts keep their identity
        // and never flatten through NFKC.
        string nfkc = NormalizeSafe(e,
            System.Text.NormalizationForm.FormKC);
        if (nfkc != e && nfkc.All(c => c < 0x80))
        {
            string folded = FoldAppEntry(JavaLower(nfkc));
            if (IsCanonicalAppEntryCore(folded)) return folded;
        }
        int cut = Math.Max(e.LastIndexOf('\\'), e.LastIndexOf('/'));
        string leaf = cut >= 0 ? e[(cut + 1)..] : e;
        if (cut >= 0 && !(e.Length >= 3 && char.IsAsciiLetter(e[0])
                && e[1] == ':' && e[2] is '\\' or '/'))
            return null;
        // Case is preserved exactly: com.Slack and Discord.exe
        // travel as written, never lowered.
        return cut >= 0 && IsCanonicalAppEntryCore(leaf)
            ? leaf : null;
    }

    /// <summary>Windows process image name, e.g. "Discord.exe". No path separators.</summary>
    public static bool IsProcessImageName(string? s)
    {
        // A full path, surrounding/invisible padding, or a blank stem
        // is not an image name (unified with Android).
        if (s is null || s != TrimUnified(s) || IsBlankUnified(s)) return false;
        // A leading + or - is a formula/flag spelling, never an
        // app entry (internal + in notepad++.exe stays valid).
        if (s[0] is '+' or '-') return false;
        // Private-use/unassigned/noncharacter runes never
 // Match a real image name.
        if (s.EnumerateRunes().Any(r =>
                IsNoncharacterRune(r.Value)
                || Unicode16.Category(r.Value)
                    is System.Globalization.UnicodeCategory
                        .PrivateUse
                    or System.Globalization.UnicodeCategory
                        .OtherNotAssigned))
            return false;
        // ';' and '=' would corrupt the key=value event detail the attempt
        // is recorded in; newlines and bidi controls disguise the record.
        if (s.Length > 260 || HasBidiOrControl(s)
            || s.Contains('\\') || s.Contains('/') || s.Contains(':')
            || s.Contains(';') || s.Contains('=')) return false;
        // Only the ordinary space may separate words: NBSP and
        // other Unicode whitespace/format characters disguise the
        // name and never match a real image name.
        if (s.EnumerateRunes().Any(r =>
                (System.Text.Rune.IsWhiteSpace(r)
                    && r.Value != ' ')
                || IsFormatRune(r.Value)))
            return false;
        if (!s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            || s.Length <= 4) return false;
        string stem = s[..^4];
        // The stem must carry a letter or digit: "+++.exe" and
        // "---.exe" are punctuation, not an application.
        // ".hidden.exe", "a..b.exe", "app..exe" and "app .exe"
        // are real Windows files and are accepted.
        if (!HasLetterOrDigit(stem) || IsBlankUnified(stem)
            || stem != stem.TrimStart()
            || stem.Any(c => c is '<' or '>' or '"' or '|' or '?' or '*'))
            return false;
        // First-rune rule, unified with Android: a letter or
        // digit, a balanced parenthesised name, a _ # @ ~
        // dingbat/emoji or hidden-dot prefix before a letter
        // or digit. A circled or superscript first letter is
        // an impersonation spelling: canonicalisation folds
        // it, it is never itself the canonical entry.
        var runes = stem.EnumerateRunes().ToList();
        int first = runes[0].Value;
        int second = runes.Count > 1 ? runes[1].Value : -1;
        bool SecondIsLetterOrDigit() => second >= 0
            && Unicode16.IsLetterOrDigit(second);
        bool bracketed = (first == '(' && stem.EndsWith(')'))
            || (first == '[' && stem.EndsWith(']'))
            || (first == '{' && stem.EndsWith('}'));
        bool prefixed = first is '_' or '#' or '@' or '~' or '.'
            || first is >= 0x2600 and <= 0x27BF
            || first >= 0x1F000;
        return Unicode16.IsLetterOrDigit(first)
            || (bracketed && stem.Length > 2
                && SecondIsLetterOrDigit())
            || (prefixed && SecondIsLetterOrDigit());
    }

    /// <summary>One site as typed: a bare domain, a
    /// host/path, a host:port, or a full http(s) URL all
    /// reduce to the canonical site key. Anything else is
    /// returned trimmed but untouched, so validation can
    /// name it instead of it vanishing.</summary>
    public static string NormalizeSiteInput(string? entry)
    {
        // Tab and pipe are rejected as written (Android):
        // keep the line intact so validation names it,
        // never fold the tab into a space first.
        string rawEntry = (entry ?? "").Trim(' ');
        if (rawEntry.Contains('\t') || rawEntry.Contains('|'))
            return rawEntry;
        // Format/private-use/tag runes disguise the host:
        // judged on the raw entry before strip-bidi can
        // remove them, returned as written so validation
        // refuses instead of a stripped bare domain.
        if (rawEntry.EnumerateRunes().Any(r =>
                IsFormatRune(r.Value)
                || IsPrivateUseRune(r.Value)
                || r.Value is >= 0xE0000 and <= 0xE0FFF))
            return rawEntry;
        string t = TrimUnified(StripBidi(entry ?? ""));
        if (t.Length == 0) return t;
        if (t.Any(c => c is '\u0085' or '\uFFFE' or '\uFFFF')
            || t.EnumerateRunes().Any(r =>
                IsNoncharacterRune(r.Value)))
            return t;
        string host = t;
        bool hasScheme = false;
        int scheme = t.IndexOf("://", StringComparison.Ordinal);
        if (scheme > 0)
        {
            string proto = t[..scheme];
            if (!proto.Equals("http",
                    StringComparison.OrdinalIgnoreCase)
                && !proto.Equals("https",
                    StringComparison.OrdinalIgnoreCase))
                return t;
            hasScheme = true;
            host = t[(scheme + 3)..];
            int at = host.LastIndexOf('@');
            int slash = host.IndexOfAny(new[] { '/', '?', '#' });
            if (at >= 0 && (slash < 0 || at < slash))
                host = host[(at + 1)..];
        }
        int cut = host.IndexOfAny(new[] { '/', '?', '#' });
        if (cut >= 0) host = host[..cut];
        if (host.StartsWith('[')) return t;
        int colon = host.LastIndexOf(':');
        if (colon > 0)
        {
            // host:port without a scheme is rejected as
            // written (Android parity), never stripped into
            // a bare domain. Only a full http(s) URL sheds
            // its port.
            if (!hasScheme) return t;
            string port = host[(colon + 1)..];
            if (port.Length == 0 || !port.All(char.IsAsciiDigit))
                return t;
            host = host[..colon];
        }
        string key = SiteKey(host);
        return IsBareDomain(key) ? key : t;
    }

    /// <summary>Site list as typed in the UI: entries split
    /// on newlines, commas (Latin/Arabic) and semicolons
    /// (Latin/Arabic); each entry normalised; duplicates
    /// fold.</summary>
    public static List<string> ParseSiteListInput(string? text)
    {
        var result = new List<string>();
        var seen = new HashSet<string>();
        foreach (string part in (text ?? "").Split(
                     new[] { '\n', '\r', ',', '\u060C', ';',
                         '\u061B', '\uFF0C', '\uFF1B',
                         '\u3001', '\u2028', '\u2029',
                         '\u0085' }))
        {
            string entry = NormalizeSiteInput(part);
            if (entry.Length > 0 && seen.Add(entry))
                result.Add(entry);
        }
        return result;
    }

    /// <summary>App list as typed in the UI, unified with
    /// the site list rules that apply to apps: one entry per
    /// line (app names may contain spaces/commas), each
    /// canonicalised when possible, invalid entries kept
    /// verbatim so validation can name the line, duplicates
    /// folded by canonical identity case-insensitively.</summary>
    public static List<string> ParseAppListInput(string? text)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(
            StringComparer.OrdinalIgnoreCase);
        foreach (string part in (text ?? "").Split('\n'))
        {
            string entry = TrimUnified(StripBidi(part));
            if (entry.Length == 0) continue;
            string canonical =
                CanonicalizeAppEntry(entry) ?? entry;
            if (seen.Add(canonical)) result.Add(canonical);
        }
        return result;
    }

    /// <summary>Site comparison form: "www.youtube.com" and "youtube.com"
    /// are the same site for blocked/allowed purposes.</summary>
    public static string NormalizeSiteForCompare(string s) =>
        SiteKey(s);

    public static IReadOnlyList<string> ValidateArea(Area a)
    {
        var errors = new List<string>();
        if (!IsValidEntityName(a.Name)
            || a.Name.Length > DocumentBounds.MaxNameLength)
            errors.Add("area_name_required");
        if (a.BlockedSites.Count > DocumentBounds.MaxListEntries
            || a.AllowedSites.Count > DocumentBounds.MaxListEntries
            || a.BlockedApps.Count > DocumentBounds.MaxListEntries
            || a.AllowedApps.Count > DocumentBounds.MaxListEntries)
            errors.Add("list_too_long");
        // Canonical forms are computed once and cached in sets:
        // duplicate and overlap checks reuse them instead of
        // re-canonicalising every entry per check, so a full
        // 1000-entry area validates in linear time.
        string[] blockedSites = a.BlockedSites
            .Select(NormalizeSiteForCompare).ToArray();
        string[] allowedSites = a.AllowedSites
            .Select(NormalizeSiteForCompare).ToArray();
        string?[] blockedApps = a.BlockedApps
            .Select(CanonicalizeAppEntry).ToArray();
        string?[] allowedApps = a.AllowedApps
            .Select(CanonicalizeAppEntry).ToArray();
        foreach (var s in a.BlockedSites.Concat(a.AllowedSites))
            if (s is null || s.Contains('\t') || s.Contains('|')
                || !IsBareDomain(NormalizeSiteInput(s)))
                errors.Add($"invalid_domain:{s}");
        for (int i = 0; i < a.BlockedApps.Count; i++)
            if (blockedApps[i] is null)
                errors.Add($"invalid_process:{a.BlockedApps[i]}");
        for (int i = 0; i < a.AllowedApps.Count; i++)
            if (allowedApps[i] is null)
                errors.Add($"invalid_process:{a.AllowedApps[i]}");
        // www/bare forms of one site are duplicates within a list,
        // exactly as across blocked/allowed; app duplicates and
        // overlap judge case-insensitively (Discord.exe and
        // discord.EXE are one application).
        void Duplicates<T>(IReadOnlyList<T> keys,
            IReadOnlyList<string> raw, string code)
        {
            var seen = new HashSet<string>(
                StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < keys.Count; i++)
                if (!seen.Add(keys[i]?.ToString() ?? raw[i]))
                    errors.Add($"{code}:{raw[i]}");
        }
        Duplicates(blockedSites, a.BlockedSites, "duplicate_site");
        Duplicates(allowedSites, a.AllowedSites, "duplicate_site");
        Duplicates(blockedApps, a.BlockedApps, "duplicate_app");
        Duplicates(allowedApps, a.AllowedApps, "duplicate_app");
        var allowedAppSet = new HashSet<string>(
            allowedApps.Select((c, i) => c ?? a.AllowedApps[i]),
            StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < a.BlockedApps.Count; i++)
            if (allowedAppSet.Contains(
                    blockedApps[i] ?? a.BlockedApps[i]))
                errors.Add($"blocked_and_allowed:{a.BlockedApps[i]}");
        var allowedSiteSet = new HashSet<string>(allowedSites,
            StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < a.BlockedSites.Count; i++)
            if (allowedSiteSet.Contains(blockedSites[i]))
                errors.Add($"blocked_and_allowed:{a.BlockedSites[i]}");
        return errors;
    }

    /// <summary>Whole planned span of a template: every
    /// focus block (breaks+1 of them), every break, and
    /// every pause.</summary>
    public static long TemplateCompositeMinutes(Template t)
    {
        // Saturating, never negative: hostile negative or
        // extreme fields cannot wrap the composite under
        // the cap or below zero.
        const long cap = long.MaxValue / 4;
        static long Mul(long a, long b)
        {
            if (a == 0 || b == 0) return 0;
            if (Math.Abs(a) > cap / Math.Abs(b))
                return Math.Sign(a) == Math.Sign(b) ? cap : -cap;
            return a * b;
        }
        // Each field clamps at zero first: negative fields
        // cannot multiply into a positive composite.
        long total = Mul(Math.Max(0, t.FocusMinutes),
                (long)Math.Max(0, t.BreaksAllowed) + 1L);
        total = Math.Clamp(total + Mul(
            Math.Max(0, t.BreakMinutes),
            Math.Max(0, t.BreaksAllowed)), -cap, cap);
        total = Math.Clamp(total + Mul(
            Math.Max(0, t.PauseMaxMinutes),
            Math.Max(0, t.PausesAllowed)), -cap, cap);
        return Math.Max(0, total);
    }

    public static IReadOnlyList<string> ValidateTemplate(Template t)
    {
        var errors = new List<string>();
        // Java order: name, kind, ranges, consistency, exam
        // rules, and name-too-long independently last. A tab or
        // any control in the name is name_required, never
        // cleaned into acceptance.
        if (!IsValidEntityName(t.Name)) errors.Add("template_name_required");
        if (!Enum.IsDefined(t.Kind)) errors.Add("template_kind");
        if (t.FocusMinutes is < 1 or > 1440) errors.Add("focus_minutes_range");
        if (t.BreakMinutes is < 0 or > 720) errors.Add("break_minutes_range");
        if (t.BreaksAllowed is < 0 or > 50 || t.PausesAllowed is < 0 or > 50
            || t.PauseMaxMinutes is < 0 or > 720)
            errors.Add("negative_limit");
        if (t.BreakMinutes == 0 && t.BreaksAllowed > 0) errors.Add("breaks_without_minutes");
        if (t.PausesAllowed > 0 && t.PauseMaxMinutes == 0) errors.Add("pauses_without_max");
        if (!Enum.IsDefined(t.Strictness)) errors.Add("strictness");
        if ((t.Strictness == Strictness.Exam || t.Kind == TemplateKind.Exam)
            && (t.PausesAllowed > 0 || t.BreaksAllowed > 0))
            errors.Add("exam_template_no_pause_break");
        if (t.Kind == TemplateKind.Exam && t.Strictness != Strictness.Exam)
            errors.Add("exam_template_strictness");
        // Composite cap at creation, not only at strict
        // export: focus*(breaks+1) + every break + every
        // pause may not exceed one week.
        long composite = TemplateCompositeMinutes(t);
        if (composite > 7L * 24 * 60)
            errors.Add("template_composite_minutes");
        if (t.Name is not null
            && t.Name.Length > DocumentBounds.MaxNameLength)
            errors.Add("template_name_too_long");
        return errors;
    }

    public static IReadOnlyList<string> ValidateRule(ScheduleRule r)
    {
        var errors = new List<string>();
        if (r.Weekdays is null || r.Weekdays.Count == 0
            || r.Weekdays.Any(d => d is < 1 or > 7)
            || r.Weekdays.Distinct().Count() != r.Weekdays.Count)
            errors.Add("weekdays_invalid");
        if (r.StartMinuteOfDay is < 0 or > 1439) errors.Add("start_minute_range");
        if (!IsStrictId(r.Id)) errors.Add("rule_id_invalid");
        if (!IsStrictId(r.AreaId)) errors.Add("area_required");
        if (!IsStrictId(r.TemplateId)) errors.Add("template_required");
        if (!IsVisibleGoal(r.GoalText)) errors.Add("goal_required");
        return errors;
    }
}
