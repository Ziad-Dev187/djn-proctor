using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace DjnProctor.Core;

/// <summary>Bounds checked on every document load/import. A malformed or
/// hostile document (negative or overflowing counters, absurd list sizes,
/// duplicate ids) is rejected clearly; partial silent import is forbidden
/// (SPEC canonical). The app itself never writes out-of-bounds values.</summary>
public static class DocumentBounds
{
    public const int MaxCounter = 100_000;
    // Text/list bounds shared by the document check and the UI inputs, so
    // the UI can never save a document the loader would refuse.
    public const int MaxNameLength = 5000;
    public const int MaxGoalLength = 100_000;
    public const int MaxListEntries = 1000;
    public const int MaxDoneCount = 100_000;
    public const int MaxOutcomeTextLength = 100_000;
    public const int MaxAnswerLength = 2000;
    public const int MaxAiModelLength = 200;
    public const int MaxAiBaseUrlLength = 2000;
    /// <summary>One explicit unified text ceiling (both platforms):
    /// no single text field in an imported document exceeds this.</summary>
    public const int MaxTextLength = 100_000;
    public const int MaxAreas = 1000;
    public const int MaxTemplates = 1000;
    public const int MaxScheduleRules = 1000;
    public const int MaxSessions = 30_000;
    public const int MaxEvents = 100_000;
    public const int MaxExitRequests = 30_000;
    public const int MaxListItemLength = 260;
    // Unified timestamp ceiling: 2100-01-01T00:00:00Z inclusive.
    public const long MaxTimestampMs = 4102444800000L;
    /// <summary>Serialized document JSON ceiling for a local save:
    /// 71 MiB, unified with Android and SPEC (no save past it).</summary>
    public const long MaxDocumentJsonBytes = 71L * 1024 * 1024;
    /// <summary>Plaintext budget of a 64 MiB backup file (header and
    /// tag aside): a document past this cannot be exported.</summary>
    public const long MaxBackupPlaintextBytes = 64L * 1024 * 1024;
    /// <summary>Growth warning threshold (unified): warn at
    /// 24 MiB of actual document JSON.</summary>
    public const long GrowthWarningBytes = 24L * 1024 * 1024;
    /// <summary>Creation block (unified): no new record is created
    /// once the document reaches 40 MiB.</summary>
    public const long CreationBlockBytes = 40L * 1024 * 1024;

    private static void Check(bool ok, string field)
    {
        if (!ok) throw new InvalidDataException($"Document field out of bounds: {field}.");
    }
    private static void Counter(int v, string field) => Check(v is >= 0 and <= MaxCounter, field);
    private static void Stamp(long? v, string field) =>
        Check(v is null || v is >= 0 and <= MaxTimestampMs, field);
    private static void Text(string? v, int max, string field) =>
        Check(v is null || (v.Length <= max
            && !Validation.HasUnpairedSurrogate(v)), field);
    private static void Id(string? v, string field) =>
        Check(v is null || Validation.IsStrictId(v), field);
    /// <summary>A field the schema defines as text must be text: JSON
    /// null in a non-nullable string field is rejected here, never
    /// carried into the UI as a NullReferenceException.</summary>
    private static void ReqText(string? v, int max, string field) =>
        Check(v is not null && v.Length <= max
            && !Validation.HasUnpairedSurrogate(v), field);

    /// <summary>Import bounds: the strict ceilings a backup must fit.</summary>
    public static void Validate(DataDocument doc) => ValidateCore(doc, local: false);

    /// <summary>Local-load bounds. The user's own document is never
    /// locked out by the import ceilings it grew past (the 100k lock
    /// loop): structural sanity still applies, at far higher caps the
    /// encrypted file size already bounds. Export still refuses a
    /// document over the import ceilings, and growth past 90% of them
    /// is warned about long before (see <see cref="GrowthWarning"/>).</summary>
    public static void ValidateLocal(DataDocument doc) => ValidateCore(doc, local: true);

    /// <summary>Non-null when the document is within 10% of an import
    /// ceiling, naming the collection, so the user hears about the
    /// limit before an export or addition hits it.</summary>
    public static string? GrowthWarning(DataDocument doc) =>
        GrowthWarning(doc, EstimatedJsonBytes(doc));

    /// <summary>Growth warning by collection count and by the actual
    /// serialized size: a document of few but huge records warns
    /// before it outgrows the 64 MiB backup file, not after.</summary>
    public static string? GrowthWarning(DataDocument doc, long jsonBytes)
    {
        if (jsonBytes >= GrowthWarningBytes)
            return "documentSize";
        if (doc.Sessions.Count >= MaxSessions * 9 / 10) return "sessions";
        if (doc.Events.Count >= MaxEvents * 9 / 10) return "events";
        if (doc.ExitRequests.Count >= MaxExitRequests * 9 / 10) return "exitRequests";
        if (doc.Areas.Count >= MaxAreas * 9 / 10) return "areas";
        // Templates count with the built-ins not yet stored:
        // they materialise on the other platform, so the
        // warning fires on the same total the ceiling judges.
        var templateIds = new HashSet<string>(
            doc.Templates.Select(t => t.Id),
            StringComparer.OrdinalIgnoreCase);
        if (doc.Templates.Count + BuiltInTemplates.All.Count(b =>
                !templateIds.Contains(b.Id))
            >= MaxTemplates * 9 / 10) return "templates";
        if (doc.ScheduleRules.Count >= MaxScheduleRules * 9 / 10) return "scheduleRules";
        return null;
    }

    /// <summary>Exact serialized JSON size in UTF-8 bytes, counted
    /// through a saturating stream: accurate in both directions at
    /// the ceilings (control characters escape to six bytes, every
    /// field counts) without allocating the full serialization.
    /// Saturates just past the local ceiling.</summary>
    public static long EstimatedJsonBytes(DataDocument doc) =>
        DocumentJson.CountUtf8Bytes(doc, MaxDocumentJsonBytes);

    /// <summary>Exact serialized size against an explicit cap
    /// (backup plaintext budget, growth block), saturating just
    /// past it.</summary>
    public static long JsonBytes(DataDocument doc, long cap) =>
        DocumentJson.CountUtf8Bytes(doc, cap);

    /// <summary>Capacity check before any ordinary addition, so the
    /// app never grows a document its own import would refuse.</summary>
    public static bool CanAdd(DataDocument doc, string kind,
        long? currentJsonBytes = null, long addedBytes = 4096)
    {
        // Byte gate (unified): creation is blocked at 40 MiB of
        // actual document JSON, whatever the collection counts say.
        // Callers on the UI thread pass the cached size so this
        // never serializes the document there.
        long current = Math.Max(0,
            currentJsonBytes ?? EstimatedJsonBytes(doc));
        // An exit request is never byte-blocked: the gate must
        // always be able to record the request that leaves a
        // session, however full the document is. Its count
        // ceiling still binds below.
        long added = Math.Max(0, addedBytes);
        if (kind != "exit"
            && (current >= CreationBlockBytes
                || added >= CreationBlockBytes
                    - Math.Max(0, current)))
            return false;
        return kind switch
        {
        "area" => doc.Areas.Count < MaxAreas,
        // Built-ins materialise on the other platform: a custom
        // template may be added only while customs plus the
        // built-ins not yet stored stay under the ceiling, so
        // the document can never strand there (unified).
        "template" => TemplateTotalWithBuiltIns(doc) < MaxTemplates,
        "rule" => doc.ScheduleRules.Count < MaxScheduleRules,
        "session" => doc.Sessions.Count < MaxSessions,
        // Ordinary events keep the 16-slot close reserve, so
        // growth can never strand a terminal/emergency record.
        "event" => doc.Events.Count < MaxEvents - 16,
        "exit" => doc.ExitRequests.Count < MaxExitRequests,
        _ => false,
        };
    }

    /// <summary>Stored templates plus built-ins not yet stored,
    /// counted with a set (never a per-built-in scan).</summary>
    public static int TemplateTotalWithBuiltIns(DataDocument doc)
    {
        // Built-in identity is case-insensitive: a stored
        // BUILTIN-DEEP is the built-in, not a custom beside
        // a still-missing builtin-deep in the count.
        var ids = new HashSet<string>(
            doc.Templates.Select(t => t.Id),
            StringComparer.OrdinalIgnoreCase);
        return doc.Templates.Count
            + BuiltInTemplates.All.Count(b => !ids.Contains(b.Id));
    }

    /// <summary>Duplicate-detection key for a template id:
    /// built-in identity folds case (builtin-deep and
    /// BUILTIN-DEEP are one template, never two), every
    /// other id keeps its exact spelling key, so Area1
    /// beside area1 stays two records.</summary>
    internal static string TemplateIdKey(string? id) =>
        BuiltInTemplates.ById(id)?.Id
        ?? Validation.NormalizedIdKey(id);

    /// <summary>Edit growth gate: an edit may proceed while the
    /// document's actual byte size plus the edit's actual byte
    /// delta stays under the creation block. A shrinking or
    /// neutral edit always proceeds, even past the block, so a
    /// full document can always be edited back down.</summary>
    public static bool CanGrowBy(long currentJsonBytes, long deltaBytes)
    {
        // A negative current size is no size at all, never
        // extra room past the block: it judges as zero.
        long current = Math.Max(0, currentJsonBytes);
        return deltaBytes <= 0
            || (current < CreationBlockBytes
                && deltaBytes < CreationBlockBytes - current);
    }

    /// <summary>Edit gate including the integrity-log record
    /// the edit itself appends: judging the record delta alone
    /// let an edit at the block edge mint a document past it
    /// once its manual_edit event landed. The event reserve is
    /// a fixed upper bound for one canonical event.</summary>
    public const long EditEventRecordBytes = 512;
    public static bool CanGrowByWithRecord(
        long currentJsonBytes, long deltaBytes) =>
        CanGrowBy(currentJsonBytes,
            deltaBytes > long.MaxValue - EditEventRecordBytes
                ? long.MaxValue
                : deltaBytes + EditEventRecordBytes);

    /// <summary>Actual byte delta of replacing one record with
    /// an edited candidate, measured with the document's own
    /// serialization — never estimated from text lengths.</summary>
    /// <summary>Actual serialized bytes of one candidate record,
    /// so a creation gate judges the record being added (a
    /// 100k-goal session is not a 4 KiB session).</summary>
    public static long RecordBytes<T>(T record) =>
        DocumentJson.CountUtf8Bytes(record, MaxDocumentJsonBytes);

    public static long EditDeltaBytes<T>(T before, T after) =>
        // Exact on both sides, streamed and discarded: two
        // records past the 71 MiB cap still yield a true delta
        // sign/magnitude instead of cap-minus-cap = 0, and no
        // full escaped serialization is ever allocated.
        DocumentJson.CountUtf8Bytes(after, long.MaxValue / 4)
        - DocumentJson.CountUtf8Bytes(before, long.MaxValue / 4);

    /// <summary>Tolerant local load repair: the owner's own
    /// document loads and sheds what cannot travel — an empty,
    /// orphan, or corrupt aiBaseUrl is stripped, template/area
    /// values and names are clamped/truncated, an invalid name
    /// becomes the recovered name, doneCount clamps, and a
    /// non-token areaId/templateId recovers instead of
    /// quarantining the whole document. Strict import never
    /// calls this.</summary>
    public static void RepairLocalLoad(DataDocument doc)
    {
        if (doc is null) return;
        static string Name(string? v, string fallback)
        {
            string c = TextUtil.TruncateSafe(
                Validation.TrimUnified(
                    Validation.StripBidi(v ?? "")), MaxNameLength);
            return c.Length == 0
                || !Validation.IsValidEntityName(c) ? fallback : c;
        }
        if (doc.Areas is not null)
            foreach (var a in doc.Areas)
            {
                if (a is null) continue;
                a.Name = Name(a.Name, "Deleted area");
                a.Goal = TextUtil.TruncateSafe(a.Goal ?? "",
                    MaxTextLength);
            }
        if (doc.Templates is not null)
            foreach (var t in doc.Templates)
            {
                if (t is null) continue;
                t.Name = Name(t.Name, "Deleted template");
                t.FocusMinutes = Math.Clamp(t.FocusMinutes, 1, 1440);
                t.BreakMinutes = Math.Clamp(t.BreakMinutes, 0, 720);
                t.BreaksAllowed = Math.Clamp(t.BreaksAllowed, 0, 50);
                t.PausesAllowed = Math.Clamp(t.PausesAllowed, 0, 50);
                t.PauseMaxMinutes =
                    Math.Clamp(t.PauseMaxMinutes, 0, 720);
            }
        if (doc.ScheduleRules is not null)
            foreach (var r in doc.ScheduleRules)
            {
                if (r is null) continue;
                if (!Validation.IsStrictId(r.AreaId))
                    r.AreaId = "recovered-area";
                if (!Validation.IsStrictId(r.TemplateId))
                    r.TemplateId = "recovered-template";
            }
        if (doc.Sessions is not null)
            foreach (var x in doc.Sessions)
            {
                if (x is null) continue;
                if (!Validation.IsStrictId(x.AreaId))
                    x.AreaId = "recovered-area";
                if (!Validation.IsStrictId(x.TemplateId))
                    x.TemplateId = "recovered-template";
                x.Outcome ??= new SessionOutcome();
                x.Outcome.DoneCount = Math.Clamp(
                    x.Outcome.DoneCount, 0, MaxDoneCount);
            }
        StripLocalAiBaseUrl(doc);
        if (doc.Settings is not null
            && doc.Settings.AiModel is not null
            && !AiGuard.IsValidModel(doc.Settings.AiModel))
            doc.Settings.AiModel = null;
    }

    private static void StripLocalAiBaseUrl(DataDocument doc)
    {
        var st = doc.Settings;
        if (st is null) return;
        // Empty, orphan (no/invalid provider, or a provider
        // that takes no custom base), or corrupt: strip on
        // load, never quarantine the document for it.
        if (string.IsNullOrWhiteSpace(st.AiBaseUrl)
            || st.AiProvider is null
            || !Enum.IsDefined(st.AiProvider.Value)
            || st.AiProvider != AiProviderKind.OpenAiCompatible
            || !AiGuard.IsCanonicalBaseUrl(st.AiBaseUrl))
            st.AiBaseUrl = null;
    }

    private static void ValidateCore(DataDocument doc, bool local)
    {
        if (local) StripLocalAiBaseUrl(doc);
        int maxAreas = local ? 100_000 : MaxAreas;
        int maxTemplates = local ? 100_000 : MaxTemplates;
        int maxRules = local ? 100_000 : MaxScheduleRules;
        int maxSessions = local ? 1_000_000 : MaxSessions;
        int maxEvents = local ? 1_000_000 : MaxEvents;
        int maxExits = local ? 1_000_000 : MaxExitRequests;
        int maxText = local ? 1_000_000 : MaxTextLength;
        int maxName = local ? 50_000 : MaxNameLength;
        Check(doc.Areas is not null && doc.Templates is not null
            && doc.ScheduleRules is not null && doc.Sessions is not null
            && doc.Events is not null && doc.ExitRequests is not null
            && doc.Settings is not null, "document.nullField");
        Check(doc.Areas!.Count <= maxAreas, "areas");
        Check(doc.Templates!.Count <= maxTemplates, "templates");
        Check(doc.ScheduleRules!.Count <= maxRules, "scheduleRules");
        Check(doc.Sessions!.Count <= maxSessions, "sessions");
        Check(doc.Events!.Count <= maxEvents, "events");
        Check(doc.ExitRequests!.Count <= maxExits, "exitRequests");
        // Duplicate ids are refused at load/import, not discovered
        // later as ambiguous references.
        Check(doc.Areas.Select(a => Validation.NormalizedIdKey(a?.Id))
                .Distinct().Count() == doc.Areas.Count,
            "area.duplicateId");
        Check(doc.Templates.Select(t => TemplateIdKey(t?.Id))
                .Distinct().Count() == doc.Templates.Count,
            "template.duplicateId");
        Check(doc.ScheduleRules.Select(r => Validation.NormalizedIdKey(r?.Id))
                .Distinct().Count() == doc.ScheduleRules.Count,
            "rule.duplicateId");
        Check(doc.ExitRequests.Select(r => Validation.NormalizedIdKey(r?.Id))
                .Distinct().Count() == doc.ExitRequests.Count,
            "exit.duplicateId");
        foreach (var a in doc.Areas!)
        {
            Check(a is not null, "area.null");
            Id(a!.Id, "area.id");
            Check(a.BlockedApps is not null && a.AllowedApps is not null
                && a.BlockedSites is not null && a.AllowedSites is not null
                && a.BlockedApps!.All(x => x is not null)
                && a.AllowedApps!.All(x => x is not null)
                && a.BlockedSites!.All(x => x is not null)
                && a.AllowedSites!.All(x => x is not null), "area.lists.null");
            ReqText(a.Name, maxName, "area.name"); ReqText(a.Goal, maxText, "area.goal");
            Check(a.BlockedApps!.Count <= MaxListEntries
                && a.AllowedApps!.Count <= MaxListEntries
                && a.BlockedSites!.Count <= MaxListEntries
                && a.AllowedSites!.Count <= MaxListEntries, "area.lists");
            Check(a.BlockedApps!.Concat(a.AllowedApps!)
                    .Concat(a.BlockedSites!).Concat(a.AllowedSites!)
                    .All(x => x.Length <= MaxListItemLength), "area.listItemLength");
            // Composite cap (Android-compatible): the four
            // lists together, and their total text, are bounded
            // as one record, not only list by list.
            Check(a.BlockedApps!.Count + a.AllowedApps!.Count
                    + a.BlockedSites!.Count + a.AllowedSites!.Count
                    <= 4 * MaxListEntries
                && a.BlockedApps!.Concat(a.AllowedApps!)
                    .Concat(a.BlockedSites!).Concat(a.AllowedSites!)
                    .Sum(x => (long)x.Length)
                    <= 4L * MaxListEntries * MaxListItemLength,
                "area.lists.composite");
            Stamp(a.CreatedAt, "area.createdAt");
        }
        foreach (var t in doc.Templates)
        {
            Check(t is not null, "template.null");
            Id(t!.Id, "template.id");
            ReqText(t.Name, maxName, "template.name");
            // Local load is tolerant of template fields: the
            // owner's own document is never quarantined for an
            // out-of-range focus/break/pause value or an unknown
            // enum spelling. Broad counter bounds still stop
            // overflow; export clamps/repairs to strict ranges,
            // and strict import keeps the exact ranges below.
            if (local)
            {
                Check(t.FocusMinutes is >= -MaxCounter and <= MaxCounter, "template.focusMinutes");
                Check(t.BreakMinutes is >= -MaxCounter and <= MaxCounter, "template.breakMinutes");
                Check(t.BreaksAllowed is >= -MaxCounter and <= MaxCounter, "template.breaksAllowed");
                Check(t.PausesAllowed is >= -MaxCounter and <= MaxCounter, "template.pausesAllowed");
                Check(t.PauseMaxMinutes is >= -MaxCounter and <= MaxCounter, "template.pauseMaxMinutes");
            }
            else
            {
                Check(Enum.IsDefined(t.Kind), "template.kind");
                Check(Enum.IsDefined(t.Strictness), "template.strictness");
                Check(t.FocusMinutes is >= 1 and <= 1440, "template.focusMinutes");
                Check(t.BreakMinutes is >= 0 and <= 720, "template.breakMinutes");
                Check(t.BreaksAllowed is >= 0 and <= 50, "template.breaksAllowed");
                Check(t.PausesAllowed is >= 0 and <= 50, "template.pausesAllowed");
                Check(t.PauseMaxMinutes is >= 0 and <= 720, "template.pauseMaxMinutes");
                // Composite cap: one template's whole planned
                // span (focus + every break + every pause) fits
                // one week, the same bound session elapsed uses;
                // individually-legal maxima cannot compose an
                // unbounded session.
                Check(Validation.TemplateCompositeMinutes(t)
                        <= 7L * 24 * 60,
                    "template.compositeMinutes");
            }
        }
        foreach (var r in doc.ScheduleRules)
        {
            Check(r is not null, "rule.null");
            Id(r!.Id, "rule.id"); Id(r.AreaId, "rule.areaId");
            Id(r.TemplateId, "rule.templateId");
            Check(r.Weekdays is not null && r.Weekdays.Count <= 7
                && r.Weekdays.All(d => d is >= 1 and <= 7), "rule.weekdays");
            Check(r.StartMinuteOfDay is >= 0 and <= 1439, "rule.startMinuteOfDay");
            ReqText(r.GoalText, maxText, "rule.goalText");
        }
        var sessionIds = new HashSet<string>();
        foreach (var s in doc.Sessions)
        {
            Check(s is not null, "session.null");
            Id(s!.Id, "session.id"); Id(s.AreaId, "session.areaId");
            Id(s.TemplateId, "session.templateId");
            Id(s.ScheduleRuleId, "session.scheduleRuleId");
            Id(s.ExitRequestId, "session.exitRequestId");
            Id(s.RescheduledFromId, "session.rescheduledFromId");
            Check(s.Id is not null
                && sessionIds.Add(Validation.NormalizedIdKey(s.Id)),
                "session.duplicateId");
            Check(Enum.IsDefined(s.State), "session.state");
            ReqText(s.GoalText, maxText, "session.goalText");
            Stamp(s.PlannedStart, "session.plannedStart");
            Check(s.PlannedStart >= 0, "session.plannedStart");
            Stamp(s.StartedAt, "session.startedAt"); Stamp(s.EndedAt, "session.endedAt");
            Stamp(s.PauseStartedAt, "session.pauseStartedAt");
            Stamp(s.BreakStartedAt, "session.breakStartedAt");
            Check(s.PlannedMinutes is >= 1 and <= 1440, "session.plannedMinutes");
            Counter(s.BreakMinutesTotal, "session.breakMinutesTotal");
            Counter(s.PauseCount, "session.pauseCount");
            Counter(s.PauseMinutesTotal, "session.pauseMinutesTotal");
            Counter(s.LateStartMinutes, "session.lateStartMinutes");
            Check(s.DistractionAttempts is >= 0 and <= 1_000_000,
                "session.distractionAttempts");
            Counter(s.PauseOverrunMinutes, "session.pauseOverrunMinutes");
            Counter(s.BreakLateMinutes, "session.breakLateMinutes");
            Counter(s.BreakCount, "session.breakCount");
            Check(s.FocusScore is null or >= 0 and <= 100, "session.focusScore");
            Check(s.IntegrityScore is null or >= 0 and <= 100, "session.integrityScore");
            long maxMs = 7L * 24 * 3600 * 1000;
            Check(s.FocusElapsedMs is >= 0 && s.FocusElapsedMs <= maxMs, "session.focusElapsedMs");
            Check(s.BlockFocusMs is >= 0 && s.BlockFocusMs <= maxMs, "session.blockFocusMs");
            Check(s.PauseElapsedMs is >= 0 && s.PauseElapsedMs <= maxMs, "session.pauseElapsedMs");
            Check(s.BreakElapsedMs is >= 0 && s.BreakElapsedMs <= maxMs, "session.breakElapsedMs");
            // Composite caps: counters and elapsed fields are
            // bounded together as one record (Android-compatible
            // ceilings), so individually-legal maxima cannot
            // compose an absurd session.
            Check((long)s.BreakMinutesTotal + s.PauseMinutesTotal
                    + s.LateStartMinutes + s.PauseOverrunMinutes
                    + s.BreakLateMinutes
                    <= 5L * MaxCounter,
                "session.counters.composite");
            Check(s.FocusElapsedMs + s.BlockFocusMs
                    + s.PauseElapsedMs + s.BreakElapsedMs
                    <= 4L * 7 * 24 * 3600 * 1000,
                "session.elapsed.composite");
            Check(s.Outcome is not null, "session.outcome");
            Counter(s.Outcome!.DoneCount, "session.outcome.doneCount");
            ReqText(s.Outcome.DoneUnit, maxName, "session.outcome.doneUnit");
            ReqText(s.Outcome.StuckPoint, maxText, "session.outcome.stuckPoint");
            ReqText(s.Outcome.Note, maxText, "session.outcome.note");
        }
        long prevSeq = 0;
        foreach (var e in doc.Events)
        {
            Check(e is not null, "event.null");
            Id(e!.SessionId, "event.sessionId");
            // Seq is contiguous from 1: a gap, duplicate, or
            // decreasing seq is a clear corruption gate at load,
            // never silent acceptance (unified).
            Check(e.Seq == prevSeq + 1, "event.seq");
            prevSeq = e.Seq;
            Stamp(e.At, "event.at");
            ReqText(e.Type, 100, "event.type");
            // Hash form and detail cap are the strict ones even
            // locally, as on Android.
            ReqText(e.Detail, 120, "event.detail");
            Check(IsHex64(e.PrevHash) && IsHex64(e.Hash),
                "event.hashForm");
        }
        foreach (var r in doc.ExitRequests)
        {
            Check(r is not null, "exit.null");
            Id(r!.Id, "exit.id"); Id(r.SessionId, "exit.sessionId");
            Stamp(r.At, "exit.at");
            Check(r.At >= 0, "exit.at"); Stamp(r.CodeExpiresAt, "exit.codeExpiresAt");
            Stamp(r.CodeUsedAt, "exit.codeUsedAt");
            Check(r.Score is >= 0 and <= 100, "exit.score");
            Check(r.CodeAttempts is >= 0 and <= ExitEvaluator.MaxCodeAttempts, "exit.codeAttempts");
            Check(r.Answers is not null && r.Reasons is not null
                && r.Reasons!.All(x => x is not null), "exit.nullField");
            Check(r.Reasons!.Count <= 1000
                && r.Reasons.All(x => x is not null && x.Length <= maxText),
                "exit.reasons");
            ReqText(r.ReasonText, maxText, "exit.reasonText");
            ReqText(r.DecidedBy, 64, "exit.decidedBy");
            Text(r.CodeHash, 128, "exit.codeHash");
            Check(Enum.IsDefined(r.Category), "exit.category");
            Check(Enum.IsDefined(r.Decision), "exit.decision");
            Check(Enum.IsDefined(r.Answers!.Category), "exit.answers.category");
            ReqText(r.Answers!.ConsequenceText, maxText, "exit.consequenceText");
            ReqText(r.Answers!.ReasonText, maxText, "exit.answers.reasonText");
            ReqText(r.Answers!.DelegateNote, maxText, "exit.delegateNote");
            Check(r.Answers.LearnedMinutesAgo is null
                or >= 0 and <= 100_000, "exit.learnedMinutesAgo");
        }
        Text(doc.Settings!.Language, 16, "settings.language");
        Check(doc.Settings.AiProvider is null
            || Enum.IsDefined(doc.Settings.AiProvider.Value),
            "settings.aiProvider");
        Text(doc.Settings.AiModel, 200, "settings.aiModel");
        Check(doc.Settings.AiModel is null
            || AiGuard.IsValidModel(doc.Settings.AiModel), "settings.aiModel.shape");
        Text(doc.Settings.AiBaseUrl, 2000, "settings.aiBaseUrl");
        Check(string.IsNullOrEmpty(doc.Settings.AiBaseUrl)
            || (Uri.TryCreate(doc.Settings.AiBaseUrl, UriKind.Absolute, out var baseUri)
                && baseUri.Scheme == "https"), "settings.aiBaseUrl.https");
        Stamp(doc.Settings.AiConsentAt, "settings.aiConsentAt");
    }

    /// <summary>Strict semantic rules for backup import only (the local
    /// document may legitimately hold history whose area/template was
    /// deleted, so session area/template references are not required to
    /// resolve; schedule-rule and exit references must).</summary>
    public static void ValidateStrict(DataDocument doc)
    {
        // An id is a token, never whitespace or invisible padding
        // (unified): " id", "i d", and an NBSP-only id are refused.
        // Unified with Android: 1..128 token chars; a GUID in D
        // form is accepted in any letter case, Arabic/colon/
        // leading-dot/200-char ids are refused.
        static bool StrictId(string? id) => Validation.IsStrictId(id);
        // Canonical text arrives already trimmed (unified trim);
        // import never silently trims it into acceptance. Lone
        // surrogates are refused, never folded to U+FFFD.
        static bool CanonicalText(string? v) =>
            v is not null && v == Validation.TrimUnified(v)
            && !Validation.HasBidiOrControl(v)
            && !Validation.HasUnpairedSurrogate(v);
        // Multiline notes: LF is the one preserved control;
        // CR, tab, and every other control are refused.
        static bool CanonicalMultilineText(string? v) =>
            v is not null && v == Validation.TrimUnified(v)
            && !Validation.HasUnpairedSurrogate(v)
            // Rune-wise: an astral Cf cannot slip past a
            // char-only test as two innocent surrogates.
            && v.EnumerateRunes().All(r => r.Value == '\n'
                || (!System.Text.Rune.IsControl(r)
                    && !Validation.IsFormatRune(r.Value)
                    && !Validation.HasBidiOrControl(
                        r.ToString())));
        // A GUID in any letter case is accepted (unified); it
        // prints lowercase on export. References match by the
        // normalised key, so an uppercase reference resolves to
        // its lowercase record and vice versa.
        static bool GuidLower(string? id) => true;
        static string Key(string? id) =>
            Validation.NormalizedIdKey(id);
        var areaIds = new HashSet<string>();
        foreach (var a in doc.Areas)
        {
            Check(StrictId(a.Id) && GuidLower(a.Id)
                && areaIds.Add(Validation.NormalizedIdKey(a.Id)),
                "area.duplicateId");
            Check(!Validation.IsBlankUnified(a.Name), "area.name.empty");
            Check(CanonicalText(a.Name) && CanonicalText(a.Goal),
                "area.text.notCanonical");
            // Sites print as their bare key: uppercase, www.
            // (repeated included), and trailing dots are
            // accepted strict and print folded on export
            // (unified with Android canonicalSitesStrict).
            // Padding and invisibles are not spellings of a
            // site and stay refused.
            Check(a.BlockedSites.Concat(a.AllowedSites)
                    .All(x => x is not null
                        && x == x.Trim()
                        && !Validation.HasBidiOrControl(x)
                        && !x.EnumerateRunes().Any(r =>
                            Validation.IsFormatRune(r.Value))
                        && Validation.IsBareDomain(
                            Validation.SiteKey(x))),
                "area.site.notCanonical");
            Check(a.BlockedApps.Concat(a.AllowedApps)
                    .All(Validation.IsCanonicalAppEntry),
                "area.app.notCanonical");
            // www/bare duplicates inside one list are one site twice.
            Check(a.BlockedSites.Select(Validation.NormalizeSiteForCompare)
                    .Distinct(StringComparer.OrdinalIgnoreCase).Count()
                == a.BlockedSites.Count, "area.blockedSites.duplicate");
            Check(a.AllowedSites.Select(Validation.NormalizeSiteForCompare)
                    .Distinct(StringComparer.OrdinalIgnoreCase).Count()
                == a.AllowedSites.Count, "area.allowedSites.duplicate");
            Check(a.BlockedApps.Distinct(StringComparer.OrdinalIgnoreCase).Count()
                == a.BlockedApps.Count, "area.blockedApps.duplicate");
            Check(a.AllowedApps.Distinct(StringComparer.OrdinalIgnoreCase).Count()
                == a.AllowedApps.Count, "area.allowedApps.duplicate");
            foreach (var app in a.BlockedApps.Concat(a.AllowedApps))
                Check(Validation.IsAppIdentifier(app), "area.appName");
            foreach (var site in a.BlockedSites.Concat(a.AllowedSites))
                Check(Validation.IsBareDomain(
                    Validation.NormalizeDomain(site)), "area.siteName");
            Check(Validation.ValidateArea(a).Count == 0, "area.invalid");
        }
        // Ceiling includes built-ins not stored: with no stored
        // built-ins at most 994 customs fit, so a 995-1000 custom
        // document can never strand on the other platform.
        Check(TemplateTotalWithBuiltIns(doc) <= MaxTemplates,
            "templates.ceiling");
        var templateIds = new HashSet<string>();
        foreach (var t in doc.Templates)
        {
            Check(StrictId(t.Id) && GuidLower(t.Id)
                && templateIds.Add(TemplateIdKey(t.Id)),
                "template.duplicateId");
            Check(!Validation.IsBlankUnified(t.Name), "template.name.empty");
            Check(CanonicalText(t.Name), "template.name.notCanonical");
            // Built-in templates are canonical: a builtin id must
            // carry exactly the standard values and the built-in
            // flag. A mismatch is rejected, never silently
            // normalised into the standard template; an unknown id
            // claiming to be built-in is rejected too.
            // A builtin- id in any letter case that is not
            // exactly a built-in id is refused: it would shadow
            // or impersonate a built-in template.
            Check((!t.Id.StartsWith("builtin-",
                        StringComparison.OrdinalIgnoreCase)
                    && !t.Id.StartsWith("builtin:",
                        StringComparison.OrdinalIgnoreCase))
                || BuiltInTemplates.ById(t.Id) is not null,
                "template.builtinIdCase");
            var canonical = BuiltInTemplates.ById(t.Id);
            if (canonical is not null)
                Check(t.IsBuiltIn
                    && BuiltInTemplates.IsCanonicalName(canonical, t.Name)
                    && t.Kind == canonical.Kind
                    && t.FocusMinutes == canonical.FocusMinutes
                    && t.BreakMinutes == canonical.BreakMinutes
                    && t.BreaksAllowed == canonical.BreaksAllowed
                    && t.PausesAllowed == canonical.PausesAllowed
                    && t.PauseMaxMinutes == canonical.PauseMaxMinutes
                    && t.Strictness == canonical.Strictness,
                    "template.builtinMismatch");
            else Check(!t.IsBuiltIn, "template.unknownBuiltin");
            Check(Validation.ValidateTemplate(t).Count == 0, "template.invalid");
        }
        bool TemplateKnown(string id) =>
            templateIds.Contains(TemplateIdKey(id))
            || BuiltInTemplates.ById(id) is not null;
        var ruleIds = new HashSet<string>();
        foreach (var r in doc.ScheduleRules)
        {
            Check(StrictId(r.Id) && GuidLower(r.Id)
                && GuidLower(r.AreaId) && GuidLower(r.TemplateId)
                && ruleIds.Add(Validation.NormalizedIdKey(r.Id)),
                "rule.duplicateId");
            Check(areaIds.Contains(Validation.NormalizedIdKey(r.AreaId)),
                "rule.areaId.orphan");
            Check(TemplateKnown(r.TemplateId), "rule.templateId.orphan");
            Check(Validation.ValidateRule(r).Count == 0, "rule.invalid");
            Check(r.Weekdays.Distinct().Count() == r.Weekdays.Count, "rule.weekdays.duplicate");
            Check(r.Weekdays.SequenceEqual(r.Weekdays.OrderBy(d => d)),
                "rule.weekdays.notCanonical");
            Check(CanonicalText(r.GoalText)
                && Validation.IsVisibleGoal(r.GoalText),
                "rule.goalText.notCanonical");
        }
        var sessionIds = new HashSet<string>(
            doc.Sessions.Select(x => Key(x.Id)));
        var sessionsById = doc.Sessions.ToDictionary(x => Key(x.Id));
        // Unified decision: a backup never carries a live session —
        // check-in included — in either direction. Export refuses a
        // live session and import refuses one in the file.
        Check(!doc.Sessions.Any(x => x.IsLive), "session.liveInBackup");
        var exitsById = doc.ExitRequests.ToDictionary(r => Key(r.Id));
        foreach (var s in doc.Sessions)
        {
            Check(StrictId(s.Id) && GuidLower(s.Id)
                && GuidLower(s.AreaId) && GuidLower(s.TemplateId)
                && GuidLower(s.ScheduleRuleId)
                && GuidLower(s.ExitRequestId)
                && GuidLower(s.RescheduledFromId), "session.id");
            Check(Validation.IsVisibleGoal(s.GoalText), "session.goalText.empty");
            Check(CanonicalText(s.GoalText)
                && CanonicalText(s.Outcome.DoneUnit)
                && CanonicalMultilineText(s.Outcome.StuckPoint)
                && CanonicalMultilineText(s.Outcome.Note),
                "session.text.notCanonical");
            // A session that never ran carries no outcome yet.
            // A missed session's outcome is accepted and
            // preserved (unified): no silent zeroing either way.
            if (s.State is SessionState.Scheduled or SessionState.Checkin)
                Check(s.Outcome.DoneCount == 0
                    && s.Outcome.DoneUnit.Length == 0
                    && s.Outcome.StuckPoint.Length == 0
                    && s.Outcome.Note.Length == 0,
                    "session.outcome.notCanonical");
            Check(s.PlannedStart >= 1, "session.plannedStart");
            // Deleted references are rejected, never left as orphans
            // (Android's rule): area, template, and schedule rule must
            // all resolve. Deleting an area/template in the app is
            // refused while anything references it, so a document the
            // app itself wrote always satisfies this.
            Check(areaIds.Contains(Validation.NormalizedIdKey(s.AreaId)),
                "session.areaId.orphan");
            Check(TemplateKnown(s.TemplateId), "session.templateId.orphan");
            Check(s.ScheduleRuleId is null
                || ruleIds.Contains(
                    Validation.NormalizedIdKey(s.ScheduleRuleId)),
                "session.scheduleRuleId.orphan");
            bool started = s.StartedAt is not null, ended = s.EndedAt is not null;
            Check(s.State switch
            {
                SessionState.Scheduled or SessionState.Checkin => !started && !ended,
                SessionState.Active or SessionState.Paused or SessionState.Break
                    => started && !ended,
                _ => ended,
            }, "session.timestamps");
            Check(!started || !ended || s.EndedAt >= s.StartedAt, "session.timeOrder");
            Check((s.State == SessionState.Paused) == (s.PauseStartedAt is not null),
                "session.pauseStartedAt");
            Check((s.State == SessionState.Break) == (s.BreakStartedAt is not null),
                "session.breakStartedAt");
            Check(s.ExitRequestId is null
                || (exitsById.TryGetValue(Key(s.ExitRequestId), out var exitRef)
                    && Key(exitRef.SessionId) == Key(s.Id)
                    && exitRef.Decision == ExitDecision.Approved),
                "session.exitRequestId.orphan");
            // A recovery points at a missed original, never at itself
            // or at a session that ran.
            Check(s.RescheduledFromId is null
                || (Key(s.RescheduledFromId) != Key(s.Id)
                    && sessionsById.TryGetValue(Key(s.RescheduledFromId), out var orig)
                    && orig.State == SessionState.Missed
                    // A recovery never chains into another recovery.
                    && orig.RescheduledFromId is null),
                "session.rescheduledFromId.orphan");
            if (s.State == SessionState.Missed)
                Check(s.StartedAt is null
                    && s.EndedAt == Math.Min(MaxTimestampMs,
                        s.PlannedStart
                        + Scheduling.MissedAfterMinutes * 60000L),
                    "session.missedEnd");
            if (s.State == SessionState.Cancelled)
            {
                // startedAt remains as recorded when a
                // started session is cancelled/deleted from
                // its rule; only scoring is forbidden.
                // A cancelled session is never scored (unified).
                Check(s.FocusScore is null && s.IntegrityScore is null,
                    "session.cancelledScored");
            }
            if (s.State is SessionState.Completed or SessionState.Broken)
                Check(s.StartedAt is >= 1, "session.terminalStartedAtZero");
            if (s.IsTerminal)
                Check(s.EndedAt is >= 1, "session.terminalEndedAtZero");
        }
        // One recovery per missed original: a second session
        // rescheduled from the same original is a duplicate.
        Check(doc.Sessions.Where(x => x.RescheduledFromId is not null)
                .GroupBy(x => Key(x.RescheduledFromId))
                .All(g => g.Count() == 1),
            "session.rescheduledFromId.duplicate");
        long prevEventAt = -1;
        foreach (var e in doc.Events)
        {
            Check(e.At >= prevEventAt, "event.timeDecreasing");
            prevEventAt = e.At;
            if (e.SessionId is not null
                && sessionsById.TryGetValue(Key(e.SessionId),
                    out var eventSession))
            {
                if (e.Type == EventTypes.SessionStarted)
                    Check(eventSession.StartedAt is not null
                        && e.At == eventSession.StartedAt.Value,
                        "event.startedAtMismatch");
                else if (e.Type is EventTypes.SessionCompleted
                        or EventTypes.SessionBroken
                        or EventTypes.SessionCancelled
                        or EventTypes.EmergencyBypass)
                    Check(eventSession.EndedAt is not null
                        && e.At == eventSession.EndedAt.Value,
                        "event.endedAtMismatch");
                else if (e.Type == EventTypes.SessionMissed)
                    Check(eventSession.EndedAt is not null
                        && e.At >= eventSession.EndedAt.Value,
                        "event.missedAtMismatch");
            }
            Check(EventTypes.All.Contains(e.Type), "event.type.unknown");
            // Canonical detail only (unified key=value form with
            // small enum values): import never converts a legacy
            // form into acceptance; export does that conversion.
            Check(IntegrityLog.IsCanonicalDetail(e.Type, e.Detail),
                "event.detail.notCanonical");
            // Event times are non-decreasing in seq order and
            // a session's started/terminal events carry its
            // own stamps (missed: noticed at/after its end),
            // checked in the loop below.
            Check(GuidLower(e.SessionId)
                && (e.SessionId is null
                    || sessionIds.Contains(Key(e.SessionId))),
                "event.sessionId.orphan");
            Check(!Validation.HasBidiOrControl(e.Detail), "event.detail.bidi");
            Check(e.Detail == IntegrityLog.SanitizeDetail(e.Detail), "event.detail.form");
            Check(IsHex64(e.PrevHash) && IsHex64(e.Hash), "event.hashForm");
        }
        Check(IntegrityLog.Verify(doc.Events).Ok, "event.chainBroken");
        var seenExits = new HashSet<string>();
        foreach (var r in doc.ExitRequests)
        {
            Check(StrictId(r.Id) && GuidLower(r.Id)
                && GuidLower(r.SessionId)
                && seenExits.Add(Validation.NormalizedIdKey(r.Id)),
                "exit.duplicateId");
            Check(sessionIds.Contains(Key(r.SessionId)),
                "exit.sessionId.orphan");
            // An exit request belongs to a session that started.
            Check(sessionsById.TryGetValue(Key(r.SessionId), out var owner)
                && owner.StartedAt is not null,
                "exit.sessionNotStarted");
            Check(r.Answers.ConsequenceText is not null
                && r.Answers.DelegateNote is not null
                && r.Answers.ReasonText is not null
                && r.ReasonText is not null, "exit.nullText");
            // Reasons arrive already canonical (unified): no
            // bidi/control characters, unified-trimmed, each
            // non-empty and at most 300, at most 50. Anything else
            // is refused, never silently cleaned, truncated, or
            // dropped into acceptance.
            Check(r.Reasons.Count <= 50, "exit.reasons.tooMany");
            Check(r.Reasons.All(x => x.Length is >= 1 and <= 300
                    && CanonicalText(x)),
                "exit.reasons.form");
            Check(r.Reasons.Distinct().Count() == r.Reasons.Count,
                "exit.reasons.duplicate");
            Check(CanonicalMultilineText(r.ReasonText)
                && CanonicalMultilineText(r.Answers.ConsequenceText)
                && CanonicalText(r.Answers.DelegateNote)
                && CanonicalMultilineText(r.Answers.ReasonText),
                "exit.text.notCanonical");
            // codeUsedAt alone is accepted (unified); used after
            // a stated expiry is refused.
            Check(r.CodeUsedAt is null || r.CodeExpiresAt is null
                    || r.CodeUsedAt <= r.CodeExpiresAt,
                "exit.codeUsedAfterExpiry");
            Check(r.Decision != ExitDecision.Approved || r.Score >= 45,
                "exit.approvedBelowThreshold");
            Check(r.Answers.Category == r.Category, "exit.categoryMismatch");
            Check(r.Answers.ReasonText == r.ReasonText, "exit.reasonMismatch");
            Check(r.DecidedBy is "local" or "ai:openai-compatible"
                or "ai:anthropic" or "ai:gemini", "exit.decidedBy");
            if (r.Decision == ExitDecision.Rejected)
                Check(r.CodeHash is null && r.CodeExpiresAt is null
                    && r.CodeUsedAt is null, "exit.rejectedCode");
            if (r.CodeHash is not null)
                Check(r.Decision == ExitDecision.Approved && IsHex64(r.CodeHash)
                    && r.CodeExpiresAt is not null, "exit.codeWithoutExpiry");
            Check(r.CodeExpiresAt is null || r.CodeHash is not null
                    || r.CodeUsedAt is not null,
                "exit.expiryWithoutCode");
        }
        // Semantic state/event matrix (unified): a scheduled
        // session cannot carry session_completed, a missed one
        // cannot carry a pause, and terminal records cannot
        // carry a contradictory terminal event. Global events
        // (manual_edit, clock_changed, permission_lost,
        // tracking_gap, device_restarted, data/ai events) may
        // attach to any session and are not judged here.
        {
            var bySession = doc.Events
                .Where(e => e.SessionId is not null)
                .GroupBy(e => Key(e.SessionId))
                .ToDictionary(g => g.Key,
                    g => g.Select(e => e.Type).ToHashSet());
            var countsBySession = doc.Events
                .Where(e => e.SessionId is not null)
                .GroupBy(e => Key(e.SessionId))
                .ToDictionary(g => g.Key,
                    g => g.GroupBy(e => e.Type)
                        .ToDictionary(x => x.Key, x => x.Count()));
            string[] activity =
            {
                EventTypes.SessionStarted, EventTypes.SessionLocked,
                EventTypes.DistractionAttempt, EventTypes.PauseStarted,
                EventTypes.PauseEnded, EventTypes.BreakStarted,
                EventTypes.BreakEnded, EventTypes.BreakReturnLate,
                EventTypes.ExitRequested, EventTypes.ExitApproved,
                EventTypes.ExitRejected, EventTypes.EmergencyBypass,
            };
            foreach (var s in doc.Sessions)
            {
                var types = bySession.TryGetValue(Key(s.Id), out var set)
                    ? set : new HashSet<string>();
                bool Has(params string[] names) =>
                    names.Any(types.Contains);
                bool ok = s.State switch
                {
                    SessionState.Scheduled =>
                        !Has(activity) && !Has(
                            EventTypes.CheckinStarted,
                            EventTypes.SessionCompleted,
                            EventTypes.SessionBroken,
                            EventTypes.SessionMissed,
                            EventTypes.SessionCancelled),
                    SessionState.Missed =>
                        !Has(activity) && !Has(
                            EventTypes.SessionCompleted,
                            EventTypes.SessionBroken,
                            EventTypes.SessionCancelled),
                    SessionState.Cancelled =>
                        !Has(activity) && !Has(
                            EventTypes.SessionCompleted,
                            EventTypes.SessionBroken),
                    SessionState.Completed =>
                        !Has(EventTypes.SessionBroken,
                            EventTypes.SessionMissed,
                            EventTypes.SessionCancelled,
                            EventTypes.EmergencyBypass),
                    SessionState.Broken =>
                        !Has(EventTypes.SessionCompleted,
                            EventTypes.SessionMissed,
                            EventTypes.SessionCancelled),
                    _ => true,
                };
                Check(ok, "session.eventMatrix");
                // No duplicated terminal event, and a terminal
                // session carries its terminal event (an emergency
                // bypass is the broken record of an emergency).
                var counts = countsBySession.TryGetValue(Key(s.Id), out var cm)
                    ? cm : new Dictionary<string, int>();
                int Cnt(string n) => counts.GetValueOrDefault(n, 0);
                Check(Cnt(EventTypes.SessionCompleted) <= 1
                    && Cnt(EventTypes.SessionBroken) <= 1
                    && Cnt(EventTypes.SessionMissed) <= 1
                    && Cnt(EventTypes.SessionCancelled) <= 1
                    && Cnt(EventTypes.EmergencyBypass) <= 1,
                    "session.terminalEventDuplicate");
                Check(s.State switch
                {
                    SessionState.Completed =>
                        Cnt(EventTypes.SessionCompleted) == 1,
                    // Broken carries session_broken, or
                    // emergency_bypass, or both together
                    // (the two-event emergency record other
                    // builds write): each at most once above,
                    // at least one here.
                    SessionState.Broken =>
                        Cnt(EventTypes.SessionBroken)
                            + Cnt(EventTypes.EmergencyBypass)
                            is >= 1 and <= 2,
                    SessionState.Missed =>
                        Cnt(EventTypes.SessionMissed) == 1,
                    SessionState.Cancelled =>
                        Cnt(EventTypes.SessionCancelled) == 1,
                    _ => true,
                }, "session.terminalEventMissing");
            }
        }
        // Scores, counters and the emergency flag are recomputed from
        // the event log; a file whose numbers disagree with its own
        // events is rejected, never trusted or repaired. Events and
        // exit requests are grouped once, so validation is linear in
        // the document size. Integrity is canonical (unified window,
        // max(marker, timing) retries); a cancelled session's focus
        // score is canonical capped form only. Anything else is a
        // mismatch.
        var eventsBySession = doc.Events
            .Where(e => e.SessionId is not null)
            .GroupBy(e => Key(e.SessionId))
            .ToDictionary(g => g.Key, g => g.ToList());
        var exitsBySession = doc.ExitRequests
            .GroupBy(r => Key(r.SessionId))
            .ToDictionary(g => g.Key, g => g.ToList());
        // -1: key absent. -2: present but negative, huge, or malformed
        // — refused outright, never silently clipped into agreement
        // with the stored counter (unified).
        int DetailInt(string detail, params string[] keys)
        {
            int found = -1;
            foreach (var part in (detail ?? "").Split(';', ','))
            {
                var kv = part.Split('=', 2);
                if (kv.Length == 2 && keys.Contains(kv[0].Trim()))
                {
                    // A duplicated key is malformed, never
                    // first-wins (unified gap/detail rule).
                    if (found != -1) return -2;
                    string raw = kv[1].Trim();
                    found = int.TryParse(raw, out int v)
                        && v is >= 0 and <= MaxCounter
                        && raw == v.ToString(
                            System.Globalization.CultureInfo.InvariantCulture)
                        ? v : -2;
                    if (found == -2) return -2;
                }
            }
            return found;
        }
        foreach (var s in doc.Sessions)
        {
            var mine = eventsBySession.TryGetValue(Key(s.Id), out var list)
                ? list : new List<IntegrityEvent>();
            var myExits = exitsBySession.TryGetValue(Key(s.Id), out var exits)
                ? exits : new List<ExitRequest>();
            int Count(string type) => mine.Count(e => e.Type == type);
            Check(s.DistractionAttempts == Count(EventTypes.DistractionAttempt),
                "session.attemptsMismatch");
            Check(s.PauseCount == Count(EventTypes.PauseStarted),
                "session.pauseCountMismatch");
            Check(s.BreakCount == Count(EventTypes.BreakStarted),
                "session.breakCountMismatch");
            Check(mine.Where(e => e.Type == EventTypes.PauseEnded)
                    .All(e => DetailInt(e.Detail, "over", "overrun") >= -1)
                && s.PauseOverrunMinutes == mine
                    .Where(e => e.Type == EventTypes.PauseEnded)
                    .Sum(e => (long)Math.Max(0, DetailInt(e.Detail, "over", "overrun"))),
                "session.pauseOverrunMismatch");
            Check(mine.Where(e => e.Type == EventTypes.BreakReturnLate)
                    .All(e => DetailInt(e.Detail, "minutes") >= 0)
                && s.BreakLateMinutes == mine
                    .Where(e => e.Type == EventTypes.BreakReturnLate)
                    .Sum(e => (long)Math.Max(0, DetailInt(e.Detail, "minutes"))),
                "session.breakLateMismatch");
            Check(mine.Where(e => e.Type == EventTypes.PauseEnded)
                    .All(e => DetailInt(e.Detail, "minutes") >= 0)
                && s.PauseMinutesTotal == mine
                    .Where(e => e.Type == EventTypes.PauseEnded)
                    .Sum(e => (long)DetailInt(e.Detail, "minutes")),
                "session.pauseMinutesMismatch");
            Check(mine.Where(e => e.Type == EventTypes.BreakEnded)
                    .All(e => DetailInt(e.Detail, "minutes") >= 0)
                && s.BreakMinutesTotal == mine
                    .Where(e => e.Type == EventTypes.BreakEnded)
                    .Sum(e => (long)DetailInt(e.Detail, "minutes")),
                "session.breakMinutesMismatch");
            var startedEvents = mine
                .Where(e => e.Type == EventTypes.SessionStarted).ToList();
            Check(startedEvents.Count <= 1, "session.startedTwice");
            int lateDetail = startedEvents.Count == 0 ? 0
                : DetailInt(startedEvents[0].Detail, "late");
            Check(s.LateStartMinutes == (lateDetail == -1 ? 0 : lateDetail),
                "session.lateStartMismatch");
            Check(s.EmergencyBypass == (Count(EventTypes.EmergencyBypass) > 0),
                "session.emergencyMismatch");
            if (s.State is SessionState.Scheduled or SessionState.Checkin)
                Check(s.FocusScore is null && s.IntegrityScore is null
                    && s.BreakMinutesTotal == 0 && s.PauseMinutesTotal == 0,
                    "session.notStartedCounters");
            else if (s.IsLive)
                Check(s.FocusScore is null && s.IntegrityScore is null,
                    "session.liveScores");
            else
            {
                int focus = Scoring.FocusScore(s, mine).Score;
                int timingRetries =
                    ExitEvaluator.CountRetriesInCooldown(myExits, s.Id);
                // Canonical integrity (unified): the window of a
                // session that never started runs from its planned
                // start, retries are max(marker, timing), and only
                // the canonical figure is accepted.
                long winStart = (s.StartedAt ?? s.PlannedStart) - 5 * 60000L;
                long winEnd = Scoring.SessionWindowEndMs(s);
                int integrity = Scoring.IntegrityScore(
                    Scoring.FactsFromSessionEvents(
                        mine, timingRetries, winStart, winEnd)).Score;
                if (s.State == SessionState.Cancelled)
                {
                    // Cancelled is unscored, always (checked
                    // above); nothing to recompute.
                }
                else
                {
                    Check(s.FocusScore == focus,
                        "session.scoresMismatch");
                    Check(s.IntegrityScore == integrity,
                        "session.scoresMismatch");
                }
            }
        }
        // codeAttempts is one derived value (unified): the larger
        // of the code_attempt markers naming this request and the
        // highest attempt number among them since its last
        // code_reissued marker, capped at the lockout. Import
        // accepts exactly that figure.
        var attemptIndex = CodeAttemptIndex(doc.Events);
        foreach (var r in doc.ExitRequests)
            Check(r.CodeAttempts == DerivedCodeAttempts(attemptIndex, r),
                "exit.codeAttemptsMismatch");
        var st = doc.Settings;
        Check(st.Language is null or "ar" or "en", "settings.language");
        // AI settings are all-or-none by provider: a model, base
        // URL, or consent without a provider is not canonical.
        Check(st.AiProvider is not null
            || (st.AiModel is null && st.AiBaseUrl is null
                && st.AiConsentAt is null),
            "settings.aiOrphan");
        // Canonical form only: lowercase host, no default port
        // (the legacy uppercase-host/:443 spelling of the same
        // endpoint is also accepted and prints normalised), so
        // the consented destination is the stored one.
        Check(st.AiModel is null
            || (st.AiProvider is not null
                && st.AiModel == Validation.TrimUnified(st.AiModel)
                && AiGuard.IsValidModel(st.AiModel)),
            "settings.aiModel");
        Check(st.AiBaseUrl is null
            || (st.AiProvider == AiProviderKind.OpenAiCompatible
                && AiGuard.IsCanonicalBaseUrl(st.AiBaseUrl)),
            "settings.aiBaseUrl");
    }

    /// <summary>code_attempt markers indexed once, per request,
    /// in event order: each marker's session and attempt number,
    /// and each code_reissued reset marker.
    /// Both the canonical kind= form and the legacy bare form
    /// count for attempts, so a local document written before
    /// canonical details still derives the same counter; a
    /// reissue counts only in its exact canonical form.</summary>
    public static Dictionary<string,
        List<(string? SessionId, int Attempt, bool Reissued)>>
        CodeAttemptIndex(IEnumerable<IntegrityEvent> events)
    {
        var byRequest = new Dictionary<string,
            List<(string?, int, bool)>>();
        foreach (var e in events)
        {
            if (e.Type != EventTypes.ExitRequested) continue;
            string d = e.Detail ?? "";
            // Strict marker parsing (unified): exact canonical
            // form, or the legacy bare prefix; extra/reordered/
            // duplicated segments, a malformed req/result, or a
            // non-canonical attempt number make the whole marker
            // ignored, never partially parsed.
            string canonical = IntegrityLog.NormalizeGuidDetail(
                d.StartsWith("code_attempt;",
                    StringComparison.Ordinal) ? "kind=" + d : d);
            bool reissued = canonical.StartsWith(
                "kind=code_reissued;", StringComparison.Ordinal);
            if (!(reissued || canonical.StartsWith(
                    "kind=code_attempt;", StringComparison.Ordinal))
                || !IntegrityLog.IsCanonicalDetail(
                    EventTypes.ExitRequested, canonical))
                continue;
            var parts = canonical.Split(';');
            string req = Validation.NormalizedIdKey(parts[1][4..]);
            int attempt = reissued ? 0 : int.Parse(parts[3][8..],
                System.Globalization.CultureInfo.InvariantCulture);
            if (!byRequest.TryGetValue(req, out var list))
                byRequest[req] =
                    list = new List<(string?, int, bool)>();
            list.Add((e.SessionId, attempt, reissued));
        }
        return byRequest;
    }

    /// <summary>The one derived codeAttempts value (unified):
    /// per request, min(5, max(marker count for this request,
    /// largest attempt number in this request's markers)) since
    /// the last code_reissued marker for it, which resets both
    /// figures to zero in event order. A marker counts when its
    /// sessionId is empty or equals the request's session, so a
    /// foreign session's reissue never resets this counter. No
    /// session-wide maximum: two requests in one session derive
    /// independently.</summary>
    public static int DerivedCodeAttempts(
        Dictionary<string,
            List<(string? SessionId, int Attempt, bool Reissued)>> index,
        ExitRequest r)
    {
        if (!index.TryGetValue(
                Validation.NormalizedIdKey(r.Id), out var markers))
            return 0;
        int count = 0, max = 0;
        foreach (var m in markers)
        {
            if (!string.IsNullOrEmpty(m.SessionId)
                && Validation.NormalizedIdKey(m.SessionId)
                    != Validation.NormalizedIdKey(r.SessionId))
                continue;
            if (m.Reissued) { count = 0; max = 0; }
            else
            {
                count++;
                if (m.Attempt > max) max = m.Attempt;
            }
        }
        return Math.Min(ExitEvaluator.MaxCodeAttempts,
            Math.Max(count, max));
    }

    private static bool IsHex64(string? s) =>
        s is { Length: 64 } && s.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    /// <summary>Import sanitation, applied to every imported document:
    /// exit codes are invalidated (hash and expiry cleared, the attempt
    /// counter stays), AI settings are cleared (the key never travels, so
    /// a restored provider without its key must not linger), and a live
    /// session restarts its monitored focus from zero.</summary>
    /// <param name="allowStrongerLock">An imported strongerLock would
    /// start closing processes on this device, which on Windows means
    /// something different from Android's device-admin lock. It is
    /// stripped unless the user reviewed and approved exactly that.</param>
    public static void SanitizeImported(
        DataDocument doc, bool allowStrongerLock = false)
    {
        if (!allowStrongerLock) doc.Settings.StrongerLock = false;
        var attemptIndex = CodeAttemptIndex(doc.Events);
        foreach (var r in doc.ExitRequests)
        {
            // The counter is the derived value, exactly; a stored
            // figure above it does not survive import either.
            r.CodeAttempts = DerivedCodeAttempts(attemptIndex, r);
            // Hash and expiry are invalidated; codeUsedAt is
            // history and stays exactly as recorded (unified).
            r.CodeHash = null;
            r.CodeExpiresAt = null;
            // A pending decision in the imported file was
            // interrupted by the move itself: it stores as
            // pending_interrupted at import, exactly as
            // export prints it, never as a live pending
            // request waiting on a dead process.
            if (r.Reasons is not null)
                r.Reasons = r.Reasons
                    .Select(x => x == "pending-decision"
                        ? "pending_interrupted" : x)
                    .Distinct().ToList();
        }
        doc.Settings.AiProvider = null;
        doc.Settings.AiModel = null;
        doc.Settings.AiBaseUrl = null;
        doc.Settings.AiConsentAt = null;
        // Sites are stored canonical lowercase after
        // import: uppercase/fullwidth spellings fold to
        // their site key, duplicates merge.
        foreach (var a in doc.Areas)
        {
            a.BlockedSites = a.BlockedSites
                .Select(x => Validation.SiteKey(x))
                .Where(x => Validation.IsBareDomain(x))
                .Distinct().ToList();
            a.AllowedSites = a.AllowedSites
                .Select(x => Validation.SiteKey(x))
                .Where(x => Validation.IsBareDomain(x))
                .Distinct()
                .Where(x => !a.BlockedSites.Contains(x))
                .ToList();
        }
        foreach (var s in doc.Sessions.Where(x => x.IsLive))
        {
            s.FocusElapsedMs = 0;
            s.BlockFocusMs = 0;
            s.PauseElapsedMs = 0;
            s.BreakElapsedMs = 0;
        }
    }
}


/// <summary>Save-ordering gate. Every explicit save and queued
/// background snapshot takes the next generation. A job older
/// than the current generation is stale only when a newer
/// snapshot has already landed successfully (its content is
/// covered) or an invalidation barrier passed it (anchor
/// acknowledgement): an explicit save re-entered through the
/// Dispatcher pump must not fail as stale when the newer
/// snapshot that includes its changes is what landed, and a
/// stale job whose newer snapshot has not landed yet may still
/// write first — the newer write overwrites it.</summary>
public sealed class SaveGenerationGate
{
    private readonly object _lock = new();
    private int _generation;
    private int _invalidatedThrough;
    private int _highestSuccessful;
    private int _highestDocumentLanded;
    private int _highestAppStateLanded;
    public int Current { get { lock (_lock) return _generation; } }
    public int Next() { lock (_lock) return ++_generation; }
    /// <summary>Barrier: generations up to current are invalid
    /// unless a newer successful completion covers them.</summary>
    public void Invalidate()
    {
        lock (_lock)
        {
            _invalidatedThrough = _generation;
            _generation++;
        }
    }
    /// <summary>Records a complete save outcome. A failure
    /// never erases an earlier intermediate success: coverage
    /// is the highest successful generation, not the highest
    /// completed one.</summary>
    public void RecordCompletion(int generation, bool ok)
    {
        lock (_lock)
        {
            if (ok && generation > _highestSuccessful)
                _highestSuccessful = generation;
        }
    }
    /// <summary>Records that only the document half landed
    /// (DocumentOnly). It blocks an older document overwrite
    /// but never covers an older complete save.</summary>
    public void RecordDocumentLanded(int generation)
    {
        lock (_lock)
        {
            if (generation > _highestDocumentLanded)
                _highestDocumentLanded = generation;
        }
    }
    /// <summary>Records a successful app-state write. Only a
    /// landed write may let an older snapshot skip its own
    /// app-state half; a newer attempt that threw covers
    /// nothing.</summary>
    public void RecordAppStateLanded(int generation)
    {
        lock (_lock)
        {
            if (generation > _highestAppStateLanded)
                _highestAppStateLanded = generation;
        }
    }
    public bool DocumentCoveredByNewer(int generation)
    {
        lock (_lock)
            return _highestSuccessful > generation
                || _highestDocumentLanded > generation;
    }
    public bool AppStateCoveredByNewer(int generation)
    {
        lock (_lock)
            return _highestSuccessful > generation
                || _highestAppStateLanded > generation;
    }
    /// <summary>True when this generation must not write and
    /// its caller should report failure.</summary>
    public bool IsStale(int generation)
    {
        lock (_lock)
            return generation <= _invalidatedThrough
                && !CoveredByNewerSuccessLocked(generation);
    }
    /// <summary>True when a newer snapshot already landed
    /// successfully, so this generation's content is covered
    /// and its caller may report success without writing.</summary>
    public bool CoveredByNewerSuccess(int generation)
    {
        lock (_lock) return CoveredByNewerSuccessLocked(generation);
    }
    private bool CoveredByNewerSuccessLocked(int generation) =>
        _highestSuccessful > generation;
    /// <summary>True only when a newer complete success (or a
    /// newer landed document) already stands. A newer failure
    /// alone never supersedes an older valid snapshot: the
    /// older save may still land.</summary>
    public bool SupersededByNewerCompletion(int generation)
    {
        lock (_lock)
            return _highestSuccessful > generation
                || _highestDocumentLanded > generation;
    }
}

/// <summary>One ACL rule reduced to what the data-directory
/// verdict needs, so the precedence logic is testable off
/// Windows.</summary>
public sealed record AclRuleFact(
    string Principal, bool IsAllow, bool IsInherited, int Rights,
    bool IsInheritOnly = false, int InheritanceFlags = -1);

public static class AclVerdict
{
    /// <summary>GENERIC_* rights expand to file rights
    /// before any verdict: a GENERIC_WRITE grant is a write
    /// grant, never an unknown bit that passes.</summary>
    public static int ExpandGeneric(int rights)
    {
        int expanded = rights & 0x0FFFFFFF;
        if ((rights & unchecked((int)0x80000000)) != 0)
            expanded |= 1179785; // FILE_GENERIC_READ
        if ((rights & 0x40000000) != 0)
            expanded |= 1179926; // FILE_GENERIC_WRITE
        if ((rights & 0x20000000) != 0)
            expanded |= 1179808; // FILE_GENERIC_EXECUTE
        if ((rights & 0x10000000) != 0)
            expanded |= 2032127; // FILE_ALL_ACCESS
        if ((rights & 0x02000000) != 0)
            expanded |= 2032127; // MAXIMUM_ALLOWED
        return expanded & ~0x02000000;
    }

    /// <summary>Creator Owner placeholder only: it resolves
    /// to each child's owner, who is judged separately.
    /// Creator Group (S-1-3-1) resolves to the creator's
    /// primary group — often Domain Users — so an
    /// inherit-only grant to it exposes children to that
    /// whole group and is judged as a foreign principal.</summary>
    public static bool SidEquals(string? a, string? b) =>
        a is not null && b is not null
        && string.Equals(a, b,
            StringComparison.OrdinalIgnoreCase);

    public static bool IsCreatorPlaceholder(string? sid) =>
        SidEquals(sid, "S-1-3-0");

    /// <summary>OWNER RIGHTS (S-1-3-4) resolves to the
    /// object's owner alone: a write grant to it is a grant
    /// to the owner (judged by the foreign-owner check),
    /// never write-others.</summary>
    public static bool IsOwnerRightsPlaceholder(string? sid) =>
        SidEquals(sid, "S-1-3-4");

    /// <summary>Rights that let another principal replace a
    /// child wholesale (ancestor judgement):
    /// Delete, DeleteSubdirectoriesAndFiles,
    /// ChangePermissions, TakeOwnership, FullControl.
    /// Ordinary Write on a high ancestor (C:\\ grants
    /// limited create/append broadly) is not replacement.</summary>
    // Never the FullControl composite (2032127) itself in a
    // mask: it contains every read bit, so a read-only grant
    // would match a write/replacement mask. The
    // dangerous constituent bits are listed explicitly.
    public const int ReplacementRights =
        0x00010000 | 0x00000040 | 0x00040000 | 0x00080000;
    /// <summary>Write-class rights, constituent bits only.</summary>
    public const int WriteRights =
        0x00000002 | 0x00000004 | 0x00000010 | 0x00000100
        | ReplacementRights;
    /// <summary>Read-class rights (Synchronize/Execute alone
    /// read nothing): data, extended attributes, attributes,
    /// and the DACL itself.</summary>
    public const int ReadRights =
        0x00000001 | 0x00000008 | 0x00000080 | 0x00020000;

    /// <summary>A null DACL grants everyone full access in
    /// Windows semantics; it is never "no rules, no
    /// access".</summary>
    public const int NullDaclRights = 2032127;

    /// <summary>Effective rights for one principal, judged
    /// in DACL order exactly as the Windows access check
    /// walks it: each ACE grants or denies only the rights
    /// not already decided by an earlier ACE, so a
    /// non-canonical DACL that puts an Allow before a Deny
    /// really grants (precedence tiers would call it safe).
    /// Facts must arrive in DACL order, as GetAccessRules
    /// returns them.</summary>
    public static int EffectiveRights(
        IEnumerable<AclRuleFact> rules, string principal)
    {
        int granted = 0, denied = 0;
        foreach (var r in rules)
        {
            if (!string.Equals(r.Principal, principal,
                    StringComparison.OrdinalIgnoreCase)) continue;
            // Inherit-only ACEs grant nothing on the object
            // itself, only on children that inherit them.
            if (r.IsInheritOnly) continue;
            int rights = ExpandGeneric(r.Rights);
            if (r.IsAllow) granted |= rights & ~denied;
            else denied |= rights & ~granted;
        }
        return granted;
    }

    /// <summary>Whether an inherit-only ACE must be judged:
    /// on a file it grants nothing; on a directory it grants
    /// every child that inherits it, so a directory verdict
    /// that skipped it would call an exposed folder safe.
    /// inheritanceFlags is the raw InheritanceFlags value
    /// (ContainerInherit=1, ObjectInherit=2).</summary>
    public static bool JudgeInheritOnly(
        bool isDirectory, int inheritanceFlags) =>
        isDirectory && inheritanceFlags != 0;

    /// <summary>Broad principals whose explicit Deny also
    /// blocks a narrower grant in a normal interactive token:
    /// Everyone, Authenticated Users, Users, Guests,
    /// INTERACTIVE, NETWORK, and Domain Users shape suffixes
    /// are judged by the caller-supplied facts; the fixed
    /// well-known set here covers the local groups.</summary>
    public static readonly string[] BroadDenyPrincipals =
    {
        "S-1-1-0", // Everyone
        "S-1-5-11", // Authenticated Users
        "S-1-5-32-545", // BUILTIN\Users
        "S-1-5-4", // INTERACTIVE
        "S-1-2-0", // LOCAL
        "S-1-2-1", // Console Logon
        // Guests, NETWORK, Anonymous, This Organization and
        // IIS_IUSRS are deliberately absent: they are not in
        // a normal interactive token, so a Deny for them
        // blocks nobody here and must never net a real grant
        // into a false-safe verdict.
    };

    /// <summary>Broad deny principal, including the real
    /// domain-group SID (S-1-5-21-&lt;domain&gt;-513 Domain
    /// Users only; Domain Guests/Computers are not in a
    /// user token), which has no fixed
    /// well-known form.</summary>
    public static bool IsBroadDenyPrincipal(string? sid)
    {
        if (sid is null) return false;
        if (BroadDenyPrincipals.Contains(sid,
                StringComparer.OrdinalIgnoreCase))
            return true;
        return sid.StartsWith("S-1-5-21-",
                StringComparison.OrdinalIgnoreCase)
            && sid.EndsWith("-513",
                StringComparison.Ordinal);
    }

    /// <summary>Whether a broad Deny principal covers every
    /// token the Allow principal grants: only then may the
    /// Deny net the grant. Everyone covers all; Authenticated
    /// Users covers any authenticated grantee (Users, Domain
    /// Users, logon-type groups and named principals, who
    /// must authenticate to use the grant) but not Everyone,
    /// Guests or Anonymous; BUILTIN\Users, Domain Users and
    /// Console Logon cover only themselves (default nesting
    /// such as Domain Users in Users is removable, and a
    /// named user need not be a member); INTERACTIVE and
    /// LOCAL cover Console Logon, whose token carries both,
    /// but not each other (a network/RDP logon is neither
    /// console nor local). A Deny narrower than the Allow
    /// leaves a real attacker outside it — Everyone granted
    /// with Authenticated Users denied still admits a guest,
    /// Users granted with INTERACTIVE denied still admits a
    /// network logon — so it never nets.</summary>
    /// <summary>The built-in Guest account
    /// (S-1-5-21-&lt;domain&gt;-501): its token carries
    /// Everyone and Guests but never Authenticated Users,
    /// so an Authenticated Users Deny does not net a grant
    /// to Guest, exactly as for the Guests group.</summary>
    public static bool IsGuestAccountSid(string? sid) =>
        sid is not null
        && sid.StartsWith("S-1-5-21-",
            StringComparison.OrdinalIgnoreCase)
        && sid.EndsWith("-501", StringComparison.Ordinal);

    public static bool DenyCoversAllow(
        string? denyPrincipal, string? allowPrincipal)
    {
        if (denyPrincipal is null || allowPrincipal is null)
            return false;
        if (string.Equals(denyPrincipal, allowPrincipal,
                StringComparison.OrdinalIgnoreCase))
            return true;
        if (!IsBroadDenyPrincipal(denyPrincipal))
            return false;
        string deny = denyPrincipal.ToUpperInvariant();
        string allow = allowPrincipal.ToUpperInvariant();
        return deny switch
        {
            // Everyone is not in Anonymous or NETWORK tokens.
            "S-1-1-0" => allow is not ("S-1-5-7" or "S-1-5-2"),
            // Authenticated Users is not in logon-type,
            // Anonymous, Guest, Everyone or NETWORK tokens.
            "S-1-5-11" => !IsGuestAccountSid(allow)
                && allow is not (
                "S-1-1-0" or "S-1-5-7" or "S-1-5-32-546"
                or "S-1-5-4" or "S-1-2-0" or "S-1-2-1"
                or "S-1-5-2"),
            "S-1-5-4" or "S-1-2-0" => allow == "S-1-2-1",
            _ => false,
        };
    }

    /// <summary>Effective rights net of a broad Deny, in
    /// DACL order: a Deny blocks the same right granted to
    /// the principal only when it covers every grantee of
    /// that grant (see <see cref="DenyCoversAllow"/>), and
    /// only for rights not already granted by an earlier
    /// ACE — exactly as the access check walks the DACL. An
    /// Allow that stands before the Deny really grants.</summary>
    public static int EffectiveRightsNetOfBroadDeny(
        IEnumerable<AclRuleFact> rules, string principal,
        bool childSurface = false)
    {
        if (childSurface)
        {
            // Container children (subdirectories) and object
            // children (files) are separate surfaces: a Deny
            // that propagates only to files does not net an
            // Allow that propagates only to subdirectories,
            // and vice versa. The child verdict is the OR.
            var list = rules as ICollection<AclRuleFact>
                ?? rules.ToList();
            return ChildSurfaceRights(list, principal, 1)
                | ChildSurfaceRights(list, principal, 2);
        }
        return SurfaceRights(rules, principal, 0);
    }

    /// <summary>Rights judged for one principal on one
    /// object: the self surface, plus (for a directory) the
    /// child surface its inheritable ACEs expose. In a
    /// replacementOnly ancestor verdict the child surface's
    /// Delete bit is not merged: the default drive-root ACL
    /// grants Authenticated Users inherit-only Modify (Delete
    /// included) to subfolders/files, yet protected children
    /// such as Users, the profile and Program Files do not
    /// inherit it, so merging it would gate every default
    /// install as ancestor-write-others. Delete on the
    /// ancestor itself, and child-surface
    /// DeleteSubdirectoriesAndFiles / ChangePermissions /
    /// TakeOwnership, still judge in full.</summary>
    public const int DeleteRight = 0x00010000;

    public static int JudgeRights(
        IReadOnlyList<AclRuleFact> facts, string principal,
        bool isDirectory, bool replacementOnly)
    {
        int allowed = EffectiveRightsNetOfBroadDeny(
            facts, principal);
        if (JudgeInheritOnly(isDirectory,
                facts.Any(f => f.InheritanceFlags != 0)
                    ? 1 : 0))
        {
            int child = EffectiveRightsNetOfBroadDeny(
                facts, principal, childSurface: true);
            if (replacementOnly) child &= ~DeleteRight;
            allowed |= child;
        }
        return allowed;
    }

    private static int ChildSurfaceRights(
        IEnumerable<AclRuleFact> rules, string principal,
        int inheritanceBit) =>
        SurfaceRights(rules, principal, inheritanceBit);

    private static int SurfaceRights(
        IEnumerable<AclRuleFact> rules, string principal,
        int inheritanceBit)
    {
        int granted = 0, denied = 0;
        foreach (var r in rules)
        {
            if (inheritanceBit != 0)
            {
                // Direct children of this kind inherit only
                // ACEs carrying their inheritance bit,
                // inherit-only or ordinary. Legacy facts
                // without flag information keep inherit-only
                // as propagating to both surfaces.
                bool propagates =
                    (r.InheritanceFlags & inheritanceBit) != 0
                    || (r.InheritanceFlags < 0
                        && r.IsInheritOnly);
                if (!propagates) continue;
            }
            else if (r.IsInheritOnly) continue;
            bool mine = string.Equals(r.Principal, principal,
                StringComparison.OrdinalIgnoreCase);
            if (!mine && (r.IsAllow
                    || !DenyCoversAllow(r.Principal, principal)))
                continue;
            int rights = ExpandGeneric(r.Rights);
            if (r.IsAllow) granted |= rights & ~denied;
            else denied |= rights & ~granted;
        }
        return granted;
    }
}

/// <summary>ACL gate policy by volume kind. A local NTFS
/// folder with write-class grants to others gates; the same
/// finding on FAT/exFAT (no ACLs exist to fix), a network or
/// redirected profile, or a shared parent warns precisely
/// and keeps working — DPAPI still protects the contents,
/// and a permanent misleading lock helps nobody. A reparse
/// point gates everywhere: it redirects the tree itself.</summary>
public static class AclGatePolicy
{
    public enum VolumeKind { LocalNtfs, NoAcl, Network }
    public enum Verdict { Ok, Warn, Gate }

    public static Verdict Decide(
        VolumeKind volume, string finding) => finding switch
    {
        "reparse" => Verdict.Gate,
        "null-dacl" => volume == VolumeKind.LocalNtfs
            ? Verdict.Gate : Verdict.Warn,
        "write-others" or "foreign-owner" =>
            volume == VolumeKind.LocalNtfs
                ? Verdict.Gate : Verdict.Warn,
        // A writable parent or executable on local NTFS is
        // a replacement path around every inner ACL: gate.
        // On no-ACL/network volumes it warns like the rest.
        "parent-write-others" or "exe-write-others"
            or "exe-foreign-owner" or "parent-foreign-owner"
            or "parent-null-dacl" or "exe-null-dacl"
            or "exe-dir-foreign-owner"
            or "exe-ancestor-write-others"
            or "exe-ancestor-foreign-owner"
            or "exe-ancestor-null-dacl"
            or "exe-ancestor-owner-unreadable"
            or "updates-foreign-owner"
            or "ancestor-write-others"
            or "ancestor-foreign-owner"
            or "ancestor-null-dacl"
            or "ancestor-owner-unreadable"
            or "owner-unreadable"
            // An unreadable ACL on local NTFS gates: the
            // folder cannot be proven private. On no-ACL /
            // network volumes it warns, like the rest.
            or "acl-unreadable" or "parent-acl-unreadable"
            or "exe-acl-unreadable" or "exe-dir-acl-unreadable"
            or "exe-ancestor-acl-unreadable"
            or "updates-acl-unreadable"
            or "ancestor-acl-unreadable" =>
            volume == VolumeKind.LocalNtfs
                ? Verdict.Gate : Verdict.Warn,
        "broken-data-dir" => Verdict.Gate,
        // Read grants to others/groups, an unreadable ACL, a
        // shared parent, an old Roaming folder: warn with the
        // precise reason, never a permanent lock.
        "read-others" or "shared-parent"
            or "roaming-leftover" => Verdict.Warn,
        _ => Verdict.Ok,
    };

    public static VolumeKind VolumeOf(
        string? driveFormat, bool isNetwork, bool isUnc)
    {
        if (isUnc || isNetwork) return VolumeKind.Network;
        string f = (driveFormat ?? "").Trim()
            .ToUpperInvariant();
        // Unknown/empty format is not proof of no ACLs: a
        // local volume whose format cannot be read is judged
        // as NTFS-class (gate), while known FAT-family and
        // other no-ACL formats warn. Network already returned.
        if (f.Length == 0) return VolumeKind.LocalNtfs;
        return f is "NTFS" or "REFS"
            ? VolumeKind.LocalNtfs : VolumeKind.NoAcl;
    }
}

/// <summary>Shutdown vs cancelled-shutdown decision: ticks
/// inside the grace window after SessionEnding are still
/// shutting down (no dialog, no hosts re-apply, no save);
/// only a tick after the whole window proves the shutdown
/// was cancelled.</summary>
public static class ShutdownGate
{
    public const long CancelGraceMs = 30_000;
    public static bool StillEnding(
        long endingAtTickMs, long nowTickMs) =>
        // A monotonic reading before the ending stamp is a
        // regressed clock, never proof of cancellation:
        // only a reading past the whole grace window is.
        endingAtTickMs > 0
        && nowTickMs - endingAtTickMs < CancelGraceMs;
}

/// <summary>Dispatcher tick cycles: a coalesced timer after
/// sleep/UI hang advances by the elapsed whole seconds, so
/// periodic (%30/%60) work is not lost or delayed a full
/// extra period.</summary>
public static class DispatcherCycles
{
    public static long Advance(long tickCount,
        long monotonicDeltaMs)
    {
        long steps = monotonicDeltaMs <= 0
            ? 1 : Math.Max(1, monotonicDeltaMs / 1000);
        return tickCount > long.MaxValue - steps
            ? long.MaxValue : tickCount + steps;
    }

    /// <summary>True when advancing from
    /// <paramref name="before"/> to <paramref name="after"/>
    /// crosses a multiple of <paramref name="period"/>.</summary>
    public static bool Crossed(long before, long after,
        long period) =>
        period > 0 && after / period > before / period;
}

/// <summary>Roaming-to-Local migration resume decision: a
/// half-moved tree (main here, anchor there, or the reverse)
/// resumes the move instead of raising a false anchor gate,
/// and app-state/AI-key files move with it. Two complete
/// distinct datasets never merge: Local stands, Roaming is
/// left untouched.</summary>
public static class MigrationResume
{
    public static bool ShouldResume(
        bool localMain, bool localAnchor,
        bool roamingMain, bool roamingAnchor,
        bool roamingAppState, bool roamingAiKey,
        bool localAppState, bool localAiKey,
        bool movedMarker, bool migrationInProgress = false)
    {
        if (migrationInProgress
            && ((roamingMain && !localMain)
                || (roamingAnchor && !localAnchor)
                || (roamingAppState && !localAppState)
                || (roamingAiKey && !localAiKey)))
            return true;
        bool localComplete = localMain && localAnchor;
        bool roamingComplete = roamingMain && roamingAnchor;
        // Two complete datasets never merge on shape alone,
        // marker or not: the marker proves an earlier move
        // finished, not that these device files belong to
        // the Local dataset. Crash-after-copy resume is
        // decided by the caller comparing bytes (identical
        // copies only, ShouldResumeIdenticalMain).
        if (localComplete && roamingComplete)
            return false;
        if (roamingMain && !localMain)
            // Stranded local device fragments beside an
            // arriving roaming main are another dataset
            // until the marker proves otherwise.
            return movedMarker
                || (!localAppState && !localAiKey
                    && !localAnchor);
        if (roamingAnchor && !localAnchor
            && ((roamingMain && !localMain)
                || movedMarker)) return true;
        // The marker alone never resumes an app-state: it
        // proves an earlier move finished, not that a
        // stranded app-state belongs to the Local dataset
        // (distinct datasets) or is not an orphan to
        // resurrect. An app-state resumes only with its
        // dataset (roaming main/anchor arriving, or the
        // identical-main proof in the caller).
        if (movedMarker
            && ((roamingAiKey && !localAiKey)
                || (roamingMain && !localMain)
                || (roamingAnchor && !localAnchor)))
            return true;
        // Data already local with device files stranded in
        // Roaming and no marker/identical-main proof: those
        // files may belong to a different dataset entirely.
        // they never merge on shape alone.
        return false;
    }

    /// <summary>Per-file group decision: the core
    /// group (data.bin, .bak, anchor) and the device group
    /// (app-state, ai-key) move only as one dataset. Proof of
    /// sameness is the moved marker, byte-identical main, or
    /// an empty Local tree receiving a Roaming dataset.
    /// Distinct mains, or a stranded .bak/app-state/ai-key
    /// beside a different Local main, never merge.</summary>
    public static bool ShouldMigrateFile(
        string name,
        bool localMain, bool localAnchor, bool localBak,
        bool localAppState, bool localAiKey,
        bool roamingMain, bool roamingAnchor, bool roamingBak,
        bool roamingAppState, bool roamingAiKey,
        bool movedMarker, bool identicalMain,
        bool identicalAnchor,
        bool migrationInProgress = false)
    {
        bool localAny = localMain || localAnchor || localBak
            || localAppState || localAiKey;
        // Two complete distinct mains: the moved marker
        // proves an earlier move finished, not that a
        // foreign bak/anchor/key beside the roaming main
        // belongs to the local dataset.
        bool distinctMains = localMain && roamingMain
            && !identicalMain;
        bool sameDataset = (movedMarker && !distinctMains)
            || !localAny
            || (identicalMain
                && !(localAnchor && roamingAnchor
                    && !identicalAnchor));
        // A Roaming dataset arriving where only fragments of
        // another Local dataset stand (anchor/app-state/ai-key
        // without main, no marker) is a half-move only when
        // the Roaming anchor does not contradict the Local
        // one; device fragments already Local stay, missing
        // ones may follow the main they arrived with.
        // Local fragments with no main (anchor/bak/device
        // files of another dataset, no marker, no identical
        // main) never receive a roaming main beside them:
        // that mixes two datasets into one tree.
        // A half-move is proven by the marker or identical
        // main/anchor, never by fragments alone.
        bool localFragments = !localMain
            && (localAnchor || localBak
                || localAppState || localAiKey);
        bool mainArriving = roamingMain && !localMain
            && !localFragments
            && !(localAnchor && roamingAnchor
                && !identicalAnchor)
            && !(localBak && !movedMarker && !identicalMain);
        // App-state proof is stricter than the marker: the
        // marker alone merges nothing across distinct
        // datasets and resurrects no orphan. It moves with
        // an arriving dataset (empty Local receiving core
        // files, a roaming main arriving, an anchor arriving
        // to a Local main, a marker beside an arriving main)
        // or behind the identical-main proof.
        bool appStateProof =
            (identicalMain
                && !(localAnchor && roamingAnchor
                    && !identicalAnchor))
            || (!localAny
                && (roamingMain || roamingAnchor || roamingBak))
            || (mainArriving && roamingMain)
            || (roamingAnchor && !localAnchor && localMain
                && !roamingMain
                && (movedMarker || identicalMain
                    || migrationInProgress))
            || migrationInProgress
            || (movedMarker && roamingMain && !localMain
                && !(localAnchor && roamingAnchor
                    && !identicalAnchor));
        return name switch
        {
            "data.bin" => roamingMain && !localMain
                && (sameDataset || mainArriving
                    || migrationInProgress),
            "data.bin.anchor" => roamingAnchor && !localAnchor
                && (sameDataset || identicalMain
                    || (mainArriving && roamingMain)
                    || (!roamingMain && localMain
                        && movedMarker)
                    || migrationInProgress),
            "data.bin.bak" => roamingBak && !localBak
                && (sameDataset || migrationInProgress
                    || (mainArriving && roamingMain)),
            "app-state.dpapi" => roamingAppState
                && !localAppState
                && appStateProof
                && !AppStateIsOrphan(roamingMain, roamingAnchor,
                    roamingBak, movedMarker,
                    identicalMain || migrationInProgress),
            "ai-key.dpapi" => roamingAiKey && !localAiKey
                && (sameDataset || migrationInProgress
                    || (mainArriving && roamingMain))
                && !AiKeyIsOrphan(roamingMain, roamingAnchor,
                    roamingAppState,
                    movedMarker || migrationInProgress,
                    roamingBak),
            _ => false,
        };
    }

    /// <summary>Crash after copying data.bin to Local but
    /// before renaming the Roaming source or copying the
    /// anchor/device files: identical main bytes prove the
    /// two trees are one migration, so the stranded anchor
    /// and device files resume. If both anchors stand they
    /// must also be identical; distinct datasets never merge.</summary>
    public static bool ShouldResumeIdenticalMain(
        bool localMain, bool localAnchor,
        bool roamingMain, bool roamingAnchor,
        bool roamingAppState, bool roamingAiKey,
        bool localAppState, bool localAiKey,
        bool identicalMain, bool identicalAnchor)
    {
        if (!localMain || !roamingMain || !identicalMain)
            return false;
        if (localAnchor && roamingAnchor && !identicalAnchor)
            return false;
        return (roamingAnchor && !localAnchor)
            || (roamingAppState && !localAppState)
            || (roamingAiKey && !localAiKey);
    }

    /// <summary>An AI key alone in Roaming, with no data or
    /// app-state beside it and no marker, is an orphan: it is
    /// never resurrected into Local. It moves only with a
    /// dataset it belongs to or behind the moved marker.</summary>
    /// <summary>An app-state alone in Roaming, with no
    /// dataset beside it, no marker, and no identical-main
    /// proof, is an orphan exactly like an AI key: it never
    /// migrates into an empty Local tree and resurrects a
    /// deleted state (hosts token, declined tag, runtime).</summary>
    public static bool AppStateIsOrphan(
        bool roamingMain, bool roamingAnchor, bool roamingBak,
        bool movedMarker, bool identicalMain) =>
        // The marker alone is no dataset: an app-state with
        // only the marker beside it is still an orphan.
        !roamingMain && !roamingAnchor && !roamingBak
        && !identicalMain;

    public static bool AiKeyIsOrphan(
        bool roamingMain, bool roamingAnchor,
        bool roamingAppState, bool movedMarker,
        bool roamingBak = false) =>
        // A .bak beside the key is its dataset: ai-key with
        // bak alone migrates with it, never an orphan.
        !roamingMain && !roamingAnchor && !roamingAppState
        && !roamingBak && !movedMarker;

    /// <summary>Per-file migration copy caps: a planted huge
    /// Roaming file can never fill the disk or memory. Caps
    /// match each file's load ceiling.</summary>
    public static long MigrationCapFor(string name) => name switch
    {
        "data.bin" or "data.bin.bak" => 160L * 1024 * 1024,
        "data.bin.anchor" => 1024 * 1024,
        "app-state.dpapi" => 1024 * 1024,
        "ai-key.dpapi" => 64 * 1024,
        _ => 0,
    };

    /// <summary>The in-progress marker must be (re)written
    /// whenever an intended file is not yet recorded in it:
    /// a new intended file appearing while a marker stands
    /// rewrites the marker (union of recorded and intended)
    /// instead of crashing later with that file unrecorded
    /// and stranded.</summary>
    public static bool MarkerNeedsRewrite(
        IEnumerable<string> intended,
        IEnumerable<string> recorded)
    {
        var recordedSet = new HashSet<string>(recorded);
        return intended.Any(n => !recordedSet.Contains(n));
    }

    /// <summary>The completion marker is deleted only once
    /// every intended file both stands in Local and its
    /// Roaming source rename has landed (the source no
    /// longer stands under its original name). A copied
    /// file whose source rename failed keeps the marker,
    /// so the next launch resumes instead of stranding
    /// the source behind a deleted proof.</summary>
    public static bool MarkerCanDelete(
        IEnumerable<(bool LocalExists, bool SourceExists)>
            states)
    {
        var list = states.ToList();
        return list.Count > 0
            && list.All(st => st.LocalExists
                && !st.SourceExists);
    }
}
/// <summary>Live-session lock at the data layer (SPEC canonical): while a
/// session is live (checkin/active/paused/break) the store refuses importing
/// a backup, deleting/archiving/editing the live area, editing/deleting the
/// live template, and changing blocker settings. Every refusal is recorded
/// in the integrity log; this is enforced here, not only by disabled buttons.</summary>
public static class LiveSessionGuard
{
    public static Session? Live(DataDocument doc) => doc.Sessions.FirstOrDefault(s => s.IsLive);

    private static string? Refuse(DataDocument doc, IntegrityLog? log, long nowMs, string action)
    {
        var live = Live(doc);
        if (live is null) return null;
        // SessionId stays null so the attempt itself is not scored as a
        // manual edit of the live session; the detail names the session.
        // At the event ceiling the refusal still stands and is
        // returned, never thrown: the guard refuses, it does not crash.
        log?.TryAppend(EventTypes.ManualEdit, nowMs, null,
            $"blocked-live:{action};session={live.Id}");
        return "live_session_locked";
    }

    public static string? CheckImport(DataDocument doc, IntegrityLog? log, long nowMs) =>
        Refuse(doc, log, nowMs, "import");

    public static string? CheckDeleteArea(DataDocument doc, string areaId, IntegrityLog? log, long nowMs) =>
        Validation.NormalizedIdKey(Live(doc)?.AreaId) == Validation.NormalizedIdKey(areaId) ? Refuse(doc, log, nowMs, "delete-area") : null;

    public static string? CheckArchiveArea(DataDocument doc, string areaId, IntegrityLog? log, long nowMs)
    {
        if (Validation.NormalizedIdKey(Live(doc)?.AreaId) == Validation.NormalizedIdKey(areaId))
            return Refuse(doc, log, nowMs, "archive-area");
        // Archiving an area with an enabled rule or an upcoming
        // session would strand that future work silently: the
        // rule/session must be dealt with first (unified).
        bool upcoming = doc.ScheduleRules.Any(r =>
                Validation.NormalizedIdKey(r.AreaId) == Validation.NormalizedIdKey(areaId) && r.Enabled)
            || doc.Sessions.Any(s => Validation.NormalizedIdKey(s.AreaId) == Validation.NormalizedIdKey(areaId)
                && s.State is SessionState.Scheduled
                    or SessionState.Checkin
                && s.PlannedStart
                    > nowMs - Scheduling.MissedAfterMinutes * 60000L);
        if (!upcoming) return null;
        log?.TryAppend(EventTypes.ManualEdit, nowMs, null,
            "blocked-live:archive-area-upcoming;session="
            + (Live(doc)?.Id ?? areaId));
        return "area_has_upcoming";
    }

    public static string? CheckEditArea(DataDocument doc, string areaId, IntegrityLog? log, long nowMs) =>
        Validation.NormalizedIdKey(Live(doc)?.AreaId) == Validation.NormalizedIdKey(areaId) ? Refuse(doc, log, nowMs, "edit-area") : null;

    public static string? CheckEditTemplate(DataDocument doc, string templateId, IntegrityLog? log, long nowMs) =>
        Validation.NormalizedIdKey(Live(doc)?.TemplateId) == Validation.NormalizedIdKey(templateId) ? Refuse(doc, log, nowMs, "edit-template") : null;

    public static string? CheckDeleteTemplate(DataDocument doc, string templateId, IntegrityLog? log, long nowMs) =>
        Validation.NormalizedIdKey(Live(doc)?.TemplateId) == Validation.NormalizedIdKey(templateId) ? Refuse(doc, log, nowMs, "delete-template") : null;

    /// <summary>Blocker settings: stronger lock, hosts blocking, toast setting.</summary>
    public static string? CheckBlockerSettings(DataDocument doc, IntegrityLog? log, long nowMs) =>
        Refuse(doc, log, nowMs, "blocker-settings");

    /// <summary>AI linking/unlinking is locked during a live session: the
    /// exit gate's examiner cannot be swapped mid-session.</summary>
    public static string? CheckAiLink(DataDocument doc, IntegrityLog? log, long nowMs) =>
        Refuse(doc, log, nowMs, "ai-link");
    public static string? CheckAiUnlink(DataDocument doc, IntegrityLog? log, long nowMs) =>
        Refuse(doc, log, nowMs, "ai-unlink");
}

/// <summary>Focus accounting. Focus time is banked from a monotonic
/// clock while monitored, capped per tick, so sleep, a hung UI, or a
/// killed process can never bank unmonitored focus. Pause and break time
/// is the opposite: it counts in full, device sleep included, because
/// that time really was spent not focusing — the caller passes a delta
/// that includes sleep for those states.</summary>
public static class FocusClock
{
    public const long MaxTickCreditMs = 2500;
    private const long MaxStateElapsedMs = 7L * 24 * 3600 * 1000;

    /// <summary>Credits time to the session. Returns focus ms credited.
    /// Only the Active state is capped per tick (2.5 s); Paused and Break
    /// credit the whole delta.</summary>
    public static long Tick(Session s, long deltaMs)
    {
        if (deltaMs <= 0) return 0;
        switch (s.State)
        {
            case SessionState.Active:
                long credit = Math.Min(deltaMs, MaxTickCreditMs);
                s.FocusElapsedMs = Math.Min(MaxStateElapsedMs,
                    Math.Clamp(s.FocusElapsedMs, 0, MaxStateElapsedMs)
                    + credit);
                s.BlockFocusMs = Math.Min(MaxStateElapsedMs,
                    Math.Clamp(s.BlockFocusMs, 0, MaxStateElapsedMs)
                    + credit);
                return credit;
            case SessionState.Paused:
                s.PauseElapsedMs = Math.Min(MaxStateElapsedMs,
                    Math.Clamp(s.PauseElapsedMs, 0, MaxStateElapsedMs)
                    + Math.Min(deltaMs, MaxStateElapsedMs));
                return 0;
            case SessionState.Break:
                s.BreakElapsedMs = Math.Min(MaxStateElapsedMs,
                    Math.Clamp(s.BreakElapsedMs, 0, MaxStateElapsedMs)
                    + Math.Min(deltaMs, MaxStateElapsedMs));
                return 0;
            default:
                return 0;
        }
    }

    /// <summary>Credits device sleep to a paused/break
    /// session in full (capped like every state elapsed).</summary>
    /// <summary>Sleep length from the suspend stamps: the
    /// monotonic delta decides, but a monotonic clock that
    /// does not advance through sleep (or a missing twin)
    /// falls back to the wall gap, so pause/break sleep is
    /// never silently erased. A backwards wall move cannot
    /// shrink it below the monotonic reading; a forwards
    /// move during sleep counts against the pause, the
    /// strict side, and is reported as a clock change by
    /// the drift check separately.</summary>
    public static long SleepCreditMs(
        long wallDeltaMs, long monotonicDeltaMs)
    {
        long mono = Math.Max(0, monotonicDeltaMs);
        long wall = Math.Max(0, wallDeltaMs);
        return wall > mono + 2000 ? wall : mono;
    }

    public static void CreditSleep(Session s, long sleepMs)
    {
        if (sleepMs <= 0) return;
        long credit = Math.Min(sleepMs, MaxStateElapsedMs);
        if (s.State == SessionState.Paused)
            s.PauseElapsedMs = Math.Min(MaxStateElapsedMs,
                Math.Clamp(s.PauseElapsedMs, 0,
                    MaxStateElapsedMs) + credit);
        else if (s.State == SessionState.Break)
            s.BreakElapsedMs = Math.Min(MaxStateElapsedMs,
                Math.Clamp(s.BreakElapsedMs, 0,
                    MaxStateElapsedMs) + credit);
    }

    /// <summary>Tick after sleep was already credited by
    /// whichever of the resume handler or this tick ran
    /// first: the monotonic delta spans the sleep too, so
    /// the credited sleep is subtracted before ticking and
    /// pause/break never count it twice. In the resume-first
    /// order the anchor was reset and sleepCreditMs is 0.</summary>
    public static long TickAfterSleepCredit(Session s,
        long monotonicDeltaMs, long sleepCreditMs) =>
        Tick(s, Math.Max(0,
            monotonicDeltaMs - Math.Max(0, sleepCreditMs)));

    public static bool TotalComplete(Session s) =>
        s.FocusElapsedMs >= s.PlannedMinutes * 60000L;

    public static bool BlockComplete(Session s, Template t) =>
        s.BlockFocusMs >= t.FocusMinutes * 60000L;

    /// <summary>Break model (SPEC canonical): a block is the template's
    /// focusMinutes; a break runs between blocks, never after the final
    /// block, up to breaksAllowed. A session planned for exactly one block
    /// has no mid-session break. The planned total is never split.</summary>
    public static bool BreakDue(Session s, Template t) =>
        s.State == SessionState.Active
        && t.BreakMinutes > 0
        && s.BreakCount < t.BreaksAllowed
        && BlockComplete(s, t)
        && !TotalComplete(s);
}


/// <summary>Cumulative wall-vs-monotonic drift. Judging each tick alone
/// misses repeated small clock moves; the discrepancy is measured from an
/// anchor and only resets when it is reported (or no session is live).</summary>
public static class ClockDrift
{
    public const long ReportThresholdMs = 5000;
    public static long DiscrepancyMs(
        long wallDeltaMs, long monotonicDeltaMs)
    {
        // Saturating: extreme deltas (a wall clock at the
        // long edge) report the largest discrepancy, never
        // an overflow or a wrapped negative.
        Int128 diff = (Int128)wallDeltaMs - monotonicDeltaMs;
        if (diff < 0) diff = -diff;
        return diff > long.MaxValue
            ? long.MaxValue : (long)diff;
    }
    public static bool ShouldReport(long wallDeltaMs, long monotonicDeltaMs) =>
        DiscrepancyMs(wallDeltaMs, monotonicDeltaMs) > ReportThresholdMs;
}

/// <summary>Surrogate-safe truncation for PDF cells and other fixed-width
/// rendering: never split a surrogate pair.</summary>
public static class TextUtil
{
    public static string TruncateSafe(string? value, int maxChars)
    {
        if (maxChars <= 0) return "";
        string input = value ?? "";
        // Fast path: already within the cap with no lone
        // surrogate stands as itself; rebuilding every
        // long goal on every export/validation pass was
        // a ceiling-sized copy per field.
        if (input.Length <= maxChars
            && !Validation.HasUnpairedSurrogate(input))
            return input;
        // Lone surrogates are deleted before the cap, so no
        // truncate path can return one (unified).
        var sb = new StringBuilder(input.Length);
        for (int i = 0; i < input.Length; i++)
        {
            char c = input[i];
            if (char.IsHighSurrogate(c)
                && i + 1 < input.Length
                && char.IsLowSurrogate(input[i + 1]))
            {
                sb.Append(c).Append(input[++i]);
                continue;
            }
            sb.Append(char.IsSurrogate(c) ? '\uFFFD' : c);
        }
        string v = sb.ToString();
        if (v.Length <= maxChars) return v;
        // Never split a grapheme cluster at the cap
        // Back off to the last cluster boundary
        // at or before it.
        int cut = 0;
        foreach (var (start, length) in GraphemeClusters(v))
        {
            if (start + length > maxChars) break;
            cut = start + length;
        }
        return v[..cut];
    }

    /// <summary>Grapheme clusters: surrogate
    /// pairs, combining marks, variation selectors, emoji
    /// modifiers, ZWJ sequences, regional-indicator flag
    /// pairs, and CRLF stay one cluster.</summary>
    public static List<(int Start, int Length)>
        GraphemeClusters(string value)
    {
        var clusters = new List<(int, int)>();
        int i = 0;
        int RuneLength(int at) =>
            char.IsHighSurrogate(value[at])
            && at + 1 < value.Length
            && char.IsLowSurrogate(value[at + 1]) ? 2 : 1;
        int RuneAt(int at) => RuneLength(at) == 2
            ? char.ConvertToUtf32(value[at], value[at + 1])
            : value[at];
        bool IsExtender(int cp) =>
            Unicode16.Category(cp)
                is System.Globalization.UnicodeCategory
                    .NonSpacingMark
                or System.Globalization.UnicodeCategory
                    .SpacingCombiningMark
                or System.Globalization.UnicodeCategory
                    .EnclosingMark
            || cp is >= 0xFE00 and <= 0xFE0F
                or >= 0xE0100 and <= 0xE01EF
                or >= 0x1F3FB and <= 0x1F3FF
                or >= 0xE0020 and <= 0xE007F
                or 0x200C or 0x200D;
        // Hangul jamo classes (GB6-GB8): an
        // L/V/T jamo sequence, and a precomposed syllable
        // plus trailing jamo, are one cluster.
        static int JamoClass(int cp) => cp switch
        {
            >= 0x1100 and <= 0x115F => 1, // L
            >= 0xA960 and <= 0xA97C => 1,
            >= 0x1160 and <= 0x11A7 => 2, // V
            >= 0xD7B0 and <= 0xD7C6 => 2,
            >= 0x11A8 and <= 0x11FF => 3, // T
            >= 0xD7FB and <= 0xD7FF => 3,
            >= 0xAC00 and <= 0xD7A3 =>
                (cp - 0xAC00) % 28 == 0 ? 4 : 5, // LV / LVT
            _ => 0,
        };
        static bool JamoJoins(int prev, int next)
        {
            int a = JamoClass(prev), b = JamoClass(next);
            return (a == 1 && b is 1 or 2 or 4 or 5)
                || (a is 2 or 4 && b is 2 or 3)
                || (a is 3 or 5 && b == 3);
        }
        // Indic virama/link consonants (GB9c): a consonant
        // after a virama joins the conjunct cluster.
        static bool IsVirama(int cp) => cp is
            0x094D or 0x09CD or 0x0A4D or 0x0ACD or 0x0B4D
            or 0x0BCD or 0x0C4D or 0x0CCD or 0x0D4D or 0x0DCA
            or 0x17D1 or 0x17D3 or 0x1B45 or 0xA98B or 0xA9C0
            or 0xAAF6 or 0xEB48 or 0xEB49 or 0x11002
            or 0x110B9 or 0x111C0 or 0x11241 or 0x11722
            or 0x11932 or 0x11A47 or 0x11C3F or 0x11D44
            or 0x11D97 or 0x16AF5 or 0x16B45 or 0x1E4EC;
        static bool IsPrepend(int cp) => cp is
            >= 0x0600 and <= 0x0605 or 0x06DD or 0x070F
            or 0x0890 or 0x0891 or 0x08E2 or 0x0D4E
            or 0x110BD or 0x110CD
            or >= 0x111C0 and <= 0x111C5 or 0x111C9
            or 0x111CC or >= 0x111D0 and <= 0x111D5;
        while (i < value.Length)
        {
            int start = i;
            int cp = RuneAt(i);
            i += RuneLength(i);
            if (cp == '\r' && i < value.Length
                && value[i] == '\n')
                i++;
            else if (cp is >= 0x1F1E6 and <= 0x1F1FF
                && i < value.Length
                && RuneAt(i) is >= 0x1F1E6 and <= 0x1F1FF)
                i += RuneLength(i);
            int prev = cp;
            // Prepend (GB9b): no break after a prepend, and
            // prepends chain -- P P base is one cluster, so
            // a cut never strands a prepend from what it
            // belongs to, however many stand in a row. A
            // flag pair after the chain stays whole too.
            while (IsPrepend(prev) && i < value.Length
                && RuneAt(i) is not ('\r' or '\n'))
            {
                prev = RuneAt(i);
                i += RuneLength(i);
                if (prev is >= 0x1F1E6 and <= 0x1F1FF
                    && i < value.Length
                    && RuneAt(i) is >= 0x1F1E6 and <= 0x1F1FF)
                    i += RuneLength(i);
            }
            bool clusterHasLetter =
                Unicode16.Category(cp) is
                    System.Globalization.UnicodeCategory
                        .UppercaseLetter
                    or System.Globalization.UnicodeCategory
                        .LowercaseLetter
                    or System.Globalization.UnicodeCategory
                        .TitlecaseLetter
                    or System.Globalization.UnicodeCategory
                        .ModifierLetter
                    or System.Globalization.UnicodeCategory
                        .OtherLetter
                || Unicode16.Category(prev) is
                    System.Globalization.UnicodeCategory
                        .UppercaseLetter
                    or System.Globalization.UnicodeCategory
                        .LowercaseLetter
                    or System.Globalization.UnicodeCategory
                        .TitlecaseLetter
                    or System.Globalization.UnicodeCategory
                        .ModifierLetter
                    or System.Globalization.UnicodeCategory
                        .OtherLetter;
            while (i < value.Length)
            {
                int next = RuneAt(i);
                if (IsExtender(next))
                {
                    i += RuneLength(i);
                    if (next == 0x200D && i < value.Length)
                    {
                        // ZWJ joins the following rune too.
                        prev = RuneAt(i);
                        i += RuneLength(i);
                    }
                    else if (IsVirama(next) && clusterHasLetter)
                    {
                        // Virama conjunct (GB9c): extenders
                        // and ZWJ between the virama and its
                        // consonant stay inside the cluster
                        // (consonant + virama + mark/ZWJ +
                        // consonant is one cluster); a virama
                        // before a non-letter joins nothing.
                        int look = i;
                        while (look < value.Length
                            && IsExtender(RuneAt(look)))
                            look += RuneLength(look);
                        if (look < value.Length
                            && Unicode16.Category(
                                RuneAt(look)) is
                                System.Globalization
                                    .UnicodeCategory
                                    .UppercaseLetter
                                or System.Globalization
                                    .UnicodeCategory
                                    .LowercaseLetter
                                or System.Globalization
                                    .UnicodeCategory
                                    .TitlecaseLetter
                                or System.Globalization
                                    .UnicodeCategory
                                    .ModifierLetter
                                or System.Globalization
                                    .UnicodeCategory
                                    .OtherLetter)
                        {
                            i = look;
                            prev = RuneAt(i);
                            i += RuneLength(i);
                        }
                        else prev = next;
                    }
                    else prev = next;
                    continue;
                }
                if (JamoJoins(prev, next))
                {
                    prev = next;
                    i += RuneLength(i);
                    continue;
                }
                break;
            }
            clusters.Add((start, i - start));
        }
        return clusters;
    }
}


/// <summary>Arabic shaping for PDF rendering. PDFsharp draws codepoints
/// left-to-right with no shaping or bidi, so Arabic text is converted to
/// presentation forms (initial/medial/final/isolated, lam-alef ligatures)
/// and RTL runs are reversed into visual order before drawing. This is a
/// best-effort rendering of the record; the CSV export is the exact text.</summary>
public static class ArabicPdfText
{
    // letter -> (isolated, final, initial, medial); 0 = form does not exist
    private static readonly Dictionary<char, (char Iso, char Fin, char Ini, char Med)> Forms = new()
    {
        ['ء'] = ('\uFE80', '\0', '\0', '\0'),
        ['آ'] = ('\uFE81', '\uFE82', '\0', '\0'),
        ['أ'] = ('\uFE83', '\uFE84', '\0', '\0'),
        ['ؤ'] = ('\uFE85', '\uFE86', '\0', '\0'),
        ['إ'] = ('\uFE87', '\uFE88', '\0', '\0'),
        ['ئ'] = ('\uFE89', '\uFE8A', '\uFE8B', '\uFE8C'),
        ['ا'] = ('\uFE8D', '\uFE8E', '\0', '\0'),
        ['ب'] = ('\uFE8F', '\uFE90', '\uFE91', '\uFE92'),
        ['ة'] = ('\uFE93', '\uFE94', '\0', '\0'),
        ['ت'] = ('\uFE95', '\uFE96', '\uFE97', '\uFE98'),
        ['ث'] = ('\uFE99', '\uFE9A', '\uFE9B', '\uFE9C'),
        ['ج'] = ('\uFE9D', '\uFE9E', '\uFE9F', '\uFEA0'),
        ['ح'] = ('\uFEA1', '\uFEA2', '\uFEA3', '\uFEA4'),
        ['خ'] = ('\uFEA5', '\uFEA6', '\uFEA7', '\uFEA8'),
        ['د'] = ('\uFEA9', '\uFEAA', '\0', '\0'),
        ['ذ'] = ('\uFEAB', '\uFEAC', '\0', '\0'),
        ['ر'] = ('\uFEAD', '\uFEAE', '\0', '\0'),
        ['ز'] = ('\uFEAF', '\uFEB0', '\0', '\0'),
        ['س'] = ('\uFEB1', '\uFEB2', '\uFEB3', '\uFEB4'),
        ['ش'] = ('\uFEB5', '\uFEB6', '\uFEB7', '\uFEB8'),
        ['ص'] = ('\uFEB9', '\uFEBA', '\uFEBB', '\uFEBC'),
        ['ض'] = ('\uFEBD', '\uFEBE', '\uFEBF', '\uFEC0'),
        ['ط'] = ('\uFEC1', '\uFEC2', '\uFEC3', '\uFEC4'),
        ['ظ'] = ('\uFEC5', '\uFEC6', '\uFEC7', '\uFEC8'),
        ['ع'] = ('\uFEC9', '\uFECA', '\uFECB', '\uFECC'),
        ['غ'] = ('\uFECD', '\uFECE', '\uFECF', '\uFED0'),
        ['ف'] = ('\uFED1', '\uFED2', '\uFED3', '\uFED4'),
        ['ق'] = ('\uFED5', '\uFED6', '\uFED7', '\uFED8'),
        ['ك'] = ('\uFED9', '\uFEDA', '\uFEDB', '\uFEDC'),
        ['ل'] = ('\uFEDD', '\uFEDE', '\uFEDF', '\uFEE0'),
        ['م'] = ('\uFEE1', '\uFEE2', '\uFEE3', '\uFEE4'),
        ['ن'] = ('\uFEE5', '\uFEE6', '\uFEE7', '\uFEE8'),
        ['ه'] = ('\uFEE9', '\uFEEA', '\uFEEB', '\uFEEC'),
        ['و'] = ('\uFEED', '\uFEEE', '\0', '\0'),
        ['ى'] = ('\uFEEF', '\uFEF0', '\0', '\0'),
        ['ي'] = ('\uFEF1', '\uFEF2', '\uFEF3', '\uFEF4'),
        // Letters beyond the basic set that Arabic text on this
        // device actually carries: ڤ چ پ گ.
        ['\u067E'] = ('\uFB56', '\uFB57', '\uFB58', '\uFB59'),
        ['\u0686'] = ('\uFB7A', '\uFB7B', '\uFB7C', '\uFB7D'),
        ['\u06A4'] = ('\uFB6A', '\uFB6B', '\uFB6C', '\uFB6D'),
        ['\u06AF'] = ('\uFB92', '\uFB93', '\uFB94', '\uFB95'),
        // Persian/Urdu letters: Farsi yeh, tteh, heh
        // doachashmee join like their Arabic kin.
        ['\u06CC'] = ('\uFBFC', '\uFBFD', '\uFBFE', '\uFBFF'),
        ['\u0679'] = ('\uFB66', '\uFB67', '\uFB68', '\uFB69'),
        ['\u06BE'] = ('\uFBAA', '\uFBAB', '\uFBAC', '\uFBAD'),
        ['\u06A9'] = ('\uFB8E', '\uFB8F', '\uFB90', '\uFB91'),
        ['\u0698'] = ('\uFB8A', '\uFB8B', '\0', '\0'),
        // Urdu letters: ddad/reh/noon-ghunna/yeh-barree join
        // only to the preceding letter; heh-goal joins both.
        ['\u0688'] = ('\uFB88', '\uFB89', '\0', '\0'),
        ['\u0691'] = ('\uFB8C', '\uFB8D', '\0', '\0'),
        ['\u06BA'] = ('\uFB9E', '\uFB9F', '\0', '\0'),
        ['\u06C1'] = ('\uFBA6', '\uFBA7', '\uFBA8', '\uFBA9'),
        ['\u06D2'] = ('\uFBAE', '\uFBAF', '\0', '\0'),
        ['\u06D3'] = ('\uFBB0', '\uFBB1', '\0', '\0'),
        // Alef wasla joins to the preceding letter only,
        // like alef; heh goal with hamza above has no
        // presentation form of its own and shapes as heh
        // goal plus its hamza mark (see ShapeArabicRun).
        ['\u0671'] = ('\uFB50', '\uFB51', '\0', '\0'),
        ['\u06C2'] = ('\uFBA6', '\uFBA7', '\uFBA8', '\uFBA9'),
    };

    // Arabic-Indic and Extended Arabic-Indic digits are
    // numbers, not letters: they keep their internal order
    // amid shaped text instead of reversing inside the run.
    private static bool IsArabicDigit(char c) =>
        c is >= '\u0660' and <= '\u0669'
            or >= '\u06F0' and <= '\u06F9';
    private static bool IsArabic(char c) =>
        !IsArabicDigit(c)
        && c is >= '\u0621' and <= '\u064A'
            or >= '\u066E' and <= '\u06D3';
    // Hebrew letters and the Arabic/Hebrew presentation
    // forms are RTL text too: already-shaped forms and
    // Hebrew words reverse into visual order exactly as an
    // Arabic run does, never left in logical order.
    private static bool IsRtlLetter(char c) =>
        IsArabic(c)
        || c is >= '\u05D0' and <= '\u05EA'
            or >= '\uFB1D' and <= '\uFB4F'
            or >= '\uFB50' and <= '\uFDFF'
            or >= '\uFE70' and <= '\uFEFF';
    public static bool ContainsArabic(string? s) =>
        s is not null && s.Any(IsRtlLetter);

    private static bool JoinsToNext(char c) =>
        Forms.TryGetValue(c, out var f) && f.Ini != '\0';
    private static bool JoinsToPrev(char c) =>
        Forms.TryGetValue(c, out var f) && f.Fin != '\0';

    private static bool IsMark(char c) =>
        c is >= '\u064B' and <= '\u065F' or '\u0670'
            or >= '\u0610' and <= '\u061A'
            or >= '\u06D6' and <= '\u06ED'
            // Hebrew points stay on their base letter.
            or >= '\u05B0' and <= '\u05BD' or '\u05BF'
            or >= '\u05C1' and <= '\u05C2'
            or >= '\u05C4' and <= '\u05C7';

    /// <summary>Shapes one Arabic run. Tatweel is dropped; diacritics
    /// stay attached to their base letter and never break joining
    /// between the letters around them.</summary>
    private static string ShapeArabicRun(string run)
    {
        // Base letters with trailing mark spans (no repeated
        // concatenation: diacritic-heavy text stays linear).
        // Marks are collected per base letter, never as a
        // contiguous span: a tatweel between two marks is
        // deleted and swallows neither mark.
        var units = new List<(char Base, string Marks)>();
        for (int i = 0; i < run.Length; i++)
        {
            char c = run[i];
            if (c == '\u0640') continue;
            if (IsMark(c) && units.Count > 0)
            {
                var last = units[^1];
                units[^1] = (last.Base, last.Marks + c);
                continue;
            }
            units.Add((c, c == '\u06C2' ? "\u0654" : ""));
        }
        string Marks((char Base, string Marks) unit) =>
            unit.Marks;
        var shaped = new List<string>(units.Count);
        for (int i = 0; i < units.Count; i++)
        {
            char c = units[i].Base;
            if (c is '\u200C' or '\u200D')
            {
                shaped.Add(c + Marks(units[i]));
                continue;
            }
            if (!Forms.TryGetValue(c, out var f))
            {
                shaped.Add(c + Marks(units[i]));
                continue;
            }
            bool prevJoins = i > 0 && JoinsToPrev(c)
                && (units[i - 1].Base == '\u200D'
                    || (units[i - 1].Base != '\u200C'
                        && JoinsToNext(units[i - 1].Base)));
            if (c == 'ل' && i + 1 < units.Count
                && units[i + 1].Base is 'ا' or 'أ' or 'إ' or 'آ')
            {
                char lig = (units[i + 1].Base, prevJoins) switch
                {
                    ('آ', false) => '\uFEF5',
                    ('آ', true) => '\uFEF6',
                    ('أ', false) => '\uFEF7',
                    ('أ', true) => '\uFEF8',
                    ('إ', false) => '\uFEF9',
                    ('إ', true) => '\uFEFA',
                    (_, false) => '\uFEFB', _ => '\uFEFC',
                };
                shaped.Add(lig + Marks(units[i])
                    + Marks(units[i + 1]));
                i++;
                continue;
            }
            bool nextJoins = i + 1 < units.Count
                && JoinsToNext(c)
                && (units[i + 1].Base == '\u200D'
                    || (units[i + 1].Base != '\u200C'
                        && JoinsToPrev(units[i + 1].Base)));
            char form = prevJoins && nextJoins ? f.Med
                : prevJoins ? f.Fin
                : nextJoins ? f.Ini
                : f.Iso;
            shaped.Add(form + Marks(units[i]));
        }
        shaped.Reverse();
        return string.Concat(shaped);
    }

    private static string MovePercentLeft(string word)
    {
        // Parenthesised/bracketed percent word: the sign
        // moves left of the number, inside the brackets.
        if (word.Length > 2
            && word[0] is '(' or '['
            && word[^1] is ')' or ']')
            return word[0] + MovePercentLeft(word[1..^1])
                + word[^1];
        // Only a plain number+percent word (optional trailing
        // punctuation) moves; mixed Arabic words already had
        // their runs reversed by ShapeWord.
        int i = word.Length > 1 && word[0] == '-'
            && (char.IsAsciiDigit(word[1])
                || IsArabicDigit(word[1])) ? 1 : 0;
        while (i < word.Length
               && (char.IsAsciiDigit(word[i])
                   || IsArabicDigit(word[i])
                   || word[i] is '.' or ',' or '\u066B' or '\u066C'))
            i++;
        if (i == 0 || i >= word.Length
            || word[i] is not ('%' or '\u066A'))
            return word;
        // The numeric part must end in a digit.
        if (!char.IsAsciiDigit(word[i - 1])
            && !IsArabicDigit(word[i - 1]))
            return word;
        return word[i].ToString() + word[..i] + word[(i + 1)..];
    }

    private static bool IsArabicRunChar(char c) =>
        IsRtlLetter(c) || IsMark(c) || c == '\u0640'
        || c is >= '\u060C' and <= '\u061F' and not (>= '\u0660' and <= '\u0669');

    /// <summary>One word in visual order. A mixed word is split into
    /// Arabic and non-Arabic runs: Arabic runs are shaped and
    /// reversed, Latin/digit runs keep their internal order and are
    /// never reversed, and the runs themselves reverse (RTL).</summary>
    private static string ShapeWord(string word, bool lineRtl)
    {
        // Run kinds: 1 Arabic (shaped+reversed), 2 number
        // (internal order kept, separators between digits stay
        // with the number), 0 other.
        var runs = new List<(int Kind, int Start, int Length)>();
        for (int i = 0; i < word.Length; i++)
        {
            char c = word[i];
            bool digit = char.IsAsciiDigit(c) || IsArabicDigit(c);
            // Separators in every position of a number stay
            // with it: leading .5, grouped 1,000,
            // dates 2026-12-26, times 12:30, fractions 1/2.
            bool separator = c is '.' or ',' or '%'
                or '-' or ':' or '/'
                or '\u066A' or '\u066B' or '\u066C';
            bool nextDigit = i + 1 < word.Length
                && (char.IsAsciiDigit(word[i + 1])
                    || IsArabicDigit(word[i + 1]));
            // A trailing Arabic decimal/thousands separator
            // or percent after a number stays with the
            // number, never reverses to its left
            // as a separate run.
            bool trailingNumberMark = c is '\u066B' or '\u066C'
                    or '\u066A' or '%'
                && runs.Count > 0 && runs[^1].Kind == 2;
            bool joinerArabic = c is '\u200C' or '\u200D'
                && ((i > 0 && IsArabicRunChar(word[i - 1]))
                    || (i + 1 < word.Length
                        && IsArabicRunChar(word[i + 1])));
            int kind = IsArabicRunChar(c) || joinerArabic ? 1
                : digit || trailingNumberMark
                    || (separator && nextDigit
                    && (runs.Count == 0
                        || runs[^1].Kind == 2
                        || c is '.' or ',' or '-')) ? 2
                : 0;
            if (runs.Count > 0 && runs[^1].Kind == kind)
                runs[^1] = (kind, runs[^1].Start,
                    runs[^1].Length + 1);
            else runs.Add((kind, i, 1));
        }
        var shaped = runs
            .Select(r => r.Kind == 1
                ? ShapeArabicRun(word.Substring(
                    r.Start, r.Length))
                : word.Substring(r.Start, r.Length))
            .ToList();
        // Run order follows the line, not the word: in a Latin
        // line "(سلام)" keeps its brackets around the shaped
        // word; in an Arabic line the runs reverse into visual
        // order, which already places the brackets correctly
        // (no extra mirroring).
        if (lineRtl) shaped.Reverse();
        return string.Concat(shaped);
    }

    /// <summary>Shapes a line into visual order for LTR drawing. Arabic
    /// words are shaped and reversed; word order reverses for RTL lines;
    /// Latin/number runs keep their internal order.</summary>
    private static string StripPreservingJoiners(
        string? text)
    {
        string input = text ?? "";
        var sb = new StringBuilder(input.Length);
        int start = 0;
        for (int i = 0; i < input.Length; i++)
            if (input[i] is '\u200C' or '\u200D')
            {
                sb.Append(Validation.StripBidi(
                    input[start..i]));
                sb.Append(input[i]);
                start = i + 1;
            }
        sb.Append(Validation.StripBidi(input[start..]));
        return sb.ToString();
    }

    public static string Shape(string? text)
    {
        // Newlines, control and bidi marks never reach the page: they
        // become spaces (StripBidi) before shaping.
        string t = StripPreservingJoiners(text);
        if (!ContainsArabic(t)) return t;
        // Unicode spaces separate words like the plain
        // space, or word order never reverses.
        t = new string(t.Select(c => c is '\u00A0'
            or '\u1680' or '\u202F' or '\u205F' or '\u3000'
            || (c >= '\u2000' && c <= '\u200A') ? ' ' : c)
            .ToArray());
        var words = t.Split(' ');
        // Base direction from the first strong character of the
        // line: an Arabic-first line reverses word order into
        // visual order (Latin runs keep their internal order); a
        // Latin-first line keeps its order and only the Arabic
        // words inside it are shaped.
        char firstStrong = t.FirstOrDefault(c => char.IsLetter(c), '\0');
        bool lineRtl = IsRtlLetter(firstStrong);
        var shaped = words.Select(w => ContainsArabic(w)
            ? ShapeWord(w, lineRtl) : w).ToArray();
        if (lineRtl)
        {
            Array.Reverse(shaped);
            // Percent sign in an RTL line sits left of its
            // number in visual order: "50٪" / "50%" draws as
            // "٪50" / "%50" (trailing punctuation stays after
            // the number). Latin lines keep "50%".
            for (int i = 0; i < shaped.Length; i++)
                shaped[i] = MovePercentLeft(shaped[i]);
        }
        return string.Join(" ", shaped);
    }
}

/// <summary>Pure hosts-file section transforms, so the safety rules are
/// testable without touching a real hosts file. The section markers carry
/// a per-install token, so another program's section is never mistaken
/// for ours. Duplicate, orphan, and unterminated markers never break
/// Apply/Remove and never leave a stuck section: our sections are all
/// removed, and orphan DjnProctor sections left by another install are
/// swept only when their content is exactly our shape (127.0.0.1/::1
/// lines for bare domains). Byte transforms preserve every byte outside
/// the section exactly (encoding, line endings, BOM); a UTF-16 hosts
/// file is refused, never claimed intact or appended to as ASCII.</summary>
public static class HostsFile
{
    public const string BeginPrefix = "# BEGIN DjnProctor ";
    public const string EndPrefix = "# END DjnProctor ";
    private const string BeginSuffix = " (removed at session end)";
    // Pre-token markers from before the first release. They are swept
    // like any other orphan section when the content matches our shape;
    // otherwise they are left for the user, with a warning.
    public const string LegacyBeginMarker = "# BEGIN DjnProctor (removed at session end)";
    public const string LegacyEndMarker = "# END DjnProctor";

    /// <summary>A token is written into the hosts file with admin
    /// rights, so its shape is strict: 4-64 chars of [A-Za-z0-9_-].
    /// Anything else (a newline above all) is refused before any write,
    /// so a corrupt or tampered app-state can never inject hosts lines
    /// through the marker.</summary>
    public static bool IsValidToken(string? token) =>
        token is { Length: >= 4 and <= 64 }
        && token.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    public static string BeginMarker(string token) =>
        BeginPrefix + token + BeginSuffix;
    public static string EndMarker(string token) => EndPrefix + token;

    public sealed record Result(bool Ok, string? Text, string? Error, bool Changed);
    public sealed record ByteResult(bool Ok, byte[]? Bytes, string? Error, bool Changed);

    private static string Bare(string d)
    {
        // Repeated www. folds fully, exactly as SiteKey:
        // www.www.example.com blocks example.com too.
        while (d.StartsWith("www.", StringComparison.Ordinal)
            && Validation.IsBareDomain(d[4..]))
            d = d[4..];
        return d;
    }

    /// <summary>The exact lines our section holds for these domains: the
    /// domain and its www/bare counterpart, both directions.</summary>
    public static List<string> ExpectedLines(IEnumerable<string> domains)
    {
        var lines = new List<string>();
        foreach (var d in Clean(domains))
        {
            string other = d.StartsWith("www.") ? Bare(d) : "www." + d;
            lines.Add("127.0.0.1 " + d);
            lines.Add("::1 " + d);
            lines.Add("127.0.0.1 " + other);
            lines.Add("::1 " + other);
        }
        return lines;
    }

    private static List<string> Clean(IEnumerable<string> domains)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var clean = new List<string>();
        foreach (var raw in domains)
        {
            // NBSP/invisible padding is never silently shed
            // into a site: NormalizeDomain keeps it and
            // IsBareDomain refuses it, unified with SiteKey.
            string d = Validation.NormalizeDomain(raw);
            if (Validation.IsBareDomain(d) && seen.Add(Bare(d)))
                clean.Add(Bare(d));
        }
        return clean;
    }

    // Split into (line, ending) pairs, keeping every byte accounted for.
    private static List<(string Line, string Ending)> SplitLines(string text)
    {
        // CR, LF, and CRLF all end a line, each preserved exactly:
        // a CR-only hosts file still yields its marker and block
        // lines instead of one giant line that hides them.
        var parts = new List<(string, string)>();
        int i = 0;
        while (i < text.Length)
        {
            int j = i;
            while (j < text.Length && text[j] is not ('\r' or '\n')) j++;
            if (j >= text.Length) { parts.Add((text[i..], "")); break; }
            string ending = text[j] == '\r'
                && j + 1 < text.Length && text[j + 1] == '\n'
                ? "\r\n" : text[j].ToString();
            parts.Add((text[i..j], ending));
            i = j + ending.Length;
        }
        return parts;
    }

    private static string Join(List<(string Line, string Ending)> parts) =>
        string.Concat(parts.Select(p => p.Line + p.Ending));

    private sealed record Section(
        int Begin, int End, string Token, bool Legacy,
        bool Unterminated, bool OrphanEnd, List<string> Inside,
        List<int>? OursIndices = null);

    // Whitespace padding that never hides a marker or a
    // field boundary, in Unicode text and in its UTF-8
    // spelling on the Latin-1 byte path alike.
    private static bool IsPaddingSpace(int cp) =>
        cp is ' ' or '\t' or '\v' or '\f' or 0x00A0
            or 0x1680 or 0x202F or 0x205F or 0x3000
            || cp is >= 0x2000 and <= 0x200A;

    private static bool IsPaddingFormat(int cp) =>
        cp == 0x00AD // soft hyphen, unified byte/stream/text
        || Validation.IsFormatRune(cp);

    // One hosts whitespace definition for memory, byte and
    // streaming paths: padding spaces plus NEL and the
    // Unicode line/paragraph separators.
    private static bool IsHostsWhitespace(int cp) =>
        IsPaddingSpace(cp) || cp is 0x0085 or 0x2028 or 0x2029
        || (cp <= 0xFFFF && char.IsWhiteSpace((char)cp));

    private static string HostsTrim(string line)
    {
        int first = -1, lastEnd = 0;
        for (int i = 0; i < line.Length;)
        {
            int cp = line[i], len = 1;
            if (line[i] >= '\u0080'
                && DecodeUtf8At(line, i, out int decodedLen)
                    is var decoded && decoded >= 0)
            { cp = decoded; len = decodedLen; }
            else if (char.IsHighSurrogate(line[i])
                && i + 1 < line.Length
                && char.IsLowSurrogate(line[i + 1]))
            {
                cp = char.ConvertToUtf32(line[i], line[i + 1]);
                len = 2;
            }
            if (!IsHostsWhitespace(cp))
            {
                if (first < 0) first = i;
                lastEnd = i + len;
            }
            i += len;
        }
        return first < 0 ? "" : line[first..lastEnd];
    }

    /// <summary>Decodes one UTF-8 sequence spelled in the
    /// Latin-1 byte view (each byte a char U+0080..U+00FF).
    /// Returns the code point and byte count, or -1.</summary>
    private static int DecodeUtf8At(
        string line, int i, out int length)
    {
        length = 0;
        int b0 = line[i];
        if (b0 < 0xC2 || b0 > 0xF4) return -1;
        int need = b0 < 0xE0 ? 2 : b0 < 0xF0 ? 3 : 4;
        if (i + need > line.Length) return -1;
        int cp = b0 & (need == 2 ? 0x1F : need == 3 ? 0x0F : 0x07);
        for (int j = 1; j < need; j++)
        {
            int bx = line[i + j];
            if (bx is < 0x80 or > 0xBF) return -1;
            cp = (cp << 6) | (bx & 0x3F);
        }
        int min = need == 2 ? 0x80 : need == 3 ? 0x800 : 0x10000;
        if (cp < min || cp > 0x10FFFF
            || cp is >= 0xD800 and <= 0xDFFF)
            return -1;
        length = need;
        return cp;
    }

    private static string MarkerLine(string line)
    {
        // Padding never hides a marker: runs of whitespace
        // padding (space/tab, NBSP, em-space, ogham space,
        // narrow NBSP and kin) collapse to one space, and
        // invisible padding (zero-width space, word joiner,
        // soft hyphen, format marks, BOMs) is removed — in
        // Unicode text and in the UTF-8 spelling of the same
        // padding on the Latin-1 byte path, so a marker
        // padded before BEGIN is recognised and cleaned on
        // every path.
        var sb = new StringBuilder(line.Length);
        bool lastSpace = true; // also trims the lead
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            int cp = c;
            if (c >= '\u0080'
                && DecodeUtf8At(line, i, out int len) is var decoded
                && decoded >= 0)
            {
                cp = decoded;
                i += len - 1;
                if (IsHostsWhitespace(cp) || cp == 0x200B)
                {
                    if (!lastSpace)
                    { sb.Append(' '); lastSpace = true; }
                    continue;
                }
                if (IsPaddingFormat(cp)) continue;
                if (cp <= 0xFFFF) sb.Append((char)cp);
                else sb.Append(char.ConvertFromUtf32(cp));
                lastSpace = false;
                continue;
            }
            if (IsHostsWhitespace(cp) || c == '\u200B')
            {
                if (!lastSpace) { sb.Append(' '); lastSpace = true; }
                continue;
            }
            if (IsPaddingFormat(cp)) continue;
            if (char.IsHighSurrogate(c)
                && i + 1 < line.Length
                && char.IsLowSurrogate(line[i + 1]))
            {
                int pair = char.ConvertToUtf32(c, line[i + 1]);
                if (IsPaddingFormat(pair)) { i++; continue; }
                sb.Append(c).Append(line[i + 1]);
                i++;
                lastSpace = false;
                continue;
            }
            sb.Append(c);
            lastSpace = false;
        }
        return sb.ToString().TrimEnd(' ');
    }

    private static bool CommentTail(string tail)
    {
        string t = tail.TrimStart(' ', '\t');
        return t.Length == 0 || t.StartsWith('#');
    }

    private static bool TryBeginMarker(string line, out string token, out bool legacy)
    {
        token = ""; legacy = false;
        line = MarkerLine(line);
        // Marker words match case-insensitively: an edited
        // "# begin djnproctor ..." section is still recognised
        // and cleaned, never stranded. The token itself is
        // exact. A trailing comment after the marker (including
        // after "(removed at session end)") is still our marker.
        if (line.StartsWith(LegacyBeginMarker,
                StringComparison.OrdinalIgnoreCase)
            && CommentTail(line[LegacyBeginMarker.Length..]))
        { legacy = true; return true; }
        if (!line.StartsWith(BeginPrefix,
                StringComparison.OrdinalIgnoreCase))
            return false;
        int suffixAt = line.IndexOf(BeginSuffix,
            BeginPrefix.Length, StringComparison.OrdinalIgnoreCase);
        if (suffixAt < 0) return false;
        string t = line[BeginPrefix.Length..suffixAt];
        if (t.Length == 0 || t.Any(char.IsWhiteSpace)
            || !CommentTail(line[(suffixAt + BeginSuffix.Length)..]))
            return false;
        token = t;
        return true;
    }

    private static bool TryEndMarker(string line, out string token, out bool legacy)
    {
        token = ""; legacy = false;
        line = MarkerLine(line);
        if (line.StartsWith(LegacyEndMarker,
                StringComparison.OrdinalIgnoreCase)
            && CommentTail(line[LegacyEndMarker.Length..]))
        { legacy = true; return true; }
        if (!line.StartsWith(EndPrefix,
                StringComparison.OrdinalIgnoreCase))
            return false;
        string rest = line[EndPrefix.Length..];
        int hash = rest.IndexOf('#');
        string head = hash >= 0 ? rest[..hash] : rest;
        string[] fields = head.Split(new[] { ' ', '\t' },
            StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length != 1) return false;
        // Anything after the token must be a comment.
        if (hash < 0 && head.TrimEnd(' ', '\t') != fields[0])
            return false;
        token = fields[0];
        return true;
    }

    // Hosts fields separate on any whitespace Windows might
    // honour, U+2003 included, not only space/tab.
    private static string[] SplitFields(string line)
    {
        // UTF-8 whitespace padding on the byte path separates
        // fields exactly as the Unicode padding does in text.
        var sb = new StringBuilder(line.Length);
        for (int i = 0; i < line.Length; i++)
        {
            if (line[i] >= '\u0080'
                && DecodeUtf8At(line, i, out int len) is var cp
                && cp >= 0)
            {
                if (IsHostsWhitespace(cp)) sb.Append(' ');
                else sb.Append(line, i, len);
                i += len - 1;
                continue;
            }
            sb.Append(line[i]);
        }
        return HostsTrim(sb.ToString()).Split(new[]
            {
                ' ', '\t', '\v', '\f', '\u00A0', '\u1680',
                '\u2000', '\u2001', '\u2002', '\u2003', '\u2004',
                '\u2005', '\u2006', '\u2007', '\u2008', '\u2009',
                '\u200A', '\u202F', '\u205F', '\u3000',
                '\u0085', '\u2028', '\u2029',
            }, StringSplitOptions.RemoveEmptyEntries);
    }

    /// <summary>Names a hosts line maps: fields after the
    /// address, up to a comment. "youtube.com#x" is the name
    /// youtube.com with a comment glued on, and still maps it.</summary>
    private static IEnumerable<string> MappingNames(string line)
    {
        var fields = SplitFields(line);
        foreach (string field in fields.Skip(1))
        {
            if (field.StartsWith('#')) yield break;
            int hash = field.IndexOf('#');
            string name = hash >= 0 ? field[..hash] : field;
            if (name.Length > 0) yield return name.TrimEnd('.');
            if (hash >= 0) yield break;
        }
    }

    /// <summary>A line of exactly our shape: 127.0.0.1 or ::1 plus
    /// one or more bare domains, with an optional inline comment.
    /// <paramref name="domain"/> is the first name.</summary>
    private static bool IsShapeLine(string line, out string domain)
    {
        domain = "";
        var fields = SplitFields(line);
        if (fields.Length < 2) return false;
        if (fields[0] is not ("127.0.0.1" or "::1")) return false;
        int names = 0;
        foreach (string field in fields.Skip(1))
        {
            if (field.StartsWith('#')) break;
            string name = field.TrimEnd('.').ToLowerInvariant();
            if (!Validation.IsBareDomain(name)) return false;
            if (names == 0) domain = name;
            names++;
        }
        return names > 0;
    }

    /// <summary>Every name a shape line carries.</summary>
    private static List<string> ShapeLineNames(string line)
    {
        var names = new List<string>();
        var fields = SplitFields(line);
        foreach (string field in fields.Skip(1))
        {
            if (field.StartsWith('#')) break;
            names.Add(field.TrimEnd('.').ToLowerInvariant());
        }
        return names;
    }

    // A BOM at the very start of the file must not break the
    // first marker: it is held aside and put back exactly.
    private static string StripBom(string text, out int bomCount)
    {
        // Every leading BOM is held aside (a doubled BOM must
        // not hide the first marker) and restored exactly:
        // the byte count outside the section never changes.
        // Count first, slice once: slicing per BOM copies
        // the whole remaining text each time, so a file of
        // repeated BOMs was quadratic and hung the transform.
        bomCount = 0;
        while (bomCount < text.Length
            && text[bomCount] == '\uFEFF')
            bomCount++;
        return bomCount == 0 ? text : text[bomCount..];
    }
    private static string WithBom(string? text, int bomCount) =>
        text is null ? ""
        : bomCount > 0 ? new string('\uFEFF', bomCount) + text
        : text;

    /// <summary>Single linear pass: one open section at a time;
    /// any begin (same token included) closes the open section
    /// as unterminated, and the first matching END closes the
    /// newest section — a nested same-token section can never
    /// strand the outer markers. No forward rescans, so
    /// a file full of begin markers stays linear. An unterminated
    /// section ends at its last shape line before any foreign
    /// content, so user lines after it are never swallowed.</summary>
    private static List<Section> Parse(
        List<(string Line, string Ending)> parts,
        HashSet<string>? expectedBare = null)
    {
        var sections = new List<Section>();
        int openBegin = -1, firstForeign = -1;
        string openToken = "";
        bool openLegacy = false;
        // Shape verdicts are computed once, when the line is
        // first seen, and carried with it: closing an
        // unterminated section never rescans its lines.
        var inside = new List<(int Index, string Line, bool Shape)>();
        var runDomains = new HashSet<string>();
        bool runBroken = false, runStopped = false;

        void CloseUnterminated()
        {
            int end = openBegin;
            foreach (var x in inside)
                if (x.Shape && x.Index > end) end = x.Index;
            // Inside is every line within the extent, foreign
            // lines between shape lines included: exactness
            // and modified-content checks must see them, or
            // a foreign mapping hiding between our lines
            // would be deleted as exact / buried by Apply.
            // Lines past the last shape line are outside the
            // extent and stay the user's.
            sections.Add(new Section(openBegin, end, openToken,
                openLegacy, true, false,
                inside.Where(x => x.Index <= end)
                    .Select(x => x.Line).ToList(),
                inside.Where(x => x.Shape)
                    .Select(x => x.Index).ToList()));
            openBegin = -1;
        }

        for (int i = 0; i < parts.Count; i++)
        {
            string line = HostsTrim(parts[i].Line);
            if (TryBeginMarker(line, out string token, out bool legacy))
            {
                if (openBegin >= 0) CloseUnterminated();
                openBegin = i; openToken = token; openLegacy = legacy;
                firstForeign = -1;
                runDomains = new HashSet<string>();
                runBroken = false; runStopped = false;
                inside = new List<(int, string, bool)>();
                continue;
            }
            if (TryEndMarker(line, out string etoken, out bool elegacy))
            {
                if (openBegin >= 0 && etoken == openToken
                    && elegacy == openLegacy)
                {
                    sections.Add(new Section(openBegin, i, openToken,
                        openLegacy, false, false,
                        inside.Select(x => x.Line).ToList(),
                        inside.Where(x => x.Shape)
                            .Select(x => x.Index).ToList()));
                    openBegin = -1;
                    continue;
                }
                if (openBegin >= 0)
                {
                    // A foreign END never closes our section
                    // and is never deleted; it breaks the run
                    // so only same-domain lines after it are
                    // still ours.
                    inside.Add((i, line, false));
                    runBroken = true;
                    if (firstForeign < 0) firstForeign = i;
                    continue;
                }
                sections.Add(new Section(i, i, etoken, elegacy, false,
                    true, new List<string>()));
                continue;
            }
            if (openBegin >= 0)
            {
                bool shape = IsShapeLine(parts[i].Line, out _);
                bool oursShape = false;
                if (shape)
                {
                    var names = ShapeLineNames(parts[i].Line)
                        .Select(Bare).ToList();
                    // Our lines carry exactly one name; a
                    // multi-name line is the user's.
                    if (names.Count == 1 && expectedBare is not null)
                    {
                        // Known domains decide: an adjacent
                        // user line for another domain is
                        // never ours, wherever it sits.
                        oursShape = expectedBare.Contains(names[0]);
                        if (oursShape) runDomains.Add(names[0]);
                    }
                    else if (names.Count == 1 && !runStopped)
                    {
                        if (!runBroken)
                        {
                            oursShape = true;
                            runDomains.Add(names[0]);
                        }
                        else if (runDomains.Count > 0
                            && runDomains.Contains(names[0]))
                        {
                            // Same domains as the contiguous
                            // run, after an edited-in comment:
                            // still our stranded lines.
                            oursShape = true;
                        }
                        else runStopped = true;
                    }
                    else runBroken = true;
                }
                inside.Add((i, line, oursShape));
                // Unterminated extent is the contiguous shape
                // run immediately after BEGIN (plus same-domain
                // lines after a comment). A user shape line
                // for another domain after a break is the
                // user's, never deleted as ours.
                if (!shape)
                {
                    // A comment/blank before the first shape
                    // line does not strand the section: the
                    // shape lines after it are still ours,
                    // and the comment itself is kept.
                    bool commentOrBlank = line.Length == 0
                        || line.StartsWith('#');
                    if (!(commentOrBlank
                            && runDomains.Count == 0))
                        runBroken = true;
                    if (firstForeign < 0) firstForeign = i;
                }
            }
        }
        if (openBegin >= 0) CloseUnterminated();
        return sections;
    }
    public static bool SectionPresent(string text, string token) =>
        Parse(SplitLines(StripBom(text, out _)))
            .Any(s => !s.Legacy && s.Token == token && !s.OrphanEnd);

    public static bool AnySectionPresent(string text) =>
        Parse(SplitLines(StripBom(text, out _))).Count > 0;

    /// <summary>A complete or orphan section carrying another
    /// token: an old install's leftover or another account's live
    /// block. Detected explicitly, never silently claimed removed.</summary>
    public static bool ForeignSectionPresent(string text, string token) =>
        // An orphan END marker alone is not a foreign section:
        // it blocks nothing and must not fail cleanup forever.
        Parse(SplitLines(StripBom(text, out _)))
            .Any(s => !s.Legacy && s.Token != token && !s.OrphanEnd);

    public static bool LegacySectionPresent(string text) =>
        Parse(SplitLines(StripBom(text, out _)))
            .Any(s => s.Legacy && !s.OrphanEnd);

    /// <summary>Removes our section(s) — duplicates and unterminated
    /// included — and sweeps legacy pre-token sections whose content
    /// is exactly our shape. A complete section carrying another
    /// token is never swept: it may be another Windows account's
    /// live block. When <paramref name="expectedDomains"/> is
    /// given, our section's content must be exactly the expected
    /// lines, comments and blanks included; edited content (a
    /// subset, an added comment, a changed name) is refused, never
    /// deleted blindly.</summary>
    /// <param name="sweepOrphans">Also remove legacy shape-matching
    /// sections. Cleanup/crash recovery sweeps; Apply does not.</param>
    public static Result Remove(string text, string token,
        IEnumerable<string>? expectedDomains = null, bool sweepOrphans = true)
    {
        if (!IsValidToken(token))
            return new Result(false, null, "hosts_token_invalid", false);
        text = StripBom(text, out int bom);
        var parts = SplitLines(text);
        var expected = expectedDomains is null ? null : Clean(expectedDomains);
        var sections = Parse(parts, expected is null ? null
            : new HashSet<string>(expected.Select(Bare),
                StringComparer.OrdinalIgnoreCase));
        var remove = new List<Section>();
        bool contentMismatch = false;
        // Nested same-token evidence: several of our sections
        // (or an orphan END beside one) whose insides are
        // only expected lines are one damaged section, not
        // edited content — a subset/duplicate fragment of it
        // removes with the rest.
        bool nestedEvidence = sections.Count(sec =>
            !sec.Legacy && sec.Token == token) > 1;
        var expectedLineSet = expected is null ? null
            : new HashSet<string>(ExpectedLines(expected));
        foreach (var sec in sections)
        {
            bool ours = !sec.Legacy && sec.Token == token;
            if (sec.OrphanEnd)
            {
                // A stray end marker of ours (or a legacy one during
                // cleanup): the marker line alone is removed.
                // Another token's marker is left alone.
                if (ours || (sweepOrphans && sec.Legacy)) remove.Add(sec);
                continue;
            }
            if (!ours)
            {
                // Only legacy pre-token sections sweep, and only
                // shape-matching content. Another token's complete
                // section may be a live block of another account.
                if (!sweepOrphans || !sec.Legacy) continue;
                var content = sec.Inside
                    .Where(l => l.Length > 0 && !l.StartsWith('#')
                        && !TryBeginMarker(l, out _, out _)
                        && !TryEndMarker(l, out _, out _)).ToList();
                if (content.All(l => IsShapeLine(l, out _)))
                    remove.Add(sec);
                continue;
            }
            if (expected is not null)
            {
                // Exact lines only, in order, with nothing else
                // inside: a subset or an edited-in comment is
                // modified content and is refused.
                if (!sec.Inside.SequenceEqual(ExpectedLines(expected))
                    && !(nestedEvidence
                        && sec.Inside.All(expectedLineSet!.Contains)))
                {
                    // One modified duplicate must not strand a
                    // healthy exact section beside it: the exact
                    // one is removed, the modified one stays and
                    // is reported, never deleted blindly.
                    contentMismatch = true;
                    continue;
                }
            }
            remove.Add(sec);
        }
        if (remove.Count == 0)
            return contentMismatch
                ? new Result(false, null,
                    "hosts_section_content_mismatch", false)
                : new Result(true, WithBom(text, bom), null, false);
        // Line-level removal: marker lines and our shape lines
        // go; user comments, blanks, and any modified content
        // inside the section stay exactly where they were.
        // (With expectedDomains the section was verified exact
        // above, so the whole range is ours to remove.)
        var drop = new HashSet<int>();
        // Nested same-token damage can strand our shape lines
        // between the inner section's END and the outer END:
        // contiguous single-name shape lines immediately
        // before our orphan END, with our section before
        // them, are that outer section's lines.
        foreach (var sec in remove.Where(x => x.OrphanEnd
                     && !x.Legacy && x.Token == token))
        {
            if (!sections.Any(x => !x.Legacy && x.Token == token
                    && !x.OrphanEnd && x.End < sec.Begin))
                continue;
            // Only lines for the preceding section's own
            // domains are its stranded lines; a user's
            // shape line for another domain before the
            // orphan END stays.
            var priorDomains = new HashSet<string>(
                sections.Where(x => !x.Legacy
                        && x.Token == token && !x.OrphanEnd
                        && x.End < sec.Begin)
                    .SelectMany(x => x.Inside)
                    .Where(l => IsShapeLine(l, out _))
                    .SelectMany(l => ShapeLineNames(l))
                    .Select(Bare),
                StringComparer.OrdinalIgnoreCase);
            if (expected is not null)
                priorDomains.UnionWith(expected.Select(Bare));
            for (int i = sec.Begin - 1; i >= 0; i--)
            {
                if (!IsShapeLine(parts[i].Line, out _)
                    || ShapeLineNames(parts[i].Line).Count != 1
                    || !priorDomains.Contains(
                        Bare(ShapeLineNames(parts[i].Line)[0])))
                    break;
                drop.Add(i);
            }
        }
        foreach (var sec in remove)
        {
            if (expected is not null && !sec.Legacy
                && sec.Token == token && !sec.OrphanEnd)
            {
                for (int i = sec.Begin; i <= sec.End; i++) drop.Add(i);
                continue;
            }
            drop.Add(sec.Begin);
            if (sec.Unterminated)
            {
                // Only our shape lines go; comments, blanks,
                // foreign END markers and adjacent user
                // lines inside the extent stay.
                foreach (int idx in sec.OursIndices
                             ?? new List<int>())
                    drop.Add(idx);
                continue;
            }
            if (!sec.OrphanEnd) drop.Add(sec.End);
            for (int i = sec.Begin + 1; i < sec.End; i++)
            {
                string l = HostsTrim(parts[i].Line);
                // Our lines carry exactly one name: a user's
                // multi-name line inside the old section is
                // never deleted without an expectation.
                // A foreign END marker inside our section is
                // another install's record, never deleted
                // with ours; only our own marker
                // lines (or a swept legacy section's) go.
                bool ownMarker =
                    (TryBeginMarker(l, out string bt, out bool bl)
                        && ((bl && sec.Legacy)
                            || (!bl && bt == token)))
                    || (TryEndMarker(l, out string et, out bool el)
                        && ((el && sec.Legacy)
                            || (!el && et == token)));
                if (ownMarker
                    || (IsShapeLine(parts[i].Line, out _)
                        && ShapeLineNames(parts[i].Line).Count == 1))
                    drop.Add(i);
            }
        }
        var kept = parts.Where((_, i) => !drop.Contains(i)).ToList();
        return new Result(true, WithBom(Join(kept), bom),
            contentMismatch ? "hosts_section_content_mismatch" : null,
            true);
    }

    /// <summary>Replaces any existing section of ours with a fresh one.
    /// Zero valid domains still removes the old section (and reports
    /// hosts_no_valid_domains), so no stale block is left behind.</summary>
    public static Result Apply(string text, IEnumerable<string> domains, string token)
    {
        var clean = Clean(domains);
        // Duplicate sections with differing insides: one was
        // modified. Identical duplicates are one damaged
        // section and clean normally.
        var ourSections = Parse(SplitLines(StripBom(text, out _)))
            .Where(sec => !sec.Legacy && sec.Token == token
                && !sec.OrphanEnd).ToList();
        bool modifiedDuplicate = ourSections.Count > 1
            && ourSections.Skip(1).Any(sec =>
                !sec.Inside.SequenceEqual(
                    ourSections[0].Inside));
        // A single modified section (foreign content, a
        // foreign END, a multi-name or non-shape line inside
        // our markers) is never silently replaced by Apply
        // either: edited content is reported,
        // exactly as Remove with an expectation refuses it.
        // Shape lines for other domains are a previous
        // session's block and replace normally.
        bool modifiedSection = ourSections.Any(sec =>
            sec.Inside.Any(l => l.Length > 0
                && ((TryBeginMarker(l, out string mb, out bool ml)
                        && (ml || mb != token))
                    || (TryEndMarker(l, out string me, out bool mel)
                        && (mel || me != token))
                    || (!l.StartsWith('#')
                        && !(IsShapeLine(l, out _)
                            && ShapeLineNames(l).Count == 1)))));
        // Exact lines the user wrote themselves are never
        // deleted on Apply (unified), section evidence or not:
        // a leftover exact line is reported through the
        // outside-mapping check instead of silently removed.
        var removed = Remove(text, token, sweepOrphans: false);
        if (!removed.Ok) return removed;
        if (clean.Count == 0)
        {
            // NoValidDomains only when no section of ours
            // remains: a modified duplicate left behind is a
            // content mismatch, never a clean removal claim.
            if (modifiedDuplicate || modifiedSection
                || removed.Error == "hosts_section_content_mismatch"
                || SectionPresent(removed.Text ?? "", token))
                return new Result(true, removed.Text,
                    "hosts_section_content_mismatch",
                    removed.Changed);
            return new Result(true, removed.Text, "hosts_no_valid_domains", removed.Changed);
        }
        // A modified duplicate beside the removed exact
        // section must surface, not be buried under a fresh
        // section that then looks intact.
        if (removed.Error == "hosts_section_content_mismatch")
            return new Result(true, removed.Text,
                "hosts_section_content_mismatch", removed.Changed);
        string baseText = removed.Text!;
        string nl = baseText.Contains("\r\n") ? "\r\n"
            : baseText.Contains('\r') ? "\r" : "\n";
        var sb = new StringBuilder(baseText);
        if (sb.Length > 0 && sb[^1] is not ('\n' or '\r')) sb.Append(nl);
        sb.Append(BeginMarker(token)).Append(nl);
        foreach (var line in ExpectedLines(clean)) sb.Append(line).Append(nl);
        sb.Append(EndMarker(token)).Append(nl);
        // The exact section lands and the modified content
        // that stood inside the old markers is reported,
        // never silently buried. A pre-existing mapping for
        // a blocked name outside our section bypasses the
        // block: Apply reports it in its own result instead
        // of claiming a clean success.
        string applied = sb.ToString();
        return new Result(true, applied,
            modifiedSection || modifiedDuplicate
                ? "hosts_section_content_mismatch"
                : HasOutsideMapping(applied, clean, token)
                    ? "hosts_outside_mapping" : null,
            true);
    }

    /// <summary>Strict intact check: exactly one complete section of
    /// ours with exactly the expected lines, no other section carrying
    /// anything but our shape lines (another install's blocking section
    /// does not bypass ours), and no line outside a section mapping any
    /// blocked name (bare, www, or with a trailing dot) to anything —
    /// a pre-existing mapping would bypass the block.</summary>
    public static bool SectionIntact(string text, IEnumerable<string> domains, string token)
    {
        if (!IsValidToken(token)) return false;
        var clean = Clean(domains);
        if (clean.Count == 0) return false;
        var parts = SplitLines(StripBom(text, out _));
        var sections = Parse(parts, new HashSet<string>(
            clean.Select(Bare), StringComparer.OrdinalIgnoreCase));
        var ours = sections.Where(sec => !sec.Legacy && sec.Token == token
            && !sec.OrphanEnd).ToList();
        if (ours.Count != 1) return false;
        var sec = ours[0];
        if (sec.Unterminated) return false;
        if (!sec.Inside.SequenceEqual(ExpectedLines(clean))) return false;
        foreach (var other in sections)
        {
            if (other == sec || other.OrphanEnd) continue;
            // Another section may only carry shape lines; anything else
            // could be a bypass mapping hiding inside our markers.
            if (other.Inside.Any(l => l.Length > 0 && !l.StartsWith('#')
                    && !IsShapeLine(l, out _)))
                return false;
        }
        var names = new HashSet<string>(
            clean.SelectMany(d => new[] { Bare(d), "www." + Bare(d) }),
            StringComparer.OrdinalIgnoreCase);
        var inSection = new bool[parts.Count];
        foreach (var any in sections)
            for (int i = any.Begin; i <= any.End && i < parts.Count; i++)
                inSection[i] = true;
        for (int i = 0; i < parts.Count; i++)
        {
            if (inSection[i]) continue;
            string line = HostsTrim(parts[i].Line);
            if (line.Length == 0 || line.StartsWith('#')) continue;
            foreach (var f in MappingNames(line))
                if (names.Contains(f)) return false;
        }
        return true;
    }

    /// <summary>True when a mapping for a blocked name (bare, www,
    /// or trailing-dot form) already exists outside our section:
    /// applying the section cannot block that name, and the user is
    /// warned at apply time instead of the pre-existing mapping
    /// later being recorded as a manual removal.</summary>
    public static bool HasOutsideMapping(string text, IEnumerable<string> domains) =>
        HasOutsideMapping(text, domains, token: null);

    /// <summary>Token-aware form: a bypass mapping inside an old
    /// or foreign-token section counts as outside (it is not
    /// ours and applying our section cannot block past it),
    /// while our own section's lines never count. A loopback
    /// shape line inside a foreign section blocks rather than
    /// bypasses, so only a non-loopback mapping there counts.</summary>
    public static bool HasOutsideMapping(
        string text, IEnumerable<string> domains, string? token)
    {
        var clean = Clean(domains);
        var parts = SplitLines(StripBom(text, out _));
        return HasOutsideMappingParsed(
            parts, Parse(parts, new HashSet<string>(
                clean.Select(Bare),
                StringComparer.OrdinalIgnoreCase)), clean, token);
    }

    /// <summary>Directed cleanup of an old-token or legacy
    /// section, only on the user's explicit instruction: a
    /// foreign section whose content is exactly our shape
    /// (loopback lines for bare domains, comments/blanks aside)
    /// is removed; edited content is refused and left for
    /// manual review. This is the path out of a permanent
    /// foreign-section failure, never an automatic sweep.</summary>
    public static Result RemoveForeignShapeSections(
        string text, string token)
    {
        if (!IsValidToken(token))
            return new Result(false, null, "hosts_token_invalid", false);
        text = StripBom(text, out int bom);
        var parts = SplitLines(text);
        var sections = Parse(parts);
        var drop = new HashSet<int>();
        bool refused = false;
        foreach (var sec in sections)
        {
            bool foreign = sec.Legacy || sec.Token != token;
            if (!foreign) continue;
            if (sec.OrphanEnd)
            {
                // Directed cleanup also takes the stray foreign
                // end marker, so nested/crossed sections reach
                // a stable empty state instead of stranding it.
                drop.Add(sec.Begin);
                continue;
            }
            var content = sec.Inside
                .Where(l => l.Length > 0 && !l.StartsWith('#')
                    && !TryBeginMarker(l, out _, out _)
                    && !TryEndMarker(l, out _, out _)).ToList();
            if (!content.All(l => IsShapeLine(l, out _)))
            {
                refused = true;
                continue;
            }
            // Line-level: markers and shape lines go; user
            // comments and blanks inside the foreign section
            // stay exactly where they were.
            drop.Add(sec.Begin);
            if (!sec.Unterminated) drop.Add(sec.End);
            for (int i = sec.Begin + 1; i < sec.End; i++)
            {
                string l = HostsTrim(parts[i].Line);
                // Our lines carry exactly one name: a user's
                // multi-name line inside the old section is
                // never deleted without an expectation.
                bool foreignMarker =
                    (TryBeginMarker(l, out string bt2, out bool bl2)
                        && (bl2 || bt2 != token))
                    || (TryEndMarker(l, out string et2, out bool el2)
                        && (el2 || et2 != token));
                if (foreignMarker
                    || (IsShapeLine(parts[i].Line, out _)
                        && ShapeLineNames(parts[i].Line).Count == 1))
                    drop.Add(i);
            }
            if (sec.Unterminated && sec.End > sec.Begin
                && IsShapeLine(parts[sec.End].Line, out _))
                drop.Add(sec.End);
        }
        if (drop.Count == 0)
            return refused
                ? new Result(false, null,
                    "hosts_section_content_mismatch", false)
                : new Result(true, WithBom(text, bom), null, false);
        var kept = parts.Where((_, i) => !drop.Contains(i)).ToList();
        return new Result(true, WithBom(Join(kept), bom),
            refused ? "hosts_section_content_mismatch" : null, true);
    }

    /// <summary>Our section alone is present with exactly the
    /// expected lines, whatever mappings exist outside it. The
    /// manual-removal check uses this, so a pre-existing outside
    /// mapping is not misrecorded as a removal.</summary>
    public static bool SectionExact(string text, IEnumerable<string> domains,
        string token)
    {
        if (!IsValidToken(token)) return false;
        var clean = Clean(domains);
        if (clean.Count == 0) return false;
        var sections = Parse(SplitLines(StripBom(text, out _)));
        var ours = sections.Where(sec => !sec.Legacy && sec.Token == token
            && !sec.OrphanEnd).ToList();
        if (ours.Count != 1 || ours[0].Unterminated) return false;
        return ours[0].Inside.SequenceEqual(ExpectedLines(clean));
    }

    /// <summary>All hosts verdicts from one parse of one read,
    /// so a 16 MiB hosts file is never re-parsed per question.</summary>
    public sealed record Verdict(
        bool Present, bool ForeignPresent, bool LegacyPresent,
        bool Exact, bool Intact, bool OutsideMapping);

    public static Verdict Inspect(
        string text, IEnumerable<string> domains, string token)
    {
        var clean = Clean(domains);
        var parts = SplitLines(StripBom(text, out _));
        // Same expected-domain parse as HasOutsideMapping:
        // the unterminated extent (and so OutsideMapping)
        // is judged identically by both verdicts.
        var sections = Parse(parts, new HashSet<string>(
            clean.Select(Bare), StringComparer.OrdinalIgnoreCase));
        bool present = sections.Any(sec => !sec.Legacy
            && sec.Token == token && !sec.OrphanEnd);
        bool foreign = sections.Any(sec => !sec.Legacy
            && sec.Token != token && !sec.OrphanEnd);
        bool legacy = sections.Any(sec => sec.Legacy && !sec.OrphanEnd);
        bool exact = IsValidToken(token) && clean.Count > 0
            && sections.Count(sec => !sec.Legacy
                && sec.Token == token && !sec.OrphanEnd) == 1
            && sections.First(sec => !sec.Legacy
                && sec.Token == token && !sec.OrphanEnd)
                is { Unterminated: false } only
            && only.Inside.SequenceEqual(ExpectedLines(clean));
        bool outside = HasOutsideMappingParsed(
            parts, sections, clean, token);
        bool intact = exact && !outside
            && sections.All(other => other.OrphanEnd
                || (!other.Legacy && other.Token == token)
                || !other.Inside.Any(l => l.Length > 0
                    && !l.StartsWith('#')
                    && !IsShapeLine(l, out _)));
        return new Verdict(present, foreign, legacy, exact,
            intact, outside);
    }

    private static bool HasOutsideMappingParsed(
        List<(string Line, string Ending)> parts,
        List<Section> sections, List<string> clean, string? token)
    {
        if (clean.Count == 0) return false;
        var names = new HashSet<string>(
            clean.SelectMany(d => new[] { Bare(d), "www." + Bare(d) }),
            StringComparer.OrdinalIgnoreCase);
        var own = new bool[parts.Count];
        var foreign = new bool[parts.Count];
        foreach (var any in sections)
        {
            bool isOwn = token is not null && !any.Legacy
                && any.Token == token && !any.OrphanEnd;
            for (int i = any.Begin; i <= any.End && i < parts.Count; i++)
                if (isOwn) own[i] = true; else foreign[i] = true;
        }
        for (int i = 0; i < parts.Count; i++)
        {
            if (own[i]) continue;
            if (token is null && foreign[i]) continue;
            string line = HostsTrim(parts[i].Line);
            if (line.Length == 0 || line.StartsWith('#')) continue;
            if (foreign[i] && IsShapeLine(parts[i].Line, out _))
                continue;
            foreach (var f in MappingNames(line))
                if (names.Contains(f)) return true;
        }
        return false;
    }

    // ---- byte-preserving wrappers: outside bytes pass through untouched --
    // Latin-1 maps bytes 1:1 to chars, so string transforms on it are
    // byte transforms; the section itself is plain ASCII. A UTF-16/32
    // file (BOM or NUL bytes) is refused outright: appending ASCII to it
    // would corrupt it, and an intact claim would be false.
    private static readonly Encoding ByteEncoding = Encoding.Latin1;

    private static bool IsUtf16Or32(byte[] bytes)
    {
        if (bytes.Length >= 2
            && ((bytes[0] == 0xFF && bytes[1] == 0xFE)
                || (bytes[0] == 0xFE && bytes[1] == 0xFF)))
            return true;
        return bytes.Contains((byte)0);
    }

    // A UTF-8 BOM is held aside at the byte level too, so the
    // first marker is recognised and the BOM restored exactly.
    private static byte[] StripUtf8Bom(byte[] bytes, out int bomCount)
    {
        // Count first, slice once (see StripBom): a file of
        // repeated UTF-8 BOMs must stay linear, not copy the
        // remaining bytes once per BOM.
        bomCount = 0;
        while (bytes.Length - bomCount * 3 >= 3
            && bytes[bomCount * 3] == 0xEF
            && bytes[bomCount * 3 + 1] == 0xBB
            && bytes[bomCount * 3 + 2] == 0xBF)
            bomCount++;
        return bomCount == 0 ? bytes : bytes[(bomCount * 3)..];
    }
    private static byte[]? WithUtf8Bom(byte[]? bytes, int bomCount)
    {
        if (bytes is null) return null;
        if (bomCount == 0) return bytes;
        var output = new byte[bomCount * 3 + bytes.Length];
        for (int i = 0; i < bomCount; i++)
        {
            output[i * 3] = 0xEF;
            output[i * 3 + 1] = 0xBB;
            output[i * 3 + 2] = 0xBF;
        }
        bytes.CopyTo(output, bomCount * 3);
        return output;
    }

    public static ByteResult ApplyBytes(byte[] bytes, IEnumerable<string> domains, string token)
    {
        // Input may exceed the write cap when removing our
        // section brings the output back under it; the output
        // itself is always capped, so no section is stranded
        // past a later read.
        if (bytes.Length > MaxHostsReadBytes)
            return new ByteResult(false, null, "hosts_file_too_large", false);
        if (IsUtf16Or32(bytes))
            return new ByteResult(false, null, "hosts_encoding_unsupported", false);
        byte[] inner = StripUtf8Bom(bytes, out int bom);
        var r = Apply(ByteEncoding.GetString(inner), domains, token);
        byte[]? output = WithUtf8Bom(
            r.Text is null ? null : ByteEncoding.GetBytes(r.Text), bom);
        // A shrunk result is allowed past the write cap (the
        // old section came out); growth past it is not.
        if (output is not null && output.Length > MaxHostsBytes
            && output.Length > bytes.Length)
            return new ByteResult(false, null, "hosts_file_too_large", false);
        return new ByteResult(r.Ok, output, r.Error, r.Changed);
    }

    public const long MaxHostsBytes = 16L * 1024 * 1024;
    /// <summary>Read cap for removal/checks: a section inside a
    /// hosts file larger than the write cap can still be found
    /// and removed; removal output may exceed the write cap
    /// only when it shrank.</summary>
    public const long MaxHostsReadBytes = 4 * MaxHostsBytes;

    public static ByteResult RemoveBytes(byte[] bytes, string token,
        IEnumerable<string>? expectedDomains = null, bool sweepOrphans = true)
    {
        if (bytes.Length > MaxHostsReadBytes)
            return new ByteResult(false, null, "hosts_file_too_large", false);
        if (IsUtf16Or32(bytes))
            return new ByteResult(false, null, "hosts_encoding_unsupported", false);
        byte[] inner = StripUtf8Bom(bytes, out int bom);
        var r = Remove(ByteEncoding.GetString(inner), token, expectedDomains,
            sweepOrphans);
        byte[]? output = WithUtf8Bom(
            r.Text is null ? null : ByteEncoding.GetBytes(r.Text), bom);
        // Removal with no section of ours in an oversized file
        // is Ok and unchanged, never a size failure; a shrunk
        // removal is allowed; growth past the cap is not.
        if (r.Ok && !r.Changed)
            return new ByteResult(true, bytes, r.Error, false);
        if (output is not null && output.Length > MaxHostsBytes
            && output.Length > bytes.Length)
            return new ByteResult(false, null, "hosts_file_too_large", false);
        return new ByteResult(r.Ok, output, r.Error, r.Changed);
    }

    private static string ByteText(byte[] bytes) =>
        ByteEncoding.GetString(StripUtf8Bom(bytes, out _));

    public static bool SectionPresentBytes(byte[] bytes, string token) =>
        !IsUtf16Or32(bytes) && SectionPresent(ByteText(bytes), token);

    public static bool AnySectionPresentBytes(byte[] bytes) =>
        !IsUtf16Or32(bytes) && AnySectionPresent(ByteText(bytes));

    public static bool ForeignSectionPresentBytes(byte[] bytes, string token) =>
        !IsUtf16Or32(bytes) && ForeignSectionPresent(ByteText(bytes), token);

    public static bool LegacySectionPresentBytes(byte[] bytes) =>
        !IsUtf16Or32(bytes) && LegacySectionPresent(ByteText(bytes));

    public static bool SectionIntactBytes(byte[] bytes, IEnumerable<string> domains, string token) =>
        !IsUtf16Or32(bytes)
        && SectionIntact(ByteText(bytes), domains, token);

    public static bool HasOutsideMappingBytes(byte[] bytes,
        IEnumerable<string> domains) =>
        !IsUtf16Or32(bytes)
        && HasOutsideMapping(ByteText(bytes), domains);

    public static bool HasOutsideMappingBytes(byte[] bytes,
        IEnumerable<string> domains, string token) =>
        !IsUtf16Or32(bytes)
        && HasOutsideMapping(ByteText(bytes), domains, token);

    public static ByteResult RemoveForeignShapeSectionsBytes(
        byte[] bytes, string token)
    {
        if (bytes.Length > MaxHostsReadBytes)
            return new ByteResult(false, null, "hosts_file_too_large", false);
        if (IsUtf16Or32(bytes))
            return new ByteResult(false, null, "hosts_encoding_unsupported", false);
        byte[] inner = StripUtf8Bom(bytes, out int bom);
        var r = RemoveForeignShapeSections(ByteEncoding.GetString(inner), token);
        byte[]? output = WithUtf8Bom(
            r.Text is null ? null : ByteEncoding.GetBytes(r.Text), bom);
        if (r.Ok && !r.Changed)
            return new ByteResult(true, bytes, r.Error, false);
        if (output is not null && output.Length > MaxHostsBytes
            && output.Length > bytes.Length)
            return new ByteResult(false, null, "hosts_file_too_large", false);
        return new ByteResult(r.Ok, output, r.Error, r.Changed);
    }

    public static bool SectionExactBytes(byte[] bytes,
        IEnumerable<string> domains, string token) =>
        !IsUtf16Or32(bytes)
        && SectionExact(ByteText(bytes), domains, token);

    // ---- streaming transforms for hosts files past the read cap ----
    // Bounded memory: input is spooled to a temp file, lines are
    // classified from a capped prefix plus streaming shape facts,
    // and section decisions are made in a first pass so duplicate
    // exact/modified sections behave exactly as the in-memory
    // Remove. A line of any length is copied or dropped whole
    // without ever being held in memory.

    private sealed class StreamLine
    {
        public long Offset;
        public long RawLength;
        public string Text = "";
        public bool Truncated;
        public bool HasNul;
        public bool Blank;
        public bool StartsHash;
        public bool Shape;
        public int ShapeNames;
        public string ShapeDomain = "";
        public List<string> ShapeDomains = new();
        // First non-whitespace character past the stored
        // prefix of a truncated line: garbage after 70k
        // spaces refuses a marker exactly as in memory,
        // while a comment there still counts as a comment.
        public char FirstBeyondStoredNonWs;
        // Incrementally normalised marker line (padding runs
        // collapsed, format marks removed), capped: giant
        // internal padding between marker words cannot push
        // the words out, exactly as MarkerLine in memory.
        public string MarkerNorm = "";
        public bool MarkerNormTruncated;
        public char FirstBeyondNormNonSpace;
        public string Trimmed => HostsTrim(Text);
    }

    private static IEnumerable<StreamLine> EnumerateStreamLines(
        Stream input)
    {
        var buffer = new byte[81920];
        long pos = 0, lineStart = 0;
        var stored = new List<byte>(256);
        long contentLength = 0;
        bool hasNul = false, pendingCr = false;
        bool storedDropped = false;
        bool allWhitespace = true, firstNonWsSeen = false;
        bool startsHash = false;
        bool leadPadding = true;
        char firstBeyond = '\0';
        var pendingUtf8 = new List<byte>(4);
        int pendingNeed = 0;
        // Streaming shape-line tokenizer.
        var field = new StringBuilder();
        long fieldLength = 0;
        int fieldIndex = 0, shapeNames = 0;
        string firstField = "", shapeDomain = "";
        var shapeDomains = new List<string>();
        bool shapeValid = true, commentStarted = false;
        long trailingDots = 0;
        var markerNorm = new StringBuilder();
        bool markerLastSpace = true;
        bool markerNormTruncated = false;
        char firstBeyondNorm = '\0';

        void AppendMarkerNorm(int cp)
        {
            if (IsHostsWhitespace(cp) || cp == 0x200B)
            {
                if (!markerLastSpace)
                {
                    if (markerNorm.Length < 65536)
                        markerNorm.Append(' ');
                    else markerNormTruncated = true;
                    markerLastSpace = true;
                }
                return;
            }
            if (IsPaddingFormat(cp)) return;
            if (markerNorm.Length < 65536)
                markerNorm.Append(char.ConvertFromUtf32(cp));
            else
            {
                markerNormTruncated = true;
                if (firstBeyondNorm == '\0')
                    firstBeyondNorm = cp <= 0xFFFF
                        ? (char)cp : '\uFFFD';
            }
            markerLastSpace = false;
        }

        void EndField()
        {
            if (fieldLength == 0) return;
            string f = field.ToString();
            if (fieldIndex == 0) firstField = f;
            else if (!commentStarted)
            {
                if (f.StartsWith('#')) commentStarted = true;
                else
                {
                    string name = f.TrimEnd('.')
                        .ToLowerInvariant();
                    // Trailing dots fold away in memory
                    // however many there are; only the
                    // effective name length is bounded.
                    if (fieldLength - trailingDots > 512
                        || !Validation.IsBareDomain(name))
                        shapeValid = false;
                    if (shapeNames == 0) shapeDomain = name;
                    if (shapeDomains.Count < 64)
                        shapeDomains.Add(name);
                    shapeNames++;
                }
            }
            fieldIndex++;
            field.Clear();
            fieldLength = 0;
            trailingDots = 0;
        }

        void AppendField(byte[] raw)
        {
            foreach (byte b in raw)
            {
                fieldLength++;
                trailingDots = b == (byte)'.'
                    ? trailingDots + 1 : 0;
                if (field.Length < 512) field.Append((char)b);
            }
        }

        void ProcessUnit(int cp, byte[] raw)
        {
            AppendMarkerNorm(cp);
            bool spacePad = IsHostsWhitespace(cp);
            bool formatPad = IsPaddingFormat(cp);
            if (leadPadding && (spacePad || formatPad))
            {
                // Leading padding (UTF-8 spellings included)
                // never pushes the marker out of the stored
                // prefix, however much of it there is.
                if (spacePad) EndField();
                else
                {
                    allWhitespace = false;
                    if (!firstNonWsSeen)
                    {
                        firstNonWsSeen = true;
                        startsHash = false;
                    }
                    AppendField(raw);
                }
                return;
            }
            leadPadding = false;
            bool isWs = spacePad;
            if (!isWs
                && firstBeyond == '\0'
                && stored.Count + raw.Length > 65536)
                firstBeyond = cp <= 0xFFFF ? (char)cp : '\uFFFD';
            if (stored.Count + raw.Length <= 65536)
                foreach (byte b in raw) stored.Add(b);
            else storedDropped = true;
            if (cp == 0) hasNul = true;
            if (!isWs)
            {
                allWhitespace = false;
                if (!firstNonWsSeen)
                {
                    firstNonWsSeen = true;
                    startsHash = cp == '#';
                }
            }
            if (spacePad) EndField();
            else AppendField(raw);
        }

        void FlushPending()
        {
            foreach (byte b in pendingUtf8)
                ProcessUnit(b, new[] { b });
            pendingUtf8.Clear();
            pendingNeed = 0;
        }

        StreamLine Finish(long rawLength)
        {
            FlushPending();
            EndField();
            var line = new StreamLine
            {
                Offset = lineStart,
                RawLength = rawLength,
                Text = ByteEncoding.GetString(stored.ToArray()),
                Truncated = storedDropped,
                HasNul = hasNul,
                Blank = allWhitespace,
                StartsHash = startsHash,
                Shape = shapeValid && shapeNames > 0
                    && firstField is "127.0.0.1" or "::1",
                ShapeNames = shapeNames,
                ShapeDomain = shapeDomain,
                ShapeDomains = new List<string>(shapeDomains),
                FirstBeyondStoredNonWs = firstBeyond,
                MarkerNorm = markerNorm.ToString()
                    .TrimEnd(' '),
                MarkerNormTruncated = markerNormTruncated,
                FirstBeyondNormNonSpace = firstBeyondNorm,
            };
            stored.Clear();
            contentLength = 0;
            storedDropped = false;
            hasNul = false;
            allWhitespace = true;
            firstNonWsSeen = false;
            startsHash = false;
            leadPadding = true;
            firstBeyond = '\0';
            field.Clear();
            fieldLength = 0;
            fieldIndex = 0;
            shapeNames = 0;
            firstField = "";
            shapeDomain = "";
            shapeDomains.Clear();
            shapeValid = true;
            commentStarted = false;
            trailingDots = 0;
            markerNorm.Clear();
            markerLastSpace = true;
            markerNormTruncated = false;
            firstBeyondNorm = '\0';
            return line;
        }

        void AddByte(byte b)
        {
            contentLength++;
            if (pendingNeed > 0)
            {
                pendingUtf8.Add(b);
                if (pendingUtf8.Count < pendingNeed) return;
                string spelled = ByteEncoding.GetString(
                    pendingUtf8.ToArray());
                int cp = DecodeUtf8At(spelled, 0, out int len);
                byte[] raw = pendingUtf8.ToArray();
                pendingUtf8.Clear();
                pendingNeed = 0;
                if (cp >= 0 && len == raw.Length)
                    ProcessUnit(cp, raw);
                else
                    foreach (byte x in raw)
                        ProcessUnit(x, new[] { x });
                return;
            }
            if (b is >= 0xC2 and <= 0xF4)
            {
                pendingUtf8.Add(b);
                pendingNeed = b < 0xE0 ? 2 : b < 0xF0 ? 3 : 4;
                return;
            }
            ProcessUnit(b, new[] { b });
        }

        int read;
        while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
        {
            for (int i = 0; i < read; i++, pos++)
            {
                byte b = buffer[i];
                if (pendingCr)
                {
                    pendingCr = false;
                    if (b == (byte)'\n')
                    {
                        var done = Finish(pos + 1 - lineStart);
                        lineStart = pos + 1;
                        yield return done;
                        continue;
                    }
                    var crDone = Finish(pos - lineStart);
                    lineStart = pos;
                    yield return crDone;
                    // fall through: b starts the next line
                }
                if (b == (byte)'\r') { pendingCr = true; continue; }
                if (b == (byte)'\n')
                {
                    var done = Finish(pos + 1 - lineStart);
                    lineStart = pos + 1;
                    yield return done;
                    continue;
                }
                AddByte(b);
            }
        }
        if (pendingCr)
            yield return Finish(pos - lineStart);
        else if (contentLength > 0)
            yield return Finish(pos - lineStart);
    }

    private static bool TryBeginStreamLine(
        StreamLine line, out string token, out bool legacy)
    {
        token = "";
        legacy = false;
        if (!line.Truncated)
            return TryBeginMarker(line.Text, out token, out legacy);
        // Long line: judge the incrementally normalised
        // marker line, so giant internal padding between
        // marker words cannot hide the marker.
        string t = line.MarkerNorm;
        bool TailOk(string tail)
        {
            string trimmed = tail.TrimStart(' ', '\t');
            if (trimmed.StartsWith('#')) return true;
            if (trimmed.Length > 0) return false;
            // Only spaces in the stored prefix: what stands
            // past it decides — garbage refuses, a comment
            // or nothing accepts, exactly as in memory.
            // MarkerNorm holds the whole normalised line
            // unless it truncated; only then does what lies
            // beyond it decide.
            return !line.MarkerNormTruncated
                || line.FirstBeyondNormNonSpace
                    is '\0' or '#';
        }
        if (t.StartsWith(LegacyBeginMarker,
                StringComparison.OrdinalIgnoreCase)
            && TailOk(t[LegacyBeginMarker.Length..]))
        { legacy = true; return true; }
        if (!t.StartsWith(BeginPrefix,
                StringComparison.OrdinalIgnoreCase))
            return false;
        int suffixAt = t.IndexOf(BeginSuffix, BeginPrefix.Length,
            StringComparison.OrdinalIgnoreCase);
        if (suffixAt < 0) return false;
        string tok = t[BeginPrefix.Length..suffixAt];
        if (tok.Length == 0 || tok.Any(char.IsWhiteSpace)
            || !TailOk(t[(suffixAt + BeginSuffix.Length)..]))
            return false;
        token = tok;
        return true;
    }

    private static bool TryEndStreamLine(
        StreamLine line, out string token, out bool legacy)
    {
        token = "";
        legacy = false;
        if (!line.Truncated)
            return TryEndMarker(line.Text, out token, out legacy);
        string t = line.MarkerNorm;
        bool TailOk(string tail)
        {
            string trimmed = tail.TrimStart(' ', '\t');
            if (trimmed.StartsWith('#')) return true;
            if (trimmed.Length > 0) return false;
            // MarkerNorm holds the whole normalised line
            // unless it truncated; only then does what lies
            // beyond it decide.
            return !line.MarkerNormTruncated
                || line.FirstBeyondNormNonSpace
                    is '\0' or '#';
        }
        if (t.StartsWith(LegacyEndMarker,
                StringComparison.OrdinalIgnoreCase)
            && TailOk(t[LegacyEndMarker.Length..]))
        { legacy = true; return true; }
        if (!t.StartsWith(EndPrefix,
                StringComparison.OrdinalIgnoreCase))
            return false;
        string rest = t[EndPrefix.Length..];
        int hash = rest.IndexOf('#');
        string head = hash >= 0 ? rest[..hash] : rest;
        string[] fields = head.Split(new[] { ' ', '\t' },
            StringSplitOptions.RemoveEmptyEntries);
        // No comment in the stored prefix: spaces past it
        // then a comment (or nothing) is still the marker;
        // garbage past 70k spaces is not, as in memory.
        if (fields.Length != 1
            || (hash < 0
                && line.MarkerNormTruncated
                && line.FirstBeyondNormNonSpace
                    is not ('\0' or '#')))
            return false;
        token = fields[0];
        return true;
    }

    private enum StreamPresenceMode { Ours, Foreign, Any, Legacy }

    private static bool? SectionPresenceStream(
        Stream input, string token, StreamPresenceMode mode)
    {
        if (!IsValidToken(token)) return null;
        bool found = false;
        bool firstLine = true;
        foreach (var line in EnumerateStreamLines(input))
        {
            if (line.HasNul) return null;
            if (firstLine)
            {
                firstLine = false;
                // UTF-16 BOM: unsupported, unknown.
                if (line.Text.Length >= 2
                    && ((line.Text[0] == '\u00FF'
                            && line.Text[1] == '\u00FE')
                        || (line.Text[0] == '\u00FE'
                            && line.Text[1] == '\u00FF')))
                    return null;
            }
            if (TryBeginStreamLine(line, out string tok,
                    out bool legacy))
            {
                found |= mode switch
                {
                    StreamPresenceMode.Ours =>
                        !legacy && tok == token,
                    StreamPresenceMode.Foreign =>
                        !legacy && tok != token,
                    StreamPresenceMode.Legacy => legacy,
                    _ => true,
                };
            }
            else if (mode == StreamPresenceMode.Any
                && TryEndStreamLine(line, out _, out _))
                found = true;
        }
        return found;
    }

    /// <summary>Streaming section scan for hosts files past
    /// the 64 MiB read cap: same marker rules as the in-memory
    /// scan (case, BOM, trailing comment, CR endings, lines of
    /// any length), bounded memory. Null when the encoding is
    /// UTF-16/32 or the token is invalid.</summary>
    public static bool? SectionPresentStream(
        Stream input, string token) =>
        SectionPresenceStream(input, token,
            StreamPresenceMode.Ours);

    public static bool? ForeignSectionPresentStream(
        Stream input, string token) =>
        SectionPresenceStream(input, token,
            StreamPresenceMode.Foreign);

    public static bool? AnySectionPresentStream(Stream input) =>
        SectionPresenceStream(input, "tok12345",
            StreamPresenceMode.Any);

    public static bool? LegacySectionPresentStream(Stream input) =>
        SectionPresenceStream(input, "tok12345",
            StreamPresenceMode.Legacy);

    private sealed class StreamSection
    {
        public long BeginOffset;
        public long EndOffset;
        public string Token = "";
        public bool Legacy;
        public bool Unterminated;
        public bool OrphanEnd;
        public bool Exact;
        public bool AllExpected;
        public bool LegacyAllShape = true;
        public bool LegacyAllShapeAtExtent = true;
        public int ExtentInsideCount;
        public int ExtentShapeCount;
        public int InsideCount;
        public int Decision; // 0 keep, 1 whole, 2 line-level,
                             // 3 unterminated, 4 orphan
    }

    /// <summary>Streaming removal of our section(s) for
    /// oversized hosts, with the same semantics as the
    /// in-memory Remove: duplicate exact sections all go, a
    /// modified duplicate stays and is reported while the
    /// exact one is removed, legacy shape sections sweep,
    /// foreign sections stay, and every byte outside the
    /// dropped lines is preserved (CR/LF/CRLF, BOM, lines
    /// past 1 MiB). Bounded memory via a temp spool.</summary>
    public static (bool Ok, bool Changed, string? Error)
        RemoveSectionStream(Stream input, Stream output,
            string token,
            IEnumerable<string>? expectedDomains = null,
            long maxBytes = 512L * 1024 * 1024,
            bool sweepOrphans = true)
    {
        if (maxBytes < 0)
            return (false, false, "hosts_file_too_large");
        if (!IsValidToken(token))
            return (false, false, "hosts_token_invalid");
        var expected = expectedDomains is null ? null
            : Clean(expectedDomains);
        var expectedLines = expected is null ? null
            : ExpectedLines(expected);
        var expectedLineSet = expectedLines is null ? null
            : new HashSet<string>(expectedLines);
        var expectedBare = expected is null ? null
            : new HashSet<string>(expected.Select(Bare),
                StringComparer.OrdinalIgnoreCase);

        string spoolPath = Path.Combine(Path.GetTempPath(),
            ".djnproctor-hosts-" + Guid.NewGuid().ToString("N")
            + ".tmp");
        try
        {
            long total = 0;
            bool hasNul = false;
            byte first = 0, second = 0;
            // No sharing at all until the restrictive ACL
            // lands: a ReadWrite share would let another
            // process open the spool under the temp
            // directory's inherited ACL in the window before
            // RestrictTempAcl. The ACL is set on the empty
            // file, then bytes land; later passes reopen it
            // read-only under that ACL.
            using (var spool = new FileStream(spoolPath,
                       FileMode.CreateNew, FileAccess.Write,
                       FileShare.None))
            {
                AtomicFile.RestrictTempAcl(spoolPath);
                var chunk = new byte[81920];
                int read;
                while ((read = input.Read(
                           chunk, 0, chunk.Length)) > 0)
                {
                    if (total == 0 && read >= 1) first = chunk[0];
                    if (total <= 1 && total + read >= 2)
                        second = chunk[(int)(1 - total)];
                    total += read;
                    if (total > maxBytes)
                        return (false, false,
                            "hosts_file_too_large");
                    if (!hasNul
                        && Array.IndexOf(chunk, (byte)0, 0, read) >= 0)
                        hasNul = true;
                    spool.Write(chunk, 0, read);
                }
                spool.Flush(flushToDisk: true);
            }
            if (hasNul
                || (first == 0xFF && second == 0xFE)
                || (first == 0xFE && second == 0xFF))
                return (false, false,
                    "hosts_encoding_unsupported");

            // ---- pass 1: parse sections, summarise insides ----
            var sections = new List<StreamSection>();
            var byBegin = new Dictionary<long, StreamSection>();
            var dropOffsets = new HashSet<long>();
            StreamSection? open = null;
            var runDomains = new HashSet<string>();
            bool runBroken = false, runStopped = false;
            int insideCount = 0, shapeCount = 0;
            bool exactComplete = true;
            bool allExpectedComplete = true;
            // Snapshot at the last our-shape line: an
            // unterminated section's extent ends there, and
            // exactness/legacy shape are judged on the whole
            // extent (foreign lines between shape lines
            // included), never on shape lines alone.
            bool snapExact = true, snapAllExpected = true;
            bool snapLegacyAllShape = true;
            int snapInside = 0, snapShape = 0;
            long lastShapeOffset = 0;
            bool seenOursSection = false;
            // Domains of every shape line inside a prior
            // section of ours (the in-memory priorDomains):
            // expected domains do not narrow it, and a
            // mismatched prior section still counts.
            var seenOursDomains = new HashSet<string>(
                StringComparer.OrdinalIgnoreCase);
            var insideDomains = new HashSet<string>(
                StringComparer.OrdinalIgnoreCase);
            var snapInsideDomains = new HashSet<string>(
                StringComparer.OrdinalIgnoreCase);
            var outsideShapeRun = new List<(long Offset,
                string Domain)>();

            void NoteInside(StreamLine line, bool oursShape,
                bool isMarker)
            {
                string trimmed = line.Trimmed;
                if (expectedLines is not null)
                {
                    // A truncated line whose stored prefix
                    // trims to the expected line and whose
                    // tail past the stored prefix is only
                    // whitespace padding (70k spaces after
                    // an exact line) is exact, exactly as
                    // in memory; garbage or a comment past
                    // the prefix is not.
                    bool tailPaddingOnly = !line.Truncated
                        || line.FirstBeyondStoredNonWs == '\0';
                    if (insideCount >= expectedLines.Count
                        || !tailPaddingOnly
                        || trimmed != expectedLines[insideCount])
                        exactComplete = false;
                    if (tailPaddingOnly
                        && expectedLineSet!.Contains(trimmed))
                    { /* still all-expected */ }
                    else allExpectedComplete = false;
                    if (oursShape) shapeCount++;
                }
                insideCount++;
                if (!isMarker && line.Shape)
                    foreach (string d in line.ShapeDomains)
                        insideDomains.Add(Bare(d));
                if (!isMarker && !line.Blank && !line.StartsHash
                    && !line.Shape)
                    open!.LegacyAllShape = false;
                if (oursShape)
                {
                    snapExact = exactComplete;
                    snapAllExpected = allExpectedComplete;
                    snapLegacyAllShape = open!.LegacyAllShape;
                    snapInside = insideCount;
                    snapShape++;
                    snapInsideDomains = new HashSet<string>(
                        insideDomains,
                        StringComparer.OrdinalIgnoreCase);
                }
            }

            void CloseOpen(bool unterminated, long endOffset)
            {
                if (open is null) return;
                open.Unterminated = unterminated;
                open.EndOffset = unterminated
                    ? Math.Max(open.BeginOffset, lastShapeOffset)
                    : endOffset;
                open.LegacyAllShapeAtExtent = snapLegacyAllShape;
                open.ExtentInsideCount = snapInside;
                open.ExtentShapeCount = snapShape;
                open.InsideCount = insideCount;
                if (expectedLines is not null)
                {
                    open.Exact = unterminated
                        ? snapExact
                            && snapInside == expectedLines.Count
                        : exactComplete
                            && insideCount == expectedLines.Count;
                    open.AllExpected = unterminated
                        ? snapAllExpected
                        : allExpectedComplete;
                }
                sections.Add(open);
                byBegin[open.BeginOffset] = open;
                if (!open.Legacy && open.Token == token)
                {
                    seenOursSection = true;
                    // Unterminated: only the extent (to the
                    // last our-shape line) is inside, as in
                    // memory; terminated: the whole inside.
                    foreach (string d in unterminated
                                 ? snapInsideDomains
                                 : insideDomains)
                        seenOursDomains.Add(d);
                }
                open = null;
            }

            bool OursShapeOf(StreamLine line)
            {
                // Same run rules as Parse: expected domains
                // decide, else the contiguous run and its
                // domains after a break.
                bool ours = false;
                if (line.Shape)
                {
                    string bare = Bare(line.ShapeDomain);
                    if (line.ShapeNames == 1
                        && expectedBare is not null)
                    {
                        ours = expectedBare.Contains(bare);
                        if (ours) runDomains.Add(bare);
                    }
                    else if (line.ShapeNames == 1 && !runStopped)
                    {
                        if (!runBroken)
                        {
                            ours = true;
                            runDomains.Add(bare);
                        }
                        else if (runDomains.Count > 0
                            && runDomains.Contains(bare))
                            ours = true;
                        else runStopped = true;
                    }
                    else runBroken = true;
                }
                else
                {
                    bool commentOrBlank = line.Blank
                        || line.StartsHash;
                    if (!(commentOrBlank && runDomains.Count == 0))
                        runBroken = true;
                }
                return ours;
            }

            using (var scan = new FileStream(spoolPath,
                       FileMode.Open, FileAccess.Read,
                       FileShare.Read))
            foreach (var line in EnumerateStreamLines(scan))
            {
                if (TryBeginStreamLine(line, out string tok,
                        out bool legacy))
                {
                    CloseOpen(unterminated: true, line.Offset);
                    open = new StreamSection
                    {
                        BeginOffset = line.Offset,
                        Token = tok,
                        Legacy = legacy,
                    };
                    runDomains = new HashSet<string>();
                    runBroken = false;
                    runStopped = false;
                    insideCount = 0;
                    shapeCount = 0;
                    exactComplete = true;
                    allExpectedComplete = true;
                    snapExact = snapAllExpected = true;
                    snapLegacyAllShape = true;
                    snapInside = snapShape = 0;
                    insideDomains.Clear();
                    snapInsideDomains.Clear();
                    lastShapeOffset = line.Offset;
                    outsideShapeRun.Clear();
                    continue;
                }
                if (TryEndStreamLine(line, out string etok,
                        out bool elegacy))
                {
                    if (open is not null && etok == open.Token
                        && elegacy == open.Legacy)
                    {
                        CloseOpen(unterminated: false,
                            line.Offset);
                        outsideShapeRun.Clear();
                        continue;
                    }
                    if (open is not null)
                    {
                        NoteInside(line, oursShape: false,
                            isMarker: true);
                        runBroken = true;
                        continue;
                    }
                    var orphan = new StreamSection
                    {
                        BeginOffset = line.Offset,
                        EndOffset = line.Offset,
                        Token = etok,
                        Legacy = elegacy,
                        OrphanEnd = true,
                    };
                    sections.Add(orphan);
                    byBegin[orphan.BeginOffset] = orphan;
                    if (!elegacy && etok == token
                        && seenOursSection)
                        // Only the contiguous suffix of the
                        // shape run immediately before the
                        // orphan END is stranded: a shape
                        // line for another domain breaks the
                        // run and shields everything before
                        // it, exactly as in memory.
                        for (int k = outsideShapeRun.Count - 1;
                             k >= 0; k--)
                        {
                            var (off, dom) =
                                outsideShapeRun[k];
                            if (!seenOursDomains.Contains(dom)
                                && !(expectedBare is not null
                                    && expectedBare
                                        .Contains(dom)))
                                break;
                            dropOffsets.Add(off);
                        }
                    outsideShapeRun.Clear();
                    continue;
                }
                if (open is not null)
                {
                    bool ours = OursShapeOf(line);
                    if (ours) lastShapeOffset = line.Offset;
                    NoteInside(line, ours, isMarker: false);
                }
                else if (line.Shape && line.ShapeNames == 1)
                    outsideShapeRun.Add((line.Offset,
                        Bare(line.ShapeDomain)));
                else outsideShapeRun.Clear();
            }
            CloseOpen(unterminated: true, total);

            // ---- decisions, exactly as in-memory Remove ----
            bool nestedEvidence = sections.Count(sec =>
                !sec.Legacy && sec.Token == token) > 1;
            bool mismatch = false;
            foreach (var sec in sections)
            {
                bool ours = !sec.Legacy && sec.Token == token;
                if (sec.OrphanEnd)
                {
                    sec.Decision = ours
                        || (sweepOrphans && sec.Legacy) ? 4 : 0;
                    continue;
                }
                if (!ours)
                {
                    // Legacy sweep needs shape-exact content
                    // in the extent, unterminated included:
                    // a foreign line between shape lines
                    // refuses the sweep, exactly as in memory.
                    if (sweepOrphans && sec.Legacy
                        && (sec.Unterminated
                            // No our-shape line in the extent:
                            // the in-memory extent is the BEGIN
                            // line alone and it sweeps, garbage
                            // or comments after it staying.
                            ? sec.ExtentShapeCount == 0
                                || sec.LegacyAllShapeAtExtent
                            : sec.LegacyAllShape))
                        sec.Decision = sec.Unterminated ? 3 : 2;
                    continue;
                }
                if (expectedLines is not null)
                {
                    if (sec.Exact
                        || (nestedEvidence && sec.AllExpected))
                        sec.Decision = 1;
                    else
                    {
                        mismatch = true;
                        sec.Decision = 0;
                    }
                }
                else sec.Decision = sec.Unterminated ? 3 : 2;
            }

            // ---- pass 2: copy kept lines byte-exact ----
            bool changed = dropOffsets.Count > 0;
            StreamSection? current = null;
            runDomains = new HashSet<string>();
            runBroken = false;
            runStopped = false;
            using var copySource = new FileStream(spoolPath,
                FileMode.Open, FileAccess.Read,
                FileShare.Read);
            var copyBuffer = new byte[81920];
            void CopyLine(StreamLine line)
            {
                copySource.Position = line.Offset;
                long remaining = line.RawLength;
                while (remaining > 0)
                {
                    int take = (int)Math.Min(
                        copyBuffer.Length, remaining);
                    int got = copySource.Read(
                        copyBuffer, 0, take);
                    if (got <= 0) break;
                    output.Write(copyBuffer, 0, got);
                    remaining -= got;
                }
            }
            bool bomWritten = false;
            void DropLine(StreamLine line)
            {
                changed = true;
                // Leading UTF-8 BOM(s) survive even when the
                // first line itself is dropped,
                // exactly as the in-memory removal keeps them.
                if (line.Offset != 0 || bomWritten) return;
                bomWritten = true;
                // Every leading BOM survives, however many
                // (more than four used to truncate).
                copySource.Position = 0;
                long remaining = line.RawLength;
                var trio = new byte[3];
                while (remaining >= 3)
                {
                    int got = 0;
                    while (got < 3)
                    {
                        int n = copySource.Read(trio, got,
                            3 - got);
                        if (n <= 0) break;
                        got += n;
                    }
                    if (got < 3 || trio[0] != 0xEF
                        || trio[1] != 0xBB || trio[2] != 0xBF)
                        break;
                    output.Write(trio, 0, 3);
                    remaining -= 3;
                }
            }
            using (var scan = new FileStream(spoolPath,
                       FileMode.Open, FileAccess.Read,
                       FileShare.Read))
            foreach (var line in EnumerateStreamLines(scan))
            {
                if (TryBeginStreamLine(line, out _, out _))
                {
                    current = byBegin.GetValueOrDefault(
                        line.Offset);
                    runDomains = new HashSet<string>();
                    runBroken = false;
                    runStopped = false;
                    if (current is { Decision: not 0 })
                        DropLine(line);
                    else CopyLine(line);
                    continue;
                }
                if (TryEndStreamLine(line, out string etok2,
                        out bool elegacy2))
                {
                    if (current is not null
                        && etok2 == current.Token
                        && elegacy2 == current.Legacy)
                    {
                        if (current.Decision is 1 or 2)
                            DropLine(line);
                        else CopyLine(line);
                        current = null;
                        continue;
                    }
                    if (current is null)
                    {
                        var orphan = byBegin.GetValueOrDefault(
                            line.Offset);
                        if (orphan is { Decision: 4 })
                            DropLine(line);
                        else if (dropOffsets.Contains(line.Offset))
                            DropLine(line);
                        else CopyLine(line);
                        continue;
                    }
                    // A foreign END inside a section stays,
                    // except our own END (or a legacy END
                    // inside a legacy section) inside a
                    // line-level removal: in memory that
                    // line is dropped with the section, and
                    // keeping it would leave an orphan END.
                    runBroken = true;
                    bool ownEnd = (elegacy2 && current.Legacy)
                        || (!elegacy2 && etok2 == token);
                    if (current.Decision == 2 && ownEnd)
                        DropLine(line);
                    else CopyLine(line);
                    continue;
                }
                if (current is null)
                {
                    if (dropOffsets.Contains(line.Offset))
                        DropLine(line);
                    else CopyLine(line);
                    continue;
                }
                bool oursShape = OursShapeOf(line);
                bool drop = current.Decision switch
                {
                    1 => line.Offset <= current.EndOffset,
                    2 => line.Shape && line.ShapeNames == 1,
                    3 => oursShape,
                    _ => false,
                };
                if (drop) DropLine(line);
                else CopyLine(line);
            }
            output.Flush();
            // Mismatch with an exact removal beside it is
            // Ok+Changed (the removal lands, the modified
            // duplicate is reported); mismatch alone is a
            // refusal, exactly as in-memory Remove.
            return (!mismatch || changed, changed,
                mismatch
                    ? "hosts_section_content_mismatch" : null);
        }
        finally
        {
            try { if (File.Exists(spoolPath)) File.Delete(spoolPath); }
            catch { /* best effort */ }
        }
    }

    /// <summary>One-read, one-parse verdicts for the app layer.</summary>
    public static Verdict? InspectBytes(
        byte[] bytes, IEnumerable<string> domains, string token) =>
        IsUtf16Or32(bytes) ? null
        : Inspect(ByteText(bytes), domains, token);
}


/// <summary>Windows system processes that must never be closed by the
/// stronger lock, whatever the user put in a blocked list. Closing these
/// can destabilise or lock up the machine. They can still be overlaid.</summary>
public static class ProcessGuard
{
    private static readonly HashSet<string> SystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
        "services.exe", "lsass.exe", "svchost.exe", "dwm.exe", "conhost.exe",
        "dllhost.exe", "fontdrvhost.exe", "sihost.exe", "ctfmon.exe", "audiodg.exe",
        "spoolsv.exe", "explorer.exe", "taskmgr.exe", "regedit.exe", "mmc.exe",
        "consent.exe", "logonui.exe", "userinit.exe", "lockapp.exe",
        "runtimebroker.exe", "searchhost.exe", "startmenuexperiencehost.exe",
        "shellexperiencehost.exe", "searchindexer.exe", "smartscreen.exe",
        "msmpeng.exe", "securityhealthservice.exe", "wudfhost.exe", "dashost.exe",
        "backgroundtaskhost.exe", "applicationframehost.exe", "systemsettings.exe",
        "wmiprvse.exe", "trustedinstaller.exe", "tiworker.exe", "vssvc.exe",
        "browser_broker.exe", "chsime.exe", "textinputhost.exe", "djnproctor.exe",
        "lsm.exe", "sppsvc.exe", "lsaiso.exe", "winresume.exe", "winload.exe",
        "memcompression.exe", "idle", "systemsettingsbroker.exe",
        "taskhostw.exe", "nisrv.exe", "mpdefendercoreservice.exe",
        "securityhealthhost.exe", "sense.exe", "senseservice.exe",
        "fontdrvhost.exe", "dwm.exe", "csrss.exe", "smss.exe", "wininit.exe",
        "services.exe", "lsass.exe", "svchost.exe", "spoolss.exe",
        "wermgr.exe", "werfault.exe", "consent.exe", "credentialuibroker.exe",
        "lockapp.exe", "logonui.exe", "userinit.exe", "oobeldr.exe",
        "bootim.exe", "reagentc.exe", "vssvc.exe", "sppsvc.exe",
        // Accessibility tools are never closed: killing the user's
        // screen reader, magnifier, or on-screen keyboard to enforce
        // focus would punish exactly the users who need them. They can
        // still be overlaid like any system process.
        "narrator.exe", "magnify.exe", "osk.exe", "utilman.exe",
        "sethc.exe", "atbroker.exe", "nvda.exe", "jfw.exe", "jaws.exe",
        "zoomtext.exe", "fusion.exe", "dolphin.exe", "supernova.exe",
        "windoweyes.exe", "cobra.exe", "speechruntime.exe",
        "voiceaccess.exe", "livecaptions.exe",
    };

    private static string NormalizeImage(string? imageName)
    {
        string name = (imageName ?? "").Trim();
        int slash = Math.Max(name.LastIndexOf('\\'), name.LastIndexOf('/'));
        if (slash >= 0) name = name[(slash + 1)..];
        if (name.Length > 0
            && !name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            name += ".exe";
        return name;
    }

    public static bool IsSystemProcess(string? imageName)
    {
        if (string.IsNullOrWhiteSpace(imageName)) return true;
        string name = NormalizeImage(imageName);
        // The set mixes "system"/"idle" (no .exe in reality) with .exe
        // names; check both forms so "System", "system.exe", "explorer"
        // and "explorer.exe" are all protected.
        return SystemProcesses.Contains(name)
            || SystemProcesses.Contains(name[..^4]);
    }

    /// <summary>May the stronger lock close this process image?</summary>
    public static bool MayClose(string? imageName, string? ownImageName = null) =>
        !IsSystemProcess(imageName)
        && !string.Equals(NormalizeImage(imageName), NormalizeImage(ownImageName),
            StringComparison.OrdinalIgnoreCase);

    /// <summary>One process in a snapshot, for descendant selection.</summary>
    public sealed record ProcessInfo(
        int Pid, int ParentPid, string ImageName, long StartTicksUtc);

    /// <summary>Descendants of <paramref name="rootPid"/> that may be
    /// closed with it, deepest first, bounded and conservative
    /// The snapshot root must be the very instance
    /// detected in the foreground (image + start ticks, so a
    /// reused root PID adopts nobody), every link in the chain
    /// carries a verified start time no earlier than its parent
    /// (an unknown-start child blocks its own grandchildren),
    /// duplicate PIDs are ambiguous and excluded, its image may
    /// be closed, and it is not this app. At most 64 processes,
    /// depth at most 8. The root itself is not included; the
    /// caller closes it last and re-verifies each close.</summary>
    public static List<ProcessInfo> SelectKillableDescendants(
        int rootPid, IReadOnlyList<ProcessInfo> snapshot, string? ownImageName,
        int ownPid) =>
        SelectKillableDescendants(rootPid, null, 0, snapshot,
            ownImageName, ownPid);

    public static List<ProcessInfo> SelectKillableDescendants(
        int rootPid, string? expectedRootImage,
        long expectedRootStartTicks,
        IReadOnlyList<ProcessInfo> snapshot, string? ownImageName,
        int ownPid)
    {
        var byParent = new Dictionary<int, List<ProcessInfo>>();
        var byPid = new Dictionary<int, ProcessInfo>();
        var duplicatePids = new HashSet<int>();
        foreach (var proc in snapshot)
        {
            if (!byPid.TryAdd(proc.Pid, proc))
                duplicatePids.Add(proc.Pid);
            if (!byParent.TryGetValue(proc.ParentPid, out var list))
                byParent[proc.ParentPid] = list = new List<ProcessInfo>();
            list.Add(proc);
        }
        var result = new List<ProcessInfo>();
        if (duplicatePids.Contains(rootPid)
            || !byPid.TryGetValue(rootPid, out var root)
            || root.StartTicksUtc <= 0)
            return result;
        if (expectedRootImage is not null
            && !string.Equals(NormalizeImage(root.ImageName),
                NormalizeImage(expectedRootImage),
                StringComparison.OrdinalIgnoreCase))
            return result;
        if (expectedRootStartTicks > 0
            && root.StartTicksUtc != expectedRootStartTicks)
            return result;
        var queue = new Queue<(ProcessInfo Proc, int Depth)>();
        queue.Enqueue((root, 0));
        var seen = new HashSet<int> { rootPid };
        while (queue.Count > 0 && result.Count < 64)
        {
            var (parent, depth) = queue.Dequeue();
            if (depth >= 8 || !byParent.TryGetValue(parent.Pid, out var children))
                continue;
            foreach (var child in children)
            {
                if (!seen.Add(child.Pid)) continue;
                if (child.Pid == ownPid) continue;
                if (duplicatePids.Contains(child.Pid)) continue;
                // Verified chain only: unknown start times
                // neither close nor pass the chain downward.
                if (child.StartTicksUtc <= 0
                    || parent.StartTicksUtc <= 0
                    || child.StartTicksUtc < parent.StartTicksUtc)
                    continue;
                if (!MayClose(child.ImageName, ownImageName)) continue;
                result.Add(child);
                queue.Enqueue((child, depth + 1));
                if (result.Count >= 64) break;
            }
        }
        result.Reverse();
        return result;
    }
}

/// <summary>Update-download gate: sanitised asset names, a size cap, and a
/// hash taken only from the release's SHA256SUMS file.</summary>
public static class UpdateGate
{
    public const long MaxDownloadBytes = 512L * 1024 * 1024;
    public const long MaxSumsBytes = 1024 * 1024;
    public const long MaxJsonBytes = 1024 * 1024;
    /// <summary>The one pinned update repository.</summary>
    public const string DefaultRepo = "Ziad-Dev187/djn-proctor";

    /// <summary>Hosts an update request or redirect may ever touch.</summary>
    public static bool IsAllowedUpdateHost(string? host) =>
        host is not null && host.ToLowerInvariant() is
            "api.github.com" or "github.com"
            or "objects.githubusercontent.com"
            or "release-assets.githubusercontent.com"
            or "media.githubusercontent.com";

    /// <summary>A URL an update request or redirect may ever touch:
    /// HTTPS, an allow-listed host, no userinfo (credentials in the URL
    /// would disguise the real host), no fragment (an empty one
    /// included), and the default HTTPS port only. The written
    /// form is judged: a query is allowed, dot segments and
    /// encoded separators in the path refuse, a space or %2f
    /// in the path refuses, and an upper-case host is accepted
    /// only as its lower-case canonical form.</summary>
    public static bool IsAllowedUpdateUri(Uri? uri) =>
        uri is not null && CanonicalUpdateUrl(uri.OriginalString)
            is not null;

    public static bool IsAllowedUpdateUrl(string? url) =>
        CanonicalUpdateUrl(url) is not null;

    /// <summary>The canonical update URL, or null to refuse:
    /// lower-case scheme and host, the default port dropped,
    /// path and query exactly as written.</summary>
    public static string? CanonicalUpdateUrl(string? url)
    {
        if (url is null || url.Length is 0 or > 4096) return null;
        foreach (char c in url)
            if (c <= ' ' || c >= '\u007F' || c is '\\' or '#')
                return null;
        int schemeEnd = url.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0
            || !url[..schemeEnd].Equals("https",
                StringComparison.OrdinalIgnoreCase))
            return null;
        string rest = url[(schemeEnd + 3)..];
        int slash = rest.IndexOf('/');
        // A path is required (SPEC: an update URL needs a
        // path), and it may not carry dot segments or encoded
        // separators that re-root the request.
        if (slash < 0) return null;
        string authority = rest[..slash];
        string pathAndQuery = rest[slash..];
        int q = pathAndQuery.IndexOf('?');
        string path = q >= 0 ? pathAndQuery[..q] : pathAndQuery;
        string lowPath = path.ToLowerInvariant();
        if (path.StartsWith("//", StringComparison.Ordinal)
            || lowPath.Contains("%2e") || lowPath.Contains("%2f")
            || lowPath.Contains("%5c"))
            return null;
        foreach (string segment in path.Split('/'))
            if (segment is "." or "..") return null;
        if (authority.Length == 0 || authority.Contains('@')
            || authority.Contains('%'))
            return null;
        string host = authority;
        int colon = authority.LastIndexOf(':');
        if (colon >= 0)
        {
            if (authority[colon..] != ":443") return null;
            host = authority[..colon];
        }
        string canonicalHost = host.ToLowerInvariant();
        if (!IsAllowedUpdateHost(canonicalHost)) return null;
        return "https://" + canonicalHost + pathAndQuery;
    }

    /// <summary>The only redirect statuses an update hop
    /// may follow: 301/302/303/307/308. Every other 3xx
    /// (300 multiple choices, 304 not modified, 305 use
    /// proxy, 306 unused, and kin) refuses, never hops.</summary>
    public static bool IsFollowableRedirect(int status) =>
        status is 301 or 302 or 303 or 307 or 308;

    /// <summary>Resolves a redirect Location in its written
    /// form, without Uri normalisation: dot segments, encoded
    /// dot segments and a written :0443 port survive to
    /// CanonicalUpdateUrl, which refuses them.</summary>
    public static string? ResolveRedirectWritten(
        string current, string? location)
    {
        // An empty/whitespace Location is not a hop to the
        // same URL: it refuses, never loops on current.
        if (string.IsNullOrWhiteSpace(location)) return null;
        // A fragment, empty included, and a scheme-like
        // prefix without "//" refuse as written, as on
        // Android: neither is normalised into a hop that
        // was not sent.
        if (location.Contains('#')) return null;
        int writtenColon = location.IndexOf(':');
        if (writtenColon > 0
            && char.IsAsciiLetter(location[0])
            && location[..writtenColon].All(c =>
                char.IsAsciiLetterOrDigit(c)
                || c is '+' or '-' or '.')
            && !location[writtenColon..].StartsWith(
                "://", StringComparison.Ordinal))
            return null;
        int schemeEnd = current.IndexOf("://",
            StringComparison.Ordinal);
        if (schemeEnd < 0) return location;
        string scheme = current[..schemeEnd];
        string rest = current[(schemeEnd + 3)..];
        int slash = rest.IndexOf('/');
        string authority = slash >= 0 ? rest[..slash] : rest;
        string pathAndQuery = slash >= 0 ? rest[slash..] : "/";
        int q = pathAndQuery.IndexOf('?');
        string path = q >= 0
            ? pathAndQuery[..q] : pathAndQuery;
        if (location.StartsWith("//",
                StringComparison.Ordinal))
            return scheme + ":" + location;
        // Absolute URI (any scheme) judged as written.
        int colon = location.IndexOf(':');
        if (colon > 0 && location[..colon].All(c =>
                char.IsAsciiLetterOrDigit(c)
                || c is '+' or '-' or '.')
            && char.IsAsciiLetter(location[0]))
            return location;
        if (location.StartsWith('/'))
            return scheme + "://" + authority + location;
        if (location.StartsWith('?'))
            return scheme + "://" + authority + path
                + location;
        int lastSlash = path.LastIndexOf('/');
        string directory = lastSlash >= 0
            ? path[..(lastSlash + 1)] : "/";
        return scheme + "://" + authority + directory
            + location;
    }

    /// <summary>Compares dotted numeric versions. The shape is
    /// strict and unified: exactly x.y.z, no leading v, no
    /// prerelease or build suffix, no leading zeros, no spaces
    /// or bidi/control characters — a tag is displayed to the
    /// user before install.</summary>
    public static int CompareVersions(string a, string b)
    {
        var pa = VersionParts(a);
        var pb = VersionParts(b);
        for (int i = 0; i < 3; i++)
            if (pa[i] != pb[i]) return pa[i] < pb[i] ? -1 : 1;
        return 0;
    }

    private static long[] VersionParts(string v)
    {
        if (string.IsNullOrEmpty(v) || v.Length > 32 || v != v.Trim())
            throw new ArgumentException("version");
        var parts = v.Split('.');
        if (parts.Length != 3) throw new ArgumentException("version");
        var numbers = new long[3];
        for (int i = 0; i < 3; i++)
            if (parts[i].Length == 0 || parts[i].Length > 9
                || (parts[i].Length > 1 && parts[i][0] == '0')
                || !parts[i].All(char.IsAsciiDigit)
                || !long.TryParse(parts[i],
                    System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture,
                    out numbers[i]))
                throw new ArgumentException("version");
        return numbers;
    }

    /// <summary>A release tag is valid only as x.y.z; anything
    /// else is never displayed raw.</summary>
    public static bool IsValidVersionTag(string? tag)
    {
        if (string.IsNullOrEmpty(tag)) return false;
        try { VersionParts(tag); return true; }
        catch (ArgumentException) { return false; }
    }

    /// <summary>The tag as it may be shown: itself when valid, a
    /// fixed placeholder otherwise — bidi/control characters, long
    /// free-form text, and disguised labels never reach a message.</summary>
    public static string SanitizeTagForDisplay(string? tag) =>
        IsValidVersionTag(tag) ? tag! : "(invalid tag)";

    /// <summary>Publisher subject as it may be shown: bidi/control
    /// stripped, whitespace collapsed, length capped.</summary>
    public static string SanitizePublisherSubject(string? subject)
    {
        string clean = Validation.TrimUnified(
            Validation.StripBidi(subject ?? ""));
        // Every Unicode space separates, not only ' ': an
        // NBSP-padded subject collapses like a spaced one.
        clean = string.Join(" ", clean.Split(
            clean.Where(char.IsWhiteSpace).Distinct().ToArray(),
            StringSplitOptions.RemoveEmptyEntries));
        // The cap never splits a surrogate pair.
        return TextUtil.TruncateSafe(clean, 200);
    }

    public static bool IsNewer(string candidateTag, string currentVersion)
    {
        try { return CompareVersions(candidateTag, currentVersion) > 0; }
        catch (ArgumentException) { return false; }
    }

    /// <summary>Returns a safe local file name for a release asset, or null.
    /// Path separators, traversal, and anything outside [A-Za-z0-9._-] refuse.</summary>
    public static bool IsReservedDeviceName(string? name)
    {
        if (string.IsNullOrEmpty(name)) return false;
        string first = name.Split('.')[0]
            .TrimEnd(' ', '.');
        var folded = new StringBuilder(first.Length);
        foreach (char c in first)
            folded.Append(c switch
            {
                '\u00B9' => '1',
                '\u00B2' => '2',
                '\u00B3' => '3',
                _ => char.ToUpperInvariant(c),
            });
        string stem = folded.ToString();
        return stem is "CON" or "PRN" or "AUX" or "NUL"
            or "CONIN$" or "CONOUT$"
            || (stem.Length == 4
                && (stem.StartsWith("COM",
                        StringComparison.Ordinal)
                    || stem.StartsWith("LPT",
                        StringComparison.Ordinal))
                && stem[3] is >= '0' and <= '9');
    }

    public static string? SanitizeAssetName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        name = name.Trim();
        if (name.Length is < 5 or > 128) return null;
        if (name.Contains('/') || name.Contains('\\') || name.Contains("..")
            || name.StartsWith('.')) return null;
        if (!name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-')) return null;
        if (!name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return null;
        // Installer-detection keywords: a file named like an installer
        // can trigger a Windows elevation prompt on launch. The update
        // is the app itself, never an installer.
        string lower = name.ToLowerInvariant();
        if (lower.Contains("setup") || lower.Contains("install")
            || lower.Contains("update") || lower.Contains("patch")
            || lower.Contains("upgrade")) return null;
        // Windows reserved device names are never a real file.
        if (IsReservedDeviceName(name)) return null;
        return name;
    }

    /// <summary>A renamed target executable name the update
    /// journal may carry: spaces, Arabic, parentheses and
    /// hyphens are fine; paths, controls, bidi/format marks,
    /// Windows-reserved names, trailing dot/space, and a
    /// missing .exe are not. Asset names stay stricter.</summary>
    public static bool IsSafeTargetExeName(string? name)
    {
        if (name is null || name.Length is < 5 or > 200
            || name != name.Trim()
            || name.StartsWith('.')
            || name.EndsWith('.') || name.EndsWith(' ')
            || !name.EndsWith(".exe",
                StringComparison.OrdinalIgnoreCase))
            return false;
        if (Validation.HasBidiOrControl(name)
            || name.Any(c => c is '<' or '>' or ':' or '"'
                or '/' or '\\' or '|' or '?' or '*'))
            return false;
        string stem = name[..^4];
        if (stem.Length == 0 || stem != stem.Trim()
            || !Validation.HasLetterOrDigit(stem))
            return false;
        if (IsReservedDeviceName(name)) return false;
        return true;
    }

    /// <summary>Release draft/prerelease flags: absent means
    /// false, a present non-boolean (null included) refuses.</summary>
    public static bool TryReleaseFlags(
        System.Text.Json.JsonElement root,
        out bool draft, out bool prerelease)
    {
        draft = false; prerelease = false;
        bool Read(string name, out bool value)
        {
            value = false;
            if (!root.TryGetProperty(name, out var el)) return true;
            if (el.ValueKind == System.Text.Json.JsonValueKind.True)
            { value = true; return true; }
            return el.ValueKind
                == System.Text.Json.JsonValueKind.False;
        }
        return root.ValueKind
                == System.Text.Json.JsonValueKind.Object
            && Read("draft", out draft)
            && Read("prerelease", out prerelease);
    }

    /// <summary>Exact sums asset name only, case-sensitive:
    /// "sha256sums" alone is not the sums asset.</summary>
    public static bool IsSumsAsset(string? name) =>
        name is "SHA256SUMS" or "SHA256SUMS.txt";

    /// <summary>Extracts the expected hash for exactly this asset
    /// from SHA256SUMS content. Strict unified form only: every
    /// line is "&lt;64 lowercase hex&gt;  &lt;name&gt;" (two spaces) or
    /// "&lt;hash&gt; *&lt;name&gt;", LF or CRLF endings, at most one
    /// leading BOM, no blank or malformed lines, no duplicate
    /// names (case-insensitively: one Windows file, one entry),
    /// no short names. Anything else refuses the whole file.
    /// Release-body text is never consulted.</summary>
    public static string? ParseSha256Sums(string sumsText, string assetName)
    {
        if (string.IsNullOrEmpty(sumsText)
            || sumsText.Length > 1024 * 1024) return null;
        if (sumsText[0] == '\uFEFF') sumsText = sumsText[1..];
        if (sumsText.Length == 0 || sumsText[0] == '\uFEFF')
            return null;
        // Unified endings: LF or CRLF only. An LFCR ending
        // (or any bare CR) refuses the whole file, exactly
        // as on Android — never two spellings of one ending.
        if (sumsText.Contains("\n\r")) return null;
        string text = sumsText.Replace("\r\n", "\n");
        if (text.Contains('\r')) return null;
        if (text.EndsWith('\n')) text = text[..^1];
        if (text.Length == 0) return null;
        string? found = null;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var lines = text.Split('\n');
        if (lines.Length > 4096) return null;
        foreach (var line in lines)
        {
            if (line.Length < 67) return null;
            string hash = line[..64];
            if (!hash.All(c => c is >= '0' and <= '9'
                    or >= 'a' and <= 'f')) return null;
            string name;
            if (line[64] == ' ' && line[65] == ' ') name = line[66..];
            else if (line[64] == ' ' && line[65] == '*') name = line[66..];
            else return null;
            if (name.Length is < 5 or > 128
                || !name.All(c => char.IsAsciiLetterOrDigit(c)
                    || c is '.' or '_' or '-')
                || !char.IsAsciiLetterOrDigit(name[0])
                || name.EndsWith('.') || name.Contains(".."))
                return null;
            if (!seen.Add(name)) return null;
            if (name == assetName) found = hash;
        }
        return found;
    }

    /// <summary>Copies a download stream to disk under a hard size cap,
    /// returning the SHA-256 of what was written. Throws if the cap is
    /// exceeded; the partial file is the caller's to delete.</summary>
    public static async Task<string> CopyWithLimitAndHashAsync(
        Stream source, Stream destination, long maxBytes, CancellationToken ct = default)
    {
        // A negative cap is no cap at all: refuse before
        // reading, never succeed empty under it.
        if (maxBytes < 0)
            throw new ArgumentOutOfRangeException(
                nameof(maxBytes));
        using var sha = SHA256.Create();
        var buffer = new byte[81920];
        long total = 0;
        int read;
        while ((read = await source.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            total += read;
            if (total > maxBytes)
                throw new InvalidDataException("Download exceeds the size limit.");
            sha.TransformBlock(buffer, 0, read, null, 0);
            await destination.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
        }
        sha.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        return Convert.ToHexString(sha.Hash!).ToLowerInvariant();
    }

    /// <summary>A prerelease tag (alpha/beta/rc suffix) is never
    /// offered as an update; the release flags are checked by the
    /// caller as well.</summary>
    public static bool IsPrereleaseTag(string? tag) =>
        tag is not null && tag.Contains('-');

    /// <summary>The downloaded file's own version (FileVersionInfo)
    /// must match the release tag's numeric core, so a mislabelled
    /// or swapped asset is refused even with a matching hash file.</summary>
    public static bool VersionMatchesTag(string? fileVersion, string? tag)
    {
        if (string.IsNullOrWhiteSpace(fileVersion)
            || !IsValidVersionTag(tag)) return false;
        string fv = fileVersion.Trim();
        // Windows file versions carry a fourth part; only a zero
        // fourth part matches an x.y.z tag.
        if (fv.EndsWith(".0", StringComparison.Ordinal)
            && fv.Count(c => c == '.') == 3)
            fv = fv[..^2];
        try { return CompareVersions(fv, tag!) == 0; }
        catch (ArgumentException) { return false; }
    }

    /// <summary>The only old-executable path an update handoff may
    /// delete: exactly &lt;current exe&gt;.old-&lt;32 hex&gt; beside the
    /// current executable. Anything else is refused.</summary>
    public static bool IsOldExeBeside(string? currentExe, string? candidate)
    {
        if (string.IsNullOrEmpty(currentExe)
            || string.IsNullOrEmpty(candidate)) return false;
        string current = Path.GetFullPath(currentExe);
        string full = Path.GetFullPath(candidate);
        if (!string.Equals(Path.GetDirectoryName(full),
                Path.GetDirectoryName(current),
                StringComparison.OrdinalIgnoreCase)) return false;
        string prefix = Path.GetFileName(current) + ".old-";
        string name = Path.GetFileName(full);
        return name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            && name.Length == prefix.Length + 32
            && name[prefix.Length..].All(char.IsAsciiHexDigit);
    }

    /// <summary>The only update folder a handoff may delete: exactly
    /// &lt;updates root&gt;/&lt;32 hex&gt;, one level deep.</summary>
    public static bool IsUpdateDirUnder(string? updatesRoot, string? candidate)
    {
        if (string.IsNullOrEmpty(updatesRoot)
            || string.IsNullOrEmpty(candidate)) return false;
        string rootFull = Path.GetFullPath(updatesRoot);
        string full = Path.GetFullPath(candidate);
        if (!string.Equals(Path.GetDirectoryName(full), rootFull,
                StringComparison.OrdinalIgnoreCase)) return false;
        string name = Path.GetFileName(full);
        return name.Length == 32 && name.All(char.IsAsciiHexDigit);
    }

    /// <summary>Strict release-asset counting: every .exe asset
    /// counts, valid or not, so an extra invalid executable
    /// cannot hide beside the one valid pair; for sums, only
    /// the exact SHA256SUMS or SHA256SUMS.txt name counts and
    /// every other asset is ignored. The release is
    /// installable only with exactly one of each, and that
    /// one valid.</summary>
    public sealed record AssetSelection(
        bool Ok, string? AssetName, string? AssetUrl, string? SumsUrl,
        int ExeAssets, int SumsAssets);

    /// <summary>Asset selection bound to the repository path
    /// and the release tag, not the host alone: each download
    /// URL must be exactly
    /// https://github.com/{repo}/releases/download/{tag}/{name}.
    /// Redirects from there stay host-allowlisted.</summary>
    public static AssetSelection SelectReleaseAssets(
        IEnumerable<(string Name, string Url)> assets,
        string repo, string tag)
    {
        bool repoOk = repo is not null
            && repo.Count(c => c == '/') == 1
            && repo.Split('/').All(part => part.Length is >= 1 and <= 100
                && part.All(c => char.IsAsciiLetterOrDigit(c)
                    || c is '.' or '_' or '-')
                && part is not ("." or ".."));
        bool tagOk = IsValidVersionTag(tag);
        string BoundUrl(string name) =>
            $"https://github.com/{repo}/releases/download/{tag}/{name}";
        int exe = 0, sums = 0;
        string? assetName = null, assetUrl = null, sumsUrl = null;
        foreach (var (name, url) in assets)
        {
            if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                exe++;
                if (repoOk && tagOk
                    && SanitizeAssetName(name) is { } clean
                    && clean == name
                    && url == BoundUrl(name))
                { assetName = clean; assetUrl = url; }
            }
            // Exact sums name only; every extra asset,
            // sums-like spellings included, is ignored. A
            // lowercase "sha256sums" alone therefore selects
            // nothing.
            if (IsSumsAsset(name))
            {
                sums++;
                if (repoOk && tagOk && url == BoundUrl(name))
                    sumsUrl = url;
            }
        }
        bool ok = exe == 1 && sums == 1
            && assetName is not null && assetUrl is not null
            && sumsUrl is not null;
        return new AssetSelection(ok,
            ok ? assetName : null, ok ? assetUrl : null,
            ok ? sumsUrl : null, exe, sums);
    }

    /// <summary>The only staged-update leftover a sweep may delete:
    /// exactly .&lt;current exe&gt;.new-&lt;32 hex&gt;.exe beside the
    /// current executable.</summary>
    public static bool IsStagedNewExeBeside(string? currentExe,
        string? candidate)
    {
        if (string.IsNullOrEmpty(currentExe)
            || string.IsNullOrEmpty(candidate)) return false;
        string current = Path.GetFullPath(currentExe);
        string full = Path.GetFullPath(candidate);
        if (!string.Equals(Path.GetDirectoryName(full),
                Path.GetDirectoryName(current),
                StringComparison.OrdinalIgnoreCase)) return false;
        string prefix = "." + Path.GetFileName(current) + ".new-";
        string name = Path.GetFileName(full);
        return name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            && name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            && name.Length == prefix.Length + 32 + 4
            && name[prefix.Length..^4].All(char.IsAsciiHexDigit);
    }

    /// <summary>Update swap journal, written beside the target
    /// before the first move: a crash between the two moves is
    /// recovered from this record at next start, never guessed.</summary>
    public sealed record UpdateJournal(
        string TargetName, string OldName, string TempName,
        string Sha256, string Phase)
    {
        /// <summary>SHA-256 of the old executable, so a
        /// RestoreOld recovery verifies the file it puts back
        /// is exactly the one that was replaced. Empty in
        /// journals written before this field existed.</summary>
        public string OldSha256 { get; init; } = "";
    }

    public enum UpdateRecovery
    {
        None, RestoreTemp, RestoreOld, KeepNew, KeepCurrent,
    }

    /// <summary>Recovery decision from the journal and what is on
    /// disk. Target present and phase swapped: the new file
    /// landed, keep it. Target present and phase prepared: the
    /// swap never started, keep the current file. Target missing:
    /// restore the staged new file only when its hash matches the
    /// journal, otherwise restore the old file.</summary>
    public const int MaxJournalBytes = 16 * 1024;

    /// <summary>Parses the update journal strictly: capped size,
    /// one JSON object, no duplicate keys, only the known
    /// fields, hex hashes. Anything else is no journal.</summary>
    public static UpdateJournal? ParseUpdateJournal(byte[] bytes)
    {
        if (bytes is null || bytes.Length == 0
            || bytes.Length > MaxJournalBytes) return null;
        try
        {
            using var parsed = System.Text.Json.JsonDocument.Parse(bytes);
            var root = parsed.RootElement;
            if (root.ValueKind != System.Text.Json.JsonValueKind.Object
                || AiGuard.HasDuplicateKeys(root)) return null;
            var known = new HashSet<string>
            {
                "targetName", "oldName", "tempName", "sha256",
                "phase", "oldSha256",
            };
            foreach (var prop in root.EnumerateObject())
                if (!known.Contains(prop.Name)
                    || prop.Value.ValueKind
                        != System.Text.Json.JsonValueKind.String)
                    return null;
            string Field(string name) =>
                root.TryGetProperty(name, out var v)
                    ? v.GetString() ?? "" : "";
            var journal = new UpdateJournal(
                Field("targetName"), Field("oldName"),
                Field("tempName"), Field("sha256"), Field("phase"))
            { OldSha256 = Field("oldSha256") };
            static bool Hex64(string v) => v.Length == 64
                && v.All(char.IsAsciiHexDigit);
            // Names are exact shapes beside the target, never
            // paths: a journal naming ../anything is no journal.
            static bool Hex32(string v) => v.Length == 32
                && v.All(char.IsAsciiHexDigit);
            string oldPrefix = journal.TargetName + ".old-";
            string tempPrefix = "." + journal.TargetName + ".new-";
            if (!IsSafeTargetExeName(journal.TargetName)
                || !journal.OldName.StartsWith(oldPrefix,
                    StringComparison.OrdinalIgnoreCase)
                || !Hex32(journal.OldName[oldPrefix.Length..])
                || !journal.TempName.StartsWith(tempPrefix,
                    StringComparison.OrdinalIgnoreCase)
                || !journal.TempName.EndsWith(".exe",
                    StringComparison.OrdinalIgnoreCase)
                || journal.TempName.Length
                    != tempPrefix.Length + 32 + 4
                || !Hex32(journal.TempName[tempPrefix.Length..^4])
                || !Hex64(journal.Sha256)
                || journal.Phase is not ("prepared" or "swapped")
                || (journal.OldSha256.Length > 0
                    && !Hex64(journal.OldSha256)))
                return null;
            return journal;
        }
        catch { return null; }
    }

    /// <summary>Documented ready-file content: the new copy
    /// proves it is the verified file by naming its own
    /// SHA-256 and the one-time suffix, never a bare word any
    /// process could plant.</summary>
    public static string ReadyContent(string sha256, string suffix) =>
        "ready:" + sha256.ToLowerInvariant() + ":" + suffix;

    public const int MaxReadyBytes = 512;

    public static bool IsValidReadyContent(
        string? content, string sha256, string suffix) =>
        content is not null
        // Bounded before Trim: a planted huge ready file is
        // refused by length, never scanned whole.
        && content.Length <= MaxReadyBytes
        && string.Equals(content.Trim(),
            ReadyContent(sha256, suffix),
            StringComparison.Ordinal);

    public static UpdateRecovery DecideUpdateRecovery(
        UpdateJournal journal, bool targetExists,
        bool tempExists, bool tempHashMatches, bool oldExists) =>
        DecideUpdateRecovery(journal, targetExists, tempExists,
            tempHashMatches, oldExists, oldHashMatches: false);

    public static UpdateRecovery DecideUpdateRecovery(
        UpdateJournal journal, bool targetExists,
        bool tempExists, bool tempHashMatches, bool oldExists,
        bool oldHashMatches) =>
        DecideUpdateRecovery(journal, targetExists, tempExists,
            tempHashMatches, oldExists, oldHashMatches,
            targetHashMatches: false);

    /// <summary>Recovery with the target fingerprint judged
    /// against the phase's expected file (compatibility
    /// form; the two-match form below is the real rule).</summary>
    public static UpdateRecovery DecideUpdateRecovery(
        UpdateJournal journal, bool targetExists,
        bool tempExists, bool tempHashMatches, bool oldExists,
        bool oldHashMatches, bool targetHashMatches) =>
        DecideUpdateRecovery(journal, targetExists, tempExists,
            tempHashMatches, oldExists, oldHashMatches,
            targetMatchesNew: journal.Phase == "swapped"
                && targetHashMatches,
            targetMatchesOld: journal.Phase != "swapped"
                && targetHashMatches);

    /// <summary>Recovery decided by what the target actually
    /// is, whichever phase the journal reached: a crash
    /// between the atomic replace and writing "swapped"
    /// leaves phase=prepared with the new file in place, and
    /// that is KeepNew, never a stuck journal. KeepCurrent
    /// likewise when the target is exactly the old file.
    /// Both matching (identical files) breaks the tie by
    /// phase; neither matching leaves the journal standing.</summary>
    public static UpdateRecovery DecideUpdateRecovery(
        UpdateJournal journal, bool targetExists,
        bool tempExists, bool tempHashMatches, bool oldExists,
        bool oldHashMatches, bool targetMatchesNew,
        bool targetMatchesOld)
    {
        // Legacy journals carry no old fingerprint. A
        // standing non-new target in prepared phase is the
        // current file (the swap never landed); a missing
        // target restores only the hash-verified temp,
        // never the unverified old file.
        bool legacy = journal.OldSha256.Length == 0;
        if (targetExists)
        {
            if (targetMatchesNew && targetMatchesOld)
                return journal.Phase == "swapped"
                    ? UpdateRecovery.KeepNew
                    : UpdateRecovery.KeepCurrent;
            if (targetMatchesNew) return UpdateRecovery.KeepNew;
            if (targetMatchesOld
                || (legacy && journal.Phase == "prepared"))
                return UpdateRecovery.KeepCurrent;
            // Legacy swapped with a non-new target
            // -- the journal claims the swap landed and
            // it did not; that is no decision, never a
            // silent KeepCurrent that cleans the rollback.
            return UpdateRecovery.None;
        }
        if (tempExists && tempHashMatches)
            return UpdateRecovery.RestoreTemp;
        // Legacy RestoreOld is refused: with no old
        // fingerprint the exact-shape old file is
        // unverified, and restoring + launching it would
        // run whatever was planted at that name. The
        // journal stands and the user is told instead.
        if (oldExists && oldHashMatches)
            return UpdateRecovery.RestoreOld;
        return UpdateRecovery.None;
    }

    /// <summary>A prepared journal whose swap never landed
    /// (target is still the old file): the update was
    /// abandoned mid-flight and the user must be told, never
    /// silently cleaned away as if nothing was attempted.</summary>
    public static bool IsAbandonedPrepared(
        UpdateJournal journal, bool targetMatchesOld,
        bool targetMatchesNew) =>
        journal.Phase == "prepared" && targetMatchesOld
        && !targetMatchesNew;

    /// <summary>Legacy form: a prepared journal with no old
    /// fingerprint and a standing non-new target is the same
    /// abandoned update, told to the user the same way.</summary>
    public static bool IsAbandonedPrepared(
        UpdateJournal journal, bool targetExists,
        bool targetMatchesOld, bool targetMatchesNew) =>
        journal.Phase == "prepared" && targetExists
        && !targetMatchesNew
        && (targetMatchesOld
            || journal.OldSha256.Length == 0);

    /// <summary>Update-lock liveness by heartbeat mtime: a
    /// lock touched within the window belongs to a live
    /// update (cleanup must not delete its files); older is
    /// a crashed owner's leftover.</summary>
    public static bool IsUpdateLockLive(
        DateTime lockMtimeUtc, DateTime nowUtc) =>
        // A heartbeat modestly in the future is a clock that
        // moved, not a dead lock (two hours of skew is
        // tolerated); a far-future mtime is planted or corrupt
        // and must not freeze cleanup forever.
        lockMtimeUtc > nowUtc.AddMinutes(-30)
        && lockMtimeUtc <= nowUtc.AddHours(2);

    /// <summary>Target exe name for a process launched as
    /// the old or staged update file. Only the exact update
    /// shapes strip: "&lt;target&gt;.old-&lt;32hex&gt;" and
    /// ".&lt;target&gt;.new-&lt;32hex&gt;.exe". A real exe
    /// whose own name contains ".old-"/".new-" (app.old-1.exe)
    /// is itself the target, never truncated.</summary>
    public static string TargetNameFromLaunchedName(
        string currentName)
    {
        static bool Hex32(string v) => v.Length == 32
            && v.All(char.IsAsciiHexDigit);
        int oldAt = currentName.LastIndexOf(".old-",
            StringComparison.OrdinalIgnoreCase);
        if (oldAt > 0
            && Hex32(currentName[(oldAt + 5)..])
            && currentName[..oldAt].EndsWith(".exe",
                StringComparison.OrdinalIgnoreCase))
            return currentName[..oldAt];
        if (currentName.StartsWith('.')
            && currentName.EndsWith(".exe",
                StringComparison.OrdinalIgnoreCase))
        {
            int newAt = currentName.LastIndexOf(".new-",
                StringComparison.OrdinalIgnoreCase);
            if (newAt > 1
                && Hex32(currentName[(newAt + 5)..^4]))
                return currentName[1..newAt];
        }
        return currentName;
    }

    /// <summary>Stale-journal cleanup decision: an old
    /// journal is deleted only when it names no existing
    /// file, no live lock stands, and this copy does not
    /// prove the journal target (a proven journal cleans
    /// through the verified path, never the age sweep).
    /// A planted old journal therefore cannot authorise
    /// deleting rollback files by age alone.</summary>
    public static bool CanSweepStaleJournal(
        bool journalStale, bool namesExistingFile,
        bool liveLock, bool targetProven,
        bool abandonedPrepared) =>
        // Abandonment alone never blocks the age sweep
        // forever: a stale journal naming no existing file,
        // with no live lock and no proven target, sweeps
        // (the abandoned notice has long been shown).
        journalStale && !namesExistingFile && !liveLock
        && !targetProven;

    /// <summary>Ready proof decision: a ready file that
    /// already existed before launch is planted until proven
    /// otherwise and never counts, however exact its
    /// content; only a file created after launch with exact
    /// content and a fresh mtime proves the child.</summary>
    public static bool IsReadyProof(
        bool existedBeforeLaunch, bool contentValid,
        DateTime readyMtimeUtc, DateTime launchUtc) =>
        !existedBeforeLaunch && contentValid
        && readyMtimeUtc >= launchUtc.AddSeconds(-5);

    public enum PublisherVerdict
    {
        AllowUnsignedDocumented, AllowSigned, Refuse,
    }

    /// <summary>Publisher-signature decision. No key is invented:
    /// when the current build is signed, the update must be signed,
    /// trusted, and by the same signer; when the current build is
    /// unsigned, a signed update is shown with its signer and an
    /// unsigned one is allowed only as the documented unsigned
    /// case (the sums file proves integrity, not identity).</summary>
    public static PublisherVerdict DecidePublisher(
        bool currentSigned, string? currentThumbprint,
        bool candidateSigned, bool candidateTrusted,
        string? candidateThumbprint)
    {
        if (currentSigned)
            return candidateSigned && candidateTrusted
                && !string.IsNullOrEmpty(currentThumbprint)
                && string.Equals(currentThumbprint, candidateThumbprint,
                    StringComparison.OrdinalIgnoreCase)
                ? PublisherVerdict.AllowSigned
                : PublisherVerdict.Refuse;
        if (candidateSigned)
            return candidateTrusted
                ? PublisherVerdict.AllowSigned
                : PublisherVerdict.Refuse;
        return PublisherVerdict.AllowUnsignedDocumented;
    }

    /// <summary>Deletes a directory tree without ever following
    /// a reparse point: links/junctions inside are removed as
    /// links, their targets untouched. False when anything
    /// could not be deleted.</summary>
    public static bool DeleteTreeSafely(string path)
    {
        try
        {
            var root = new DirectoryInfo(path);
            // A file (or file link) at the root is not a
            // deleted tree: report false and leave it.
            var rootFile = new FileInfo(path);
            if (rootFile.Exists || rootFile.LinkTarget is not null)
                return false;
            if (!root.Exists) return true;
            if ((root.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                Directory.Delete(path, recursive: false);
                return !Directory.Exists(path) && !File.Exists(path);
            }
            bool ok = true;
            bool boundHit = false;
            var dirs = new Stack<(string Dir, int Depth)>();
            dirs.Push((path, 0));
            var ordered = new List<string>();
            int entries = 0;
            while (dirs.Count > 0 && !boundHit)
            {
                var (dir, depth) = dirs.Pop();
                // Bounded: a planted deep/huge tree cannot
                // make cleanup unbounded.
                if (depth > 64 || ordered.Count > 100000)
                { ok = false; boundHit = true; break; }
                // Rechecked at use: a directory swapped for a
                // junction after listing is removed as a
                // link, never traversed.
                var dirInfo = new DirectoryInfo(dir);
                if ((dirInfo.Attributes
                        & FileAttributes.ReparsePoint) != 0)
                {
                    try { Directory.Delete(dir, false); }
                    catch { ok = false; }
                    continue;
                }
                string[] listed;
                try
                {
                    listed = Directory.GetFileSystemEntries(dir);
                }
                catch { ok = false; continue; }
                // Rechecked after listing too: a directory
                // swapped for a junction between the check
                // above and the listing listed the target's
                // entries, and deleting those would delete
                // through the link. The link itself goes,
                // its listed entries never do.
                var afterList = new DirectoryInfo(dir);
                if ((afterList.Attributes
                        & FileAttributes.ReparsePoint) != 0)
                {
                    try { Directory.Delete(dir, false); }
                    catch { ok = false; }
                    continue;
                }
                ordered.Add(dir);
                foreach (string entry in listed)
                {
                    // The entries bound stops the whole
                    // sweep, not just this directory: past
                    // it nothing further is traversed or
                    // deleted, and the caller hears false.
                    if (++entries > 200000)
                    { ok = false; boundHit = true; break; }
                    var info = new FileInfo(entry);
                    bool reparse = (info.Attributes
                        & FileAttributes.ReparsePoint) != 0;
                    bool isDir = (info.Attributes
                        & FileAttributes.Directory) != 0;
                    try
                    {
                        if (reparse)
                        {
                            // The link itself, never its target.
                            if (isDir) Directory.Delete(entry, false);
                            else File.Delete(entry);
                        }
                        else if (isDir) dirs.Push((entry, depth + 1));
                        else
                        {
                            // Recheck immediately before delete:
                            // a file swapped for a link is
                            // removed as a link only.
                            var again = new FileInfo(entry);
                            if ((again.Attributes
                                    & FileAttributes.ReparsePoint) != 0
                                && (again.Attributes
                                    & FileAttributes.Directory) != 0)
                                Directory.Delete(entry, false);
                            else File.Delete(entry);
                        }
                    }
                    catch { ok = false; }
                }
            }
            for (int i = ordered.Count - 1; i >= 0; i--)
            {
                try { Directory.Delete(ordered[i], recursive: false); }
                catch { ok = false; }
            }
            return ok && !Directory.Exists(path);
        }
        catch { return false; }
    }

    /// <summary>Hashes a regular file, never following a
    /// symlink/reparse point: the fingerprint must be of the
    /// file at this path, not of wherever a planted link
    /// points. Throws on a link.</summary>
    public static string HashFile(string path)
    {
        var info = new FileInfo(path);
        if (info.LinkTarget is not null
            || (info.Exists
                && (info.Attributes & FileAttributes.ReparsePoint) != 0))
            throw new InvalidDataException(
                "Refusing to hash through a link: " + path);
        using var stream = new FileStream(path, FileMode.Open,
            FileAccess.Read, FileShare.Read);
        string hash = Convert.ToHexString(
            SHA256.HashData(stream)).ToLowerInvariant();
        var after = new FileInfo(path);
        if (after.LinkTarget is not null
            || (after.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException(
                "Refusing to hash through a link: " + path);
        return hash;
    }
}

/// <summary>Aggregates sent for optional AI pattern analysis. Counts only:
/// never an app or site name, never free text (SPEC: aggregates only).</summary>
public static class AiAggregates
{
    public static string Build(PeriodReport week, IReadOnlyList<Pattern> patterns)
    {
        var sb = new StringBuilder();
        sb.Append("Calendar week (Monday-Sunday) aggregates: planned=").Append(week.Planned)
          .Append(", completed=").Append(week.Completed)
          .Append(", broken=").Append(week.Broken)
          .Append(", missed=").Append(week.Missed)
          .Append(", focusMinutes=").Append(week.FocusMinutes)
          .Append(", distractionAttempts=").Append(week.DistractionAttempts)
          .Append(", averageFocusScore=").Append(week.AverageFocusScore?.ToString("0.0",
              System.Globalization.CultureInfo.InvariantCulture) ?? "n/a")
          .Append(", averageIntegrityScore=").Append(week.AverageIntegrityScore?.ToString("0.0",
              System.Globalization.CultureInfo.InvariantCulture) ?? "n/a")
          .Append('.');
        foreach (var p in patterns)
        {
            // Pattern code and count only. The subject (an app/site name, an
            // hour, a category) stays on this device.
            sb.Append("\nPattern (last 30 days) ").Append(p.Code).Append(": count=").Append(p.Count).Append('.');
        }
        return sb.ToString();
    }
}

/// <summary>How to restore a per-user notification setting we changed:
/// put back the exact original value, or delete the value if it was absent.
/// The original is recorded in app-state before any change, so a crash
/// still restores it at next startup.</summary>
public sealed record ToastRestorePlan(bool HasRecord, bool OriginalPresent, int OriginalValue)
{
    public static ToastRestorePlan None => new(false, false, 0);
    /// <summary>"set" with a value, "delete", or "none".</summary>
    public string Action => !HasRecord ? "none" : OriginalPresent ? "set" : "delete";
}

/// <summary>Deleting an area or template must not leave orphan
/// references: schedule rules and sessions pointing at a deleted id
/// would make the document's own backup fail strict import. Deletion
/// is refused while anything references the id (archive an area
/// instead; records stay intact), and performed cleanly otherwise.</summary>
public static class DocumentCleanup
{
    /// <returns>Null on success, or an error code naming the blocker.</returns>
    public static string? DeleteArea(DataDocument doc, string areaId)
    {
        if (doc.ScheduleRules.Any(r => Validation.NormalizedIdKey(r.AreaId) == Validation.NormalizedIdKey(areaId)))
            return "area_referenced_by_schedule";
        if (doc.Sessions.Any(s => Validation.NormalizedIdKey(s.AreaId) == Validation.NormalizedIdKey(areaId)))
            return "area_referenced_by_session";
        doc.Areas.RemoveAll(a => Validation.NormalizedIdKey(a.Id) == Validation.NormalizedIdKey(areaId));
        return null;
    }

    public static string? DeleteTemplate(DataDocument doc, string templateId)
    {
        if (BuiltInTemplates.ById(templateId) is not null)
            return "template_builtin";
        if (doc.ScheduleRules.Any(r => Validation.NormalizedIdKey(r.TemplateId) == Validation.NormalizedIdKey(templateId)))
            return "template_referenced_by_schedule";
        if (doc.Sessions.Any(s => Validation.NormalizedIdKey(s.TemplateId) == Validation.NormalizedIdKey(templateId)))
            return "template_referenced_by_session";
        doc.Templates.RemoveAll(t => Validation.NormalizedIdKey(t.Id) == Validation.NormalizedIdKey(templateId));
        return null;
    }

    /// <summary>Deleting a schedule rule keeps its sessions as one-off
    /// records: their scheduleRuleId is cleared so no orphan reference
    /// remains for strict backup verification to reject.</summary>
    public static string? DeleteScheduleRule(
        DataDocument doc, string ruleId, long nowMs = 0)
    {
        if (doc.ScheduleRules.All(r => Validation.NormalizedIdKey(r.Id) != Validation.NormalizedIdKey(ruleId)))
            return null; // nonexistent rule: no-op
        // Deleting a rule cancels its future materialised
        // sessions (unified): they must not keep firing as
        // one-offs after the rule is gone. Past/live records
        // stay, detached below.
        Scheduling.CancelFutureSessionsForRule(doc, ruleId, nowMs);
        doc.ScheduleRules.RemoveAll(r => Validation.NormalizedIdKey(r.Id) == Validation.NormalizedIdKey(ruleId));
        foreach (var s in doc.Sessions)
            if (Validation.NormalizedIdKey(s.ScheduleRuleId) == Validation.NormalizedIdKey(ruleId)) s.ScheduleRuleId = null;
        return null;
    }
}


/// <summary>Mixed-DPI coordinate conversion. A monitor's
/// physical origin divided by its own scale is not its DIP
/// origin when neighbouring monitors run at other scales;
/// DIP coordinates are anchored at the primary monitor, so
/// an origin converts relative to the primary's origin and
/// scale, while a size converts by the local scale.</summary>
/// <summary>PDF table column geometry: logical columns
/// laid left-to-right for English and right-to-left for
/// Arabic (first logical column at the right edge), so an
/// Arabic record reads in its own direction instead of
/// mirrored English.</summary>
public static class PdfTableLayout
{
    /// <summary>Scales logical column widths so they sum to
    /// exactly the content width: the table can never run
    /// past the page margin, whatever widths were chosen.</summary>
    // A width that is not a finite positive number is no
    // width: NaN, infinity and negatives judge as zero, so
    // no column geometry can come out NaN or backwards.
    private static double SafeWidth(double w) =>
        double.IsFinite(w) && w > 0 ? w : 0;

    public static double[] FitWidths(
        IReadOnlyList<double> widths, double contentWidth)
    {
        double content = SafeWidth(contentWidth);
        var safe = widths.Select(SafeWidth).ToArray();
        // Scale by the largest width first: two 1e308
        // widths sum to infinity and w*content/total is
        // NaN, so proportions are judged on normalised
        // widths whose sum can never overflow. Every
        // result stays finite and non-negative.
        double max = safe.Length == 0 ? 0 : safe.Max();
        if (safe.Length == 0 || max <= 0 || content <= 0)
            return safe;
        var norm = safe.Select(w => w / max).ToArray();
        double normTotal = norm.Sum();
        var fitted = norm
            .Select(w => Math.Min(content,
                content * (w / normTotal))).ToArray();
        // The rounding remainder lands on the last column
        // that has width, never making a zero column
        // negative or a fitted column overflow. The sum
        // is judged scaled, so a near-max content width
        // cannot overflow it into a NaN remainder.
        double fittedTotal = fitted.Sum(w => w / content);
        double remainder = content * (1 - fittedTotal);
        if (double.IsFinite(remainder))
            for (int i = fitted.Length - 1; i >= 0; i--)
                if (fitted[i] > 0)
                {
                    fitted[i] = Math.Clamp(
                        fitted[i] + remainder, 0, content);
                    break;
                }
        return fitted;
    }

    public static double[] ColumnLefts(
        double pageWidth, double margin,
        IReadOnlyList<double> widths, bool rtl)
    {
        var lefts = new double[widths.Count];
        // Geometry is finite and non-negative always: a
        // negative or non-finite page/margin is zero, and
        // a column wider than the page starts at the
        // edge, never at a negative or infinite left.
        double page = SafeWidth(pageWidth);
        double edge = Math.Min(SafeWidth(margin), page);
        double x = rtl ? page - edge : edge;
        for (int i = 0; i < widths.Count; i++)
        {
            double w = SafeWidth(widths[i]);
            if (rtl)
            {
                x = Math.Max(0, x - w);
                lefts[i] = x;
            }
            else
            {
                lefts[i] = Math.Min(x, double.MaxValue);
                x = Math.Min(double.MaxValue, x + w);
            }
        }
        return lefts;
    }

    /// <summary>Draw x for text inside a column: right-aligned
    /// for Arabic, left-aligned otherwise, clamped inside
    /// the column.</summary>
    public static double TextX(
        double columnLeft, double columnWidth,
        double textWidth, bool rtl)
    {
        double left = SafeWidth(columnLeft);
        return rtl
            ? Math.Min(double.MaxValue, left + Math.Max(0,
                SafeWidth(columnWidth) - SafeWidth(textWidth)))
            : left;
    }
}

public static class WindowGeometry
{
    public static (double Left, double Top, double Width,
        double Height) DipRect(
        double physicalLeft, double physicalTop,
        double physicalWidth, double physicalHeight,
        double localScale,
        double primaryPhysicalLeft, double primaryPhysicalTop,
        double primaryPhysicalWidth, double primaryPhysicalHeight,
        double primaryScale)
    {
        static double Finite(double v, double fallback) =>
            double.IsFinite(v) ? v : fallback;
        localScale = Finite(localScale, 1);
        primaryScale = Finite(primaryScale, 1);
        // A degenerate scale (0, negative, or so small the
        // division overflows to Infinity) is no DPI at
        // all: clamp to the range real displays report.
        localScale = Math.Clamp(localScale, 0.1, 10);
        primaryScale = Math.Clamp(primaryScale, 0.1, 10);
        physicalLeft = Finite(physicalLeft, 0);
        physicalTop = Finite(physicalTop, 0);
        physicalWidth = Math.Max(0, Finite(physicalWidth, 0));
        physicalHeight = Math.Max(0, Finite(physicalHeight, 0));
        primaryPhysicalLeft = Finite(primaryPhysicalLeft, 0);
        primaryPhysicalTop = Finite(primaryPhysicalTop, 0);
        primaryPhysicalWidth = Math.Max(0,
            Finite(primaryPhysicalWidth, 0));
        primaryPhysicalHeight = Math.Max(0,
            Finite(primaryPhysicalHeight, 0));
        // Piecewise per axis: the stretch before the primary
        // converts at this monitor's scale, the primary's own
        // stretch at the primary scale, and the stretch past
        // it at this monitor's scale again. A left/top
        // monitor at 150% beside a 100% primary therefore
        // lands flush against it in DIP space, with no gap
        // or overlap.
        static double Axis(double pos, double primaryPos,
            double primarySize, double local, double primary)
        {
            double primaryDip = primaryPos / primary;
            if (pos < primaryPos)
                return primaryDip - (primaryPos - pos) / local;
            if (pos > primaryPos + primarySize)
                return primaryDip + primarySize / primary
                    + (pos - primaryPos - primarySize) / local;
            return primaryDip + (pos - primaryPos) / primary;
        }
        return (
            Axis(physicalLeft, primaryPhysicalLeft,
                primaryPhysicalWidth, localScale, primaryScale),
            Axis(physicalTop, primaryPhysicalTop,
                primaryPhysicalHeight, localScale, primaryScale),
            physicalWidth / localScale,
            physicalHeight / localScale);
    }

    /// <summary>One monitor for the DIP chain: physical
    /// bounds, physical working area (taskbar excluded), and
    /// its DPI scale.</summary>
    public sealed record MonitorRect(
        double Left, double Top, double Width, double Height,
        double WorkLeft, double WorkTop,
        double WorkWidth, double WorkHeight,
        double Scale, bool IsPrimary);

    /// <summary>DIP working-area rectangles for a whole
    /// monitor chain. The pairwise primary-relative formula
    /// breaks at the third mixed-DPI monitor: the stretch
    /// past the middle monitor converts at the middle
    /// monitor's scale, not the far monitor's own. Here each
    /// monitor is placed flush against the neighbour it
    /// physically touches, walking outward from the primary,
    /// and the taskbar inset applies in the monitor's own
    /// scale inside its bounds. A monitor touching no placed
    /// neighbour falls back to the pairwise formula.</summary>
    public static List<(double Left, double Top, double Width,
        double Height)> DipWorkRects(
        IReadOnlyList<MonitorRect> monitors)
    {
        int n = monitors.Count;
        var placed = new (double L, double T, double W,
            double H)?[n];
        int primary = 0;
        for (int i = 0; i < n; i++)
            if (monitors[i].IsPrimary) { primary = i; break; }
        double ScaleOf(int i) =>
            !double.IsFinite(monitors[i].Scale)
                ? 1
                : Math.Clamp(monitors[i].Scale, 0.1, 10);
        static double Fin(double v) =>
            double.IsFinite(v) ? v : 0;
        if (n > 0)
        {
            var p = monitors[primary];
            double s = ScaleOf(primary);
            placed[primary] = (p.Left / s, p.Top / s,
                p.Width / s, p.Height / s);
        }
        bool Overlap(double a0, double a1, double b0, double b1) =>
            Math.Min(a1, b1) - Math.Max(a0, b0) > 1;
        for (int pass = 0; pass < n; pass++)
        {
            bool progressed = false;
            for (int i = 0; i < n; i++)
            {
                if (placed[i] is not null) continue;
                var m = monitors[i];
                double s = ScaleOf(i);
                for (int j = 0; j < n && placed[i] is null; j++)
                {
                    if (placed[j] is not { } q) continue;
                    var o = monitors[j];
                    double os = ScaleOf(j);
                    // Flush right of j.
                    if (Math.Abs(m.Left - (o.Left + o.Width)) <= 1
                        && Overlap(m.Top, m.Top + m.Height,
                            o.Top, o.Top + o.Height))
                        placed[i] = (q.L + q.W,
                            q.T + (m.Top - o.Top) / os,
                            m.Width / s, m.Height / s);
                    // Flush left of j.
                    else if (Math.Abs(m.Left + m.Width - o.Left) <= 1
                        && Overlap(m.Top, m.Top + m.Height,
                            o.Top, o.Top + o.Height))
                        placed[i] = (q.L - m.Width / s,
                            q.T + (m.Top - o.Top) / os,
                            m.Width / s, m.Height / s);
                    // Flush below j.
                    else if (Math.Abs(m.Top - (o.Top + o.Height)) <= 1
                        && Overlap(m.Left, m.Left + m.Width,
                            o.Left, o.Left + o.Width))
                        placed[i] = (q.L + (m.Left - o.Left) / os,
                            q.T + q.H, m.Width / s, m.Height / s);
                    // Flush above j.
                    else if (Math.Abs(m.Top + m.Height - o.Top) <= 1
                        && Overlap(m.Left, m.Left + m.Width,
                            o.Left, o.Left + o.Width))
                        placed[i] = (q.L + (m.Left - o.Left) / os,
                            q.T - m.Height / s,
                            m.Width / s, m.Height / s);
                }
                if (placed[i] is not null) progressed = true;
            }
            if (!progressed) break;
        }
        var result = new List<(double, double, double, double)>();
        for (int i = 0; i < n; i++)
        {
            var m = monitors[i];
            double s = ScaleOf(i);
            var bounds = placed[i] ?? DipRect(
                m.Left, m.Top, m.Width, m.Height, s,
                monitors[primary].Left, monitors[primary].Top,
                monitors[primary].Width,
                monitors[primary].Height, ScaleOf(primary));
            // Taskbar inset inside the bounds, own scale.
            result.Add((
                Fin(bounds.L) + (Fin(m.WorkLeft)
                    - Fin(m.Left)) / s,
                Fin(bounds.T) + (Fin(m.WorkTop)
                    - Fin(m.Top)) / s,
                Math.Max(0, Fin(m.WorkWidth)) / s,
                Math.Max(0, Fin(m.WorkHeight)) / s));
        }
        return result;
    }

    /// <summary>Usable size inside a work area after a
    /// margin: never below 1, never above the work area.</summary>
    public static double Available(double workSize,
        double margin)
    {
        double work = double.IsFinite(workSize)
            ? Math.Max(0, workSize) : 0;
        double m = double.IsFinite(margin)
            ? Math.Max(0, margin) : 0;
        // Never above the work area, even a sub-1 one;
        // the 1px floor only applies when it fits.
        return Math.Min(work,
            Math.Max(Math.Min(1, work), work - m));
    }

    /// <summary>A desired minimum/floor fitted to a small
    /// work area: the floor itself shrinks rather than
    /// exceeding the available area.</summary>
    public static double FitFloor(double desiredFloor,
        double workSize, double margin)
    {
        double available = Available(workSize, margin);
        double desired = double.IsFinite(desiredFloor)
            ? desiredFloor : available;
        return Math.Clamp(desired,
            Math.Min(1, available), available);
    }

    /// <summary>A preferred size clamped between the fitted
    /// floor and the available work area, so Min/Width/Max
    /// stay mutually consistent on a tiny work area.</summary>
    public static double FitSize(double preferred,
        double floor, double workSize, double margin)
    {
        double available = Available(workSize, margin);
        double fitted = FitFloor(floor, workSize, margin);
        double want = double.IsFinite(preferred)
            ? preferred : fitted;
        return Math.Clamp(want, fitted, available);
    }

    /// <summary>Clamp that never throws when the range is
    /// inverted (a work area narrower than the margins the
    /// bounds were built from): the low bound stands, and
    /// a non-finite value lands on it too.</summary>
    public static double ClampSafe(
        double value, double low, double high)
    {
        double lo = double.IsFinite(low) ? low : 0;
        double hi = double.IsFinite(high) ? high : lo;
        if (hi < lo) hi = lo;
        return double.IsFinite(value)
            ? Math.Clamp(value, lo, hi) : lo;
    }

    /// <summary>Clamps a physical rectangle inside a physical
    /// working area, in physical pixels throughout.</summary>
    public static (int Left, int Top, int Width, int Height)
        ClampPhysical(
            int left, int top, int width, int height,
            int workLeft, int workTop, int workWidth,
            int workHeight)
    {
        workWidth = Math.Max(0, workWidth);
        workHeight = Math.Max(0, workHeight);
        width = Math.Clamp(width, 0, workWidth);
        height = Math.Clamp(height, 0, workHeight);
        // Long arithmetic: workLeft near int.MaxValue must
        // not wrap the clamp bounds past each other.
        long maxLeft = (long)workLeft
            + Math.Max(0, workWidth - width);
        long maxTop = (long)workTop
            + Math.Max(0, workHeight - height);
        left = (int)Math.Clamp((long)left, workLeft,
            Math.Min(maxLeft, int.MaxValue));
        top = (int)Math.Clamp((long)top, workTop,
            Math.Min(maxTop, int.MaxValue));
        return (left, top, width, height);
    }
}

/// <summary>Update-lock heartbeat through the held handle,
/// never by path: a replaced or symlinked path file must not
/// be touched in place of the lock actually held.</summary>
public static class UpdateLockHeartbeat
{
    public static void Touch(SafeFileHandle handle,
        DateTime utc) =>
        File.SetLastWriteTimeUtc(handle, utc);

    public static void Touch(FileStream stream,
        DateTime utc) =>
        Touch(stream.SafeFileHandle, utc);
}
