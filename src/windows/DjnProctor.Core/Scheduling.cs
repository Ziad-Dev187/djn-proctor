namespace DjnProctor.Core;

/// <summary>Schedule generation, reminders, missed handling and rescheduling.
/// All "local" reasoning takes an explicit TimeZoneInfo so behaviour is
/// deterministic and testable on any machine.</summary>
public static class Scheduling
{
    public const int HorizonDays = 7;
    public const int MissedAfterMinutes = 30;
    public const int MaxRecoveredPerDay = 2;

    /// <summary>Creates scheduled sessions for the coming 7 days from enabled
    /// rules. Existing sessions for the same rule and planned start are kept,
    /// so calling this repeatedly never duplicates. Sessions whose planned
    /// start is already more than the missed window in the past are skipped.</summary>
    public static List<Session> GenerateSessions(
        IEnumerable<ScheduleRule> rules,
        Func<string, Template?> templateById,
        IEnumerable<Session> existing,
        long nowMs,
        TimeZoneInfo tz) =>
        GenerateSessions(rules, templateById, null, existing, nowMs, tz);

    public static List<Session> GenerateSessions(
        IEnumerable<ScheduleRule> rules,
        Func<string, Template?> templateById,
        Func<string, Area?>? areaById,
        IEnumerable<Session> existing,
        long nowMs,
        TimeZoneInfo tz,
        int existingEventCount = 0,
        long currentJsonBytes = 0)
    {
        // Out-of-range generation time is rejected, never
        // clamped: a clock at/after 2100 mints nothing.
        if (nowMs is < 0 or > DocumentBounds.MaxTimestampMs)
            throw new InvalidDataException(
                "generation_time_out_of_range");
        // Existence is keyed by rule + local day, not by epoch: a DST
        // shift moves the epoch of the same local occurrence and must
        // not duplicate it (unified).
        var existingList = existing.ToList();
        string DayKey(string ruleId, DateTime date) =>
            Validation.NormalizedIdKey(ruleId) + "@"
            + date.ToString("yyyy-MM-dd",
                System.Globalization.CultureInfo.InvariantCulture);
        var existingKeys = new HashSet<string>(
            existingList.Where(s => s.ScheduleRuleId is not null)
                    .Select(s => DayKey(s.ScheduleRuleId!,
                        TimeUtil.Local(s.PlannedStart, tz).Date)));
        var candidates = new List<Session>();
        var todayLocal = TimeUtil.Local(nowMs, tz).Date;

        // More rules than the ceiling is a named rejection,
        // never silent starvation of the rules past the cut.
        var ruleList = rules.ToList();
        if (ruleList.Count > DocumentBounds.MaxScheduleRules)
            throw new InvalidDataException(
                "schedule_rules_too_many");
        foreach (var rule in ruleList.Where(r => r.Enabled)
                     .OrderBy(r => Validation.NormalizedIdKey(r.Id), StringComparer.Ordinal))
        {
            // Full rule validation: an invalid rule generates nothing.
            if (Validation.ValidateRule(rule).Count > 0) continue;
            // A deleted or archived area generates nothing.
            if (areaById is not null
                && areaById(rule.AreaId) is not { Archived: false }) continue;
            var template = templateById(rule.TemplateId);
            if (template is null) continue;
            if (!Validation.IsStrictId(template.Id)) continue;
            if (Validation.ValidateTemplate(template).Count > 0) continue;
            for (int d = 0; d < HorizonDays; d++)
            {
                var date = todayLocal.AddDays(d);
                int weekday = date.DayOfWeek == DayOfWeek.Sunday ? 7 : (int)date.DayOfWeek;
                if (!rule.Weekdays.Contains(weekday)) continue;

                // Exact at DST edges (unified wall semantics): a
                // start inside a spring-forward gap shifts forward
                // by the gap, an ambiguous start takes its second
                // occurrence, a skipped day jumps a day.
                long plannedStart = TimeUtil.LocalWallToEpochMs(
                    date.AddMinutes(rule.StartMinuteOfDay), tz);

                // At exactly now-30 the missed window has closed; do not create.
                if (plannedStart <= nowMs - MissedAfterMinutes * 60000L
                    || plannedStart > DocumentBounds.MaxTimestampMs
                    || plannedStart + template.FocusMinutes * 60000L
                        > DocumentBounds.MaxTimestampMs)
                    continue;
                // Key by the local day the start actually lands
                // on, not the candidate date: a skipped day
                // (Pacific/Apia 2011-12-30) jumps to the next
                // day, and keying by the candidate date would
                // regenerate a duplicate on every pass, forever.
                var landed = TimeUtil.Local(plannedStart, tz).Date;
                // A skipped calendar day (Pacific/Apia
                // 2011-12-30) lands on the next date: that
                // candidate does not occur, and must not mint
                // a session on a weekday the rule never named.
                // The landed date is judged as its own
                // candidate with its own weekday.
                if (landed != date) continue;
                if (!existingKeys.Add(DayKey(rule.Id, landed))) continue;

                candidates.Add(new Session
                {
                    AreaId = Validation.NormalizedIdKey(rule.AreaId),
                    TemplateId = Validation.NormalizedIdKey(
                        template.Id),
                    ScheduleRuleId =
                        Validation.NormalizedIdKey(rule.Id),
                    State = SessionState.Scheduled,
                    GoalText = rule.GoalText,
                    PlannedStart = plannedStart,
                    PlannedMinutes = template.FocusMinutes,
                });
            }
        }
        // Unified order before truncation: earliest first, ties by
        // rule id, so the session ceiling cuts the same tail on
        // every platform and run, never whichever rule came first
        // in the input list.
        // Every ceiling binds generation, not only the session
        // count: the event close-reserve and the document byte
        // block stop minting before a new session could push the
        // document past a limit its own backup would refuse.
        int capacity = Math.Max(0,
            DocumentBounds.MaxSessions - existingList.Count);
        capacity = Math.Min(capacity, Math.Max(0,
            DocumentBounds.MaxEvents - 16 - existingEventCount));
        // Byte-aware generation: each candidate costs its actual
        // goal bytes (UTF-8, JSON-escaped worst case) plus record
        // and event overhead, and generation stops at the 40 MiB
        // creation block — 100 rules with 100k goals cannot mint
        // a document past the ceiling.
        long byteBudget = Math.Max(0,
            DocumentBounds.CreationBlockBytes
            - Math.Max(0, currentJsonBytes));
        var ordered = candidates
            .OrderBy(s => s.PlannedStart)
            .ThenBy(s => Validation.NormalizedIdKey(s.ScheduleRuleId), StringComparer.Ordinal)
            .ThenBy(s => Validation.NormalizedIdKey(s.AreaId), StringComparer.Ordinal)
            .ThenBy(s => Validation.NormalizedIdKey(s.TemplateId), StringComparer.Ordinal);
        var result = new List<Session>();
        long spent = 0;
        foreach (var candidate in ordered)
        {
            if (result.Count >= capacity) break;
            long cost = 2048 + JsonEscapedUtf8Bytes(candidate.GoalText);
            // Skip an expensive candidate instead of stopping:
            // a later small session must not starve behind one
            // huge goal that will never fit the byte budget.
            if (spent + cost > byteBudget) continue;
            spent += cost;
            result.Add(candidate);
        }
        return result;
    }

    internal static long JsonEscapedUtf8Bytes(string? text)
    {
        long bytes = 0;
        foreach (char c in text ?? "")
        {
            bytes += c switch
            {
                '"' or '\\' => 2,
                < '\u0020' => 6,
                < '\u0080' => 1,
                < '\u0800' => 2,
                _ => char.IsSurrogate(c) ? 2 : 3,
            };
            if (bytes > DocumentBounds.CreationBlockBytes) break;
        }
        return bytes;
    }

    /// <summary>Editing, disabling, or deleting a rule cancels
    /// its future scheduled sessions on the record, while
    /// today's due unstarted one detaches and becomes a
    /// missed record (SPEC canonical, unified with
    /// Android) — and nothing else: a check-in or live session
    /// has started and stays, a past day's unstarted session
    /// is a missed record and stays, and deleting the record
    /// would leave its session_scheduled event to resurrect a
    /// phantom session at export. Each cancelled session is
    /// detached from the rule, so an edited rule can
    /// materialise the same day again; a session the user
    /// cancels by hand keeps its rule id and is never
    /// recreated. Returns how many were cancelled.</summary>
    public static int CancelFutureSessionsForRule(
        DataDocument doc, string ruleId, long nowMs,
        TimeZoneInfo? tz = null)
    {
        long endedAt = Math.Clamp(nowMs, 0,
            DocumentBounds.MaxTimestampMs);
        nowMs = endedAt;
        var log = new IntegrityLog(doc.Events);
        // Today's local day bounds for the due-unstarted leg.
        tz ??= TimeZoneInfo.Local;
        var todayLocal = TimeUtil.Local(nowMs, tz).Date;
        long todayStart = TimeUtil.LocalMidnightMs(todayLocal, tz);
        int cancelled = 0;
        foreach (var s in doc.Sessions)
        {
            bool future = s.PlannedStart > nowMs;
            bool todayDue = s.PlannedStart <= nowMs
                && s.PlannedStart >= todayStart;
            if (Validation.NormalizedIdKey(s.ScheduleRuleId)
                != Validation.NormalizedIdKey(ruleId)) continue;
            // Past-day and today's already-started unstarted
            // sessions detach from the changed rule: they
            // become missed records, never cancelled
            // retroactively and never re-materialised by the
            // edited rule. Closed sessions detach too.
            // Live/check-in sessions keep their rule: they
            // already started under it.
            if (s.IsTerminal
                || (s.State == SessionState.Scheduled
                    && !future))
            {
                s.ScheduleRuleId = null;
                continue;
            }
            if (s.State is not SessionState.Scheduled
                || !future)
                continue;
            s.State = SessionState.Cancelled;
            // startedAt remains as recorded; cancelling a
            // future occurrence never rewrites history.
            s.EndedAt = endedAt;
            s.FocusScore = null;
            s.IntegrityScore = null;
            s.ScheduleRuleId = null;
            // A cancelled occurrence carries no live-session
            // residue into strict validation/export.
            s.ExitRequestId = null;
            s.EmergencyBypass = false;
            s.PauseStartedAt = null;
            s.BreakStartedAt = null;
            s.DistractionAttempts = 0;
            s.PauseCount = 0;
            s.PauseMinutesTotal = 0;
            s.PauseOverrunMinutes = 0;
            s.BreakCount = 0;
            s.BreakMinutesTotal = 0;
            s.BreakLateMinutes = 0;
            s.LateStartMinutes = 0;
            s.Outcome = new SessionOutcome();
            // Terminal reserve: this append fits unless the
            // log is at the absolute ceiling, where export
            // adds/refuses the terminal event by name.
            log.TryAppend(EventTypes.SessionCancelled, endedAt,
                s.Id, "reason=rule_changed");
            cancelled++;
        }
        return cancelled;
    }

    /// <summary>Compatibility name: now a recorded cancel,
    /// never a deletion.</summary>
    public static int DropFutureSessionsForRule(
        DataDocument doc, string ruleId, long nowMs) =>
        CancelFutureSessionsForRule(doc, ruleId, nowMs);

    public static Session CreateManualSession(
        string areaId, Template template, string goalText, long plannedStartMs,
        long nowMs = 0)
    {
        if (!Validation.IsVisibleGoal(goalText))
            throw new ArgumentException("A session goal must be visible text.", nameof(goalText));
        if (plannedStartMs is < 0 or > DocumentBounds.MaxTimestampMs)
            throw new ArgumentException("Planned start out of range.",
                nameof(plannedStartMs));
        if (!Validation.IsStrictId(areaId)
            || !Validation.IsStrictId(template.Id))
            throw new ArgumentException("An area is required.", nameof(areaId));
        if (template.FocusMinutes is < 1 or > 1440)
            throw new ArgumentException("Template duration out of range.", nameof(template));
        if (nowMs > 0 && plannedStartMs < nowMs)
            throw new ArgumentException("A manual session cannot start in the past.",
                nameof(plannedStartMs));
        return new Session
        {
            AreaId = Validation.NormalizedIdKey(areaId),
            TemplateId = Validation.NormalizedIdKey(template.Id),
            ScheduleRuleId = null,
            State = SessionState.Scheduled,
            GoalText = Validation.TrimUnified(Validation.StripBidi(goalText)),
            PlannedStart = plannedStartMs,
            PlannedMinutes = template.FocusMinutes,
        };
    }

    /// <summary>Strict HH:mm time-of-day parse: hour 0..23, minute 0..59,
    /// exactly one colon, digits only. Rejects "-1:00", "2.12:00", "24:00",
    /// and anything TimeSpan.TryParse would have waved through.</summary>
    public static bool TryParseMinuteOfDay(string? text, out int minuteOfDay)
    {
        minuteOfDay = 0;
        if (string.IsNullOrWhiteSpace(text)) return false;
        var parts = text.Trim().Split(':');
        if (parts.Length != 2) return false;
        if (parts[0].Length is < 1 or > 2 || parts[1].Length != 2) return false;
        if (!parts[0].All(char.IsAsciiDigit) || !parts[1].All(char.IsAsciiDigit))
            return false;
        int hour = int.Parse(parts[0], System.Globalization.CultureInfo.InvariantCulture), minute = int.Parse(parts[1], System.Globalization.CultureInfo.InvariantCulture);
        if (hour > 23 || minute > 59) return false;
        minuteOfDay = hour * 60 + minute;
        return true;
    }

    /// <summary>Sessions that became missed: planned start + 30 min passed
    /// without the session starting, whether or not check-in was opened
    /// (SPEC canonical). Mutates state and returns the changed sessions.</summary>
    public static List<Session> MarkMissed(IEnumerable<Session> sessions, long nowMs)
    {
        var changed = new List<Session>();
        foreach (var s in sessions)
        {
            if (s.State is SessionState.Scheduled or SessionState.Checkin
                && s.PlannedStart <= DocumentBounds.MaxTimestampMs
                && nowMs >= s.PlannedStart + MissedAfterMinutes * 60000L)
            {
                s.State = SessionState.Missed;
                // The record closes at plannedStart + 30, whenever the
                // app happens to notice.
                s.EndedAt ??= Math.Min(DocumentBounds.MaxTimestampMs,
                    s.PlannedStart + MissedAfterMinutes * 60000L);
                changed.Add(s);
            }
        }
        return changed;
    }

    public enum ReminderKind { Before10, AtStart, Late5, Late15 }

    /// <summary>The reminder that is due at <paramref name="nowMs"/> for a
    /// still-scheduled session, or null. Each reminder is due from its moment
    /// until the next one; the caller records what it already showed.</summary>
    public static ReminderKind? DueReminder(Session s, long nowMs)
    {
        if (s.State != SessionState.Scheduled) return null;
        // Millisecond-exact windows (floor, never early): the -10
        // reminder is due at plannedStart-10:00, not a second before.
        long deltaMs = nowMs - s.PlannedStart;
        if (deltaMs < -10 * 60000L) return null;
        if (deltaMs < 0) return ReminderKind.Before10;
        if (deltaMs < 5 * 60000L) return ReminderKind.AtStart;
        if (deltaMs < 15 * 60000L) return ReminderKind.Late5;
        if (deltaMs < MissedAfterMinutes * 60000L) return ReminderKind.Late15;
        return null;
    }

    /// <summary>Recovered (rescheduled) sessions already planned on the local
    /// day containing <paramref name="targetStartMs"/>.</summary>
    public static int RecoveredCountOnDay(
        IEnumerable<Session> sessions, long targetStartMs, TimeZoneInfo tz)
    {
        var day = TimeUtil.Local(targetStartMs, tz).Date;
        return sessions.Count(s => s.RescheduledFromId is not null
            && s.State != SessionState.Cancelled
            && TimeUtil.Local(s.PlannedStart, tz).Date == day);
    }

    public sealed record RescheduleResult(bool Ok, Session? Session, string? ErrorCode);

    /// <summary>Offers one reschedule slot the same day or the next (relative
    /// to the original planned day), never stacking more than 2 recovered
    /// sessions in one day. The original stays on record as missed.</summary>
    public static RescheduleResult Reschedule(
        Session original, IEnumerable<Session> allSessions, long targetStartMs,
        TimeZoneInfo tz, long nowMs = 0)
    {
        if (original.State != SessionState.Missed)
            return new(false, null, "not_missed");
        // Error order (unified): already_rescheduled is reported
        // before goal_required.
        if (original.RescheduledFromId is not null
            || allSessions.Any(s =>
                Validation.NormalizedIdKey(s.RescheduledFromId)
                == Validation.NormalizedIdKey(original.Id)))
            return new(false, null, "already_rescheduled");
        // U+2028/U+2029 in a legacy goal fold to a space
        // instead of blocking the reschedule or travelling
        // raw into the recovered session.
        string goal = Validation.TrimUnified(
            Validation.StripBidi((original.GoalText ?? "")
                .Replace('\u2028', ' ')
                .Replace('\u2029', ' ')));
        if (!Validation.IsVisibleGoal(goal))
            return new(false, null, "goal_required");
        if (targetStartMs is < 0 or > DocumentBounds.MaxTimestampMs
            || (nowMs > 0 && targetStartMs <= nowMs))
            return new(false, null, "target_in_past");
        var originalDay = TimeUtil.Local(original.PlannedStart, tz).Date;
        var targetDay = TimeUtil.Local(targetStartMs, tz).Date;
        if (targetDay != originalDay && targetDay != originalDay.AddDays(1))
            return new(false, null, "reschedule_day_out_of_range");
        if (RecoveredCountOnDay(allSessions, targetStartMs, tz) >= MaxRecoveredPerDay)
            return new(false, null, "recovered_limit_reached");

        var recovered = new Session
        {
            AreaId = Validation.NormalizedIdKey(original.AreaId),
            TemplateId = Validation.NormalizedIdKey(
                original.TemplateId),
            // A recovered session is a one-off, not a rule occurrence.
            ScheduleRuleId = null,
            State = SessionState.Scheduled,
            GoalText = goal,
            PlannedStart = targetStartMs,
            PlannedMinutes = original.PlannedMinutes,
            RescheduledFromId =
                Validation.NormalizedIdKey(original.Id),
        };
        return new(true, recovered, null);
    }

    /// <summary>Commits a recovered session with both record
    /// events, unified with Android: session_rescheduled
    /// (from=&lt;original&gt;) then session_scheduled
    /// (source=recovery). If either append refuses (event
    /// reserve/ceiling), the first event and the recovered
    /// session roll back: no half-record stands.</summary>
    public static bool CommitReschedule(
        List<Session> sessions, List<IntegrityEvent> events,
        Session original, Session recovered, long nowMs)
    {
        var log = new IntegrityLog(events);
        int eventCountBefore = events.Count;
        sessions.Add(recovered);
        bool ok = log.TryAppend(EventTypes.SessionRescheduled,
                nowMs, recovered.Id,
                "from=" + Validation.NormalizedIdKey(original.Id))
            && log.TryAppend(EventTypes.SessionScheduled,
                nowMs, recovered.Id, "source=recovery");
        if (!ok)
        {
            while (events.Count > eventCountBefore)
                events.RemoveAt(events.Count - 1);
            sessions.Remove(recovered);
            return false;
        }
        return true;
    }
}

/// <summary>Session lifecycle: allowed transitions and the pause/break rules.
/// Invalid transitions throw; the UI should ask <see cref="CanTransition"/>
/// first and present only what is allowed.</summary>
public static class SessionLifecycle
{
    private static readonly Dictionary<SessionState, SessionState[]> Allowed = new()
    {
        [SessionState.Scheduled] = new[] { SessionState.Checkin, SessionState.Missed, SessionState.Cancelled },
        // Checkin -> Broken: the emergency action must work from check-in too;
        // safety never waits for the session to become active (SPEC safety).
        [SessionState.Checkin] = new[] { SessionState.Active, SessionState.Broken, SessionState.Missed, SessionState.Cancelled },
        [SessionState.Active] = new[] { SessionState.Paused, SessionState.Break, SessionState.Completed, SessionState.Broken },
        [SessionState.Paused] = new[] { SessionState.Active, SessionState.Broken },
        [SessionState.Break] = new[] { SessionState.Active, SessionState.Broken },
        [SessionState.Completed] = Array.Empty<SessionState>(),
        [SessionState.Broken] = Array.Empty<SessionState>(),
        // Missed -> Cancelled: SPEC offers cancellation with a record after a
        // missed session, as the alternative to rescheduling.
        [SessionState.Missed] = new[] { SessionState.Cancelled },
        [SessionState.Cancelled] = Array.Empty<SessionState>(),
    };

    public static bool CanTransition(SessionState from, SessionState to) =>
        Allowed.TryGetValue(from, out var tos) && tos.Contains(to);

    public static void Transition(Session s, SessionState to, long nowMs)
    {
        nowMs = Math.Clamp(nowMs, 0, DocumentBounds.MaxTimestampMs);
        if (!CanTransition(s.State, to))
            throw new InvalidOperationException(
                $"Session cannot move from {s.State} to {to}.");
        s.State = to;
        if (to == SessionState.Active && s.StartedAt is null)
        {
            s.StartedAt = nowMs;
            s.LateStartMinutes = (int)Math.Clamp(
                (nowMs - s.PlannedStart) / 60000, 0, DocumentBounds.MaxCounter);
        }
        if (s.IsTerminal && s.EndedAt is null && to != SessionState.Missed
            && to != SessionState.Cancelled)
            s.EndedAt = nowMs;
        if (to == SessionState.Missed)
            s.EndedAt ??= Math.Min(DocumentBounds.MaxTimestampMs,
                s.PlannedStart
                + Scheduling.MissedAfterMinutes * 60000L);
        if (to == SessionState.Cancelled)
            s.EndedAt ??= nowMs;
        // A wall clock moved back never writes an end before
        // the start (unified clip at write time).
        if (s.StartedAt is not null && s.EndedAt is not null
            && s.EndedAt < s.StartedAt)
            s.EndedAt = s.StartedAt;
    }

    /// <summary>One live session at a time, enforced by the engine, not only
    /// the UI (SPEC canonical). Returns an error code, or null after moving
    /// the session to check-in. Check-in after plannedStart + 30 is missed.</summary>
    public const int EarlyStartWindowMinutes = 30;

    public static string? TryBeginCheckin(
        DataDocument doc, Session s, long nowMs)
    {
        if (s.State == SessionState.Checkin)
        {
            // An expired check-in does not linger live.
            if (nowMs >= s.PlannedStart + Scheduling.MissedAfterMinutes * 60000L)
            {
                Transition(s, SessionState.Missed, nowMs);
                return "checkin_expired";
            }
            return null;
        }
        if (s.State != SessionState.Scheduled) return "not_scheduled";
        if (doc.Sessions.Any(x => Validation.NormalizedIdKey(x.Id)
                != Validation.NormalizedIdKey(s.Id) && x.IsLive))
            return "another_session_live";
        if (nowMs < s.PlannedStart - EarlyStartWindowMinutes * 60000L)
            return "checkin_too_early";
        if (nowMs >= s.PlannedStart + Scheduling.MissedAfterMinutes * 60000L)
        {
            Transition(s, SessionState.Missed, nowMs);
            return "checkin_expired";
        }
        Transition(s, SessionState.Checkin, nowMs);
        return null;
    }

    /// <summary>Starts a checked-in session. Goal text must be non-empty,
    /// no other session may be live, and starting at or after
    /// plannedStart + 30 minutes is missed instead.</summary>
    public static string? TryStart(DataDocument doc, Session s, string goalText, long nowMs)
    {
        if (s.State != SessionState.Checkin) return "not_in_checkin";
        if (doc.Sessions.Any(x => Validation.NormalizedIdKey(x.Id)
                != Validation.NormalizedIdKey(s.Id) && x.IsLive))
            return "another_session_live";
        if (!Validation.IsVisibleGoal(goalText)) return "goal_required";
        if (nowMs < s.PlannedStart - EarlyStartWindowMinutes * 60000L)
            return "start_too_early";
        if (nowMs >= s.PlannedStart + Scheduling.MissedAfterMinutes * 60000L)
        {
            Transition(s, SessionState.Missed, nowMs);
            return "checkin_expired";
        }
        s.GoalText = Validation.TrimUnified(Validation.StripBidi(goalText));
        // Every counter starts from zero, whatever the record carried.
        s.FocusElapsedMs = 0;
        s.BlockFocusMs = 0;
        s.PauseElapsedMs = 0;
        s.BreakElapsedMs = 0;
        s.BreakMinutesTotal = 0;
        s.PauseCount = 0;
        s.PauseMinutesTotal = 0;
        s.DistractionAttempts = 0;
        s.PauseOverrunMinutes = 0;
        s.BreakLateMinutes = 0;
        s.BreakCount = 0;
        s.PauseStartedAt = null;
        s.BreakStartedAt = null;
        s.EmergencyBypass = false;
        s.FocusScore = null;
        s.IntegrityScore = null;
        s.ExitRequestId = null;
        s.Outcome = new SessionOutcome();
        Transition(s, SessionState.Active, nowMs);
        return null;
    }

    /// <summary>Cancelling is refused once a missed session has been
    /// recovered: the compensation stands on record, so the original
    /// cannot also be cancelled away.</summary>
    public static string? TryCancel(DataDocument doc, Session s, long nowMs)
    {
        if (!CanTransition(s.State, SessionState.Cancelled))
            return "cannot_cancel";
        if (s.State == SessionState.Missed
            && doc.Sessions.Any(x =>
                Validation.NormalizedIdKey(x.RescheduledFromId)
                    == Validation.NormalizedIdKey(s.Id)))
            return "missed_already_recovered";
        Transition(s, SessionState.Cancelled, nowMs);
        // A cancelled session is unscored, always: strict
        // validation and export both refuse a scored cancelled
        // session, so no path may leave scores on one.
        s.FocusScore = null;
        s.IntegrityScore = null;
        return null;
    }

    public static bool CanPause(Session s, Template t) =>
        s.State == SessionState.Active && s.PauseCount < t.PausesAllowed
        && t.Strictness != Strictness.Exam && t.Kind != TemplateKind.Exam;

    /// <returns>Error code, or null on success.</returns>
    public static string? StartPause(Session s, Template t, long nowMs)
    {
        if (s.State != SessionState.Active) return "not_active";
        if (t.Strictness == Strictness.Exam || t.Kind == TemplateKind.Exam)
            return "exam_no_pause";
        if (s.PauseCount >= t.PausesAllowed) return "pause_limit_reached";
        Transition(s, SessionState.Paused, nowMs);
        s.PauseCount = Math.Min(DocumentBounds.MaxCounter, s.PauseCount + 1);
        s.PauseStartedAt = nowMs;
        s.PauseElapsedMs = 0;
        return null;
    }

    /// <summary>Ends a pause using its banked monotonic elapsed time
    /// (<see cref="Session.PauseElapsedMs"/>), never the wall clock, so
    /// moving the device clock cannot erase a pause overrun. Minutes beyond
    /// the template maximum are recorded as overrun.</summary>
    public static int EndPause(Session s, Template t, long nowMs)
    {
        if (s.State != SessionState.Paused)
            throw new InvalidOperationException("Session is not paused.");
        // Total rounds up (ceil); overrun counts full minutes beyond max.
        long elapsed = Math.Clamp(s.PauseElapsedMs, 0,
            7L * 24 * 3600 * 1000);
        long minutes = (elapsed + 59999) / 60000;
        s.PauseMinutesTotal = (int)Math.Min(DocumentBounds.MaxCounter,
            (long)s.PauseMinutesTotal + minutes);
        long overrun = Math.Max(0, (elapsed - t.PauseMaxMinutes * 60000L) / 60000L);
        s.PauseOverrunMinutes = (int)Math.Min(DocumentBounds.MaxCounter,
            (long)s.PauseOverrunMinutes + overrun);
        s.PauseStartedAt = null;
        s.PauseElapsedMs = 0;
        Transition(s, SessionState.Active, nowMs);
        return (int)Math.Min(int.MaxValue, overrun);
    }

    /// <summary>A break is due only between blocks: the current block
    /// (template focusMinutes of banked focus) is complete, the planned
    /// total is not, and breaks remain. Never after the final block.</summary>
    public static bool CanBreak(Session s, Template t) => FocusClock.BreakDue(s, t);

    public static string? StartBreak(Session s, Template t, long nowMs)
    {
        if (s.State != SessionState.Active) return "not_active";
        if (!FocusClock.BreakDue(s, t)) return "break_not_due";
        Transition(s, SessionState.Break, nowMs);
        s.BreakCount = Math.Min(DocumentBounds.MaxCounter, s.BreakCount + 1);
        s.BreakStartedAt = nowMs;
        s.BreakElapsedMs = 0;
        return null;
    }

    /// <summary>Ends a break using its banked monotonic elapsed time;
    /// late return minutes are recorded per minute and the next block
    /// starts from zero.</summary>
    public static int EndBreak(Session s, Template t, long nowMs)
    {
        if (s.State != SessionState.Break)
            throw new InvalidOperationException("Session is not on a break.");
        long elapsed = Math.Clamp(s.BreakElapsedMs, 0,
            7L * 24 * 3600 * 1000);
        long minutes = (elapsed + 59999) / 60000;
        s.BreakMinutesTotal = (int)Math.Min(DocumentBounds.MaxCounter,
            (long)s.BreakMinutesTotal + minutes);
        long late = Math.Max(0, (elapsed - t.BreakMinutes * 60000L) / 60000L);
        s.BreakLateMinutes = (int)Math.Min(DocumentBounds.MaxCounter,
            (long)s.BreakLateMinutes + late);
        s.BreakStartedAt = null;
        s.BreakElapsedMs = 0;
        s.BlockFocusMs = 0;
        Transition(s, SessionState.Active, nowMs);
        return (int)Math.Min(int.MaxValue, late);
    }

    /// <summary>Minutes of monitored focus remaining, for the exit gate and
    /// the UI. Derived only from banked monotonic focus time: pauses,
    /// breaks, unmonitored time, and wall-clock changes never reduce it.</summary>
    public static int RemainingFocusMinutes(Session s)
    {
        long planned = Math.Clamp((long)s.PlannedMinutes,
            0, 1440) * 60000L;
        long remainingMs = planned - Math.Clamp(
            s.FocusElapsedMs, 0, 7L * 24 * 3600 * 1000);
        return remainingMs <= 0 ? 0
            : (int)Math.Min(1440,
                (remainingMs + 59999) / 60000);
    }
}
