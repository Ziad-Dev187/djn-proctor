namespace DjnProctor.Core;

/// <summary>One visible deduction. Scores are shown with their deductions
/// listed; there is no hidden maths. Code is localized by ProctorText.</summary>
public sealed record Deduction(string Code, int Points, int Count);

public sealed record ScoreResult(int Score, IReadOnlyList<Deduction> Deductions);

public static class Scoring
{
    /// <summary>Distraction attempts counted from the event log,
    /// never from the session field: a forged field changes
    /// nothing.</summary>
    public static int DistractionAttemptsFromEvents(
        IEnumerable<IntegrityEvent> events, string sessionId) =>
        Math.Clamp(events.Count(e =>
            Validation.NormalizedIdKey(e.SessionId)
                == Validation.NormalizedIdKey(sessionId)
            && e.Type == EventTypes.DistractionAttempt),
            0, DocumentBounds.MaxCounter);

    /// <summary>Attempts per session in one pass over the log:
    /// reports/PDF must never rescan every event per session.</summary>
    public static Dictionary<string, int> AttemptsBySession(
        IEnumerable<IntegrityEvent> events)
    {
        var map = new Dictionary<string, int>();
        foreach (var e in events)
        {
            if (e.Type != EventTypes.DistractionAttempt
                || e.SessionId is null) continue;
            // GUID ids join in normalised form: an uppercase
            // event id and a lowercase session id are one.
            string key = Validation.NormalizedIdKey(e.SessionId);
            int count = map.GetValueOrDefault(key);
            if (count < DocumentBounds.MaxCounter)
                map[key] = count + 1;
        }
        return map;
    }

    public static ScoreResult FocusScore(
        Session s, IEnumerable<IntegrityEvent> events) =>
        FocusScore(s, DistractionAttemptsFromEvents(events, s.Id));

    public static ScoreResult FocusScore(Session s) =>
        FocusScore(s, Math.Clamp(s.DistractionAttempts, 0, 100000));

    private static ScoreResult FocusScore(Session s, int attemptsFromEvents)
    {
        var deductions = new List<Deduction>();
        int score = 100;

        void Apply(string code, int points, int count)
        {
            if (points <= 0) return;
            deductions.Add(new Deduction(code, points, count));
            score -= points;
        }

        // Counters are clamped before multiplying: a malformed record can
        // never overflow into a negative deduction or a score above 100.
        int late = Math.Clamp(s.LateStartMinutes, 0, 100000);
        int attempts = Math.Clamp(attemptsFromEvents, 0, 100000);
        int overrun = Math.Clamp(s.PauseOverrunMinutes, 0, 100000);
        int breakLate = Math.Clamp(s.BreakLateMinutes, 0, 100000);
        Apply("late_start", Math.Min(15, late), late);
        Apply("distraction_attempt", (int)Math.Min(32L, attempts * 4L), attempts);
        Apply("pause_overrun", (int)Math.Min(10L, overrun * 2L), overrun);
        Apply("break_return_late", (int)Math.Min(10L, breakLate * 2L), breakLate);

        score = Math.Max(0, score);
        // Not completed is capped at 40 (SPEC). Cancelled is capped too:
        // cancelling a missed session must never raise its score, and a
        // cancelled record recomputes to the same figure on import.
        if (s.State is SessionState.Broken or SessionState.Missed
            or SessionState.Cancelled)
        {
            if (score > 40)
            {
                deductions.Add(new Deduction("not_completed_cap", score - 40, 1));
                score = 40;
            }
        }
        return new ScoreResult(score, deductions);
    }

    /// <summary>Facts the integrity score reads, counted from the event log.</summary>
    public sealed record IntegrityFacts(
        int PermissionLost, int ClockChanged, int TrackingGapsOver2Min,
        int DeviceRestarts, int ManualEdits, int ExitRetriesInCooldown);

    public static ScoreResult IntegrityScore(IntegrityFacts f)
    {
        var deductions = new List<Deduction>();
        int score = 100;
        void Apply(string code, int per, int count, int cap = 100)
        {
            count = Math.Clamp(count, 0, 100000);
            if (count <= 0) return;
            // No single integrity item deducts more than its cap (100, and
            // 15 for cooldown retries: -5 each, at most three counted).
            int points = (int)Math.Min((long)cap, (long)per * count);
            deductions.Add(new Deduction(code, points, count));
            score -= points;
        }
        Apply("permission_lost", 25, f.PermissionLost);
        Apply("clock_changed", 25, f.ClockChanged);
        Apply("tracking_gap", 15, f.TrackingGapsOver2Min);
        Apply("device_restarted", 10, f.DeviceRestarts);
        Apply("manual_edit", 10, f.ManualEdits);
        Apply("cooldown_retry", 5, f.ExitRetriesInCooldown, cap: 15);
        return new ScoreResult(Math.Max(0, score), deductions);
    }

    /// <summary>Counts integrity facts for one session from its events.
    /// A tracking_gap event carries its length as "seconds=N" in Detail;
    /// only gaps over 120 seconds are deducted. One absence is never
    /// deducted twice: a tracking_gap explained by a device_restarted
    /// event in [gapStart-5min, gapEnd+5min] is the same absence.
    /// Per SPEC, a tracking gap or a device restart counts only when it
    /// falls in [session start - 5 minutes, session end + 5 minutes];
    /// pass the session to apply that window (events with no session
    /// window known are all counted, for legacy callers).</summary>
    public static IntegrityFacts FactsFromEvents(
        IEnumerable<IntegrityEvent> events, string sessionId, int exitRetriesInCooldown = 0) =>
        FactsFromSessionEvents(
            events.Where(e => Validation.NormalizedIdKey(e.SessionId)
                == Validation.NormalizedIdKey(sessionId)).ToList(),
            exitRetriesInCooldown, windowStartMs: null, windowEndMs: null);

    public static IntegrityFacts FactsFromEvents(
        IEnumerable<IntegrityEvent> events, Session session, int exitRetriesInCooldown = 0) =>
        FactsFromSessionEvents(
            events.Where(e => Validation.NormalizedIdKey(e.SessionId)
                == Validation.NormalizedIdKey(session.Id)).ToList(),
            exitRetriesInCooldown,
            (session.StartedAt ?? session.PlannedStart) - 5 * 60000L,
            SessionWindowEndMs(session));

    /// <summary>Integrity window end: session end + 5 minutes,
    /// and for a session still open (no end yet) the planned
    /// end + 5 — plannedStart + plannedMinutes + 5, never
    /// plannedStart + 5, which would exclude most of the
    /// running session from its own window.</summary>
    public static long SessionWindowEndMs(Session session)
    {
        // A stale EndedAt (before the session even started,
        // or standing on a non-terminal session) must not
        // shrink the window and hide in-session gaps
        // Only a terminal session's plausible
        // end counts; otherwise the planned end stands.
        long start = Math.Max(session.PlannedStart,
            session.StartedAt ?? session.PlannedStart);
        bool endedUsable = session.IsTerminal
            && session.EndedAt is { } ended
            && ended >= session.PlannedStart
            && (session.StartedAt is null
                || ended >= session.StartedAt.Value);
        long end = endedUsable
            ? session.EndedAt!.Value
            : start + Math.Clamp(session.PlannedMinutes, 0, 100000)
                * 60000L;
        return end + 5 * 60000L;
    }

    /// <summary>Same count over one session's already-grouped events, so
    /// whole-document validation stays linear instead of rescanning the
    /// log per session.</summary>
    public static IntegrityFacts FactsFromSessionEvents(
        IReadOnlyList<IntegrityEvent> mine, int exitRetriesInCooldown = 0,
        long? windowStartMs = null, long? windowEndMs = null)
    {
        bool InWindow(long at) =>
            (windowStartMs is null || at >= windowStartMs.Value)
            && (windowEndMs is null || at <= windowEndMs.Value);
        // One interpretation (unified): a restart explains a gap
        // only where the explanation window [gapStart-5min,
        // gapEnd+5min] intersects the session window itself, so a
        // restart far outside the session never explains an
        // absence inside it, and one absence is never deducted
        // twice.
        var restartTimes = mine
            .Where(e => e.Type == EventTypes.DeviceRestarted)
            .Select(e => e.At).OrderBy(at => at).ToList();
        int permission = 0, clock = 0, gaps = 0, restarts = 0, edits = 0;
        foreach (var e in mine)
        {
            switch (e.Type)
            {
                case EventTypes.PermissionLost: permission++; break;
                case EventTypes.ClockChanged: clock++; break;
                case EventTypes.DeviceRestarted:
                    if (InWindow(e.At)) restarts++;
                    break;
                case EventTypes.ManualEdit: edits++; break;
                case EventTypes.TrackingGap:
                    long seconds = ParseDetailSeconds(e.Detail);
                    if (seconds <= 120) break;
                    long gapStart = e.At - seconds * 1000L;
                    // The gap interval itself must overlap the window.
                    if ((windowStartMs is not null && e.At < windowStartMs.Value)
                        || (windowEndMs is not null
                            && gapStart > windowEndMs.Value)) break;
                    long explainLo = Math.Max(gapStart - 5 * 60000L,
                        windowStartMs ?? long.MinValue);
                    long explainHi = Math.Min(e.At + 5 * 60000L,
                        windowEndMs ?? long.MaxValue);
                    int idx = restartTimes.BinarySearch(explainLo);
                    if (idx < 0) idx = ~idx;
                    bool sameAbsenceAsRestart = idx < restartTimes.Count
                        && restartTimes[idx] <= explainHi;
                    if (!sameAbsenceAsRestart) gaps++;
                    break;
            }
        }
        // Cooldown retries are counted from the marker events the gate
        // logs (as on Android), or from the request timing, whichever
        // the record supports more of.
        int markerRetries = mine.Count(e =>
            e.Type == EventTypes.ExitRequested
            && e.Detail is "kind=cooldown_retry" or "cooldown_retry");
        return new IntegrityFacts(permission, clock, gaps, restarts, edits,
            Math.Clamp(Math.Max(markerRetries, exitRetriesInCooldown), 0, 100000));
    }

    /// <summary>Gap detail seconds, clamped to a week so a hostile or
    /// corrupt detail cannot overflow the window arithmetic.</summary>
    public const long MaxGapSeconds = 7L * 24 * 3600;

    public static long ParseDetailSeconds(string detail)
    {
        // Strict canonical gap only: a non-canonical detail
        // (leading zeros, extra segments, spaces, comma form)
        // earns no deduction. Legacy/append normalisation is
        // what turns such a detail canonical before scoring.
        if (!IntegrityLog.IsCanonicalDetail(
                EventTypes.TrackingGap, detail ?? ""))
            return 0;
        long sec = long.Parse((detail ?? "")["seconds=".Length..],
            System.Globalization.CultureInfo.InvariantCulture);
        return Math.Clamp(sec, 0, MaxGapSeconds);
    }
    /// <summary>Computes both scores for a closing session and stores them.</summary>
    public static (ScoreResult Focus, ScoreResult Integrity) CloseScores(
        Session s, IEnumerable<IntegrityEvent> events, int exitRetriesInCooldown = 0)
    {
        var eventList = events as IReadOnlyList<IntegrityEvent>
            ?? events.ToList();
        var focus = FocusScore(s, eventList);
        var integrity = IntegrityScore(FactsFromEvents(eventList, s, exitRetriesInCooldown));
        s.FocusScore = focus.Score;
        s.IntegrityScore = integrity.Score;
        return (focus, integrity);
    }
}
