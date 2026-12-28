using System.Security.Cryptography;
using System.Text;

namespace DjnProctor.Core;

public static class EventTypes
{
    public const string SessionScheduled = "session_scheduled";
    public const string CheckinStarted = "checkin_started";
    public const string SessionStarted = "session_started";
    public const string SessionLocked = "session_locked";
    public const string DistractionAttempt = "distraction_attempt";
    public const string PauseStarted = "pause_started";
    public const string PauseEnded = "pause_ended";
    public const string BreakStarted = "break_started";
    public const string BreakEnded = "break_ended";
    public const string BreakReturnLate = "break_return_late";
    public const string ExitRequested = "exit_requested";
    public const string ExitRejected = "exit_rejected";
    public const string ExitApproved = "exit_approved";
    public const string SessionCompleted = "session_completed";
    public const string SessionBroken = "session_broken";
    public const string SessionMissed = "session_missed";
    public const string SessionCancelled = "session_cancelled";
    public const string SessionRescheduled = "session_rescheduled";
    public const string PermissionLost = "permission_lost";
    public const string ClockChanged = "clock_changed";
    public const string DeviceRestarted = "device_restarted";
    public const string TrackingGap = "tracking_gap";
    public const string ManualEdit = "manual_edit";
    public const string DataExported = "data_exported";
    public const string DataImported = "data_imported";
    public const string AiLinked = "ai_linked";
    public const string AiUnlinked = "ai_unlinked";
    public const string EmergencyBypass = "emergency_bypass";

    public static IReadOnlySet<string> All { get; } = new HashSet<string>
    {
        SessionScheduled, CheckinStarted, SessionStarted, SessionLocked,
        DistractionAttempt, PauseStarted, PauseEnded, BreakStarted, BreakEnded,
        BreakReturnLate, ExitRequested, ExitRejected, ExitApproved,
        SessionCompleted, SessionBroken, SessionMissed, SessionCancelled,
        SessionRescheduled, PermissionLost, ClockChanged, DeviceRestarted,
        TrackingGap, ManualEdit, DataExported, DataImported, AiLinked,
        AiUnlinked, EmergencyBypass,
    };
}

/// <summary>Append-only integrity log. hash = SHA-256(prevHash ‖ canonical
/// event). Verified on open; a broken chain is reported, never silently
/// repaired. The log makes tampering visible; it does not claim to make it
/// impossible for a device owner with admin rights.</summary>
public sealed class IntegrityLog
{
    public static readonly string GenesisHash = new('0', 64);

    private readonly List<IntegrityEvent> _events;
    public IReadOnlyList<IntegrityEvent> Events => _events;

    public IntegrityLog(List<IntegrityEvent> events) => _events = events;

    /// <summary>Append that refuses cleanly at the event ceiling
    /// instead of throwing: guards and acknowledgements use this so
    /// a full log never crashes the action it was recording.</summary>
    /// <summary>Event reserve, unified with Android: ordinary
    /// events stop 16 short of the ceiling, essential ones 4
    /// short, and terminal/emergency events may use the final
    /// slots — an emergency record never drops because
    /// distraction/manual events filled the log.</summary>
    public bool CanAppend(string type, string? detail = null,
        bool hasLiveSession = false)
    {
        // Reserve table unified with Android canAppendEvent
        // (MAX = 100,000; an event may append while the count
        // is below its limit):
        //   emergency_bypass            MAX-1 (its
        //                               session_broken pair
        //                               still fits)
        //   terminal session event      MAX
        //   anchor acknowledgement      MAX-4 while a session
        //                               is live, else MAX --
        //                               it never consumes the
        //                               closing slots (at
        //                               99,998 live it refuses,
        //                               so the emergency pair
        //                               and closing events
        //                               still fit)
        //   break_started               MAX-4
        //   pause_started, break_ended,
        //   code attempt/reissue marker MAX-3
        //   pause_ended, break_return_late,
        //   exit_approved/rejected      MAX-2
        //   ordinary event              MAX-16
        int max = DocumentBounds.MaxEvents;
        if (_events.Count >= max) return false;
        if (type == EventTypes.EmergencyBypass)
            return _events.Count < max - 1;
        if (type is EventTypes.SessionCompleted
                or EventTypes.SessionBroken
                or EventTypes.SessionCancelled
                or EventTypes.SessionMissed)
            return true;
        bool anchorAck = type == EventTypes.ManualEdit
            && detail is not null
            && detail.StartsWith("anchor_acknowledged=",
                StringComparison.Ordinal);
        if (anchorAck)
            return hasLiveSession
                ? _events.Count < max - 4
                : _events.Count < max;
        bool codeMarker = type == EventTypes.ExitRequested
            && detail is not null
            && (detail.StartsWith("kind=code_attempt;",
                    StringComparison.Ordinal)
                || detail.StartsWith("code_attempt;",
                    StringComparison.Ordinal)
                || detail.StartsWith("kind=code_reissued;",
                    StringComparison.Ordinal));
        int reserveAfter = type switch
        {
            EventTypes.BreakStarted => 4,
            EventTypes.PauseStarted => 3,
            EventTypes.BreakEnded => 3,
            EventTypes.PauseEnded => 2,
            EventTypes.BreakReturnLate => 2,
            EventTypes.ExitApproved => 2,
            EventTypes.ExitRejected => 2,
            _ => codeMarker ? 3 : 16,
        };
        return _events.Count < max - reserveAfter;
    }

    public bool TryAppend(string type, long atMs, string? sessionId = null,
        string detail = "", bool hasLiveSession = false)
    {
        if (!CanAppend(type, detail, hasLiveSession)) return false;
        try { Append(type, atMs, sessionId, detail); return true; }
        catch (InvalidDataException) { return false; }
    }

    public IntegrityEvent Append(string type, long atMs, string? sessionId = null, string detail = "")
    {
        if (!EventTypes.All.Contains(type))
            throw new ArgumentException($"Unknown event type '{type}'.", nameof(type));
        // The log never grows past the document ceiling by ordinary
        // use; hitting it is a loud failure, not a corrupt document.
        if (_events.Count >= DocumentBounds.MaxEvents)
            throw new InvalidDataException(
                "Integrity log is at its size ceiling.");
        detail = CanonicalDetailForAppend(type, detail);
        // Session id canonicalises exactly as Verify
 // Demands: unified trim, any GUID
        // spelling prints lowercase D, and a non-canonical
        // id (spaces, pipe, newline, bidi, noncharacter,
        // U+2028, overlong) becomes null instead of
        // minting an event its own log then fails.
        sessionId = Validation.TrimUnified(sessionId);
        if (sessionId.Length == 0) sessionId = null;
        else if (Validation.IsGuidSpelling(sessionId))
            sessionId = Validation.NormalizedIdKey(sessionId);
        else if (!IsCanonicalId(sessionId))
            sessionId = null;
        atMs = Math.Clamp(atMs, 0, DocumentBounds.MaxTimestampMs);
        var last = _events.Count > 0 ? _events[^1] : null;
        // Event times never run backwards in our own log: a
        // wall clock turned back clamps to the last event, so
        // strict import's non-decreasing rule always holds.
        if (last is not null && atMs < last.At) atMs = last.At;
        var e = new IntegrityEvent
        {
            // Seq is the position in the log, never last+1:
            // a broken/imported log whose last seq repeats or
            // Jumps cannot mint a duplicate seq.
            Seq = _events.Count + 1,
            At = atMs,
            Type = type,
            SessionId = sessionId,
            Detail = detail,
            PrevHash = last?.Hash ?? GenesisHash,
        };
        e.Hash = ComputeHash(e);
        _events.Add(e);
        return e;
    }

    /// <summary>Detail is short and factual: key=value pairs only, capped in
    /// length, no newlines. User free text never enters the log.</summary>
    public static string SanitizeDetail(string detail)
    {
        detail = Validation.TrimUnified(Validation.StripBidi(detail ?? ""));
        // Grapheme-safe cap: never end with a base character
        // separated from its combining mark.
        return TextUtil.TruncateSafe(detail, 120);
    }

    private static bool DetailInt(string v, long lo, long hi)
    {
        if (v.Length == 0 || (v.Length > 1 && v[0] == '0')
            || !v.All(char.IsAsciiDigit)) return false;
        return long.TryParse(v,
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out long n)
            && n >= lo && n <= hi;
    }

    private static bool IsCanonicalId(string? id) =>
        id is { Length: >= 1 and <= 128 }
        && char.IsAsciiLetterOrDigit(id[0])
        && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-')
        // A GUID req=/from= prints lowercase D only: N/B/P
        // spellings are the same GUID and not canonical.
        && !(Validation.NormalizedIdKey(id) != id
            && (Guid.TryParseExact(id, "D", out _)
                || Guid.TryParseExact(id, "N", out _)
                || Guid.TryParseExact(id, "B", out _)
                || Guid.TryParseExact(id, "P", out _)));

    /// <summary>Canonical event detail, unified on both platforms:
    /// semicolon-separated key=value segments with small enum values,
    /// no spaces, commas, bidi or control characters. Import accepts
    /// exactly this form; export converts the known legacy forms
    /// (see <see cref="CanonicalizeLegacyDetail"/>) and refuses the
    /// rest with a report instead of silently rewriting history.</summary>
    public static bool IsCanonicalDetail(string type, string detail)
    {
        if (detail is null || detail.Length > 120) return false;
        if (detail != SanitizeDetail(detail)
            || Validation.HasBidiOrControl(detail)) return false;
        // The one space-bearing canonical form is a distraction
        // app image name ("app=my app.exe"); every other detail
        // is space-free key=value.
        bool appDetail = type == EventTypes.DistractionAttempt
            && detail.StartsWith("app=", StringComparison.Ordinal);
        // A comma inside an app image name ("app=my,app.exe")
        // is canonical, exactly like its space; every other
        // detail stays comma-free.
        if ((detail.Contains(',') && !appDetail)
            || (detail.Contains(' ') && !appDetail)
            || detail.Contains('|') || detail.Contains('\\')) return false;
        string d = detail;
        switch (type)
        {
            case EventTypes.SessionStarted:
                return d.StartsWith("late=", StringComparison.Ordinal)
                    && DetailInt(d[5..], 0, 100000);
            case EventTypes.PauseStarted:
                return d.StartsWith("reason=", StringComparison.Ordinal)
                    && d[7..] is "water" or "bathroom" or "prayer"
                        or "stretch" or "other";
            case EventTypes.PauseEnded:
            {
                var parts = d.Split(';');
                return parts.Length is 1 or 2
                    && parts[0].StartsWith("minutes=", StringComparison.Ordinal)
                    && DetailInt(parts[0][8..], 0, 100000)
                    && (parts.Length == 1
                        || (parts[1].StartsWith("over=", StringComparison.Ordinal)
                            && DetailInt(parts[1][5..], 1, 100000)));
            }
            case EventTypes.BreakStarted:
                return d.StartsWith("block=", StringComparison.Ordinal)
                    && DetailInt(d[6..], 1, 100000);
            case EventTypes.BreakEnded:
            case EventTypes.BreakReturnLate:
                return d.StartsWith("minutes=", StringComparison.Ordinal)
                    && DetailInt(d[8..], 0, 100000);
            case EventTypes.TrackingGap:
                return d.StartsWith("seconds=", StringComparison.Ordinal)
                    && DetailInt(d[8..], 0, Scoring.MaxGapSeconds);
            case EventTypes.DistractionAttempt:
                if (d is "kind=app_too_long" or "kind=site_too_long")
                    return true;
                if (d.StartsWith("app=", StringComparison.Ordinal))
                    return Validation.IsCanonicalAppEntry(d[4..]);
                if (d.StartsWith("site=", StringComparison.Ordinal))
                    // www, uppercase, and trailing-dot forms
                    // are not canonical detail; they fold to
                    // the bare site key on append/legacy.
                    return Validation.IsBareDomain(d[5..])
                        && d[5..] == Validation.SiteKey(d[5..]);
                return false;
            case EventTypes.ExitRequested:
            {
                if (d == "kind=cooldown_retry") return true;
                if (d.StartsWith("category=", StringComparison.Ordinal))
                    return d[9..] is "health" or "family" or "work_urgent"
                        or "technical" or "other";
                var parts = d.Split(';');
                // A reissued code resets that request's derived
                // attempt counter: exactly
                // kind + a canonical req id, nothing else.
                if (parts.Length == 2
                    && parts[0] == "kind=code_reissued")
                    return parts[1].StartsWith("req=",
                            StringComparison.Ordinal)
                        && IsCanonicalId(parts[1][4..]);
                return parts.Length == 4 && parts[0] == "kind=code_attempt"
                    && parts[1].StartsWith("req=", StringComparison.Ordinal)
                    && IsCanonicalId(parts[1][4..])
                    && parts[2].StartsWith("result=", StringComparison.Ordinal)
                    && parts[2][7..] is "ok" or "wrong_code" or "already_used"
                        or "no_expiry" or "expired" or "attempts_exhausted"
                        or "not_approved" or "locked" or "invalid"
                    && parts[3].StartsWith("attempt=", StringComparison.Ordinal)
                    && DetailInt(parts[3][8..], 1, 100000);
            }
            case EventTypes.ExitApproved:
            case EventTypes.ExitRejected:
            {
                if (type == EventTypes.ExitRejected
                    && d is "reason=session_closed"
                        or "reason=pending_interrupted") return true;
                var parts = d.Split(';');
                return parts.Length == 2
                    && parts[0].StartsWith("score=", StringComparison.Ordinal)
                    && DetailInt(parts[0][6..], 0, 100)
                    && parts[1].StartsWith("by=", StringComparison.Ordinal)
                    && parts[1][3..] is "local" or "ai:openai-compatible"
                        or "ai:anthropic" or "ai:gemini";
            }
            case EventTypes.SessionScheduled:
                return d is "source=manual" or "source=rule"
                    or "source=recovery";
            case EventTypes.SessionRescheduled:
                return d.StartsWith("from=", StringComparison.Ordinal)
                    && IsCanonicalId(d[5..]);
            case EventTypes.SessionCancelled:
                return d.Length == 0 || d == "reason=rule_changed";
            case EventTypes.PermissionLost:
                return d.StartsWith("kind=", StringComparison.Ordinal)
                    && d[5..] is "accessibility" or "dnd"
                        or "dnd_filter_changed" or "device_admin"
                        or "overlay_failed" or "hosts_removed"
                        or "hosts_block_failed" or "hosts_not_applied";
            case EventTypes.ClockChanged:
                return d is "kind=time" or "kind=timezone";
            case EventTypes.ManualEdit:
                return d is "kind=outcome" or "kind=fresh_start"
                    || (d.StartsWith("live_attempt=", StringComparison.Ordinal)
                        && d[13..].Length > 0
                        && d[13..].All(c => c is >= 'a' and <= 'z'
                            or >= '0' and <= '9' or '_'))
                    || (d.StartsWith("anchor_acknowledged=",
                            StringComparison.Ordinal)
                        && d[20..].Length > 0
                        && d[20..].All(c => c is >= 'a' and <= 'z'
                            or >= '0' and <= '9' or '_'));
            case EventTypes.DataExported:
            {
                // A pending export carries its
                // id so finishing it is idempotent; the id is a
                // canonical id (a GUID prints lowercase) or the
                // detail is not canonical at all.
                var parts = d.Split(';');
                return parts.Length is 1 or 2
                    && parts[0] is "format=backup" or "format=csv"
                        or "format=pdf"
                    && (parts.Length == 1
                        || (parts[1].StartsWith("id=",
                                StringComparison.Ordinal)
                            && IsCanonicalId(parts[1][3..])));
            }
            case EventTypes.AiLinked:
                return d is "provider=openai-compatible"
                    or "provider=anthropic" or "provider=gemini";
            default:
                // checkin_started, session_locked, session_completed,
                // session_broken, session_missed, device_restarted,
                // emergency_bypass, data_imported, ai_unlinked.
                return EventTypes.All.Contains(type) && d.Length == 0;
        }
    }

    /// <summary>Pending exit requests left by a dead process
    /// stand as rejections, recorded exactly once however the
    /// session id is spelled. Converts pending-decision to
    /// pending_interrupted in place and returns the requests
    /// still missing their rejection event: grouping and the
    /// recorded-event count both judge by NormalizedIdKey, so
    /// an uppercase/braced/N-form SessionId beside a canonical
    /// event (or the reverse) is one identity, never a fresh
    /// rejection on every load. The caller appends one
    /// exit_rejected reason=pending_interrupted event per
    /// returned request, under the normalised session id.</summary>
    public static List<ExitRequest>
        PendingExitsNeedingRejectionEvent(DataDocument doc)
    {
        foreach (var r in doc.ExitRequests.Where(
                     r => r.Reasons.Count == 1
                         && r.Reasons[0] == "pending-decision"))
            r.Reasons = new List<string>
                { "pending_interrupted" };
        var pending = doc.ExitRequests.Where(
            r => r.Reasons.Count == 1
                && r.Reasons[0] == "pending_interrupted"
                && r.Decision == ExitDecision.Rejected).ToList();
        var needed = new List<ExitRequest>();
        foreach (var group in pending.GroupBy(
                     r => Validation.NormalizedIdKey(r.SessionId)))
        {
            int recorded = doc.Events.Count(e =>
                e.Type == EventTypes.ExitRejected
                && Validation.NormalizedIdKey(e.SessionId)
                    == group.Key
                && e.Detail == "reason=pending_interrupted");
            needed.AddRange(group.Skip(recorded));
        }
        return needed;
    }

    /// <summary>Known legacy detail forms converted losslessly to the
    /// canonical key=value form on export (and on append, for any
    /// legacy caller). Null when no conversion applies; import stays
    /// strict and never calls this.</summary>
    public static string? CanonicalizeLegacyDetail(string type, string detail)
    {
        if (Validation.IsBlankUnified(detail))
        {
            // Legacy empty detail takes the type's neutral
            // default, exactly as append does (Android).
            // Whitespace-only and format-only spellings
            // (a soft hyphen, a zero-width mark) are the
            // same empty detail: pause_ended records
            // minutes=0, never an unconvertible null.
            string fallback = NeutralDefaultDetail(type);
            // Empty-default types: empty is already
            // canonical, no legacy conversion (null).
            return fallback.Length > 0
                && IsCanonicalDetail(type, fallback)
                ? fallback : null;
        }
        // Already canonical stands as itself (Android): a wide
        // conversion must never strip a segment it does not
        // model, such as an export id or a reissue req.
        if (IsCanonicalDetail(type, SanitizeDetail(detail)))
            return null;
        string? candidate = WideLegacyDetail(type, detail)
            ?? CanonicalizeLegacyDetailCore(type, detail);
        // Legacy result is canonical or nothing, always.
        return candidate is not null
            && IsCanonicalDetail(type, candidate) ? candidate : null;
    }

    private static long? SaturatingNumber(string? v)
    {
        if (string.IsNullOrWhiteSpace(v)) return null;
        v = v.Trim();
        bool neg = v.StartsWith('-');
        string digits = neg ? v[1..] : v;
        if (digits.Length == 0
            || !digits.All(char.IsAsciiDigit)) return null;
        string trimmed = digits.TrimStart('0');
        if (trimmed.Length > 18)
            return neg ? long.MinValue : long.MaxValue;
        long n = trimmed.Length == 0 ? 0 : long.Parse(trimmed,
            System.Globalization.CultureInfo.InvariantCulture);
        return neg ? -n : n;
    }

    private static string NormKey(string k) =>
        k.Trim().ToLowerInvariant().Replace('-', '_')
            .Replace(" ", "");
    private static string NormEnum(string v) =>
        v.Trim().ToLowerInvariant().Replace('-', '_')
            .Replace(" ", "_");
    private static string FmtNum(long n) => n.ToString(
        System.Globalization.CultureInfo.InvariantCulture);
    private static string LowerGuidText(string v) =>
        Validation.IsGuidSpelling(v.Trim())
            ? Validation.NormalizedIdKey(v.Trim()) : v.Trim();

    /// <summary>req=/from=/id= detail segments carrying a
    /// GUID in any spelling print lowercase D; every other
    /// segment stands exactly as written.</summary>
    public static string NormalizeGuidDetail(string detail)
    {
        if (string.IsNullOrEmpty(detail)
            || (!detail.Contains("req=")
                && !detail.Contains("from=")
                && !detail.Contains("id=")))
            return detail ?? "";
        var parts = detail.Split(';');
        for (int i = 0; i < parts.Length; i++)
            foreach (string key in new[] { "req=", "from=", "id=" })
                // Padding after '=' ("req= <guid>") is not
                // part of the id: it drops and the GUID
                // prints lowercase D, as on Android.
                if (parts[i].StartsWith(key,
                        StringComparison.Ordinal)
                    && Validation.IsGuidSpelling(
                        parts[i][key.Length..].Trim()))
                    parts[i] = key + Validation.NormalizedIdKey(
                        parts[i][key.Length..].Trim());
        return string.Join(";", parts);
    }

    /// <summary>Wide legacy conversion as Java: segment keys
    /// and values case/hyphen-fold, comma or semicolon
    /// segments, extra segments ignored, numeric values parse
    /// signed/saturating and clamp to canonical ranges.</summary>
    /// <summary>Legacy separator spellings:
    /// Arabic and fullwidth semicolon/comma/equals/colon in
    /// segment positions fold to the ASCII separators the
    /// converters split on. A distraction app name keeps its
    /// own characters: only its key separator folds.</summary>
    private static string NormalizeLegacySeparators(
        string type, string detail)
    {
        // NEL / line / paragraph separators are segment
        // separators in every legacy form (Android union):
        // they can never stand inside a canonical detail,
        // a distraction app name included. Replaced before
        // sanitising, which would flatten them to spaces.
        string d = SanitizeDetail((detail ?? "")
            .Replace('\u0085', ';').Replace('\u2028', ';')
            .Replace('\u2029', ';'));
        if (type == EventTypes.DistractionAttempt)
        {
            int eq = d.IndexOf('=');
            int fullEq = d.IndexOf('\uFF1D');
            if (fullEq >= 0 && (eq < 0 || fullEq < eq))
                d = d[..fullEq] + "=" + d[(fullEq + 1)..];
            return d;
        }
        return d.Replace('\u061B', ';').Replace('\u060C', ',')
            .Replace('\uFF1B', ';').Replace('\uFF0C', ',')
            .Replace('\uFF1D', '=').Replace('\uFF1A', ':');
    }

    private static string? WideLegacyDetail(string type, string detail)
    {
        string d = NormalizeLegacySeparators(type, detail);
        if (type == EventTypes.DistractionAttempt)
        {
            string head = d.Split(';')[0].Trim();
            if (head.StartsWith("app=", StringComparison.OrdinalIgnoreCase))
            {
                string? app = CanonicalAppDetail(head[4..].Trim());
                return app is not null ? "app=" + app
                    : "kind=app_too_long";
            }
            if (head.StartsWith("site=", StringComparison.OrdinalIgnoreCase))
            {
                string site = Validation.NormalizeSiteInput(
                    head[5..].Trim());
                return Validation.IsBareDomain(site)
                    ? "site=" + site : "kind=site_too_long";
            }
            string bareKind = NormEnum(head.StartsWith("kind=",
                StringComparison.OrdinalIgnoreCase) ? head[5..] : head);
            return bareKind is "app_too_long" or "site_too_long"
                ? "kind=" + bareKind : null;
        }
        var map = new Dictionary<string, string>();
        var counts = new Dictionary<string, int>();
        var rawCounts = new Dictionary<string, int>();
        foreach (var seg in d.Split(';', ','))
        {
            int eq = seg.IndexOf('=');
            if (eq <= 0) continue;
            string key = NormKey(seg[..eq]);
            rawCounts[key] = rawCounts.GetValueOrDefault(key) + 1;
            key = key switch
            {
                "late_minutes" or "lateminutes" => "late",
                "overrun" or "over_minutes" => "over",
                "gap" or "gap_seconds" => "seconds",
                "mins" or "minute" => "minutes",
                "request" or "request_id" => "req",
                "attempts" => "attempt",
                _ => key,
            };
            counts[key] = counts.GetValueOrDefault(key) + 1;
            if (!map.ContainsKey(key))
                map[key] = seg[(eq + 1)..].Trim();
        }
        long? Num(string key) => map.TryGetValue(key, out var v)
            ? SaturatingNumber(v) : null;
        string? Clamped(string key, long lo, long hi) =>
            Num(key) is { } n
                ? key + "=" + FmtNum(Math.Clamp(n, lo, hi)) : null;
        string bare = NormEnum(d);
        switch (type)
        {
            case EventTypes.SessionStarted:
                return Clamped("late", 0, 100000);
            case EventTypes.PauseStarted:
            {
                // A bare reason stands as the first segment:
                // "water;seconds=300" is reason=water, as on
                // Android, never a null legacy conversion.
                string first = NormEnum(d.Split(';', ',')[0]);
                string v = map.TryGetValue("reason", out var r)
                    ? NormEnum(r) : first;
                return v is "water" or "bathroom" or "prayer"
                    or "stretch" or "other" ? "reason=" + v : null;
            }
            case EventTypes.PauseEnded:
            {
                string? head = Clamped("minutes", 0, 100000);
                if (head is null) return null;
                long over = Num("over") ?? 0;
                return over > 0
                    ? head + ";over="
                        + FmtNum(Math.Clamp(over, 1, 100000))
                    : head;
            }
            case EventTypes.BreakStarted:
                return Clamped("block", 1, 100000)
                    ?? (d.Length == 0 ? "block=1" : null);
            case EventTypes.BreakEnded:
            case EventTypes.BreakReturnLate:
                return Clamped("minutes", 0, 100000);
            case EventTypes.TrackingGap:
                // The same alias twice refuses legacy; mixed
                // aliases take the first occurring one, as on
                // Android (gap=121;gap_seconds=5 is 121).
                return rawCounts.GetValueOrDefault("seconds") > 1
                    || rawCounts.GetValueOrDefault("gap") > 1
                    || rawCounts.GetValueOrDefault("gap_seconds") > 1
                    ? null
                    : Clamped("seconds", 0, Scoring.MaxGapSeconds);
            case EventTypes.ExitRequested:
            {
                string kind = map.TryGetValue("kind", out var k)
                    ? NormEnum(k) : "";
                if (kind == "cooldown_retry"
                    || bare == "cooldown_retry")
                    return "kind=cooldown_retry";
                if (kind == "code_reissued")
                {
                    // A reissue without a canonical req converts
                    // to nothing, never to a bare reset.
                    if (!map.TryGetValue("req", out var reReq))
                        return null;
                    string reqId = LowerGuidText(reReq);
                    return IsCanonicalId(reqId)
                        ? "kind=code_reissued;req=" + reqId : null;
                }
                if (kind is "code_attempt" or "codeattempt"
                    || map.ContainsKey("req"))
                {
                    if (!map.TryGetValue("req", out var req)
                        || !map.TryGetValue("result", out var res))
                        return null;
                    string result = NormEnum(res).Replace("_", "")
                        switch
                        {
                            "ok" => "ok",
                            "wrongcode" => "wrong_code",
                            "alreadyused" => "already_used",
                            "noexpiry" => "no_expiry",
                            "expired" => "expired",
                            "attemptsexhausted" =>
                                "attempts_exhausted",
                            "notapproved" => "not_approved",
                            "locked" => "locked",
                            "invalid" => "invalid",
                            _ => "",
                        };
                    if (result.Length == 0) return null;
                    if (Num("attempt") is not { } attemptRaw)
                        return null;
                    long attempt = Math.Clamp(
                        attemptRaw, 1, 100000);
                    return "kind=code_attempt;req="
                        + LowerGuidText(req) + ";result=" + result
                        + ";attempt=" + FmtNum(attempt);
                }
                string cat = map.TryGetValue("category", out var c)
                    ? NormEnum(c) : bare;
                cat = cat switch
                {
                    "workurgent" => "work_urgent",
                    _ => cat,
                };
                return cat is "health" or "family" or "work_urgent"
                    or "technical" or "other"
                    ? "category=" + cat : null;
            }
            case EventTypes.ExitApproved:
            case EventTypes.ExitRejected:
            {
                if (type == EventTypes.ExitRejected
                    && map.TryGetValue("reason", out var reason)
                    && NormEnum(reason) is "session_closed"
                        or "pending_interrupted"
                        or "pending_decision"
                        or "pending_exit_interrupted")
                    return "reason=" + (NormEnum(reason)
                        == "session_closed"
                        ? "session_closed"
                        : "pending_interrupted");
                if (type == EventTypes.ExitRejected
                    && bare is "pending_decision"
                        or "pending_exit_interrupted"
                        or "pending_interrupted"
                        or "reason=pending_decision"
                        or "reason=pending_exit_interrupted"
                        or "reason=pending_interrupted")
                    return "reason=pending_interrupted";
                string? head = Clamped("score", 0, 100);
                if (head is null) return null;
                string by = map.TryGetValue("by", out var b)
                    ? b.Trim().ToLowerInvariant() : "local";
                if (by.StartsWith("ai:", StringComparison.Ordinal)
                    && by[3..] is not ("openai-compatible"
                        or "anthropic" or "gemini"))
                    by = "local";
                if (by is not ("local" or "ai:openai-compatible"
                        or "ai:anthropic" or "ai:gemini"))
                    by = "local";
                return head + ";by=" + by;
            }
            case EventTypes.SessionScheduled:
            {
                string v = map.TryGetValue("source", out var src)
                    ? NormEnum(src) : bare;
                if (v is "manual" or "rule" or "recovery")
                    return "source=" + v;
                // Android union: scheduled/generated spellings
                // and a timestamp-like detail (epoch or ISO
                // date) came from rule generation.
                if (v is "scheduled" or "generated"
                        or "rule_generated")
                    return "source=rule";
                bool timestampLike =
                    (d.Length >= 10
                        && d.All(char.IsAsciiDigit))
                    || (d.Length >= 10
                        && d[..4].All(char.IsAsciiDigit)
                        && d[4] == '-'
                        && d[5..7].All(char.IsAsciiDigit)
                        && d[7] == '-'
                        && d[8..10].All(char.IsAsciiDigit));
                return timestampLike ? "source=rule" : null;
            }
            case EventTypes.SessionRescheduled:
                return map.TryGetValue("from", out var from)
                    ? "from=" + LowerGuidText(from) : null;
            case EventTypes.SessionCancelled:
            {
                string v = map.TryGetValue("reason", out var r)
                    ? NormEnum(r) : bare;
                return v == "rule_changed"
                    ? "reason=rule_changed"
                    : v is "" or "during_checkin" or "after_missed"
                        ? "" : null;
            }
            case EventTypes.PermissionLost:
            {
                string v = map.TryGetValue("kind", out var k)
                    ? NormEnum(k) : bare;
                // Android union aliases.
                v = v switch
                {
                    "hosts" or "hosts_file" => "hosts_removed",
                    "accessibility_lost" => "accessibility",
                    "dnd_lost" => "dnd",
                    "overlay" => "overlay_failed",
                    _ => v,
                };
                return v is "accessibility" or "dnd"
                    or "dnd_filter_changed" or "device_admin"
                    or "overlay_failed" or "hosts_removed"
                    or "hosts_block_failed" or "hosts_not_applied"
                    ? "kind=" + v : null;
            }
            case EventTypes.ClockChanged:
            {
                // Android union: a drift segment or spelling
                // is a time change; tz/time_zone is timezone.
                if (map.ContainsKey("drift_sec")
                    || map.ContainsKey("drift")
                    || bare is "drift" or "kind=drift")
                    return "kind=time";
                string v = map.TryGetValue("kind", out var k)
                    ? NormEnum(k) : bare;
                if (v is "tz" or "time_zone") v = "timezone";
                if (v == "drift") return "kind=time";
                return v is "time" or "timezone"
                    ? "kind=" + v : null;
            }
            case EventTypes.ManualEdit:
            {
                if (map.TryGetValue("live_attempt", out var live))
                {
                    string v = NormEnum(live);
                    return v.Length > 0 && v.All(ch =>
                        ch is >= 'a' and <= 'z' or >= '0' and <= '9'
                            or '_')
                        ? "live_attempt=" + v : null;
                }
                if (map.TryGetValue("anchor_acknowledged",
                        out var anchor))
                {
                    string v = NormEnum(anchor);
                    return v.Length > 0
                        ? "anchor_acknowledged=" + v : null;
                }
                string kind = map.TryGetValue("kind", out var k)
                    ? NormEnum(k) : bare;
                return kind is "outcome" or "fresh_start"
                    ? "kind=" + kind
                    : kind is "" or "outcome_note"
                        ? "kind=outcome" : null;
            }
            case EventTypes.DataExported:
            {
                string v = map.TryGetValue("format", out var f)
                    ? NormEnum(f) : bare;
                string? format = v is "backup" or "csv" or "pdf"
                    ? v : null;
                if (format is null)
                {
                    string lower = d.ToLowerInvariant();
                    format = lower.EndsWith(".csv") ? "csv"
                        : lower.EndsWith(".pdf") ? "pdf"
                        : lower.EndsWith(".djnproctor")
                            ? "backup" : null;
                }
                if (format is null) return null;
                // A canonical export id survives conversion (a
                // GUID folds lowercase); a malformed one drops
                // with the legacy form, as on Android.
                if (map.TryGetValue("id", out var rawId))
                {
                    string id = LowerGuidText(rawId);
                    if (IsCanonicalId(id))
                        return "format=" + format + ";id=" + id;
                }
                return "format=" + format;
            }
            case EventTypes.AiLinked:
            {
                string v = map.TryGetValue("provider", out var pr)
                    ? pr.Trim().ToLowerInvariant() : bare;
                return v is "openai-compatible" or "anthropic"
                    or "gemini" ? "provider=" + v : null;
            }
            case EventTypes.DataImported:
                // Android union (the hyphen spelling already
                // converts in the core form below).
                return bare is "backup_imported" or "imported"
                    ? "" : null;
            case EventTypes.AiUnlinked:
                return bare is "link_failed_rolled_back"
                        or "unlinked"
                    ? "" : null;
            default:
                return d.Length == 0
                    && EventTypes.All.Contains(type) ? "" : null;
        }
    }

    private static string? CanonicalizeLegacyDetailCore(string type, string detail)
    {
        if (detail is null) return null;
        string d = NormalizeLegacySeparators(type, detail);
        // exit_rejected reason segment wins amid extra
        // segments, and legacy numeric details print without
        // leading zeros (minutes=007 -> minutes=7).
        if (type == EventTypes.ExitRejected)
        {
            foreach (var seg in d.Split(';', ','))
            {
                string t = seg.Trim();
                if (t is "reason=session_closed"
                    or "reason=pending_interrupted")
                    return t;
            }
        }
        string? numeric = NormalizeLegacyNumeric(type, d);
        if (numeric is not null) return numeric;
        switch (type)
        {
            case EventTypes.ExitApproved:
            case EventTypes.ExitRejected:
                if (d.StartsWith("score=", StringComparison.Ordinal)
                    && d.Contains(",by=")) return d.Replace(',', ';');
                if (type == EventTypes.ExitRejected)
                {
                    if (d == "session_closed") return "reason=session_closed";
                    if (d is "pending-exit-interrupted"
                        or "pending-decision"
                        or "pending_decision"
                        or "reason=pending-decision"
                        or "reason=pending_decision")
                        return "reason=pending_interrupted";
                }
                return null;
            case EventTypes.PauseEnded:
            {
                string s = d.Replace(",over=", ";over=");
                if (s.EndsWith(";over=0", StringComparison.Ordinal))
                    s = s[..^7];
                return s != d ? s : null;
            }
            case EventTypes.PauseStarted:
                return d is "water" or "bathroom" or "prayer"
                    or "stretch" or "other" ? "reason=" + d : null;
            case EventTypes.BreakStarted:
                return d.Length == 0 ? "block=1" : null;
            case EventTypes.SessionScheduled:
                if (d is "manual" or "rule" or "recovery")
                    return "source=" + d;
                // The rule materialiser once logged the planned time.
                if (d.Length >= 16 && char.IsAsciiDigit(d[0])
                    && d.Contains('-')) return "source=rule";
                return null;
            case EventTypes.SessionCancelled:
                return d switch
                {
                    "rule_changed" => "reason=rule_changed",
                    "during-checkin" or "after-missed" => "",
                    _ => null,
                };
            case EventTypes.PermissionLost:
                if (d is "accessibility" or "dnd" or "dnd_filter_changed"
                    or "device_admin" or "overlay_failed"
                    or "hosts_removed" or "hosts_block_failed"
                    or "hosts_not_applied")
                    return "kind=" + d;
                if (d.StartsWith("hosts-", StringComparison.Ordinal))
                    return d switch
                    {
                        "hosts-section-removed-on-crash-recovery"
                            or "hosts-section-removed-manually" =>
                            "kind=hosts_removed",
                        "hosts-no-valid-domains" => "kind=hosts_not_applied",
                        _ => "kind=hosts_block_failed",
                    };
                return null;
            case EventTypes.ClockChanged:
                if (d is "time" or "timezone") return "kind=" + d;
                if (d.StartsWith("drift-sec=", StringComparison.Ordinal))
                    return "kind=time";
                return null;
            case EventTypes.TrackingGap:
            {
                // Duplicated seconds keys never canonicalise:
                // the gap is refused, not first-wins.
                if (d.Split(';', ',').Count(part =>
                        part.TrimStart().StartsWith("seconds=",
                            StringComparison.Ordinal)) > 1)
                    return null;
                int semi = d.IndexOf(';');
                return semi > 0 && d.StartsWith("seconds=",
                        StringComparison.Ordinal) ? d[..semi] : null;
            }
            case EventTypes.CheckinStarted:
                // Empty checkin detail has no legacy conversion.
                return null;
            case EventTypes.DeviceRestarted:
                return d.StartsWith("seconds=", StringComparison.Ordinal)
                    ? "" : null;
            case EventTypes.DistractionAttempt:
            {
                string s = d;
                int semi = s.IndexOf(';');
                if (semi > 0) s = s[..semi];
                if (s.StartsWith("app=", StringComparison.Ordinal))
                {
                    string? app = CanonicalAppDetail(s[4..]);
                    return app is not null
                        ? "app=" + app : "kind=app_too_long";
                }
                if (s.StartsWith("site=", StringComparison.Ordinal))
                {
                    string site = Validation.NormalizeSiteInput(s[5..]);
                    return Validation.IsBareDomain(site)
                        ? "site=" + site : "kind=site_too_long";
                }
                return null;
            }
            case EventTypes.ExitRequested:
            {
                if (d == "cooldown_retry") return "kind=cooldown_retry";
                string bare = d.StartsWith("category=",
                    StringComparison.Ordinal) ? d[9..] : d;
                string? category = bare.ToLowerInvariant() switch
                {
                    "health" or "family" or "technical" or "other" =>
                        "category=" + bare.ToLowerInvariant(),
                    "workurgent" or "work_urgent" or "work-urgent" =>
                        "category=work_urgent",
                    _ => null,
                };
                if (category is not null) return category;
                string s = d.StartsWith("code_attempt;",
                        StringComparison.Ordinal) ? "kind=" + d : d;
                // Result enum names once travelled in PascalCase.
                foreach (var (from, to) in new[]
                         {
                             ("result=Ok", "result=ok"),
                             ("result=WrongCode", "result=wrong_code"),
                             ("result=AlreadyUsed", "result=already_used"),
                             ("result=Expired", "result=expired"),
                             ("result=Locked", "result=locked"),
                             ("result=Invalid", "result=invalid"),
                             ("result=NotApproved", "result=not_approved"),
                         })
                    s = s.Replace(from, to);
                return s != d ? s : null;
            }
            case EventTypes.ManualEdit:
                if (d.Length == 0 || d == "outcome-note")
                    return "kind=outcome";
                if (d == "anchor-mismatch-acknowledged")
                    return "anchor_acknowledged=mismatch";
                if (d == "started-fresh-after-quarantine")
                    return "kind=fresh_start";
                if (d == "exit-decision-discarded-session-closed")
                    return "live_attempt=exit_decision_discarded";
                if (d.StartsWith("blocked-live:", StringComparison.Ordinal))
                {
                    string action = d["blocked-live:".Length..]
                        .Split(';')[0].Replace('-', '_');
                    return action.Length > 0
                        && action.All(c => c is >= 'a' and <= 'z'
                            or >= '0' and <= '9' or '_')
                        ? "live_attempt=" + action : "kind=outcome";
                }
                return null;
            case EventTypes.DataExported:
                if (d is "backup" or "csv" or "pdf") return "format=" + d;
                if (d is "text/csv") return "format=csv";
                if (d is "application/pdf") return "format=pdf";
                // A file name once travelled here; its extension is
                // the format, and the name itself never should have.
                string lower = d.ToLowerInvariant();
                if (lower.EndsWith(".csv", StringComparison.Ordinal))
                    return "format=csv";
                if (lower.EndsWith(".pdf", StringComparison.Ordinal))
                    return "format=pdf";
                if (lower.EndsWith(".djnproctor", StringComparison.Ordinal))
                    return "format=backup";
                return null;
            case EventTypes.DataImported:
                return d == "backup-imported" ? "" : null;
            case EventTypes.AiLinked:
                return d is "openai-compatible" or "anthropic" or "gemini"
                    ? "provider=" + d : null;
            case EventTypes.AiUnlinked:
                return d == "link-failed-rolled-back" ? "" : null;
            default:
                return null;
        }
    }

    private static string? NormalizeLegacyNumeric(
        string type, string d)
    {
        string[]? keys = type switch
        {
            EventTypes.SessionStarted => new[] { "late" },
            EventTypes.PauseEnded => new[] { "minutes", "over" },
            EventTypes.BreakStarted => new[] { "block" },
            EventTypes.BreakEnded or EventTypes.BreakReturnLate =>
                new[] { "minutes" },
            EventTypes.TrackingGap => new[] { "seconds" },
            EventTypes.ExitApproved or EventTypes.ExitRejected =>
                new[] { "score", "by" },
            EventTypes.ExitRequested =>
                new[] { "kind", "req", "result", "attempt" },
            _ => null,
        };
        if (keys is null) return null;
        if (type == EventTypes.TrackingGap
            && d.Split(';', ',').Count(part =>
                part.TrimStart().StartsWith("seconds=",
                    StringComparison.Ordinal)) > 1)
            return null;
        var segments = d.Replace(',', ';').Split(';');
        bool changed = false;
        for (int i = 0; i < segments.Length; i++)
        {
            int eq = segments[i].IndexOf('=');
            if (eq <= 0) continue;
            string key = segments[i][..eq].Trim();
            string value = segments[i][(eq + 1)..].Trim();
            if (!keys.Contains(key)) continue;
            if (value.Length > 1 && value.All(char.IsAsciiDigit))
            {
                string stripped = value.TrimStart('0');
                if (stripped.Length == 0) stripped = "0";
                if (stripped != value) changed = true;
                segments[i] = key + "=" + stripped;
            }
            else if (segments[i] != key + "=" + value)
            {
                // Spaces around a known segment clean up too.
                segments[i] = key + "=" + value;
                changed = true;
            }
        }
        if (!changed) return null;
        string candidate = string.Join(";", segments);
        // PauseEnded over=0 drops, as before.
        if (type == EventTypes.PauseEnded
            && candidate.EndsWith(";over=0", StringComparison.Ordinal))
            candidate = candidate[..^7];
        return IsCanonicalDetail(type, candidate)
            ? candidate : null;
    }

    /// <summary>Canonical app value for a distraction detail,
    /// unified with Android: a package/image name as itself, and
    /// a full Windows path by its image name (the path itself
    /// cannot travel in a key=value detail). Null only when even
    /// the image name cannot be canonical.</summary>
    private static string? CanonicalAppDetail(string entry)
    {
        string? app = Validation.CanonicalizeAppEntry(entry);
        if (app is null) return null;
        int slash = app.LastIndexOf('\\');
        if (slash >= 0) app = app[(slash + 1)..];
        return app.Length <= 116
            && Validation.IsCanonicalAppEntry(app) ? app : null;
    }

    /// <summary>The detail a new record carries: canonical by
    /// construction. A legacy caller form converts; anything else
    /// non-canonical falls back to the type's neutral canonical
    /// detail rather than crashing a session close or writing a
    /// record export would have to refuse.</summary>
    public static string CanonicalDetailForAppend(string type, string detail)
    {
        string raw = Validation.TrimUnified(detail ?? "");
        // A braced/parenthesised GUID detail segment prints
        // lowercase D, exactly as on import and export.
        string clean = NormalizeGuidDetail(
            SanitizeDetail(detail ?? ""));
        // Distraction raw past the detail cap records as
        // too-long, never truncated into a different app/site.
        if (type == EventTypes.DistractionAttempt
            && raw.Length > 120)
        {
            if (raw.StartsWith("app=", StringComparison.Ordinal))
                return "kind=app_too_long";
            if (raw.StartsWith("site=", StringComparison.Ordinal))
                return "kind=site_too_long";
        }
        // NEL / noncharacters in a distraction detail record
        // as too-long, never sanitised into a different
        // app/site name.
        if (type == EventTypes.DistractionAttempt
            && (detail ?? "").Any(c => c is '\u0085' or '\uFFFE' or '\uFFFF'))
            return raw.StartsWith("site=",
                    StringComparison.Ordinal)
                ? "kind=site_too_long" : "kind=app_too_long";
        // A tracking gap with duplicated seconds keys is not
        // canonical and earns no deduction: it records as a
        // zero gap rather than a first-wins prefix.
        if (type == EventTypes.TrackingGap
            && clean.Split(';', ',').Count(part =>
                part.TrimStart().StartsWith("seconds=",
                    StringComparison.Ordinal)) > 1)
            return "seconds=0";
        // A canonical detail stands as itself before any
        // segment splitting: "app=my,app.exe" is one image
        // name, not two segments, and a trailing segment that
        // is part of the canonical form (pause over=, export
        // id=, reissue req=) is never stripped as an extra.
        if (IsCanonicalDetail(type, clean))
            return clean;
        // Segment map, first occurrence wins, extra segments
        // ignored (Java): "x=1;minutes=007" records minutes=7,
        // and an exit_rejected reason segment cleans the
        // whole detail. Gap duplicates were handled above.
        if (clean.Contains(';') || clean.Contains(','))
        {
            var map = new Dictionary<string, string>();
            foreach (var seg in clean.Split(';', ','))
            {
                int eq = seg.IndexOf('=');
                if (eq <= 0) continue;
                string key = NormKey(seg[..eq]);
                key = key switch
                {
                    "late_minutes" => "late",
                    "overrun" => "over",
                    "gap" or "gap_seconds" => "seconds",
                    "mins" => "minutes",
                    _ => key,
                };
                if (!map.ContainsKey(key))
                    map[key] = seg[(eq + 1)..].Trim();
            }
            string? Pick(params string[] keys)
            {
                var parts = new List<string>();
                foreach (string k in keys)
                    if (map.TryGetValue(k, out var v))
                        parts.Add(k + "=" + v);
                return parts.Count > 0
                    ? string.Join(";", parts) : null;
            }
            string? candidate = type switch
            {
                EventTypes.SessionStarted => Pick("late"),
                EventTypes.PauseStarted => Pick("reason"),
                EventTypes.PauseEnded => Pick("minutes", "over"),
                EventTypes.BreakStarted => Pick("block"),
                EventTypes.BreakEnded or EventTypes.BreakReturnLate =>
                    Pick("minutes"),
                EventTypes.TrackingGap => Pick("seconds"),
                EventTypes.ExitApproved => Pick("score", "by"),
                EventTypes.ExitRejected =>
                    map.TryGetValue("reason", out var reason)
                    && reason is "session_closed"
                        or "pending_interrupted"
                        ? "reason=" + reason
                        : Pick("score", "by"),
                EventTypes.SessionScheduled => Pick("source"),
                EventTypes.SessionRescheduled => Pick("from"),
                EventTypes.SessionCancelled => Pick("reason"),
                EventTypes.PermissionLost => Pick("kind"),
                EventTypes.ClockChanged => Pick("kind"),
                EventTypes.DataExported => Pick("format", "id"),
                EventTypes.AiLinked => Pick("provider"),
                EventTypes.ExitRequested =>
                    map.TryGetValue("kind", out var kind)
                    && kind == "code_attempt"
                        ? Pick("kind", "req", "result", "attempt")
                        : kind == "code_reissued"
                            ? Pick("kind", "req")
                            : Pick("kind", "category"),
                EventTypes.DistractionAttempt =>
                    Pick("app") ?? Pick("site") ?? Pick("kind"),
                EventTypes.ManualEdit =>
                    Pick("kind") ?? Pick("live_attempt")
                    ?? Pick("anchor_acknowledged"),
                _ => null,
            };
            if (candidate is not null && candidate != clean)
                return CanonicalDetailForAppend(type, candidate);
        }
        // The whole detail converts first: a legacy segment
        // that only needs its spelling fixed (over=007) is
        // kept as over=7, never dropped as a trailing extra
        // behind a canonical prefix.
        string? wholeLegacy =
            CanonicalizeLegacyDetail(type, clean);
        if (wholeLegacy is not null) return wholeLegacy;
        // Extra trailing segments are ignored on append: the
        // canonical prefix stands, the extra never poisons the
        // whole record. (Strict import still refuses extras.)
        if (clean.Contains(';'))
        {
            var segments = clean.Split(';');
            for (int take = segments.Length - 1; take >= 1; take--)
            {
                string prefix = string.Join(";", segments.Take(take));
                string? prefixLegacy =
                    CanonicalizeLegacyDetail(type, prefix);
                string candidate = prefixLegacy ?? prefix;
                if (IsCanonicalDetail(type, candidate))
                    return candidate;
            }
        }
        string? legacy = CanonicalizeLegacyDetail(type, clean);
        if (legacy is not null) clean = legacy;
        if (IsCanonicalDetail(type, clean)) return clean;
        if (type == EventTypes.DistractionAttempt
            && raw.StartsWith("app=", StringComparison.Ordinal))
        {
            string? app = CanonicalAppDetail(raw[4..]);
            return app is not null ? "app=" + app : "kind=app_too_long";
        }
        if (type == EventTypes.TrackingGap
            && raw.StartsWith("seconds=", StringComparison.Ordinal)
            && raw[8..].Length > 0
            && raw[8..].All(char.IsAsciiDigit)
            && raw[8..].TrimStart('0').Length > 18)
            return "seconds=" + Scoring.MaxGapSeconds.ToString(
                System.Globalization.CultureInfo.InvariantCulture);
        if (type == EventTypes.TrackingGap
            && raw.StartsWith("seconds=", StringComparison.Ordinal)
            && long.TryParse(raw[8..],
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture,
                out long gapSeconds))
            return "seconds=" + Math.Clamp(gapSeconds, 0,
                Scoring.MaxGapSeconds).ToString(
                System.Globalization.CultureInfo.InvariantCulture);
        if (type == EventTypes.DistractionAttempt
            && raw.StartsWith("site=", StringComparison.Ordinal))
        {
            string site = Validation.NormalizeSiteInput(raw[5..]);
            return Validation.IsBareDomain(site) && site.Length <= 115
                ? "site=" + site : "kind=site_too_long";
        }
        // Numeric details clamp at their canonical ceiling
        // instead of collapsing to zero: break minutes past
        // 100000 record 100000, never 0.
        string? clamped = ClampNumericDetail(type, raw);
        if (clamped is not null) return clamped;
        return NeutralDefaultDetail(type);
    }

    private static string NeutralDefaultDetail(string type) =>
        type switch
        {
            EventTypes.SessionStarted => "late=0",
            EventTypes.PauseStarted => "reason=other",
            EventTypes.PauseEnded => "minutes=0",
            EventTypes.BreakStarted => "block=1",
            EventTypes.BreakEnded or EventTypes.BreakReturnLate =>
                "minutes=0",
            EventTypes.TrackingGap => "seconds=0",
            EventTypes.DistractionAttempt => "kind=app_too_long",
            EventTypes.ExitRequested => "category=other",
            EventTypes.ExitApproved or EventTypes.ExitRejected =>
                "score=0;by=local",
            EventTypes.SessionScheduled => "source=manual",
            EventTypes.SessionRescheduled => "from=recovered",
            EventTypes.PermissionLost => "kind=hosts_block_failed",
            EventTypes.ClockChanged => "kind=time",
            EventTypes.ManualEdit => "kind=outcome",
            EventTypes.DataExported => "format=backup",
            EventTypes.AiLinked => "provider=openai-compatible",
            _ => "",
        };

    private static string? ClampNumericDetail(string type, string raw)
    {
        static bool Num(string v, out long n)
        {
            // Strict lexeme: digits with an optional '-'.
            // "+30" is not a canonical number and records as
            // the neutral zero, never as 30.
            n = 0;
            string digits = v.StartsWith('-') ? v[1..] : v;
            if (digits.Length == 0
                || !digits.All(char.IsAsciiDigit)) return false;
            if (digits.TrimStart('0').Length > 18)
            {
                n = v.StartsWith('-')
                    ? long.MinValue : long.MaxValue;
                return true;
            }
            return long.TryParse(v,
                System.Globalization.NumberStyles.AllowLeadingSign,
                System.Globalization.CultureInfo.InvariantCulture, out n);
        }
        static string Fmt(long n) => n.ToString(
            System.Globalization.CultureInfo.InvariantCulture);
        switch (type)
        {
            case EventTypes.BreakEnded:
            case EventTypes.BreakReturnLate:
                return raw.StartsWith("minutes=", StringComparison.Ordinal)
                    && Num(raw[8..], out long bm)
                    ? "minutes=" + Fmt(Math.Clamp(bm, 0, 100000)) : null;
            case EventTypes.PauseEnded:
            {
                var parts = raw.Split(';');
                if (parts.Length is < 1 or > 2
                    || !parts[0].StartsWith("minutes=", StringComparison.Ordinal)
                    || !Num(parts[0][8..], out long pm)) return null;
                string head = "minutes=" + Fmt(Math.Clamp(pm, 0, 100000));
                if (parts.Length == 1) return head;
                return parts[1].StartsWith("over=", StringComparison.Ordinal)
                    && Num(parts[1][5..], out long over) && over > 0
                    ? head + ";over=" + Fmt(Math.Clamp(over, 1, 100000))
                    : head;
            }
            case EventTypes.SessionStarted:
                return raw.StartsWith("late=", StringComparison.Ordinal)
                    && Num(raw[5..], out long late)
                    ? "late=" + Fmt(Math.Clamp(late, 0, 100000)) : null;
            case EventTypes.BreakStarted:
                return raw.StartsWith("block=", StringComparison.Ordinal)
                    && Num(raw[6..], out long block)
                    ? "block=" + Fmt(Math.Clamp(block, 1, 100000)) : null;
            case EventTypes.ExitApproved:
            case EventTypes.ExitRejected:
            {
                // Score clips to 0..100, never collapses to 0
                // for being out of range.
                var parts = raw.Split(';');
                if (parts.Length is < 1 or > 2
                    || !parts[0].StartsWith("score=", StringComparison.Ordinal)
                    || !Num(parts[0][6..], out long score)) return null;
                string by = parts.Length == 2
                    && parts[1].StartsWith("by=", StringComparison.Ordinal)
                    && parts[1][3..] is "local" or "ai:openai-compatible"
                        or "ai:anthropic" or "ai:gemini"
                    ? parts[1][3..] : "local";
                return "score=" + Fmt(Math.Clamp(score, 0, 100))
                    + ";by=" + by;
            }
            default:
                return null;
        }
    }

    public static string Canonical(IntegrityEvent e) => string.Join('|',
        e.Seq.ToString(System.Globalization.CultureInfo.InvariantCulture),
        e.At.ToString(System.Globalization.CultureInfo.InvariantCulture),
        Escape(e.Type), Escape(e.SessionId ?? ""), Escape(e.Detail));

    private static string Escape(string s) =>
        s.Replace("\\", "\\\\").Replace("|", "\\|");

    public static string ComputeHash(IntegrityEvent e)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(e.PrevHash + "|" + Canonical(e));
        return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    }

    public sealed record Verification(bool Ok, long? FirstBadSeq, string? Problem);

    /// <summary>Full chain verification: seq,
    /// type, canonical detail for the type, canonical
    /// session id, event times in bounds and
    /// non-decreasing, and both hashes in lowercase-hex
    /// form matching the recomputed chain. A hash-consistent
    /// forgery with impossible times or non-canonical
    /// detail/session is broken, not verified.</summary>
    public static Verification Verify(
        IReadOnlyList<IntegrityEvent> events) =>
        VerifyCore(events, allowBackwards: false);

    /// <summary>Legacy chain whose only fault is backwards
    /// event times: every hash, seq and detail still verifies
    /// as written. Export clamps and rechains it; strict
    /// import never accepts it.</summary>
    public static Verification VerifyAllowingLegacyBackwards(
        IReadOnlyList<IntegrityEvent> events) =>
        VerifyCore(events, allowBackwards: true);

    private static Verification VerifyCore(
        IReadOnlyList<IntegrityEvent> events,
        bool allowBackwards)
    {
        string prevHash = GenesisHash;
        long expectedSeq = 1;
        long prevAt = 0;
        foreach (var e in events)
        {
            if (e.Seq != expectedSeq)
                return new Verification(false, e.Seq, "sequence_gap");
            if (!EventTypes.All.Contains(e.Type))
                return new Verification(false, e.Seq, "unknown_event_type");
            if (e.At < 0 || e.At > DocumentBounds.MaxTimestampMs
                || (!allowBackwards && e.At < prevAt))
                return new Verification(false, e.Seq, "time_order");
            if (!IsCanonicalSessionId(e.SessionId))
                return new Verification(false, e.Seq, "session_not_canonical");
            // A format-only legacy detail (U+200B, U+E000,
            // kin) is the empty detail: it converts to the
            // type's neutral default on export (SPEC), so
            // the chain gate judges that conversion first
            // instead of refusing the export whole. The
            // hash still verifies over the detail exactly
            // as written; any other unsanitised detail
            // still breaks the chain.
            if (!DetailSanitized(e.Detail)
                && !(IsFormatOnlyDetail(e.Detail)
                    && (CanonicalizeLegacyDetail(e.Type, e.Detail)
                            is not null
                        || IsCanonicalDetail(e.Type, ""))))
                return new Verification(false, e.Seq, "detail_not_sanitized");
            // Detail must be canonical, or a legacy spelling
            // the export repair converts losslessly (a
            // historical pause_started "water" verifies; the
            // export converts it). A sanitised but
            // non-canonical detail with no legacy conversion
            // is a broken chain, not a document that verifies
            // locally and strands on export. Legacy detail
            // strictness itself is unchanged: import still
            // refuses every non-canonical detail.
            if (!IsCanonicalDetail(e.Type, e.Detail)
                && CanonicalizeLegacyDetail(e.Type, e.Detail)
                    is null
                && !(IsFormatOnlyDetail(e.Detail)
                    && IsCanonicalDetail(e.Type, "")))
                return new Verification(false, e.Seq, "detail_not_canonical");
            if (!IsLowerHex64(e.PrevHash) || !IsLowerHex64(e.Hash)
                || !string.Equals(e.PrevHash, prevHash, StringComparison.Ordinal))
                return new Verification(false, e.Seq, "prev_hash_mismatch");
            if (!HashMatches(e))
                return new Verification(false, e.Seq, "hash_mismatch");
            prevHash = e.Hash;
            prevAt = e.At;
            expectedSeq++;
        }
        return new Verification(true, null, null);
    }

    /// <summary>Every rune is a format/private-use mark or
    /// whitespace: the detail carries no visible content at
    /// all, so it is the legacy empty detail.</summary>
    private static bool IsFormatOnlyDetail(string? d)
    {
        if (string.IsNullOrEmpty(d) || d.Length > 120)
            return false;
        foreach (var rune in d.EnumerateRunes())
            if (!Validation.IsFormatRune(rune.Value)
                && !char.IsWhiteSpace((char)rune.Value))
                return false;
        return true;
    }

    /// <summary>The stored detail is already in sanitised
    /// form (Android detailSanitized): no edge whitespace,
    /// no controls, separators, format marks or lone
    /// surrogates, capped at 120. A legacy detail carrying
    /// those never verifies however it would convert.</summary>
    private static bool DetailSanitized(string? d)
    {
        if (d is null || d.Length > 120) return false;
        if (d.Length > 0)
        {
            char a = d[0], b = d[^1];
            if (a <= ' ' || b <= ' '
                || char.IsWhiteSpace(a) || char.IsWhiteSpace(b)
                || System.Globalization.CharUnicodeInfo
                        .GetUnicodeCategory(a)
                    == System.Globalization.UnicodeCategory
                        .SpaceSeparator
                || System.Globalization.CharUnicodeInfo
                        .GetUnicodeCategory(b)
                    == System.Globalization.UnicodeCategory
                        .SpaceSeparator)
                return false;
        }
        for (int i = 0; i < d.Length;)
        {
            int cp;
            if (char.IsHighSurrogate(d[i])
                && i + 1 < d.Length
                && char.IsLowSurrogate(d[i + 1]))
            {
                cp = char.ConvertToUtf32(d[i], d[i + 1]);
                i += 2;
            }
            else
            {
                cp = d[i];
                i++;
                if (char.IsSurrogate((char)cp)) return false;
            }
            if (cp < 0x20 || cp is >= 0x7F and <= 0x9F
                || cp is 0x2028 or 0x2029
                || Validation.IsFormatRune(cp))
                return false;
        }
        return true;
    }

    /// <summary>Hash evidence, unified with Android: the hash
    /// over the stored form, or a historical spelling of the
    /// same session id -- an upper-case GUID hashed raw, the
    /// folded lower-case form, or the space-padded legacy
    /// forms. Never a different id.</summary>
    private static bool HashMatches(IntegrityEvent e)
    {
        if (string.Equals(e.Hash, ComputeHash(e),
                StringComparison.Ordinal))
            return true;
        // Session-id spellings of the same identity, and
        // the detail with its GUID segments in any spelling
        // vs printed lowercase D: hash evidence over either
        // form counts, never a different id.
        var sessionVariants = new List<string?> { e.SessionId };
        if (e.SessionId is not null
            && Validation.IsGuidSpelling(
                Validation.TrimUnified(e.SessionId)))
        {
            string d = Validation.NormalizedIdKey(e.SessionId);
            var g = Guid.ParseExact(d, "D");
            string n = g.ToString("N");
            foreach (string v in new[]
                     {
                         d, d.ToUpperInvariant(),
                         n, n.ToUpperInvariant(),
                         "{" + d + "}",
                         "{" + d.ToUpperInvariant() + "}",
                         "(" + d + ")",
                         "(" + d.ToUpperInvariant() + ")",
                         "{" + n + "}",
                         "{" + n.ToUpperInvariant() + "}",
                         "(" + n + ")",
                         "(" + n.ToUpperInvariant() + ")",
                     })
                sessionVariants.Add(v);
        }
        if (e.SessionId is not null)
        {
            sessionVariants.Add(e.SessionId.ToUpperInvariant());
            foreach (string? v in sessionVariants.ToArray())
                if (v is not null)
                {
                    sessionVariants.Add(" " + v);
                    sessionVariants.Add(v + " ");
                    sessionVariants.Add(" " + v + " ");
                }
        }
        var detailVariants = new List<string>
        {
            e.Detail, NormalizeGuidDetail(e.Detail),
        };
        foreach (string? sessionId in sessionVariants.Distinct())
        foreach (string detail in detailVariants.Distinct())
        {
            if (sessionId == e.SessionId
                && detail == e.Detail) continue;
            var copy = new IntegrityEvent
            {
                Seq = e.Seq, At = e.At, Type = e.Type,
                SessionId = sessionId, Detail = detail,
                PrevHash = e.PrevHash, Hash = e.Hash,
            };
            if (string.Equals(e.Hash, ComputeHash(copy),
                    StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    private static bool IsLowerHex64(string? v) =>
        v is { Length: 64 }
        && v.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    /// <summary>A stored event session id: absent, a strict
    /// canonical id, or a GUID in either case (the legacy
    /// upper-case spelling of the same identity). A loose id
    /// -- "a b", "a|b", "é", "-x", "builtin:x", NBSP-padded
    /// -- never verifies, however its hash was computed.</summary>
    private static bool IsCanonicalSessionId(string? id)
    {
        if (id is null) return true;
        // Any GUID spelling (braced/parenthesised included)
        // is the same identity and verifies; it prints
        // lowercase D on import/export.
        if (Validation.IsGuidSpelling(id)) return true;
        return IsCanonicalId(id);
    }

}
