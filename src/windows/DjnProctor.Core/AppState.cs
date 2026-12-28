namespace DjnProctor.Core;

/// <summary>Windows-only device state that is not part of the shared data
/// document: hosts opt-in, onboarding, restart detection, per-session
/// runtime (banked time, reminders already shown), the toast-above-lock
/// original value, the hosts section token, AI consent binding, expired
/// exit codes, and the monotonic cooldown deadline. Stored
/// DPAPI-protected by the app; never in backups. Importing a backup
/// clears session runtime.</summary>
public sealed class AppState
{
    public bool HostsBlocking { get; set; }
    public bool Onboarded { get; set; }
    public string UpdateRepo { get; set; } = "";
    public long LastSeenAt { get; set; }
    public bool WasRunning { get; set; }
    public Dictionary<string, SessionRuntime> Sessions { get; set; } = new();
    // Original toast-above-lock value recorded before we change it, so it
    // is restored exactly (including deleting it if it was absent) even
    // after a crash. ToastRecorded means a restore is owed.
    public bool ToastRecorded { get; set; }
    public bool ToastOriginalPresent { get; set; }
    public int ToastOriginalValue { get; set; }
    // Domains in the hosts section we applied, to detect manual removal.
    public List<string> HostsAppliedDomains { get; set; } = new();
    // Per-install token in the hosts section markers.
    public string HostsToken { get; set; } = "";
    // Hash of the exact AI destination/payload the user consented to.
    public string AiConsentBinding { get; set; } = "";
    // Exit-request ids whose code expiry was observed: a clock turned
    // back must never revive them.
    public List<string> ExpiredExitCodeIds { get; set; } = new();
    // Monotonic (boot-relative) cooldown deadline for one session.
    public string CooldownSessionId { get; set; } = "";
    public long CooldownMonoUntilTickMs { get; set; }
    public int CooldownRejections { get; set; }
    // Boot marker (wall ms at boot) stored with the cooldown deadline:
    // the monotonic deadline decides alone only on the same boot.
    public long CooldownBootMs { get; set; }
    // When the cooldown was set (wall + monotonic), for clock-jump
    // detection. The monotonic deadline decides; these only report.
    public long CooldownSetWallMs { get; set; }
    public long CooldownSetMonoMs { get; set; }
    // Boot/logon identity when the cooldown was set, from a
    // volatile store that vanishes at logoff/reboot. Never
    // derived from the wall clock.
    public string CooldownBootId { get; set; } = "";
    // Monotonic exit-code deadline for one request, same-boot only.
    public string CodeRequestId { get; set; } = "";
    public long CodeMonoUntilTickMs { get; set; }
    public long CodeBootMs { get; set; }
    public long CodeSetWallMs { get; set; }
    public long CodeSetMonoMs { get; set; }
    public string CodeBootId { get; set; } = "";
    // Last update tag the user declined, so it is not re-offered on
    // every check. A newer tag is offered normally.
    public string UpdateDeclinedTag { get; set; } = "";

    /// <summary>Runtime entries kept at most: live and nearby
    /// sessions only, so app-state stays far under its 1 MB load
    /// cap however long the history grows.</summary>
    public const int MaxRuntimeEntries = 1000;
    private const long MaxRuntimeMs = 7L * 24 * 3600 * 1000;
    private const long MaxTimestampMs = DocumentBounds.MaxTimestampMs; // 2100-01-01

    /// <summary>Keeps runtime only for live sessions, sessions
    /// planned within the next 7 days (reminders), and sessions
    /// ended within the last 7 days (weekly report focus minutes).
    /// Older terminal runtime is dropped: its focus figure is
    /// reconstructed from the recorded interval for display, and
    /// app-state can never grow past its load cap by history alone.
    /// Returns true when anything was pruned.</summary>
    public bool PruneRuntime(IReadOnlyList<Session> sessions, long nowMs)
    {
        const long weekMs = 7L * 24 * 3600 * 1000;
        var keep = new HashSet<string>();
        foreach (var s in sessions)
        {
            bool nearby = s.IsLive
                || (s.State == SessionState.Scheduled
                    && s.PlannedStart >= nowMs - weekMs
                    && s.PlannedStart <= nowMs + weekMs)
                || (s.IsTerminal && s.EndedAt is { } ended
                    && ended >= nowMs - weekMs);
            if (nearby) keep.Add(Validation.NormalizedIdKey(s.Id));
        }
        // Cap with live sessions never dropped, even when live
        // alone exceeds it; nearest non-live fill the rest.
        if (keep.Count > MaxRuntimeEntries)
        {
            var liveIds = sessions.Where(x => x.IsLive)
                .Select(x => Validation.NormalizedIdKey(x.Id))
                .ToHashSet();
            int room = Math.Max(0,
                MaxRuntimeEntries - liveIds.Count);
            var ordered = sessions
                .Where(x => keep.Contains(
                        Validation.NormalizedIdKey(x.Id))
                    && !x.IsLive)
                .OrderBy(x => Math.Abs(x.PlannedStart - nowMs))
                .ThenBy(x => Validation.NormalizedIdKey(x.Id), StringComparer.Ordinal)
                .Take(room)
                .Select(x => Validation.NormalizedIdKey(x.Id))
                .ToHashSet();
            ordered.UnionWith(liveIds);
            keep = ordered;
        }
        bool pruned = false;
        foreach (var id in Sessions.Keys.Where(id =>
                     !keep.Contains(
                         Validation.NormalizedIdKey(id))).ToList())
        {
            Sessions.Remove(id);
            pruned = true;
        }
        return pruned;
    }

    /// <summary>Deep copy for off-UI-thread saving against a stable
    /// snapshot.</summary>
    public AppState Clone() => new()
    {
        HostsBlocking = HostsBlocking,
        Onboarded = Onboarded,
        UpdateRepo = UpdateRepo,
        LastSeenAt = LastSeenAt,
        WasRunning = WasRunning,
        Sessions = Sessions.ToDictionary(kv => kv.Key, kv => new SessionRuntime
        {
            Reminder10Sent = kv.Value.Reminder10Sent,
            Reminder0Sent = kv.Value.Reminder0Sent,
            Reminder5Sent = kv.Value.Reminder5Sent,
            Reminder15Sent = kv.Value.Reminder15Sent,
            FocusElapsedMs = kv.Value.FocusElapsedMs,
            BlockFocusMs = kv.Value.BlockFocusMs,
            PauseElapsedMs = kv.Value.PauseElapsedMs,
            BreakElapsedMs = kv.Value.BreakElapsedMs,
        }),
        ToastRecorded = ToastRecorded,
        ToastOriginalPresent = ToastOriginalPresent,
        ToastOriginalValue = ToastOriginalValue,
        HostsAppliedDomains = new List<string>(HostsAppliedDomains),
        HostsToken = HostsToken,
        AiConsentBinding = AiConsentBinding,
        ExpiredExitCodeIds = new List<string>(ExpiredExitCodeIds),
        CooldownSessionId = CooldownSessionId,
        CooldownMonoUntilTickMs = CooldownMonoUntilTickMs,
        CooldownRejections = CooldownRejections,
        CooldownBootMs = CooldownBootMs,
        CooldownSetWallMs = CooldownSetWallMs,
        CooldownSetMonoMs = CooldownSetMonoMs,
        CooldownBootId = CooldownBootId,
        CodeRequestId = CodeRequestId,
        CodeMonoUntilTickMs = CodeMonoUntilTickMs,
        CodeBootMs = CodeBootMs,
        CodeSetWallMs = CodeSetWallMs,
        CodeSetMonoMs = CodeSetMonoMs,
        CodeBootId = CodeBootId,
        UpdateDeclinedTag = UpdateDeclinedTag,
    };

    /// <summary>Expired-code ids are kept only while they can still
    /// matter: the request exists, still carries a code, and the
    /// code is unused. The newest 1000 survive; the rest are
    /// pruned so the list can never wedge at its cap and stop
    /// recording new expiries. Returns true when pruned.</summary>
    public bool PruneExpiredCodes(IReadOnlyList<ExitRequest> exits)
    {
        var live = new HashSet<string>(exits
            .Where(r => r.CodeHash is not null && r.CodeUsedAt is null)
            .Select(r => Validation.NormalizedIdKey(r.Id)));
        // Archived ids are normalised keys: a braced/upper
        // GUID archive matches its lowercase record. GUID
        // trim behaviour itself is unchanged.
        var candidates = ExpiredExitCodeIds
            .Select(Validation.NormalizedIdKey)
            .Where(live.Contains)
            .Distinct().ToList();
        var kept = candidates.TakeLast(1000).ToList();
        // Ids dropped at the cap have their codes invalidated
        // in the document, so turning the clock back can never
        // revive a forgotten expired code (unified).
        if (candidates.Count > kept.Count)
        {
            var dropped = new HashSet<string>(
                candidates.Take(candidates.Count - kept.Count));
            foreach (var r in exits)
                if (dropped.Contains(
                        Validation.NormalizedIdKey(r.Id)))
                {
                    r.CodeHash = null;
                    r.CodeExpiresAt = null;
                }
        }
        if (kept.SequenceEqual(ExpiredExitCodeIds)) return false;
        ExpiredExitCodeIds = kept;
        return true;
    }

    /// <summary>Trims runtime bookkeeping until the serialized
    /// state fits the load cap, so growth (~5100 sessions)
    /// never produces an unloadable app-state. Live sessions
    /// keep their runtime; farthest non-live entries go first,
    /// then oldest expired ids, then applied-host domains.</summary>
    public bool TrimSerializedTo(long maxBytes,
        IReadOnlyList<Session> sessions) =>
        TrimSerializedTo(maxBytes, sessions, exits: null);

    /// <summary>Trim with the exit requests at hand: expired
    /// ids dropped to fit have their codes invalidated in the
    /// document, and hosts domains are cleared as a whole
    /// record (never partially, which would strand a permanent
    /// content mismatch). True means the state fits; false
    /// means it does not and must not be written as-is.</summary>
    public bool TrimSerializedTo(long maxBytes,
        IReadOnlyList<Session> sessions,
        IReadOnlyList<ExitRequest>? exits)
    {
        // Transactional: a trim that cannot fit restores the
        // state and every exit code it touched, so a failed
        // trim never silently mutates the live record.
        var backup = Clone();
        var exitBackup = exits?.Select(r =>
            (r, r.CodeHash, r.CodeExpiresAt)).ToList();
        if (TrimSerializedToCore(maxBytes, sessions, exits))
            return true;
        Sessions = backup.Sessions;
        ExpiredExitCodeIds = backup.ExpiredExitCodeIds;
        HostsAppliedDomains = backup.HostsAppliedDomains;
        if (exitBackup is not null)
            foreach (var (r, hash, expiry) in exitBackup)
            {
                r.CodeHash = hash;
                r.CodeExpiresAt = expiry;
            }
        return false;
    }

    private bool TrimSerializedToCore(long maxBytes,
        IReadOnlyList<Session> sessions,
        IReadOnlyList<ExitRequest>? exits)
    {
        // Linear and honest: entry sizes are measured once, the
        // drop set is chosen in one pass, and the result says
        // whether the state actually fits. Duplicate session
        // ids or null collections never throw here.
        Sessions ??= new();
        ExpiredExitCodeIds ??= new();
        HostsAppliedDomains ??= new();
        long Size() => System.Text.Json.JsonSerializer
            .SerializeToUtf8Bytes(this).LongLength;
        long size = Size();
        if (size <= maxBytes) return true;
        var live = new HashSet<string>(sessions
            .Where(s => s.IsLive).Select(s => s.Id));
        var planned = new Dictionary<string, long>();
        foreach (var sess in sessions) planned.TryAdd(sess.Id,
            sess.PlannedStart);
        long now = TimeUtil.NowMs();
        var dropOrder = Sessions.Keys
            .Where(id => !live.Contains(id))
            .OrderByDescending(id => planned.TryGetValue(id, out long p)
                ? Math.Abs(p - now) : long.MaxValue)
            .ToList();
        foreach (string id in dropOrder)
        {
            if (size <= maxBytes) break;
            // Serialized entry cost: key + value + separators.
            long entry = System.Text.Json.JsonSerializer
                .SerializeToUtf8Bytes(id).LongLength + 1
                + System.Text.Json.JsonSerializer
                    .SerializeToUtf8Bytes(Sessions[id]).LongLength + 1;
            Sessions.Remove(id);
            size -= entry;
        }
        if (size > maxBytes && ExpiredExitCodeIds.Count > 0
            && exits is not null)
        {
            int drop = 0;
            while (drop < ExpiredExitCodeIds.Count
                && size > maxBytes)
            {
                size -= System.Text.Json.JsonSerializer
                    .SerializeToUtf8Bytes(
                        ExpiredExitCodeIds[drop]).LongLength + 1;
                drop++;
            }
            var dropped = new HashSet<string>(
                ExpiredExitCodeIds.Take(drop));
            foreach (var r in exits)
                if (dropped.Contains(
                        Validation.NormalizedIdKey(r.Id)))
                {
                    r.CodeHash = null;
                    r.CodeExpiresAt = null;
                }
            ExpiredExitCodeIds.RemoveRange(0, drop);
        }
        if (size > maxBytes && HostsAppliedDomains.Count > 0)
        {
            // Clear the whole applied record: a partial list
            // would mismatch the section forever, while an
            // empty record lets token cleanup remove it.
            foreach (string d in HostsAppliedDomains)
                size -= System.Text.Json.JsonSerializer
                    .SerializeToUtf8Bytes(d).LongLength + 1;
            HostsAppliedDomains.Clear();
        }
        // One verification pass; estimate drift can only leave
        // a small remainder, dropped the same way.
        size = Size();
        while (size > maxBytes)
        {
            string? victim = Sessions.Keys
                .FirstOrDefault(id => !live.Contains(id));
            if (victim is not null) Sessions.Remove(victim);
            else if (ExpiredExitCodeIds.Count > 0
                && exits is not null)
            {
                string droppedId = ExpiredExitCodeIds[0];
                ExpiredExitCodeIds.RemoveAt(0);
                foreach (var r in exits)
                    if (Validation.NormalizedIdKey(r.Id)
                        == Validation.NormalizedIdKey(droppedId))
                    {
                        r.CodeHash = null;
                        r.CodeExpiresAt = null;
                    }
            }
            else if (HostsAppliedDomains.Count > 0)
                HostsAppliedDomains.Clear();
            else return false; // cannot fit: say so
            size = Size();
        }
        return true;
    }

    /// <summary>Structural sanitation after deserialisation. A corrupt
    /// or tampered app-state must never poison the toast/hosts restore
    /// or crash the app with a null: every field is brought back inside
    /// its bounds, invalid entries are dropped, and a hosts token that
    /// is not exactly our shape is regenerated (the old section, if
    /// any, is then an orphan the cleanup sweep recognises by shape).
    /// Returns true when anything had to be repaired.</summary>
    public bool Sanitize(long nowMs,
        IReadOnlyList<ExitRequest>? exits = null) =>
        Sanitize(nowMs, exits, sessions: null);

    public bool Sanitize(long nowMs,
        IReadOnlyList<ExitRequest>? exits,
        IReadOnlyList<Session>? sessions)
    {
        bool repaired = false;
        if (Sessions is null) { Sessions = new(); repaired = true; }
        if (HostsAppliedDomains is null)
        { HostsAppliedDomains = new(); repaired = true; }
        if (ExpiredExitCodeIds is null)
        { ExpiredExitCodeIds = new(); repaired = true; }
        UpdateRepo ??= "";
        AiConsentBinding ??= "";
        CooldownSessionId ??= "";
        CodeRequestId ??= "";
        CooldownBootId ??= "";
        CodeBootId ??= "";
        if (CooldownBootId.Length > 128
            || Validation.HasBidiOrControl(CooldownBootId))
        { CooldownBootId = ""; repaired = true; }
        if (CodeBootId.Length > 128
            || Validation.HasBidiOrControl(CodeBootId))
        { CodeBootId = ""; repaired = true; }
        HostsToken ??= "";
        UpdateDeclinedTag ??= "";
        // GUID spellings normalise on load exactly as in
        // the document: an uppercase/braced cooldown or
        // code-request id is the same identity as its
        // canonical form, never a second one comparisons
        // miss. Runtime keys likewise; on a spelling
        // collision the canonical entry stands.
        string NormId(string id) =>
            Validation.IsGuidSpelling(id)
                ? Validation.NormalizedIdKey(id) : id;
        if (NormId(CooldownSessionId) != CooldownSessionId)
        { CooldownSessionId = NormId(CooldownSessionId); repaired = true; }
        if (NormId(CodeRequestId) != CodeRequestId)
        { CodeRequestId = NormId(CodeRequestId); repaired = true; }
        if (Sessions.Keys.Any(k => NormId(k) != k))
        {
            var normalised = new Dictionary<string, SessionRuntime>();
            foreach (var kv in Sessions)
            {
                string key = NormId(kv.Key);
                if (kv.Key == key || !normalised.ContainsKey(key))
                    normalised[key] = kv.Value;
            }
            Sessions = normalised;
            repaired = true;
        }
        if (UpdateRepo.Length > 200 || Validation.HasBidiOrControl(UpdateRepo))
        { UpdateRepo = ""; repaired = true; }
        if (AiConsentBinding.Length > 128
            || !AiConsentBinding.All(c => char.IsAsciiHexDigit(c)))
        { AiConsentBinding = ""; repaired = true; }
        // A declined tag is a version tag or nothing: padded,
        // Unicode-disguised, or free-form text never stands
        // as the record of a declined release.
        string declinedTag = Validation.TrimUnified(
            UpdateDeclinedTag);
        if (declinedTag.Length > 0
            && !UpdateGate.IsValidVersionTag(declinedTag))
            declinedTag = "";
        if (declinedTag != UpdateDeclinedTag)
        { UpdateDeclinedTag = declinedTag; repaired = true; }
        if (LastSeenAt < 0 || LastSeenAt > MaxTimestampMs)
        { LastSeenAt = 0; repaired = true; }
        // A last-seen time far in the future would hide a tracking gap.
        if (LastSeenAt > nowMs + 24L * 3600 * 1000)
        { LastSeenAt = nowMs; repaired = true; }
        if (!HostsFile.IsValidToken(HostsToken))
        {
            HostsToken = Guid.NewGuid().ToString("N");
            repaired = true;
        }
        var domains = HostsAppliedDomains
            .Where(d => d is not null && Validation.IsBareDomain(d))
            .Select(Validation.NormalizeDomain)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        // Past the list ceiling the record is cleared whole,
        // never truncated into a permanent content mismatch:
        // token cleanup can still remove the section.
        if (domains.Count > DocumentBounds.MaxListEntries)
            domains = new List<string>();
        if (!domains.SequenceEqual(HostsAppliedDomains))
        { HostsAppliedDomains = domains; repaired = true; }
        // The newest expired ids survive; ids dropped at the
        // cap have their codes cancelled in the document, so a
        // forgotten expiry can never revive.
        var expiredAll = ExpiredExitCodeIds
            .Where(id => !string.IsNullOrEmpty(id) && id.Length <= 200)
            .Select(Validation.NormalizedIdKey)
            .Distinct().ToList();
        // Without the exit requests at hand, ids past the cap
        // are kept whole: dropping one here would forget an
        // expiry without invalidating its code, and a second
        // Sanitize with exits could never repair that.
        var expired = exits is null
            ? expiredAll
            : expiredAll.TakeLast(1000).ToList();
        if (exits is not null && expiredAll.Count > expired.Count)
        {
            var dropped = new HashSet<string>(
                expiredAll.Take(expiredAll.Count - expired.Count));
            foreach (var r in exits)
                if (dropped.Contains(
                        Validation.NormalizedIdKey(r.Id)))
                {
                    r.CodeHash = null;
                    r.CodeExpiresAt = null;
                }
        }
        if (!expired.SequenceEqual(ExpiredExitCodeIds))
        { ExpiredExitCodeIds = expired; repaired = true; }
        if (Sessions.Count > MaxRuntimeEntries
            && sessions is not null)
        {
            // Live runtime is never dropped; nearest non-live
            // entries fill the remaining room.
            var liveIds = sessions.Where(x => x.IsLive)
                .Select(x => x.Id).ToHashSet();
            int room = Math.Max(0,
                MaxRuntimeEntries - liveIds.Count);
            var planned = new Dictionary<string, long>();
            foreach (var sess in sessions)
                planned.TryAdd(sess.Id, sess.PlannedStart);
            var keep = Sessions.Keys
                .Where(id => !liveIds.Contains(id))
                .OrderBy(id => planned.TryGetValue(id, out long at)
                    ? Math.Abs(at - nowMs) : long.MaxValue)
                .ThenBy(id => Validation.NormalizedIdKey(id), StringComparer.Ordinal)
                .Take(room).ToHashSet();
            keep.UnionWith(liveIds);
            Sessions = Sessions
                .Where(kv => keep.Contains(kv.Key))
                .ToDictionary(kv => kv.Key, kv => kv.Value);
            repaired = true;
        }
        foreach (var key in Sessions.Keys.ToList())
        {
            if (string.IsNullOrEmpty(key) || key.Length > 200
                || Sessions[key] is null)
            {
                Sessions.Remove(key);
                repaired = true;
                continue;
            }
            var rt = Sessions[key];
            long Clamp(long v) => Math.Clamp(v, 0, MaxRuntimeMs);
            if (rt.FocusElapsedMs != Clamp(rt.FocusElapsedMs)
                || rt.BlockFocusMs != Clamp(rt.BlockFocusMs)
                || rt.PauseElapsedMs != Clamp(rt.PauseElapsedMs)
                || rt.BreakElapsedMs != Clamp(rt.BreakElapsedMs))
                repaired = true;
            rt.FocusElapsedMs = Clamp(rt.FocusElapsedMs);
            rt.BlockFocusMs = Clamp(rt.BlockFocusMs);
            rt.PauseElapsedMs = Clamp(rt.PauseElapsedMs);
            rt.BreakElapsedMs = Clamp(rt.BreakElapsedMs);
        }
        if (!ToastRecorded && (ToastOriginalPresent || ToastOriginalValue != 0))
        {
            // No restore owed: stale original fields must not resurrect.
            ToastOriginalPresent = false;
            ToastOriginalValue = 0;
            repaired = true;
        }
        // Cooldown/toast/code fields are bounded like everything else:
        // a tampered deadline cannot stretch a wait without bound.
        const long maxTickMs = 10L * 365 * 24 * 3600 * 1000; // 10y uptime
        if (CooldownMonoUntilTickMs < 0 || CooldownMonoUntilTickMs > maxTickMs
            || CooldownRejections < 0 || CooldownRejections > 100
            || CooldownSessionId.Length > 200
            || Validation.HasBidiOrControl(CooldownSessionId)
            || CooldownSessionId.Any(char.IsWhiteSpace)
            || CooldownBootMs < 0 || CooldownBootMs > MaxTimestampMs)
        {
            CooldownSessionId = "";
            CooldownMonoUntilTickMs = 0;
            CooldownRejections = 0;
            CooldownBootMs = 0;
            CooldownSetWallMs = 0;
            CooldownSetMonoMs = 0;
            CooldownBootId = "";
            repaired = true;
        }
        if (CodeMonoUntilTickMs < 0 || CodeMonoUntilTickMs > maxTickMs
            || CodeRequestId.Length > 200
            || Validation.HasBidiOrControl(CodeRequestId)
            || CodeRequestId.Any(char.IsWhiteSpace)
            || CodeBootMs < 0 || CodeBootMs > MaxTimestampMs)
        {
            CodeRequestId = "";
            CodeMonoUntilTickMs = 0;
            CodeBootMs = 0;
            CodeSetWallMs = 0;
            CodeSetMonoMs = 0;
            CodeBootId = "";
            repaired = true;
        }
        // An inconsistent cooldown group (deadline without
        // a session, or a session without rejections) is
        // cleared whole rather than half-trusted.
        if ((CooldownSessionId.Length == 0
                && (CooldownMonoUntilTickMs != 0
                    || CooldownRejections != 0))
            || (CooldownSessionId.Length > 0
                && CooldownRejections == 0))
        {
            CooldownSessionId = "";
            CooldownMonoUntilTickMs = 0;
            CooldownRejections = 0;
            CooldownBootMs = 0;
            CooldownSetWallMs = 0;
            CooldownSetMonoMs = 0;
            CooldownBootId = "";
            repaired = true;
        }
        // Set stamps are bounded independently: a bad stamp loses
        // jump detection, never the monotonic deadline itself.
        if (CooldownSetWallMs < 0 || CooldownSetWallMs > MaxTimestampMs
            || CooldownSetMonoMs < 0 || CooldownSetMonoMs > maxTickMs)
        { CooldownSetWallMs = 0; CooldownSetMonoMs = 0; repaired = true; }
        if (CodeSetWallMs < 0 || CodeSetWallMs > MaxTimestampMs
            || CodeSetMonoMs < 0 || CodeSetMonoMs > maxTickMs)
        { CodeSetWallMs = 0; CodeSetMonoMs = 0; repaired = true; }
        // References to records the document does not hold
        // are cleared whole. This is the kill-between-saves
        // case: the imported document landed but the old
        // app-state (cooldown, runtime, code, expired ids
        // for sessions/requests that no longer exist) must
        // not stand over it. Only judged when the caller
        // hands over the real document's records; a null
        // list (placeholder document behind a gate) judges
        // nothing.
        if (sessions is not null)
        {
            var sessionIds = new HashSet<string>(
                sessions.Select(x =>
                    Validation.NormalizedIdKey(x.Id)));
            foreach (string key in Sessions.Keys.ToList())
                if (!sessionIds.Contains(
                        Validation.NormalizedIdKey(key)))
                {
                    Sessions.Remove(key);
                    repaired = true;
                }
            if (CooldownSessionId.Length > 0
                && !sessionIds.Contains(
                    Validation.NormalizedIdKey(
                        CooldownSessionId)))
            {
                CooldownSessionId = "";
                CooldownMonoUntilTickMs = 0;
                CooldownRejections = 0;
                CooldownBootMs = 0;
                CooldownSetWallMs = 0;
                CooldownSetMonoMs = 0;
                CooldownBootId = "";
                repaired = true;
            }
        }
        if (exits is not null)
        {
            var exitIds = new HashSet<string>(
                exits.Select(x =>
                    Validation.NormalizedIdKey(x.Id)));
            if (CodeRequestId.Length > 0
                && !exitIds.Contains(
                    Validation.NormalizedIdKey(CodeRequestId)))
            {
                CodeRequestId = "";
                CodeMonoUntilTickMs = 0;
                CodeBootMs = 0;
                CodeSetWallMs = 0;
                CodeSetMonoMs = 0;
                CodeBootId = "";
                repaired = true;
            }
            var keptExpired = ExpiredExitCodeIds
                .Where(id => exitIds.Contains(id)).ToList();
            if (keptExpired.Count != ExpiredExitCodeIds.Count)
            {
                ExpiredExitCodeIds = keptExpired;
                repaired = true;
            }
        }
        // The recorded toast original is restored exactly,
        // whatever integer it held (999 included): clamping
        // it to 0/1 would write back a value the user never
        // had.
        return repaired;
    }
}

public sealed class SessionRuntime
{
    public bool Reminder10Sent { get; set; }
    public bool Reminder0Sent { get; set; }
    public bool Reminder5Sent { get; set; }
    public bool Reminder15Sent { get; set; }
    // Banked focus/pause/break time. These are runtime fields, not part
    // of the shared document schema, so they persist in app-state
    // (DPAPI) and survive a process restart without entering any backup.
    public long FocusElapsedMs { get; set; }
    public long BlockFocusMs { get; set; }
    public long PauseElapsedMs { get; set; }
    public long BreakElapsedMs { get; set; }
}
