namespace DjnProctor.Core;

/// <summary>Export canonicalisation (unified with Android): a copy of
/// the local document is brought to the exact form strict import
/// accepts — legacy event details converted, orphan references
/// recovered, counters and scores recomputed from the events,
/// codeAttempts derived, AI consent left behind — or export refuses
/// with a report naming what cannot be canonicalised without losing
/// meaning. The live document is never mutated. Recovery holds at
/// the ceilings too: a missing area/template/session is recovered
/// as a record while there is room, and at the cap the reference is
/// remapped to an existing record (or detached, for events) instead
/// of crossing the ceiling or dropping the record.</summary>
public static class ExportCanonical
{
    private static string Clean(string? v, int max) =>
        TextUtil.TruncateSafe(
            Validation.TrimUnified(Validation.StripBidi(v ?? "")), max);

    private static string CleanOr(string? v, int max, string fallback)
    {
        string c = Clean(v, max);
        return c.Length == 0 ? fallback : c;
    }

    /// <summary>Multiline note cleaning for export: LF preserved,
    /// bidi/other controls removed or spaced, never flattened.</summary>
    private static string CleanMultiline(string? v, int max) =>
        TextUtil.TruncateSafe(Validation.CleanMultiline(v), max);

    private static string LowerGuid(string? id) =>
        id is null ? "" : Validation.NormalizedIdKey(id);

    private static long ClampStamp(long v) =>
        Math.Clamp(v, 0, DocumentBounds.MaxTimestampMs);

    private static bool StrictId(string? id) =>
        Validation.IsStrictId(id);

    private static void RequireId(string? id, string kind)
    {
        if (!StrictId(id))
            throw new InvalidDataException(
                $"Export refused: a {kind} id is not in canonical form.");
    }

    // 0 broken, 1 chain itself is evidence (exact or GUID
    // case repair only), 2 session stamps are evidence
    // (restoring them repairs the chain).
    private static int SourceChainVerifies(DataDocument source)
    {
        if (IntegrityLog.VerifyAllowingLegacyBackwards(
                source.Events).Ok) return 1;
        var guidOnly = source.Events.Select(e => new IntegrityEvent
        {
            Seq = e.Seq, At = e.At, Type = e.Type,
            SessionId = e.SessionId is null
                ? null : LowerGuid(e.SessionId),
            Detail = e.Detail, PrevHash = e.PrevHash,
            Hash = e.Hash,
        }).ToList();
        if (IntegrityLog.VerifyAllowingLegacyBackwards(guidOnly).Ok)
            return 1;
        var sessions = new Dictionary<string, Session>(
            StringComparer.OrdinalIgnoreCase);
        foreach (var sess in source.Sessions)
            sessions[LowerGuid(sess.Id)] = sess;
        var events = source.Events.Select(e =>
        {
            var copy = new IntegrityEvent
            {
                Seq = e.Seq, At = e.At, Type = e.Type,
                SessionId = e.SessionId is null
                    ? null : LowerGuid(e.SessionId),
                Detail = e.Detail, PrevHash = e.PrevHash,
                Hash = e.Hash,
            };
            if (copy.SessionId is not null
                && sessions.TryGetValue(copy.SessionId,
                    out var sess))
            {
                if (copy.Type == EventTypes.SessionStarted
                    && sess.StartedAt is not null)
                    copy.At = sess.StartedAt.Value;
                else if (copy.Type is EventTypes.SessionCompleted
                        or EventTypes.SessionBroken
                        or EventTypes.SessionCancelled
                        or EventTypes.EmergencyBypass)
                {
                    if (sess.EndedAt is not null)
                        copy.At = sess.EndedAt.Value;
                }
            }
            return copy;
        }).ToList();
        return IntegrityLog.Verify(events).Ok ? 2 : 0;
    }

    public static DataDocument ExportableDoc(DataDocument source)
    {
        if (source.Sessions.Any(s => s.IsLive))
            throw new InvalidDataException(
                "Export refused: a session is live.");
        // Export canonicalisation rechains events; running
        // it over a broken source chain would wash tamper
        // evidence into a clean chain. Refuse first. The
        // only breaks allowed are the canonical repairs
        // themselves (GUID case, started/terminal stamp
        // alignment): normalising those back must restore
        // a verifying chain, or export refuses.
        int chainEvidence = SourceChainVerifies(source);
        if (chainEvidence == 0)
            throw new InvalidDataException(
                "Export refused: the integrity chain is broken.");
        if (source.Areas.Count > DocumentBounds.MaxAreas
            || source.Templates.Count > DocumentBounds.MaxTemplates
            || source.ScheduleRules.Count > DocumentBounds.MaxScheduleRules
            || source.Sessions.Count > DocumentBounds.MaxSessions
            || source.Events.Count > DocumentBounds.MaxEvents
            || source.ExitRequests.Count > DocumentBounds.MaxExitRequests)
            throw new InvalidDataException(
                "Export refused: the document is past a backup ceiling.");

        var doc = DocumentClone.Clone(source);
        // GUIDs print lowercase (unified): every id, reference,
        // and req= marker is lowered consistently.
        foreach (var a in doc.Areas) a.Id = LowerGuid(a.Id);
        foreach (var t in doc.Templates) t.Id = LowerGuid(t.Id);
        foreach (var r in doc.ScheduleRules)
        {
            r.Id = LowerGuid(r.Id);
            r.AreaId = LowerGuid(r.AreaId);
            r.TemplateId = LowerGuid(r.TemplateId);
        }
        foreach (var x in doc.Sessions)
        {
            x.Id = LowerGuid(x.Id);
            x.AreaId = LowerGuid(x.AreaId);
            x.TemplateId = LowerGuid(x.TemplateId);
            x.ScheduleRuleId = x.ScheduleRuleId is null
                ? null : LowerGuid(x.ScheduleRuleId);
            x.ExitRequestId = x.ExitRequestId is null
                ? null : LowerGuid(x.ExitRequestId);
            x.RescheduledFromId = x.RescheduledFromId is null
                ? null : LowerGuid(x.RescheduledFromId);
        }
        foreach (var r in doc.ExitRequests)
        {
            r.Id = LowerGuid(r.Id);
            r.SessionId = LowerGuid(r.SessionId);
        }
        foreach (var e in doc.Events)
        {
            e.SessionId = e.SessionId is null
                ? null : LowerGuid(e.SessionId);
            if (e.Detail is not null
                && (e.Detail.Contains("req=")
                    || e.Detail.Contains("from=")
                    || e.Detail.Contains("id=")))
            {
                var parts = e.Detail.Split(';');
                for (int i = 0; i < parts.Length; i++)
                {
                    if (parts[i].StartsWith("req=",
                            StringComparison.Ordinal))
                        parts[i] = "req=" + LowerGuid(parts[i][4..]);
                    else if (parts[i].StartsWith("from=",
                            StringComparison.Ordinal))
                        parts[i] = "from=" + LowerGuid(parts[i][5..]);
                    else if (parts[i].StartsWith("id=",
                            StringComparison.Ordinal)
                        && Validation.IsGuidSpelling(parts[i][3..]))
                        parts[i] = "id=" + LowerGuid(parts[i][3..]);
                }
                e.Detail = string.Join(";", parts);
            }
        }
        // Duplicate or non-canonical ids export under a fresh
        // identity (unified with Android), references repointed
        // to the first record carrying that spelling; export
        // never strands on an id it can rename losslessly.
        Dictionary<string, string> RenameIds<T>(
            List<T> items, Func<T, string> get,
            Action<T, string> set)
        {
            var seen = new Dictionary<string, string>();
            var remap = new Dictionary<string, string>();
            foreach (var item in items)
            {
                string id = get(item) ?? "";
                string key = Validation.NormalizedIdKey(id);
                if (StrictId(id) && !seen.ContainsKey(key))
                {
                    seen[key] = id;
                    continue;
                }
                // Duplicate ids and over-long ids refuse
                // export; only a single non-canonical id is
                // renamed and remapped.
                if (seen.ContainsKey(key) || id.Length > 200)
                    throw new InvalidDataException(
                        "Export refused: duplicate or over-long id.");
                string fresh = Ids.NewUnique(
                    seen.Values.Concat(items.Select(get)));
                if (!remap.ContainsKey(id))
                    remap[id] = fresh;
                set(item, fresh);
            }
            return remap;
        }
        string Remap(Dictionary<string, string> map, string? id) =>
            id is not null && map.TryGetValue(id, out var fresh)
                ? fresh : id ?? "";
        var areaRemap = RenameIds(doc.Areas, a => a.Id,
            (a, v) => a.Id = v);
        var templateIdRemap = RenameIds(doc.Templates, t => t.Id,
            (t, v) => t.Id = v);
        var ruleRemap = RenameIds(doc.ScheduleRules, r => r.Id,
            (r, v) => r.Id = v);
        var sessionRemap = RenameIds(doc.Sessions, s => s.Id,
            (s, v) => s.Id = v);
        var exitRemap = RenameIds(doc.ExitRequests, r => r.Id,
            (r, v) => r.Id = v);
        foreach (var r in doc.ScheduleRules)
        {
            r.AreaId = Remap(areaRemap, r.AreaId);
            r.TemplateId = Remap(templateIdRemap, r.TemplateId);
        }
        foreach (var x in doc.Sessions)
        {
            x.AreaId = Remap(areaRemap, x.AreaId);
            x.TemplateId = Remap(templateIdRemap, x.TemplateId);
            if (x.ScheduleRuleId is not null)
                x.ScheduleRuleId = Remap(ruleRemap, x.ScheduleRuleId);
            if (x.ExitRequestId is not null)
                x.ExitRequestId = Remap(exitRemap, x.ExitRequestId);
            if (x.RescheduledFromId is not null)
                x.RescheduledFromId =
                    Remap(sessionRemap, x.RescheduledFromId);
        }
        foreach (var r in doc.ExitRequests)
            r.SessionId = Remap(sessionRemap, r.SessionId);
        foreach (var e in doc.Events)
        {
            if (e.SessionId is not null)
                e.SessionId = Remap(sessionRemap, e.SessionId);
            if (e.Detail is not null && e.Detail.Contains('='))
            {
                var parts = e.Detail.Split(';');
                for (int i = 0; i < parts.Length; i++)
                {
                    if (parts[i].StartsWith("req=",
                            StringComparison.Ordinal))
                        parts[i] = "req="
                            + Remap(exitRemap, parts[i][4..]);
                    else if (parts[i].StartsWith("from=",
                            StringComparison.Ordinal))
                        parts[i] = "from="
                            + Remap(sessionRemap, parts[i][5..]);
                }
                e.Detail = string.Join(";", parts);
            }
        }

        // ---- Areas: canonical text and lists. ----
        foreach (var a in doc.Areas)
        {
            RequireId(a.Id, "area");
            a.Name = CleanOr(a.Name, DocumentBounds.MaxNameLength,
                "Deleted area");
            if (!Validation.IsValidEntityName(a.Name))
                a.Name = "Deleted area";
            a.Goal = Clean(a.Goal, DocumentBounds.MaxTextLength);
            a.CreatedAt = ClampStamp(a.CreatedAt);
            a.BlockedApps = CanonicalApps(a.BlockedApps);
            a.AllowedApps = CanonicalApps(a.AllowedApps);
            a.BlockedSites = CanonicalSites(a.BlockedSites);
            a.AllowedSites = CanonicalSites(a.AllowedSites);
            // Blocked wins an overlap the UI would have refused.
            var blockedApps = new HashSet<string>(a.BlockedApps,
                StringComparer.OrdinalIgnoreCase);
            a.AllowedApps.RemoveAll(blockedApps.Contains);
            var blockedSites = new HashSet<string>(a.BlockedSites
                .Select(Validation.NormalizeSiteForCompare));
            a.AllowedSites.RemoveAll(s => blockedSites.Contains(
                Validation.NormalizeSiteForCompare(s)));
        }
        var areaIds = new HashSet<string>(doc.Areas.Select(a => a.Id));
        // Normalised-id index, gathered once: recovery is
        // called per reference, and rescanning every record
        // (allocating a normalised key per record per call)
        // made export memory/time quadratic at the ceilings.
        var areaByKey = new Dictionary<string, Area>();
        foreach (var a in doc.Areas)
            areaByKey.TryAdd(Validation.NormalizedIdKey(a.Id), a);
        var ruleAreaIds = new HashSet<string>(
            doc.ScheduleRules.Select(r => r.AreaId));
        string? recoveredAreaId = null;
        string RecoverArea(string? missingId, bool? archived = null)
        {
            if (missingId is not null && areaIds.Contains(missingId))
                return missingId;
            if (missingId is not null)
            {
                // A GUID in another case is the same area.
                if (areaByKey.TryGetValue(
                        Validation.NormalizedIdKey(missingId),
                        out var same))
                    return same.Id;
            }
            if (missingId is null && recoveredAreaId is not null)
                return recoveredAreaId;
            if (missingId is null
                && areaByKey.TryGetValue("recovered-area",
                    out var existingRecovered))
            {
                recoveredAreaId = existingRecovered.Id;
                return recoveredAreaId;
            }
            if (doc.Areas.Count < DocumentBounds.MaxAreas)
            {
                var recovered = new Area
                {
                    Id = StrictId(missingId) ? missingId!
                        : "recovered-area",
                    Name = "Deleted area",
                    Goal = "",
                    CreatedAt = 0,
                    // Rule-referenced recovered areas stay live;
                    // session-only and orphan ones archive
                    // (unified with Android).
                    Archived = archived
                        ?? (missingId is null
                            || !ruleAreaIds.Contains(missingId)),
                };
                doc.Areas.Add(recovered);
                areaIds.Add(recovered.Id);
                areaByKey.TryAdd(
                    Validation.NormalizedIdKey(recovered.Id),
                    recovered);
                if (missingId is null) recoveredAreaId = recovered.Id;
                return recovered.Id;
            }
            // At the cap: existing recovered area, else first
            // non-archived, else first (Android redirect).
            return (areaByKey.GetValueOrDefault("recovered-area")
                    ?? doc.Areas.FirstOrDefault(a => !a.Archived)
                    ?? doc.Areas[0]).Id;
        }

        // ---- Templates: an edited built-in becomes a custom copy
        // under a fresh identity, references remapped; it is never
        // silently reset to the standard values. ----
        // Remap keys are built-in ids: a reference in any
        // letter case follows the edited built-in's fresh
        // identity, never the canonical template.
        var templateRemap = new Dictionary<string, string>(
            StringComparer.OrdinalIgnoreCase);
        foreach (var t in doc.Templates)
        {
            // A fake builtin-/builtin: id (any case) is not
            // refused: it exports under a fresh custom identity
            // below, references remapped.
            bool fakeBuiltin = BuiltInTemplates.ById(t.Id) is null
                && (t.Id.StartsWith("builtin-",
                        StringComparison.OrdinalIgnoreCase)
                    || t.Id.StartsWith("builtin:",
                        StringComparison.OrdinalIgnoreCase));
            if (!fakeBuiltin) RequireId(t.Id, "template");
            // A name past the cap is a deleted template in
            // the document language, as on Android, never a
            // silently truncated 5,000-character name.
            if (t.Name is not null
                && t.Name.Length > DocumentBounds.MaxNameLength)
                t.Name = doc.Settings.Language == "ar"
                    ? "قالب محذوف" : "Deleted template";
            t.Name = CleanOr(t.Name, DocumentBounds.MaxNameLength,
                "Deleted template");
            if (!Validation.IsValidEntityName(t.Name))
                t.Name = "Deleted template";
            if (!Enum.IsDefined(t.Kind)) t.Kind = TemplateKind.Custom;
            if (!Enum.IsDefined(t.Strictness))
                t.Strictness = Strictness.Standard;
            t.FocusMinutes = Math.Clamp(t.FocusMinutes, 1, 1440);
            t.BreakMinutes = Math.Clamp(t.BreakMinutes, 0, 720);
            t.BreaksAllowed = Math.Clamp(t.BreaksAllowed, 0, 50);
            t.PausesAllowed = Math.Clamp(t.PausesAllowed, 0, 50);
            t.PauseMaxMinutes = Math.Clamp(t.PauseMaxMinutes, 0, 720);
            if (t.BreakMinutes == 0) t.BreaksAllowed = 0;
            if (t.PausesAllowed > 0 && t.PauseMaxMinutes == 0)
                t.PauseMaxMinutes = 1;
            if (t.Kind == TemplateKind.Exam) t.Strictness = Strictness.Exam;
            if (t.Strictness == Strictness.Exam)
            {
                t.PausesAllowed = 0;
                t.BreaksAllowed = 0;
            }
            // Composite repair: a locally stored
            // template over the focus*(breaks+1) week cap
            // sheds pauses, then breaks, deterministically
            // instead of failing strict export whole.
            while (Validation.TemplateCompositeMinutes(t)
                    > 7L * 24 * 60 && t.PausesAllowed > 0)
                t.PausesAllowed--;
            while (Validation.TemplateCompositeMinutes(t)
                    > 7L * 24 * 60 && t.BreaksAllowed > 0)
                t.BreaksAllowed--;
            var canonical = BuiltInTemplates.ById(t.Id);
            if (canonical is not null)
            {
                bool exact = BuiltInTemplates.IsCanonicalName(
                        canonical, t.Name)
                    && t.Kind == canonical.Kind
                    && t.FocusMinutes == canonical.FocusMinutes
                    && t.BreakMinutes == canonical.BreakMinutes
                    && t.BreaksAllowed == canonical.BreaksAllowed
                    && t.PausesAllowed == canonical.PausesAllowed
                    && t.PauseMaxMinutes == canonical.PauseMaxMinutes
                    && t.Strictness == canonical.Strictness;
                if (exact)
                {
                    t.IsBuiltIn = true;
                    t.Name = canonical.Name;
                    // BUILTIN-DEEP prints as builtin-deep.
                    t.Id = canonical.Id;
                }
                else
                {
                    string fresh = Ids.NewUnique(
                        doc.Templates.Select(x => x.Id));
                    templateRemap[t.Id] = fresh;
                    t.Id = fresh;
                    t.IsBuiltIn = false;
                    if (t.Kind == TemplateKind.Exam)
                        t.Kind = TemplateKind.Custom;
                }
            }
            else
            {
                // A stored unknown template claiming built-in
                // (orphan builtin) exports as a fresh custom
                // identity, references remapped.
                bool orphanBuiltin = t.IsBuiltIn;
                t.IsBuiltIn = false;
                if (fakeBuiltin || orphanBuiltin)
                {
                    string fresh = Ids.NewUnique(
                        doc.Templates.Select(x => x.Id));
                    templateRemap[t.Id] = fresh;
                    t.Id = fresh;
                    if (orphanBuiltin) t.Kind = TemplateKind.Custom;
                }
            }
        }
        // Ordinary templates past 994 without the complete
        // built-ins would materialise past the ceiling on
        // Android and strand there: refuse with a named report
        // instead of producing a stuck document (unified).
        if (DocumentBounds.TemplateTotalWithBuiltIns(doc)
                > DocumentBounds.MaxTemplates)
            throw new InvalidDataException(
                "Export refused: templates plus the built-in "
                + "templates exceed the backup ceiling; delete "
                + "custom templates before exporting.");
        var templateIds = new HashSet<string>(doc.Templates.Select(t => t.Id));
        var templateByKey = new Dictionary<string, Template>();
        foreach (var t in doc.Templates)
            templateByKey.TryAdd(
                Validation.NormalizedIdKey(t.Id), t);
        string RecoverTemplate(string? missingId)
        {
            if (missingId is not null
                && templateRemap.TryGetValue(missingId, out var remapped))
                return remapped;
            if (missingId is not null && templateIds.Contains(missingId))
                return missingId;
            if (missingId is not null)
            {
                if (templateByKey.TryGetValue(
                        Validation.NormalizedIdKey(missingId),
                        out var same))
                    return same.Id;
                if (BuiltInTemplates.ById(missingId) is { } canon)
                    return canon.Id;
            }
            if (missingId is null
                && templateByKey.TryGetValue(
                    "recovered-template", out var existing))
                return existing.Id;
            // A missing template stays: a recovered template
            // record carries the missing id (a completed
            // session keeps its template), while there is
            // room under the ceiling including built-ins. A
            // fake builtin id is never recreated; it redirects.
            bool fakeBuiltin = missingId is not null
                && (missingId.StartsWith("builtin-",
                        StringComparison.OrdinalIgnoreCase)
                    || missingId.StartsWith("builtin:",
                        StringComparison.OrdinalIgnoreCase));
            if (!fakeBuiltin
                && DocumentBounds.TemplateTotalWithBuiltIns(doc)
                    < DocumentBounds.MaxTemplates)
            {
                var recovered = new Template
                {
                    Id = StrictId(missingId) ? missingId!
                        : "recovered-template",
                    Name = "Deleted template",
                    Kind = TemplateKind.Custom,
                    FocusMinutes = 50,
                    BreakMinutes = 0,
                    BreaksAllowed = 0,
                    PausesAllowed = 0,
                    PauseMaxMinutes = 0,
                    Strictness = Strictness.Standard,
                    IsBuiltIn = false,
                };
                doc.Templates.Add(recovered);
                templateIds.Add(recovered.Id);
                templateByKey.TryAdd(
                    Validation.NormalizedIdKey(recovered.Id),
                    recovered);
                return recovered.Id;
            }
            // At the cap: existing recovered template, else a
            // stored built-in, else first, else builtin-deep
            // materialising under the ceiling (Android).
            return templateByKey
                    .GetValueOrDefault("recovered-template")?.Id
                ?? doc.Templates.FirstOrDefault(t =>
                    BuiltInTemplates.ById(t.Id) is not null)?.Id
                ?? doc.Templates.FirstOrDefault()?.Id
                ?? "builtin-deep";
        }
        // ---- Schedule rules. ----
        foreach (var r in doc.ScheduleRules)
        {
            RequireId(r.Id, "schedule rule");
            r.AreaId = RecoverArea(r.AreaId, archived: false);
            r.TemplateId = RecoverTemplate(r.TemplateId);
            r.Weekdays = r.Weekdays.Where(d => d is >= 1 and <= 7)
                .Distinct().OrderBy(d => d).ToList();
            if (r.Weekdays.Count == 0)
            {
                r.Weekdays = new List<int> { 1 };
                r.Enabled = false;
            }
            r.StartMinuteOfDay = Math.Clamp(r.StartMinuteOfDay, 0, 1439);
            r.GoalText = CleanOr(r.GoalText, DocumentBounds.MaxTextLength,
                "Recovered goal");
            if (!Validation.IsVisibleGoal(r.GoalText))
                r.GoalText = "Recovered goal";
        }
        var ruleIds = new HashSet<string>(doc.ScheduleRules.Select(r => r.Id));

        // ---- Sessions (existing). ----
        foreach (var s in doc.Sessions)
        {
            RequireId(s.Id, "session");
            if (!Enum.IsDefined(s.State)) s.State = SessionState.Cancelled;
            s.AreaId = RecoverArea(s.AreaId);
            s.TemplateId = RecoverTemplate(s.TemplateId);
            if (s.ScheduleRuleId is not null
                && !ruleIds.Contains(s.ScheduleRuleId))
                s.ScheduleRuleId = null;
            s.GoalText = CleanOr(s.GoalText, DocumentBounds.MaxTextLength,
                "Recovered goal");
            if (!Validation.IsVisibleGoal(s.GoalText))
                s.GoalText = "Recovered goal";
            s.PlannedStart = Math.Clamp(s.PlannedStart, 1,
                DocumentBounds.MaxTimestampMs);
            s.PlannedMinutes = Math.Clamp(s.PlannedMinutes, 1, 1440);
            s.StartedAt = s.StartedAt is null ? null : ClampStamp(s.StartedAt.Value);
            s.EndedAt = s.EndedAt is null ? null : ClampStamp(s.EndedAt.Value);
            switch (s.State)
            {
                case SessionState.Scheduled:
                case SessionState.Checkin:
                    s.StartedAt = null;
                    s.EndedAt = null;
                    break;
                case SessionState.Missed:
                    s.StartedAt = null;
                    s.EndedAt = Math.Min(
                        DocumentBounds.MaxTimestampMs,
                        s.PlannedStart
                        + Scheduling.MissedAfterMinutes * 60000L);
                    break;
                case SessionState.Cancelled:
                    // startedAt remains exactly as recorded.
                    s.EndedAt ??= s.StartedAt ?? s.PlannedStart;
                    if (s.StartedAt is not null
                        && s.EndedAt < s.StartedAt)
                        s.EndedAt = s.StartedAt;
                    break;
                default:
                    s.StartedAt ??= s.PlannedStart;
                    s.EndedAt ??= s.StartedAt;
                    if (s.EndedAt < s.StartedAt) s.EndedAt = s.StartedAt;
                    break;
            }
            s.PauseStartedAt = null;
            s.BreakStartedAt = null;
            s.Outcome ??= new SessionOutcome();
            // Missed outcome is preserved (unified), cleaned
            // like a terminal session's.
            if (s.State is SessionState.Scheduled or SessionState.Checkin)
                s.Outcome = new SessionOutcome();
            else
            {
                s.Outcome.DoneCount = Math.Clamp(s.Outcome.DoneCount, 0,
                    DocumentBounds.MaxDoneCount);
                s.Outcome.DoneUnit = Clean(s.Outcome.DoneUnit,
                    DocumentBounds.MaxNameLength);
                s.Outcome.StuckPoint = CleanMultiline(
                    s.Outcome.StuckPoint, DocumentBounds.MaxTextLength);
                s.Outcome.Note = CleanMultiline(s.Outcome.Note,
                    DocumentBounds.MaxTextLength);
            }
        }
        var sessionIds = new HashSet<string>(doc.Sessions.Select(s => s.Id));
        var sessionByKey = new Dictionary<string, Session>();
        foreach (var sess in doc.Sessions)
            sessionByKey.TryAdd(
                Validation.NormalizedIdKey(sess.Id), sess);
        var recoveredSessionIds = new HashSet<string>();
        Session? RecoverSession(string? missingId, long atMs,
            SessionState state = SessionState.Broken)
        {
            if (missingId is not null
                && sessionByKey.TryGetValue(
                    Validation.NormalizedIdKey(missingId),
                    out var same))
                return same;
            if (doc.Sessions.Count >= DocumentBounds.MaxSessions)
                return null;
            long planned = Math.Clamp(atMs, 1,
                DocumentBounds.MaxTimestampMs);
            // The recovered record's state matches what
            // references it (an exit or activity event needs a
            // started session), so the semantic matrix accepts
            // the export instead of stranding it.
            var recovered = new Session
            {
                Id = StrictId(missingId) ? missingId! : Ids.New(),
                AreaId = RecoverArea(null),
                TemplateId = RecoverTemplate(null),
                State = state,
                GoalText = "Recovered record",
                PlannedStart = planned,
                PlannedMinutes = 50,
                StartedAt = state is SessionState.Completed
                        or SessionState.Broken ? planned : null,
                EndedAt = state switch
                {
                    SessionState.Scheduled => null,
                    SessionState.Missed => Math.Min(
                        DocumentBounds.MaxTimestampMs, planned
                        + Scheduling.MissedAfterMinutes * 60000L),
                    _ => planned,
                },
            };
            doc.Sessions.Add(recovered);
            sessionIds.Add(recovered.Id);
            sessionByKey.TryAdd(
                Validation.NormalizedIdKey(recovered.Id),
                recovered);
            recoveredSessionIds.Add(recovered.Id);
            return recovered;
        }
        static SessionState StateForEvent(string type) => type switch
        {
            EventTypes.SessionCompleted => SessionState.Completed,
            EventTypes.SessionMissed => SessionState.Missed,
            EventTypes.SessionCancelled => SessionState.Cancelled,
            EventTypes.SessionScheduled
                or EventTypes.SessionRescheduled =>
                SessionState.Scheduled,
            EventTypes.CheckinStarted => SessionState.Missed,
            _ => SessionState.Broken,
        };

        // ---- Exit requests. ----
        var remappedExitIds = new HashSet<string>();
        foreach (var r in doc.ExitRequests)
        {
            RequireId(r.Id, "exit request");
            if (!Enum.IsDefined(r.Category)) r.Category = ExitCategory.Other;
            if (!Enum.IsDefined(r.Decision)) r.Decision = ExitDecision.Rejected;
            r.At = ClampStamp(r.At);
            if (!sessionIds.Contains(r.SessionId))
            {
                var recovered = RecoverSession(r.SessionId, r.At,
                    SessionState.Broken);
                if (recovered is not null) r.SessionId = recovered.Id;
                else
                    // At the session ceiling an orphan exit
                    // request refuses export by name (unified):
                    // it is never remapped onto an unrelated
                    // session, which would falsify its record.
                    throw new InvalidDataException(
                        "Export refused: an orphan exit request "
                        + "at the session ceiling cannot be "
                        + "recovered without falsifying it.");
            }
            r.Answers ??= new ExitAnswers();
            r.Answers.Category = r.Category;
            r.Answers.ConsequenceText = CleanMultiline(
                r.Answers.ConsequenceText, DocumentBounds.MaxTextLength);
            r.Answers.DelegateNote = Clean(r.Answers.DelegateNote,
                DocumentBounds.MaxTextLength);
            r.ReasonText = CleanMultiline(r.ReasonText,
                DocumentBounds.MaxTextLength);
            r.Answers.ReasonText = r.ReasonText;
            r.Answers.LearnedMinutesAgo = r.Answers.LearnedMinutesAgo is null
                ? null
                : Math.Clamp(r.Answers.LearnedMinutesAgo.Value, 0, 100_000);
            r.Score = ExitEvaluator.StoredScore(r.Score,
                r.Decision == ExitDecision.Approved);
            r.Reasons = (r.Reasons ?? new List<string>())
                .Select(x => Clean(x, 300))
                .Select(x => x == "pending-decision"
                    ? "pending_interrupted" : x)
                .Where(x => x.Length > 0).Distinct().Take(50).ToList();
            if (r.DecidedBy is not ("local" or "ai:openai-compatible"
                    or "ai:anthropic" or "ai:gemini"))
                r.DecidedBy = "local";
            if (r.Decision == ExitDecision.Rejected)
            {
                r.CodeHash = null;
                r.CodeExpiresAt = null;
                r.CodeUsedAt = null;
            }
            else if (r.CodeHash is not null && !IsHex64(r.CodeHash))
            {
                // A malformed hash cannot travel; codeUsedAt
                // alone is accepted and stays.
                r.CodeHash = null;
                r.CodeExpiresAt = null;
            }
            else if (r.CodeHash is not null && r.CodeExpiresAt is null)
                r.CodeHash = null;
            r.CodeExpiresAt = r.CodeExpiresAt is null
                ? null : ClampStamp(r.CodeExpiresAt.Value);
            r.CodeUsedAt = r.CodeUsedAt is null
                ? null : ClampStamp(r.CodeUsedAt.Value);
            if (r.CodeUsedAt is not null && r.CodeExpiresAt is not null
                && r.CodeUsedAt > r.CodeExpiresAt)
                throw new InvalidDataException(
                    "Export refused: a code was used after its expiry.");
        }

        // ---- Events: legacy details convert, orphans recover or
        // detach at the cap, then the chain is rebuilt. ----
        var exitSessionById = doc.ExitRequests
            .ToDictionary(r => r.Id, r => r.SessionId);
        foreach (var e in doc.Events)
        {
            if (!EventTypes.All.Contains(e.Type))
                throw new InvalidDataException(
                    $"Export refused: unknown event type at seq {e.Seq}.");
            e.At = ClampStamp(e.At);
            string detail = IntegrityLog.SanitizeDetail(e.Detail ?? "");
            string? legacy = IntegrityLog.CanonicalizeLegacyDetail(
                e.Type, detail);
            if (legacy is not null) detail = legacy;
            if (!IntegrityLog.IsCanonicalDetail(e.Type, detail))
                throw new InvalidDataException(
                    $"Export refused: event seq {e.Seq} detail cannot be canonicalised.");
            e.Detail = detail;
            if (e.SessionId is not null && !sessionIds.Contains(e.SessionId))
            {
                var recovered = RecoverSession(e.SessionId, e.At,
                    StateForEvent(e.Type));
                e.SessionId = recovered?.Id;
            }
            else if (e.SessionId is not null
                && recoveredSessionIds.Contains(e.SessionId))
            {
                // A later event for the same recovered session
                // may upgrade its state (pause, then completed);
                // a contradictory terminal event detaches
                // instead of breaking the semantic matrix.
                var rec = doc.Sessions.First(s => s.Id == e.SessionId);
                var desired = StateForEvent(e.Type);
                bool terminalConflict =
                    rec.State is SessionState.Completed
                        or SessionState.Broken
                    && desired is SessionState.Completed
                        or SessionState.Broken
                        or SessionState.Missed
                        or SessionState.Cancelled
                    && desired != rec.State;
                if (terminalConflict
                    || (e.Type == EventTypes.EmergencyBypass
                        && rec.State == SessionState.Completed))
                    e.SessionId = null;
                else if (desired is SessionState.Completed
                        or SessionState.Broken
                    && rec.State is not (SessionState.Completed
                        or SessionState.Broken))
                {
                    rec.State = desired;
                    rec.StartedAt ??= rec.PlannedStart;
                    rec.EndedAt = Math.Max(rec.PlannedStart,
                        Math.Clamp(e.At, 1,
                            DocumentBounds.MaxTimestampMs));
                }
                else if (desired == SessionState.Missed
                    && rec.State == SessionState.Scheduled)
                {
                    rec.State = SessionState.Missed;
                    rec.EndedAt = Math.Min(
                        DocumentBounds.MaxTimestampMs,
                        rec.PlannedStart
                        + Scheduling.MissedAfterMinutes * 60000L);
                }
                else if (desired == SessionState.Cancelled
                    && rec.State is SessionState.Scheduled
                        or SessionState.Missed)
                {
                    rec.State = SessionState.Cancelled;
                    rec.StartedAt = null;
                    rec.EndedAt ??= rec.PlannedStart;
                }
            }
            // A code_attempt or code_reissued marker for a
            // request remapped at the session cap must not
            // inflate (or fail to reset) the host session's
            // derived counter: detach it from the session.
            if (e.Type == EventTypes.ExitRequested
                && (e.Detail.StartsWith("kind=code_attempt;req=",
                        StringComparison.Ordinal)
                    || e.Detail.StartsWith("kind=code_reissued;req=",
                        StringComparison.Ordinal)))
            {
                string reqId = e.Detail.Split(';')[1][4..];
                // Only a cap-remapped request's markers detach
                // (becoming empty-session markers that still
                // count for it); a foreign session's marker
                // stays foreign and never counts.
                if (remappedExitIds.Contains(reqId)
                    && exitSessionById.TryGetValue(reqId, out var owner)
                    && e.SessionId is not null && e.SessionId != owner)
                    e.SessionId = null;
            }
        }
        // Duplicate terminal events detach past the first, and a
        // terminal session missing its terminal event gains one
        // while the event ceiling has room; at the cap export
        // refuses by name rather than crossing it.
        var recoveredEvents = new HashSet<IntegrityEvent>();
        {
            var terminalSeen = new HashSet<string>();
            foreach (var e in doc.Events.OrderBy(e => e.Seq))
            {
                if (e.SessionId is null) continue;
                if (e.Type is EventTypes.SessionCompleted
                        or EventTypes.SessionBroken
                        or EventTypes.SessionMissed
                        or EventTypes.SessionCancelled
                        or EventTypes.EmergencyBypass
                    && !terminalSeen.Add(e.SessionId + "|" + e.Type))
                    e.SessionId = null;
            }
            var typesBySession = doc.Events
                .Where(e => e.SessionId is not null)
                .GroupBy(e => e.SessionId!)
                .ToDictionary(g => g.Key,
                    g => g.Select(e => e.Type).ToHashSet());
            foreach (var sess in doc.Sessions.Where(x => x.IsTerminal))
            {
                var have = typesBySession.TryGetValue(sess.Id, out var set)
                    ? set : new HashSet<string>();
                var neededList = new List<string>();
                string? needed = sess.State switch
                {
                    SessionState.Completed
                        when !have.Contains(EventTypes.SessionCompleted) =>
                        EventTypes.SessionCompleted,
                    SessionState.Broken
                        when !have.Contains(EventTypes.SessionBroken)
                            && !have.Contains(EventTypes.EmergencyBypass) =>
                        EventTypes.SessionBroken,
                    SessionState.Missed
                        when !have.Contains(EventTypes.SessionMissed) =>
                        EventTypes.SessionMissed,
                    SessionState.Cancelled
                        when !have.Contains(EventTypes.SessionCancelled) =>
                        EventTypes.SessionCancelled,
                    _ => null,
                };
                if (needed is not null) neededList.Add(needed);
                // Standing emergency flag is never erased:
                // a broken session flagged emergency without
                // its event gains emergency_bypass (Android).
                if (sess.State == SessionState.Broken
                    && sess.EmergencyBypass
                    && !have.Contains(EventTypes.EmergencyBypass)
                    && !neededList.Contains(
                        EventTypes.EmergencyBypass))
                    neededList.Add(EventTypes.EmergencyBypass);
                if (neededList.Count == 0) continue;
                // At the ceiling the emergency event alone
                // is the broken record; drop a redundant
                // session_broken addition first.
                while (doc.Events.Count + neededList.Count
                        > DocumentBounds.MaxEvents
                    && neededList.Count > 1)
                    neededList.Remove(
                        EventTypes.SessionBroken);
                if (doc.Events.Count + neededList.Count
                    > DocumentBounds.MaxEvents)
                {
                    // Convert this session's own
                    // session_broken slot to the emergency
                    // record rather than erasing the flag.
                    var slot = neededList.Count == 1
                        && neededList[0]
                            == EventTypes.EmergencyBypass
                        ? doc.Events.FirstOrDefault(e =>
                            e.SessionId == sess.Id
                            && e.Type
                                == EventTypes.SessionBroken)
                        : null;
                    if (slot is null)
                        throw new InvalidDataException(
                            "Export refused: a terminal session has no "
                            + "terminal event and the event ceiling is full.");
                    slot.Type = EventTypes.EmergencyBypass;
                    continue;
                }
                foreach (string type in neededList)
                {
                    var added = new IntegrityEvent
                    {
                        Seq = doc.Events.Count + 1,
                        At = Math.Clamp(
                            sess.EndedAt ?? sess.PlannedStart,
                            1, DocumentBounds.MaxTimestampMs),
                        Type = type,
                        SessionId = sess.Id,
                        Detail = "",
                    };
                    recoveredEvents.Add(added);
                    doc.Events.Add(added);
                }
            }
        }
        doc.Events = doc.Events.OrderBy(e => e.Seq).ToList();
        // Emergency normalization (Android): every emergency
        // line is stamped its session's endedAt and relocated
        // to that position. An old pair whose emergency stamp
        // differs from the broken stamp, and an old single
        // emergency line, both normalize instead of refusing;
        // the event moves to endedAt, never endedAt to it.
        var normalizedEmergency = new HashSet<IntegrityEvent>();
        {
            var byId0 = new Dictionary<string, Session>();
            foreach (var sess in doc.Sessions)
                byId0[sess.Id] = sess;
            foreach (var e in doc.Events)
            {
                if (e.Type != EventTypes.EmergencyBypass
                    || e.SessionId is null
                    || !byId0.TryGetValue(e.SessionId,
                        out var owner))
                    continue;
                long target = Math.Clamp(
                    owner.EndedAt
                        ?? doc.Events.FirstOrDefault(x =>
                            x.SessionId == e.SessionId
                            && x.Type
                                == EventTypes.SessionBroken)
                            ?.At
                        ?? e.At,
                    1, DocumentBounds.MaxTimestampMs);
                owner.EndedAt ??= target;
                if (e.At != target)
                {
                    e.At = target;
                    normalizedEmergency.Add(e);
                }
                // The pair stands together at endedAt: an old
                // broken stamp differing from it normalizes
                // with its emergency line, not refused.
                foreach (var pair in doc.Events.Where(x =>
                             x.SessionId == e.SessionId
                             && x.Type
                                 == EventTypes.SessionBroken
                             && x.At != target))
                {
                    pair.At = target;
                    normalizedEmergency.Add(pair);
                }
            }
        }
        // Times canonicalise with the chain: a session's
        // started/terminal events carry its own stamps
        // (missed noticed at or after its end), then events
        // order by time (seq breaks ties) so the exported
        // log is non-decreasing and strict import accepts
        // the file this export writes. A terminal event
        // recovered at the end lands at its true time, not
        // after later history.
        {
            var byId = new Dictionary<string, Session>();
            foreach (var sess in doc.Sessions) byId[sess.Id] = sess;
            foreach (var e in doc.Events)
            {
                if (e.SessionId is null
                    || !byId.TryGetValue(e.SessionId, out var sess))
                    continue;
                if (chainEvidence == 1)
                {
                    // The chain verified as written: its
                    // event stamps are the evidence, and a
                    // session stamp that disagrees is the
                    // one that moves. Rewriting the event
                    // to a tampered session stamp and
                    // rechaining would wash the tamper.
                    if (e.Type == EventTypes.SessionStarted)
                        sess.StartedAt = e.At;
                    else if (e.Type is EventTypes.SessionCompleted
                            or EventTypes.SessionBroken
                            or EventTypes.SessionCancelled)
                        sess.EndedAt = e.At;
                    else if (e.Type
                        == EventTypes.EmergencyBypass)
                    {
                        // Normalized above: the event already
                        // stands at endedAt.
                        if (sess.EndedAt is not null)
                            e.At = sess.EndedAt.Value;
                    }
                    else if (e.Type == EventTypes.SessionMissed)
                    {
                        // Missed end is canonical from the
                        // planned start (clipped at the
                        // ceiling); the noticed-at event
                        // stands at or after it.
                        sess.EndedAt = Math.Min(
                            DocumentBounds.MaxTimestampMs,
                            sess.PlannedStart
                            + Scheduling.MissedAfterMinutes
                                * 60000L);
                        e.At = Math.Max(e.At,
                            sess.EndedAt.Value);
                    }
                    continue;
                }
                if (e.Type == EventTypes.SessionStarted
                    && sess.StartedAt is not null)
                    e.At = sess.StartedAt.Value;
                else if (e.Type is EventTypes.SessionCompleted
                        or EventTypes.SessionBroken
                        or EventTypes.SessionCancelled
                        or EventTypes.EmergencyBypass)
                {
                    if (sess.EndedAt is not null)
                        e.At = sess.EndedAt.Value;
                }
                else if (e.Type == EventTypes.SessionMissed
                    && sess.EndedAt is not null)
                    e.At = Math.Max(e.At, sess.EndedAt.Value);
            }
            // Legacy backwards times export clamped and
            // rechained in seq order (never reordered):
            // each event time rises to its predecessor's.
            var ordered = doc.Events.OrderBy(e => e.Seq)
                .Where(e => !recoveredEvents.Contains(e)
                    && !normalizedEmergency.Contains(e))
                .ToList();
            foreach (var added in recoveredEvents
                         .Concat(normalizedEmergency)
                         .OrderBy(e => e.At))
            {
                int at = ordered.FindIndex(e => e.At > added.At);
                if (at < 0) ordered.Add(added);
                else ordered.Insert(at, added);
            }
            doc.Events = ordered;
            long floor = 0;
            foreach (var e in doc.Events)
            {
                if (e.At < floor) e.At = floor;
                floor = e.At;
            }
            // Session stamps follow the clamped stamps of
            // their started/terminal events.
            foreach (var e in doc.Events)
            {
                if (e.SessionId is null
                    || !byId.TryGetValue(e.SessionId, out var sess2))
                    continue;
                if (e.Type == EventTypes.SessionStarted)
                    sess2.StartedAt = e.At;
                else if (e.Type is EventTypes.SessionCompleted
                        or EventTypes.SessionBroken
                        or EventTypes.SessionCancelled
                        or EventTypes.EmergencyBypass)
                    sess2.EndedAt = e.At;
            }
        }
        string prev = IntegrityLog.GenesisHash;
        for (int i = 0; i < doc.Events.Count; i++)
        {
            var e = doc.Events[i];
            e.Seq = i + 1;
            e.PrevHash = prev;
            e.Hash = IntegrityLog.ComputeHash(e);
            prev = e.Hash;
        }

        // ---- Session references that must resolve exactly. ----
        var exitsById = doc.ExitRequests.ToDictionary(r => r.Id);
        var sessionsById = doc.Sessions.ToDictionary(s => s.Id);
        var recoverySeen = new HashSet<string>();
        foreach (var s in doc.Sessions)
        {
            // exitRequestId is accepted only for an approved
            // request owned by this session; anything else detaches.
            if (s.ExitRequestId is not null
                && !(exitsById.TryGetValue(s.ExitRequestId, out var exitRef)
                    && exitRef.SessionId == s.Id
                    && exitRef.Decision == ExitDecision.Approved))
                s.ExitRequestId = null;
            if (s.RescheduledFromId is not null
                && !(s.RescheduledFromId != s.Id
                    && sessionsById.TryGetValue(s.RescheduledFromId,
                        out var orig)
                    && orig.State == SessionState.Missed
                    && orig.RescheduledFromId is null
                    && recoverySeen.Add(s.RescheduledFromId)))
                s.RescheduledFromId = null;
        }

        // ---- Counters and scores recomputed from the events. ----
        var eventsBySession = doc.Events
            .Where(e => e.SessionId is not null)
            .GroupBy(e => e.SessionId!)
            .ToDictionary(g => g.Key, g => g.ToList());
        var exitsBySession = doc.ExitRequests
            .GroupBy(r => r.SessionId)
            .ToDictionary(g => g.Key, g => g.ToList());
        foreach (var s in doc.Sessions)
        {
            var mine = eventsBySession.TryGetValue(s.Id, out var list)
                ? list : new List<IntegrityEvent>();
            int Count(string type) => mine.Count(e => e.Type == type);
            // Long sums: 22000 pause_ended minutes=100000 must
            // refuse by name, never overflow (unified).
            long SumDetail(string type, string key) => mine
                .Where(e => e.Type == type)
                .Sum(e => (long)Math.Max(0, DetailInt(e.Detail, key)));
            int CounterSum(string type, string key, string field)
            {
                long sum = SumDetail(type, key);
                if (sum > DocumentBounds.MaxCounter)
                    throw new InvalidDataException(
                        $"Export refused: session {field} exceeds "
                        + "the counter ceiling.");
                return (int)sum;
            }
            s.DistractionAttempts = Count(EventTypes.DistractionAttempt);
            s.PauseCount = Count(EventTypes.PauseStarted);
            s.BreakCount = Count(EventTypes.BreakStarted);
            s.PauseOverrunMinutes = CounterSum(
                EventTypes.PauseEnded, "over", "pauseOverrunMinutes");
            s.BreakLateMinutes = CounterSum(
                EventTypes.BreakReturnLate, "minutes", "breakLateMinutes");
            s.PauseMinutesTotal = CounterSum(
                EventTypes.PauseEnded, "minutes", "pauseMinutesTotal");
            s.BreakMinutesTotal = CounterSum(
                EventTypes.BreakEnded, "minutes", "breakMinutesTotal");
            var started = mine.FirstOrDefault(
                e => e.Type == EventTypes.SessionStarted);
            s.LateStartMinutes = started is null ? 0
                : Math.Clamp(DetailInt(started.Detail, "late"), 0,
                    DocumentBounds.MaxCounter);
            s.EmergencyBypass = Count(EventTypes.EmergencyBypass) > 0;
            if (s.State is SessionState.Scheduled or SessionState.Checkin)
            {
                s.FocusScore = null;
                s.IntegrityScore = null;
                s.BreakMinutesTotal = 0;
                s.PauseMinutesTotal = 0;
            }
            else if (s.State == SessionState.Cancelled)
            {
                // Cancelled is unscored (unified).
                s.FocusScore = null;
                s.IntegrityScore = null;
            }
            else
            {
                var myExits = exitsBySession.TryGetValue(s.Id, out var exits)
                    ? exits : new List<ExitRequest>();
                int timingRetries =
                    ExitEvaluator.CountRetriesInCooldown(myExits, s.Id);
                long winStart = (s.StartedAt ?? s.PlannedStart) - 5 * 60000L;
                long winEnd = Scoring.SessionWindowEndMs(s);
                s.FocusScore = Scoring.FocusScore(s, mine).Score;
                s.IntegrityScore = Scoring.IntegrityScore(
                    Scoring.FactsFromSessionEvents(
                        mine, timingRetries, winStart, winEnd)).Score;
            }
        }

        // ---- codeAttempts: the one derived value. ----
        var attemptIndex = DocumentBounds.CodeAttemptIndex(doc.Events);
        foreach (var r in doc.ExitRequests)
            r.CodeAttempts = DocumentBounds.DerivedCodeAttempts(
                attemptIndex, r);

        // ---- Settings: AI consent never travels. ----
        var st = doc.Settings;
        if (st.Language is not (null or "ar" or "en")) st.Language = null;
        st.AiConsentAt = null;
        if (st.AiProvider is null || !Enum.IsDefined(st.AiProvider.Value))
        {
            st.AiProvider = null;
            st.AiModel = null;
            st.AiBaseUrl = null;
        }
        else
        {
            st.AiModel = st.AiModel is null ? null
                : Validation.TrimUnified(st.AiModel);
            if (st.AiModel is { Length: 0 }) st.AiModel = null;
            if (st.AiBaseUrl is { Length: 0 }) st.AiBaseUrl = null;
            if (st.AiModel is not null && !AiGuard.IsValidModel(st.AiModel))
                throw new InvalidDataException(
                    "Export refused: the AI model name is not canonical.");
            if (st.AiProvider == AiProviderKind.OpenAiCompatible
                && st.AiBaseUrl is not null)
            {
                string normalized = AiGuard.NormalizeCustomBaseUrl(st.AiBaseUrl);
                if (!AiGuard.IsValidCustomBaseUrl(normalized))
                    throw new InvalidDataException(
                        "Export refused: the AI base URL is not canonical.");
                st.AiBaseUrl = normalized;
            }
            else st.AiBaseUrl = null;
        }
        // Final guarantee: ceilings and strict form hold, or
        // export refuses by name — never a document above a cap.
        if (doc.Areas.Count > DocumentBounds.MaxAreas
            || doc.Templates.Count > DocumentBounds.MaxTemplates
            || doc.ScheduleRules.Count > DocumentBounds.MaxScheduleRules
            || doc.Sessions.Count > DocumentBounds.MaxSessions
            || doc.Events.Count > DocumentBounds.MaxEvents
            || doc.ExitRequests.Count > DocumentBounds.MaxExitRequests)
            throw new InvalidDataException(
                "Export refused: recovery crossed a backup ceiling.");
        DocumentBounds.Validate(doc);
        DocumentBounds.ValidateStrict(doc);
        return doc;
    }

    private static List<string> CanonicalApps(List<string> apps)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var output = new List<string>();
        foreach (string app in apps ?? new List<string>())
        {
            string? canon = Validation.CanonicalizeAppEntry(app);
            if (canon is null)
                throw new InvalidDataException(
                    "Export refused: an app entry cannot be canonicalised: "
                    + TextUtil.TruncateSafe(app, 80));
            if (canon.Length > DocumentBounds.MaxListItemLength)
                throw new InvalidDataException(
                    "Export refused: an app entry is too long.");
            if (seen.Add(canon)) output.Add(canon);
        }
        if (output.Count > DocumentBounds.MaxListEntries)
            throw new InvalidDataException(
                "Export refused: an app list exceeds the ceiling.");
        return output;
    }

    private static List<string> CanonicalSites(List<string> sites)
    {
        var seen = new Dictionary<string, int>();
        var output = new List<string>();
        foreach (string site in sites ?? new List<string>())
        {
            // Site key, never a silent invisible-pad cleanup:
            // a ZWSP/NBSP site refuses instead of printing
            // cleaned; www/trailing-dot/uppercase fold.
            string canon = Validation.SiteKey(site ?? "");
            if (!Validation.IsBareDomain(canon))
                throw new InvalidDataException(
                    "Export refused: a site entry cannot be canonicalised: "
                    + TextUtil.TruncateSafe(site, 80));
            if (!seen.ContainsKey(canon))
            {
                seen[canon] = output.Count;
                output.Add(canon);
            }
        }
        if (output.Count > DocumentBounds.MaxListEntries)
            throw new InvalidDataException(
                "Export refused: a site list exceeds the ceiling.");
        return output;
    }

    private static int DetailInt(string detail, string key)
    {
        int found = 0;
        bool seen = false;
        foreach (var part in (detail ?? "").Split(';'))
        {
            var kv = part.Split('=', 2);
            if (kv.Length != 2 || kv[0] != key) continue;
            if (seen) return 0; // duplicate key: no credit
            seen = true;
            if (int.TryParse(kv[1],
                    System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture,
                    out int v))
                found = v;
        }
        return found;
    }

    private static bool IsHex64(string? s) =>
        s is { Length: 64 }
        && s.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
}
