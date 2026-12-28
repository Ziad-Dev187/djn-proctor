using System.Windows;
using System.Windows.Controls;
using DjnProctor.Core;
using Orientation = System.Windows.Controls.Orientation;
using Validation = DjnProctor.Core.Validation;

namespace DjnProctor.App;

public sealed partial class MainWindow
{
    // ---------------- onboarding ----------------
    internal UIElement OnboardingPage()
    {
        var lang = Ui.Combo(new[] { "العربية", "English" }, L.Ar ? 0 : 1);
        var root = Ui.V(
            Ui.T("Djn Proctor", 34, true, Ui.Gold),
            Ui.T(L.Subtitle, 20, false, Ui.Muted),
            Ui.Card(Ui.V(
                Ui.T(L.T("أنا المراقب. أعلن القواعد قبل الجلسة، وأحجب ما اخترتَ حجبه، وأوثّق ما حدث فعلًا، وأفحص طلبات الخروج المبكر بدل أن أعرض زر خروج، وأختم كل جلسة بمحضر مكتوب.",
                         "I am the proctor. I announce the rules before a session, block what you chose to block, record what actually happened, examine early-exit requests instead of offering an exit button, and close every session with a written record."), 16),
                Ui.T(L.T("لا أسجّل محتوى الشاشة ولا الرسائل ولا الملفات ولا الموقع. مكالمات الطوارئ والخطر المباشر لا تنتظر بوابة الخروج أبدًا، وزر الطوارئ ظاهر دائمًا.",
                         "I never record screen content, messages, files, or location. Emergency calls and immediate danger never wait for the exit gate, and the emergency button is always visible.")))),
            Ui.Card(Ui.V(
                Ui.T(L.T("الصلاحيات، قبل أن تُطلب", "Permissions, before they are requested"), 17, true),
                Ui.T(L.T("• مراقبة العملية الأمامية أثناء الجلسة فقط، لاكتشاف التطبيقات المحظورة. بلا هذه المراقبة لا يوجد حظر تطبيقات.\n• إغلاق العملية المحظورة: اختياري، بموافقتك، من الإعدادات.\n• حظر المواقع عبر ملف hosts: اختياري، يحتاج صلاحية إدارة، قسم موسوم بوضوح ويُزال عند نهاية الجلسة وعند استرداد عطل. تحذير: تعديل hosts يؤثر على الجهاز كله أثناء الجلسة.\n• منع التنبيهات فوق شاشة القفل أثناء الجلسة: هذا كل ما يفعله، ولا يكتم تنبيهات سطح المكتب.\n• الحظر بالاسم: إعادة تسمية الملف التنفيذي لتطبيق محظور تتجاوز الحظر بالاسم؛ السجل يوثق المحاولات المكتشفة فقط.\n• بياناتك مشفرة محليًا (AES-256-GCM بمفتاح ملفوف بـ DPAPI لحسابك). لا حساب ولا سحابة.",
                         "• Foreground-process watching during sessions only, to detect blocked apps. Without it there is no app blocking.\n• Closing a blocked process: optional, with your consent, in Settings.\n• Site blocking via the hosts file: optional, needs admin rights, a clearly marked section removed at session end and on crash recovery. Warning: hosts changes affect the whole device during the session.\n• Blocking toasts above the lock screen during a session: that is all it does; desktop toasts are not suppressed.\n• Blocking is by name: renaming a blocked app's executable bypasses name blocking; the log records detected attempts only.\n• Your data is encrypted locally (AES-256-GCM, key wrapped by DPAPI for your account). No account, no cloud.")))),
            Ui.Card(Ui.V(Ui.T(L.HonestLimit, 14, false, Ui.Gold))),
            Ui.T(L.T("اللغة", "Language"), 15, true), lang,
            Ui.Btn(L.T("فهمت القواعد — ابدأ", "I understand the rules — begin"), () =>
            {
                if (GateBlocked()) return;
                Store.Data.Settings.Language = lang.SelectedIndex == 0 ? "ar" : "en";
                Store.State.Onboarded = true;
                L.Set(Store.Data.Settings);
                FlowDirection = L.Ar ? System.Windows.FlowDirection.RightToLeft : System.Windows.FlowDirection.LeftToRight;
                BuildNav(); Store.Save();
                if (Store.Data.Areas.Count == 0) Show(() => AreaEditPage(null));
                else Show(DashboardPage);
            }, primary: true));
        return root;
    }

    // ---------------- dashboard ----------------
    internal UIElement DashboardPage()
    {
        // No unconditional save/copy on every dashboard
        // show: materialisation SaveSoons only when it adds
        // sessions, and the tick/close paths save the rest.
        if (!Store.Gated) MaterialiseSchedules();
        long dayStart = Time.Ms(DateTime.Today), dayEnd = Time.Ms(DateTime.Today.AddDays(1));
        var todayAll = Store.Data.Sessions.Where(s => s.PlannedStart >= dayStart && s.PlannedStart < dayEnd)
            .OrderBy(s => s.PlannedStart).ToList();
        var today = todayAll.Take(_todayShown).ToList();
        var week = CachedWeekly();
        var root = Ui.V(Ui.T(L.Today + " · " + DateTime.Today.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture), 26, true));
        if (Store.ReadOnly)
            root.Children.Add(Ui.Card(Ui.V(
                Ui.T(L.T("وضع القراءة فقط: البيانات التالفة محجورة ولم يُكتب فوقها شيء.",
                         "Read-only mode: the corrupt data is quarantined and nothing has been written over it."), 15, true, Ui.Gold),
                Ui.Btn(L.T("فتح اختيار الاسترداد", "Open the recovery choice"),
                    () => Show(RecoveryPage), primary: true))));
        var live = LiveSession;
        if (live != null && live.State != SessionState.Checkin)
            root.Children.Add(Ui.Card(Ui.V(
                Ui.T(L.T("جلسة جارية الآن", "Session running now"), 17, true, Ui.Gold),
                Ui.T($"{AreaOf(live)?.Name} · {L.StateName(live.State)} · {live.GoalText}"),
                Ui.Btn(L.T("فتح شاشة الجلسة", "Open session screen"), () => Show(() => SessionPage(live)), primary: true))));
        root.Children.Add(Ui.Card(Ui.V(
            Ui.T(L.T("أسبوعك (الاثنين–الأحد)", "Your week (Monday–Sunday)"), 17, true),
            Ui.T(ReportLine(week)))));
        root.Children.Add(Ui.T(L.T("جلسات اليوم", "Today's sessions"), 19, true));
        if (today.Count == 0)
            root.Children.Add(Ui.T(L.T("لا جلسات مجدولة اليوم. أنشئ جدولًا أو جلسة يدوية.", "No sessions scheduled today. Create a schedule or a manual session."), 14, false, Ui.Muted));
        var todayAttempts = AttemptsBySession();
        foreach (var s in today)
            root.Children.Add(SessionCard(s, todayAttempts));
        if (todayAll.Count > today.Count)
            root.Children.Add(Ui.Btn(L.T(
                $"عرض المزيد ({today.Count} من {todayAll.Count})",
                $"Show more ({today.Count} of {todayAll.Count})"),
                () => { _todayShown += PageSize; Refresh(); }));
        root.Children.Add(Ui.H(
            Ui.Btn(L.T("جلسة يدوية الآن أو لاحقًا اليوم", "Manual session now or later today"), () => Show(ManualSessionPage), primary: true),
            Ui.Btn(L.T("جدول جديد", "New schedule"), () => Show(() => ScheduleEditPage(null)))));
        return root;
    }

    // Averages display at the one decimal they were rounded to,
    // invariantly: no second rounding, no culture digits.
    internal static string ReportLine(PeriodReport r)
    {
        string Avg(double? v) => v?.ToString("0.0",
            System.Globalization.CultureInfo.InvariantCulture) ?? "—";
        return L.T(
            $"مخططة {r.Planned} · اكتملت {r.Completed} · انقطعت {r.Broken} · فاتت {r.Missed} · محاولات تشتيت {r.DistractionAttempts} · دقائق تركيز {r.FocusMinutes} · متوسط التركيز {Avg(r.AverageFocusScore)} · متوسط النزاهة {Avg(r.AverageIntegrityScore)}",
            $"Planned {r.Planned} · Completed {r.Completed} · Broken {r.Broken} · Missed {r.Missed} · Attempts {r.DistractionAttempts} · Focus {r.FocusMinutes} min · Avg focus {Avg(r.AverageFocusScore)} · Avg integrity {Avg(r.AverageIntegrityScore)}");
    }

    // Bounded display: lists render one page of cards and
    // grow on demand, never a thousand cards at once.
    internal const int PageSize = 100;
    private int _todayShown = PageSize;
    private int _areasShown = PageSize;
    private int _templatesShown = PageSize;
    private int _rulesShown = PageSize;
    private (int Events, string Tail, int Sessions, DateTime Day,
        PeriodReport Report)? _weekCache;
    private PeriodReport CachedWeekly()
    {
        string tail = Store.Data.Events.Count > 0
            ? Store.Data.Events[^1].Hash : "";
        if (_weekCache is { } c
            && c.Events == Store.Data.Events.Count
            && c.Tail == tail
            && c.Sessions == Store.Data.Sessions.Count
            && c.Day == DateTime.Today)
            return c.Report;
        var report = Reports.Weekly(Store.Data.Sessions,
            DateTime.Today, TimeZoneInfo.Local, Store.Data.Events);
        _weekCache = (Store.Data.Events.Count, tail,
            Store.Data.Sessions.Count, DateTime.Today, report);
        return report;
    }

    /// <summary>Distraction attempts per session in one pass
    /// over the events, cached on the event tail so repeat
    /// renders never rescan the whole log.</summary>
    private (int Events, string Tail,
        Dictionary<string, int> Map)? _attemptsCache;
    internal Dictionary<string, int> AttemptsBySession()
    {
        string tail = Store.Data.Events.Count > 0
            ? Store.Data.Events[^1].Hash : "";
        if (_attemptsCache is { } c
            && c.Events == Store.Data.Events.Count
            && c.Tail == tail)
            return c.Map;
        var map = new Dictionary<string, int>();
        foreach (var e in Store.Data.Events)
            if (e.Type == EventTypes.DistractionAttempt
                && e.SessionId is not null)
            {
                string key = Validation.NormalizedIdKey(
                    e.SessionId);
                map[key] = map.GetValueOrDefault(key) + 1;
            }
        _attemptsCache = (Store.Data.Events.Count, tail, map);
        return map;
    }

    internal UIElement SessionCard(Session s,
        IReadOnlyDictionary<string, int>? attempts = null)
    {
        var area = AreaOf(s); var tpl = TemplateOf(s);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal };
        void CancelButton(string detail)
        {
            buttons.Children.Add(Ui.Btn(L.T("إلغاء بمحضر", "Cancel with record"), () =>
            {
                if (GateBlocked()) return;
                Ui.Confirm(this, L.T("إلغاء الجلسة", "Cancel session"),
                    L.T("سيُسجَّل الإلغاء في المحضر. متأكد؟", "The cancellation will be recorded. Are you sure?"), () =>
                    {
                        string? error = SessionLifecycle.TryCancel(
                            Store.Data, s, Time.NowMs());
                        if (error is not null)
                        {
                            Ui.Info(this, L.T("الإلغاء مرفوض", "Cancellation refused"),
                                L.T("أُعيدت جدولة هذه الجلسة الفائتة تعويضًا، فلا تُلغى بعد التعويض؛ يبقى التعويض والفوات في المحضر.",
                                    "This missed session was already recovered, so it cannot also be cancelled; the recovery and the miss both stay on record."));
                            return;
                        }
                        Store.Log(EventTypes.SessionCancelled, s.Id, detail);
                        Store.Save(); Refresh();
                    });
            }));
        }
        if (s.State == SessionState.Scheduled)
        {
            buttons.Children.Add(Ui.Btn(L.T("بدء التحقق", "Start check-in"), () => Show(() => CheckinPage(s)), primary: true));
            CancelButton("");
        }
        else if (s.State == SessionState.Checkin)
        {
            buttons.Children.Add(Ui.Btn(L.T("إتمام التحقق", "Finish check-in"), () => Show(() => CheckinPage(s)), primary: true));
            CancelButton("");
        }
        else if (s.State is SessionState.Active or SessionState.Paused or SessionState.Break)
            buttons.Children.Add(Ui.Btn(L.T("فتح الجلسة", "Open session"), () => Show(() => SessionPage(s)), primary: true));
        else if (s.State == SessionState.Missed)
        {
            buttons.Children.Add(Ui.Btn(L.T("إعادة جدولة", "Reschedule"), () => Reschedule(s), primary: true));
            CancelButton("");
        }
        else if (s.State is SessionState.Completed or SessionState.Broken)
            buttons.Children.Add(Ui.Btn(L.T("المحضر", "Record"), () => Show(() => RecordPage(s))));
        return Ui.Card(Ui.V(
            Ui.T($"{Time.Fmt(s.PlannedStart)} · {area?.Name ?? "?"} · {L.TemplateName(tpl)} · {s.PlannedMinutes} {L.T("دقيقة", "min")}", 16, true),
            Ui.T($"{L.T("الحالة", "State")}: {L.StateName(s.State)}" +
                 (s.FocusScore.HasValue ? $" · {L.T("تركيز", "Focus")} {s.FocusScore} · {L.T("نزاهة", "Integrity")} {s.IntegrityScore}" : "") +
                 $" · {L.T("محاولات", "Attempts")} {(attempts is not null ? attempts.GetValueOrDefault(Validation.NormalizedIdKey(s.Id)) : Scoring.DistractionAttemptsFromEvents(Store.Data.Events, s.Id))}"),
            Ui.T(L.T("الهدف: ", "Goal: ") + (s.GoalText.Length > 0 ? s.GoalText : "—"), 14, false, Ui.Muted),
            buttons));
    }

    private void Reschedule(Session s)
    {
        if (GateBlocked()) return;
        // Core's rule: same day or the next, at most 2 recovered per day.
        // Offer the first slot that satisfies it: later today, then tomorrow.
        long now = Time.NowMs();
        long[] candidates =
        {
            now + 3600000,
            Time.Ms(Time.Local(s.PlannedStart).AddDays(1)),
            Time.Ms(DateTime.Today.AddDays(1).AddHours(9)),
        };
        Scheduling.RescheduleResult? result = null;
        foreach (var target in candidates.Distinct())
        {
            if (target <= now) continue;
            result = Scheduling.Reschedule(s, Store.Data.Sessions, target, TimeZoneInfo.Local, now);
            if (result.Ok) break;
        }
        if (result is not { Ok: true, Session: not null })
        {
            Ui.Info(this, L.T("تعذّرت إعادة الجدولة", "Reschedule refused"),
                result?.ErrorCode == "already_rescheduled"
                    ? L.T("أُعيدت جدولة هذه الجلسة الفائتة مرة واحدة من قبل، والاسترداد مرة واحدة فقط.",
                          "This missed session was already rescheduled once; recovery is once only.")
                    : result?.ErrorCode == "recovered_limit_reached"
                    ? L.T("بلغت حدّ جلستي استرداد في اليوم. لا تتكدس الجلسات المستردة أكثر من ذلك.",
                          "The limit of 2 recovered sessions per day is reached. Recovered sessions never stack beyond that.")
                    : L.T("الاسترداد يكون في اليوم نفسه أو اليوم التالي فقط، وقد مضى ذلك. تبقى الجلسة فائتة في المحضر، أو ألغها بمحضر.",
                          "Recovery is only on the same day or the next, and that window has passed. The session stays missed on record, or cancel it with a record."));
            return;
        }
        var ns = result.Session;
        if (!DocumentBounds.CanAdd(Store.Data, "session",
                Store.CachedJsonBytes,
                DocumentBounds.RecordBytes(ns)))
        {
            Ui.Info(this, L.T("بلغ حد الحجم", "Size limit reached"),
                L.T("بلغت الجلسات حد النسخ الاحتياطية؛ لا تُضاف جلسة جديدة حتى تُؤرشف القديمة.",
                    "Sessions reached the backup ceiling; no new session is added until old records are archived."));
            return;
        }
        // Both events or neither (rollback at the event
        // reserve): session_rescheduled, then
        // session_scheduled source=recovery.
        if (!Scheduling.CommitReschedule(Store.Data.Sessions,
                Store.Data.Events, s, ns, now))
        {
            Ui.Info(this, L.T("بلغ حد الحجم", "Size limit reached"),
                L.T("بلغ المحضر حد الأحداث؛ لم تُضف الجلسة المستردة ولم يُسجَّل نصف محضر.",
                    "The record reached the event ceiling; the recovered session was not added and no half-record was written."));
            return;
        }
        Store.Save();
        Ui.Info(this, L.T("أُعيدت الجدولة", "Rescheduled"),
            L.T($"الجلسة الجديدة: {Time.Fmt(ns.PlannedStart)}. لا تتكدس أكثر من جلستي استرداد في اليوم.",
                $"New session: {Time.Fmt(ns.PlannedStart)}. Never more than 2 recovered sessions stack in one day."));
        Refresh();
    }

    internal UIElement ManualSessionPage()
    {
        var areas = Store.Data.Areas.Where(a => !a.Archived).ToList();
        if (areas.Count == 0)
            return Ui.V(Ui.T(L.T("أنشئ مجالًا أولًا.", "Create an area first."), 18, true),
                        Ui.Btn(L.T("مجال جديد", "New area"), () => Show(() => AreaEditPage(null)), primary: true));
        var templates = Store.TemplatesAll();
        var areaCombo = Ui.Combo(areas.Select(a => a.Name));
        var tplCombo = Ui.Combo(templates.Select(t => $"{L.TemplateName(t)} ({t.FocusMinutes} {L.T("د", "min")})"));
        var goal = Ui.Input(maxLength: DocumentBounds.MaxGoalLength);
        var timeInput = Ui.Input(DateTime.Now.AddMinutes(1).ToString("HH:mm", System.Globalization.CultureInfo.InvariantCulture), maxLength: 5);
        var err = Ui.T("", 14, false, Ui.Danger);
        return Ui.V(
            Ui.T(L.T("جلسة يدوية", "Manual session"), 24, true),
            Ui.T(L.T("المجال", "Area"), 15, true), areaCombo,
            Ui.T(L.T("القالب", "Template"), 15, true), tplCombo,
            Ui.T(L.T("هدف قابل للقياس (مثال: ٢٠ مسألة، ١٠ صفحات)", "Measurable goal (e.g. 20 problems, 10 pages)"), 15, true), goal,
            Ui.T(L.T("وقت البداية اليوم HH:mm", "Start time today HH:mm"), 15, true), timeInput, err,
            Ui.H(Ui.Btn(L.Save, () =>
            {
                if (GateBlocked()) return;
                if (CanonText(goal.Text).Length == 0) { err.Text = L.T("هدف الجلسة يجب ألا يكون فارغًا.", "The session goal must be non-empty."); return; }
                if (!Scheduling.TryParseMinuteOfDay(timeInput.Text, out int minuteOfDay))
                { err.Text = L.T("صيغة الوقت HH:mm بين 00:00 و23:59.", "Time must be HH:mm between 00:00 and 23:59."); return; }
                long planned = Time.Ms(DateTime.Today.AddMinutes(minuteOfDay));
                if (planned < Time.NowMs())
                { err.Text = L.T("وقت البداية في الماضي. اختر وقتًا لاحقًا اليوم.", "The start time is in the past. Pick a later time today."); return; }
                Session s;
                try
                {
                    s = Scheduling.CreateManualSession(
                        areas[areaCombo.SelectedIndex].Id, templates[tplCombo.SelectedIndex],
                        CanonText(goal.Text), planned, Time.NowMs());
                }
                catch (ArgumentException)
                { err.Text = L.T("بيانات الجلسة غير صالحة.", "Invalid session data."); return; }
                if (!DocumentBounds.CanAdd(Store.Data, "session",
                        Store.CachedJsonBytes,
                        DocumentBounds.RecordBytes(s)))
                { err.Text = L.T("بلغت الجلسات حد الحجم المسموح.", "Sessions reached the size ceiling."); return; }
                Store.Data.Sessions.Add(s);
                Store.Log(EventTypes.SessionScheduled, s.Id, "source=manual");
                Store.Save();
                Show(() => CheckinPage(s));
            }, primary: true), Ui.Btn(L.Back, () => Show(DashboardPage))));
    }

    // ---------------- areas ----------------
    internal UIElement AreasPage()
    {
        var root = Ui.V(Ui.T(L.Areas, 26, true),
            Ui.T(L.T("المجال: ما تعمل عليه، وما يُحجب أثناءه. على ويندوز التطبيقات أسماء عمليات مثل Discord.exe، والمواقع نطاقات مجردة مثل youtube.com.",
                     "An area is what you work on and what is blocked during it. On Windows apps are process names like Discord.exe; sites are bare domains like youtube.com."), 14, false, Ui.Muted));
        var areasAll = Store.Data.Areas
            .OrderBy(a => a.Archived).ThenBy(a => a.Name).ToList();
        foreach (var a in areasAll.Take(_areasShown))
        {
            var area = a;
            root.Children.Add(Ui.Card(Ui.V(
                Ui.T(area.Name + (area.Archived ? L.T(" (مؤرشف)", " (archived)") : ""), 17, true),
                Ui.T(area.Goal, 14, false, Ui.Muted),
                Ui.T(L.T($"محظور: {area.BlockedApps.Count} تطبيق، {area.BlockedSites.Count} موقع · مسموح دائمًا: {area.AllowedApps.Count} تطبيق، {area.AllowedSites.Count} موقع",
                         $"Blocked: {area.BlockedApps.Count} apps, {area.BlockedSites.Count} sites · Always allowed: {area.AllowedApps.Count} apps, {area.AllowedSites.Count} sites")),
                Ui.H(Ui.Btn(L.Edit, () => Show(() => AreaEditPage(area))),
                     Ui.Btn(area.Archived ? L.T("إلغاء الأرشفة", "Unarchive") : L.T("أرشفة", "Archive"),
                         () =>
                         {
                             if (GateBlocked()) return;
                             if (!area.Archived && !Store.CanArchiveArea(area.Id))
                             {
                                 Ui.Info(this, L.T("مقفل أثناء الجلسة", "Locked during the session"),
                                     L.T("لا تُؤرشف منطقة الجلسة الجارية. سُجّلت المحاولة.", "The live session's area cannot be archived. The attempt is recorded."));
                                 return;
                             }
                             area.Archived = !area.Archived; Store.Save(); Refresh();
                         }),
                     Ui.Btn(L.Delete, () => Ui.Confirm(this, L.Delete,
                         L.T($"حذف مجال «{area.Name}» نهائيًا؟ إن كانت له جلسات أو جداول مسجلة سيُرفض الحذف وتُقترح الأرشفة.", $"Delete area \"{area.Name}\" permanently? If it has recorded sessions or schedules, deletion is refused and archiving is suggested."),
                         () =>
                         {
                             if (GateBlocked()) return;
                             if (!Store.CanDeleteArea(area.Id))
                             {
                                 Ui.Info(this, L.T("مقفل أثناء الجلسة", "Locked during the session"),
                                     L.T("لا يُحذف مجال الجلسة الجارية. سُجّلت المحاولة.", "The live session's area cannot be deleted. The attempt is recorded."));
                                 return;
                             }
                             string? error = DocumentCleanup.DeleteArea(Store.Data, area.Id);
                             if (error is not null)
                             {
                                 Ui.Info(this, L.T("لا يُحذف المجال", "Area not deleted"),
                                     L.T("هذا المجال مرتبط بجلسات أو جداول مسجلة، فحذفه يترك مراجع يتيمة ويكسر النسخ الاحتياطية. أرشفه بدل الحذف؛ تبقى محاضره سليمة.",
                                         "This area is referenced by recorded sessions or schedules, so deleting it would leave orphan references and break backups. Archive it instead; its records stay intact."));
                                 return;
                             }
                             Store.Save(); Refresh();
                         }), danger: true)))));
        }
        if (areasAll.Count > _areasShown)
            root.Children.Add(Ui.Btn(L.T(
                $"عرض المزيد ({_areasShown} من {areasAll.Count})",
                $"Show more ({_areasShown} of {areasAll.Count})"),
                () => { _areasShown += PageSize; Refresh(); }));
        root.Children.Add(Ui.Btn(L.T("مجال جديد", "New area"), () => Show(() => AreaEditPage(null)), primary: true));
        return root;
    }

    internal UIElement AreaEditPage(Area? existing)
    {
        bool locked = LiveSession is { State: SessionState.Active or SessionState.Paused or SessionState.Break } &&
                      existing != null && Validation.NormalizedIdKey(LiveSession!.AreaId)
                      == Validation.NormalizedIdKey(existing.Id);
        var a = existing ?? new Area { CreatedAt = Time.NowMs() };
        var name = Ui.Input(a.Name, maxLength: DocumentBounds.MaxNameLength);
        var goal = Ui.Input(a.Goal, maxLength: DocumentBounds.MaxGoalLength);
        int listCap = DocumentBounds.MaxListEntries * 262;
        var blockedApps = Ui.Input(string.Join("\n", a.BlockedApps), multiline: true, maxLength: listCap);
        var allowedApps = Ui.Input(string.Join("\n", a.AllowedApps), multiline: true, maxLength: listCap);
        var blockedSites = Ui.Input(string.Join("\n", a.BlockedSites), multiline: true, maxLength: listCap);
        var allowedSites = Ui.Input(string.Join("\n", a.AllowedSites), multiline: true, maxLength: listCap);
        var running = Ui.Combo(RunningProcesses());
        var err = Ui.T("", 14, false, Ui.Danger);
        var root = Ui.V(
            Ui.T(existing == null ? L.T("مجال جديد", "New area") : L.T("تعديل مجال", "Edit area"), 24, true));
        if (locked) root.Children.Add(Ui.Card(Ui.T(
            L.T("قوائم هذا المجال مقفلة أثناء الجلسة الجارية. التعديل متاح بعد انتهائها.",
                "This area's lists are locked during the running session. Editing opens after it ends."), 15, true, Ui.Gold)));
        root.Children.Add(Ui.T(L.T("الاسم", "Name"), 15, true)); root.Children.Add(name);
        root.Children.Add(Ui.T(L.T("هدف المجال العام", "Area goal"), 15, true)); root.Children.Add(goal);
        root.Children.Add(Ui.T(L.T("تطبيقات محظورة (عملية في كل سطر، مثال Discord.exe). حد صريح: الحظر بالاسم، فإعادة تسمية الملف التنفيذي تتجاوزه. عمليات نظام ويندوز لا تُغلق أبدًا حتى لو أُدرجت هنا.",
            "Blocked apps (one process per line, e.g. Discord.exe). Stated limit: blocking is by name, so renaming the executable bypasses it. Windows system processes are never closed even if listed here."), 15, true));
        root.Children.Add(blockedApps);
        root.Children.Add(Ui.H(running, Ui.Btn(L.T("أضف العملية المختارة للحظر", "Add selected process to blocked"), () =>
        {
            if (running.SelectedItem is string p && p.Length > 0)
                blockedApps.Text = (blockedApps.Text.TrimEnd() + "\n" + p).Trim();
        })));
        root.Children.Add(Ui.T(L.T("تطبيقات مسموحة دائمًا (عملية في كل سطر)", "Always-allowed apps (one per line)"), 15, true));
        root.Children.Add(allowedApps);
        root.Children.Add(Ui.T(L.T("مواقع محظورة (نطاق في كل سطر، مثال youtube.com) — تُحجب فقط إن فعّلت حظر hosts في الإعدادات. حد صريح: يُحجب النطاق المذكور وwww فقط، لا النطاقات الفرعية الأخرى، وقد يتجاوز DNS المشفر (DoH) في المتصفح حظر hosts.",
            "Blocked sites (one domain per line, e.g. youtube.com) — blocked only if hosts blocking is enabled in Settings. Stated limit: only the listed domain and its www form are blocked, not other subdomains, and encrypted DNS (DoH) in a browser can bypass hosts blocking."), 15, true));
        root.Children.Add(blockedSites);
        root.Children.Add(Ui.T(L.T("مواقع مسموحة دائمًا", "Always-allowed sites"), 15, true));
        root.Children.Add(allowedSites);
        root.Children.Add(err);
        var save = Ui.Btn(L.Save, () =>
        {
            if (GateBlocked()) return;
            var candidate = new Area
            {
                Id = a.Id, CreatedAt = a.CreatedAt, Archived = a.Archived,
                Name = CanonText(name.Text), Goal = CanonText(goal.Text),
                BlockedApps = CanonApps(blockedApps.Text),
                AllowedApps = CanonApps(allowedApps.Text),
                BlockedSites = CanonSites(blockedSites.Text),
                AllowedSites = CanonSites(allowedSites.Text),
            };
            var errors = Validation.ValidateArea(candidate).ToList();
            if (candidate.BlockedApps.Count > DocumentBounds.MaxListEntries
                || candidate.AllowedApps.Count > DocumentBounds.MaxListEntries
                || candidate.BlockedSites.Count > DocumentBounds.MaxListEntries
                || candidate.AllowedSites.Count > DocumentBounds.MaxListEntries)
                errors.Add("list_too_long");
            if (errors.Count > 0)
            {
                err.Text = L.T("راجع القوائم: ", "Check the lists: ") + string.Join("، ", errors.Select(ValidationText));
                return;
            }
            if (existing != null && !Store.CanEditArea(existing.Id))
            {
                err.Text = L.T("قوائم هذا المجال مقفلة أثناء الجلسة الجارية، وسُجّلت المحاولة.",
                               "This area's lists are locked during the running session; the attempt is recorded.");
                return;
            }
            if (existing != null && !DocumentBounds.CanGrowByWithRecord(
                    Store.CachedJsonBytes,
                    DocumentBounds.EditDeltaBytes(existing, candidate)))
            {
                err.Text = L.T("التعديل يكبّر المستند فوق حد النمو؛ صغّر القوائم أو الهدف أولًا. التعديل المصغّر دائمًا مسموح.",
                    "This edit grows the document past the growth block; shrink the lists or goal first. A shrinking edit is always allowed.");
                return;
            }
            a.Name = candidate.Name; a.Goal = candidate.Goal;
            a.BlockedApps = candidate.BlockedApps; a.AllowedApps = candidate.AllowedApps;
            a.BlockedSites = candidate.BlockedSites; a.AllowedSites = candidate.AllowedSites;
            if (existing == null)
            {
                if (Store.Data.Areas.Any(x => Validation.NormalizedIdKey(x.Id)
                        == Validation.NormalizedIdKey(a.Id)))
                    a.Id = Ids.NewUnique(
                        Store.Data.Areas.Select(x => x.Id));
                if (!DocumentBounds.CanAdd(Store.Data, "area",
                        Store.CachedJsonBytes,
                        DocumentBounds.RecordBytes(candidate)))
                { err.Text = L.T("بلغت المجالات حد الحجم المسموح.", "Areas reached the size ceiling."); return; }
                Store.Data.Areas.Add(a);
            }
            Store.Save(); Show(AreasPage);
        }, primary: true);
        save.IsEnabled = !locked;
        root.Children.Add(Ui.H(save, Ui.Btn(L.Back, () => Show(AreasPage))));
        return root;
    }

    internal static string ValidationText(string code)
    {
        var parts = code.Split(':', 2);
        // Raw input never reaches a message as-is: bidi/format
        // marks are stripped and the subject is capped.
        string subject = parts.Length > 1
            ? TextUtil.TruncateSafe(
                Validation.StripBidi(parts[1]).Trim(), 80) : "";
        return parts[0] switch
        {
            "area_name_required" or "template_name_required" => L.T("الاسم مطلوب", "name is required"),
            "invalid_domain" => L.T($"«{subject}» ليس نطاقًا مجردًا صالحًا", $"\"{subject}\" is not a valid bare domain"),
            "invalid_process" => L.T($"«{subject}» ليس اسم عملية مثل Discord.exe", $"\"{subject}\" is not a process name like Discord.exe"),
            "blocked_and_allowed" => L.T($"«{subject}» في قائمتي الحظر والسماح معًا", $"\"{subject}\" is both blocked and allowed"),
            "duplicate_site" or "duplicate_app" => L.T($"«{subject}» مكرر في القائمة نفسها", $"\"{subject}\" is duplicated in the same list"),
            "focus_minutes_range" => L.T("دقائق التركيز بين 1 و1440", "focus minutes must be 1–1440"),
            "break_minutes_range" => L.T("دقائق الراحة بين 0 و720", "break minutes must be 0–720"),
            "list_too_long" => L.T("القائمة أطول من الحد المسموح", "list exceeds the entry limit"),
            "negative_limit" => L.T("لا حدود سالبة", "limits cannot be negative"),
            "breaks_without_minutes" => L.T("راحات بلا دقائق راحة", "breaks allowed but break minutes are 0"),
            "pauses_without_max" => L.T("إيقافات بلا حد أقصى", "pauses allowed but pause max is 0"),
            "exam_template_no_pause_break" => L.T("قالب الامتحان بلا إيقافات ولا راحات", "an exam template allows no pauses or breaks"),
            "exam_template_strictness" => L.T("قالب الامتحان يجب أن يكون بصرامة الامتحان", "an exam template must use exam strictness"),
            "template_composite_minutes" => L.T("مجموع التركيز والراحات والإيقافات يتجاوز أسبوعًا", "focus plus all breaks and pauses exceeds one week"),
            "template_name_too_long" => L.T("اسم القالب أطول من الحد المسموح", "template name is too long"),
            "template_kind" => L.T("نوع القالب غير صالح", "template kind is invalid"),
            "strictness" => L.T("صرامة القالب غير صالحة", "template strictness is invalid"),
            "weekdays_invalid" => L.T("اختر يومًا واحدًا على الأقل", "pick at least one day"),
            "start_minute_range" => L.T("وقت البداية غير صالح", "start time is invalid"),
            "area_required" => L.T("المجال مطلوب", "area is required"),
            "template_required" => L.T("القالب مطلوب", "template is required"),
            "goal_required" => L.T("هدف الجلسة يجب ألا يكون فارغًا", "the session goal must be non-empty"),
            _ => code,
        };
    }

    private static string CanonText(string s) =>
        Validation.TrimUnified(Validation.StripBidi(s));

    private static List<string> Lines(string s) =>
        s.Split('\n').Select(CanonText).Where(x => x.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    // UI entries are stored canonical, exactly as exported: app
    // case preserved exactly (com.Slack, Discord.exe), sites
    // bare (www folded), de-duplicated case-insensitively.
    private static List<string> CanonApps(string s) =>
        Validation.ParseAppListInput(s);

    private static List<string> CanonSites(string s) =>
        Validation.ParseSiteListInput(s);

    private static List<string> RunningProcesses()
    {
        try
        {
            return System.Diagnostics.Process.GetProcesses()
                .Select(p => { try { return p.ProcessName + ".exe"; } catch { return ""; } })
                .Where(n => n.Length > 4).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(n => n).ToList();
        }
        catch { return new List<string>(); }
    }

    // ---------------- templates ----------------
    internal UIElement TemplatesPage()
    {
        var root = Ui.V(Ui.T(L.Templates, 26, true));
        var templatesAll = Store.TemplatesAll();
        foreach (var t in templatesAll.Take(_templatesShown))
        {
            var tpl = t;
            var buttons = Ui.H(Ui.Btn(L.Edit, () => Show(() => TemplateEditPage(tpl))));
            if (!tpl.IsBuiltIn)
                buttons.Children.Add(Ui.Btn(L.Delete, () => Ui.Confirm(this, L.Delete,
                    L.T($"حذف قالب «{tpl.Name}»؟", $"Delete template \"{tpl.Name}\"?"),
                    () =>
                    {
                        if (GateBlocked()) return;
                        if (!Store.CanDeleteTemplate(tpl.Id))
                        {
                            Ui.Info(this, L.T("مقفل أثناء الجلسة", "Locked during the session"),
                                L.T("لا يُحذف قالب الجلسة الجارية. سُجّلت المحاولة.", "The live session's template cannot be deleted. The attempt is recorded."));
                            return;
                        }
                        string? error = DocumentCleanup.DeleteTemplate(Store.Data, tpl.Id);
                        if (error is not null)
                        {
                            Ui.Info(this, L.T("لا يُحذف القالب", "Template not deleted"),
                                L.T("هذا القالب مرتبط بجلسات أو جداول مسجلة، فحذفه يترك مراجع يتيمة ويكسر النسخ الاحتياطية. عدّله أو اتركه؛ تبقى محاضره سليمة.",
                                    "This template is referenced by recorded sessions or schedules, so deleting it would leave orphan references and break backups. Edit it or leave it; its records stay intact."));
                            return;
                        }
                        Store.Save(); Refresh();
                    }), danger: true));
            root.Children.Add(Ui.Card(Ui.V(
                Ui.T(L.TemplateName(tpl) + (tpl.IsBuiltIn ? L.T(" (مدمج)", " (built-in)") : ""), 17, true),
                Ui.T(L.T($"تركيز {tpl.FocusMinutes} د · راحة {tpl.BreakMinutes} د × {tpl.BreaksAllowed} · إيقافات {tpl.PausesAllowed} (حد {tpl.PauseMaxMinutes} د) · صرامة: {ProctorText.StrictnessName(L.Lang, tpl.Strictness)}",
                         $"Focus {tpl.FocusMinutes} min · break {tpl.BreakMinutes} min × {tpl.BreaksAllowed} · pauses {tpl.PausesAllowed} (max {tpl.PauseMaxMinutes} min) · strictness: {ProctorText.StrictnessName(L.Lang, tpl.Strictness)}")),
                buttons)));
        }
        if (templatesAll.Count > _templatesShown)
            root.Children.Add(Ui.Btn(L.T(
                $"عرض المزيد ({_templatesShown} من {templatesAll.Count})",
                $"Show more ({_templatesShown} of {templatesAll.Count})"),
                () => { _templatesShown += PageSize; Refresh(); }));
        root.Children.Add(Ui.Btn(L.T("قالب جديد", "New template"), () => Show(() => TemplateEditPage(null)), primary: true));
        return root;
    }

    internal UIElement TemplateEditPage(Template? existing)
    {
        var t = existing ?? new Template();
        TemplateKind[] kinds = { TemplateKind.Exam, TemplateKind.Deep, TemplateKind.Review,
            TemplateKind.Work, TemplateKind.Code, TemplateKind.Read, TemplateKind.Custom };
        Strictness[] strict = { Strictness.Standard, Strictness.Strict, Strictness.Exam };
        var name = Ui.Input(t.Name, maxLength: DocumentBounds.MaxNameLength);
        var kind = Ui.Combo(kinds.Select(k => k.ToString().ToLowerInvariant()),
            Math.Max(0, Array.IndexOf(kinds, t.Kind)));
        var focus = Ui.Input(t.FocusMinutes.ToString(System.Globalization.CultureInfo.InvariantCulture), width: 120, maxLength: 10);
        var brk = Ui.Input(t.BreakMinutes.ToString(System.Globalization.CultureInfo.InvariantCulture), width: 120, maxLength: 10);
        var breaks = Ui.Input(t.BreaksAllowed.ToString(System.Globalization.CultureInfo.InvariantCulture), width: 120, maxLength: 10);
        var pauses = Ui.Input(t.PausesAllowed.ToString(System.Globalization.CultureInfo.InvariantCulture), width: 120, maxLength: 10);
        var pauseMax = Ui.Input(t.PauseMaxMinutes.ToString(System.Globalization.CultureInfo.InvariantCulture), width: 120, maxLength: 10);
        var strictCombo = Ui.Combo(strict.Select(s => ProctorText.StrictnessName(L.Lang, s)),
            Math.Max(0, Array.IndexOf(strict, t.Strictness)));
        var err = Ui.T("", 14, false, Ui.Danger);
        UIElement Row(string label, UIElement input) => Ui.H(Ui.T(label, 15, true), input);
        return Ui.V(
            Ui.T(existing == null ? L.T("قالب جديد", "New template") : L.T("تعديل قالب", "Edit template"), 24, true),
            Ui.T(L.T("الاسم", "Name"), 15, true), name,
            Ui.T(L.T("النوع", "Kind"), 15, true), kind,
            Row(L.T("دقائق التركيز", "Focus minutes"), focus),
            Row(L.T("دقائق الراحة", "Break minutes"), brk),
            Row(L.T("عدد الراحات", "Breaks allowed"), breaks),
            Row(L.T("عدد الإيقافات", "Pauses allowed"), pauses),
            Row(L.T("حد الإيقاف (دقائق)", "Pause max (minutes)"), pauseMax),
            Ui.T(L.T("الصرامة", "Strictness"), 15, true), strictCombo, err,
            Ui.H(Ui.Btn(L.Save, () =>
            {
                if (GateBlocked()) return;
                bool ParseNum(string text, out int value) =>
                    int.TryParse(text.Trim(),
                        System.Globalization.NumberStyles.Integer,
                        System.Globalization.CultureInfo.InvariantCulture,
                        out value);
                bool ok = ParseNum(focus.Text, out int f) & ParseNum(brk.Text, out int b) &
                          ParseNum(breaks.Text, out int ba) & ParseNum(pauses.Text, out int pa) &
                          ParseNum(pauseMax.Text, out int pm);
                if (!ok) { err.Text = L.T("أرقام غير صالحة.", "Invalid numbers."); return; }
                var candidate = new Template
                {
                    Id = t.Id, IsBuiltIn = t.IsBuiltIn,
                    Name = CanonText(name.Text).Length > 0 ? CanonText(name.Text) : t.Name,
                    Kind = kinds[kind.SelectedIndex], FocusMinutes = f, BreakMinutes = b,
                    BreaksAllowed = ba, PausesAllowed = pa, PauseMaxMinutes = pm,
                    Strictness = strict[strictCombo.SelectedIndex],
                };
                var errors = Validation.ValidateTemplate(candidate);
                if (errors.Count > 0)
                {
                    err.Text = string.Join("، ", errors.Select(ValidationText));
                    return;
                }
                if (existing != null && !Store.CanEditTemplate(existing.Id))
                {
                    err.Text = L.T("قالب الجلسة الجارية مقفل، وسُجّلت المحاولة.",
                                   "The live session's template is locked; the attempt is recorded.");
                    return;
                }
                // Built-in templates are canonical and never edited in
                // place: saving a changed built-in creates a custom copy
                // with a new id; the built-in itself stays standard.
                if (t.IsBuiltIn
                    && BuiltInTemplates.ById(t.Id) is { } canonical)
                {
                    bool unchanged = candidate.Name == canonical.Name
                        && candidate.Kind == canonical.Kind
                        && candidate.FocusMinutes == canonical.FocusMinutes
                        && candidate.BreakMinutes == canonical.BreakMinutes
                        && candidate.BreaksAllowed == canonical.BreaksAllowed
                        && candidate.PausesAllowed == canonical.PausesAllowed
                        && candidate.PauseMaxMinutes == canonical.PauseMaxMinutes
                        && candidate.Strictness == canonical.Strictness;
                    if (unchanged) { Show(TemplatesPage); return; }
                    if (!DocumentBounds.CanAdd(Store.Data, "template",
                            Store.CachedJsonBytes,
                            DocumentBounds.RecordBytes(candidate)))
                    { err.Text = L.T("بلغت القوالب حد الحجم المسموح.", "Templates reached the size ceiling."); return; }
                    candidate.Id = Ids.NewUnique(
                        Store.Data.Templates.Select(x => x.Id));
                    candidate.IsBuiltIn = false;
                    if (candidate.Name == canonical.Name)
                    {
                        string suffix = L.T(" (مخصص)", " (custom)");
                        int room = DocumentBounds.MaxNameLength
                            - suffix.Length;
                        candidate.Name = (candidate.Name.Length > room
                            ? candidate.Name[..room] : candidate.Name)
                            + suffix;
                    }
                    Store.Data.Templates.Add(candidate);
                }
                else
                {
                    // Fake/orphan builtin edits as custom.
                    candidate.IsBuiltIn = false;
                    bool isNew = Store.Data.Templates.All(x =>
                        Validation.NormalizedIdKey(x.Id)
                            != Validation.NormalizedIdKey(candidate.Id));
                    if (isNew && !DocumentBounds.CanAdd(Store.Data, "template",
                            Store.CachedJsonBytes,
                            DocumentBounds.RecordBytes(candidate)))
                    { err.Text = L.T("بلغت القوالب حد الحجم المسموح.", "Templates reached the size ceiling."); return; }
                    if (!isNew && !DocumentBounds.CanGrowByWithRecord(
                            Store.CachedJsonBytes,
                            DocumentBounds.EditDeltaBytes(t, candidate)))
                    { err.Text = L.T("التعديل يكبّر المستند فوق حد النمو؛ التعديل المصغّر دائمًا مسموح.", "This edit grows the document past the growth block; a shrinking edit is always allowed."); return; }
                    Store.Data.Templates.RemoveAll(x =>
                        Validation.NormalizedIdKey(x.Id)
                            == Validation.NormalizedIdKey(candidate.Id));
                    Store.Data.Templates.Add(candidate);
                }
                Store.Save(); Show(TemplatesPage);
            }, primary: true), Ui.Btn(L.Back, () => Show(TemplatesPage))));
    }

    // ---------------- schedules ----------------
    internal UIElement SchedulesPage()
    {
        string[] dayNames = L.Ar
            ? new[] { "الاثنين", "الثلاثاء", "الأربعاء", "الخميس", "الجمعة", "السبت", "الأحد" }
            : new[] { "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun" };
        var root = Ui.V(Ui.T(L.Schedules, 26, true),
            Ui.T(L.T("تُنشأ جلسات الأيام السبعة القادمة من كل جدول مفعّل. تذكيرات: قبل 10 دقائق، عند البداية، +5، +15. بعد 30 دقيقة بلا تحقق تُسجَّل فائتة.",
                     "Sessions for the coming 7 days are created from each enabled rule. Reminders: 10 min before, at start, +5, +15. After 30 minutes without check-in, the session is missed."), 14, false, Ui.Muted));
        foreach (var r in Store.Data.ScheduleRules
                     .Take(_rulesShown))
        {
            var rule = r;
            var area = Store.Data.Areas.FirstOrDefault(a =>
                Validation.NormalizedIdKey(a.Id)
                    == Validation.NormalizedIdKey(rule.AreaId));
            var tpl = Store.Data.FindTemplate(rule.TemplateId);
            root.Children.Add(Ui.Card(Ui.V(
                Ui.T($"{area?.Name ?? "?"} · {L.TemplateName(tpl)} · {rule.StartMinuteOfDay / 60:00}:{rule.StartMinuteOfDay % 60:00}", 17, true),
                Ui.T(string.Join("، ", rule.Weekdays.OrderBy(d => d).Select(d => dayNames[d - 1])) +
                     (rule.Enabled ? "" : L.T(" · معطّل", " · disabled"))),
                Ui.T(rule.GoalText, 14, false, Ui.Muted),
                Ui.H(Ui.Btn(L.Edit, () => Show(() => ScheduleEditPage(rule))),
                     Ui.Btn(rule.Enabled ? L.T("تعطيل", "Disable") : L.T("تفعيل", "Enable"),
                         () =>
                         {
                             if (GateBlocked()) return;
                             rule.Enabled = !rule.Enabled;
                             if (!rule.Enabled)
                                 Scheduling.CancelFutureSessionsForRule(
                                     Store.Data, rule.Id, Time.NowMs());
                             MaterialiseSchedules(); Store.Save(); Refresh();
                         }),
                     Ui.Btn(L.Delete, () => Ui.Confirm(this, L.Delete,
                         L.T("حذف هذا الجدول؟ تُلغى جلساته القادمة المجدولة منه، وتبقى الجلسات الماضية والجارية في المحضر.", "Delete this schedule? Its upcoming materialised sessions are cancelled; past and running sessions stay on record."),
                         () => { if (GateBlocked()) return; DocumentCleanup.DeleteScheduleRule(Store.Data, rule.Id, Time.NowMs()); Store.Save(); Refresh(); }), danger: true)))));
        }
        if (Store.Data.ScheduleRules.Count > _rulesShown)
            root.Children.Add(Ui.Btn(L.T(
                $"عرض المزيد ({_rulesShown} من {Store.Data.ScheduleRules.Count})",
                $"Show more ({_rulesShown} of {Store.Data.ScheduleRules.Count})"),
                () => { _rulesShown += PageSize; Refresh(); }));
        root.Children.Add(Ui.Btn(L.T("جدول جديد", "New schedule"), () => Show(() => ScheduleEditPage(null)), primary: true));
        return root;
    }

    internal UIElement ScheduleEditPage(ScheduleRule? existing)
    {
        // The rule's own area stays selectable even when archived:
        // editing a rule never silently reassigns it to another area.
        var areas = Store.Data.Areas
            .Where(a => !a.Archived
                || Validation.NormalizedIdKey(a.Id)
                    == Validation.NormalizedIdKey(existing?.AreaId)).ToList();
        if (areas.Count == 0)
            return Ui.V(Ui.T(L.T("أنشئ مجالًا أولًا.", "Create an area first."), 18, true),
                        Ui.Btn(L.T("مجال جديد", "New area"), () => Show(() => AreaEditPage(null)), primary: true));
        var templates = Store.TemplatesAll();
        var r = existing ?? new ScheduleRule { Weekdays = new List<int> { 1, 2, 3, 4, 5 }, StartMinuteOfDay = 9 * 60 };
        var areaCombo = Ui.Combo(areas.Select(a => a.Name
                + (a.Archived ? L.T(" (مؤرشف)", " (archived)") : "")),
            Math.Max(0, areas.FindIndex(a =>
                Validation.NormalizedIdKey(a.Id)
                    == Validation.NormalizedIdKey(r.AreaId))));
        var tplCombo = Ui.Combo(templates.Select(t => L.TemplateName(t)),
            Math.Max(0, templates.FindIndex(t =>
                Validation.NormalizedIdKey(t.Id)
                    == Validation.NormalizedIdKey(r.TemplateId))));
        string[] dayNames = L.Ar
            ? new[] { "الاثنين", "الثلاثاء", "الأربعاء", "الخميس", "الجمعة", "السبت", "الأحد" }
            : new[] { "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday" };
        var dayChecks = dayNames.Select((d, i) => Ui.Check(d, r.Weekdays.Contains(i + 1))).ToList();
        var timeInput = Ui.Input($"{r.StartMinuteOfDay / 60:00}:{r.StartMinuteOfDay % 60:00}", maxLength: 5);
        var goal = Ui.Input(r.GoalText, maxLength: DocumentBounds.MaxGoalLength);
        var enabled = Ui.Check(L.T("مفعّل", "Enabled"), r.Enabled);
        var err = Ui.T("", 14, false, Ui.Danger);
        var root = Ui.V(
            Ui.T(existing == null ? L.T("جدول جديد", "New schedule") : L.T("تعديل جدول", "Edit schedule"), 24, true),
            Ui.T(L.T("المجال", "Area"), 15, true), areaCombo,
            Ui.T(L.T("القالب", "Template"), 15, true), tplCombo,
            Ui.T(L.T("الأيام", "Weekdays"), 15, true));
        foreach (var c in dayChecks) root.Children.Add(c);
        root.Children.Add(Ui.T(L.T("وقت البداية HH:mm", "Start time HH:mm"), 15, true));
        root.Children.Add(timeInput);
        root.Children.Add(Ui.T(L.T("هدف الجلسة", "Session goal"), 15, true));
        root.Children.Add(goal); root.Children.Add(enabled); root.Children.Add(err);
        root.Children.Add(Ui.H(Ui.Btn(L.Save, () =>
        {
            if (GateBlocked()) return;
            if (!Scheduling.TryParseMinuteOfDay(timeInput.Text, out int minuteOfDay)) { err.Text = L.T("صيغة الوقت HH:mm بين 00:00 و23:59.", "Time must be HH:mm between 00:00 and 23:59."); return; }
            var candidate = new ScheduleRule
            {
                Id = r.Id,
                AreaId = areas[areaCombo.SelectedIndex].Id,
                TemplateId = templates[tplCombo.SelectedIndex].Id,
                Weekdays = dayChecks.Select((c, i) => (c, i)).Where(x => x.c.IsChecked == true).Select(x => x.i + 1).ToList(),
                StartMinuteOfDay = minuteOfDay,
                GoalText = CanonText(goal.Text),
                Enabled = enabled.IsChecked == true,
            };
            var errors = Validation.ValidateRule(candidate);
            if (errors.Count > 0)
            {
                err.Text = string.Join("، ", errors.Select(ValidationText));
                return;
            }
            if (existing == null
                && !DocumentBounds.CanAdd(Store.Data, "rule",
                    Store.CachedJsonBytes,
                    DocumentBounds.RecordBytes(candidate)))
            { err.Text = L.T("بلغت الجداول حد الحجم المسموح.", "Schedules reached the size ceiling."); return; }
            if (existing != null && !DocumentBounds.CanGrowByWithRecord(
                    Store.CachedJsonBytes,
                    DocumentBounds.EditDeltaBytes(existing, candidate)))
            { err.Text = L.T("التعديل يكبّر المستند فوق حد النمو؛ صغّر الهدف أولًا. التعديل المصغّر دائمًا مسموح.", "This edit grows the document past the growth block; shrink the goal first. A shrinking edit is always allowed."); return; }
            bool shapeChanged = existing != null
                && (Validation.NormalizedIdKey(r.AreaId)
                        != Validation.NormalizedIdKey(candidate.AreaId)
                    || Validation.NormalizedIdKey(r.TemplateId)
                        != Validation.NormalizedIdKey(candidate.TemplateId)
                    || !r.Weekdays.SequenceEqual(candidate.Weekdays)
                    || r.StartMinuteOfDay != candidate.StartMinuteOfDay
                    || r.GoalText != candidate.GoalText
                    || (r.Enabled && !candidate.Enabled));
            if (existing == null && Store.Data.ScheduleRules
                    .Any(x => Validation.NormalizedIdKey(x.Id)
                        == Validation.NormalizedIdKey(r.Id)))
                r.Id = Ids.NewUnique(
                    Store.Data.ScheduleRules.Select(x => x.Id));
            r.AreaId = candidate.AreaId; r.TemplateId = candidate.TemplateId;
            r.Weekdays = candidate.Weekdays; r.StartMinuteOfDay = candidate.StartMinuteOfDay;
            r.GoalText = candidate.GoalText; r.Enabled = candidate.Enabled;
            if (existing == null) Store.Data.ScheduleRules.Add(r);
            // Editing/disabling drops the rule's future sessions, so
            // the old shape cannot keep firing (unified).
            else if (shapeChanged)
                Scheduling.CancelFutureSessionsForRule(
                    Store.Data, r.Id, Time.NowMs());
            MaterialiseSchedules();
            Store.Save(); Show(SchedulesPage);
        }, primary: true), Ui.Btn(L.Back, () => Show(SchedulesPage))));
        return root;
    }

    // ---------------- sessions list ----------------
    internal UIElement SessionsPage()
    {
        var root = Ui.V(Ui.T(L.Sessions, 26, true));
        // Display caps: at most 50 upcoming and 50 past cards
        // are built, however many sessions stand; the counts
        // say exactly what is not shown.
        var upcomingAll = Store.Data.Sessions.Where(s => !s.IsTerminal)
            .OrderBy(s => s.PlannedStart).ToList();
        var upcoming = upcomingAll.Take(50).ToList();
        var past = Store.Data.Sessions.Where(s => s.IsTerminal)
            .OrderByDescending(s => s.PlannedStart).Take(50).ToList();
        var attempts = AttemptsBySession();
        root.Children.Add(Ui.T(L.T("القادمة والجارية", "Upcoming & running"), 19, true));
        if (upcoming.Count == 0) root.Children.Add(Ui.T("—", 14, false, Ui.Muted));
        foreach (var s in upcoming)
            root.Children.Add(SessionCard(s, attempts));
        if (upcomingAll.Count > upcoming.Count)
            root.Children.Add(Ui.T(L.T(
                $"يُعرض أقرب {upcoming.Count} من {upcomingAll.Count} جلسة قادمة؛ الباقي في الجداول والمحاضر.",
                $"Showing the nearest {upcoming.Count} of {upcomingAll.Count} upcoming sessions; the rest stand in schedules and records."),
                14, false, Ui.Muted));
        root.Children.Add(Ui.T(L.T("الماضية (آخر 50)", "Past (last 50)"), 19, true));
        if (past.Count == 0) root.Children.Add(Ui.T("—", 14, false, Ui.Muted));
        foreach (var s in past)
            root.Children.Add(SessionCard(s, attempts));
        return root;
    }
}
