using System.Windows;
using System.Windows.Controls;
using DjnProctor.Core;
using Validation = DjnProctor.Core.Validation;

namespace DjnProctor.App;

public sealed partial class MainWindow
{
    private TextBlock? _clockLabel;
    private TextBlock? _stateLabel;
    private bool _exitSubmitting;
    private long _cooldownRetryLoggedAt;

    internal void RefreshSessionClock(Session s)
    {
        if (_clockLabel == null) return;
        var tpl = TemplateOf(s);
        string Fmt(long ms)
        {
            long sec = Math.Max(0, ms / 1000);
            return $"{sec / 60:00}:{sec % 60:00}";
        }
        string text;
        if (s.State == SessionState.Active && tpl != null)
        {
            // Time left in this block, from banked monitored focus only.
            long blockLeft = tpl.FocusMinutes * 60000L - s.BlockFocusMs;
            long totalLeft = s.PlannedMinutes * 60000L - s.FocusElapsedMs;
            text = Fmt(Math.Min(blockLeft, totalLeft));
        }
        else if (s.State == SessionState.Break && tpl != null)
        {
            long left = tpl.BreakMinutes * 60000L - s.BreakElapsedMs;
            text = left >= 0 ? Fmt(left)
                : "+" + Fmt(-left) + " " + L.T("(متأخر)", "(late)");
        }
        else if (s.State == SessionState.Paused)
        {
            text = L.T("إيقاف منذ ", "Paused for ") + Fmt(s.PauseElapsedMs);
        }
        else text = "--:--";
        _clockLabel.Text = text;
        if (_stateLabel != null)
            _stateLabel.Text = $"{L.StateName(s.State)} · {L.T("محاولات تشتيت", "Attempts")}: {s.DistractionAttempts} · {L.T("إيقافات", "Pauses")}: {s.PauseCount}";
    }

    // ---------------- check-in ----------------
    internal UIElement CheckinPage(Session s)
    {
        if (Store.Gated)
            return Ui.V(Ui.T(L.T("وضع القراءة فقط: لا جلسات قبل قرارك الصريح في الاسترداد أو إقرار المرساة.",
                "Read-only mode: no sessions before your explicit recovery choice or anchor acknowledgement."), 16, true),
                Ui.Btn(L.T("عودة لليوم", "Back to today"), () => Show(DashboardPage), primary: true));
        var area = AreaOf(s); var tpl = TemplateOf(s);
        if (area == null || tpl == null)
            return Ui.V(Ui.T(L.T("المجال أو القالب محذوف. ألغِ هذه الجلسة من قائمة الجلسات.", "Area or template was deleted. Cancel this session from the sessions list."), 16, true));
        if (s.State == SessionState.Scheduled)
        {
            string? checkinError = SessionLifecycle.TryBeginCheckin(
                Store.Data, s, Time.NowMs());
            if (checkinError is not null)
            {
                if (checkinError == "checkin_expired")
                {
                    Scoring.CloseScores(s, Store.Data.Events,
                        ExitEvaluator.CountRetriesInCooldown(Store.Data.ExitRequests, s.Id));
                    Store.Log(EventTypes.SessionMissed, s.Id); Store.Save();
                }
                return Ui.V(
                    Ui.T(L.T("التحقق غير متاح", "Check-in unavailable"), 24, true),
                    Ui.Card(Ui.T(checkinError == "another_session_live"
                        ? L.T("توجد جلسة حية أخرى. جلسة واحدة حية في كل مرة، والمحرك يرفض الثانية.",
                              "Another session is live. One live session at a time; the engine refuses a second.")
                        : checkinError == "checkin_too_early"
                        ? L.T("التحقق يفتح قبل الموعد بثلاثين دقيقة على الأكثر. عد في وقتك.",
                              "Check-in opens at most 30 minutes before the planned start. Return at your time.")
                        : L.T("انتهت مهلة التحقق: لم تبدأ الجلسة خلال 30 دقيقة من موعدها، فسُجّلت فائتة.",
                              "Check-in expired: the session did not start within 30 minutes of its planned start, so it is recorded as missed."), 15)),
                    Ui.H(Ui.Btn(L.T("عودة لليوم", "Back to today"),
                            () => Show(DashboardPage), primary: true),
                         Ui.Btn("⚠ " + L.Emergency, EmergencyAction, danger: true)));
            }
            Store.Log(EventTypes.CheckinStarted, s.Id); Store.Save();
        }
        var goal = Ui.Input(s.GoalText, maxLength: DocumentBounds.MaxGoalLength);
        var tools = Ui.Check(L.T("أدواتي جاهزة: الكتاب/الملف، الماء، الهاتف بعيد أو صامت", "My tools are ready: book/file, water, phone away or silent"), false);
        var goalOk = Ui.Check(L.T("الهدف أعلاه قابل للقياس وألتزم به", "The goal above is measurable and I commit to it"), false);
        bool hostsWarn = Store.State.HostsBlocking && area.BlockedSites.Count > 0 && !Native.IsAdmin();
        string rules = L.T(
            $"القواعد: حظر {area.BlockedApps.Count} تطبيق" + (Store.State.HostsBlocking ? $" و{area.BlockedSites.Count} موقع عبر hosts" : "") +
            $"، إيقافات {tpl.PausesAllowed} بحد {tpl.PauseMaxMinutes} دقيقة، راحات {tpl.BreaksAllowed} × {tpl.BreakMinutes} دقيقة، الخروج المبكر عبر بوابة الخروج فقط، الطوارئ دائمًا متاحة.",
            $"Rules: block {area.BlockedApps.Count} apps" + (Store.State.HostsBlocking ? $" and {area.BlockedSites.Count} sites via hosts" : "") +
            $", {tpl.PausesAllowed} pauses up to {tpl.PauseMaxMinutes} min, {tpl.BreaksAllowed} breaks × {tpl.BreakMinutes} min, early exit only through the exit gate, emergency always available.");
        var startBtn = Ui.Btn(L.T("ابدأ الجلسة — تُقفل القوائم", "Start the session — lists lock"), () =>
        {
            long now = Time.NowMs();
            string? startError = SessionLifecycle.TryStart(
                Store.Data, s, goal.Text, now);
            if (startError is not null)
            {
                if (startError == "checkin_expired")
                {
                    Scoring.CloseScores(s, Store.Data.Events,
                        ExitEvaluator.CountRetriesInCooldown(Store.Data.ExitRequests, s.Id));
                    Store.Log(EventTypes.SessionMissed, s.Id); Store.Save();
                    Ui.Info(this, L.T("انتهت مهلة التحقق", "Check-in expired"),
                        L.T("لم تبدأ الجلسة خلال 30 دقيقة من موعدها، فسُجّلت فائتة.",
                            "The session did not start within 30 minutes of its planned start, so it is recorded as missed."));
                    Show(DashboardPage);
                }
                else Ui.Info(this, L.T("البدء مرفوض", "Start refused"),
                    startError == "start_too_early"
                        ? L.T("البدء المبكر بأكثر من 30 دقيقة مرفوض.", "Starting more than 30 minutes early is refused.")
                        : L.T("الهدف يجب ألا يكون فارغًا، ولا جلسة حية أخرى في الوقت نفسه.",
                            "The goal must be non-empty, and no other session may be live."));
                return;
            }
            Store.Log(EventTypes.SessionStarted, s.Id, $"late={s.LateStartMinutes}");
            Store.Log(EventTypes.SessionLocked, s.Id);
            ApplyBlocking(s);
            Store.Save();
            Show(() => SessionPage(s));
        }, primary: true);
        startBtn.IsEnabled = false;
        void Gate() => startBtn.IsEnabled = tools.IsChecked == true && goalOk.IsChecked == true && goal.Text.Trim().Length > 0;
        tools.Checked += (_, _) => Gate(); tools.Unchecked += (_, _) => Gate();
        goalOk.Checked += (_, _) => Gate(); goalOk.Unchecked += (_, _) => Gate();
        goal.TextChanged += (_, _) => Gate();
        var root = Ui.V(
            Ui.T(L.T("التحقق قبل البداية", "Check-in"), 26, true),
            Ui.Card(Ui.V(
                Ui.T(ProctorText.Announcement(L.Lang, area.Name,
                    s.GoalText.Length > 0 ? s.GoalText : L.T("(هدف يُكتب أدناه)", "(goal written below)"),
                    s.PlannedMinutes, tpl.Strictness), 16),
                Ui.T(rules, 14, false, Ui.Muted))),
            Ui.T(L.T("هدف الجلسة القابل للقياس", "Measurable session goal"), 15, true), goal,
            Ui.Card(Ui.V(
                Ui.T(L.T("سيُحجب", "Will be blocked"), 15, true, Ui.Gold),
                Ui.T(L.T("تطبيقات: ", "Apps: ") + (area.BlockedApps.Count > 0 ? string.Join("، ", area.BlockedApps) : "—")),
                Ui.T(L.T("مواقع: ", "Sites: ") + (area.BlockedSites.Count > 0 ? string.Join("، ", area.BlockedSites) : "—") +
                     (Store.State.HostsBlocking ? "" : L.T(" (حظر hosts غير مفعّل في الإعدادات، فلن تُحجب المواقع)", " (hosts blocking is off in Settings, so sites will not be blocked)"))),
                Ui.T(L.T("مسموح دائمًا: ", "Always allowed: ") +
                     string.Join("، ", area.AllowedApps.Concat(area.AllowedSites).DefaultIfEmpty("—"))))),
            Ui.Card(Ui.V(
                Ui.T(L.T("فحص الصلاحيات", "Permission check"), 15, true, Ui.Gold),
                Ui.T(L.T("مراقبة العملية الأمامية: تعمل أثناء الجلسة.", "Foreground-process watching: on during the session.")),
                Ui.T(Store.Data.Settings.StrongerLock
                    ? L.T("إغلاق العملية المحظورة: مفعّل بموافقتك. يُغلق مثيل العملية الأمامي وحده (PID واحد)، لا كل عمليات الاسم نفسه، والعمل غير المحفوظ فيه يضيع.", "Closing blocked processes: enabled with your consent. Only the foreground instance (one PID) is closed, not every process with that name, and its unsaved work is lost.")
                    : L.T("إغلاق العملية المحظورة: غير مفعّل (شاشة تركيز فقط).", "Closing blocked processes: off (focus screen only).")),
                Ui.T(!Store.State.HostsBlocking
                    ? L.T("حظر hosts: غير مفعّل.", "Hosts blocking: off.")
                    : hostsWarn
                        ? L.T("حظر hosts: مفعّل لكن التطبيق لا يعمل بصلاحية إدارة؛ ستفشل كتابة hosts وسيُسجَّل فقدان صلاحية.", "Hosts blocking: on, but the app is not running as admin; the hosts write will fail and a permission loss will be recorded.")
                        : L.T("حظر hosts: مفعّل وصلاحية الإدارة متوفرة.", "Hosts blocking: on and admin rights are available.")),
                Ui.T(L.T("حد حظر hosts: النطاق المذكور وwww فقط، لا نطاقات فرعية أخرى، وDNS المشفر (DoH) قد يتجاوزه.", "Hosts limit: only the listed domain and www, not other subdomains; encrypted DNS (DoH) can bypass it."), 13, false, Ui.Muted),
                Ui.T(Store.Data.Settings.DndDuringSession
                    ? L.T("منع التنبيهات فوق شاشة القفل: مفعّل (لا يكتم تنبيهات سطح المكتب).", "Toasts above the lock screen: blocked (desktop toasts are not suppressed).")
                    : L.T("منع التنبيهات فوق شاشة القفل: غير مفعّل.", "Toasts above the lock screen: not blocked.")))),
            tools, goalOk,
            Ui.H(startBtn, Ui.Btn(L.T("ليس الآن", "Not now"), () =>
                // Check-in stays recorded; the session card offers finishing
                // check-in or cancelling with a record.
                Show(DashboardPage)),
                Ui.Btn("⚠ " + L.Emergency, EmergencyAction, danger: true)));
        return root;
    }

    // ---------------- session screen ----------------
    internal UIElement SessionPage(Session s)
    {
        var area = AreaOf(s); var tpl = TemplateOf(s);
        _clockLabel = Ui.T("--:--", 64, true, Ui.Gold);
        _clockLabel.TextAlignment = TextAlignment.Center;
        _stateLabel = Ui.T("", 16, false, Ui.Muted);
        _stateLabel.TextAlignment = TextAlignment.Center;
        var root = Ui.V(
            Ui.T($"{area?.Name} · {L.TemplateName(tpl)}", 22, true),
            Ui.T(L.T("الهدف: ", "Goal: ") + s.GoalText, 16, false, Ui.Muted),
            _clockLabel, _stateLabel);
        root.Tag = "session";
        if (s.State == SessionState.Active && tpl != null)
        {
            var pauseBtn = Ui.Btn(L.T($"إيقاف مؤقت ({s.PauseCount}/{tpl.PausesAllowed})", $"Pause ({s.PauseCount}/{tpl.PausesAllowed})"),
                () => Show(() => PausePage(s)));
            pauseBtn.IsEnabled = SessionLifecycle.CanPause(s, tpl);
            root.Children.Add(Ui.H(pauseBtn,
                Ui.Btn(L.T("طلب خروج مبكر", "Request early exit"), () => Show(() => ExitGatePage(s))),
                Ui.Btn("⚠ " + L.Emergency, EmergencyAction, danger: true)));
            if (tpl.PausesAllowed == 0)
                root.Children.Add(Ui.T(L.T("هذا القالب بلا إيقافات.", "This template allows no pauses."), 13, false, Ui.Muted));
        }
        else if (s.State == SessionState.Paused)
        {
            root.Children.Add(Ui.H(
                Ui.Btn(L.T("عودة إلى التركيز", "Return to focus"), () => ResumeFromPause(s), primary: true),
                Ui.Btn(L.T("طلب خروج مبكر", "Request early exit"), () => Show(() => ExitGatePage(s))),
                Ui.Btn("⚠ " + L.Emergency, EmergencyAction, danger: true)));
        }
        else if (s.State == SessionState.Break)
        {
            root.Children.Add(Ui.T(L.T("راحة. ابتعد عن الشاشة، وعُد في موعدك؛ التأخير يُسجَّل بالدقيقة.",
                "Break. Step away from the screen and return on time; lateness is recorded per minute."), 15));
            root.Children.Add(Ui.H(
                Ui.Btn(L.T("عدت — ابدأ جزء التركيز التالي", "I am back — start the next focus block"), () => ReturnFromBreak(s), primary: true),
                Ui.Btn("⚠ " + L.Emergency, EmergencyAction, danger: true)));
        }
        if (s.State == SessionState.Active && FocusClock.TotalComplete(s))
            root.Children.Add(Ui.Btn(
                L.T("اكتمل الوقت — محضر الختام", "Time complete — closing record"),
                () => Show(() => OutcomePage(s, SessionState.Completed)), primary: true));
        root.Children.Add(Ui.Card(Ui.T(L.HonestLimit, 13, false, Ui.Muted)));
        RefreshSessionClock(s);
        return root;
    }

    private UIElement PausePage(Session s)
    {
        var tpl = TemplateOf(s)!;
        PauseReason[] reasons = { PauseReason.Water, PauseReason.Bathroom, PauseReason.Prayer,
            PauseReason.Stretch, PauseReason.Other };
        string[] labels = L.Ar
            ? new[] { "ماء", "حمام", "صلاة", "تمدد", "أخرى" }
            : new[] { "Water", "Bathroom", "Prayer", "Stretch", "Other" };
        var combo = Ui.Combo(labels);
        return Ui.V(
            Ui.T(L.T("إيقاف مؤقت مسبب", "Reasoned pause"), 24, true),
            Ui.T(L.T($"السبب من قائمة ثابتة. الحد {tpl.PauseMaxMinutes} دقيقة؛ التجاوز يُسجَّل ويُخصم.",
                     $"Reason from a fixed list. Limit {tpl.PauseMaxMinutes} minutes; overrunning is recorded and deducted.")),
            combo,
            Ui.H(Ui.Btn(L.T("ابدأ الإيقاف", "Start pause"), () =>
            {
                if (GateBlocked()) return;
                string? error = SessionLifecycle.StartPause(s, tpl, Time.NowMs());
                if (error is not null)
                {
                    Ui.Info(this, L.T("الإيقاف غير متاح", "Pause unavailable"),
                        L.T("بلغت حدّ الإيقافات في هذا القالب.", "The pause limit for this template is reached."));
                    Show(() => SessionPage(s));
                    return;
                }
                Store.Log(EventTypes.PauseStarted, s.Id,
                    "reason=" + reasons[combo.SelectedIndex]
                        .ToString().ToLowerInvariant());
                Store.Save(); Show(() => SessionPage(s));
            }, primary: true), Ui.Btn(L.Back, () => Show(() => SessionPage(s)))));
    }

    private void ResumeFromPause(Session s)
    {
        if (GateBlocked()) return;
        long now = Time.NowMs();
        var tpl = TemplateOf(s);
        int before = s.PauseMinutesTotal;
        int overrun = tpl != null && s.State == SessionState.Paused
            ? SessionLifecycle.EndPause(s, tpl, now) : 0;
        Store.Log(EventTypes.PauseEnded, s.Id,
            $"minutes={s.PauseMinutesTotal - before}"
            + (overrun > 0 ? $";over={overrun}" : ""));
        Store.Save();
        if (overrun > 0)
            Notify(L.T("تجاوز الإيقاف", "Pause overrun"), ProctorText.PauseOverrun(L.Lang, overrun));
        Show(() => SessionPage(s));
    }

    private void ReturnFromBreak(Session s)
    {
        if (GateBlocked()) return;
        long now = Time.NowMs(); var tpl = TemplateOf(s)!;
        int before = s.BreakMinutesTotal;
        int late = SessionLifecycle.EndBreak(s, tpl, now);
        if (late > 0)
        {
            Store.Log(EventTypes.BreakReturnLate, s.Id, $"minutes={late}");
            Notify(L.T("عودة متأخرة", "Late return"), ProctorText.BreakReturnLate(L.Lang, late));
        }
        Store.Log(EventTypes.BreakEnded, s.Id,
            $"minutes={s.BreakMinutesTotal - before}");
        Store.Save(); Show(() => SessionPage(s));
    }

    // ---------------- exit gate ----------------
    internal UIElement ExitGatePage(Session s)
    {
        long now = Time.NowMs();
        long? nextAllowed = ExitEvaluator.NextRequestAllowedAt(Store.Data.ExitRequests, s.Id, now);
        // Monotonic deadline decides: turning the wall clock
        // forward does not shorten the cooldown, and no boot
        // marker derived from that same wall clock is trusted.
        bool monoKnown = Validation.NormalizedIdKey(Store.State.CooldownSessionId) == Validation.NormalizedIdKey(s.Id)
            && Store.State.CooldownMonoUntilTickMs > 0;
        long leftMs = monoKnown
            ? ExitEvaluator.CooldownRemainingMs(
                nextAllowed ?? now, now,
                Store.State.CooldownMonoUntilTickMs,
                Environment.TickCount64,
                Math.Max(1, Store.State.CooldownRejections),
                Store.State.CooldownSetWallMs,
                Store.State.CooldownSetMonoMs,
                Store.State.CooldownBootId,
                Store.CurrentBootId)
            : nextAllowed.HasValue
                ? Math.Clamp(nextAllowed.Value - now, 0,
                    ExitEvaluator.CooldownCapMs)
                : 0;
        if (leftMs > 0)
        {
            // Merely opening this page records nothing and deducts
            // nothing. Only an explicit attempt during the cooldown
            // (the button below) is recorded, as on Android. On the
            // same boot the monotonic deadline decided alone above.
            long leftMin = (leftMs + 59999) / 60000;
            return Ui.V(
                Ui.T(L.T("بوابة الخروج", "Exit gate"), 26, true),
                Ui.Card(Ui.T(L.T($"رُفض طلبك السابق. فترة تهدئة {leftMin} دقيقة قبل طلب جديد. عد إلى عملك؛ الجلسة مستمرة وموثّقة.",
                                 $"Your previous request was rejected. Cooldown {leftMin} minute(s) before a new request. Return to work; the session continues and is recorded."), 16)),
                Ui.H(Ui.Btn(L.T("عودة إلى الجلسة", "Back to the session"), () => Show(() => SessionPage(s)), primary: true),
                     Ui.Btn(L.T("أصرّ على طلب جديد الآن (يُسجَّل ويخصم)", "Insist on a new request now (recorded, deducts)"), () =>
                     {
                         if (GateBlocked()) return;
                         long at = Time.NowMs();
                         if (at - _cooldownRetryLoggedAt <= 2000) return;
                         _cooldownRetryLoggedAt = at;
                         Store.Log(EventTypes.ExitRequested, s.Id,
                             "kind=cooldown_retry");
                         if (!Store.Save())
                             Ui.Info(this, L.T("تعذّر الحفظ", "Save failed"),
                                 L.T("سُجّلت المحاولة في الذاكرة لكن حفظها فشل؛ تحقق من مساحة القرص.",
                                     "The attempt is recorded in memory but saving it failed; check disk space."));
                         Show(() => ExitGatePage(s));
                     }),
                     Ui.Btn("⚠ " + L.Emergency, EmergencyAction, danger: true)));
        }
        if (monoKnown && leftMs == 0)
        {
            // Observed finished: clear the stored deadline so a
            // wall clock turned back cannot revive the wait.
            Store.State.CooldownSessionId = "";
            Store.State.CooldownMonoUntilTickMs = 0;
            Store.State.CooldownRejections = 0;
            Store.State.CooldownBootMs = 0;
            Store.State.CooldownSetWallMs = 0;
            Store.State.CooldownSetMonoMs = 0;
            Store.State.CooldownBootId = "";
            if (!Store.Save())
                Ui.Info(this, L.T("تعذّر الحفظ", "Save failed"),
                    L.T("انتهت التهدئة لكن مسح مهلتها لم يُحفظ؛ لن تُبعث في هذه الجلسة، وتحقق من مساحة القرص.",
                        "The cooldown ended but clearing its deadline could not be saved; it will not resurrect this session — check disk space."));
        }
        ExitCategory[] cats = { ExitCategory.Health, ExitCategory.Family,
            ExitCategory.WorkUrgent, ExitCategory.Technical, ExitCategory.Other };
        var catCombo = Ui.Combo(cats.Select(L.CategoryName));
        var consequence = Ui.Input("", multiline: true, maxLength: DocumentBounds.MaxAnswerLength);
        var someone = Ui.Check(L.T("نعم، يمكن لغيري تولّيه أو إنجازه في أقل من دقيقتين دون مغادرة", "Yes, someone else can handle it or it takes under 2 minutes without leaving"), false);
        var someoneHow = Ui.Input(maxLength: DocumentBounds.MaxAnswerLength);
        var knew = Ui.Check(L.T("علمت به قبل بدء الجلسة", "I learned about it before the session started"), false);
        var learnedAgo = Ui.Input("0", width: 120, maxLength: 10);
        var reason = Ui.Input("", multiline: true, maxLength: DocumentBounds.MaxAnswerLength);
        // No local-only opt-out: while AI is linked with consent, the
        // examiner the user chose examines every request. Unlinking is
        // the way to stop sending, and it is locked during a session.
        var aiSettings = Store.Data.Settings;
        string aiModel = aiSettings.AiProvider is { } prov0
            ? aiSettings.AiModel ?? L.DefaultModel(prov0) : "";
        string aiDestination = aiSettings.AiProvider is { } prov1
            ? AiExitEvaluator.EndpointDisplay(prov1, aiSettings.AiBaseUrl, aiModel)
            : "";
        bool aiConsentBound = aiSettings.AiProvider is { } prov2
            && AiConsentBinding.Matches(Store.State.AiConsentBinding,
                prov2, aiModel, aiSettings.AiBaseUrl);
        bool aiLinked = aiSettings.AiProvider is not null
            && aiSettings.AiConsentAt is not null && Store.HasUsableAiKey
            && aiConsentBound;
        var aiNote = Ui.T(aiLinked
            ? L.T($"الذكاء الاصطناعي مرتبط بموافقتك: ستُرسل إجاباتك الخمس وأرقام السياق إلى {aiDestination} لفحص هذا الطلب، كما في موافقة الربط. لا تعطيل لكل طلب على حدة؛ فك الربط من الإعدادات خارج الجلسة هو سبيل الإيقاف.",
                  $"AI is linked with your consent: your five answers and the context numbers will be sent to {aiDestination} to examine this request, as in the link consent. There is no per-request opt-out; unlinking in Settings outside a session is how sending stops.")
            : aiSettings.AiProvider is not null && Store.AiKeyCorrupt
            ? L.T("مفتاح الذكاء الاصطناعي تالف أو محمي بحساب آخر، فالفحص محلي ولن يُرسل شيء. أعد الربط من الإعدادات خارج الجلسة.",
                  "The AI key is unreadable (corrupt or protected by another account), so examination is local and nothing is sent. Re-link in Settings outside a session.")
            : aiSettings.AiProvider is not null && !aiConsentBound
            ? L.T("موافقة الذكاء الاصطناعي غير مربوطة بالوجهة الحالية، فالفحص محلي ولن يُرسل شيء حتى تعيد الربط والموافقة من الإعدادات خارج الجلسة.",
                  "AI consent is not bound to the current destination, so examination is local and nothing is sent until you re-link and consent again in Settings outside a session.")
            : L.T("الفحص محلي: لا ذكاء اصطناعي مرتبط، فلا يُرسل شيء.",
                  "Local examination: no AI is linked, so nothing is sent."),
            13, false, Ui.Muted);
        var err = Ui.T("", 14, false, Ui.Danger);
        Button? submitRef = null;
        var submit = Ui.Btn(L.T("قدّم الطلب للفحص", "Submit for examination"), async () =>
        {
            if (GateBlocked()) return;
            if (_exitSubmitting) return; // one submission at a time
            if (ExitEvaluator.NormalizedLength(consequence.Text) < 20)
            { err.Text = L.T("سؤال العاقبة يحتاج 20 حرفًا على الأقل.", "The consequence answer needs at least 20 characters."); return; }
            if (ExitEvaluator.NormalizedLength(reason.Text) < 40)
            { err.Text = L.T("نص السبب يحتاج 40 حرفًا على الأقل.", "The reason text needs at least 40 characters."); return; }
            int.TryParse(learnedAgo.Text.Trim(),
                System.Globalization.NumberStyles.Integer,
                System.Globalization.CultureInfo.InvariantCulture,
                out int ago);
            ago = Math.Clamp(ago, 0, 100000);
            if (!DocumentBounds.CanAdd(Store.Data, "exit", Store.CachedJsonBytes))
            { err.Text = L.T("بلغت طلبات الخروج حد الحجم المسموح.", "Exit requests reached the size ceiling."); return; }
            var answers = new ExitAnswers
            {
                Category = cats[catCombo.SelectedIndex],
                ConsequenceText = DjnProctor.Core.Validation
                    .CleanMultiline(consequence.Text),
                SomeoneElseCanHandle = someone.IsChecked == true,
                DelegateNote = DjnProctor.Core.Validation.TrimUnified(
                    DjnProctor.Core.Validation.StripBidi(someoneHow.Text)),
                KnewBeforeSession = knew.IsChecked == true,
                LearnedMinutesAgo = ago,
                ReasonText = DjnProctor.Core.Validation
                    .CleanMultiline(reason.Text),
            };
            _exitSubmitting = true;
            if (submitRef != null) submitRef.IsEnabled = false;
            long at = Time.NowMs();
            var context = ExitEvaluator.BuildContext(
                s, answers.Category, Store.Data.Sessions, Store.Data.ExitRequests, at);
            var local = ExitEvaluator.Evaluate(answers, context);
            // The pending request is saved before any AI wait; it stands as
            // a rejection if the app dies mid-decision.
            var pending = ExitEvaluator.CreatePending(s, answers, local.Score, at);
            Store.Data.ExitRequests.Add(pending);
            var requestEvent = Store.Log(EventTypes.ExitRequested, s.Id,
                "category=" + ExitEvaluator.CategoryCode(answers.Category));
            var pendingOutcome = Store.SaveDetailed();
            if (pendingOutcome is not (Store.SaveOutcome.Complete
                    or Store.SaveOutcome.DocumentOnly))
            {
                // Nothing is sent and no decision is made on an
                // unrecorded request.
                Store.Data.ExitRequests.Remove(pending);
                if (requestEvent is not null)
                    Store.Data.Events.Remove(requestEvent);
                _exitSubmitting = false;
                if (submitRef != null) submitRef.IsEnabled = true;
                err.Text = L.T("تعذّر حفظ الطلب، فلم يُرسل ولم يُفحص. أصلح سبب فشل الكتابة ثم حاول مجددًا.",
                    "The request could not be saved, so nothing was sent or examined. Fix the write failure and try again.");
                return;
            }
            var reasons = local.Factors.Select(f =>
                $"{ProctorText.ExitFactorText(L.Lang, f.Code)}: {(f.Delta >= 0 ? "+" : "")}{f.Delta}").ToList();
            var evaluation = local;
            string decidedBy = "local";

            // Optional AI: can approve only if local >= 20, can always reject;
            // any failure leaves the local decision standing (Core's rule).
            // Consent is re-checked at the moment of sending, not
            // from the page-build snapshot, and Core re-checks the
            // binding against the destination before transport.
            var settings = Store.Data.Settings;
            string? apiKey = Store.GetAiKey();
            string submitModel = settings.AiProvider is { } sp
                ? settings.AiModel ?? L.DefaultModel(sp) : "";
            bool aiLinkedNow = settings.AiProvider is { } sp2
                && settings.AiConsentAt is not null
                && !string.IsNullOrEmpty(apiKey)
                && AiConsentBinding.Matches(Store.State.AiConsentBinding,
                    sp2, submitModel, settings.AiBaseUrl);
            if (settings.AiProvider is not null && aiLinkedNow)
            {
                using var transport = new HttpAiTransport();
                var outcome = await new AiExitEvaluator(transport,
                    () => Store.State.AiConsentBinding,
                    Store.AiGate).EvaluateAsync(
                    settings.AiProvider.Value,
                    settings.AiModel ?? L.DefaultModel(settings.AiProvider.Value),
                    settings.AiBaseUrl, apiKey ?? "", answers, context, local);
                decidedBy = outcome.DecidedBy;
                evaluation = new ExitEvaluation(outcome.Score, outcome.Approved, local.Factors);
                if (outcome.UsedAi)
                {
                    reasons.Add(L.T(
                        $"قرار الذكاء الاصطناعي ({AiExitEvaluator.ProviderName(settings.AiProvider.Value)}): {(outcome.Approved ? "قبول" : "رفض")}، درجته {outcome.Score}.",
                        $"AI decision ({AiExitEvaluator.ProviderName(settings.AiProvider.Value)}): {(outcome.Approved ? "approved" : "rejected")}, its score {outcome.Score}."));
                    reasons.AddRange(outcome.Reasons);
                }
                if (outcome.NoteCode is not null)
                    reasons.Add(ProctorText.ExitFactorText(L.Lang, outcome.NoteCode));
            }

            _exitSubmitting = false;
            if (!ExitEvaluator.CanRecordDecision(s))
            {
                // The session ended while the AI answer was in flight; the
                // late decision is discarded (the pending request stands as
                // a rejection) and the discard is recorded.
                pending.Reasons = new List<string> { "pending_interrupted" };
                Store.Log(EventTypes.ManualEdit, s.Id,
                    "live_attempt=exit_decision_discarded");
                if (!Store.Save())
                    Ui.Info(this, L.T("تعذّر الحفظ", "Save failed"),
                        L.T("أُلغي القرار المتأخر لكن حفظ الإلغاء فشل؛ تحقق من مساحة القرص.",
                            "The late decision was discarded but saving that failed; check disk space."));
                Show(DashboardPage);
                return;
            }
            // Decision time is now, after any AI wait: cooldown and the
            // code's 3 minutes run from the decision/display. The
            // decision page (and any code) shows only after the
            // document save lands; on failure everything rolls back
            // to the pending request and no code is displayed.
            var request = pending;
            var snapshot = (
                request.At, request.Decision, request.Score,
                Reasons: new List<string>(request.Reasons),
                request.DecidedBy, request.CodeHash,
                request.CodeExpiresAt, request.CodeUsedAt,
                request.CodeAttempts, s.ExitRequestId,
                Store.State.CooldownSessionId,
                Store.State.CooldownRejections,
                Store.State.CooldownSetMonoMs,
                Store.State.CooldownSetWallMs,
                Store.State.CooldownMonoUntilTickMs,
                Store.State.CooldownBootMs, Store.State.CooldownBootId,
                Store.State.CodeRequestId, Store.State.CodeSetMonoMs,
                Store.State.CodeSetWallMs,
                Store.State.CodeMonoUntilTickMs, Store.State.CodeBootMs,
                Store.State.CodeBootId);
            string? code = ExitEvaluator.FinalizeDecision(
                s, request, evaluation, decidedBy, reasons, Time.NowMs());
            var decisionEvent = Store.Log(
                request.Decision == ExitDecision.Approved
                    ? EventTypes.ExitApproved : EventTypes.ExitRejected,
                s.Id, $"score={request.Score};by={decidedBy}");
            if (request.Decision == ExitDecision.Rejected)
            {
                int rejectionsNow = Store.Data.ExitRequests.Count(
                    x => Validation.NormalizedIdKey(x.SessionId)
                            == Validation.NormalizedIdKey(s.Id)
                        && x.Decision == ExitDecision.Rejected);
                Store.State.CooldownSessionId = s.Id;
                Store.State.CooldownRejections = rejectionsNow;
                Store.State.CooldownSetMonoMs = Environment.TickCount64;
                Store.State.CooldownSetWallMs = Time.NowMs();
                Store.State.CooldownMonoUntilTickMs =
                    Store.State.CooldownSetMonoMs
                    + ExitEvaluator.CooldownMinutes(rejectionsNow) * 60000L;
                Store.State.CooldownBootMs =
                    Store.State.CooldownSetWallMs
                    - Store.State.CooldownSetMonoMs;
                Store.State.CooldownBootId = Store.CurrentBootId;
            }
            if (request.Decision == ExitDecision.Approved)
            {
                Store.State.CodeRequestId = request.Id;
                Store.State.CodeSetMonoMs = Environment.TickCount64;
                Store.State.CodeSetWallMs = Time.NowMs();
                Store.State.CodeMonoUntilTickMs =
                    Store.State.CodeSetMonoMs
                    + ExitEvaluator.CodeValidMinutes * 60000L;
                Store.State.CodeBootMs =
                    Store.State.CodeSetWallMs - Store.State.CodeSetMonoMs;
                Store.State.CodeBootId = Store.CurrentBootId;
            }
            var decisionOutcome = Store.SaveDetailed();
            if (decisionOutcome is not (Store.SaveOutcome.Complete
                    or Store.SaveOutcome.DocumentOnly))
            {
                request.At = snapshot.At;
                request.Decision = snapshot.Decision;
                request.Score = snapshot.Score;
                request.Reasons = snapshot.Reasons;
                request.DecidedBy = snapshot.DecidedBy;
                request.CodeHash = snapshot.CodeHash;
                request.CodeExpiresAt = snapshot.CodeExpiresAt;
                request.CodeUsedAt = snapshot.CodeUsedAt;
                request.CodeAttempts = snapshot.CodeAttempts;
                s.ExitRequestId = snapshot.ExitRequestId;
                Store.State.CooldownSessionId = snapshot.CooldownSessionId;
                Store.State.CooldownRejections = snapshot.CooldownRejections;
                Store.State.CooldownSetMonoMs = snapshot.CooldownSetMonoMs;
                Store.State.CooldownSetWallMs = snapshot.CooldownSetWallMs;
                Store.State.CooldownMonoUntilTickMs =
                    snapshot.CooldownMonoUntilTickMs;
                Store.State.CooldownBootMs = snapshot.CooldownBootMs;
                Store.State.CooldownBootId = snapshot.CooldownBootId;
                Store.State.CodeRequestId = snapshot.CodeRequestId;
                Store.State.CodeSetMonoMs = snapshot.CodeSetMonoMs;
                Store.State.CodeSetWallMs = snapshot.CodeSetWallMs;
                Store.State.CodeMonoUntilTickMs =
                    snapshot.CodeMonoUntilTickMs;
                Store.State.CodeBootMs = snapshot.CodeBootMs;
                Store.State.CodeBootId = snapshot.CodeBootId;
                if (decisionEvent is not null)
                    Store.Data.Events.Remove(decisionEvent);
                Ui.Info(this, L.T("تعذّر حفظ القرار", "Decision not saved"),
                    L.T("فشل حفظ القرار، فلم يُعرض أي كود ولم تبدأ تهدئة. الطلب ما زال معلّقًا كرفض؛ أصلح سبب فشل الكتابة ثم قدّم طلبًا جديدًا.",
                        "Saving the decision failed, so no code was shown and no cooldown started. The request still stands pending as a rejection; fix the write failure and submit a new request."));
                Show(() => SessionPage(s));
                return;
            }
            if (decisionOutcome == Store.SaveOutcome.DocumentOnly)
                Ui.Info(this, L.T("حفظ جزئي", "Partial save"),
                    L.T("حُفظ القرار في المستند لكن حالة الجهاز (مهلة أحادية) تأخرت. الكود/التهدئة محسوبان من المستند نفسه؛ تحقق من مساحة القرص.",
                        "The decision saved in the document but device state (the monotonic deadline) lagged. The code/cooldown run from the document itself; check disk space."));
            Show(() => ExitDecisionPage(s, request, code));
        }, primary: true);
        submitRef = submit;
        return Ui.V(
            Ui.T(L.T("بوابة الخروج — فحص، لا زر خروج", "Exit gate — examination, not an exit button"), 26, true),
            Ui.T(L.T("أجب بالترتيب وبصدق. القرار مسبب ويُعرض عليك كاملًا، ويُحفظ في المحضر.",
                     "Answer in order, honestly. The decision is reasoned, shown to you in full, and kept in the record."), 14, false, Ui.Muted),
            Ui.T(L.T("1) التصنيف", "1) Category"), 15, true), catCombo,
            Ui.T(L.T("2) ماذا يحدث إن انتظر هذا حتى نهاية الجلسة؟ (20 حرفًا على الأقل)", "2) What happens if this waits until the session ends? (min 20 characters)"), 15, true), consequence,
            Ui.T(L.T("3) هل يمكن لغيرك تولّيه، أو إنجازه في أقل من دقيقتين دون مغادرة؟", "3) Can someone else handle it, or can it be done in under 2 minutes without leaving?"), 15, true),
            someone, Ui.T(L.T("من / كيف؟", "Who / how?"), 14, true), someoneHow,
            Ui.T(L.T("4) متى علمت به؟", "4) When did you learn about it?"), 15, true), knew,
            Ui.H(Ui.T(L.T("أو قبل كم دقيقة أثناء الجلسة:", "Or minutes ago during the session:"), 14, true), learnedAgo),
            Ui.T(L.T("5) السبب كاملًا بكلماتك (40 حرفًا على الأقل)", "5) The full reason in your words (min 40 characters)"), 15, true), reason,
            aiNote, err,
            Ui.H(submit, Ui.Btn(L.T("عودة إلى الجلسة", "Back to the session"), () => Show(() => SessionPage(s))),
                 Ui.Btn("⚠ " + L.Emergency, EmergencyAction, danger: true)));
    }

    private UIElement ExitDecisionPage(Session s, ExitRequest r, string? code)
    {
        bool approved = r.Decision == ExitDecision.Approved;
        int rejections = Store.Data.ExitRequests.Count(
            x => Validation.NormalizedIdKey(x.SessionId)
                == Validation.NormalizedIdKey(s.Id)
                && x.Decision == ExitDecision.Rejected);
        var root = Ui.V(
            Ui.T(approved ? L.T("قُبل طلب الخروج", "Exit approved") : L.T("رُفض طلب الخروج", "Exit rejected"),
                 26, true, approved ? Ui.Gold : Ui.Text),
            Ui.Card(Ui.V(new[]
                {
                    Ui.T(approved
                        ? ProctorText.ExitApproved(L.Lang, r.Score)
                        : ProctorText.ExitRejected(L.Lang, r.Score,
                            ExitEvaluator.CooldownMinutes(rejections)), 15),
                    Ui.T(L.T("أسباب القرار:", "Reasons for the decision:"), 16, true),
                }
                .Concat(r.Reasons.Select(x => (UIElement)Ui.T("• " + x))).ToArray())));
        if (approved && code != null)
        {
            var codeInput = Ui.Input(maxLength: 64);
            var err = Ui.T("", 14, false, Ui.Danger);
            root.Children.Add(Ui.Card(Ui.V(
                Ui.T(L.T($"كلمة سر الخروج (تُعرض مرة واحدة، صالحة 3 دقائق، استعمال واحد): {code}",
                         $"Exit code (shown once, valid 3 minutes, single use): {code}"), 18, true, Ui.Gold),
                Ui.T(L.T("إدخالها ينهي الجلسة كمنقطعة، لا كمكتملة.", "Entering it ends the session as broken, never completed.")),
                codeInput, err,
                Ui.Btn(L.T("إنهاء الجلسة بكلمة السر", "End the session with the code"), () =>
                {
                    if (GateBlocked()) return;
                    // Monotonic deadline decides when known: a
                    // wall clock moved either way neither revives
                    // an expired code nor kills a live one early.
                    bool differentBoot =
                        Validation.NormalizedIdKey(
                                Store.State.CodeRequestId)
                            == Validation.NormalizedIdKey(r.Id)
                        && !string.IsNullOrEmpty(
                            Store.State.CodeBootId)
                        && Store.State.CodeBootId
                            != Store.CurrentBootId;
                    bool expiredSeen =
                        Store.State.ExpiredExitCodeIds.Any(id =>
                            Validation.NormalizedIdKey(id)
                                == Validation.NormalizedIdKey(r.Id))
                        || ExitEvaluator.CodeExpired(
                            r.CodeExpiresAt, Time.NowMs(),
                            Validation.NormalizedIdKey(
                                        Store.State.CodeRequestId)
                                    == Validation.NormalizedIdKey(r.Id)
                                ? Store.State.CodeMonoUntilTickMs : 0,
                            Environment.TickCount64,
                            expiredSeen: false,
                            differentBoot: differentBoot);
                    int attemptsBefore = r.CodeAttempts;
                    long? usedBefore = r.CodeUsedAt;
                    bool expiredRecordedBefore =
                        Store.State.ExpiredExitCodeIds.Any(id =>
                            Validation.NormalizedIdKey(id)
                                == Validation.NormalizedIdKey(r.Id));
                    var check = ExitEvaluator.VerifyAndConsumeCode(
                        r, codeInput.Text, Time.NowMs(), expiredSeen);
                    if (check == ExitEvaluator.CodeCheck.Expired
                        && !expiredRecordedBefore)
                        Store.State.ExpiredExitCodeIds.Add(
                            Validation.NormalizedIdKey(r.Id));
                    // not_approved spends no attempt and
                    // writes no attempt marker.
                    var attemptEvent = check
                            == ExitEvaluator.CodeCheck.NotApproved
                        ? null
                        : Store.Log(EventTypes.ExitRequested,
                            s.Id,
                            $"kind=code_attempt;req={r.Id};result={ExitEvaluator.CodeCheckCode(check)};attempt={r.CodeAttempts}");
                    var attemptOutcome = Store.SaveDetailed();
                    if (attemptOutcome is not (Store.SaveOutcome.Complete
                            or Store.SaveOutcome.DocumentOnly))
                    {
                        // A successful attempt whose save failed does
                        // not consume the code, and a failed attempt
                        // does not spend one: everything rolls back.
                        r.CodeAttempts = attemptsBefore;
                        r.CodeUsedAt = usedBefore;
                        if (!expiredRecordedBefore)
                            Store.State.ExpiredExitCodeIds.RemoveAll(id =>
                                Validation.NormalizedIdKey(id)
                                    == Validation.NormalizedIdKey(r.Id));
                        if (attemptEvent is not null)
                            Store.Data.Events.Remove(attemptEvent);
                        err.Text = L.T("تعذّر حفظ المحاولة، فلم تُستهلك ولم تُنهَ الجلسة. أصلح سبب فشل الكتابة ثم حاول مجددًا.",
                            "The attempt could not be saved, so it was not consumed and the session was not ended. Fix the write failure and try again.");
                        return;
                    }
                    if (check != ExitEvaluator.CodeCheck.Ok)
                    {
                        err.Text = check switch
                        {
                            ExitEvaluator.CodeCheck.Expired => L.T("انتهت صلاحية كلمة السر. قدّم طلبًا جديدًا.", "The code expired. Submit a new request."),
                            ExitEvaluator.CodeCheck.AlreadyUsed => L.T("استُعملت كلمة السر من قبل.", "The code was already used."),
                            ExitEvaluator.CodeCheck.Locked => L.T("قُفل إدخال كلمة السر بعد 5 محاولات مسجلة. قدّم طلب خروج جديدًا.", "Code entry is locked after 5 recorded attempts. Submit a new exit request."),
                            ExitEvaluator.CodeCheck.NoExpiry => L.T("انتهت صلاحية كلمة السر. قدّم طلبًا جديدًا.", "The code expired. Submit a new request."),
                            ExitEvaluator.CodeCheck.Invalid => L.T("كلمة السر تالفة، فهي مرفوضة. قدّم طلبًا جديدًا.", "This code is malformed, so it is rejected. Submit a new request."),
                            _ => L.T($"كلمة السر غير صحيحة. محاولات مسجلة: {r.CodeAttempts} من 5.", $"Incorrect code. Recorded attempts: {r.CodeAttempts} of 5."),
                        };
                        return;
                    }
                    // The session ends now; the outcome stays editable on
                    // the closing record afterwards.
                    EndSession(s, SessionState.Broken);
                    Show(() => OutcomePage(s, SessionState.Broken));
                }, primary: true))));
        }
        else
        {
            root.Children.Add(Ui.T(L.T("عد إلى عملك. فترة التهدئة قبل طلب جديد موضحة في بوابة الخروج.",
                                       "Return to work. The cooldown before a new request is shown at the exit gate."), 15));
            root.Children.Add(Ui.Btn(L.T("عودة إلى الجلسة", "Back to the session"), () => Show(() => SessionPage(s)), primary: true));
        }
        return root;
    }

    // ---------------- outcome + record ----------------
    internal UIElement OutcomePage(Session s, SessionState finalState)
    {
        var doneCount = Ui.Input(s.Outcome.DoneCount > 0 ? s.Outcome.DoneCount.ToString(System.Globalization.CultureInfo.InvariantCulture) : "", width: 140, maxLength: 10);
        var doneUnit = Ui.Input(s.Outcome.DoneUnit, width: 200, maxLength: DocumentBounds.MaxNameLength);
        var stuck = Ui.Input(s.Outcome.StuckPoint, multiline: true, maxLength: DocumentBounds.MaxOutcomeTextLength);
        var note = Ui.Input(s.Outcome.Note, multiline: true, maxLength: DocumentBounds.MaxOutcomeTextLength);
        var err = Ui.T("", 14, false, Ui.Danger);
        return Ui.V(
            Ui.T(L.T("محضر الختام — ماذا أُنجز فعلًا؟", "Closing record — what was actually done?"), 24, true),
            Ui.T(L.T("الهدف كان: ", "The goal was: ") + s.GoalText, 15, false, Ui.Muted),
            Ui.H(Ui.T(L.T("أُنجز (عدد):", "Done (count):"), 15, true), doneCount, doneUnit),
            Ui.T(L.T("أين علقت؟ (نقطة التعثر)", "Where did you get stuck?"), 15, true), stuck,
            Ui.T(L.T("ملاحظة", "Note"), 15, true), note, err,
            Ui.Btn(L.T("حفظ المحضر وإغلاق الجلسة", "Save the record and close the session"), () =>
            {
                if (GateBlocked()) return;
                string countText = doneCount.Text.Trim();
                if (countText.Length > 0
                    && (!int.TryParse(countText,
                            System.Globalization.NumberStyles.Integer,
                            System.Globalization.CultureInfo.InvariantCulture,
                            out int parsed)
                        || parsed is < 0 or > DocumentBounds.MaxDoneCount))
                {
                    err.Text = L.T($"عدد الإنجاز رقم صحيح بين 0 و{DocumentBounds.MaxDoneCount}، والوحدة في الخانة التالية.", $"The done count is a whole number between 0 and {DocumentBounds.MaxDoneCount}; the unit goes in the next field.");
                    return;
                }
                s.Outcome = new SessionOutcome
                {
                    DoneCount = countText.Length > 0
                        ? int.Parse(countText,
                            System.Globalization.CultureInfo.InvariantCulture)
                        : 0,
                    DoneUnit = DjnProctor.Core.Validation.TrimUnified(
                        DjnProctor.Core.Validation.StripBidi(doneUnit.Text)),
                    StuckPoint = DjnProctor.Core.Validation
                        .CleanMultiline(stuck.Text),
                    Note = DjnProctor.Core.Validation
                        .CleanMultiline(note.Text),
                };
                if (s.IsTerminal) Store.Save(); // already ended (exit code)
                else EndSession(s, finalState);
                Show(() => RecordPage(s));
            }, primary: true));
    }

    internal UIElement RecordPage(Session s)
    {
        var area = AreaOf(s); var tpl = TemplateOf(s);
        // Deductions are recomputed by Core from the record itself, so the
        // lines always match the stored scores' rule.
        var focus = Scoring.FocusScore(s, Store.Data.Events);
        // Same calculation that closed the session, window
        // included, so the record never disagrees with the score.
        var integrity = Scoring.IntegrityScore(Scoring.FactsFromEvents(
            Store.Data.Events, s,
            ExitEvaluator.CountRetriesInCooldown(Store.Data.ExitRequests, s.Id)));
        var root = Ui.V(
            Ui.T(L.T("محضر الجلسة", "Session record"), 26, true),
            Ui.Card(Ui.V(
                Ui.T($"{area?.Name} · {L.TemplateName(tpl)} · {L.StateName(s.State)}", 17, true),
                Ui.T(L.T($"المخطط: {Time.Fmt(s.PlannedStart)} · {s.PlannedMinutes} دقيقة", $"Planned: {Time.Fmt(s.PlannedStart)} · {s.PlannedMinutes} min")),
                Ui.T(L.T($"بدأت: {(s.StartedAt.HasValue ? Time.Fmt(s.StartedAt.Value) : "—")} · انتهت: {(s.EndedAt.HasValue ? Time.Fmt(s.EndedAt.Value) : "—")} · تأخر بداية {s.LateStartMinutes} دقيقة",
                         $"Started: {(s.StartedAt.HasValue ? Time.Fmt(s.StartedAt.Value) : "—")} · Ended: {(s.EndedAt.HasValue ? Time.Fmt(s.EndedAt.Value) : "—")} · Late start {s.LateStartMinutes} min")),
                Ui.T(L.T($"محاولات تشتيت {Scoring.DistractionAttemptsFromEvents(Store.Data.Events, s.Id)} · إيقافات {s.PauseCount} ({s.PauseMinutesTotal} د) · راحات {s.BreakMinutesTotal} د",
                         $"Attempts {Scoring.DistractionAttemptsFromEvents(Store.Data.Events, s.Id)} · Pauses {s.PauseCount} ({s.PauseMinutesTotal} min) · Breaks {s.BreakMinutesTotal} min")),
                Ui.T(L.T("الهدف: ", "Goal: ") + s.GoalText),
                Ui.T(L.T($"أُنجز: {s.Outcome.DoneCount} {s.Outcome.DoneUnit}", $"Done: {s.Outcome.DoneCount} {s.Outcome.DoneUnit}")),
                Ui.T(L.T("نقطة التعثر: ", "Stuck point: ") + (s.Outcome.StuckPoint.Length > 0 ? s.Outcome.StuckPoint : "—")),
                Ui.T(L.T("ملاحظة: ", "Note: ") + (s.Outcome.Note.Length > 0 ? s.Outcome.Note : "—")))),
            Ui.Card(Ui.V(
                Ui.T(L.T($"درجة التركيز: {s.FocusScore?.ToString() ?? "—"} / 100", $"Focus score: {s.FocusScore?.ToString() ?? "—"} / 100"), 18, true, Ui.Gold),
                Ui.V(focus.Deductions.Count > 0
                    ? focus.Deductions.Select(d => (UIElement)Ui.T("• " + ProctorText.DeductionText(L.Lang, d))).ToArray()
                    : new UIElement[] { Ui.T(L.T("لا خصومات.", "No deductions.")) }),
                Ui.T(L.T($"درجة النزاهة: {s.IntegrityScore?.ToString() ?? "—"} / 100", $"Integrity score: {s.IntegrityScore?.ToString() ?? "—"} / 100"), 18, true, Ui.Gold),
                Ui.V(integrity.Deductions.Count > 0
                    ? integrity.Deductions.Select(d => (UIElement)Ui.T("• " + ProctorText.DeductionText(L.Lang, d))).ToArray()
                    : new UIElement[] { Ui.T(L.T("لا خصومات.", "No deductions.")) }))),
            Ui.Card(Ui.T(ProctorText.ClosingLine(L.Lang, s), 16, true)));
        // Editing a closed record is allowed but visible and deducted (spec).
        if (s.State is SessionState.Completed or SessionState.Broken)
        {
            var noteEdit = Ui.Input(s.Outcome.Note, multiline: true, maxLength: DocumentBounds.MaxOutcomeTextLength);
            root.Children.Add(Ui.Card(Ui.V(
                Ui.T(L.T("تعديل ملاحظة محضر مغلق (يُسجَّل ويُخصم 10 من النزاهة ويبقى ظاهرًا)", "Edit a closed record's note (recorded, −10 integrity, stays visible)"), 15, true),
                noteEdit,
                Ui.Btn(L.T("حفظ التعديل", "Save edit"), () =>
                {
                    if (GateBlocked()) return;
                    s.Outcome.Note = DjnProctor.Core.Validation
                        .CleanMultiline(noteEdit.Text);
                    Store.Log(EventTypes.ManualEdit, s.Id, "kind=outcome");
                    Scoring.CloseScores(s, Store.Data.Events,
                        ExitEvaluator.CountRetriesInCooldown(Store.Data.ExitRequests, s.Id));
                    Store.Save(); Refresh();
                }))));
        }
        var events = Store.Data.Events.Where(e =>
            Validation.NormalizedIdKey(e.SessionId)
                == Validation.NormalizedIdKey(s.Id)).ToList();
        if (events.Count > 0)
            root.Children.Add(Ui.Card(Ui.V(new[] { Ui.T(L.T("سجل الأحداث", "Event log"), 16, true) }
                .Concat(events.Select(e => (UIElement)Ui.T($"{Time.Fmt(e.At)} · {e.Type}" + (e.Detail.Length > 0 ? $" · {e.Detail}" : ""), 13, false, Ui.Muted))).ToArray())));
        root.Children.Add(Ui.Btn(L.T("عودة لليوم", "Back to today"), () => Show(DashboardPage), primary: true));
        return root;
    }
}
