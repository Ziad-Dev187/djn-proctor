using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using DjnProctor.Core;
using Validation = DjnProctor.Core.Validation;
using SaveFileDialog = Microsoft.Win32.SaveFileDialog;
using OpenFileDialog = Microsoft.Win32.OpenFileDialog;

namespace DjnProctor.App;

public sealed partial class MainWindow
{
    // ---------------- reports ----------------
    internal UIElement ReportsPage()
    {
        long dayStart = Time.Ms(DateTime.Today), dayEnd = Time.Ms(DateTime.Today.AddDays(1));
        long weekStart = Time.Ms(Reports.WeekStartMonday(DateTime.Today));
        long weekEnd = Time.Ms(Reports.WeekStartMonday(DateTime.Today).AddDays(7));
        var today = Reports.Nightly(Store.Data.Sessions, DateTime.Today, TimeZoneInfo.Local, Store.Data.Events);
        var week = Reports.Weekly(Store.Data.Sessions, DateTime.Today, TimeZoneInfo.Local, Store.Data.Events);
        var patterns = Patterns.Analyze(Store.Data.Sessions, Store.Data.Events,
            Store.Data.ExitRequests, Time.NowMs(), TimeZoneInfo.Local);
        string PatternLine(Pattern p)
        {
            // Exit-category subjects arrive as enum names; localise them here.
            if (p.Code == "exit_category" && Enum.TryParse<ExitCategory>(p.Subject, out var cat))
                p = p with { Subject = L.CategoryName(cat) };
            return "• " + ProctorText.PatternText(L.Lang, p) + " " +
                   ProctorText.PatternSuggestion(L.Lang, p.SuggestionCode);
        }
        var root = Ui.V(
            Ui.T(L.Reports, 26, true),
            Ui.Card(Ui.V(
                Ui.T(Reports.NightlyDue(DateTimeOffset.Now)
                    ? L.T("تقرير الليلة", "Nightly report")
                    : L.T("تقرير اليوم (يُفتح تلقائيًا بعد 21:00، أو الآن عند الطلب)", "Today's report (opens automatically after 21:00, or now on demand)"), 17, true),
                Ui.T(ProctorText.NightlyReportLine(L.Lang, today)),
                Ui.T(ReportLine(today), 14, false, Ui.Muted))),
            Ui.Card(Ui.V(Ui.T(L.T("لوحة الأسبوع (الاثنين–الأحد)", "Weekly board (Monday–Sunday)"), 17, true), Ui.T(ReportLine(week)))),
            Ui.Card(Ui.V(new[] { Ui.T(L.T("الأنماط (محسوبة محليًا، بالأرقام)", "Patterns (computed locally, with numbers)"), 17, true) }
                .Concat(patterns.Count > 0
                    ? patterns.Select(p => (UIElement)Ui.T(PatternLine(p)))
                    : new[] { (UIElement)Ui.T(L.T("لا أنماط بعد: تحتاج التقارير جلسات مسجلة أولًا.", "No patterns yet: reports need recorded sessions first.")) })
                .ToArray())));
        var settings = Store.Data.Settings;
        string adviceModel = settings.AiProvider is { } ap0
            ? settings.AiModel ?? L.DefaultModel(ap0) : "";
        string adviceDestination = settings.AiProvider is { } ap1
            ? AiExitEvaluator.EndpointDisplay(ap1, settings.AiBaseUrl, adviceModel)
            : "";
        bool adviceBound = settings.AiProvider is { } ap2
            && AiConsentBinding.Matches(Store.State.AiConsentBinding,
                ap2, adviceModel, settings.AiBaseUrl);
        if (settings.AiProvider is not null && Store.HasUsableAiKey
            && settings.AiConsentAt is not null && adviceBound)
        {
            var advice = Ui.T("", 14, false, Ui.Muted);
            bool adviceBusy = false;
            Button? adviceBtn = null;
            root.Children.Add(Ui.Card(Ui.V(
                Ui.T(L.T("اقتراحات الذكاء الاصطناعي (استشارية، لا تُطبَّق بصمت)", "AI suggestions (advisory, never applied silently)"), 16, true),
                Ui.T(L.T($"الوجهة: {adviceDestination} — تُرسل فقط مجاميع الأسبوع التقويمي (الاثنين–الأحد): planned, completed, broken, missed, focusMinutes, distractionAttempts, averageFocusScore, averageIntegrityScore، ورمز كل نمط وعدده (code/count) محسوبًا على آخر 30 يومًا، بلا اسم تطبيق أو موقع.",
                         $"Destination: {adviceDestination} — only calendar-week (Monday-Sunday) aggregates are sent: planned, completed, broken, missed, focusMinutes, distractionAttempts, averageFocusScore, averageIntegrityScore, and each pattern's code and count computed over the last 30 days; no app or site name."), 13, false, Ui.Muted),
                advice,
                adviceBtn = Ui.Btn(L.T($"اطلب تحليل أنماط من {adviceDestination} (مجاميع فقط)", $"Request pattern analysis from {adviceDestination} (aggregates only)"), async () =>
                {
                    if (GateBlocked() || adviceBusy) return;
                    // Consent and destination are re-read at the
                    // moment of sending; Core re-checks the binding
                    // against the destination before transport.
                    var nowSettings = Store.Data.Settings;
                    string nowModel = nowSettings.AiProvider is { } np
                        ? nowSettings.AiModel ?? L.DefaultModel(np) : "";
                    if (nowSettings.AiProvider is not { } providerNow
                        || nowSettings.AiConsentAt is null
                        || !AiConsentBinding.Matches(
                            Store.State.AiConsentBinding, providerNow,
                            nowModel, nowSettings.AiBaseUrl))
                    {
                        advice.Text = L.T("موافقة الإرسال غير مربوطة بالوجهة الحالية، فلم يُرسل شيء. أعد الربط من الإعدادات.",
                            "Sending consent is not bound to the current destination, so nothing was sent. Re-link in Settings.");
                        return;
                    }
                    adviceBusy = true;
                    if (adviceBtn is not null) adviceBtn.IsEnabled = false;
                    try
                    {
                        string destinationNow = AiExitEvaluator.EndpointDisplay(
                            providerNow, nowSettings.AiBaseUrl, nowModel);
                        advice.Text = L.T($"جارٍ الإرسال إلى {destinationNow}…", $"Sending to {destinationNow}…");
                        // Aggregates only: counts, never an app or site name.
                        var agg = AiAggregates.Build(week, patterns);
                        using var transport = new HttpAiTransport();
                        var text = await new AiPatternAdvisor(transport,
                            () => Store.State.AiConsentBinding,
                            Store.AiGate).AdviseAsync(
                            providerNow, nowModel,
                            nowSettings.AiBaseUrl, Store.GetAiKey() ?? "", agg);
                        advice.Text = text ?? L.T("تعذّر الوصول للذكاء الاصطناعي. الأنماط المحلية أعلاه قائمة.", "AI unreachable. The local patterns above stand.");
                    }
                    finally
                    {
                        adviceBusy = false;
                        if (adviceBtn is not null) adviceBtn.IsEnabled = true;
                    }
                }))));
        }
        root.Children.Add(Ui.H(
            Ui.Btn(L.T("تصدير CSV (أسبوع)", "Export CSV (week)"), () => ExportFile("csv", weekStart, weekEnd)),
            Ui.Btn(L.T("تصدير PDF (أسبوع)", "Export PDF (week)"), () => ExportFile("pdf", weekStart, weekEnd)),
            Ui.Btn(L.T("تصدير CSV (اليوم)", "Export CSV (today)"), () => ExportFile("csv", dayStart, dayEnd)),
            Ui.Btn(L.T("تصدير PDF (اليوم)", "Export PDF (today)"), () => ExportFile("pdf", dayStart, dayEnd))));
        return root;
    }

    private async void ExportFile(string kind, long from, long to)
    {
        if (GateBlocked()) return;
        var dlg = new SaveFileDialog
        {
            Filter = kind == "csv" ? "CSV (*.csv)|*.csv" : "PDF (*.pdf)|*.pdf",
            FileName = CsvExport.ExportFileName(kind, DateTimeOffset.Now)
        };
        if (dlg.ShowDialog() != true) return;
        string path = dlg.FileName;
        // Re-check after the dialog: a gate or live session
        // that started while it was open is honoured, and the
        // export reads a deep copy, never live objects the
        // tick is mutating under the background writer.
        if (GateBlocked()) return;
        // Capture by reference; clone and write happen in
        // the background, never a deep copy on the UI thread.
        // The export write allows the legitimate junction
        // ancestor the user picked (Documents/OneDrive).
        var capture = DocumentClone.CaptureForBackground(
            Store.Data);
        var templateNames = Store.TemplatesAll()
            .GroupBy(t => Validation.NormalizedIdKey(t.Id))
            .ToDictionary(g => g.Key,
                g => L.TemplateName(g.First()));
        string title = L.T("محضر المراقب", "Proctor record")
            + " " + Time.Fmt(from) + " — " + Time.Fmt(to);
        try
        {
            await System.Threading.Tasks.Task.Run(() =>
            {
                var snapshot = DocumentClone.CloneChunked(
                    capture, () => true)
                    ?? throw new InvalidOperationException(
                        "clone superseded");
                var sessions = snapshot.Sessions
                    .Where(x => x.PlannedStart >= from
                        && x.PlannedStart < to).ToList();
                var areaNames = snapshot.Areas
                    .GroupBy(a =>
                        Validation.NormalizedIdKey(a.Id))
                    .ToDictionary(g => g.Key,
                        g => g.First().Name);
                if (kind == "csv")
                {
                    string csv = CsvExport.SessionsCsv(sessions,
                        id => L.AreaName(
                            areaNames.GetValueOrDefault(
                                Validation.NormalizedIdKey(id),
                                "")),
                        TimeZoneInfo.Local,
                        sess => templateNames.GetValueOrDefault(
                            Validation.NormalizedIdKey(
                                sess.TemplateId),
                            L.TemplateName(null)),
                        snapshot.Events);
                    AtomicFile.WriteExportBytes(path,
                        new UTF8Encoding(true).GetBytes(csv));
                }
                else Pdf.ExportPdf(snapshot.Sessions, areaNames,
                    path, from, to, title, snapshot.Events);
            });
            Store.Log(EventTypes.DataExported, null, "format=" + kind);
            if (!Store.Save())
                Ui.Info(this, L.T("تم التصدير، وفشل حفظ السجل", "Exported, but saving the log failed"),
                    path + "\n" + L.T("الملف مكتوب، لكن حدث التصدير لم يُحفظ؛ تحقق من مساحة القرص.",
                        "The file is written, but the export event could not be saved; check disk space."));
            else Ui.Info(this, L.T("تم التصدير", "Exported"), path);
        }
        catch (Exception ex)
        { Ui.Info(this, L.T("فشل التصدير", "Export failed"),
            ex is BackupException
                ? ex.Message == "backup_passphrase_invalid"
                    ? L.T("كلمة المرور تحمل أحرفًا غير صالحة؛ اختر كلمة مرور أخرى.",
                        "The passphrase contains invalid characters; choose another passphrase.")
                    : DjnProctor.Core.Validation.StripBidi(ex.Message)
                : L.T($"تعذّر التصدير ({ex.GetType().Name}).",
                    $"Export failed ({ex.GetType().Name}).")); }
    }

    // ---------------- settings ----------------
    internal UIElement SettingsPage()
    {
        // Opening settings re-checks the stored key, so a corrupt or
        // foreign-account key is reported here, not at the exit gate.
        if (Store.HasAiKey) Store.GetAiKey();
        var st = Store.Data.Settings;
        var lang = Ui.Combo(new[] { L.T("حسب النظام", "System default"), "العربية", "English" },
            st.Language == "ar" ? 1 : st.Language == "en" ? 2 : 0);
        var sound = Ui.Check(L.T("صوت التنبيهات", "Alert sounds"), st.AlertsSound);
        var escalate = Ui.Check(L.T("تصعيد التنبيهات (تكرار الصوت عند التأخر)", "Escalate alerts (repeat sound when late)"), st.AlertsEscalate);
        var stronger = Ui.Check(L.T("قفل أقوى: إغلاق مثيل العملية المحظورة الأمامي عند ظهوره مع عدد محدود من عملياته الفرعية (بموافقتي؛ لا كل عمليات الاسم نفسه، ولا تُرصد العمليات الخلفية حتى تصبح أمامية). تحذير: الإغلاق فوري، وأي عمل غير محفوظ يضيع. عمليات نظام ويندوز وأدوات إمكانية الوصول (قارئ الشاشة، المكبّر، لوحة المفاتيح على الشاشة…) لا تُغلق أبدًا، وإعادة تسمية الملف التنفيذي تتجاوز الحظر بالاسم.",
            "Stronger lock: close the foreground instance of a blocked process when it appears, with a bounded set of its child processes (with my consent; not every process with that name, and background processes are not detected until they come forward). Warning: closing is immediate and unsaved work is lost. Windows system processes and accessibility tools (screen reader, magnifier, on-screen keyboard…) are never closed, and renaming the executable bypasses name blocking."), st.StrongerLock);
        var dnd = Ui.Check(L.T("منع تنبيهات ويندوز فوق شاشة القفل أثناء الجلسة (هذا كل ما يفعله؛ لا يكتم تنبيهات سطح المكتب، وتُستعاد القيمة الأصلية دائمًا)",
            "Block Windows toasts above the lock screen during sessions (that is all it does; desktop toasts are not suppressed, and the original value is always restored)"), st.DndDuringSession);
        var hosts = Ui.Check(L.T("حظر المواقع عبر hosts (يحتاج صلاحية إدارة؛ قسم موسوم برمز فريد يُزال عند نهاية الجلسة وعند استرداد عطل؛ يؤثر على الجهاز كله أثناء الجلسة؛ يُحجب النطاق وwww فقط لا النطاقات الفرعية الأخرى، وDNS المشفر DoH قد يتجاوزه)",
                                 "Block sites via hosts (needs admin; token-marked section removed at session end and on crash recovery; affects the whole device during the session; only the domain and www are blocked, not other subdomains, and encrypted DNS (DoH) can bypass it)"), Store.State.HostsBlocking);

        AiProviderKind[] providers = { AiProviderKind.OpenAiCompatible, AiProviderKind.Anthropic, AiProviderKind.Gemini };
        var provider = Ui.Combo(new[] { "OpenAI / متوافق (ChatGPT)", "Anthropic (Claude)", "Google Gemini" },
            Math.Max(0, Array.IndexOf(providers, st.AiProvider ?? AiProviderKind.OpenAiCompatible)));
        var model = Ui.Input(st.AiModel ?? "", maxLength: DocumentBounds.MaxAiModelLength);
        var endpoint = Ui.Input(st.AiBaseUrl ?? "https://api.openai.com/v1", maxLength: DocumentBounds.MaxAiBaseUrlLength);
        var apiKey = Ui.Password();
        string statusModel = st.AiProvider is { } sp0
            ? st.AiModel ?? L.DefaultModel(sp0) : "";
        string statusDestination = st.AiProvider is { } sp1
            ? AiExitEvaluator.EndpointDisplay(sp1, st.AiBaseUrl, statusModel) : "";
        bool statusBound = st.AiProvider is { } sp2
            && AiConsentBinding.Matches(Store.State.AiConsentBinding,
                sp2, statusModel, st.AiBaseUrl);
        var aiStatus = Ui.T(
            st.AiProvider is not null && Store.AiKeyCorrupt
            ? L.T("المفتاح موجود لكن لا يمكن فكّه (تالف أو محمي بحساب ويندوز آخر): لن يُرسل شيء. أعد الربط أو ألغِه.",
                  "The key exists but cannot be unwrapped (corrupt or protected by another Windows account): nothing will be sent. Re-link or unlink.")
            : st.AiProvider is not null && Store.HasAiKey && !statusBound
            ? L.T($"مرتبط سابقًا بـ {statusDestination} لكن الموافقة غير مربوطة بهذه الوجهة: لن يُرسل شيء حتى تعيد الربط والموافقة.",
                  $"Previously linked to {statusDestination}, but consent is not bound to this destination: nothing will be sent until you re-link and consent again.")
            : st.AiProvider is not null && Store.HasAiKey
                && !Store.HasUsableAiKey
            ? L.T("المفتاح المحفوظ مربوط بوجهة أخرى غير الحالية، فلن يُرسل إليها. أعد الربط بالمفتاح لهذه الوجهة أو ألغِ الربط.",
                  "The stored key is bound to a different destination than the current one, so it will not be sent there. Re-link with the key for this destination or unlink.")
            : st.AiProvider is not null && Store.HasUsableAiKey
            ? L.T($"مرتبط: {statusDestination} · المفتاح في DPAPI فقط، لا يظهر في أي تصدير.", $"Linked: {statusDestination} · key in DPAPI only, never in any export.")
            : L.T("غير مرتبط. الذكاء الاصطناعي اختياري ومطفأ افتراضيًا؛ المحرك المحلي يكفي وحده.",
                  "Not linked. AI is optional and off by default; the local engine stands alone."), 14, false, Ui.Muted);

        var updateStatus = Ui.T("", 14, false, Ui.Muted);
        var hostsCleanupStatus = Ui.T("", 14, false, Ui.Muted);
        var hostsCleanupBtn = Ui.Btn(
            L.T("تنظيف قسم hosts بتوكن قديم", "Clean old-token hosts section"),
            () =>
            {
                if (GateBlocked()) return;
                if (LiveSession is not null)
                {
                    hostsCleanupStatus.Text = L.T(
                        "لا تنظيف لقسم hosts أثناء جلسة حية؛ أنهِ الجلسة أولًا.",
                        "No hosts-section cleanup during a live session; end the session first.");
                    return;
                }
                Ui.Confirm(this,
                    L.T("تنظيف قسم التوكن القديم؟", "Clean the old-token section?"),
                    L.T("سيُزال فقط قسم DjnProctor بتوكن قديم أو بلا توكن إن كان محتواه بالضبط شكل أقسامنا (أسطر loopback). تحذير: قسم بهذا الشكل قد يكون قسم حساب ويندوز آخر في جلسة حية الآن، وإزالته ترفع الحظر عن ذلك الحساب فورًا. المحتوى المعدّل يُرفض ويبقى لمراجعتك اليدوية. هذا إجراء صريح منك، لا كنس تلقائي.",
                        "Only a DjnProctor section with an old token or no token whose content is exactly our shape (loopback lines) will be removed. Warning: a shape-exact section may be another Windows account's live session block right now, and removing it unblocks that account immediately. Edited content is refused and stays for your manual review. This is your explicit action, never an automatic sweep.")
                    + (Store.OtherAccountSeen
                        ? L.T(" حساب ويندوز آخر شغّل المراقب على هذا الجهاز من قبل، فاحتمال أن القسم له قائم فعلًا.",
                            " Another Windows account has run the proctor on this machine, so the section may really be theirs.")
                        : ""),
                    async () =>
                    {
                        // Re-check at execution: a session (this
                        // account's live block, or a live session
                        // started while the confirm was open)
                        // is never cleaned under.
                        if (GateBlocked() || LiveSession is not null)
                        {
                            hostsCleanupStatus.Text = L.T(
                                "لا تنظيف لقسم hosts أثناء جلسة حية؛ أنهِ الجلسة أولًا.",
                                "No hosts-section cleanup during a live session; end the session first.");
                            return;
                        }
                        string token = Store.State.HostsToken;
                        Native.HostsResult result =
                            Native.HostsResult.IoFailure;
                        await EnqueueHosts(() =>
                        {
                            result = Native.RemoveForeignHostsSections(token);
                            return System.Threading.Tasks.Task.CompletedTask;
                        });
                        if (LiveSession is not null)
                        {
                            hostsCleanupStatus.Text = L.T(
                                "بدأت جلسة حية أثناء التنظيف؛ تحقق من حالة حظر المواقع في الجلسة.",
                                "A live session started during cleanup; check the session's site-blocking state.");
                            return;
                        }
                        hostsCleanupStatus.Text = result switch
                        {
                            Native.HostsResult.Ok => L.T(
                                "نُظّف قسم التوكن القديم ذو الشكل المطابق، أو لم يوجد قسم كهذا.",
                                "The shape-exact old-token section was cleaned, or none stood."),
                            Native.HostsResult.ContentMismatch => L.T(
                                "بقي قسم محتواه معدّل لا يطابق شكلنا؛ لم يُحذف. راجعه يدويًا في ملف hosts.",
                                "A section with edited content that does not match our shape remains; it was not deleted. Review it manually in the hosts file."),
                            Native.HostsResult.EncodingUnsupported => L.T(
                                "ملف hosts بترميز UTF-16؛ لم يُلمس.",
                                "The hosts file is UTF-16 encoded; it was not touched."),
                            Native.HostsResult.ReadOnlyFile => L.T(
                                "ملف hosts للقراءة فقط؛ لم يُلمس.",
                                "The hosts file is read-only; it was not touched."),
                            _ => L.T(
                                "تعذّر تنظيف القسم (يحتاج صلاحية إدارة غالبًا). لم يُدَّعَ أنه نُظّف.",
                                "The section could not be cleaned (admin rights are likely needed). It is not claimed cleaned."),
                        };
                        if (result == Native.HostsResult.Ok)
                            Store.SaveSoon();
                    });
            });

        var root = Ui.V(
            Ui.T(L.Settings, 26, true),
            Ui.Card(Ui.V(
                Ui.T(L.T("عام", "General"), 17, true),
                Ui.T(L.T("اللغة", "Language"), 15, true), lang, sound, escalate, stronger, dnd, hosts,
                hostsCleanupBtn, hostsCleanupStatus,
                Ui.Btn(L.Save, () =>
                {
                    if (GateBlocked()) return;
                    bool blockerChanged =
                        st.StrongerLock != (stronger.IsChecked == true)
                        || st.DndDuringSession != (dnd.IsChecked == true)
                        || Store.State.HostsBlocking != (hosts.IsChecked == true);
                    if (blockerChanged && !Store.CanChangeBlockerSettings())
                    {
                        Ui.Info(this, L.T("مقفل أثناء الجلسة", "Locked during the session"),
                            L.T("إعدادات الحظر (القفل الأقوى، hosts، تنبيهات شاشة القفل) لا تتغير أثناء جلسة حية. سُجّلت المحاولة، ولم يتغير شيء منها.",
                                "Blocker settings (stronger lock, hosts, lock-screen toasts) do not change during a live session. The attempt is recorded and none of them changed."));
                        Refresh();
                        return;
                    }
                    void Apply()
                    {
                        // Re-check inside Apply: a session may have
                        // started (hotkey) while the confirm dialog
                        // was open.
                        bool blockerChangedNow =
                            st.StrongerLock != (stronger.IsChecked == true)
                            || st.DndDuringSession != (dnd.IsChecked == true)
                            || Store.State.HostsBlocking != (hosts.IsChecked == true);
                        if (blockerChangedNow
                            && !Store.CanChangeBlockerSettings())
                        {
                            Ui.Info(this, L.T("مقفل أثناء الجلسة", "Locked during the session"),
                                L.T("بدأت جلسة حية أثناء الحوار، فلم تتغير إعدادات الحظر. سُجّلت المحاولة.",
                                    "A live session started during the dialog, so blocker settings did not change. The attempt is recorded."));
                            Refresh();
                            return;
                        }
                        st.Language = lang.SelectedIndex == 1 ? "ar" : lang.SelectedIndex == 2 ? "en" : null;
                        st.AlertsSound = sound.IsChecked == true;
                        st.AlertsEscalate = escalate.IsChecked == true;
                        st.StrongerLock = stronger.IsChecked == true;
                        st.DndDuringSession = dnd.IsChecked == true;
                        Store.State.HostsBlocking = hosts.IsChecked == true;
                        L.Set(st);
                        FlowDirection = L.Ar ? System.Windows.FlowDirection.RightToLeft : System.Windows.FlowDirection.LeftToRight;
                        BuildNav();
                        if (!Store.Save())
                            Ui.Info(this, L.T("تعذّر الحفظ", "Save failed"),
                                L.T("تغيّرت الإعدادات في الذاكرة لكن حفظها فشل؛ قد تعود عند إعادة الفتح. تحقق من مساحة القرص.",
                                    "Settings changed in memory but saving them failed; they may revert on reopen. Check disk space."));
                        Refresh();
                    }
                    if (!st.StrongerLock && stronger.IsChecked == true)
                        Ui.Confirm(this, L.T("تفعيل إغلاق العمليات؟", "Enable closing processes?"),
                            L.T("عند ظهور تطبيق محظور أثناء الجلسة سيُغلق مثيله الأمامي وعدد محدود من عملياته الفرعية فورًا (لا بقية عمليات الاسم نفسه)، وأي عمل غير محفوظ يضيع نهائيًا. عمليات نظام ويندوز وأدوات إمكانية الوصول مستثناة دائمًا. متأكد؟",
                                "When a blocked app appears during a session, its foreground instance and a bounded set of its child processes will be closed immediately (not other processes with that name), and unsaved work is lost for good. Windows system processes and accessibility tools are always exempt. Are you sure?"),
                            Apply);
                    else Apply();
                }, primary: true))),
            Ui.Card(Ui.V(
                Ui.T(L.T("ربط ذكاء اصطناعي بمفتاحك (اختياري)", "Link AI with your own key (optional)"), 17, true),
                aiStatus,
                Ui.T(L.T("المزود", "Provider"), 15, true), provider,
                Ui.T(L.T("النموذج (اتركه فارغًا للافتراضي)", "Model (empty = default)"), 15, true), model,
                Ui.T(L.T("نقطة OpenAI المتوافقة (HTTPS فقط؛ تنطبق على مزود OpenAI المتوافق وحده، ولا تغيّر وجهة Anthropic أو Gemini)", "OpenAI-compatible endpoint (HTTPS only; applies to the OpenAI-compatible provider alone and never changes the Anthropic or Gemini destination)"), 15, true), endpoint,
                Ui.T(L.T("مفتاح API (يُحفظ في DPAPI لحسابك فقط)", "API key (stored in DPAPI for your account only)"), 15, true), apiKey,
                Ui.H(Ui.Btn(L.T("مراجعة الموافقة والربط", "Review consent and link"), () =>
                {
                    if (GateBlocked()) return;
                    if (!Store.CanLinkAi())
                    {
                        aiStatus.Text = L.T("ربط الذكاء الاصطناعي مقفل أثناء جلسة حية؛ لا يُبدَّل الفاحص في منتصف الجلسة. سُجّلت المحاولة.",
                            "AI linking is locked during a live session; the examiner is not swapped mid-session. The attempt is recorded.");
                        return;
                    }
                    if (!AiGuard.IsValidApiKey(apiKey.Password))
                    { aiStatus.Text = L.T("المفتاح فارغ أو فيه مسافات/حروف تحكم.", "The key is empty or contains whitespace/control characters."); return; }
                    string modelName = model.Text.Trim();
                    if (modelName.Length > 0 && !AiGuard.IsValidModel(modelName))
                    { aiStatus.Text = L.T("اسم النموذج غير صالح (مسافات أو حروف تحكم أو أطول من 200).", "Model name is invalid (whitespace, control characters, or over 200 chars)."); return; }
                    var prov = providers[provider.SelectedIndex];
                    string ep = endpoint.Text.Trim();
                    if (prov == AiProviderKind.OpenAiCompatible)
                    {
                        try { ep = AiGuard.NormalizeCustomBaseUrl(ep); }
                        catch { aiStatus.Text = L.T("النقطة يجب أن تكون HTTPS عامة صالحة بلا بيانات مستخدم أو استعلام أو جزء.", "Endpoint must be a valid public HTTPS URL with no userinfo, query, or fragment."); return; }
                    }
                    string consentModel = modelName.Length > 0
                        ? modelName : L.DefaultModel(prov);
                    string host = AiExitEvaluator.EndpointDisplay(prov,
                        prov == AiProviderKind.OpenAiCompatible ? ep : null,
                        consentModel);
                    Ui.Confirm(this, L.T("موافقة صريحة على الإرسال", "Explicit consent to send"),
                        L.T($"وجهة الإرسال: {host}\nالنموذج: {consentModel}\nعبر HTTPS مباشرة (بلا بروكسي نظام وبلا أي إعادة توجيه). الموافقة مربوطة بهذه الوجهة والنموذج وحمولة الإرسال؛ أي تغيير يوقف الإرسال حتى توافق من جديد.\nما سيُرسل بالضبط:\n• لفحص الخروج: إجاباتك الخمس + أرقام سياق الجلسة (الدقائق المتبقية، رفض نفس الفئة في آخر 7 أيام، الجلسات المكتملة والمنكسرة في آخر 7 أيام).\n• لتحليل الأنماط: مجاميع الأسبوع التقويمي (الاثنين–الأحد) planned, completed, broken, missed, focusMinutes, distractionAttempts, averageFocusScore, averageIntegrityScore، ورمز كل نمط وعدده (code/count) محسوبًا على آخر 30 يومًا فقط، بلا اسم تطبيق أو موقع.\nلا يُرسل شيء قبل هذه الموافقة، ولا يُرسل محتوى شاشة أو ملفات أو موقع. المفتاح في DPAPI فقط ولا يدخل أي نسخة احتياطية. الذكاء الاصطناعي لا يستطيع قبول خروج نتيجته المحلية أقل من 20، ويستطيع الرفض دائمًا. فك الربط يحذف المفتاح.",
                            $"Destination: {host}\nModel: {consentModel}\nOver HTTPS directly (no system proxy, no redirects followed). Consent is bound to this destination, model and payload; any change stops sending until you consent again.\nExactly what will be sent:\n• For exit evaluation: your five answers + session context numbers (minutes remaining, same-category rejections in the last 7 days, completed and broken sessions in the last 7 days).\n• For pattern analysis: only calendar-week (Monday-Sunday) aggregates planned, completed, broken, missed, focusMinutes, distractionAttempts, averageFocusScore, averageIntegrityScore, and each pattern's code and count computed over the last 30 days, with no app or site name.\nNothing is sent before this consent; no screen content, files, or location. The key lives in DPAPI only and never enters a backup. AI cannot approve an exit whose local score is below 20, and can always reject. Unlinking deletes the key."),
                        () =>
                        {
                            if (GateBlocked() || !Store.CanLinkAi()) return;
                            var oldProvider = st.AiProvider;
                            var oldModel = st.AiModel;
                            var oldBaseUrl = st.AiBaseUrl;
                            var oldConsent = st.AiConsentAt;
                            string oldBinding = Store.State.AiConsentBinding;
                            byte[]? oldKeyBlob = Store.ReadAiKeyFileRaw();
                            string? newModel =
                                model.Text.Trim().Length > 0
                                    ? model.Text.Trim() : null;
                            string? newBaseUrl =
                                prov == AiProviderKind.OpenAiCompatible
                                    ? ep : null;
                            string boundModel = newModel
                                ?? L.DefaultModel(prov);
                            string newBinding = AiConsentBinding.Compute(
                                prov, boundModel, newBaseUrl);
                            // Re-link cancels in-flight sends
                            // to the old destination exactly as
                            // unlink does, before anything lands.
                            Store.CancelAiSendsForRelink();
                            // Atomic order: the new key is written
                            // bound to the NEW destination first.
                            // Until settings flip, the stored key
                            // matches neither the old destination
                            // (binding mismatch, never sent there)
                            // nor any send path; after the flip it
                            // matches only the new destination. An
                            // old key can therefore never reach a
                            // new destination, nor the new key the
                            // old one, at any crash point.
                            try
                            {
                                Store.SetAiKey(apiKey.Password, newBinding);
                            }
                            catch
                            {
                                bool restored;
                                try { Store.RestoreAiKeyFileRaw(oldKeyBlob); restored = true; }
                                catch { restored = Store.DeleteAiKey(); }
                                Store.AiGate.ResetAfterLink();
                                aiStatus.Text = restored
                                    ? L.T("فشل حفظ المفتاح الجديد، فبقي الربط القديم كما هو ولم يتغير شيء.",
                                        "Storing the new key failed, so the old link stands unchanged.")
                                    : L.T("فشل حفظ المفتاح الجديد وتعذّرت استعادة القديم، فحُذف المفتاح بدل تركه يتيمًا. أعد الربط.",
                                        "Storing the new key failed and the old one could not be restored, so the key was deleted rather than left orphaned. Re-link.");
                                return;
                            }
                            st.AiProvider = prov;
                            st.AiModel = newModel;
                            st.AiBaseUrl = newBaseUrl;
                            st.AiConsentAt = Time.NowMs();
                            Store.State.AiConsentBinding = newBinding;
                            var linkEvent = Store.Log(EventTypes.AiLinked,
                                null, "provider="
                                    + AiExitEvaluator.ProviderName(prov));
                            if (!Store.Save())
                            {
                                st.AiProvider = oldProvider;
                                st.AiModel = oldModel;
                                st.AiBaseUrl = oldBaseUrl;
                                st.AiConsentAt = oldConsent;
                                Store.State.AiConsentBinding = oldBinding;
                                if (linkEvent is not null)
                                    Store.Data.Events.Remove(linkEvent);
                                bool keyRestored;
                                try { Store.RestoreAiKeyFileRaw(oldKeyBlob); keyRestored = true; }
                                catch { keyRestored = false; Store.DeleteAiKey(); }
                                if (!Store.Save()) Store.ReloadFromDisk();
                                Store.AiGate.ResetAfterLink();
                                aiStatus.Text = keyRestored
                                    ? L.T("فشل حفظ إعدادات الربط، فأُعيد المفتاح القديم مربوطًا بوجهته والإعدادات كما كانت (أو أُعيد تحميل ما على القرص فعلًا). لم يُرسل أي مفتاح لوجهة خاطئة.",
                                        "Saving the link settings failed, so the old key was restored bound to its destination and settings stand as before (or were reloaded from disk). No key was sent to a wrong destination.")
                                    : L.T("فشل حفظ إعدادات الربط وتعذّرت استعادة المفتاح القديم، فحُذف المفتاح بدل تركه يتيمًا. أعد الربط.",
                                        "Saving the link settings failed and the old key could not be restored, so the key was deleted rather than left orphaned. Re-link.");
                                return;
                            }
                            Store.AiGate.ResetAfterLink();
                            Refresh();
                        });
                }, primary: true),
                Ui.Btn(L.T("فك الربط وحذف المفتاح", "Unlink and delete key"), () =>
                {
                    if (GateBlocked()) return;
                    if (!Store.CanUnlinkAi())
                    {
                        aiStatus.Text = L.T("فك ربط الذكاء الاصطناعي مقفل أثناء جلسة حية؛ لا يُبدَّل الفاحص في منتصف الجلسة. سُجّلت المحاولة.",
                            "AI unlinking is locked during a live session; the examiner is not swapped mid-session. The attempt is recorded.");
                        return;
                    }
                    // Recheck immediately before writing the
                    // unlink request: state may have changed
                    // while any dialog/pump ran.
                    if (GateBlocked() || !Store.CanUnlinkAi()) return;
                    // Cancel in-flight sends under the gate
                    // lock before anything is cleared or the
                    // key deleted.
                    Store.CancelAiSendsForUnlink();
                    var oldProvider = st.AiProvider;
                    var oldModel = st.AiModel;
                    var oldBaseUrl = st.AiBaseUrl;
                    var oldConsent = st.AiConsentAt;
                    string oldBinding = Store.State.AiConsentBinding;
                    st.AiProvider = null; st.AiModel = null; st.AiBaseUrl = null; st.AiConsentAt = null;
                    Store.State.AiConsentBinding = "";
                    var unlinkEvent = Store.Log(EventTypes.AiUnlinked);
                    try
                    {
                        if (!Store.Save()) throw new IOException("save refused");
                    }
                    catch
                    {
                        // The key is deleted only after a successful save;
                        // a failed save restores the link and its consent
                        // binding untouched (or reloads the disk truth).
                        st.AiProvider = oldProvider; st.AiModel = oldModel;
                        st.AiBaseUrl = oldBaseUrl; st.AiConsentAt = oldConsent;
                        Store.State.AiConsentBinding = oldBinding;
                        if (unlinkEvent is not null)
                            Store.Data.Events.Remove(unlinkEvent);
                        if (!Store.Save()) Store.ReloadFromDisk();
                        Store.AiGate.ResetAfterLink();
                        aiStatus.Text = L.T("فشل حفظ فك الربط، فبقي الربط والمفتاح وربط الموافقة كما هي (أو أُعيد تحميل ما على القرص فعلًا).",
                            "Saving the unlink failed, so the link, key, and consent binding remain as they were (or were reloaded from what is actually on disk).");
                        return;
                    }
                    if (!Store.DeleteAiKey())
                    {
                        Ui.Info(this, L.T("تعذّر حذف المفتاح", "Key deletion failed"),
                            L.T("فُكّ الربط وحُفظ، لكن حذف ملف المفتاح لم يتحقق. المفتاح غير قابل للاستعمال بلا مزود وسيُحاول حذفه عند الفتح التالي؛ احذف ai-key.dpapi يدويًا من مجلد البيانات إن أردت اليقين الآن.",
                                "Unlinking saved, but deleting the key file could not be verified. The key is unusable without a provider and deletion is retried on next open; delete ai-key.dpapi from the data folder manually for certainty now."));
                    }
                    Refresh();
                }, danger: true)))),
            Ui.Card(Ui.V(
                Ui.T(L.T("نسخة احتياطية مشفرة", "Encrypted backup"), 17, true),
                Ui.T(L.T("ملف ‎*.djnproctor‎ بكلمة مرورك (PBKDF2 ‏600 ألف دورة + AES-256-GCM). مفاتيح AI لا تدخل النسخة أبدًا. الاستيراد يتحقق من السلامة قبل لمس بياناتك الحالية.",
                         "*.djnproctor file with your passphrase (PBKDF2 600k iterations + AES-256-GCM). AI keys never enter the backup. Import verifies integrity before touching current data.")),
                Ui.H(Ui.Btn(L.T("تصدير نسخة احتياطية", "Export backup"), ExportBackup),
                     Ui.Btn(L.T("استيراد نسخة احتياطية", "Import backup"), ImportBackup)))),
            Ui.Card(Ui.V(
                Ui.T(L.T("التحديثات", "Updates"), 17, true),
                Ui.T(L.T($"المستودع المثبّت: {UpdateGate.DefaultRepo}. يُفحص أحدث إصدار، ويُرفض المساوي أو الأقدم، ويُتحقق من SHA-256 قبل عرض التثبيت. عند الموافقة يُغلق التطبيق ويستبدل ملفه التنفيذي بالموثّق ثم يعيد فتح نفسه؛ إن تعذّر الاستبدال يبقى الملف الموثّق في مسار معروض لتشغيله يدويًا. لا تحديث أثناء جلسة حية، والإصدار الذي ترفضه لا يُعرض عليك في كل فحص.",
                         $"Pinned repository: {UpdateGate.DefaultRepo}. The latest release is checked; equal or older versions are refused, and SHA-256 is verified before install is offered. On approval the app closes, replaces its own executable with the verified one, and reopens; if replacement is impossible the verified file stays at a shown path for manual running. No update during a live session, and a release you decline is not re-offered on every check.")),
                updateStatus,
                Ui.Btn(L.T("فحص التحديثات", "Check for updates"), async () =>
                    await CheckUpdates(updateStatus)))),
            Ui.Card(Ui.V(
                Ui.T(L.T("الترخيص وإشعارات الطرف الثالث", "Licence and third-party notices"), 17, true),
                Ui.T(L.T("Djn Proctor نفسه بترخيص غير تجاري. نسخة ويندوز تحمل معها مكوّنات .NET وPDFsharp وغيرها بتراخيصها الخاصة؛ النصوص الكاملة هنا وداخل الملف نفسه.",
                         "Djn Proctor itself is under a noncommercial licence. The Windows build carries .NET, PDFsharp, and other components under their own licences; the full texts are here, inside the file itself."), 14, false, Ui.Muted),
                Ui.Btn(L.T("عرض النصوص الكاملة", "Show the full texts"), ShowNotices))),
            Ui.Card(Ui.V(
                Ui.T(L.T("الحدود الصريحة", "Honest limits"), 17, true, Ui.Gold),
                Ui.T(L.HonestLimit),
                Ui.T(L.T("بياناتك: ملف مشفر واحد في LocalAppData لحساب ويندوز الحالي على هذا الجهاز (لا ينتقل مع Roaming لأن مفاتيح DPAPI لا تنتقل)، مفتاحه ملفوف بـ DPAPI. حساب ويندوز آخر له ملف منفصل تمامًا. سجل الأحداث متسلسل البصمات ويُتحقق منه عند الفتح.",
                         "Your data: one encrypted file in the current Windows account's LocalAppData on this machine (it does not roam, because DPAPI keys do not), key wrapped by DPAPI. A different Windows account has a completely separate profile. The event log is hash-chained and verified on open."), 14, false, Ui.Muted),
                Ui.T(L.T("النسخة الوحيدة: قفل Global باسم ثابت؛ أي عملية تستطيع حجز الاسم مسبقًا فتوهم التطبيق أن نسخة أخرى تعمل. القفل يثبت التفرد لا الهوية، ورفض الوصول يُبلَّغ ولا يُتجاهل بصمت.",
                         "Single instance: a Global lock with a fixed name; any process can pre-create that name and make the app believe another copy is running. The lock proves exclusivity, not identity, and access denial is reported, never silently ignored."), 14, false, Ui.Muted))));
        return root;
    }

    private void ShowNotices()
    {
        string Read(string name)
        {
            using var stream = System.Reflection.Assembly.GetExecutingAssembly()
                .GetManifestResourceStream(name);
            if (stream is null) return "";
            using var reader = new StreamReader(stream);
            return reader.ReadToEnd();
        }
        var text = Read("LICENSE") + "\n\n" + Read("NOTICE")
            + "\n\n" + Read("THIRD-PARTY-NOTICES.txt");
        var box = new TextBox
        {
            Text = text, IsReadOnly = true, TextWrapping = TextWrapping.Wrap,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Background = Ui.Bg, Foreground = Ui.Text, BorderThickness = new Thickness(0),
            FlowDirection = System.Windows.FlowDirection.LeftToRight
        };
        var work = Ui.OwnerWorkArea(this);
        var w = new Window
        {
            FlowDirection = L.Ar ? System.Windows.FlowDirection.RightToLeft : System.Windows.FlowDirection.LeftToRight,
            Title = L.T("الترخيص وإشعارات الطرف الثالث", "Licence and third-party notices"),
            Width = WindowGeometry.FitSize(720, 280, work.Width, 32),
            Height = WindowGeometry.FitSize(640, 280, work.Height, 32),
            MinWidth = WindowGeometry.FitFloor(320, work.Width, 32),
            MinHeight = WindowGeometry.FitFloor(320, work.Height, 32),
            MaxWidth = WindowGeometry.Available(work.Width, 16),
            MaxHeight = WindowGeometry.Available(work.Height, 16),
            Owner = this,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = Ui.Bg, Content = box
        };
        w.ShowDialog();
    }

    private string? AskPassphrase(string title)
    {
        var work = Ui.OwnerWorkArea(this);
        var w = new Window
        {
            Title = title,
            Width = WindowGeometry.FitSize(440, 260, work.Width, 32),
            MaxWidth = WindowGeometry.Available(work.Width, 16),
            MaxHeight = WindowGeometry.Available(work.Height, 16),
            SizeToContent = SizeToContent.Height, Owner = this,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, Background = Ui.Bg,
            FlowDirection = L.Ar ? System.Windows.FlowDirection.RightToLeft : System.Windows.FlowDirection.LeftToRight
        };
        var pw = Ui.Password(); string? result = null;
        var ok = Ui.Btn(L.T("متابعة", "Continue"), () => { result = pw.Password; w.Close(); }, primary: true);
        var cancel = Ui.Btn(L.Cancel, () => w.Close());
        w.Content = new ScrollViewer { Content = Ui.V(Ui.T(title, 17, true), pw, Ui.H(ok, cancel)), Padding = new Thickness(18),
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
        w.Loaded += (_, _) => pw.Focus();
        w.ShowDialog();
        return result;
    }

    private async void ExportBackup()
    {
        if (GateBlocked()) return;
        if (LiveSession is not null)
        {
            Ui.Info(this, L.T("مقفل أثناء الجلسة", "Locked during the session"),
                L.T("لا تُصدَّر نسخة أثناء جلسة حية (التحقق مشمول). أنهِ الجلسة أولًا.",
                    "No backup is exported during a live session (check-in included). End the session first."));
            return;
        }
        var pass = AskPassphrase(L.T("كلمة مرور النسخة الاحتياطية (12 إلى 256 حرفًا)", "Backup passphrase (12 to 256 characters)"));
        if (pass == null) return;
        string? passNfc = Backup.TryNormalizePassphrase(pass);
        if (passNfc is null)
        {
            Ui.Info(this, L.T("كلمة مرور غير صالحة", "Invalid passphrase"),
                L.T("كلمة المرور تحمل أحرفًا غير صالحة؛ اختر كلمة مرور أخرى.",
                    "The passphrase contains invalid characters; choose another passphrase."));
            return;
        }
 // Runes, not UTF-16 units: six emoji
        // are six characters here exactly as in Core, and
        // the raw form is judged too.
        int passNfcLength =
            passNfc.EnumerateRunes().Count();
        if (passNfcLength < Backup.MinPassphraseLength
            || passNfcLength > Backup.MaxPassphraseLength)
        {
            Ui.Info(this, L.T("كلمة مرور خارج الحد", "Passphrase out of range"),
                L.T("بين 12 و256 حرفًا.", "Between 12 and 256 characters."));
            return;
        }
        var confirm = AskPassphrase(L.T("أعد إدخال كلمة المرور للتأكيد", "Re-enter the passphrase to confirm"));
        if (confirm == null) return;
        if (Backup.TryNormalizePassphrase(confirm) != passNfc)
        {
            Ui.Info(this, L.T("لا تطابق", "Mismatch"),
                L.T("كلمتا المرور مختلفتان، فلم تُصدَّر أي نسخة.", "The passphrases differ, so no backup was exported."));
            return;
        }
        // Creation-time warning, never a refusal or a silent
        // trim: edge whitespace, bidi/format, and NUL/control
        // spellings are hard to reproduce on another keyboard.
        var warnings = Backup.PassphraseWarnings(pass);
        if (warnings.Count > 0)
        {
            string kinds = string.Join(", ", warnings.Select(w =>
                w switch
                {
                    "edge_whitespace" => L.T("مسافة في الطرف", "edge whitespace"),
                    "bidi_or_format" => L.T("أحرف اتجاه/تنسيق", "bidi/format characters"),
                    "noncharacter" => L.T("أحرف غير صالحة للعرض", "noncharacter code points"),
                    _ => L.T("أحرف تحكم أو NUL", "control/NUL characters"),
                }));
            Ui.Confirm(this,
                L.T("تحذير كلمة المرور", "Passphrase warning"),
                L.T($"كلمة المرور تحمل: {kinds}. قد يصعب إعادة كتابتها حرفيًا على لوحة مفاتيح أخرى، ولن تُقصّ أو تُغيَّر بصمت. المتابعة كما هي؟",
                    $"The passphrase contains: {kinds}. It may be hard to reproduce exactly on another keyboard, and it will not be trimmed or changed silently. Continue exactly as typed?"),
                () => ContinueExportBackup(pass));
            return;
        }
        ContinueExportBackup(pass);
    }

    private async void ContinueExportBackup(string pass)
    {
        var dlg = new SaveFileDialog { Filter = "Djn Proctor backup (*.djnproctor)|*.djnproctor", FileName = CsvExport.ExportFileName("backup", DateTimeOffset.Now) };
        if (dlg.ShowDialog() != true) return;
        string path = dlg.FileName;
        // Capture by reference; clone, serialise, PBKDF2 and
        // the export write all run off the UI thread. The
        // export write allows a legitimate junction ancestor
        // (Documents/OneDrive) the user picked.
        var capture = DocumentClone.CaptureForBackground(
            Store.Data);
        try
        {
            await System.Threading.Tasks.Task.Run(() =>
            {
                var doc = DocumentClone.CloneChunked(
                    capture, () => true)
                    ?? throw new InvalidOperationException(
                        "clone superseded");
                AtomicFile.WriteExportBytes(path,
                    Backup.Export(doc, pass));
            });
            Store.Log(EventTypes.DataExported, null, "format=backup");
            if (!Store.Save())
                Ui.Info(this, L.T("تم التصدير، وفشل حفظ السجل", "Exported, but saving the log failed"),
                    path + "\n" + L.T("الملف مكتوب، لكن حدث التصدير لم يُحفظ؛ تحقق من مساحة القرص.",
                        "The file is written, but the export event could not be saved; check disk space."));
            else Ui.Info(this, L.T("تم التصدير", "Exported"), path);
        }
        catch (Exception ex) { Ui.Info(this, L.T("فشل التصدير", "Export failed"),
            ex is BackupException
                ? ex.Message == "backup_passphrase_invalid"
                    ? L.T("كلمة المرور تحمل أحرفًا غير صالحة؛ اختر كلمة مرور أخرى.",
                        "The passphrase contains invalid characters; choose another passphrase.")
                    : DjnProctor.Core.Validation.StripBidi(ex.Message)
                : L.T($"تعذّر التصدير ({ex.GetType().Name}).",
                    $"Export failed ({ex.GetType().Name}).")); }
    }

    internal async void ImportBackup()
    {
        // Broken chain + anchor gate: import is the explicit
        // exit. Anchor gate alone still refuses.
        if (Store.AnchorGatePending && !Store.ChainBroken)
        {
            Ui.Info(this, L.T("بوابة المرساة", "Anchor gate"),
                L.T("الاستيراد مرفوض صراحة أثناء بوابة مرساة النزاهة، قبل إقرارك. لم يُستورد شيء ولم يُحذف مفتاح.",
                    "Import is explicitly refused while the integrity-anchor gate is pending, before your acknowledgement. Nothing was imported and no key was deleted."));
            return;
        }
        if (!Store.ReadOnly
            && !(Store.AnchorGatePending && Store.ChainBroken)
            && !Store.CanImport())
        {
            Ui.Info(this, L.T("مقفل أثناء الجلسة", "Locked during the session"),
                L.T("لا يُستورد ولا يُستبدل أي نسخ أثناء جلسة حية. سُجّلت المحاولة.",
                    "No backup is imported or restored during a live session. The attempt is recorded."));
            return;
        }
        var dlg = new OpenFileDialog { Filter = "Djn Proctor backup (*.djnproctor)|*.djnproctor" };
        if (dlg.ShowDialog() != true) return;
        var pass = AskPassphrase(L.T("كلمة مرور النسخة الاحتياطية", "Backup passphrase"));
        if (pass == null) return;
        try
        {
            if (new FileInfo(dlg.FileName).Length > Backup.MaxBackupBytes)
            {
                Ui.Info(this, L.T("فشل الاستيراد", "Import failed"),
                    L.T("ملف النسخة أكبر من حد 64MB، فرُفض قبل قراءته.", "The backup file exceeds the 64 MB limit and was refused before reading."));
                return;
            }
            // Core verifies authentication before anything touches
            // current data; PBKDF2 + strict verification run off the
            // UI thread. strongerLock is inspected, not yet applied.
            string importPath = dlg.FileName;
            var doc = await System.Threading.Tasks.Task.Run(() =>
                Backup.Import(
                    AtomicFile.ReadAllBytesCapped(importPath, Backup.MaxBackupBytes),
                    pass, allowStrongerLock: true));
            bool importedStronger = doc.Settings.StrongerLock;
            void DoImport(bool allowStronger)
            {
                    if (!Store.ReplaceAll(doc, allowStronger))
                    {
                        Ui.Info(this, L.T("رُفض الاستيراد", "Import refused"),
                            L.T("بدأت جلسة حية أو بوابة المرساة قائمة أو فشل الحفظ، فرفض الاستيراد وبقيت بياناتك ومفتاحك كما هما.",
                                "A live session started, the anchor gate is pending, or saving failed, so the import was refused and your data and key remain as they were."));
                        return;
                    }
                    L.Set(Store.Data.Settings);
                    FlowDirection = L.Ar ? System.Windows.FlowDirection.RightToLeft : System.Windows.FlowDirection.LeftToRight;
                    BuildNav();
                    // Imported state takes effect now: hosts/toast of
                    // the old data are cleaned, schedules materialise,
                    // and any blocking the new data owes is applied.
                    ResumeAfterGate();
                    Show(DashboardPage);
            }
            Ui.Confirm(this, L.T("استبدال البيانات الحالية؟", "Replace current data?"),
                L.T($"النسخة سليمة: {doc.Sessions.Count} جلسة، {doc.Areas.Count} مجال. الاستيراد يستبدل بياناتك الحالية كلها، ويُبطل أكواد الخروج، ويمسح إعدادات AI ومفتاحها وحالة الجهاز القديمة، وينظّف حظر hosts والتنبيهات. نسخة تحمل جلسة حية تُرفض أصلًا.",
                    $"Backup is valid: {doc.Sessions.Count} sessions, {doc.Areas.Count} areas. Import replaces all current data, invalidates exit codes, clears AI settings, its key, and old device state, and cleans hosts/toast blocking. A backup carrying a live session is refused outright."),
                () =>
                {
                    // Imported strongerLock never enables process
                    // closing silently: it needs its own explicit
                    // review, exactly like turning it on by hand.
                    if (importedStronger && !Store.Data.Settings.StrongerLock)
                    {
                        Ui.Confirm(this,
                            L.T("القفل الأقوى مفعّل في النسخة", "Stronger lock is on in the backup"),
                            L.T("هذه النسخة تحمل القفل الأقوى مفعّلًا: على ويندوز يُغلق مثيل التطبيق المحظور الأمامي وعدد محدود من عملياته الفرعية فورًا، وأي عمل غير محفوظ يضيع. موافقة = استيراد مع تفعيله. تراجع = استيراد مع إبقائه مطفأً.",
                                "This backup carries stronger lock ON: on Windows it closes a blocked app's foreground instance and a bounded set of its child processes immediately, and unsaved work is lost. Approve = import with it enabled. Go back = import with it kept off."),
                            () => DoImport(true),
                            onNo: () => DoImport(false),
                            onDismiss: () => { /* X aborts the import */ });
                    }
                    else DoImport(importedStronger);
                });
        }
        catch (BackupException ex)
            when (ex.InnerException is FutureSchemaException)
        {
            Ui.Info(this, L.T("إصدار أحدث", "Newer version"),
                L.T("هذه النسخة كتبها إصدار أحدث من المراقب؛ حدّث التطبيق أولًا. لم تُلمس بياناتك الحالية.",
                    "This backup was written by a newer version of the proctor; update the app first. Your current data was not touched."));
        }
        catch
        {
            Ui.Info(this, L.T("فشل الاستيراد", "Import failed"),
                L.T("كلمة مرور خاطئة أو ملف معبث به. لم تُلمس بياناتك الحالية.", "Wrong passphrase or tampered file. Your current data was not touched."));
        }
    }

    // ---------------- updates: GitHub releases + SHA-256 gate ----------------
    // Pinned repository, version comparison (equal/older refused), manual
    // HTTPS-only redirects to an allow-list of GitHub hosts, size-capped
    // JSON, exactly one exe asset, hash only from SHA256SUMS, and the
    // verified file held open (FileShare.Read) through launch so it cannot
    // be swapped between hashing and running. Refused during a live
    // session; the update folder is cleaned up on cancel or failure.
    private FileStream? _updateFileLock;
    private bool _updateBusy;
    private bool _updateInstalling;
    private string? _updateOfferedTag;

    private static async Task<HttpResponseMessage> GetWithManualRedirects(
        HttpClient http, string url, CancellationToken ct = default)
    {
        string current = url;
        for (int hop = 0; hop <= 5; hop++)
        {
            if (UpdateGate.CanonicalUpdateUrl(current)
                    is not { } canonical)
                throw new InvalidOperationException(
                    "Update URL or redirect host is not allowed.");
            // Fetch the canonical form (lower-case host), not
            // the spelling the redirect arrived in.
            var response = await http.GetAsync(canonical,
                HttpCompletionOption.ResponseHeadersRead, ct);
            int status = (int)response.StatusCode;
            if (status is < 300 or >= 400) return response;
            // Only 301/302/303/307/308 hop; 300/304/305/
            // 306 and every other 3xx refuse outright.
            if (!UpdateGate.IsFollowableRedirect(status))
            {
                response.Dispose();
                throw new InvalidOperationException(
                    "Redirect status is not followable.");
            }
            var location = response.Headers.Location;
            response.Dispose();
            if (location is null)
                throw new InvalidOperationException("Redirect without a location.");
            current = UpdateGate.ResolveRedirectWritten(
                    canonical, location.OriginalString)
                ?? throw new InvalidOperationException(
                    "Redirect location is not allowed.");
        }
        throw new InvalidOperationException("Too many redirects.");
    }

    /// <summary>Update check/install gate:
    /// FutureVersion alone is exactly what an update fixes,
    /// so it does not block; ACL suspicion, anchor gate,
    /// and both-corrupt quarantine still do.</summary>
    private bool UpdateGateBlocked() =>
        Store.Gated && !(Store.FutureVersion
            && !Store.DataDirSuspicious
            && !Store.AnchorGatePending);

    private async Task CheckUpdates(TextBlock status)
    {
        string repo = UpdateGate.DefaultRepo;
        if (_updateBusy || _updateInstalling || UpdateInProgress)
        {
            status.Text = L.T(
                "تثبيت تحديث جارٍ الآن؛ لا فحص جديد حتى ينتهي.",
                "An update install is in progress; no new check until it finishes.");
            return;
        }
        if (UpdateGateBlocked())
        {
            status.Text = L.T(
                "بوابة قائمة تمنع التحديث الآن؛ عالجها أولًا.",
                "A standing gate prevents updating now; resolve it first.");
            return;
        }
        if (LiveSession is not null)
        {
            status.Text = L.T("لا تحديث أثناء جلسة حية. أنهِ الجلسة أولًا.",
                "No update during a live session. End the session first.");
            return;
        }
        _updateBusy = true;
        try { await CheckUpdatesInner(status, repo); }
        finally { _updateBusy = false; }
    }

    private async Task CheckUpdatesInner(TextBlock status, string repo)
    {
        string currentVersion =
            System.Reflection.Assembly.GetExecutingAssembly().GetName().Version
                ?.ToString(3) ?? "0.0.0";
        status.Text = L.T("جارٍ الفحص…", "Checking…");
        string? updateDir = null;
        // One overall deadline for the whole check — API, sums, and the
        // download body included — so a dribbling server cannot hold it
        // open indefinitely.
        using var overall = new CancellationTokenSource(TimeSpan.FromMinutes(10));
        var ct = overall.Token;
        try
        {
            using var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                // Direct only, as with AI: a system proxy must not
                // see or steer the update download.
                UseProxy = false,
                AutomaticDecompression =
                    System.Net.DecompressionMethods.None,
                SslOptions = new System.Net.Security
                    .SslClientAuthenticationOptions
                {
                    CertificateRevocationCheckMode =
                        System.Security.Cryptography.X509Certificates
                            .X509RevocationMode.Online,
                    // Revoked refuses hard; unknown/offline
                    // revocation soft-fails.
                    RemoteCertificateValidationCallback =
                        AiGuard.ValidateServerCertificate,
                },
                // A GitHub hostname resolving to a private or
                // loopback address (DNS rebinding, hostile
                // hosts entry) is refused: connect only to the
                // exact public addresses validated here.
                ConnectCallback = async (context, connectCt) =>
                {
                    var addresses = await System.Net.Dns
                        .GetHostAddressesAsync(
                            context.DnsEndPoint.Host, connectCt)
                        .ConfigureAwait(false);
                    var targets = addresses
                        .Where(a => !AiGuard.IsNonPublicAddress(a))
                        .ToList();
                    if (targets.Count == 0)
                        throw new InvalidOperationException(
                            "Update host resolves to a non-public address; refused.");
                    Exception? lastError = null;
                    foreach (var target in targets)
                    {
                        var socket = new System.Net.Sockets.Socket(
                            target.AddressFamily,
                            System.Net.Sockets.SocketType.Stream,
                            System.Net.Sockets.ProtocolType.Tcp);
                        try
                        {
                            using var attempt =
                                CancellationTokenSource
                                    .CreateLinkedTokenSource(connectCt);
                            attempt.CancelAfter(
                                TimeSpan.FromSeconds(5));
                            await socket.ConnectAsync(target,
                                    context.DnsEndPoint.Port,
                                    attempt.Token)
                                .ConfigureAwait(false);
                            return new System.Net.Sockets.NetworkStream(
                                socket, ownsSocket: true);
                        }
                        catch (OperationCanceledException)
                            when (connectCt.IsCancellationRequested)
                        {
                            socket.Dispose();
                            throw;
                        }
                        catch (Exception ex)
                        {
                            lastError = ex;
                            socket.Dispose();
                        }
                    }
                    throw lastError ?? new InvalidOperationException(
                        "Update host unreachable.");
                },
            };
            using var http = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("DjnProctor");
            string json;
            using (var apiResponse = await GetWithManualRedirects(http,
                       $"https://api.github.com/repos/{repo}/releases/latest", ct))
            {
                apiResponse.EnsureSuccessStatusCode();
                if (!UpdateHeadersOk(apiResponse, "json"))
                    throw new InvalidDataException(
                        "Update response headers are not accepted.");
                await using var apiStream = await apiResponse.Content.ReadAsStreamAsync(ct);
                using var apiBuffer = new MemoryStream();
                await UpdateGate.CopyWithLimitAndHashAsync(
                    apiStream, apiBuffer, UpdateGate.MaxJsonBytes, ct);
                ThrowIfForbiddenTrailers(apiResponse);
                json = StrictUtf8.GetString(
                    apiBuffer.ToArray());
            }
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (AiGuard.HasDuplicateKeys(root))
            {
                status.Text = L.T("رد GitHub يحمل مفاتيح JSON مكررة؛ رُفض.",
                    "The GitHub response repeats JSON keys; refused.");
                return;
            }
            string tag = root.GetProperty("tag_name").GetString() ?? "";
            string displayTag = UpdateGate.SanitizeTagForDisplay(tag);
            if (!UpdateGate.TryReleaseFlags(root,
                    out bool draft, out bool prerelease))
            {
                status.Text = L.T("رد GitHub يحمل draft/prerelease غير منطقي؛ رُفض.",
                    "The GitHub response carries a non-boolean draft/prerelease; refused.");
                return;
            }
            if (draft || prerelease || UpdateGate.IsPrereleaseTag(tag))
            {
                status.Text = L.T($"الإصدار {displayTag} مسودة أو تجريبي (prerelease)؛ لا يُثبَّت.",
                    $"Release {displayTag} is a draft or prerelease; it will not be installed.");
                return;
            }
            if (!UpdateGate.IsNewer(tag, currentVersion))
            {
                status.Text = L.T(
                    $"الإصدار الأحدث في {repo} هو {displayTag}، والحالي {currentVersion}. لا تحديث أحدث؛ المساوي والأقدم مرفوضان.",
                    $"Latest release in {repo} is {displayTag}; current is {currentVersion}. Nothing newer; equal and older are refused.");
                return;
            }
            if (tag == _updateOfferedTag)
            {
                status.Text = L.T(
                    $"الإصدار {displayTag} عُرض عليك في هذا التشغيل أصلًا؛ لن يُنزَّل ويُعرض من جديد.",
                    $"Release {displayTag} was already offered in this run; it will not be downloaded and offered again.");
                return;
            }
            if (tag == Store.State.UpdateDeclinedTag)
            {
                // Not re-offered on every check. Pressing check again
                // is the explicit way back, and the status says so.
                Store.State.UpdateDeclinedTag = "";
                Store.SaveSoon();
                status.Text = L.T(
                    $"الإصدار {displayTag} رفضتَه سابقًا، فلن يُعرض الآن. اضغط «فحص التحديثات» مرة أخرى إن غيّرت رأيك وسيُعرض عليك.",
                    $"Release {displayTag} was declined before, so it is not offered now. Press \"Check for updates\" again if you changed your mind and it will be offered.");
                return;
            }
            // Strict counting: every exe/sums-like asset counts,
            // valid or not, so an extra invalid asset cannot hide
            // beside the one valid pair.
            var selection = UpdateGate.SelectReleaseAssets(
                root.GetProperty("assets").EnumerateArray().Select(a => (
                    a.GetProperty("name").GetString() ?? "",
                    a.GetProperty("browser_download_url").GetString() ?? "")),
                repo, tag);
            string? assetUrl = selection.AssetUrl;
            string? assetName = selection.AssetName;
            string? sumsUrl = selection.SumsUrl;
            if (!selection.Ok)
            { status.Text = L.T($"الإصدار {displayTag} يجب أن يحمل ملف exe واحدًا صالحًا وملف SHA256SUMS واحدًا فقط؛ وُجد {selection.ExeAssets} exe و{selection.SumsAssets} sums. رُفض.", $"Release {displayTag} must carry exactly one valid exe asset and one SHA256SUMS file; found {selection.ExeAssets} exe and {selection.SumsAssets} sums. Refused."); return; }
            string sums;
            using (var sumsResponse = await GetWithManualRedirects(http, sumsUrl!, ct))
            {
                sumsResponse.EnsureSuccessStatusCode();
                if (!UpdateHeadersOk(sumsResponse, "sums"))
                    throw new InvalidDataException(
                        "Update response headers are not accepted.");
                await using var sumsStream = await sumsResponse.Content.ReadAsStreamAsync(ct);
                using var sumsBuffer = new MemoryStream();
                await UpdateGate.CopyWithLimitAndHashAsync(
                    sumsStream, sumsBuffer, UpdateGate.MaxSumsBytes, ct);
                ThrowIfForbiddenTrailers(sumsResponse);
                sums = StrictUtf8.GetString(
                    sumsBuffer.ToArray());
            }
            string? expected = UpdateGate.ParseSha256Sums(sums, assetName!);
            if (expected == null)
            { status.Text = L.T($"ملف SHA256SUMS لا يحمل بصمة {assetName}؛ رُفض التثبيت.", $"SHA256SUMS carries no hash for {assetName}; install refused."); return; }

            status.Text = L.T($"تنزيل {assetName} للتحقق من البصمة…", $"Downloading {assetName} to verify its hash…");
            string updatesRoot = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "DjnProctor", "updates");
            if (AtomicFile.HasReparseAncestor(
                    Path.Combine(updatesRoot, "x"))
                || (Directory.Exists(updatesRoot)
                    && (File.GetAttributes(updatesRoot)
                        & FileAttributes.ReparsePoint) != 0))
                throw new InvalidDataException(
                    "updates directory is a link; refused");
            updateDir = Path.Combine(updatesRoot,
                Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(updateDir);
            if ((File.GetAttributes(updateDir)
                    & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException(
                    "update directory is a link; refused");
            // Neutral local name: nothing about it invokes Windows
            // installer detection or an elevation prompt on launch.
            string downloadPath = Path.Combine(updateDir, "DjnProctor-verified.exe");
            string actual;
            using (var response = await GetWithManualRedirects(http, assetUrl!, ct))
            {
                response.EnsureSuccessStatusCode();
                if (!UpdateHeadersOk(response, "exe"))
                    throw new InvalidDataException(
                        "Update response headers are not accepted.");
                if (response.Content.Headers.ContentLength is long length
                    && length > UpdateGate.MaxDownloadBytes)
                {
                    status.Text = L.T("حجم التنزيل فوق الحد المسموح؛ رُفض.", "Download size exceeds the limit; refused.");
                    CleanupUpdateDir(updateDir);
                    return;
                }
                await using var source = await response.Content.ReadAsStreamAsync(ct);
                await using var dest = new FileStream(downloadPath, FileMode.CreateNew,
                    FileAccess.ReadWrite, FileShare.None);
                actual = await UpdateGate.CopyWithLimitAndHashAsync(
                    source, dest, UpdateGate.MaxDownloadBytes, ct);
                ThrowIfForbiddenTrailers(response);
            }
            if (actual != expected)
            {
                CleanupUpdateDir(updateDir);
                status.Text = L.T("بصمة SHA-256 غير متطابقة. رُفض التثبيت وحُذف التنزيل.", "SHA-256 mismatch. Install refused and the download discarded.");
                return;
            }
            string? fileVersion = null;
            try
            {
                fileVersion = System.Diagnostics.FileVersionInfo
                    .GetVersionInfo(downloadPath).FileVersion;
            }
            catch { /* unreadable version is a mismatch below */ }
            if (!UpdateGate.VersionMatchesTag(fileVersion, tag))
            {
                CleanupUpdateDir(updateDir);
                status.Text = L.T($"إصدار الملف المنزّل ({(fileVersion is null ? "?" : UpdateGate.SanitizeTagForDisplay(fileVersion))}) لا يطابق وسم الإصدار {displayTag}. رُفض التثبيت وحُذف التنزيل.",
                    $"The downloaded file's version ({(fileVersion is null ? "?" : UpdateGate.SanitizeTagForDisplay(fileVersion))}) does not match release tag {displayTag}. Install refused and the download discarded.");
                return;
            }
            // Hold the verified file open with FileShare.Read from here
            // through launch: nobody can swap its bytes in between.
            _updateFileLock?.Dispose();
            _updateFileLock = new FileStream(downloadPath, FileMode.Open,
                FileAccess.Read, FileShare.Read);
            string verifiedPath = Path.GetFullPath(downloadPath);
            string verifiedHash = expected;
            string verifiedDir = updateDir;
            _updateOfferedTag = tag;
            // Publisher identity: SHA256SUMS from the same release
            // proves the file matches the sums, not who published
            // it. Authenticode is checked locally and the decision
            // documented in the confirm text; no key is invented
            // for an unsigned build.
            var currentPublisher = Native.PublisherOf(
                Environment.ProcessPath ?? "");
            var newPublisher = Native.PublisherOf(downloadPath);
            var publisherDecision = UpdateGate.DecidePublisher(
                currentPublisher.Signed, currentPublisher.Thumbprint,
                newPublisher.Signed, newPublisher.Trusted,
                newPublisher.Thumbprint);
            if (publisherDecision == UpdateGate.PublisherVerdict.Refuse)
            {
                _updateFileLock?.Dispose(); _updateFileLock = null;
                _updateOfferedTag = null;
                CleanupUpdateDir(verifiedDir);
                status.Text = L.T(
                    "رفض التثبيت: توقيع ناشر الملف المنزّل لا يطابق ناشر النسخة الحالية أو غير موثوق، رغم تطابق البصمة. حُذف التنزيل.",
                    "Install refused: the downloaded file's publisher signature does not match the current build's publisher or is untrusted, despite the hash match. Download discarded.");
                return;
            }
            string publisherLine = publisherDecision switch
            {
                UpdateGate.PublisherVerdict.AllowSigned =>
                    L.T($"الناشر: {newPublisher.Subject} (توقيع موثوق{(currentPublisher.Signed ? "، نفس ناشر النسخة الحالية" : "؛ النسخة الحالية غير موقعة")}).",
                        $"Publisher: {newPublisher.Subject} (trusted signature{(currentPublisher.Signed ? ", same publisher as the current build" : "; the current build is unsigned")})."),
                _ => L.T("تحذير الناشر: النسختان الحاليّة والجديدة غير موقعتين. بصمة SHA256SUMS من نفس الإصدار تثبت أن الملف يطابق قائمة البصمات فقط، لا هوية الناشر؛ من يسيطر على الإصدار يستطيع استبدال الاثنين معًا. ثبّت فقط إن وثقت بالمستودع وحسابه.",
                    "Publisher warning: both the current and new builds are unsigned. The SHA256SUMS hash from the same release proves only that the file matches the sums list, not the publisher's identity; whoever controls the release can replace both together. Install only if you trust the repository and its account."),
            };
            status.Text = L.T($"الإصدار {displayTag} من {repo} موثّق البصمة وجاهز.", $"Release {displayTag} from {repo} is hash-verified and ready.");
            Ui.Confirm(this, L.T("تثبيت التحديث؟", "Install the update?"),
                L.T($"المستودع: {repo}\nالإصدار: {displayTag} (الحالي {currentVersion})\n{publisherLine}\nنُزّل {assetName} وتطابقت بصمته SHA-256 مع ملف SHA256SUMS. عند الموافقة سيُغلق التطبيق، ويستبدل ملفه التنفيذي الحالي بالموثّق، ثم يعيد فتح نفسه بالإصدار الجديد. إن تعذّر الاستبدال سيبقى الملف الموثّق في مسار معروض لتشغيله يدويًا بعد إغلاق التطبيق.",
                    $"Repository: {repo}\nRelease: {displayTag} (current {currentVersion})\n{publisherLine}\n{assetName} downloaded and its SHA-256 matches SHA256SUMS. On approval the app will close, replace its current executable with the verified one, and reopen as the new version. If replacement is impossible, the verified file stays at a shown path to run manually after closing the app."),
                () =>
                {
                    if (UpdateGateBlocked()
                        || LiveSession is not null)
                    {
                        // Refused for now, retryable later: the
                        // lock, download folder, and offered tag
                        // are all released, so a fresh explicit
                        // check offers the release again.
                        bool gated = UpdateGateBlocked();
                        _updateFileLock?.Dispose(); _updateFileLock = null;
                        _updateOfferedTag = null;
                        CleanupUpdateDir(verifiedDir);
                        Ui.Info(this, L.T("رُفض التشغيل", "Launch refused"),
                            gated
                                ? L.T("بوابة القراءة فقط/المرساة قائمة؛ لا تحديث قبل قرارك. حُرّر التنزيل، وفحص صريح جديد يعيد عرض الإصدار.",
                                    "The read-only/anchor gate is pending; no update before your decision. The download was released; a fresh explicit check offers the release again.")
                                : L.T("بدأت جلسة حية؛ لا تحديث أثناءها. حُرّر التنزيل، وفحص صريح جديد بعد الجلسة يعيد عرض الإصدار.",
                                    "A live session started; no update during it. The download was released; a fresh explicit check after the session offers the release again."));
                        return;
                    }
                    // Re-verify from the held handle at the moment of launch.
                    string nowHash;
                    try
                    {
                        _updateFileLock!.Seek(0, SeekOrigin.Begin);
                        nowHash = Convert.ToHexString(
                            SHA256.HashData(_updateFileLock)).ToLowerInvariant();
                    }
                    catch { nowHash = ""; }
                    if (nowHash != verifiedHash)
                    {
                        _updateFileLock?.Dispose(); _updateFileLock = null;
                        _updateOfferedTag = null;
                        CleanupUpdateDir(verifiedDir);
                        Ui.Info(this, L.T("رُفض التشغيل", "Launch refused"),
                            L.T("تغيّرت بصمة الملف منذ التنزيل، فحُذف ولم يُشغَّل.",
                                "The file's hash changed since download, so it was deleted and not run."));
                        return;
                    }
                    InstallVerifiedUpdate(verifiedPath, verifiedDir, status);
                },
                onNo: () =>
                {
                    _updateFileLock?.Dispose(); _updateFileLock = null;
                    _updateOfferedTag = null;
                    CleanupUpdateDir(verifiedDir);
                    Store.State.UpdateDeclinedTag = tag;
                    Store.SaveSoon();
                    status.Text = Store.FutureVersion
                        ? L.T(
                            $"رفضت الإصدار {displayTag} ونُظّف مجلد التنزيل. الرفض لا يُحفظ في هذا الوضع، فقد يُعرض عليك عند فحص جديد.",
                            $"Release {displayTag} declined and the download folder cleaned up. The decline cannot be saved in this mode, so a new check may offer it again.")
                        : L.T(
                            $"رفضت الإصدار {displayTag} ونُظّف مجلد التنزيل. لن يُعرض عليك في كل فحص؛ فحص صريح جديد يعيده إن غيّرت رأيك.",
                            $"Release {displayTag} declined and the download folder cleaned up. It will not be re-offered on every check; an explicit new check brings it back if you change your mind.");
                });
        }
        catch (Exception ex)
        {
            if (updateDir is not null) CleanupUpdateDir(updateDir);
            // Clean message only: a raw exception message can
            // carry bidi/deceptive text from the network.
            status.Text = L.T("فشل فحص التحديثات (", "Update check failed (")
                + ex.GetType().Name + ").";
        }
    }

    /// <summary>Actual replacement: rename the running executable
    /// aside (Windows allows renaming a running image), move the
    /// verified download into its place, release the single-instance
    /// mutex, launch the new copy with a cleanup handoff, and shut
    /// down. Any failure rolls back or leaves the verified file at a
    /// shown path — never a launch into the mutex, never a claim of
    /// success that did not happen.</summary>
    private bool _updateHandoffDone;

    private async void InstallVerifiedUpdate(
        string verifiedPath, string verifiedDir, TextBlock status)
    {
        // From the very start of install: no tick, tray, or
        // hotkey starts a session or saves over the handoff,
        // and no new update check starts either.
        _updateInstalling = true;
        UpdateInProgress = true;
        Store.SuppressShutdownSave = true;
        _updateHandoffDone = false;
        FileStream? updateLock = null;
        string? updateLockPath = null;
        string? updateLockToken = null;
        System.Threading.Timer? lockHeartbeat = null;
        try
        {
            string? target = Environment.ProcessPath;
            if (target is not null)
            {
                // Cross-account update lock beside the target:
                // another account updating the same exe cannot
                // overwrite this journal or race the swap.
                updateLockPath = Path.Combine(
                    Path.GetDirectoryName(target)!,
                    "." + Path.GetFileName(target) + ".update-lock");
                // The lock is the held handle, never a
                // delete/recreate race: CreateNew first, and
                // an existing file is taken over only by
                // opening it exclusively (FileShare.None),
                // which succeeds only when no live owner
                // holds it. IOException is caught on every
                // attempt and fails closed.
                for (int attempt = 0; attempt < 2
                     && updateLock is null; attempt++)
                {
                    FileStream? candidate = null;
                    try
                    {
                        try
                        {
                            candidate = new FileStream(
                                updateLockPath, FileMode.CreateNew,
                                FileAccess.Write, FileShare.Read);
                            // Authenticated Users may take the
                            // lock over after a crash; while it
                            // is held, sharing (no write/delete)
                            // still bars every other account.
                            if (OperatingSystem.IsWindows())
                                try
                                {
                                    var security =
                                        new System.Security.AccessControl.FileSecurity();
                                    security.SetAccessRuleProtection(true, false);
                                    security.AddAccessRule(
                                        new System.Security.AccessControl.FileSystemAccessRule(
                                            new System.Security.Principal.SecurityIdentifier("S-1-5-11"),
                                            System.Security.AccessControl.FileSystemRights.Modify,
                                            System.Security.AccessControl.AccessControlType.Allow));
                                    new FileInfo(updateLockPath)
                                        .SetAccessControl(security);
                                }
                                catch { /* takeover may fail closed */ }
                        }
                        catch (IOException)
                        {
                            if ((File.GetAttributes(updateLockPath)
                                    & FileAttributes.ReparsePoint) != 0)
                                throw;
                            candidate = new FileStream(
                                updateLockPath, FileMode.Open,
                                FileAccess.ReadWrite,
                                FileShare.None);
                            candidate.SetLength(0);
                        }
                        updateLockToken = Guid.NewGuid()
                            .ToString("N");
                        string quotedUser = "\""
                            + Environment.UserName
                                .Replace("\\", "\\\\")
                                .Replace("\"", "\\\"") + "\"";
                        byte[] owner = Encoding.UTF8.GetBytes(
                            updateLockToken + " "
                            + Environment.ProcessId + " "
                            + quotedUser + " "
                            + DateTime.UtcNow.ToString("o"));
                        candidate.Write(owner, 0, owner.Length);
                        candidate.Flush(flushToDisk: true);
                        updateLock = candidate;
                        candidate = null;
                    }
                    catch (IOException)
                    {
                        candidate?.Dispose();
                        updateLock = null;
                        updateLockToken = null;
                    }
                    catch (UnauthorizedAccessException)
                    {
                        candidate?.Dispose();
                        throw;
                    }
                }
                if (updateLock is null)
                {
                    _updateFileLock?.Dispose(); _updateFileLock = null;
                    _updateOfferedTag = null;
                    Ui.Info(this, L.T("تحديث جارٍ", "Update in progress"),
                        L.T("حساب ويندوز آخر يحدّث هذا الملف التنفيذي الآن، فلم يُستبدل شيء. انتظر انتهاءه ثم أعد الفحص.",
                            "Another Windows account is updating this executable now, so nothing was replaced. Wait for it to finish, then check again."));
                    return;
                }
            }
            // Heartbeat: touch the lock mtime every minute
            // while this install lives, so cleanup on any
            // account can tell a live update from a crashed
            // owner's leftover however long the install takes.
            if (updateLock is not null)
            {
                // Heartbeat through the held handle, never
                // the path: a replaced/symlinked path file
                // must not be touched instead of the lock.
                var heartbeatHandle = updateLock.SafeFileHandle;
                lockHeartbeat = new System.Threading.Timer(_ =>
                {
                    try
                    {
                        UpdateLockHeartbeat.Touch(
                            heartbeatHandle, DateTime.UtcNow);
                    }
                    catch { }
                }, null, TimeSpan.FromMinutes(1),
                    TimeSpan.FromMinutes(1));
            }
            await InstallVerifiedUpdateInner(
                verifiedPath, verifiedDir, status);
        }
        catch (UnauthorizedAccessException)
        {
            _updateFileLock?.Dispose(); _updateFileLock = null;
            _updateOfferedTag = null;
            Ui.Info(this, L.T("تحديث جارٍ", "Update in progress"),
                L.T("تعذّر أخذ قفل التحديث عبر الحسابات، فلم يُستبدل شيء.",
                    "The cross-account update lock could not be taken, so nothing was replaced."));
        }
        finally
        {
            lockHeartbeat?.Dispose();
            _updateInstalling = false;
            updateLock?.Dispose();
            try
            {
                // Delete only our own lock: ownership token
                // must still match, so a taken-over lock is
                // never deleted from under its new owner.
                if (updateLockPath is not null
                    && updateLockToken is not null
                    && File.Exists(updateLockPath)
                    && (File.GetAttributes(updateLockPath)
                        & FileAttributes.ReparsePoint) == 0
                    && ReadBoundedText(updateLockPath)
                        .StartsWith(updateLockToken,
                            StringComparison.Ordinal))
                    File.Delete(updateLockPath);
            }
            catch { }
            if (!_updateHandoffDone)
            {
                UpdateInProgress = false;
                Store.SuppressShutdownSave = false;
                IsEnabled = true;
            }
        }
    }

    private async System.Threading.Tasks.Task InstallVerifiedUpdateInner(
        string verifiedPath, string verifiedDir, TextBlock status)
    {
        string? target = Environment.ProcessPath;
        if (target is null || !target.EndsWith(".exe",
                StringComparison.OrdinalIgnoreCase)
            || !UpdateGate.IsSafeTargetExeName(
                Path.GetFileName(target)))
        {
            _updateFileLock?.Dispose(); _updateFileLock = null;
            _updateOfferedTag = null;
            Ui.Info(this, L.T("استبدال يدوي", "Manual replacement"),
                L.T($"تعذّرت معرفة مسار الملف التنفيذي الحالي، فلم يُستبدل شيء. الملف الموثّق باقٍ في:\n{verifiedPath}\nأغلق التطبيق ثم شغّله يدويًا أو انسخه فوق الملف الحالي.",
                    $"The current executable path is unknown, so nothing was replaced. The verified file remains at:\n{verifiedPath}\nClose the app, then run it manually or copy it over the current file."));
            return;
        }
        string targetDir = Path.GetDirectoryName(target)!;
        string suffix = Guid.NewGuid().ToString("N");
        string oldPath = target + ".old-" + suffix;
        string tempPath = Path.Combine(targetDir,
            "." + Path.GetFileName(target) + ".new-" + suffix + ".exe");
        string journalPath = Path.Combine(targetDir,
            "." + Path.GetFileName(target) + ".update-journal.json");
        // Independent ready suffix: never derivable from
        // the visible old/temp names.
        string readySuffix = Guid.NewGuid().ToString("N");
        string readyPath = Path.Combine(targetDir,
            "." + Path.GetFileName(target) + ".ready-"
            + readySuffix);
        string verifiedHash;
        try
        {
            _updateFileLock!.Seek(0, SeekOrigin.Begin);
            verifiedHash = Convert.ToHexString(
                SHA256.HashData(_updateFileLock)).ToLowerInvariant();
        }
        catch
        {
            _updateFileLock?.Dispose(); _updateFileLock = null;
            _updateOfferedTag = null;
            CleanupUpdateDir(verifiedDir);
            Ui.Info(this, L.T("رُفض التشغيل", "Launch refused"),
                L.T("تعذّرت إعادة التحقق من بصمة الملف، فلم يُستبدل شيء.",
                    "The file's hash could not be re-verified, so nothing was replaced."));
            return;
        }
        // Save clean state and drop blocking BEFORE replacement, so
        // no shutdown save can land after the new copy starts. A
        // failed save aborts the replacement, releases the file
        // lock and the offered tag, and the release can be offered
        // again on a fresh check.
        bool wasRunningBefore = Store.State.WasRunning;
        bool saved;
        try
        {
            CleanupBlockingSilent();
            Store.State.WasRunning = false;
            Store.State.LastSeenAt = Time.NowMs();
            Store.State.UpdateDeclinedTag = "";
            // FutureVersion-only gate: there is
            // nothing this build may save over newer data;
            // the update itself is the save path.
            saved = Store.FutureVersion
                    && !Store.DataDirSuspicious
                    && !Store.AnchorGatePending
                || Store.Save(allowWhileSuppressed: true);
        }
        catch { saved = false; }
        if (!saved)
        {
            Store.State.WasRunning = wasRunningBefore;
            Store.SuppressShutdownSave = false;
            Store.SaveSoon();
            _updateFileLock?.Dispose(); _updateFileLock = null;
            _updateOfferedTag = null;
            Ui.Info(this, L.T("تعذّر الحفظ قبل التحديث", "Save before update failed"),
                L.T($"لم يُحفظ حالتك الحالية ({Store.LastSaveError ?? "?"})، فلم يُستبدل الملف التنفيذي وبقي الإصدار الحالي يعمل وحُرّر قفل الملف ووسم العرض. الملف الموثّق باقٍ في:\n{verifiedPath}\nأصلح سبب فشل الكتابة ثم أعد الفحص وسيُعرض الإصدار من جديد.",
                    $"Your current state could not be saved ({Store.LastSaveError ?? "?"}), so the executable was not replaced, the current version keeps running, and the file lock and offered tag were released. The verified file remains at:\n{verifiedPath}\nFix the write failure and check again; the release will be offered anew."));
            return;
        }
        string oldHash;
        try { oldHash = UpdateGate.HashFile(target); }
        catch { oldHash = ""; }
        if (oldHash.Length != 64)
        {
            // No fingerprint of the current file: a swap whose
            // rollback cannot be verified never starts.
            Store.State.WasRunning = wasRunningBefore;
            Store.SuppressShutdownSave = false;
            Store.SaveSoon();
            _updateFileLock?.Dispose(); _updateFileLock = null;
            _updateOfferedTag = null;
            Ui.Info(this, L.T("رُفض التشغيل", "Launch refused"),
                L.T("تعذّرت بصمة الملف الحالي، فلم يُستبدل شيء حتى لا يكون الرجوع أعمى.",
                    "The current file could not be fingerprinted, so nothing was replaced rather than roll back blind."));
            return;
        }
        void WriteJournal(string phase)
        {
            var journal = new UpdateGate.UpdateJournal(
                Path.GetFileName(target), Path.GetFileName(oldPath),
                Path.GetFileName(tempPath), verifiedHash, phase)
            { OldSha256 = oldHash };
            AtomicFile.WriteNoFollow(journalPath,
                Encoding.UTF8.GetBytes(JsonSerializer.Serialize(journal,
                    new JsonSerializerOptions
                    {
                        PropertyNamingPolicy =
                            JsonNamingPolicy.CamelCase,
                    })));
        }
        FileStream? stagedLock = null;
        bool swapped = false;
        bool rollbackFailed = false;
        try
        {
            // Copy beside the target (never move across volumes from
            // LocalAppData, which would drop the target directory's
            // ACL for a weaker one), verify the hash there, and apply
            // the old file's ACL/owner before the atomic swap. The
            // staged file stays held open (read+delete share) from
            // hashing through both moves, so it cannot be swapped
            // between the hash check and File.Move.
            stagedLock = new FileStream(tempPath, FileMode.CreateNew,
                FileAccess.ReadWrite,
                FileShare.Read | FileShare.Delete);
            using (var src = new FileStream(verifiedPath, FileMode.Open,
                       FileAccess.Read, FileShare.Read))
            {
                src.CopyTo(stagedLock);
                stagedLock.Flush(flushToDisk: true);
            }
            stagedLock.Seek(0, SeekOrigin.Begin);
            string tempHash = Convert.ToHexString(
                SHA256.HashData(stagedLock)).ToLowerInvariant();
            if (tempHash != verifiedHash)
                throw new IOException("staged copy hash mismatch");
            try
            {
                var acl = new FileInfo(target).GetAccessControl();
                var daclOnly = new System.Security.AccessControl.FileSecurity();
                daclOnly.SetSecurityDescriptorSddlForm(
                    acl.GetSecurityDescriptorSddlForm(
                        System.Security.AccessControl.AccessControlSections.Access),
                    System.Security.AccessControl.AccessControlSections.Access);
                new FileInfo(tempPath).SetAccessControl(daclOnly);
                try { new FileInfo(tempPath).SetAccessControl(acl); }
                catch { /* owner preservation needs privilege */ }
            }
            catch { /* directory ACL stands */ }
            // Last-moment re-verification, immediately
            // before the journal and the swap: the staged
            // bytes still hash to the verified download and
            // the target is still the file whose fingerprint
            // the journal records. A target changed under
            // us aborts instead of being silently replaced
            // and later "rolled back" to a stranger.
            stagedLock.Seek(0, SeekOrigin.Begin);
            if (!string.Equals(Convert.ToHexString(
                        SHA256.HashData(stagedLock))
                    .ToLowerInvariant(),
                    verifiedHash,
                    StringComparison.OrdinalIgnoreCase)
                || !string.Equals(UpdateGate.HashFile(target),
                    oldHash, StringComparison.OrdinalIgnoreCase))
                throw new IOException(
                    "target or staged file changed before swap");
            _updateFileLock?.Dispose(); _updateFileLock = null;
            // Journal BEFORE the first move, flushed: a crash
            // between the two moves is recovered at next start
            // from this record (hash-decided, see App recovery).
            WriteJournal("prepared");
            // The staged lock is held through the replacement
            // (share read/delete), so the verified bytes cannot
            // be swapped between hashing and the move.
            // Atomic replacement: target is never missing; the
            // original lands at oldPath in the same operation.
            bool replaced = Native.ReplaceFileAtomic(
                target, tempPath, oldPath);
            stagedLock?.Dispose(); stagedLock = null;
            if (!replaced)
                throw new IOException("atomic replace failed");
            swapped = true;
            try { WriteJournal("swapped"); } catch { /* hashes decide */ }
            // The staged file's fingerprint is re-checked at its
            // final path before anything launches it.
            string finalHash = UpdateGate.HashFile(target);
            if (!string.Equals(finalHash,
                    verifiedHash, StringComparison.OrdinalIgnoreCase))
            {
                string failedSwap = target + ".old-"
                    + Guid.NewGuid().ToString("N");
                // Roll back only over the exact mismatched
                // file, from the exact old file: both
                // fingerprints re-verify first, and the
                // displaced file is deleted only when it is
                // still that mismatched file.
                bool restored = string.Equals(
                        UpdateGate.HashFile(oldPath), oldHash,
                        StringComparison.OrdinalIgnoreCase)
                    && string.Equals(
                        UpdateGate.HashFile(target), finalHash,
                        StringComparison.OrdinalIgnoreCase)
                    && Native.ReplaceFileAtomic(
                        target, oldPath, failedSwap);
                if (restored)
                {
                    swapped = false;
                    try
                    {
                        if (string.Equals(
                                UpdateGate.HashFile(failedSwap),
                                finalHash,
                                StringComparison
                                    .OrdinalIgnoreCase))
                            File.Delete(failedSwap);
                    }
                    catch { }
                    try { File.Delete(journalPath); } catch { }
                }
                else rollbackFailed = true;
                throw new IOException("final target hash mismatch");
            }
        }
        catch (Exception ex)
        {
            stagedLock?.Dispose(); stagedLock = null;
            Store.State.WasRunning = wasRunningBefore;
            Store.SuppressShutdownSave = false;
            Store.SaveSoon();
            _updateFileLock?.Dispose(); _updateFileLock = null;
            _updateOfferedTag = null;
            try { if (File.Exists(tempPath)) File.Delete(tempPath); }
            catch { /* best effort */ }
            // A prepared journal whose swap never landed is
            // this install's own record: remove it with the
            // failure report above, never abandon it silently
            // for the next start to puzzle over.
            if (!swapped)
                try { File.Delete(journalPath); } catch { }
            Ui.Info(this, L.T("تعذّر الاستبدال", "Replacement failed"),
                rollbackFailed
                    ? L.T($"استُبدل الملف لكن بصمته النهائية لم تطابق، وتعذّرت إعادة القديم تلقائيًا. أغلق التطبيق وأعد القديم يدويًا من:\n{oldPath}",
                        $"The file was replaced but its final hash did not match, and the old one could not be restored automatically. Close the app and restore the old file manually from:\n{oldPath}")
                    : swapped
                    ? L.T($"استُبدل الملف التنفيذي ثم حدث خطأ ({ex.GetType().Name}) قبل الإطلاق. الملف القديم باقٍ في:\n{oldPath}",
                        $"The executable was replaced, then an error ({ex.GetType().Name}) stopped the launch. The old file remains at:\n{oldPath}")
                    : L.T($"لم يُستبدل الملف التنفيذي ({ex.GetType().Name})، وبقي الإصدار الحالي كما هو. الملف الموثّق باقٍ في:\n{verifiedPath}\nأغلق التطبيق وانسخه فوق الملف الحالي يدويًا إن أردت.",
                        $"The executable was not replaced ({ex.GetType().Name}); the current version stands. The verified file remains at:\n{verifiedPath}\nClose the app and copy it over the current file manually if you want."));
            return;
        }
        // Launch the new copy, then prove it started via its ready
        // file (written after it holds the mutex, loads, and shows
        // its window). The visible launcher exiting early proves
        // nothing when elevated: an admin launcher hands off to an
        // elevated child, so only the ready file counts, and a
        // timeout re-acquires the mutex to decide rollback vs a
        // live-but-slow child.
        // Planted ready: refuse/delete before launch under
        // the update lock; pre-existing proof never counts.
        bool readyExistedBeforeLaunch = File.Exists(readyPath);
        if (readyExistedBeforeLaunch)
        {
            try { File.Delete(readyPath); } catch { }
            readyExistedBeforeLaunch = File.Exists(readyPath);
        }
        // Hold the verified target open (share-read: no
        // write or delete by anyone else) from here through
        // launch, so the bytes hashed above are the bytes
        // that run. Released before any rollback move.
        FileStream? targetLock = null;
        try
        {
            targetLock = new FileStream(target, FileMode.Open,
                FileAccess.Read, FileShare.Read);
            if (!string.Equals(Convert.ToHexString(
                        SHA256.HashData(targetLock))
                    .ToLowerInvariant(), verifiedHash,
                    StringComparison.OrdinalIgnoreCase))
            {
                targetLock.Dispose();
                targetLock = null;
            }
        }
        catch { targetLock = null; }
        DateTime launchUtc = DateTime.UtcNow;
        Process? child = null;
        string? launchError = null;
        UpdateInProgress = true;
        IsEnabled = false;
        try
        {
            // No held handle (a scanner held it first):
            // re-verify at the launch moment and refuse to
            // run anything but the verified bytes.
            if (targetLock is null
                && !string.Equals(UpdateGate.HashFile(target),
                    verifiedHash,
                    StringComparison.OrdinalIgnoreCase))
                throw new IOException(
                    "target changed before launch");
            child = Native.LaunchUnelevated(target,
                $"--after-update \"{oldPath}\" \"{verifiedDir}\" --update-ready \"{readyPath}\"");
            if (child is null) launchError = "launch returned nothing";
        }
        catch (Exception ex) { launchError = ex.GetType().Name; }
        bool ready = false;
        if (launchError is null)
        {
            // Non-admin early exit while we still hold the mutex is
            // a plain failure: roll back without releasing anything.
            bool exitedEarly = false;
            try { exitedEarly = child!.WaitForExit(750); } catch { }
            if (exitedEarly && !Native.IsAdmin()
                && !File.Exists(readyPath))
                launchError = "new copy exited immediately";
            else
            {
                App.ReleaseSingleInstanceForUpdate();
                for (int i = 0; i < 240 && !ready; i++)
                {
                    // Ready means the documented content: the
                    // verified hash and this update's suffix.
                    try
                    {
                        if (File.Exists(readyPath)
                            && UpdateGate.IsReadyProof(
                                readyExistedBeforeLaunch,
                                UpdateGate.IsValidReadyContent(
                                    StrictUtf8.GetString(
                                        AtomicFile.ReadAllBytesCapped(
                                            readyPath,
                                            UpdateGate.MaxReadyBytes)),
                                    verifiedHash, readySuffix),
                                File.GetLastWriteTimeUtc(readyPath),
                                launchUtc))
                            ready = true;
                    }
                    catch { /* not ready yet */ }
                    if (!ready)
                        await System.Threading.Tasks.Task.Delay(250);
                }
            }
        }
        try { child?.Dispose(); } catch { }
        if (ready)
        {
            targetLock?.Dispose();
            IsEnabled = true;
            try { File.Delete(readyPath); } catch { }
            // The journal stays: the child deletes it after
            // the verified --after-update cleanup it authorises.
            _updateHandoffDone = true;
            Store.SuppressShutdownSave = true;
            status.Text = L.T("يُعاد فتح التطبيق بالإصدار الجديد…",
                "Reopening as the new version…");
            System.Windows.Application.Current.Shutdown();
            return;
        }
        // No ready proof. If we can re-acquire the mutex, no child
        // owns it: roll the old executable back. If we cannot, a
        // child is alive (slow or elevated) and owns the instance:
        // this copy must leave; the journal stays for its cleanup.
        bool reacquired = App.TryReacquireSingleInstance();
        if (!reacquired && launchError is null)
        {
            targetLock?.Dispose();
            IsEnabled = true;
            _updateHandoffDone = true;
            Store.SuppressShutdownSave = true;
            System.Windows.Application.Current.Shutdown();
            return;
        }
        UpdateInProgress = false;
        IsEnabled = true;
        Store.State.WasRunning = wasRunningBefore;
        Store.SuppressShutdownSave = false;
        Store.SaveSoon();
        string failedPath = target + ".old-" + Guid.NewGuid().ToString("N");
        bool rolledBack = false;
        targetLock?.Dispose();
        try
        {
            // Atomic rollback too: no missing-target window.
            // Only over the verified new file and only from
            // the verified old file; a target changed by
            // someone else is never overwritten or deleted.
            if (!string.Equals(UpdateGate.HashFile(target),
                    verifiedHash,
                    StringComparison.OrdinalIgnoreCase)
                || !string.Equals(UpdateGate.HashFile(oldPath),
                    oldHash, StringComparison.OrdinalIgnoreCase))
                throw new IOException(
                    "rollback fingerprints do not verify");
            rolledBack = Native.ReplaceFileAtomic(
                target, oldPath, failedPath);
            if (!rolledBack) throw new IOException("rollback failed");
            try
            {
                if (string.Equals(
                        UpdateGate.HashFile(failedPath),
                        verifiedHash,
                        StringComparison.OrdinalIgnoreCase))
                    File.Delete(failedPath);
            }
            catch { }
            try { File.Delete(journalPath); } catch { }
            try { File.Delete(readyPath); } catch { }
        }
        catch { /* reported below either way */ }
        _updateOfferedTag = null;
        Ui.Info(this, L.T("تعذّر فتح الإصدار الجديد", "New version did not start"),
            rolledBack
                ? L.T($"استُبدل الملف لكن الإصدار الجديد لم يثبت بدءه ({launchError ?? "no ready signal"}), فأُعيد الملف القديم مكانه وبقيت هذه النسخة تعمل. الملف الموثّق باقٍ في:\n{verifiedPath}",
                    $"The file was replaced but the new version never proved it started ({launchError ?? "no ready signal"}), so the old executable was restored and this copy keeps running. The verified file remains at:\n{verifiedPath}")
                : L.T($"استُبدل الملف لكن الإصدار الجديد لم يثبت بدءه ({launchError ?? "no ready signal"}) وتعذّرت إعادة القديم تلقائيًا. أغلق التطبيق وافتح يدويًا:\n{target}",
                    $"The file was replaced but the new version never proved it started ({launchError ?? "no ready signal"}) and the old one could not be restored automatically. Close the app and open manually:\n{target}"));
    }

    /// <summary>One header verdict for every update
    /// response: framing, the strict Content-Type for its
    /// kind, and identity encoding only. We never asked
    /// for gzip, so no gzip body — empty or not — is ever
    /// read as update content.</summary>
    private static bool UpdateHeadersOk(
        System.Net.Http.HttpResponseMessage response,
        string kind) =>
        HeaderBlockOk(response)
        && AiGuard.IsValidResponseFraming(
            HeaderValues(response, "Content-Length"),
            HeaderValues(response, "Transfer-Encoding"),
            response.TrailingHeaders.Select(h => h.Key),
            (int)response.StatusCode)
        && AiGuard.IsValidUpdateContentType(
            response.Headers.Concat(response.Content.Headers)
                .Select(h => (h.Key, h.Value)), kind)
        && AiGuard.IsIdentityEncoding(
            response.Content.Headers.ContentEncoding);

    private static IEnumerable<string> HeaderValues(
        System.Net.Http.HttpResponseMessage response, string name)
    {
        // Both header collections: a duplicate hiding in
        // content headers beside the response header is
        // still a duplicate framing field.
        var all = new List<string>();
        if (response.Headers.TryGetValues(name, out var values))
            all.AddRange(values);
        if (response.Content.Headers.TryGetValues(name,
                out var contentValues))
            all.AddRange(contentValues);
        return all;
    }

    /// <summary>Trailers only exist after the body is read:
    /// recheck framing then, before the body is parsed or
    /// trusted. The pre-body check still guards length and
    /// transfer encoding.</summary>
    private static bool HeaderBlockOk(
        System.Net.Http.HttpResponseMessage response) =>
        AiGuard.IsValidHeaderBlock(
            response.Headers.Concat(response.Content.Headers)
                .Select(h => (h.Key, h.Value)));

    private static void ThrowIfForbiddenTrailers(
        System.Net.Http.HttpResponseMessage response)
    {
        if (!HeaderBlockOk(response)
            || !AiGuard.IsValidTrailerPairs(
                response.TrailingHeaders
                    .Select(h => (h.Key, h.Value)))
            || !AiGuard.IsValidResponseFraming(
                HeaderValues(response, "Content-Length"),
                HeaderValues(response, "Transfer-Encoding"),
                response.TrailingHeaders.Select(h => h.Key)))
            throw new InvalidDataException(
                "Update response trailers are not allowed.");
    }

    /// <summary>Bounded lock-file read: a planted huge lock
    /// file is never read whole.</summary>
    private static string ReadBoundedText(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists || info.Length > 4096) return "";
        return File.ReadAllText(path);
    }

    private static void CleanupUpdateDir(string dir)
    {
        // Only our exact updates/<32hex> folder, never a junction.
        try
        {
            string root = Path.Combine(
                Environment.GetFolderPath(
                    Environment.SpecialFolder.LocalApplicationData),
                "DjnProctor", "updates");
            if (UpdateGate.IsUpdateDirUnder(root, dir)
                && Directory.Exists(dir)
                && !AtomicFile.HasReparseAncestor(
                    Path.Combine(dir, "x"))
                && (File.GetAttributes(dir)
                    & FileAttributes.ReparsePoint) == 0)
                // Never follows a nested junction/symlink.
                UpdateGate.DeleteTreeSafely(dir);
        }
        catch { /* best effort */ }
    }

}
