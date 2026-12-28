using System.Diagnostics;
using System.Media;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Threading;
using DjnProctor.Core;
using Validation = DjnProctor.Core.Validation;

namespace DjnProctor.App;

public sealed partial class MainWindow : Window
{
    internal readonly Store Store;
    private readonly ScrollViewer _content = new() { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
    private readonly StackPanel _nav = new() { Orientation = Orientation.Vertical, Margin = new Thickness(10) };
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private long _lastTickTimestamp = Stopwatch.GetTimestamp();
    private DateTime _lastWall = DateTime.UtcNow;
    private long _lastTickMs = Time.NowMs();
    private long _tickCount;
    private long _shutdownPendingMs;
    private string? _outcomeShownFor;
    private bool _hostsRemovalRecorded;
    private System.Windows.Forms.NotifyIcon? _tray;
    private readonly List<OverlayWindow> _overlays = new();
    private readonly List<int> _registeredHotkeys = new();
    private TextBlock? _hotkeyLabel;
    private long _driftWallAnchorMs;
    private long _driftMonoAnchorMs;
    private string _lastBlockedKey = "";
    private long _lastAttemptAt;
    private string _overlayScreenKey = "";
    private Func<UIElement>? _currentPage;
    private readonly bool _hostsRecovered;
    private readonly bool _hostsRecoveryFailed;
    private readonly bool _legacyHostsSection;
    private volatile bool _sessionEnding;
    private long _sessionEndingAtMs;
    // Hosts file work runs on a serialized background chain,
    // never on the UI thread and never as a modal dialog.
    private readonly object _hostsChainLock = new();
    private System.Threading.Tasks.Task _hostsChain =
        System.Threading.Tasks.Task.CompletedTask;

    private System.Threading.Tasks.Task EnqueueHosts(
        Func<System.Threading.Tasks.Task> work)
    {
        lock (_hostsChainLock)
        {
            _hostsChain = _hostsChain.ContinueWith(
                async _ =>
                {
                    try { await work(); }
                    catch { /* hosts work reports, never crashes */ }
                },
                System.Threading.Tasks.TaskScheduler.Default)
                .Unwrap();
            return _hostsChain;
        }
    }

    /// <summary>Hosts cleanup through the same serialized chain,
    /// waited on with a bound (shutdown/close): never a direct
    /// side channel racing an in-flight apply. The work itself
    /// must not touch the Dispatcher or Store.</summary>
    private bool EnqueueHostsAndWait(
        Func<System.Threading.Tasks.Task> work, int timeoutMs = 8000,
        Action? onLateCompletion = null)
    {
        // One total budget for chain wait + mutex wait +
        // transform: the caller never waits past it, and a
        // timed-out item's callback re-checks Suppress /
        // update before touching Store when it lands.
        try
        {
            var task = EnqueueHosts(work);
            var dispatcher = System.Windows.Threading.Dispatcher
                .FromThread(
                    System.Threading.Thread.CurrentThread);
            if (dispatcher is not null
                && !dispatcher.HasShutdownStarted
                && !dispatcher.HasShutdownFinished)
            {
                // Pump the dispatcher while waiting: an
                // earlier chain item may be awaiting
                // Dispatcher.InvokeAsync, and a plain Wait
                // on this thread would deadlock the chain
                // until the timeout at shutdown.
                var frame = new System.Windows.Threading
                    .DispatcherFrame();
                task.ContinueWith(_ => frame.Continue = false,
                    System.Threading.Tasks.TaskScheduler
                        .Default);
                using var timer = new System.Threading.Timer(
                    _ => dispatcher.BeginInvoke(
                        () => frame.Continue = false),
                    null, timeoutMs,
                    System.Threading.Timeout.Infinite);
                System.Windows.Threading.Dispatcher
                    .PushFrame(frame);
                if (!task.IsCompleted
                    && onLateCompletion is not null)
                    // Timed out: the work still lands on the
                    // chain, and its result reconciles on the
                    // Dispatcher instead of being lost.
                    task.ContinueWith(_ =>
                        dispatcher.BeginInvoke(onLateCompletion),
                        System.Threading.Tasks.TaskScheduler
                            .Default);
                return task.IsCompletedSuccessfully;
            }
            bool waited = task.Wait(timeoutMs);
            if (!waited && onLateCompletion is not null)
                task.ContinueWith(_ =>
                {
                    try
                    {
                        var d = System.Windows.Application
                            .Current?.Dispatcher;
                        if (d is not null
                            && !d.HasShutdownStarted)
                            d.BeginInvoke(onLateCompletion);
                    }
                    catch { }
                }, System.Threading.Tasks.TaskScheduler.Default);
            return waited;
        }
        catch { return false; }
    }

    private bool HostsCallbackSuppressed() =>
        _sessionEnding || UpdateInProgress
        || Store.SuppressShutdownSave || Store.Gated;

    // Snapshots for the session-ending timeout path, which runs
    // off the UI thread and must never touch Store.State.
    private volatile string _hostsTokenSnapshot = "";
    private volatile string[] _hostsDomainsSnapshot =
        Array.Empty<string>();
    private long _shutdownCleanupAtMs;
    private bool _shutdownSaveDone;

    private void SnapshotHostsRecord()
    {
        _hostsTokenSnapshot = Store.State.HostsToken;
        _hostsDomainsSnapshot =
            Store.State.HostsAppliedDomains.ToArray();
    }

    /// <summary>True once per shutdown window: OnSessionEnding
    /// then OnClosing must not repeat cleanup/save.</summary>
    private bool ClaimShutdownCleanup()
    {
        // Monotonic clock, CAS-claimed: a wall-clock jump
        // cannot reopen or close the shutdown window, and
        // exactly one caller claims it.
        long now = Environment.TickCount64;
        while (true)
        {
            long last = System.Threading.Interlocked.Read(
                ref _shutdownCleanupAtMs);
            if (last > 0 && now - last < 10_000) return false;
            if (System.Threading.Interlocked.CompareExchange(
                    ref _shutdownCleanupAtMs, now, last) == last)
                return true;
        }
    }

    /// <summary>Releases a shutdown claim whose cleanup
    /// failed/timed out, so OnClosing can retry it instead
    /// of the window claim stranding cleanup for 10s.</summary>
    private void ReleaseShutdownClaim() =>
        System.Threading.Interlocked.Exchange(
            ref _shutdownCleanupAtMs, 0);

    private bool _systemEventsDetached;
    private void DetachSystemEvents()
    {
        if (_systemEventsDetached) return;
        _systemEventsDetached = true;
        Microsoft.Win32.SystemEvents.DisplaySettingsChanged
            -= OnDisplayChanged;
        Microsoft.Win32.SystemEvents.SessionEnding
            -= OnSessionEnding;
        Microsoft.Win32.SystemEvents.PowerModeChanged
            -= OnPowerModeChanged;
        Microsoft.Win32.SystemEvents.SessionSwitch
            -= OnSessionSwitch;
        // Detach resets the transient state it owns: the
        // tick timer stops and a stale session-ending flag
        // never suppresses dialogs in a later life.
        _timer.Stop();
        _sessionEnding = false;
        System.Threading.Interlocked.Exchange(
            ref _sessionEndingAtMs, 0);
        Ui.SuppressDialogs = false;
        _hostsCheckInFlight = false;
    }
    /// <summary>While the verified update's new copy is proving
    /// itself, the old window is disabled and closing it is never
    /// cancelled by a live session: the update owns the handoff
    /// and this copy must not save over the new one.</summary>
    internal bool UpdateInProgress { get; set; }
    private long _suspendedAtMs;
    private long _suspendedTickMs;
    private bool _tickInFlight;
    private bool _hostsCheckInFlight;
    private DateTime _lastMaterialiseDay = DateTime.MinValue;
    private string _lastTimeZoneId = "";

    public MainWindow(Store store, bool hostsRecovered,
        bool hostsRecoveryFailed = false, bool legacyHostsSection = false,
        bool updateReadyMode = false)
    {
        Store = store; _hostsRecovered = hostsRecovered;
        // Proving itself to the updating parent: no tick work,
        // tray/hotkey session start, or save until ready.
        UpdateInProgress = updateReadyMode;
        _hostsRecoveryFailed = hostsRecoveryFailed;
        _legacyHostsSection = legacyHostsSection;
        _driftWallAnchorMs = Time.NowMs();
        _driftMonoAnchorMs = _clock.ElapsedMilliseconds;
        Title = "Djn Proctor — المراقب";
        var work = SystemParameters.WorkArea;
        MinWidth = WindowGeometry.FitFloor(860, work.Width, 16);
        MinHeight = WindowGeometry.FitFloor(560, work.Height, 16);
        Width = WindowGeometry.FitSize(1080, MinWidth, work.Width, 16);
        Height = WindowGeometry.FitSize(740, MinHeight, work.Height, 16);
        Background = Ui.Bg;
        FlowDirection = L.Ar ? System.Windows.FlowDirection.RightToLeft : System.Windows.FlowDirection.LeftToRight;
        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(228) });
        grid.ColumnDefinitions.Add(new ColumnDefinition());
        var navBorder = new Border { Background = Ui.Panel, Child = _nav };
        Grid.SetColumn(navBorder, 0); Grid.SetColumn(_content, 1);
        _content.Padding = new Thickness(22);
        grid.Children.Add(navBorder); grid.Children.Add(_content);
        Content = grid;
        BuildNav();
        SetupTray();
        if (!Store.Gated && !updateReadyMode)
        {
            MaterialiseSchedules();
            DetectRestart();
            Store.Save();
            // Crash recovery for the toast setting: if a previous run
            // changed it and no session is live now, put it back.
            if (LiveSession is null) Store.RestoreToastsAboveLock();
            SweepExpiredCodes();
            // Killed mid-session: the session is still live, so its
            // blocking (hosts + toast setting) is reapplied at once
            // instead of leaving the resumed session unblocked.
            if (LiveSession is { } resumed) ApplyBlocking(resumed);
        }
        Microsoft.Win32.SystemEvents.DisplaySettingsChanged += OnDisplayChanged;
        Microsoft.Win32.SystemEvents.SessionEnding += OnSessionEnding;
        Microsoft.Win32.SystemEvents.PowerModeChanged += OnPowerModeChanged;
        Microsoft.Win32.SystemEvents.SessionSwitch += OnSessionSwitch;
        SnapshotHostsRecord();
        _timer.Tick += (_, _) => Tick();
        _timer.Start();
        SourceInitialized += (_, _) => RegisterHotkeys();
        Closing += OnClosing;
        if (Store.ReadOnly
            || (Store.AnchorGatePending && Store.ChainBroken))
            Show(RecoveryPage);
        else if (!Store.State.Onboarded && !Store.Gated) Show(OnboardingPage);
        else Show(DashboardPage);
        // No modal dialog from the constructor, before Show:
        // startup notices queue in order once the window is up.
        Loaded += (_, _) =>
        {
            EnsureWindowOnScreen();
            Dispatcher.BeginInvoke(ShowStartupDialogs);
        };
    }

    private bool _startupDialogsShown;
    private void ShowStartupDialogs()
    {
        if (_startupDialogsShown) return;
        _startupDialogsShown = true;
        if (Store.ChainBroken)
            Ui.Info(this, L.T("تنبيه نزاهة", "Integrity notice"),
                L.T("سلسلة بصمات سجل الأحداث مكسورة. لم تُصلح بصمت؛ السجل كما هو، والعبث ظاهر فيه.",
                    "The event log hash chain is broken. It was not silently repaired; the log stands as it is, and tampering is visible in it."));
        if (Store.RecoveredFromBackup)
            Ui.Info(this, L.T("استرداد البيانات", "Data recovery"),
                Store.MainQuarantined
                    ? L.T("ملف البيانات الرئيسي تالف، فحُجر كما هو واستُخدمت النسخة الاحتياطية.", "The main data file was corrupt, so it was quarantined untouched and the backup copy was used.")
                    : L.T("ملف البيانات الرئيسي تالف فاستُخدمت النسخة الاحتياطية، والملف التالف باقٍ في مكانه لم يُحجر بعد (بوابة قائمة أو تعذّر النقل).", "The main data file was corrupt so the backup copy was used; the corrupt file still stands in place, not yet quarantined (a gate stands or the move failed)."));
        if (Store.LoadWarning != null
            && Store.LoadWarning != "main-corrupt-backup-used")
            Ui.Info(this, L.T("استرداد البيانات", "Data recovery"), Store.LoadWarning switch
            {
                "anchor-mismatch" => L.T("مرساة النزاهة لا تطابق السجل: حُذف ذيل السجل أو رُجّع ملف البيانات لنسخة أقدم، أو تضررت المرساة. سُجّل البلاغ في السجل نفسه ولم يُصلح بصمت.", "The integrity anchor does not match the log: the log tail was truncated, the data file was rolled back, or the anchor was damaged. The report is recorded in the log itself and was not silently repaired."),
                "anchor-gate" => L.T("مرساة النزاهة مفقودة أو لا تطابق السجل، أو حُذفت البيانات وبقيت المرساة. لن يُحفظ شيء ولن تُدوَّر النسخة الاحتياطية قبل إقرارك الصريح في الحوار التالي.", "The integrity anchor is missing or does not match the log, or the data was deleted while the anchor remains. Nothing will be saved and the backup will not rotate before your explicit acknowledgement in the next dialog."),
                "future-version-readonly" => L.T("بياناتك كتبها إصدار أحدث من المراقب. هذا الإصدار يفتحها للقراءة فقط: لا تُحجر ولا تُستبدل ولا تُجرد حقولها الجديدة. حدّث التطبيق للعمل عليها.", "Your data was written by a newer version of the proctor. This build opens it read-only: it is not quarantined, not replaced, and its new fields are not stripped. Update the app to work with it."),
                "data-dir-reparse" => L.T("مجلد البيانات أو أحد ملفاته الحساسة رابط/وصلة (junction/symlink)، فلم يُقرأ عبره ولم يُكتب شيء. أزل الرابط يدويًا ثم أعد الفتح.", "The data directory or one of its sensitive files is a junction/symlink, so nothing was read through it and nothing was written. Remove the link manually, then reopen."),
                "data-dir-write-others" => L.T("صلاحيات مجلد البيانات تمنح حسابات أخرى كتابة/حذفًا، فلم يُقرأ ولم يُكتب شيء حمايةً لبياناتك. أصلح الصلاحيات يدويًا ثم أعد الفتح.", "The data folder grants other accounts write/delete access, so nothing was read or written, to protect your data. Fix the permissions manually, then reopen."),
                "data-dir-foreign-owner" => L.T("مالك مجلد البيانات حساب آخر، فلم يُقرأ ولم يُكتب شيء. انقل الملكية لحسابك يدويًا ثم أعد الفتح.", "The data folder is owned by another account, so nothing was read or written. Take ownership for your account manually, then reopen."),
                "data-dir-null-dacl" => L.T("قائمة صلاحيات مجلد البيانات فارغة (تمنح الجميع كل شيء)، فلم يُقرأ ولم يُكتب شيء. أصلح الصلاحيات يدويًا ثم أعد الفتح.", "The data folder's permission list is empty (granting everyone everything), so nothing was read or written. Fix the permissions manually, then reopen."),
                "data-dir-broken-data-dir" => L.T("مجلد البيانات مكسور الشكل (ملف حيث يجب مجلد، أو مجلد حيث يجب ملف)، فلم يُقرأ ولم يُكتب شيء. أصلح الشكل يدويًا ثم أعد الفتح.", "The data folder shape is broken (a file where a folder must be, or a folder where a file must be), so nothing was read or written. Fix the shape manually, then reopen."),
                "data-dir-owner-unreadable" => L.T("تعذّرت قراءة مالك مجلد البيانات، فلم يُقرأ ولم يُكتب شيء. تحقق من الملكية والصلاحيات يدويًا ثم أعد الفتح.", "The data folder's owner could not be read, so nothing was read or written. Check ownership and permissions manually, then reopen."),
                _ when Store.LoadWarning.StartsWith("data-dir-", StringComparison.Ordinal) => L.T($"صلاحيات أو مالك مجلد البيانات أو ما فوقه أو ملف التطبيق تمنع العمل الآمن ({Store.LoadWarning})، فلم يُقرأ ولم يُكتب شيء. أصلح الصلاحيات/الملكية يدويًا ثم أعد الفتح.", $"Permissions or ownership of the data folder, an ancestor, or the app file prevent safe work ({Store.LoadWarning}), so nothing was read or written. Fix permissions/ownership manually, then reopen."),
                _ => L.T("تعذّرت قراءة البيانات والنسخة الاحتياطية. الملفان في مكانهما دون مساس، والتطبيق للقراءة فقط حتى تختار صراحة: بداية جديدة أو استيراد نسخة، وعندها فقط يُحجران بأسماء مؤرخة.", "Neither the data nor its backup could be read. Both files stand untouched where they are, and the app is read-only until you explicitly choose a fresh start or a backup import; only then are they quarantined under dated names."),
            });
        if (Store.DataDirWarning is { } aclWarn)
            Ui.Info(this, L.T("صلاحيات مجلد البيانات", "Data folder permissions"),
                aclWarn switch
                {
                    "read-others" => L.T("حسابات أو مجموعات أخرى تستطيع قراءة ملفات البيانات المشفرة. التطبيق يعمل كالمعتاد لأن المحتوى مشفر بمفتاح حسابك، لكن تضييق الصلاحيات أفضل إن استطعت.", "Other accounts or groups can read the encrypted data files. The app keeps working because the content is encrypted with your account key, but tightening permissions is better if you can."),
                    "acl-unreadable" => L.T("تعذّرت قراءة صلاحيات مجلد البيانات (قرص بلا صلاحيات مثل FAT32، أو مجلد شبكة/محوّل). التطبيق يعمل كالمعتاد والمحتوى مشفر بمفتاح حسابك.", "The data folder's permissions could not be read (a no-ACL volume such as FAT32, or a network/redirected folder). The app keeps working and the content is encrypted with your account key."),
                    _ => L.T("صلاحيات مجلد البيانات على قرص شبكة أو بلا ACL أو مجلد مشترك، فلا يمكن تضييقها من هنا. التطبيق يعمل كالمعتاد والمحتوى مشفر بمفتاح حسابك.", "The data folder sits on a network/no-ACL/shared volume, so its permissions cannot be tightened from here. The app keeps working and the content is encrypted with your account key."),
                });
        if (Store.AnchorGatePending && Store.ChainBroken)
            // Acknowledgement would seal over a broken chain
            // and always refuses: the exit is the
            // recovery page, not a doomed confirm.
            Show(RecoveryPage);
        else if (Store.AnchorGatePending)
            Ui.Confirm(this, L.T("إقرار صريح مطلوب", "Explicit acknowledgement required"),
                L.T("مرساة النزاهة لا تطابق السجل أو مفقودة. قد يكون ذيل السجل حُذف أو رُجّع ملف البيانات أو حُذفت البيانات. الإقرار يُسجَّل في المحضر، أو في سجل المرساة نفسه عند بلوغ سقف الأحداث، ويستأنف الحفظ من الحالة الحالية كما هي. التراجع يبقي التطبيق بلا حفظ.", "The integrity anchor is missing or does not match the log. The log tail may have been truncated, the data rolled back, or the data deleted. Acknowledging is recorded in the log, or in the anchor record itself at the event ceiling, and saving resumes from the current state as it stands. Going back keeps the app from saving anything."),
                () =>
                {
                    if (!Store.AcknowledgeAnchor())
                    {
                        if (Store.LastSaveError
                                == "anchor-ack-chain-broken")
                        {
                            Ui.Info(this, L.T("سلسلة مكسورة", "Broken chain"),
                                L.T("سلسلة البصمات نفسها مكسورة، فالإقرار مرفوض حتى لا يختم فوق الكسر. المخرج: استيراد نسخة أو بداية جديدة بعد الحجر من صفحة الاسترداد.",
                                    "The hash chain itself is broken, so acknowledgement is refused rather than sealing over the break. The exit is a backup import or a fresh start after quarantine, from the recovery page."));
                            Show(RecoveryPage);
                            return;
                        }
                        Ui.Info(this, L.T("تعذّر الحفظ", "Save failed"),
                            L.T("لم ينجح حفظ الإقرار، فبقيت البوابة كما هي ولم يُرفع شيء. أصلح سبب فشل الكتابة ثم أعد المحاولة.",
                                "The acknowledgement could not be saved, so the gate stays exactly as it was. Fix the write failure and try again."));
                        return;
                    }
                    ResumeAfterGate();
                    Refresh();
                });
        if (Store.AppStateCorrupt)
            Ui.Info(this, L.T("حالة التطبيق تالفة", "App state corrupt"),
                L.T("ملف حالة التطبيق (إعدادات الجهاز) تالف، فحُجرت نسخة منه ولم يُصفَّر بصمت. قد تحتاج إعادة ضبط خيارات hosts والتنبيهات، ورمز قسم hosts جديد. بيانات جلساتك المشفرة لم تُمس.", "The app-state file (device settings) is corrupt; a copy was quarantined and it was not silently zeroed. Hosts/toast options may need setting again, and the hosts section token is new. Your encrypted session data was not touched."));
        if (Store.AppStateRepaired)
            Ui.Info(this, L.T("حالة التطبيق أُصلحت بنيويًا", "App state structurally repaired"),
                L.T("ملف حالة التطبيق كان قابلًا للقراءة لكن بعض حقوله خارج الحدود، فأُعيدت داخلها وسُجّل ذلك هنا. هذا مختلف عن التلف الكامل: لم يُحجر شيء ولم تُفقد إعداداتك.",
                    "The app-state file was readable but some fields were out of bounds; they were brought back inside them. This is not full corruption: nothing was quarantined and your settings stand."));
        if (Store.OtherAccountSeen)
            Ui.Info(this, L.T("حساب ويندوز آخر", "Another Windows account"),
                L.T($"حساب ويندوز آخر ({Store.OtherAccountName ?? "?"}) شغّل المراقب على هذا الجهاز من قبل. لكل حساب بياناته ومفاتيحه المنفصلة تمامًا؛ ما تراه الآن هو بيانات حسابك الحالي فقط."
                    + (Native.IsAdmin()
                        ? " تنبيه: أنت تشغّل كمسؤول الآن، فالبيانات ومفاتيح DPAPI المعروضة هي ملف هذا الحساب الإداري، لا حسابك المعتاد."
                        : ""),
                    $"Another Windows account ({Store.OtherAccountName ?? "?"}) has run the proctor on this machine. Each account has completely separate data and keys; what you see now is only your current account's data."
                    + (Native.IsAdmin()
                        ? " Warning: you are running as administrator, so the data and DPAPI keys shown are this admin account's profile, not your usual account's."
                        : "")));
        if (Store.OwnerMarkerSuspicious)
            Ui.Info(this, L.T("علامة مالك مشبوهة", "Suspicious owner marker"),
                L.T("علامة مالك الجهاز في ProgramData تالفة أو أكبر من حدها، فقد تكون مزروعة؛ لم تُصدَّق محتوياتها. بياناتك لم تتأثر.",
                    "The machine-owner marker in ProgramData is malformed or oversized and may have been planted; its contents were not trusted. Your data is unaffected."));
        if (Store.MigratedFromRoaming)
            Ui.Info(this, L.T("نُقلت البيانات", "Data migrated"),
                L.T("نُقلت بياناتك من مجلد Roaming القديم إلى LocalAppData، وبقيت الأصول موسومة ‎.moved-to-local‎ ولم تُحذف.",
                    "Your data was moved from the old Roaming folder to LocalAppData; the originals remain marked .moved-to-local and were not deleted."));
        if (Store.RoamingDataAlsoExists)
            Ui.Info(this, L.T("بيانات Roaming أيضًا", "Roaming data also exists"),
                L.T("توجد بيانات مختلفة في مجلد Roaming القديم أيضًا. تُستخدم بيانات LocalAppData الحالية، وبيانات Roaming لم تُلمس.",
                    "Different data also exists in the old Roaming folder. The current LocalAppData data is used; the Roaming data was not touched."));
        if (Store.GrowthWarning is { } growth)
            Ui.Info(this, L.T("اقتراب حد الحجم", "Approaching the size limit"),
                growth == "documentSize"
                    ? L.T("حجم مستندك الفعلي تجاوز 24MiB. بياناتك المحلية تستمر في العمل والحفظ، لكن إنشاء عناصر جديدة يُحظر عند 40MiB وتصدير النسخة سيرفض عند حد 64MB؛ فكّر في أرشفة القديم.",
                        "Your document's actual size passed 24 MiB. Local data keeps working and saving, but creating new items is blocked at 40 MiB and backup export will refuse at the 64 MB ceiling; consider archiving old records.")
                    : L.T($"مجموعة «{growth}» تجاوزت 90% من حد النسخ الاحتياطية. بياناتك المحلية تستمر في العمل والحفظ، لكن التصدير سيرفض عند بلوغ الحد؛ فكّر في أرشفة القديم.",
                        $"The '{growth}' collection passed 90% of the backup ceiling. Local data keeps working and saving, but export will refuse at the ceiling; consider archiving old records."));
        if (_hostsRecoveryFailed)
            Ui.Info(this, L.T("تعذّرت إزالة قسم hosts", "Hosts section not removed"),
                L.T("بقي قسم حظر المواقع في ملف hosts بعد جلسة سابقة ولم تُمكن إزالته تلقائيًا (محتواه لا يطابق ما طُبّق، أو يحتاج صلاحية إدارة). لم تُمسح قائمة المجالات المطبقة. راجع ملف hosts يدويًا.", "The site-blocking section remained in the hosts file after a previous session and could not be removed automatically (its content does not match what was applied, or admin rights are needed). The applied-domains record was kept. Review the hosts file manually."));
        if (_legacyHostsSection)
            Ui.Info(this, L.T("قسم hosts قديم", "Legacy hosts section"),
                L.T("يوجد قسم DjnProctor قديم بلا رمز في ملف hosts ومحتواه لا يطابق شكل أقسامنا، فلم يُحذف تلقائيًا. راجعه وأزله يدويًا إن لم تعد تحتاجه.", "A legacy DjnProctor section without a token exists in the hosts file and its content does not match our section shape, so it was not removed automatically. Review it and remove it manually if you no longer need it."));
    }

    internal Session? LiveSession => Store.Data.Sessions.FirstOrDefault(s => s.IsLive);

    /// <summary>While gated (read-only quarantine or anchor gate) no
    /// session, hosts, kill, AI, or save action runs. Returns true and
    /// explains when the action is blocked.</summary>
    /// <summary>Pulls the window back inside a connected
    /// screen's working area (monitor unplugged, resolution or
    /// scaling changed), shrinking the minimum size to fit a
    /// small screen instead of overflowing it.</summary>
    internal void EnsureWindowOnScreen()
    {
        try
        {
            var screens = System.Windows.Forms.Screen.AllScreens;
            if (screens.Length == 0) return;
            var handle = new WindowInteropHelper(this).Handle;
            var screen = handle != IntPtr.Zero
                ? System.Windows.Forms.Screen.FromHandle(handle)
                : System.Windows.Forms.Screen.PrimaryScreen;
            var area = screen?.WorkingArea
                ?? screens[0].WorkingArea;
            // Whole-chain DIP geometry: each monitor placed
            // flush against the neighbour it touches, so a
            // third mixed-DPI screen and taskbar insets land
            // exactly instead of pairwise from the primary.
            var monitors = screens.Select(sc =>
                new WindowGeometry.MonitorRect(
                    sc.Bounds.Left, sc.Bounds.Top,
                    sc.Bounds.Width, sc.Bounds.Height,
                    sc.WorkingArea.Left, sc.WorkingArea.Top,
                    sc.WorkingArea.Width, sc.WorkingArea.Height,
                    Native.DpiScaleForRect(sc.Bounds),
                    sc.Primary)).ToList();
            var dipRects = WindowGeometry.DipWorkRects(monitors);
            int areaIndex = Math.Max(0,
                Array.IndexOf(screens, screen));
            double areaW = dipRects[areaIndex].Width;
            double areaH = dipRects[areaIndex].Height;
            // Minimum size returns when the screen allows
            // it again; it only shrinks to fit a small
            // screen, never strands the window small.
            MinWidth = WindowGeometry.FitFloor(860, areaW, 16);
            MinHeight = WindowGeometry.FitFloor(560, areaH, 16);
            if (WindowState != WindowState.Normal) return;
            Width = WindowGeometry.FitSize(Width, MinWidth, areaW, 16);
            Height = WindowGeometry.FitSize(Height, MinHeight, areaH, 16);
            double left = dipRects[areaIndex].Left;
            double top = dipRects[areaIndex].Top;
            bool visible = dipRects.Any(scDip =>
            {
                double l = scDip.Left;
                double t = scDip.Top;
                double r = l + scDip.Width;
                double b = t + scDip.Height;
                return Left + Width > l + 40 && Left < r - 40
                    && Top + Height > t + 20 && Top < b - 20;
            });
            if (!visible || double.IsNaN(Left) || double.IsNaN(Top))
            {
                Left = left + Math.Max(0, (areaW - Width) / 2);
                Top = top + Math.Max(0, (areaH - Height) / 2);
            }
            else
            {
                // ClampSafe, never Math.Clamp: a work area
                // under 40 DIP high (or 160 wide) inverts
                // these bounds, and Math.Clamp throws into
                // the catch below, leaving the window
                // wherever it was.
                Left = WindowGeometry.ClampSafe(Left,
                    left - Width + 80, left + areaW - 80);
                Top = WindowGeometry.ClampSafe(Top,
                    top, top + areaH - 40);
            }
        }
        catch { /* positioning is best effort */ }
    }

    internal void ShowWindow()
    {
        Show();
        WindowState = WindowState.Normal;
        EnsureWindowOnScreen();
        Activate();
    }

    internal bool GateBlocked()
    {
        if (!Store.Gated) return false;
        Ui.Info(this, L.T("وضع القراءة فقط", "Read-only mode"),
            Store.FutureVersion
                ? L.T("بياناتك من إصدار أحدث؛ هذا الإصدار للقراءة فقط. حدّث التطبيق من الإعدادات. لم يُنفَّذ أي إجراء.",
                      "Your data is from a newer version; this build is read-only. Update the app from Settings. Nothing was done.")
                : Store.DataDirSuspicious
                ? L.T($"صلاحيات/رابط مجلد البيانات ({Store.DataDirGateReason ?? "?"}) تمنع العمل الآمن. أصلحها يدويًا ثم أعد الفتح. لم يُنفَّذ أي إجراء.",
                      $"Data-folder permissions/link ({Store.DataDirGateReason ?? "?"}) prevent safe work. Fix them manually, then reopen. Nothing was done.")
                : Store.AnchorGatePending && Store.ChainBroken
                ? L.T("سلسلة مكسورة وبوابة مرساة معًا: المخرج من صفحة الاسترداد (استيراد أو بداية جديدة بعد الحجر). لم يُنفَّذ أي إجراء.",
                      "Broken chain plus anchor gate: the exit is the recovery page (import or fresh start after quarantine). Nothing was done.")
                : Store.ReadOnly
                ? L.T("البيانات التالفة محجورة والتطبيق للقراءة فقط حتى تختار صراحة: بداية جديدة أو استيراد نسخة. لم يُنفَّذ أي إجراء.",
                      "The corrupt data is quarantined and the app is read-only until you explicitly choose a fresh start or a backup import. Nothing was done.")
                : L.T("بوابة مرساة النزاهة بانتظار إقرارك الصريح. لا جلسات ولا حظر ولا حفظ قبل الإقرار. لم يُنفَّذ أي إجراء.",
                      "The integrity-anchor gate awaits your explicit acknowledgement. No sessions, blocking, or saving before it. Nothing was done."));
        return true;
    }

    /// <summary>Work deferred while gated, run once after the anchor
    /// acknowledgement has saved: hosts sweep, schedule materialisation,
    /// restart detection, toast restore.</summary>
    internal void ResumeAfterGate()
    {
        if (Store.Gated || UpdateInProgress
            || Store.SuppressShutdownSave) return;
        bool sessionLive = Store.Data.Sessions.Any(
            s => s.State is SessionState.Active or SessionState.Paused or SessionState.Break);
        if (!sessionLive)
        {
            string token = Store.State.HostsToken;
            var domains = Store.State.HostsAppliedDomains.ToList();
            Native.HostsResult result = Native.HostsResult.IoFailure;
            bool foreign = true, present = true, any = false;
            bool waited = EnqueueHostsAndWait(() =>
            {
                any = Native.AnyHostsSectionState()
                    == Native.HostsSectionPresence.Present;
                if (any)
                {
                    result = Native.RemoveHostsBlock(token, domains);
                    foreign = Native.ForeignHostsSectionState(token)
                        != Native.HostsSectionPresence.Absent;
                    present = Native.HostsPresentState(token)
                        != Native.HostsSectionPresence.Absent;
                }
                return System.Threading.Tasks.Task.CompletedTask;
            }, onLateCompletion: () =>
            {
                if (HostsCallbackSuppressed()) return;
                if (any && result == Native.HostsResult.Ok
                    && !foreign && !present
                    && Store.State.HostsAppliedDomains
                        .SequenceEqual(domains))
                {
                    Store.State.HostsAppliedDomains.Clear();
                    SnapshotHostsRecord();
                    Store.Log(EventTypes.PermissionLost, null,
                        "kind=hosts_removed");
                    Store.Save();
                }
            });
            if (!waited) any = false;
            if (any && result == Native.HostsResult.Ok
                && !foreign && !present)
            {
                Store.State.HostsAppliedDomains.Clear();
                SnapshotHostsRecord();
                Store.Log(EventTypes.PermissionLost, null,
                    "kind=hosts_removed");
            }
            else if (any)
                Ui.Info(this, L.T("تعذّرت إزالة قسم hosts", "Hosts section not removed"),
                    L.T("بقي قسم حظر المواقع في ملف hosts ولم تُمكن إزالته تلقائيًا. راجع الملف يدويًا.",
                        "The site-blocking section remained in the hosts file and could not be removed automatically. Review the file manually."));
        }
        MaterialiseSchedules();
        DetectRestart();
        if (LiveSession is null) Store.RestoreToastsAboveLock();
        SweepExpiredCodes();
        if (LiveSession is { } resumed) ApplyBlocking(resumed);
        Store.Save();
    }

    private bool _updateReadyResumed;
    /// <summary>Deferred startup work after the update-ready
    /// gate lifts: hosts recovery and schedule materialisation
    /// (and the rest of the constructor's deferred work) run
    /// now, once, instead of never.</summary>
    internal void ResumeAfterUpdateReady()
    {
        if (_updateReadyResumed || UpdateInProgress) return;
        // Gated: do not consume the resume; it runs when
        // the gate lifts instead of never.
        if (Store.Gated) return;
        _updateReadyResumed = true;
        ResumeAfterGate();
    }

    private void OnDisplayChanged(object? sender, EventArgs e)
    {
        // SystemEvents can fire off the UI thread; all handler
        // work runs on the Dispatcher.
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.BeginInvoke(() => OnDisplayChanged(sender, e));
            return;
        }
        // Screens changed under a live overlay: rebuild it for the new
        // layout on the next tick (WatchForeground checks the key).
        _overlayScreenKey = "";
        EnsureWindowOnScreen();
    }

    /// <summary>Lock/unlock: stamp last-seen and save on lock
    /// (the session itself is never ended by a lock), re-assert
    /// blocking and overlays on unlock.</summary>
    private void OnSessionSwitch(object sender,
        Microsoft.Win32.SessionSwitchEventArgs e)
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.BeginInvoke(() => OnSessionSwitch(sender, e));
            return;
        }
        try
        {
            bool away = e.Reason is
                Microsoft.Win32.SessionSwitchReason.SessionLock
                or Microsoft.Win32.SessionSwitchReason.ConsoleDisconnect
                or Microsoft.Win32.SessionSwitchReason.RemoteDisconnect
                or Microsoft.Win32.SessionSwitchReason.SessionLogoff;
            bool back = e.Reason is
                Microsoft.Win32.SessionSwitchReason.SessionUnlock
                or Microsoft.Win32.SessionSwitchReason.ConsoleConnect
                or Microsoft.Win32.SessionSwitchReason.RemoteConnect
                or Microsoft.Win32.SessionSwitchReason.SessionLogon;
            if (away)
            {
                if (!Store.Gated && !UpdateInProgress
                    && !Store.SuppressShutdownSave)
                {
                    Store.State.LastSeenAt = Time.NowMs();
                    Store.SaveSoon();
                }
            }
            else if (back)
            {
                _overlayScreenKey = "";
                EnsureWindowOnScreen();
                if (!Store.Gated && !UpdateInProgress
                    && !Store.SuppressShutdownSave
                    && LiveSession is { } live)
                    ApplyBlocking(live);
            }
        }
        catch { /* session switch must never crash the app */ }
    }

    /// <summary>Shutdown/logoff: Windows will not wait for dialogs.
    /// Restore hosts/toasts and save fast. A live session stays marked
    /// running, so the restart gap is recorded on next launch; the
    /// session itself is not ended by the OS closing.</summary>
    private void OnSessionEnding(object sender,
        Microsoft.Win32.SessionEndingEventArgs e)
    {
        // The flag is the very first thing set, before any
        // dispatcher hop: a cancelled shutdown is recognised by
        // the next tick, and no dialog opens from here on.
        _sessionEnding = true;
        System.Threading.Interlocked.Exchange(
            ref _sessionEndingAtMs, Environment.TickCount64);
        Ui.SuppressDialogs = true;
        // Run on the Dispatcher (bounded wait): handlers touch the
        // store and window state, and shutdown must not be held
        // hostage by a stuck UI thread either.
        if (!Dispatcher.CheckAccess())
        {
            try
            {
                Dispatcher.Invoke(() => OnSessionEnding(sender, e),
                    System.Windows.Threading.DispatcherPriority.Send,
                    new System.Threading.CancellationTokenSource(
                        TimeSpan.FromSeconds(3)).Token);
            }
            catch
            {
                // The UI thread is stuck: hosts cleanup from
                // the snapshot only. Store.State is never
                // touched from this thread.
                if (!UpdateInProgress
                    && !Store.SuppressShutdownSave
                    && ClaimShutdownCleanup())
                {
                    bool removed = false;
                    try
                    {
                        removed = Native.RemoveHostsBlock(
                                _hostsTokenSnapshot,
                                _hostsDomainsSnapshot)
                            == Native.HostsResult.Ok;
                    }
                    catch { }
                    // A failed cleanup releases the claim so
                    // OnClosing can retry instead of the
                    // window stranding it.
                    if (!removed) ReleaseShutdownClaim();
                }
            }
            return;
        }
        // Hosts and toast are restored now, not only if OnClosing
        // happens to run: a shutdown that proceeds must not leave
        // the block or the toast change behind. The applied-
        // domains record is kept, so if the shutdown is cancelled
        // the next tick re-applies blocking for the live session.
        try
        {
            // Update handoff / suppressed shutdown save: the
            // new copy owns hosts and state; this copy must
            // not clean or save over it.
            if (UpdateInProgress || Store.SuppressShutdownSave)
                return;
            if (!ClaimShutdownCleanup()) return;
            if (!Store.Gated)
            {
                Store.State.LastSeenAt = Time.NowMs();
                Store.State.WasRunning = LiveSession is not null;
            }
            if (!CleanupForSessionEnding())
                ReleaseShutdownClaim();
            if (!Store.Gated && !Store.SuppressShutdownSave
                && !UpdateInProgress && !_shutdownSaveDone)
            {
                _shutdownSaveDone = true;
                Store.Save();
            }
        }
        catch { /* the OS may be closing; nothing more can be done */ }
    }

    /// <summary>Hosts and toast restore at shutdown/logoff,
    /// gated or not: neither is ever left stuck. The applied-
    /// domains record is kept, so a cancelled shutdown
    /// re-applies blocking on the next tick.</summary>
    /// <summary>True only when the wait completed and our
    /// section is proven absent; a timeout or failure
    /// returns false so the caller releases the shutdown
    /// claim and OnClosing retries.</summary>
    private bool CleanupForSessionEnding()
    {
        if (Store.DataDirSuspicious)
        {
            // The real hosts token was never read; cleanup
            // with an invented token would sweep legacy
            // sections and leave the real one.
            try { Store.RestoreToastsAboveLock(force: true); }
            catch { }
            return true;
        }
        string token = Store.State.HostsToken;
        var domains = Store.State.HostsAppliedDomains.ToList();
        bool proven = false;
        bool waited = EnqueueHostsAndWait(() =>
        {
            try
            {
                proven = Native.RemoveHostsBlock(token, domains)
                        == Native.HostsResult.Ok
                    && Native.HostsPresentState(token)
                        == Native.HostsSectionPresence.Absent;
            }
            catch { /* shutdown proceeds regardless */ }
            return System.Threading.Tasks.Task.CompletedTask;
        });
        try { Store.RestoreToastsAboveLock(force: true); } catch { }
        return waited && proven;
    }

    private void OnPowerModeChanged(object sender,
        Microsoft.Win32.PowerModeChangedEventArgs e)
    {
        // Capture the suspend instant before any dispatcher
        // hop: the machine may sleep before the UI thread runs.
        if (e.Mode == Microsoft.Win32.PowerModes.Suspend)
        {
            System.Threading.Interlocked.Exchange(
                ref _suspendedAtMs, Time.NowMs());
            // Monotonic twin: sleep length is measured
            // here, never from the wall clock a user can
            // move during the sleep.
            System.Threading.Interlocked.Exchange(
                ref _suspendedTickMs, Environment.TickCount64);
        }
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.BeginInvoke(() => OnPowerModeChanged(sender, e));
            return;
        }
        try
        {
            if (e.Mode == Microsoft.Win32.PowerModes.Suspend)
            {
                if (_suspendedAtMs == 0)
                {
                    _suspendedAtMs = Time.NowMs();
                    _suspendedTickMs = Environment.TickCount64;
                }
                if (!Store.Gated && !UpdateInProgress
                    && !Store.SuppressShutdownSave)
                {
                    Store.State.LastSeenAt = _suspendedAtMs;
                    Store.Save();
                }
            }
            else if (e.Mode == Microsoft.Win32.PowerModes.Resume)
            {
                // Sleep is a tracking gap, not a clock change: reset the
                // drift/tick anchors, rebuild overlays for possibly new
                // displays, and reapply blocking for a live session.
                long now = Time.NowMs();
                _lastTickTimestamp = Stopwatch.GetTimestamp();
                _lastTickMs = now;
                _driftWallAnchorMs = now;
                _driftMonoAnchorMs = _clock.ElapsedMilliseconds;
                _overlayScreenKey = "";
                if (!Store.Gated && !UpdateInProgress
                    && !Store.SuppressShutdownSave
                    && LiveSession is { } live)
                {
                    // Pause/break time counts in full, sleep
                    // included, credited exactly once: whichever
                    // of this handler or the first tick runs
                    // first consumes the suspend stamp.
                    long sleepMs = ConsumeSleepCredit(live, now);
                    if (sleepMs == 0 && _suspendedAtMs == 0)
                    {
                        // Suspend event missed entirely: fall
                        // back to the last-seen gap (a tick that
                        // already ran has refreshed it to ~now,
                        // so this cannot double-credit).
                        sleepMs = Math.Max(0,
                            now - Store.State.LastSeenAt);
                        CreditSleep(live, sleepMs);
                        if (sleepMs > 0)
                            Store.Log(EventTypes.TrackingGap, live.Id,
                                $"seconds={sleepMs / 1000}");
                    }
                    ApplyBlocking(live);
                    Store.Save();
                }
                // Gated or no live session yet: the stamp
                // stays pending so a paused/break session
                // behind the gate still gets its sleep
                // credited when the gate lifts, instead of
                // the credit being silently erased.
                else if (LiveSession is null
                    && !Store.Gated)
                {
                    _suspendedAtMs = 0;
                    _suspendedTickMs = 0;
                }
                if (!UpdateInProgress
                    && !Store.SuppressShutdownSave)
                    Store.State.LastSeenAt = now;
            }
        }
        catch { /* power events must never crash the app */ }
    }

    /// <summary>Hosts/toast cleanup without dialogs, for shutdown and
    /// normal close. The applied-domains record is kept on failure so
    /// the leftover is swept (and reported) next launch.</summary>
    internal bool CleanupBlockingSilent(bool force = false)
    {
        if (Store.DataDirSuspicious)
        {
            try { Store.RestoreToastsAboveLock(force); }
            catch { }
            return true;
        }
        string token = Store.State.HostsToken;
        var domains = Store.State.HostsAppliedDomains.ToList();
        Native.HostsResult result = Native.HostsResult.IoFailure;
        bool foreign = true, present = true;
        bool waited = EnqueueHostsAndWait(() =>
        {
            try
            {
                result = Native.RemoveHostsBlock(token, domains);
                foreign = Native.ForeignHostsSectionState(token)
                    != Native.HostsSectionPresence.Absent;
                present = Native.HostsPresentState(token)
                    != Native.HostsSectionPresence.Absent;
            }
            catch { }
            return System.Threading.Tasks.Task.CompletedTask;
        }, onLateCompletion: () =>
        {
            if (result == Native.HostsResult.Ok
                && !foreign && !present
                && Store.State.HostsAppliedDomains
                    .SequenceEqual(domains))
            {
                Store.State.HostsAppliedDomains.Clear();
                SnapshotHostsRecord();
                _hostsRemovalRecorded = false;
                if (!HostsCallbackSuppressed()) Store.Save();
            }
        });
        // Unknown keeps the applied-domains record: only a
        // proven-absent section clears it.
        if (result == Native.HostsResult.Ok && !foreign && !present)
        {
            Store.State.HostsAppliedDomains.Clear();
            SnapshotHostsRecord();
            _hostsRemovalRecorded = false;
        }
        try { Store.RestoreToastsAboveLock(force); } catch { }
        // Our section proven absent is the success that
        // matters at shutdown; a foreign section keeps the
        // record above but never strands the claim.
        return waited && result == Native.HostsResult.Ok
            && !present;
    }

    /// <summary>Credits sleep to a paused/break session exactly
    /// once per suspend; returns the credited milliseconds.</summary>
    private long ConsumeSleepCredit(Session live, long now)
    {
        if (_suspendedAtMs <= 0) return 0;
        // Monotonic elapsed, not wall: moving the clock
        // during sleep neither inflates nor erases the
        // credited pause/break time. The wall stamp is
        // only the fallback when no monotonic twin was
        // captured.
        long sleepMs = FocusClock.SleepCreditMs(
            now - _suspendedAtMs,
            _suspendedTickMs > 0
                ? Environment.TickCount64 - _suspendedTickMs
                : 0);
        _suspendedAtMs = 0;
        _suspendedTickMs = 0;
        CreditSleep(live, sleepMs);
        if (sleepMs > 0)
            Store.Log(EventTypes.TrackingGap, live.Id,
                $"seconds={sleepMs / 1000}");
        return sleepMs;
    }

    private static void CreditSleep(Session live, long sleepMs) =>
        FocusClock.CreditSleep(live, sleepMs);

    /// <summary>An approved exit code whose expiry has been observed
    /// stays expired even if the clock is later turned back.</summary>
    internal void SweepExpiredCodes()
    {
        long now = Time.NowMs();
        bool changed = Store.State.PruneExpiredCodes(Store.Data.ExitRequests);
        var already = new HashSet<string>(
            Store.State.ExpiredExitCodeIds.Select(
                Validation.NormalizedIdKey));
        foreach (var r in Store.Data.ExitRequests)
        {
            if (r.Decision != ExitDecision.Approved
                || r.CodeUsedAt is not null
                || r.CodeHash is null
                || already.Contains(
                    Validation.NormalizedIdKey(r.Id)))
                continue;
            bool differentBoot = Validation.NormalizedIdKey(Store.State.CodeRequestId)
                == Validation.NormalizedIdKey(r.Id)
                && !string.IsNullOrEmpty(Store.State.CodeBootId)
                && Store.State.CodeBootId != Store.CurrentBootId;
            bool expired = ExitEvaluator.CodeExpired(
                r.CodeExpiresAt, now,
                Validation.NormalizedIdKey(Store.State.CodeRequestId)
                        == Validation.NormalizedIdKey(r.Id)
                    ? Store.State.CodeMonoUntilTickMs : 0,
                Environment.TickCount64,
                expiredSeen: false,
                differentBoot: differentBoot);
            if (expired)
            {
                Store.State.ExpiredExitCodeIds.Add(
                    Validation.NormalizedIdKey(r.Id));
                already.Add(Validation.NormalizedIdKey(r.Id));
                changed = true;
            }
        }
        if (Store.State.PruneExpiredCodes(Store.Data.ExitRequests))
            changed = true;
        if (changed) Store.SaveSoon();
    }

    internal Area? AreaOf(Session s) => Store.Data.Areas.FirstOrDefault(a =>
        Validation.NormalizedIdKey(a.Id)
            == Validation.NormalizedIdKey(s.AreaId));
    internal Template? TemplateOf(Session s) => Store.Data.FindTemplate(s.TemplateId);

    private bool _materialiseInFlight;

    /// Schedule materialisation is Core's rule; generation runs
    /// off the UI thread against a snapshot, and applying the
    /// result re-checks the gate, duplicates, and capacity on
    /// the live document. More rules than the ceiling is a
    /// named rejection, never silent starvation.
    internal void MaterialiseSchedules()
    {
        if (Store.Gated || _materialiseInFlight) return;
        _materialiseInFlight = true;
        _lastMaterialiseDay = DateTime.Now.Date;
        _lastTimeZoneId = TimeZoneInfo.Local.Id;
        // Capture by reference on the UI thread; the deep
        // clone finishes in the background in chunks, so a
        // ceiling-sized session list is never copied on UI.
        var capture = DocumentClone.CaptureForBackground(
            new DataDocument
            {
                Areas = Store.Data.Areas,
                Templates = Store.Data.Templates,
                ScheduleRules = Store.Data.ScheduleRules,
                Sessions = Store.Data.Sessions,
                Settings = Store.Data.Settings,
            });
        long jsonBytes = Store.CachedJsonBytes;
        // The live event count, captured now: the snapshot
        // deliberately carries no events, and generation
        // capacity must judge the real log size.
        int liveEventCount = Store.Data.Events.Count;
        long now = Time.NowMs();
        System.Threading.Tasks.Task.Run(() =>
        {
            List<Session>? created = null;
            string? error = null;
            try
            {
                var snapshot = DocumentClone.CloneChunked(
                    capture, () => true)
                    ?? throw new InvalidOperationException(
                        "clone superseded");
                created = Scheduling.GenerateSessions(
                    snapshot.ScheduleRules, snapshot.FindTemplate,
                    id => snapshot.Areas.FirstOrDefault(
                        a => Validation.NormalizedIdKey(a.Id)
                            == Validation.NormalizedIdKey(id)),
                    snapshot.Sessions, now, TimeZoneInfo.Local,
                    liveEventCount, jsonBytes);
            }
            catch (System.IO.InvalidDataException ex) { error = ex.Message; }
            catch { error = "schedule_generation_failed"; }
            Dispatcher.BeginInvoke(() =>
            {
                _materialiseInFlight = false;
                if (Store.Gated) return;
                if (error is not null)
                {
                    Notify(L.T("الجداول", "Schedules"),
                        error == "schedule_rules_too_many"
                            ? L.T("عدد الجداول فوق الحد المسموح (1000)، فلم تُنشأ جلسات جديدة منها. احذف جداول زائدة.",
                                "There are more schedules than the ceiling (1000), so no new sessions were created from them. Delete the excess schedules.")
                            : error == "generation_time_out_of_range"
                            ? L.T("ساعة الجهاز خارج النطاق المدعوم؛ لم تُولّد جلسات مجدولة.",
                                "The device clock is outside the supported range; no scheduled sessions were generated.")
                            : L.T("تعذّر إنشاء جلسات الجداول.",
                                "Schedule sessions could not be created."),
                        escalate: true);
                    return;
                }
                bool added = false;
                var existing = new HashSet<(string?, long)>(
                    Store.Data.Sessions.Select(x =>
                        (x.ScheduleRuleId is null ? null
                            : Validation.NormalizedIdKey(
                                x.ScheduleRuleId),
                         x.PlannedStart)));
                long bytes = Store.CachedJsonBytes;
                foreach (var s in created!)
                {
                    if (!existing.Add(
                            (s.ScheduleRuleId is null ? null
                                : Validation.NormalizedIdKey(
                                    s.ScheduleRuleId),
                             s.PlannedStart)))
                        continue;
                    long recordBytes =
                        DocumentBounds.RecordBytes(s);
                    // Unified stop/skip: count/event ceilings
                    // stop; a byte-expensive candidate skips
                    // to a smaller later one, exactly as
                    // generation does.
                    if (Store.Data.Sessions.Count
                            >= DocumentBounds.MaxSessions
                        || Store.Data.Events.Count
                            >= DocumentBounds.MaxEvents - 16)
                        break;
                    if (!DocumentBounds.CanAdd(Store.Data, "session",
                            bytes, recordBytes)) continue;
                    if (!DocumentBounds.CanAdd(Store.Data, "event",
                            bytes, 256)) continue;
                    bytes += recordBytes + 256;
                    Store.Data.Sessions.Add(s);
                    if (Store.Log(EventTypes.SessionScheduled,
                            s.Id, "source=rule") is null)
                    {
                        Store.Data.Sessions.Remove(s);
                        break;
                    }
                    added = true;
                }
                if (added) Store.SaveSoon();
            });
        });
    }

    private void BuildNav()
    {
        _nav.Children.Clear();
        _nav.Children.Add(Ui.T("Djn Proctor", 22, true, Ui.Gold));
        _nav.Children.Add(Ui.T(L.Subtitle, 15, false, Ui.Muted));
        _nav.Children.Add(new Border { Height = 14 });
        void Nav(string label, Func<UIElement> page)
        {
            var b = Ui.Btn(label, () => Show(page));
            b.HorizontalAlignment = System.Windows.HorizontalAlignment.Stretch;
            b.HorizontalContentAlignment = L.Ar
                ? System.Windows.HorizontalAlignment.Right
                : System.Windows.HorizontalAlignment.Left;
            _nav.Children.Add(b);
        }
        Nav(L.Today, DashboardPage);
        Nav(L.Areas, AreasPage);
        Nav(L.Templates, TemplatesPage);
        Nav(L.Schedules, SchedulesPage);
        Nav(L.Sessions, SessionsPage);
        Nav(L.Reports, ReportsPage);
        Nav(L.Settings, SettingsPage);
        _nav.Children.Add(new Border { Height = 18 });
        var em = Ui.Btn("⚠ " + L.Emergency, EmergencyAction, danger: true);
        em.HorizontalAlignment = System.Windows.HorizontalAlignment.Stretch;
        _nav.Children.Add(em);
        _nav.Children.Add(Ui.T(L.T("اختصارات: Ctrl+Alt+P تحقق · Ctrl+Alt+X طلب خروج · Ctrl+Alt+E طوارئ",
            "Hotkeys: Ctrl+Alt+P check-in · Ctrl+Alt+X exit request · Ctrl+Alt+E emergency"), 11, false, Ui.Muted));
        _hotkeyLabel = Ui.T("", 11, false, Ui.Danger);
        _nav.Children.Add(_hotkeyLabel);
    }

    internal void Show(Func<UIElement> page)
    {
        _currentPage = page;
        _content.Content = page();
        _content.ScrollToTop();
    }
    internal void Refresh() { if (_currentPage != null) _content.Content = _currentPage(); }

    /// <summary>Both data copies corrupt: explicit choice, nothing
    /// overwritten until the user decides (SPEC canonical).</summary>
    internal UIElement RecoveryPage()
    {
        // One page, four honest states: newer
        // data updates, ACL/link fixes by hand, broken
        // chain + anchor exits by quarantine, both-corrupt
        // chooses. Import/fresh start are offered only
        // where they can actually run.
        if (Store.FutureVersion)
            return Ui.V(
                Ui.T(L.T("بيانات من إصدار أحدث", "Data from a newer version"), 26, true),
                Ui.Card(Ui.V(
                    Ui.T(L.T("بياناتك كتبها إصدار أحدث من المراقب، فهذا الإصدار للقراءة فقط: لا حجر ولا استيراد ولا بداية جديدة فوقها. حدّث التطبيق وستعمل عليها كما هي.",
                             "Your data was written by a newer version of the proctor, so this build is read-only: no quarantine, import, or fresh start over it. Update the app and it will work with your data as it stands."), 15))),
                Ui.H(
                    Ui.Btn(L.T("فحص التحديثات", "Check for updates"),
                        () => Show(SettingsPage), primary: true),
                    Ui.Btn(L.T("البقاء للقراءة فقط", "Stay read-only"),
                        () => Show(DashboardPage))));
        if (Store.DataDirSuspicious)
            return Ui.V(
                Ui.T(L.T("صلاحيات مجلد البيانات", "Data folder permissions"), 26, true),
                Ui.Card(Ui.V(
                    Ui.T(L.T($"سبب القفل: {Store.DataDirGateReason ?? "?"}. مجلد البيانات أو ما فوقه رابط أو صلاحياته/مالكه غير آمن، فلم يُقرأ عبره ولم يُكتب شيء، والاستيراد والبداية الجديدة مرفوضان هنا حتى لا يُكتب عبر مسار مشبوه. أزل الرابط أو أصلح الصلاحيات/الملكية يدويًا ثم أعد فتح التطبيق.",
                             $"Lock reason: {Store.DataDirGateReason ?? "?"}. The data folder or an ancestor is a link, or its permissions/owner are unsafe, so nothing was read through it or written, and import/fresh start are refused here rather than writing through a suspicious path. Remove the link or fix permissions/ownership manually, then reopen the app."), 15))),
                Ui.H(Ui.Btn(L.T("البقاء للقراءة فقط", "Stay read-only"),
                    () => Show(DashboardPage))));
        bool brokenChain = Store.AnchorGatePending
            && Store.ChainBroken;
        return Ui.V(
            Ui.T(L.T("استرداد البيانات — اختيار صريح", "Data recovery — explicit choice"), 26, true),
            Ui.Card(Ui.V(
                Ui.T(brokenChain
                    ? L.T("سلسلة بصمات السجل مكسورة ومرساة النزاهة لا تطابق معًا، فالإقرار مرفوض حتى لا يختم فوق الكسر. المخرج الصريح: استيراد نسخة احتياطية أو بداية جديدة، وعندها تُحجر الملفات الحالية أولًا بأسماء مؤرخة ولا تُحذف. أو ابقَ بلا حفظ كما أنت.",
                          "The log hash chain is broken and the integrity anchor does not match, so acknowledgement is refused rather than sealing over the break. The explicit exit is a backup import or a fresh start; the current files are then quarantined first under dated names, never deleted. Or stay without saving, as you are.")
                    : L.T("ملف البيانات ونسخته الاحتياطية تالفان وباقيان في مكانهما دون مساس، والتطبيق الآن للقراءة فقط: لا يُكتب شيء فوقهما ولا فوق أي ملف. عند اختيارك الصريح بداية جديدة أو استيرادًا، يُحجران أولًا بأسماء مؤرخة.",
                         "The data file and its backup are corrupt and stand untouched where they are, and the app is read-only: nothing is written over them or anything else. When you explicitly choose a fresh start or an import, they are first quarantined under dated names."), 15),
                Ui.T(string.Join("\n", Store.QuarantinedFiles), 13, false, Ui.Muted))),
            Ui.H(
                Ui.Btn(L.T("استيراد نسخة احتياطية", "Import a backup"), ImportBackup, primary: true),
                Ui.Btn(L.T("بداية جديدة (تبقى الملفات المحجورة)", "Start fresh (quarantined files stay)"),
                    () => Ui.Confirm(this, L.T("بداية جديدة؟", "Start fresh?"),
                        L.T("ستبدأ ببيانات فارغة. الملفات الحالية تبقى محجورة بأسمائها المؤرخة ولا تُحذف.",
                            "You will start with empty data. The current files stay quarantined under their dated names and are not deleted."),
                        () =>
                        {
                            if (Store.StartFreshAfterQuarantine())
                                ResumeAfterGate();
                            Show(DashboardPage);
                        })),
                Ui.Btn(L.T("البقاء للقراءة فقط", "Stay read-only"), () => Show(DashboardPage))));
    }

    private void DetectRestart()
    {
        var live = Store.Data.Sessions.FirstOrDefault(
            s => s.State is SessionState.Active or SessionState.Paused or SessionState.Break);
        long now = Time.NowMs();
        long gapMs = now - Store.State.LastSeenAt;
        if (live != null && Store.State.WasRunning && gapMs > 120000)
        {
            // One absence, one event, length in seconds. Boot time separates
            // a device restart from the app simply being away; unmonitored
            // time was never banked as focus either way.
            long bootMs = now - Environment.TickCount64;
            bool restarted = bootMs > Store.State.LastSeenAt + 5000;
            Store.Log(restarted ? EventTypes.DeviceRestarted : EventTypes.TrackingGap,
                live.Id, $"seconds={gapMs / 1000}");
        }
        if (_hostsRecovered && live == null)
            Store.Log(EventTypes.PermissionLost, null, "kind=hosts_removed");
        Store.State.WasRunning = true;
        Store.State.LastSeenAt = now;
    }

    private void OnClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        var live = Store.Data.Sessions.FirstOrDefault(
            s => s.State is SessionState.Active or SessionState.Paused or SessionState.Break);
        if (_sessionEnding)
        {
            // The OS is shutting down or logging off: never cancel
            // it and never minimise into a zombie. Save fast, clean
            // blocking, dispose tray/overlays/hotkeys, and let the
            // process exit. The live session stays marked running
            // so the restart gap is recorded next launch.
            try
            {
                // OnSessionEnding already cleaned and saved:
                // do not repeat either inside the window.
                if (ClaimShutdownCleanup()
                    && !CleanupBlockingSilent(force: true))
                    ReleaseShutdownClaim();
                if (!Store.Gated && !Store.SuppressShutdownSave
                    && !_shutdownSaveDone)
                {
                    _shutdownSaveDone = true;
                    Store.State.WasRunning = live is not null;
                    Store.State.LastSeenAt = Time.NowMs();
                    Store.Save();
                }
            }
            catch { /* the OS is closing; nothing more can be done */ }
            DetachSystemEvents();
            UnregisterHotkeys();
            CloseOverlays();
            _tray?.Dispose();
            _tray = null;
            return;
        }
        if (UpdateInProgress)
        {
            Store.SuppressShutdownSave = true;
            DetachSystemEvents();
            UnregisterHotkeys();
            CloseOverlays();
            _tray?.Dispose();
            _tray = null;
            return;
        }
        if (live != null)
        {
            e.Cancel = true;
            if (_tray is null)
            {
                // No tray icon: minimising would strand the session in
                // an invisible zombie. Stay visible instead.
                Show(); WindowState = WindowState.Normal; Activate();
                Notify(L.T("الجلسة جارية", "Session running"),
                    L.T("لا يُغلق المراقب أثناء الجلسة، ولا توجد أيقونة صينية لإخفائه فيها، فبقيت النافذة ظاهرة.",
                        "The proctor does not close during a session, and there is no tray icon to hide in, so the window stays visible."));
                return;
            }
            WindowState = WindowState.Minimized;
            Notify(L.T("الجلسة جارية", "Session running"),
                L.T("لا يُغلق المراقب أثناء الجلسة. صُغّرت النافذة، والجلسة مستمرة وموثّقة.",
                    "The proctor does not close during a session. The window is minimised; the session continues and is recorded."));
            return;
        }
        if (!Store.SuppressShutdownSave)
        {
            // Normal close with no live session: no blocking
            // section or toast change is left behind, gated
            // or not — the gate protects the record, it does
            // not strand cleanup. Only the save is gated.
            // After an update handoff the new copy owns
            // state; the old one cleans and saves nothing.
            CleanupBlockingSilent();
            if (!Store.Gated)
            {
                Store.State.WasRunning = false;
                Store.State.LastSeenAt = Time.NowMs();
                Store.Save();
            }
        }
        DetachSystemEvents();
        UnregisterHotkeys();
        CloseOverlays();
        _tray?.Dispose();
    }

    // ---------------- engine tick ----------------
    private void Tick()
    {
        // Modal dialogs and the save pump re-enter the
        // dispatcher inside a tick; a nested tick would
        // double-bank focus and re-fire reminders. The
        // guard returns before the timestamp moves, so
        // the outer tick's successor still sees the whole
        // elapsed delta.
        if (_tickInFlight) return;
        _tickInFlight = true;
        try { TickCore(); }
        finally { _tickInFlight = false; }
    }

    private void TickCore()
    {
        long now = Time.NowMs();
        var wall = DateTime.UtcNow;
        // Monotonic delta since the last tick: the only clock focus time
        // is ever banked from. Wall time schedules and displays.
        long timestamp = Stopwatch.GetTimestamp();
        long monotonicDeltaMs = (timestamp - _lastTickTimestamp) * 1000
            / Stopwatch.Frequency;
        _lastTickTimestamp = timestamp;
        long tickBefore = _tickCount;
        _tickCount = DispatcherCycles.Advance(
            _tickCount, monotonicDeltaMs);
        bool tick30 = DispatcherCycles.Crossed(
            tickBefore, _tickCount, 30);
        bool tick60 = DispatcherCycles.Crossed(
            tickBefore, _tickCount, 60);
        if (_sessionEnding)
        {
            // Inside the grace window the shutdown may still
            // be in progress: no tick work, no dialog, no
            // hosts re-apply, and cleanup is not cancelled.
            // Only a tick after the whole window proves the
            // shutdown was cancelled.
            if (ShutdownGate.StillEnding(
                    System.Threading.Interlocked.Read(
                        ref _sessionEndingAtMs),
                    Environment.TickCount64))
            {
                // Pause/break time inside the shutdown
                // grace is banked, not lost if the shutdown
                // is cancelled.
                _shutdownPendingMs += Math.Max(0,
                    monotonicDeltaMs);
                _lastWall = wall; _lastTickMs = now;
                return;
            }
            _sessionEnding = false;
            if (_shutdownPendingMs > 0)
            {
                var pendingLive = Store.Data.Sessions
                    .FirstOrDefault(s => s.State is
                        SessionState.Paused
                        or SessionState.Break);
                if (pendingLive is not null)
                    FocusClock.CreditSleep(pendingLive,
                        _shutdownPendingMs);
                _shutdownPendingMs = 0;
            }
            System.Threading.Interlocked.Exchange(
                ref _sessionEndingAtMs, 0);
            _shutdownSaveDone = false;
            System.Threading.Interlocked.Exchange(
                ref _shutdownCleanupAtMs, 0);
            Ui.SuppressDialogs = false;
            if (!Store.Gated && !UpdateInProgress
                && !Store.SuppressShutdownSave
                && LiveSession is { } survived)
                ApplyBlocking(survived);
        }
        if (UpdateInProgress)
        {
            // Waiting for the new copy to prove itself: no
            // tick work, no session start, no save from here.
            _lastWall = wall; _lastTickMs = now;
            return;
        }
        // External data/anchor changes surface once as an
        // event + alert, gated or not, never silence.
        foreach (string code in Store.PollExternalChanges())
            Ui.Info(this, L.T("تنبيه نزاهة", "Integrity notice"),
                code == "anchor_deleted"
                    ? L.T("حُذفت مرساة النزاهة أو استُبدلت أثناء التشغيل. سُجّل ذلك في المحضر ولم يمر بصمت.",
                        "The integrity anchor was deleted or replaced while running. It is recorded in the log and did not pass silently.")
                    : L.T("تغيّر ملف البيانات خارجيًا أثناء التشغيل. سُجّل ذلك في المحضر ولم يمر بصمت.",
                        "The data file changed externally while running. It is recorded in the log and did not pass silently."));
        if (Store.Gated)
        {
            // No sessions, reminders, blocking, or saving while gated.
            // Clocks still track so nothing banks a huge delta later.
            _lastWall = wall; _lastTickMs = now;
            _driftWallAnchorMs = now;
            _driftMonoAnchorMs = _clock.ElapsedMilliseconds;
            return;
        }

        // The horizon rolls with the calendar: crossing midnight
        // or a timezone change materialises the new horizon in
        // the tick, not only at startup or on the dashboard.
        if (tick60
            || DateTime.Now.Date != _lastMaterialiseDay
            || TimeZoneInfo.Local.Id != _lastTimeZoneId)
            MaterialiseSchedules();
        var live = Store.Data.Sessions.FirstOrDefault(
            s => s.State is SessionState.Active or SessionState.Paused or SessionState.Break);
        // Cumulative drift from an anchor: repeated small clock moves add
        // up and are reported once, then the anchor resets. A long tick
        // gap is sleep/hang (a tracking gap below), not proof the clock
        // was changed; only judge drift on a normal tick.
        if (live != null && monotonicDeltaMs < 10000
            && _clock.Elapsed.TotalSeconds > 10
            && ClockDrift.ShouldReport(now - _driftWallAnchorMs,
                _clock.ElapsedMilliseconds - _driftMonoAnchorMs))
        {
            long driftSec = ClockDrift.DiscrepancyMs(now - _driftWallAnchorMs,
                _clock.ElapsedMilliseconds - _driftMonoAnchorMs) / 1000;
            Store.Log(EventTypes.ClockChanged, live.Id, "kind=time");
            Store.Save();
            _driftWallAnchorMs = now;
            _driftMonoAnchorMs = _clock.ElapsedMilliseconds;
        }
        if (live == null)
        {
            _driftWallAnchorMs = now;
            _driftMonoAnchorMs = _clock.ElapsedMilliseconds;
        }
        // A gap is judged on the monotonic clock in the same boot: a
        // forward wall-clock jump is a clock change (drift above),
        // not an absence.
        if (monotonicDeltaMs > 120000 && _suspendedAtMs == 0
            && live is { State: SessionState.Active })
        {
            Store.Log(EventTypes.TrackingGap, live.Id,
                $"seconds={monotonicDeltaMs / 1000}");
            Store.Save();
        }
        _lastWall = wall; _lastTickMs = now;
        Store.State.LastSeenAt = now;

        bool changed = false;
        foreach (var s in Store.Data.Sessions)
        {
            if (s.State != SessionState.Scheduled) continue;
            var due = Scheduling.DueReminder(s, now);
            if (due is null) continue;
            var rt = Store.Runtime(s.Id);
            bool sent = due.Value switch
            {
                Scheduling.ReminderKind.Before10 => rt.Reminder10Sent,
                Scheduling.ReminderKind.AtStart => rt.Reminder0Sent,
                Scheduling.ReminderKind.Late5 => rt.Reminder5Sent,
                _ => rt.Reminder15Sent,
            };
            if (sent) continue;
            switch (due.Value)
            {
                case Scheduling.ReminderKind.Before10: rt.Reminder10Sent = true; break;
                case Scheduling.ReminderKind.AtStart: rt.Reminder0Sent = true; break;
                case Scheduling.ReminderKind.Late5: rt.Reminder5Sent = true; break;
                default: rt.Reminder15Sent = true; break;
            }
            changed = true;
            Notify("Djn Proctor",
                ProctorText.Reminder(L.Lang, due.Value, AreaOf(s)?.Name ?? "?", s.GoalText),
                escalate: true);
        }
        // Scheduled or check-in: not started by plannedStart + 30 is missed.
        foreach (var s in Scheduling.MarkMissed(Store.Data.Sessions, now))
        {
            Scoring.CloseScores(s, Store.Data.Events,
                ExitEvaluator.CountRetriesInCooldown(Store.Data.ExitRequests, s.Id));
            Store.Log(EventTypes.SessionMissed, s.Id);
            changed = true;
            Notify("Djn Proctor", ProctorText.Missed(L.Lang, AreaOf(s)?.Name ?? "?"), escalate: true);
        }

        live = Store.Data.Sessions.FirstOrDefault(
            s => s.State is SessionState.Active or SessionState.Paused or SessionState.Break);
        if (live != null)
        {
            // Focus banks monotonic time only, capped per tick in Core:
            // sleep or a wall-clock jump banks no focus. Pause/break
            // count in full, sleep included, so their delta is the
            // larger of monotonic and wall time (a backwards clock move
            // cannot erase pause time either).
            // Monotonic delta alone decides in the same boot, for
            // pause/break too: a forward clock jump cannot manufacture
            // pause time, and sleep is credited once on resume.
            // First tick after resume may beat the power
            // handler: consume the suspend stamp here so the
            // pause/break overrun is never lost (exactly once).
            // Subtract the sleep just credited from the
            // monotonic delta (which spans the sleep): in
            // tick-before-resume order pause/break would
            // otherwise count the sleep twice.
            long sleepCreditMs = ConsumeSleepCredit(live, now);
            FocusClock.TickAfterSleepCredit(live,
                monotonicDeltaMs, sleepCreditMs);
            var tpl = TemplateOf(live);
            if (live.State == SessionState.Active && tpl != null)
            {
                if (FocusClock.BreakDue(live, tpl)
                    && SessionLifecycle.StartBreak(live, tpl, now) is null)
                {
                    Store.Log(EventTypes.BreakStarted, live.Id,
                        $"block={Math.Max(1, live.BreakCount)}");
                    changed = true;
                    CloseOverlays();
                    Notify(L.T("راحة", "Break"), L.T($"انتهت كتلة التركيز. راحة {tpl.BreakMinutes} دقيقة، ثم عودة في موعدها.",
                        $"Focus block ended. Break {tpl.BreakMinutes} minutes, then return on time."), escalate: true);
                    Show(() => SessionPage(live));
                }
                else if (FocusClock.TotalComplete(live)
                    && Validation.NormalizedIdKey(_outcomeShownFor)
                        != Validation.NormalizedIdKey(live.Id))
                {
                    _outcomeShownFor = Validation.NormalizedIdKey(live.Id);
                    CloseOverlays();
                    Notify(L.T("اكتمل وقت التركيز", "Focus time complete"),
                        L.T("انتهت المدة المعلنة. املأ محضر الختام.", "The declared duration ended. Complete the closing record."), escalate: true);
                    changed = true;
                    Show(() => OutcomePage(live, SessionState.Completed));
                }
            }
            if (live.State == SessionState.Break && tpl != null)
            {
                long lateMs = live.BreakElapsedMs - tpl.BreakMinutes * 60000L;
                if (lateMs >= 60000 && tick60)
                    Notify(L.T("انتهت الراحة", "Break over"),
                        ProctorText.BreakReturnLate(L.Lang, (int)(lateMs / 60000)), escalate: true);
            }
            if (live.State == SessionState.Paused && tpl != null)
            {
                long overMs = live.PauseElapsedMs - tpl.PauseMaxMinutes * 60000L;
                if (overMs > 0 && tick60)
                    Notify(L.T("تجاوزت حد الإيقاف", "Pause limit exceeded"),
                        ProctorText.PauseOverrun(L.Lang, (int)(overMs / 60000)),
                        escalate: true);
            }
            // Blocking stays on during pauses: a pause is still inside
            // the session. A break is rest and is not watched — until it
            // overruns, when process monitoring and the overlay return.
            bool breakOverrun = live.State == SessionState.Break && tpl != null
                && live.BreakElapsedMs > tpl.BreakMinutes * 60000L;
            if (live.State is SessionState.Active or SessionState.Paused
                || breakOverrun)
                WatchForeground(live, now);
            else
                CloseOverlays();
            // Manual hosts removal during the session is an event.
            if (tick30 && Store.State.HostsAppliedDomains.Count > 0
                && !_hostsRemovalRecorded && !_hostsCheckInFlight)
            {
                // The hosts file read runs off the UI thread; only the
                // verdict comes back to it.
                _hostsCheckInFlight = true;
                var domains = Store.State.HostsAppliedDomains.ToList();
                string token = Store.State.HostsToken;
                string liveId = live.Id;
                System.Threading.Tasks.Task.Run(() =>
                {
                    // One read, one parse, every verdict.
                    var verdict = Native.HostsInspect(domains, token);
                    var presence = verdict is null
                        ? Native.HostsPresence.Unknown
                        : verdict.Exact
                            ? Native.HostsPresence.Exact
                            : Native.HostsPresence.NotExact;
                    bool bypass = verdict is not null
                        && verdict.Exact
                        && (verdict.OutsideMapping || !verdict.Intact);
                    Dispatcher.BeginInvoke(() =>
                    {
                        _hostsCheckInFlight = false;
                        // Unknown (read failure) is never a manual
                        // removal: no event, no warning, retry later.
                        if (_hostsRemovalRecorded || Store.Gated)
                            return;
                        if (presence == Native.HostsPresence.NotExact)
                        {
                            _hostsRemovalRecorded = true;
                            Store.Log(EventTypes.PermissionLost, liveId,
                                "kind=hosts_removed");
                            Notify(L.T("حظر المواقع", "Site blocking"),
                                L.T("أُزيل قسم حظر المواقع من ملف hosts يدويًا أثناء الجلسة، وسُجّل ذلك في المحضر.",
                                    "The site-blocking section was removed from the hosts file manually during the session, and that is recorded."), escalate: true);
                            Store.Save();
                        }
                        else if (bypass)
                        {
                            // A bypass mapping inside an old or
                            // foreign section, or a section that
                            // is no longer intact: warned and
                            // recorded, never silently claimed
                            // blocked.
                            _hostsRemovalRecorded = true;
                            Store.Log(EventTypes.PermissionLost, liveId,
                                "kind=hosts_block_failed");
                            Notify(L.T("حظر المواقع", "Site blocking"),
                                L.T("يوجد تعيين يتجاوز حظر المواقع (داخل قسم قديم أو خارج قسم المراقب) أو تغيّر قسم الحظر، فبعض المجالات قد لا تُحجب فعليًا. سُجّل ذلك في المحضر؛ راجع ملف hosts.",
                                    "A mapping bypasses site blocking (inside an old section or outside the proctor's section), or the blocking section changed, so some domains may not actually be blocked. That is recorded; review the hosts file."), escalate: true);
                            Store.Save();
                        }
                    });
                });
            }
            UpdateTray(live);
            if (_currentPage != null && _content.Content is FrameworkElement fe && fe.Tag as string == "session")
                RefreshSessionClock(live);
            // Persist banked time about every 10 seconds; a kill loses at
            // most that, and never gains time. Save only: rebuilding the
            // page here would wipe a half-written exit form.
            if (tick30) Store.SaveSoon(periodic: true);
            if (tick60)
            {
                SweepExpiredCodes();
                if (Store.LastSaveError is { } saveError)
                    Notify(L.T("تعذّر الحفظ", "Save failed"),
                        L.T($"فشل الحفظ الدوري في الخلفية ({saveError}). الجلسة مستمرة؛ سيُعاد الحفظ، وتحقق من مساحة القرص.",
                            $"The periodic background save failed ({saveError}). The session continues; saving will retry — check disk space."),
                        escalate: true);
            }
        }
        else
        {
            _outcomeShownFor = null;
            _hostsRemovalRecorded = false;
            CloseOverlays();
        }
        if (changed)
        {
            Store.Save();
            // Only the session screen rebuilds itself on tick changes;
            // other pages (exit form, editors) keep the user's input.
            if (_content.Content is FrameworkElement fe2 && fe2.Tag as string == "session")
                Refresh();
        }
    }

    private void WatchForeground(Session live, long now)
    {
        var area = AreaOf(live); if (area == null) return;
        var fg = Native.ForegroundProcess(); if (fg is null) return;
        string name = fg.Value.Name;
        // A full-path entry matches by its file name too.
        static bool AppMatches(string entry, string image)
        {
            string e = entry.Trim();
            int cut = Math.Max(e.LastIndexOf('\\'),
                e.LastIndexOf('/'));
            string leaf = cut >= 0 ? e[(cut + 1)..] : e;
            return string.Equals(e, image,
                    StringComparison.OrdinalIgnoreCase)
                || string.Equals(leaf, image,
                    StringComparison.OrdinalIgnoreCase);
        }
        bool blocked = area.BlockedApps.Any(a => AppMatches(a, name));
        bool allowed = area.AllowedApps.Any(a => AppMatches(a, name));
        if (!blocked || allowed)
        {
            // A known allowed/not-blocked foreground app dismisses the
            // overlay at once. (Unknown foreground — lock screen —
            // leaves it; the next blocked tick re-shows it.)
            CloseOverlays();
            return;
        }
        // Dedup is per instance (name+PID+start time) and suppresses
        // counting/logging only: the overlay re-shows at once, and the
        // close is retried every tick, so a failed kill or a revived
        // process is never given free seconds by the dedup window.
        string key = $"{name}|{fg.Value.Pid}|{fg.Value.StartTicksUtc}";
        bool duplicate = key == _lastBlockedKey && now - _lastAttemptAt < 10000;
        if (!duplicate)
        {
            _lastBlockedKey = key; _lastAttemptAt = now;
            live.DistractionAttempts = Math.Min(
                DocumentBounds.MaxCounter, live.DistractionAttempts + 1);
            Store.Log(EventTypes.DistractionAttempt, live.Id,
                $"app={name}");
            Store.Save();
        }
        if (Store.Data.Settings.StrongerLock)
            Native.CloseForegroundTree(fg.Value.Pid, name, fg.Value.StartTicksUtc);
        ShowOverlay(live, name);
    }

    private void CloseOverlays()
    {
        foreach (var o in _overlays.ToList()) o.ForceClose();
        _overlays.Clear();
        _overlayScreenKey = "";
    }

    private static string ScreenKey() => string.Join(";",
        System.Windows.Forms.Screen.AllScreens
            .Select(sc => $"{sc.Bounds.Left},{sc.Bounds.Top},{sc.Bounds.Width}x{sc.Bounds.Height}@{Native.DpiScaleForRect(sc.Bounds):0.00}")
            .OrderBy(x => x));

    private void ShowOverlay(Session live, string app)
    {
        string key = ScreenKey();
        var screens = System.Windows.Forms.Screen.AllScreens;
        // An overlay stranded on another virtual desktop covers
        // nothing here: recreate it on the current desktop.
        if (_overlays.Count > 0 && _overlays.Any(o =>
                !Native.IsOnCurrentVirtualDesktop(
                    new WindowInteropHelper(o).Handle)))
            CloseOverlays();
        if (_overlays.Count > 0 && key == _overlayScreenKey
            && _overlays.Count == screens.Length
            && _overlays.All(o => o.IsVisible))
        {
            // Re-assert position and topmost every tick: a moved,
            // minimised-away, or demoted overlay is put back.
            foreach (var o in _overlays)
            {
                o.Update(app, live.DistractionAttempts);
                o.Reassert();
            }
            return;
        }
        // Missing, closed, minimised-away, or screens changed: recreate
        // one overlay per screen, so no monitor is a free pass.
        CloseOverlays();
        _overlayScreenKey = key;
        foreach (var screen in screens)
        {
            var overlay = new OverlayWindow(app, live.DistractionAttempts,
                onReturn: () => { CloseOverlays(); Show(); WindowState = WindowState.Normal; Activate(); Show(() => SessionPage(live)); },
                onEmergency: () => { CloseOverlays(); EmergencyAction(); },
                bounds: screen.Bounds);
            overlay.Closed += (_, _) => _overlays.Remove(overlay);
            _overlays.Add(overlay);
            overlay.Opacity = 0;
            overlay.Show();
            Native.PlaceWindowPhysical(
                new WindowInteropHelper(overlay).Handle, screen.Bounds);
            overlay.Opacity = 1;
        }
    }

    internal void Notify(string title, string body, bool escalate = false)
    {
        if (_tray is not null)
        {
            try { _tray.ShowBalloonTip(6000, title, body, System.Windows.Forms.ToolTipIcon.Info); } catch { }
        }
        else
        {
            // No tray: flash the taskbar button instead of silence.
            try { Native.FlashWindow(new WindowInteropHelper(this).Handle); } catch { }
        }
        if (Store.Data.Settings.AlertsSound)
        {
            try { SystemSounds.Exclamation.Play(); } catch { }
            if (escalate && Store.Data.Settings.AlertsEscalate)
            {
                var t = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3) };
                int n = 0;
                t.Tick += (_, _) => { try { SystemSounds.Exclamation.Play(); } catch { } if (++n >= 2) t.Stop(); };
                t.Start();
            }
        }
    }

    // ---------------- tray + hotkeys ----------------
    private void SetupTray()
    {
        try
        {
            _tray = new System.Windows.Forms.NotifyIcon
            {
                Visible = true, Text = "Djn Proctor — المراقب",
                Icon = System.Drawing.Icon.ExtractAssociatedIcon(Environment.ProcessPath!)
            };
            var menu = new System.Windows.Forms.ContextMenuStrip
            {
                RightToLeft = L.Ar
                    ? System.Windows.Forms.RightToLeft.Yes
                    : System.Windows.Forms.RightToLeft.No,
            };
            menu.Items.Add(L.T("فتح", "Open"), null, (_, _) => ShowWindow());
            menu.Items.Add(L.T("بدء التحقق (Ctrl+Alt+P)", "Start check-in (Ctrl+Alt+P)"), null, (_, _) => HotkeyCheckin());
            menu.Items.Add(L.T("طلب خروج (Ctrl+Alt+X)", "Request exit (Ctrl+Alt+X)"), null, (_, _) => HotkeyExit());
            menu.Items.Add(L.Emergency + " (Ctrl+Alt+E)", null, (_, _) => EmergencyAction());
            _tray.ContextMenuStrip = menu;
            _tray.DoubleClick += (_, _) => ShowWindow();
        }
        catch { _tray = null; }
    }

    private void UpdateTray(Session live)
    {
        if (_tray == null) return;
        int left = SessionLifecycle.RemainingFocusMinutes(live);
        _tray.Text = $"Djn Proctor · {L.StateName(live.State)} · {left} min";
    }

    private void UnregisterHotkeys()
    {
        try
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            foreach (int id in _registeredHotkeys) Native.UnregisterHotKey(hwnd, id);
            _registeredHotkeys.Clear();
        }
        catch { /* closing anyway */ }
    }

    private void RegisterHotkeys()
    {
        try
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            var failed = new List<string>();
            void Register(int id, uint vk, string label)
            {
                if (Native.RegisterHotKey(hwnd, id,
                        Native.MOD_CONTROL | Native.MOD_ALT | Native.MOD_NOREPEAT, vk))
                    _registeredHotkeys.Add(id);
                else failed.Add(label);
            }
            Register(1, 0x50, "Ctrl+Alt+P"); // P
            Register(2, 0x58, "Ctrl+Alt+X"); // X
            Register(3, 0x45, "Ctrl+Alt+E"); // E
            if (failed.Count > 0 && _hotkeyLabel != null)
                _hotkeyLabel.Text = L.T(
                    $"اختصارات لم تُسجَّل (مستخدمة من تطبيق آخر): {string.Join("، ", failed)}. الأزرار والقائمة تعمل.",
                    $"Hotkeys not registered (taken by another app): {string.Join(", ", failed)}. Buttons and tray still work.");
            HwndSource.FromHwnd(hwnd)?.AddHook((IntPtr h, int msg, IntPtr w, IntPtr l, ref bool handled) =>
            {
                if (msg == Native.WM_HOTKEY)
                {
                    handled = true;
                    switch (w.ToInt32()) { case 1: HotkeyCheckin(); break; case 2: HotkeyExit(); break; case 3: EmergencyAction(); break; }
                }
                return IntPtr.Zero;
            });
        }
        catch { /* hotkeys are a convenience; tray and buttons remain */ }
    }

    internal void HotkeyCheckin()
    {
        if (UpdateInProgress) return;
        ShowWindow();
        var next = Store.Data.Sessions
            .Where(s => s.State is SessionState.Scheduled or SessionState.Checkin)
            .OrderBy(s => s.PlannedStart).FirstOrDefault();
        if (next != null) Show(() => CheckinPage(next));
        else Show(DashboardPage);
    }
    internal void HotkeyExit()
    {
        if (UpdateInProgress) return;
        ShowWindow();
        var live = Store.Data.Sessions.FirstOrDefault(
            s => s.State is SessionState.Active or SessionState.Paused or SessionState.Break);
        if (live != null) Show(() => ExitGatePage(live));
        else Ui.Info(this, "Djn Proctor", L.T("لا جلسة جارية لطلب الخروج منها.", "No running session to request exit from."));
    }

    internal void EmergencyAction()
    {
        // Emergency is never blocked by the update handoff.
        var live = LiveSession;
        ShowWindow();
        if (live == null)
        {
            Ui.Info(this, L.Emergency, L.T("لا جلسة جارية. اتصل بالطوارئ فورًا إن كنت في خطر؛ هذا التطبيق لا يحجب أي مكالمة.",
                "No session is running. Call emergency services at once if you are in danger; this app never blocks any call."));
            return;
        }
        bool gated = Store.Gated;
        try { EndSession(live, SessionState.Broken, emergency: true); }
        catch { /* emergency ending never breaks on save/hosts */ }
        Show(() => RecordPage(live));
        if (gated)
            // Safety first: blocking is removed now, but the gate
            // forbids saving, so this ending is reported plainly
            // instead of silently vanishing on restart.
            Notify(L.Emergency,
                L.T("أُنهيت الجلسة للطوارئ وأُزيل الحظر الآن، لكن بوابة القراءة فقط/المرساة منعت الحفظ: عند إعادة التشغيل ستظهر الجلسة جارية كما كانت حتى تقرر في البوابة. سلامتك أولًا، وهذا البلاغ حتى لا يضيع ما حدث بصمت.",
                    "The session was ended for the emergency and blocking removed now, but the read-only/anchor gate prevented saving: on restart the session will show as running again until you decide at the gate. Your safety comes first; this notice is so what happened is not silently lost."), escalate: true);
    }

    internal void EndSession(Session s, SessionState finalState, bool emergency = false)
    {
        long now = Time.NowMs();
        var tpl = TemplateOf(s);
        // Close an open pause/break through Core so overrun/late minutes are
        // recorded by the same rule that scores them.
        if (s.State == SessionState.Paused)
        {
            int before = s.PauseMinutesTotal;
            int overrun;
            if (tpl != null) overrun = SessionLifecycle.EndPause(s, tpl, now);
            else
            {
                s.PauseMinutesTotal = (int)Math.Min(DocumentBounds.MaxCounter,
                    (long)s.PauseMinutesTotal
                    + (long)Math.Ceiling(Math.Max(0, s.PauseElapsedMs) / 60000.0));
                overrun = 0;
                s.PauseStartedAt = null; s.PauseElapsedMs = 0;
                SessionLifecycle.Transition(s, SessionState.Active, now);
            }
            Store.Log(EventTypes.PauseEnded, s.Id,
                $"minutes={s.PauseMinutesTotal - before}"
                + (overrun > 0 ? $";over={overrun}" : ""));
        }
        if (s.State == SessionState.Break)
        {
            int before = s.BreakMinutesTotal;
            int late;
            if (tpl != null) late = SessionLifecycle.EndBreak(s, tpl, now);
            else
            {
                s.BreakMinutesTotal = (int)Math.Min(DocumentBounds.MaxCounter,
                    (long)s.BreakMinutesTotal
                    + (long)Math.Ceiling(Math.Max(0, s.BreakElapsedMs) / 60000.0));
                late = 0;
                s.BreakStartedAt = null; s.BreakElapsedMs = 0; s.BlockFocusMs = 0;
                SessionLifecycle.Transition(s, SessionState.Active, now);
            }
            if (late > 0)
                Store.Log(EventTypes.BreakReturnLate, s.Id, $"minutes={late}");
            Store.Log(EventTypes.BreakEnded, s.Id,
                $"minutes={s.BreakMinutesTotal - before}");
        }
        if (emergency) s.EmergencyBypass = true;
        CloseOverlays();
        SessionLifecycle.Transition(s, finalState, now);
        CleanupBlocking(forceToast: emergency);
        Scoring.CloseScores(s, Store.Data.Events,
            ExitEvaluator.CountRetriesInCooldown(Store.Data.ExitRequests, s.Id));
        // Emergency writes the pair, as on Android:
        // emergency_bypass then session_broken, both at the
        // session's own end stamp, so strict form (each
        // terminal event carries EndedAt) holds and export
        // never refuses the record it just wrote. Import
        // still accepts the old single-event form.
        long endStamp = s.EndedAt ?? now;
        if (emergency)
        {
            Store.Log(EventTypes.EmergencyBypass, s.Id, "", endStamp);
            Store.Log(EventTypes.SessionBroken, s.Id, "", endStamp);
        }
        else
            Store.Log(finalState == SessionState.Completed
                ? EventTypes.SessionCompleted
                : EventTypes.SessionBroken, s.Id, "", endStamp);
        // A full disk or a hosts failure never breaks the
        // ending itself: the session is closed in memory, the
        // save failure is reported, and saving retries.
        bool saved;
        try { saved = Store.Save(); }
        catch { saved = false; }
        if (!saved)
            Notify(L.T("تعذّر الحفظ", "Save failed"),
                L.T("انتهت الجلسة، لكن حفظ المحضر فشل (تحقق من مساحة القرص). سيُعاد الحفظ، ولا شيء آخر تعطّل.",
                    "The session ended, but saving its record failed (check disk space). Saving will retry; nothing else was blocked."),
                escalate: true);
        UpdateTrayIdle();
    }

    internal void ApplyBlocking(Session s)
    {
        if (_sessionEnding || Store.Gated || UpdateInProgress
            || Store.SuppressShutdownSave) return;
        var area = AreaOf(s);
        _hostsRemovalRecorded = false;
        bool hostsWanted = Store.State.HostsBlocking
            && area != null && area.BlockedSites.Count > 0;
        if (!hostsWanted)
        {
            // Hosts turned off, no area, or no sites: a section
            // from an earlier configuration must not linger.
            if (Store.State.HostsAppliedDomains.Count > 0)
            {
                string staleToken = Store.State.HostsToken;
                var staleDomains =
                    Store.State.HostsAppliedDomains.ToList();
                EnqueueHosts(async () =>
                {
                    var result = Native.RemoveHostsBlock(
                        staleToken, staleDomains);
                    var verdict = Native.HostsInspect(
                        staleDomains, staleToken);
                    await Dispatcher.InvokeAsync(() =>
                    {
                        if (HostsCallbackSuppressed()) return;
                        if (result == Native.HostsResult.Ok
                            && verdict is not null
                            && !verdict.Present
                            && !verdict.ForeignPresent)
                        {
                            Store.State.HostsAppliedDomains.Clear();
                            SnapshotHostsRecord();
                        }
                        else
                        {
                            Store.Log(EventTypes.PermissionLost,
                                s.Id, "kind=hosts_block_failed");
                            Notify(L.T("حظر المواقع", "Site blocking"),
                                L.T("تعذّرت إزالة قسم حظر مواقع سابق من ملف hosts. بقي سجل المجالات، وسُجّل الفشل. راجع الملف يدويًا.",
                                    "A previous site-blocking section could not be removed from the hosts file. The domains record is kept and the failure is logged. Review the file manually."),
                                escalate: true);
                        }
                        Store.SaveSoon();
                    });
                });
            }
        }
        if (hostsWanted && area is not null)
        {
            var sites = area.BlockedSites.Where(d => !area.AllowedSites.Any(a =>
                string.Equals(Validation.NormalizeSiteForCompare(a),
                    Validation.NormalizeSiteForCompare(d),
                    StringComparison.OrdinalIgnoreCase))).ToList();
            string token = Store.State.HostsToken;
            string sessionId = s.Id;
            // Hosts file work off the UI thread, serialized with
            // cleanup; the verdict (SectionIntact after apply,
            // bypass inside an old/foreign section) is checked
            // on the file as written, warned about without a
            // modal dialog, and recorded.
            EnqueueHosts(async () =>
            {
                bool stillLive = await Dispatcher.InvokeAsync(() =>
                    !HostsCallbackSuppressed()
                    && Store.Data.Sessions.Any(x => Validation.NormalizedIdKey(x.Id)
                            == Validation.NormalizedIdKey(sessionId)
                        && x.IsLive));
                if (!stillLive || _sessionEnding) return;
                bool preexisting = Native.HostsInspect(sites, token)
                    ?.OutsideMapping ?? false;
                if (_sessionEnding) return;
                var result = Native.ApplyHostsBlock(sites, token);
                if (_sessionEnding)
                {
                    // Shutdown began during the apply:
                    // cleanup wins, never a fresh section.
                    Native.RemoveHostsBlock(token, sites);
                    return;
                }
                // OutsideMapping means the section landed but
                // a pre-existing mapping bypasses it: domains
                // are recorded for cleanup and the bypass is
                // reported, exactly as a clean apply with a
                // bypass verdict.
                bool landed = result is Native.HostsResult.Ok
                    or Native.HostsResult.OutsideMapping;
                var verdict = landed
                    ? Native.HostsInspect(sites, token) : null;
                bool intact = verdict?.Intact ?? false;
                bool bypass = landed
                    && (result == Native.HostsResult.OutsideMapping
                        || preexisting
                        || (verdict?.OutsideMapping ?? false)
                        || !intact);
                await Dispatcher.InvokeAsync(() =>
                {
                    if (HostsCallbackSuppressed()) return;
                    if (landed)
                    {
                        Store.State.HostsAppliedDomains =
                            sites.Where(Validation.IsBareDomain)
                                .Select(Validation.NormalizeDomain).ToList();
                        SnapshotHostsRecord();
                        if (bypass)
                        {
                            _hostsRemovalRecorded = true;
                            Store.Log(EventTypes.PermissionLost, sessionId,
                                "kind=hosts_block_failed");
                            Notify(L.T("حظر المواقع", "Site blocking"),
                                L.T("تنبيه: يوجد تعيين يتجاوز حظر المواقع (خارج قسم المراقب أو داخل قسم قديم/أجنبي) أو لم يثبت قسم الحظر بعد تطبيقه، فبعض المجالات قد لا تُحجب فعليًا. سُجّل ذلك؛ راجع ملف hosts وأزل التعيين المتجاوز يدويًا أو من الإعدادات للحظر الكامل.",
                                    "Warning: a mapping bypasses site blocking (outside the proctor's section or inside an old/foreign section), or the blocking section did not verify intact after applying, so some domains may not actually be blocked. That is recorded; review the hosts file and remove the bypassing mapping manually or from Settings for full blocking."),
                                escalate: true);
                        }
                    }
                    else if (result == Native.HostsResult.NoValidDomains)
                    {
                        Store.State.HostsAppliedDomains.Clear();
                        Store.Log(EventTypes.PermissionLost, sessionId, "kind=hosts_not_applied");
                        Notify(L.T("حظر المواقع", "Site blocking"),
                            L.T("كل المجالات المحظورة غير صالحة، فلم يُطبَّق أي حظر مواقع وأُزيل أي قسم سابق. الجلسة مستمرة وحظر التطبيقات يعمل، وسُجّل ذلك.", "Every blocked domain is invalid, so no site blocking was applied and any previous section was removed. The session continues, app blocking works, and that is recorded."),
                            escalate: true);
                    }
                    else
                    {
                        Store.Log(EventTypes.PermissionLost, sessionId,
                            "kind=hosts_block_failed");
                        Notify(L.T("حظر المواقع", "Site blocking"),
                            result == Native.HostsResult.EncodingUnsupported
                                ? L.T("ملف hosts بترميز UTF-16، فلم يُلمس ولم يُدَّعَ أن الحظر مطبق. حوّله إلى ANSI/UTF-8 يدويًا إن أردت حظر المواقع. الجلسة مستمرة وحظر التطبيقات يعمل، وسُجّل ذلك.", "The hosts file is UTF-16 encoded, so it was left untouched and blocking is not claimed applied. Convert it to ANSI/UTF-8 manually if you want site blocking. The session continues, app blocking works, and that is recorded.")
                                : result == Native.HostsResult.ReadOnlyFile
                                ? L.T("ملف hosts للقراءة فقط، فلم تُكتب فيه ولم تُغيَّر صفته بصمت. أزل صفة القراءة فقط يدويًا إن أردت حظر المواقع. الجلسة مستمرة وحظر التطبيقات يعمل، وسُجّل ذلك.", "The hosts file is read-only, so nothing was written and its attribute was not silently changed. Clear the read-only attribute manually if you want site blocking. The session continues, app blocking works, and that is recorded.")
                                : L.T("تعذّرت كتابة ملف hosts (يحتاج صلاحية إدارة). الجلسة مستمرة، وحظر التطبيقات يعمل، وسُجّل فقدان الصلاحية.", "The hosts file could not be written (admin rights required). The session continues, app blocking works, and the permission loss is recorded."),
                            escalate: true);
                    }
                    Store.SaveSoon();
                });
            });
        }
        if (Store.Data.Settings.DndDuringSession)
        {
            Store.SuppressToastsAboveLock();
            if (Store.ToastRestoreFailed)
                Notify(L.T("تنبيهات شاشة القفل", "Lock-screen toasts"),
                    L.T("تعذّرت قراءة قيمة التنبيهات الأصلية من الريجستري، فلم تُغيَّر أصلًا حتى لا تُحذف قيمة أصلية عند الاستعادة.",
                        "The original toast value could not be read from the registry, so it was left unchanged rather than risk deleting an original value on restore."),
                    escalate: true);
        }
    }

    internal void CleanupBlocking(bool forceToast = false)
    {
        // Non-blocking: removal runs on the hosts chain off the
        // UI thread; failure is logged and notified, never a
        // modal dialog holding an ending (emergency above all).
        string token = Store.State.HostsToken;
        EnqueueHosts(async () =>
        {
            var domains = await Dispatcher.InvokeAsync(() =>
                Store.State.HostsAppliedDomains.ToList());
            var result = Native.RemoveHostsBlock(token, domains);
            var verdict = Native.HostsInspect(domains, token);
            bool foreign = verdict is null || verdict.ForeignPresent;
            bool present = verdict is null || verdict.Present;
            await Dispatcher.InvokeAsync(() =>
            {
                if (HostsCallbackSuppressed()) return;
                if (result == Native.HostsResult.Ok && !foreign && !present)
                {
                    Store.State.HostsAppliedDomains.Clear();
                    SnapshotHostsRecord();
                    _hostsRemovalRecorded = false;
                }
                else
                {
                    Store.Log(EventTypes.PermissionLost, null,
                        "kind=hosts_block_failed");
                    Notify(L.T("حظر المواقع", "Site blocking"),
                        result == Native.HostsResult.ReadOnlyFile
                            ? L.T("ملف hosts للقراءة فقط، فتعذّرت إزالة قسم الحظر ولم تُغيَّر صفته بصمت. بقي سجل المجالات المطبقة، وسُجّل الفشل. أزل صفة القراءة فقط وأزل القسم يدويًا.", "The hosts file is read-only, so the blocking section could not be removed and its attribute was not silently changed. The applied-domains record is kept and the failure is logged. Clear the read-only attribute and remove the section manually.")
                            : result == Native.HostsResult.EncodingUnsupported
                            ? L.T("ملف hosts بترميز UTF-16، فلم يُلمس. بقي سجل المجالات المطبقة، وسُجّل الفشل. راجع الملف يدويًا.", "The hosts file is UTF-16 encoded, so it was left untouched. The applied-domains record is kept and the failure is logged. Review the file manually.")
                            : L.T("تعذّرت إزالة قسم حظر المواقع من ملف hosts (محتواه تغيّر، أو بقي قسم بتوكن قديم، أو يحتاج صلاحية إدارة). بقي سجل المجالات المطبقة، وسُجّل الفشل. راجع الملف يدويًا أو نظّف قسم التوكن القديم من الإعدادات.", "The site-blocking section could not be removed from the hosts file (its content changed, an old-token section remains, or admin rights are needed). The applied-domains record is kept and the failure is logged. Review the file manually, or clean the old-token section from Settings."),
                        escalate: true);
                }
                Store.SaveSoon();
            });
        });
        // Emergency during the gate still restores toasts.
        Store.RestoreToastsAboveLock(force: forceToast);
    }

    private void UpdateTrayIdle() { if (_tray != null) _tray.Text = "Djn Proctor — المراقب"; }
}

/// Full-screen focus overlay shown when a blocked process comes forward.
/// It cannot be closed or minimised away (Alt+F4 and Win+M included);
/// only its own Return/Emergency buttons dismiss it, through ForceClose.
public sealed class OverlayWindow : Window
{
    private readonly TextBlock _msg;
    private readonly System.Drawing.Rectangle? _bounds;
    private bool _allowClose;
    public string ShownApp { get; private set; }
    public int ShownAttempts { get; private set; }

    public OverlayWindow(string app, int attemptNumber, Action onReturn,
        Action onEmergency, System.Drawing.Rectangle? bounds = null)
    {
        ShownApp = app; ShownAttempts = attemptNumber;
        _bounds = bounds;
        WindowStyle = WindowStyle.None;
        ResizeMode = ResizeMode.NoResize;
        if (bounds is { } b)
        {
            // Screen.Bounds are physical pixels; WPF positions in DIP.
            // Convert with the DPI of the monitor the overlay covers.
            // Whole-chain DIP geometry, unified with the
            // main window and dialogs: pairwise conversion
            // misplaces overlays on a third mixed-DPI screen.
            var screens = System.Windows.Forms.Screen.AllScreens;
            var rects = screens.Select(sc =>
                new WindowGeometry.MonitorRect(
                    sc.Bounds.Left, sc.Bounds.Top,
                    sc.Bounds.Width, sc.Bounds.Height,
                    sc.Bounds.Left, sc.Bounds.Top,
                    sc.Bounds.Width, sc.Bounds.Height,
                    Native.DpiScaleForRect(sc.Bounds),
                    sc.Primary)).ToList();
            int index = Array.FindIndex(screens,
                sc => sc.Bounds == b);
            var dip = index >= 0
                ? WindowGeometry.DipWorkRects(rects)[index]
                : WindowGeometry.DipRect(
                    b.Left, b.Top, b.Width, b.Height,
                    Native.DpiScaleForRect(b),
                    b.Left, b.Top, b.Width, b.Height,
                    Native.DpiScaleForRect(b));
            WindowState = WindowState.Normal;
            Left = dip.Left; Top = dip.Top;
            Width = dip.Width; Height = dip.Height;
        }
        else WindowState = WindowState.Maximized;
        Topmost = true; Background = Ui.Bg; ShowInTaskbar = false;
        FlowDirection = L.Ar ? System.Windows.FlowDirection.RightToLeft : System.Windows.FlowDirection.LeftToRight;
        _msg = Ui.T(ProctorText.DistractionAttempt(L.Lang, app, attemptNumber), 26, true);
        _msg.TextAlignment = TextAlignment.Center;
        var panel = Ui.V(Ui.T("Djn Proctor · " + L.Subtitle, 18, true, Ui.Gold), _msg,
            Ui.H(Ui.Btn(L.T("عودة إلى الجلسة", "Return to the session"), onReturn, primary: true),
                 Ui.Btn("⚠ " + L.Emergency, onEmergency, danger: true)));
        panel.HorizontalAlignment = System.Windows.HorizontalAlignment.Center;
        panel.VerticalAlignment = VerticalAlignment.Center;
        foreach (UIElement c in panel.Children) if (c is FrameworkElement f) f.HorizontalAlignment = System.Windows.HorizontalAlignment.Center;
        Content = panel;
        Closing += (_, e) =>
        {
            // Alt+F4 / system close: refused. Only ForceClose dismisses.
            if (!_allowClose) e.Cancel = true;
        };
        StateChanged += (_, _) =>
        {
            // Win+M / minimise-all: come straight back.
            if (WindowState == WindowState.Minimized)
                Dispatcher.BeginInvoke(() =>
                {
                    WindowState = WindowState.Normal;
                    Activate();
                });
        };
        PreviewKeyDown += (_, e) =>
        {
            if (e.Key == System.Windows.Input.Key.F4
                && (System.Windows.Input.Keyboard.Modifiers
                    & System.Windows.Input.ModifierKeys.Alt) != 0)
                e.Handled = true;
        };
    }

    public void ForceClose()
    {
        _allowClose = true;
        Close();
    }

    /// <summary>Put the overlay back exactly over its monitor,
    /// topmost and visible, whatever moved or demoted it.</summary>
    public void Reassert()
    {
        if (WindowState == WindowState.Minimized)
            WindowState = WindowState.Normal;
        if (!IsVisible) Show();
        Opacity = 1;
        Topmost = false;
        Topmost = true;
        if (_bounds is { } b)
            Native.PlaceWindowPhysical(
                new WindowInteropHelper(this).Handle, b);
    }

    public void Update(string app, int attemptNumber)
    {
        if (app == ShownApp && attemptNumber == ShownAttempts && IsVisible
            && WindowState != WindowState.Minimized)
            return;
        ShownApp = app; ShownAttempts = attemptNumber;
        _msg.Text = ProctorText.DistractionAttempt(L.Lang, app, attemptNumber);
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        if (!IsVisible) { Show(); Activate(); }
    }
}
