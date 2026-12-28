namespace DjnProctor.Core;

public enum ProctorLanguage { Arabic, English }

/// <summary>Every word the proctor says, in Arabic and English, in one place
/// for the UI to use. Voice: a veteran professor proctoring an exam — calm,
/// formal, exact; states facts and rules, gives reasons, never insults,
/// never shouts, never accuses without a recorded fact.</summary>
public static class ProctorText
{
    public static ProctorLanguage FromSettings(Settings settings, bool systemIsArabic) =>
        settings.Language switch
        {
            "ar" => ProctorLanguage.Arabic,
            "en" => ProctorLanguage.English,
            _ => systemIsArabic ? ProctorLanguage.Arabic : ProctorLanguage.English,
        };

    private static string Pick(ProctorLanguage lang, string ar, string en) =>
        lang == ProctorLanguage.Arabic ? ar : en;

    public static string AppName(ProctorLanguage lang) =>
        Pick(lang, "المراقب", "Djn Proctor");

    public static string HonestLimit(ProctorLanguage lang) => Pick(lang,
        "تنبيه صريح: صاحب الجهاز بصلاحيات المدير يستطيع تجاوز أي حاجب. " +
        "السجل يجعل العبث ظاهرًا، ولا يدّعي أنه يجعله مستحيلًا.",
        "Stated plainly: a device owner with admin rights can defeat any blocker. " +
        "The log makes tampering visible; it does not claim to make it impossible.");

    public static string Announcement(ProctorLanguage lang, string areaName,
        string goal, int minutes, Strictness strictness) => Pick(lang,
        $"تبدأ الآن جلسة في «{areaName}». الهدف المسجّل: {goal}. " +
        $"المدة {minutes} دقيقة، ومستوى الصرامة: {StrictnessName(lang, strictness)}. " +
        "قوائم الحجب مقفلة من هذه اللحظة حتى نهاية الجلسة. " +
        "الخروج المبكر لا يكون إلا بطلب يُفحص، والطوارئ لا تنتظر إذنًا. بالتوفيق.",
        $"The session in \"{areaName}\" begins now. Recorded goal: {goal}. " +
        $"Duration {minutes} minutes, strictness: {StrictnessName(lang, strictness)}. " +
        "The blocking lists are locked from this moment until the session ends. " +
        "Early exit is by examined request only; an emergency never waits for permission. Proceed.");

    public static string StrictnessName(ProctorLanguage lang, Strictness s) => s switch
    {
        Strictness.Exam => Pick(lang, "امتحان", "exam"),
        Strictness.Strict => Pick(lang, "صارم", "strict"),
        _ => Pick(lang, "معتاد", "standard"),
    };

    public static string Reminder(ProctorLanguage lang, Scheduling.ReminderKind kind,
        string areaName, string goal) => kind switch
    {
        Scheduling.ReminderKind.Before10 => Pick(lang,
            $"بعد عشر دقائق تبدأ جلسة «{areaName}». الهدف: {goal}. جهّز أدواتك من الآن.",
            $"Your \"{areaName}\" session begins in ten minutes. Goal: {goal}. Prepare your tools now."),
        Scheduling.ReminderKind.AtStart => Pick(lang,
            $"حان وقت جلسة «{areaName}». سجّل حضورك وابدأ. الهدف: {goal}.",
            $"It is time for your \"{areaName}\" session. Check in and begin. Goal: {goal}."),
        Scheduling.ReminderKind.Late5 => Pick(lang,
            $"مرّت خمس دقائق على موعد جلسة «{areaName}» ولم تبدأ بعد. التأخير يُسجَّل ويُخصم.",
            $"Five minutes have passed since your \"{areaName}\" session was due. Lateness is recorded and deducted."),
        _ => Pick(lang,
            $"مرّت خمس عشرة دقيقة على موعد جلسة «{areaName}». بعد خمس عشرة دقيقة أخرى تُسجَّل الجلسة فائتة.",
            $"Fifteen minutes have passed since your \"{areaName}\" session was due. In fifteen more it will be recorded as missed."),
    };

    public static string Missed(ProctorLanguage lang, string areaName) => Pick(lang,
        $"سُجّلت جلسة «{areaName}» فائتة؛ لم يحدث تسجيل حضور خلال ثلاثين دقيقة. " +
        "يمكنك استردادها اليوم أو غدًا، بحدّ جلستين مستردتين في اليوم، أو إلغاؤها مع بقاء السجل.",
        $"The \"{areaName}\" session is recorded as missed; no check-in occurred within thirty minutes. " +
        "You may recover it today or tomorrow, at most two recovered sessions per day, or cancel it with the record kept.");

    public static string DistractionAttempt(ProctorLanguage lang, string name, int attemptNumber) =>
        Pick(lang,
            $"محاولة الوصول إلى «{name}» مسجّلة، وهي المحاولة رقم {attemptNumber} في هذه الجلسة. " +
            "عد إلى عملك؛ الجلسة مستمرة.",
            $"The attempt to reach \"{name}\" is recorded; it is attempt {attemptNumber} in this session. " +
            "Return to your work; the session continues.");

    public static string PauseOverrun(ProctorLanguage lang, int overrunMinutes) => Pick(lang,
        $"تجاوزت الإيقاف المؤقت بمقدار {overrunMinutes} دقيقة. سُجّل التجاوز وسيُخصم من الدرجة.",
        $"You overran the pause by {overrunMinutes} minutes. The overrun is recorded and will be deducted.");

    public static string BreakReturnLate(ProctorLanguage lang, int lateMinutes) => Pick(lang,
        $"عدت من الاستراحة متأخرًا {lateMinutes} دقيقة. سُجّل التأخير وسيُخصم من الدرجة.",
        $"You returned from the break {lateMinutes} minutes late. The lateness is recorded and will be deducted.");

    public static string EmergencyAction(ProctorLanguage lang) => Pick(lang,
        "طوارئ — سلامة أو صحة", "Emergency — safety or health");

    public static string EmergencyClosed(ProctorLanguage lang) => Pick(lang,
        "أُغلقت الجلسة لبند الطوارئ وسُجّلت منكسرة. السلامة أولًا دائمًا، ولا لوم في ذلك.",
        "The session is closed under the emergency provision and recorded as broken. Safety comes first, always, and there is no blame in that.");

    /// <summary>Plain-language text for one exit-evaluation factor code.</summary>
    public static string ExitFactorText(ProctorLanguage lang, string code) => code switch
    {
        "category_health" => Pick(lang, "الفئة: صحة", "Category: health"),
        "category_family" => Pick(lang, "الفئة: عائلة", "Category: family"),
        "category_work_urgent" or "category_workurgent" => Pick(lang, "الفئة: عمل عاجل", "Category: urgent work"),
        "category_technical" => Pick(lang, "الفئة: عطل تقني", "Category: technical fault"),
        "consequence_concrete" => Pick(lang,
            "الأثر المذكور محدد: ضرر أو موعد أو شخص بعينه",
            "The stated consequence is concrete: a harm, a deadline, or a named person"),
        "oversized_text" => Pick(lang,
            "نص أطول من الحد المسموح؛ الحشو لا يصنع حجة",
            "Text beyond the allowed length; padding makes no case"),
        "consequence_vague" => Pick(lang,
            "الأثر المذكور غير محدد، أو أقصر من أن يُفحص",
            "The stated consequence is vague, or too short to examine"),
        "someone_else_can_handle" => Pick(lang,
            "يوجد من يستطيع تولّي الأمر، أو يُنهى في أقل من دقيقتين دون مغادرة",
            "Someone else can handle it, or it can be done in under two minutes without leaving"),
        "knew_before_session" => Pick(lang,
            "علمت بالأمر قبل الجلسة وبدأت رغم ذلك",
            "You knew of this before the session and started anyway"),
        "reason_too_thin" => Pick(lang,
            "نص السبب قصير أو مكرر الكلمات",
            "The reason text is too short or mostly repeated words"),
        "repeated_category_rejections" => Pick(lang,
            "رُفضت طلبات من الفئة نفسها خلال الأيام السبعة الماضية",
            "Requests in the same category were rejected in the last seven days"),
        "recent_completions" => Pick(lang,
            "أتممت خمس جلسات أو أكثر خلال الأيام السبعة الماضية",
            "You completed five or more sessions in the last seven days"),
        "recent_broken_sessions" => Pick(lang,
            "انكسرت جلستان أو أكثر خلال الأيام السبعة الماضية",
            "Two or more sessions were broken in the last seven days"),
        "almost_finished" => Pick(lang,
            "تبقّى أقل من عشر دقائق؛ إتمام الجلسة أولى",
            "Less than ten minutes remain; finishing is the better course"),
        "ai_approval_below_local_floor" => Pick(lang,
            "وافق الفحص الخارجي، لكن الدرجة المحلية دون الحد الذي يسمح باعتماد موافقته",
            "The external review approved, but the local score is below the floor at which its approval may stand"),
        "ai_consent_not_bound" => Pick(lang,
            "موافقة الإرسال غير مربوطة بهذه الوجهة، فلم يُرسل شيء واعتمد قرار الفحص المحلي",
            "Sending consent is not bound to this destination, so nothing was sent and the local decision stands"),
        "ai_unavailable_local_stands" => Pick(lang,
            "تعذّر الوصول إلى الفحص الخارجي، فاعتمد قرار الفحص المحلي",
            "The external review could not be reached, so the local decision stands"),
        _ => code,
    };

    public static string ExitApproved(ProctorLanguage lang, int score) => Pick(lang,
        $"قُبل طلب الخروج. الدرجة {score} من حدّ القبول {ExitEvaluator.ApprovalThreshold}. " +
        "ستظهر كلمة سر من ثمانية أحرف مرة واحدة، صالحة ثلاث دقائق. " +
        "بإدخالها تُغلق الجلسة منكسرة، لا مكتملة.",
        $"The exit request is approved. Score {score} against the threshold of {ExitEvaluator.ApprovalThreshold}. " +
        "An eight-character code will be shown once, valid for three minutes. " +
        "Entering it closes the session as broken, not completed.");

    public static string ExitRejected(ProctorLanguage lang, int score, int cooldownMinutes) =>
        Pick(lang,
            $"رُفض طلب الخروج. الدرجة {score}، وحدّ القبول {ExitEvaluator.ApprovalThreshold}. " +
            $"الأسباب مذكورة بندًا بندًا أعلاه. طلب جديد بعد {cooldownMinutes} دقيقة، " +
            "والأولى أن تعود إلى عملك الآن.",
            $"The exit request is rejected. Score {score}, threshold {ExitEvaluator.ApprovalThreshold}. " +
            $"The reasons are listed factor by factor above. A new request may be filed in {cooldownMinutes} minutes; " +
            "the better course is to return to your work now.");

    /// <summary>Plain-language text for one scoring deduction code.</summary>
    public static string DeductionText(ProctorLanguage lang, Deduction d) => d.Code switch
    {
        "late_start" => Pick(lang,
            $"بدء متأخر {d.Count} دقيقة: −{d.Points}",
            $"Late start, {d.Count} minutes: −{d.Points}"),
        "distraction_attempt" => Pick(lang,
            $"محاولات تشتيت {d.Count}: −{d.Points}",
            $"Distraction attempts, {d.Count}: −{d.Points}"),
        "pause_overrun" => Pick(lang,
            $"تجاوز الإيقاف المؤقت {d.Count} دقيقة: −{d.Points}",
            $"Pause overrun, {d.Count} minutes: −{d.Points}"),
        "break_return_late" => Pick(lang,
            $"عودة متأخرة من الاستراحة {d.Count} دقيقة: −{d.Points}",
            $"Late return from break, {d.Count} minutes: −{d.Points}"),
        "not_completed_cap" => Pick(lang,
            $"الجلسة لم تكتمل، فالدرجة محدّدة بسقف أربعين: −{d.Points}",
            $"Session not completed; the score is capped at forty: −{d.Points}"),
        "permission_lost" => Pick(lang,
            $"فُقد إذن لازم أثناء الجلسة {d.Count} مرة: −{d.Points}",
            $"A required permission was lost during the session, {d.Count} time(s): −{d.Points}"),
        "clock_changed" => Pick(lang,
            $"تغيّرت ساعة الجهاز أثناء الجلسة {d.Count} مرة: −{d.Points}",
            $"The device clock changed during the session, {d.Count} time(s): −{d.Points}"),
        "tracking_gap" => Pick(lang,
            $"فجوة تتبّع غير مفسّرة تجاوزت دقيقتين {d.Count} مرة: −{d.Points}",
            $"Unexplained tracking gap over two minutes, {d.Count} time(s): −{d.Points}"),
        "device_restarted" => Pick(lang,
            $"أُعيد تشغيل الجهاز أثناء الجلسة {d.Count} مرة: −{d.Points} (يُسجَّل، ولا يُفترض غشًّا)",
            $"Device restarted during the session, {d.Count} time(s): −{d.Points} (recorded, not assumed cheating)"),
        "manual_edit" => Pick(lang,
            $"تعديل يدوي على سجل مغلق {d.Count} مرة: −{d.Points}، ويبقى التعديل ظاهرًا",
            $"Manual edit of a closed record, {d.Count} time(s): −{d.Points}, and the edit stays visible"),
        "cooldown_retry" or "exit_retry_in_cooldown" => Pick(lang,
            $"طلب خروج جديد داخل فترة الانتظار {d.Count} مرة: −{d.Points}",
            $"Exit request retried within the cooldown, {d.Count} time(s): −{d.Points}"),
        _ => $"{d.Code}: −{d.Points}",
    };

    /// <summary>The proctor's closing line on the written record.</summary>
    public static string ClosingLine(ProctorLanguage lang, Session s) => s.State switch
    {
        SessionState.Completed => Pick(lang,
            $"أُغلق المحضر. جلسة مكتملة، ودرجة التركيز {s.FocusScore}، ودرجة النزاهة {s.IntegrityScore}. " +
            "ما سُجّل هنا هو ما حدث، لا أكثر ولا أقل.",
            $"The record is closed. Session completed, focus score {s.FocusScore}, integrity score {s.IntegrityScore}. " +
            "What is written here is what happened, no more and no less."),
        SessionState.Broken when s.EmergencyBypass => EmergencyClosed(lang),
        SessionState.Broken => Pick(lang,
            $"أُغلق المحضر. جلسة منكسرة بخروج معتمد، ودرجة التركيز {s.FocusScore}، ودرجة النزاهة {s.IntegrityScore}. " +
            "الانكسار مسجّل كما هو؛ الجلسة القادمة صفحة جديدة.",
            $"The record is closed. Session broken by approved exit, focus score {s.FocusScore}, integrity score {s.IntegrityScore}. " +
            "The break is recorded as it stands; the next session is a fresh page."),
        SessionState.Missed => Pick(lang,
            "أُغلق المحضر. جلسة فائتة لم يحدث لها تسجيل حضور. الغياب مسجّل، ويمكن استرداد الجلسة في حدود القاعدة.",
            "The record is closed. Session missed, with no check-in. The absence is recorded, and the session may be recovered within the rule."),
        SessionState.Cancelled => Pick(lang,
            "أُغلق المحضر. جلسة ملغاة، وبقي الإلغاء في السجل.",
            "The record is closed. Session cancelled, and the cancellation remains on record."),
        _ => Pick(lang,
            "الجلسة لم تُغلق بعد؛ المحضر يُكتب عند الإغلاق.",
            "The session is not yet closed; the record is written at closing."),
    };

    public static string PatternText(ProctorLanguage lang, Pattern p) => p.Code switch
    {
        "most_attempted" => Pick(lang,
            $"أكثر ما حاولت الوصول إليه: «{p.Subject}» ({p.Count} محاولة).",
            $"Most attempted: \"{p.Subject}\" ({p.Count} attempts)."),
        "failure_hour" => Pick(lang,
            $"أكثر ساعة تنكسر فيها الجلسات أو تفوت: {p.Subject} ({p.Count} مرة).",
            $"The hour with most broken or missed sessions: {p.Subject} ({p.Count} times)."),
        "exit_category" => Pick(lang,
            $"أكثر فئات طلبات الخروج تكرارًا: {p.Subject} ({p.Count} طلب).",
            $"Most repeated exit category: {p.Subject} ({p.Count} requests)."),
        "break_late_trend" => Pick(lang,
            $"تأخر العودة من الاستراحة: {TrendName(lang, p.Subject)} " +
            $"({p.Count} مرة في النصف الثاني من الجلسات المسجلة).",
            $"Late return from breaks: {TrendName(lang, p.Subject)} " +
            $"({p.Count} sessions in the second half of recorded sessions)."),
        _ => $"{p.Code}: {p.Subject} ({p.Count})",
    };

    private static string TrendName(ProctorLanguage lang, string trend) => trend switch
    {
        "worsening" => Pick(lang, "يتزايد", "worsening"),
        "improving" => Pick(lang, "يتحسّن", "improving"),
        _ => Pick(lang, "ثابت", "steady"),
    };

    public static string PatternSuggestion(ProctorLanguage lang, string suggestionCode) =>
        suggestionCode switch
        {
            "suggest_block_earlier" => Pick(lang,
                "أضفه إلى قائمة الحجب في كل المناطق، أو أغلقه قبل تسجيل الحضور.",
                "Add it to the blocked list in every area, or close it before check-in."),
            "suggest_move_session" => Pick(lang,
                "انقل جلسات هذه الساعة إلى وقت آخر، أو قصّر مدتها.",
                "Move sessions at this hour to another time, or shorten them."),
            "suggest_plan_for_category" => Pick(lang,
                "عالج سبب هذه الفئة قبل الجلسة: رسالة مسبقة، أو موعد ثابت خارج وقت التركيز.",
                "Settle this category before the session: a message sent ahead, or a fixed time outside focus hours."),
            "suggest_break_alarm" => Pick(lang,
                "فعّل تنبيه نهاية الاستراحة، واترك الجهاز بعيدًا عنك أثناءها.",
                "Enable the break-end alert, and leave the device away from you during breaks."),
            "suggest_keep_break_routine" => Pick(lang,
                "حافظ على نظام الاستراحة الحالي؛ الأرقام في صالحك.",
                "Keep the current break routine; the numbers are in your favour."),
            _ => suggestionCode,
        };

    public static string NightlyReportLine(ProctorLanguage lang, PeriodReport r) => Pick(lang,
        $"محضر اليوم: مخطط {r.Planned}، مكتمل {r.Completed}، منكسر {r.Broken}، فائت {r.Missed}. " +
        $"دقائق تركيز فعلية {r.FocusMinutes}، ومحاولات تشتيت {r.DistractionAttempts}.",
        $"Today's record: planned {r.Planned}, completed {r.Completed}, broken {r.Broken}, missed {r.Missed}. " +
        $"Actual focus minutes {r.FocusMinutes}, distraction attempts {r.DistractionAttempts}.");
}
