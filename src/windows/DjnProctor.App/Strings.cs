using DjnProctor.Core;

namespace DjnProctor.App;

/// UI labels only. Everything the proctor says (announcements, reminders,
/// exit factors, deductions, closing lines, patterns) comes from
/// Core's ProctorText so both platforms speak with one voice.
public static class L
{
    public static ProctorLanguage Lang { get; private set; } = ProctorLanguage.English;
    public static bool Ar => Lang == ProctorLanguage.Arabic;

    private static bool? _systemIsArabic;

    /// <summary>Captures the system UI language before the app
    /// forces invariant culture, so "follow system language"
    /// actually follows it.</summary>
    public static void CaptureSystemLanguage() =>
        _systemIsArabic = System.Globalization.CultureInfo
            .CurrentUICulture.TwoLetterISOLanguageName == "ar";

    public static void Set(Settings settings) =>
        Lang = ProctorText.FromSettings(settings,
            _systemIsArabic ?? System.Globalization.CultureInfo
                .CurrentUICulture.TwoLetterISOLanguageName == "ar");

    public static string T(string ar, string en) => Ar ? ar : en;

    public static string Subtitle => T("المراقب", "The Proctor");
    public static string Today => T("اليوم", "Today");
    public static string Areas => T("المجالات", "Areas");
    public static string Templates => T("القوالب", "Templates");
    public static string Schedules => T("الجداول", "Schedules");
    public static string Sessions => T("الجلسات", "Sessions");
    public static string Reports => T("التقارير والأنماط", "Reports & patterns");
    public static string Settings => T("الإعدادات", "Settings");
    public static string Save => T("حفظ", "Save");
    public static string Cancel => T("إلغاء", "Cancel");
    public static string Delete => T("حذف", "Delete");
    public static string Edit => T("تعديل", "Edit");
    public static string Back => T("رجوع", "Back");
    public static string Emergency => ProctorText.EmergencyAction(Lang);
    public static string HonestLimit => ProctorText.HonestLimit(Lang);

    public static string StateName(SessionState s) => s switch
    {
        SessionState.Scheduled => T("مجدولة", "Scheduled"),
        SessionState.Checkin => T("تحقق قبل البداية", "Check-in"),
        SessionState.Active => T("جارية", "Active"),
        SessionState.Paused => T("إيقاف مؤقت", "Paused"),
        SessionState.Break => T("راحة", "Break"),
        SessionState.Completed => T("اكتملت", "Completed"),
        SessionState.Broken => T("انقطعت", "Broken"),
        SessionState.Missed => T("فاتت", "Missed"),
        SessionState.Cancelled => T("أُلغيت", "Cancelled"),
        _ => s.ToString(),
    };

    public static string TemplateName(Template? t)
    {
        if (t is null)
            return T("قالب محذوف", "Deleted template");
        if (!t.IsBuiltIn
            || BuiltInTemplates.ById(t.Id) is null)
            return t.Name;
        return t.Kind switch
        {
            TemplateKind.Exam => T("محاكاة امتحان", "Exam simulation"),
            TemplateKind.Deep => T("مذاكرة عميقة", "Deep study"),
            TemplateKind.Review => T("مراجعة", "Review"),
            TemplateKind.Work => T("عمل", "Work"),
            TemplateKind.Code => T("برمجة", "Programming"),
            TemplateKind.Read => T("قراءة", "Reading"),
            _ => t.Name,
        };
    }

    public static string AreaName(string? name) =>
        string.IsNullOrWhiteSpace(name)
            ? T("مجال محذوف", "Deleted area") : name;

    public static string CategoryName(ExitCategory c) => c switch
    {
        ExitCategory.Health => T("صحة", "Health"),
        ExitCategory.Family => T("عائلة", "Family"),
        ExitCategory.WorkUrgent => T("عمل عاجل", "Urgent work"),
        ExitCategory.Technical => T("تقني", "Technical"),
        _ => T("أخرى", "Other"),
    };

    /// Default model per provider when the user leaves the model empty.
    public static string DefaultModel(AiProviderKind p) => p switch
    {
        AiProviderKind.Anthropic => "claude-sonnet-4-5",
        AiProviderKind.Gemini => "gemini-2.5-flash",
        _ => "gpt-4o-mini",
    };
}
