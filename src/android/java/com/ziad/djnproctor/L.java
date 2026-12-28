package com.ziad.djnproctor;

/** Bilingual strings. Every user-visible string is written in both
 *  languages at the call site via L.s(ar, en) so neither language can
 *  silently lag behind. Voice: a veteran professor proctoring an exam —
 *  calm, formal, exact, never insulting. */
final class L {
    private L() {}
    // Written on the UI thread, read from widget, alarm and
    // service threads: volatile so a language switch is
    // visible everywhere without a lock.
    static volatile boolean ar = true;

    static String s(String arabic, String english) { return ar ? arabic : english; }

    static String templateName(Model.Template t) {
        if (t == null) return s("قالب محذوف", "Deleted template");
        if (t.name != null && t.name.startsWith("builtin:")) {
            String kind = t.name.substring("builtin:".length());
            if ("exam".equals(kind)) return s("محاكاة امتحان", "Exam simulation");
            if ("deep".equals(kind)) return s("مذاكرة عميقة", "Deep study");
            if ("review".equals(kind)) return s("مراجعة", "Review");
            if ("work".equals(kind)) return s("عمل", "Work");
            if ("code".equals(kind)) return s("برمجة", "Programming");
            if ("read".equals(kind)) return s("قراءة", "Reading");
        }
        return t.name == null ? "" : t.name;
    }

    static String kindName(String kind) {
        if ("exam".equals(kind)) return s("امتحان", "Exam");
        if ("deep".equals(kind)) return s("مذاكرة عميقة", "Deep study");
        if ("review".equals(kind)) return s("مراجعة", "Review");
        if ("work".equals(kind)) return s("عمل", "Work");
        if ("code".equals(kind)) return s("برمجة", "Programming");
        if ("read".equals(kind)) return s("قراءة", "Reading");
        return s("مخصص", "Custom");
    }

    static String strictnessName(String v) {
        if ("exam".equals(v)) return s("امتحان", "Exam");
        if ("strict".equals(v)) return s("صارم", "Strict");
        return s("معتاد", "Standard");
    }

    static String stateName(String state) {
        if ("scheduled".equals(state)) return s("مجدولة", "Scheduled");
        if ("checkin".equals(state)) return s("تسجيل حضور", "Check-in");
        if ("active".equals(state)) return s("جارية", "In session");
        if ("paused".equals(state)) return s("إيقاف مؤقت", "Paused");
        if ("break".equals(state)) return s("استراحة", "Break");
        if ("completed".equals(state)) return s("اكتملت", "Completed");
        if ("broken".equals(state)) return s("انقطعت", "Broken");
        if ("missed".equals(state)) return s("فاتت", "Missed");
        if ("cancelled".equals(state)) return s("أُلغيت", "Cancelled");
        return state;
    }

    static String categoryName(String c) {
        if ("health".equals(c)) return s("صحة", "Health");
        if ("family".equals(c)) return s("عائلة", "Family");
        if ("work_urgent".equals(c)) return s("عمل عاجل", "Urgent work");
        if ("technical".equals(c)) return s("مشكلة تقنية", "Technical problem");
        return s("أخرى", "Other");
    }

    static String pauseReasonName(String r) {
        if ("water".equals(r)) return s("ماء", "Water");
        if ("bathroom".equals(r)) return s("حمّام", "Bathroom");
        if ("prayer".equals(r)) return s("صلاة", "Prayer");
        if ("stretch".equals(r)) return s("تمدد", "Stretch");
        return s("أخرى", "Other");
    }

    /** Plain-language explanation of one exit-evaluator factor. */
    static String factorText(String code, int delta) {
        String sign = delta > 0 ? "+" + delta : Integer.toString(delta);
        String what;
        if (code.startsWith("category_")) {
            what = s("فئة السبب: ", "Reason category: ")
                    + categoryName(code.substring("category_".length()));
        } else if ("consequence_concrete".equals(code)) {
            what = s("العاقبة المذكورة محددة: ضرر أو موعد أو شخص بعينه",
                    "The consequence named is concrete: a harm, a deadline, or a person");
        } else if ("consequence_vague".equals(code)) {
            what = s("العاقبة المذكورة عامة أو قصيرة، بلا ضرر محدد",
                    "The consequence named is vague or short, with no specific harm");
        } else if ("someone_else_can_handle".equals(code)) {
            what = s("يمكن لغيرك تولّي الأمر، أو يُنجز في أقل من دقيقتين دون مغادرة",
                    "Someone else can handle it, or it takes under two minutes without leaving");
        } else if ("knew_before_session".equals(code)) {
            what = s("كنت تعلم بالأمر قبل الجلسة وبدأتها مع ذلك",
                    "You knew about this before the session and started anyway");
        } else if ("reason_too_thin".equals(code)) {
            what = s("نص السبب قصير أو مكرر الكلمات",
                    "The reason text is short or mostly repeated words");
        } else if ("oversized_text".equals(code)) {
            what = s("نص ضخم يتجاوز حد الإجابة؛ الحشو لا يصنع قبولًا",
                    "Oversized text beyond the answer limit; padding makes no approval");
        } else if ("repeated_category_rejections".equals(code)) {
            what = s("طُلب الخروج للفئة نفسها ورُفض خلال آخر سبعة أيام",
                    "The same category was requested and rejected in the last seven days");
        } else if ("recent_completions".equals(code)) {
            what = s("أكملت خمس جلسات أو أكثر في آخر سبعة أيام",
                    "Five or more sessions completed in the last seven days");
        } else if ("recent_broken_sessions".equals(code)) {
            what = s("انقطعت جلستان أو أكثر في آخر سبعة أيام",
                    "Two or more sessions broken in the last seven days");
        } else if ("almost_finished".equals(code)) {
            what = s("تبقّى أقل من عشر دقائق؛ الإتمام أولى",
                    "Less than ten minutes remain; finishing is the better course");
        } else {
            what = code;
        }
        return what + " (" + sign + ")";
    }

    /** Plain-language explanation of one score deduction. */
    static String deductionText(Logic.Deduction d) {
        String what;
        if ("late_start".equals(d.code)) {
            what = s("بداية متأخرة " + d.amount + " دقيقة",
                    "Late start, " + d.amount + " minutes");
        } else if ("distraction_attempt".equals(d.code)
                || "distraction_attempts".equals(d.code)) {
            what = s("محاولات تشتت: " + d.amount, "Distraction attempts: " + d.amount);
        } else if ("pause_overrun".equals(d.code)) {
            what = s("تجاوز الإيقاف المؤقت " + d.amount + " دقيقة",
                    "Pause overrun, " + d.amount + " minutes");
        } else if ("break_return_late".equals(d.code)
                || "break_late".equals(d.code)) {
            what = s("عودة متأخرة من الاستراحة " + d.amount + " دقيقة",
                    "Late return from break, " + d.amount + " minutes");
        } else if ("not_completed_cap".equals(d.code)) {
            what = s("الجلسة لم تكتمل؛ الدرجة محددة بسقف 40",
                    "Session not completed; score capped at 40");
        } else if ("permission_lost".equals(d.code)) {
            what = s("فُقدت صلاحية الحظر أثناء الجلسة (" + d.amount + ")",
                    "Blocking permission lost during the session (" + d.amount + ")");
        } else if ("clock_changed".equals(d.code)) {
            what = s("تغيّرت ساعة الجهاز أثناء الجلسة (" + d.amount + ")",
                    "Device clock changed during the session (" + d.amount + ")");
        } else if ("tracking_gap".equals(d.code)) {
            what = s("فجوة تتبع تجاوزت دقيقتين (" + d.amount + ")",
                    "Tracking gap over two minutes (" + d.amount + ")");
        } else if ("device_restarted".equals(d.code)) {
            what = s("أُعيد تشغيل الجهاز أثناء الجلسة (" + d.amount + ")",
                    "Device restarted during the session (" + d.amount + ")");
        } else if ("manual_edit".equals(d.code)) {
            what = s("عُدّل محضر مغلق يدويًا (" + d.amount + ")",
                    "A closed record was edited by hand (" + d.amount + ")");
        } else if ("cooldown_retry".equals(d.code)) {
            what = s("أُعيد طلب الخروج داخل فترة الانتظار (" + d.amount + ")",
                    "Exit retried inside the cooldown (" + d.amount + ")");
        } else {
            what = d.code;
        }
        return what + " (" + d.points + ")";
    }

    static String eventName(String type) {
        if ("session_scheduled".equals(type)) return s("جُدولت جلسة", "Session scheduled");
        if ("checkin_started".equals(type)) return s("بدأ تسجيل الحضور", "Check-in started");
        if ("session_started".equals(type)) return s("بدأت الجلسة", "Session started");
        if ("session_locked".equals(type)) return s("أُقفلت القوائم", "Lists locked");
        if ("distraction_attempt".equals(type)) return s("محاولة تشتت", "Distraction attempt");
        if ("pause_started".equals(type)) return s("بدأ إيقاف مؤقت", "Pause started");
        if ("pause_ended".equals(type)) return s("انتهى الإيقاف المؤقت", "Pause ended");
        if ("break_started".equals(type)) return s("بدأت استراحة", "Break started");
        if ("break_ended".equals(type)) return s("انتهت الاستراحة", "Break ended");
        if ("break_return_late".equals(type)) return s("عودة متأخرة من الاستراحة", "Late return from break");
        if ("exit_requested".equals(type)) return s("طُلب الخروج المبكر", "Early exit requested");
        if ("exit_rejected".equals(type)) return s("رُفض طلب الخروج", "Exit request rejected");
        if ("exit_approved".equals(type)) return s("قُبل طلب الخروج", "Exit request approved");
        if ("session_completed".equals(type)) return s("اكتملت الجلسة", "Session completed");
        if ("session_broken".equals(type)) return s("انقطعت الجلسة", "Session broken");
        if ("session_missed".equals(type)) return s("فاتت الجلسة", "Session missed");
        if ("session_cancelled".equals(type)) return s("أُلغيت الجلسة", "Session cancelled");
        if ("session_rescheduled".equals(type)) return s("أُعيدت جدولة الجلسة", "Session rescheduled");
        if ("permission_lost".equals(type)) return s("فُقدت صلاحية", "Permission lost");
        if ("clock_changed".equals(type)) return s("تغيّرت الساعة", "Clock changed");
        if ("device_restarted".equals(type)) return s("أُعيد تشغيل الجهاز", "Device restarted");
        if ("tracking_gap".equals(type)) return s("فجوة تتبع", "Tracking gap");
        if ("manual_edit".equals(type)) return s("تعديل يدوي", "Manual edit");
        if ("data_exported".equals(type)) return s("صُدّرت بيانات", "Data exported");
        if ("data_imported".equals(type)) return s("استُوردت بيانات", "Data imported");
        if ("ai_linked".equals(type)) return s("رُبط مزوّد ذكاء اصطناعي", "AI provider linked");
        if ("ai_unlinked".equals(type)) return s("فُك ربط الذكاء الاصطناعي", "AI provider unlinked");
        if ("emergency_bypass".equals(type)) return s("خروج طارئ", "Emergency exit");
        return type;
    }

    static String weekdayName(int iso) {
        switch (iso) {
            case 1: return s("الاثنين", "Monday");
            case 2: return s("الثلاثاء", "Tuesday");
            case 3: return s("الأربعاء", "Wednesday");
            case 4: return s("الخميس", "Thursday");
            case 5: return s("الجمعة", "Friday");
            case 6: return s("السبت", "Saturday");
            default: return s("الأحد", "Sunday");
        }
    }
}
