using System.Security.Cryptography;
using System.Text;
using System.Globalization;

namespace DjnProctor.Core;

/// <summary>One factor that moved the exit score. Code is localized by
/// ProctorText so the decision screen lists every factor in plain language.</summary>
public sealed record ExitFactor(string Code, int Delta);

public sealed record ExitEvaluation(
    int Score, bool Approved, IReadOnlyList<ExitFactor> Factors);

/// <summary>Numbers around the request, computed from the record.</summary>
public sealed record ExitContext(
    int RemainingMinutes,
    int SameCategoryRejectionsLast7Days,
    int CompletedLast7Days,
    int BrokenLast7Days);

/// <summary>The local, deterministic exit-gate engine. No exit button: the
/// request is examined, scored by fixed rules, and decided at 45.
/// Safety: the emergency action never passes through here.</summary>
public static class ExitEvaluator
{
    public const int ApprovalThreshold = 45;
    /// <summary>An AI provider may approve only when the local score reaches this.</summary>
    public const int AiApprovalFloor = 20;
    public const int CodeLength = 8;
    public const int CodeValidMinutes = 3;

    /// <summary>Canonical category code for event details and
    /// exports (work_urgent, never the enum's WorkUrgent).</summary>
    public static string CategoryCode(ExitCategory category) => category switch
    {
        ExitCategory.Health => "health",
        ExitCategory.Family => "family",
        ExitCategory.WorkUrgent => "work_urgent",
        ExitCategory.Technical => "technical",
        _ => "other",
    };

    // Unambiguous alphabet: no 0/O, 1/I/L.
    public const string CodeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

    // Concrete harm / deadline / person keywords, Arabic and English.
    // A consequence text naming one of these is treated as concrete;
    // anything else at this length is treated as vague.
    private static readonly string[] ConcreteKeywords =
    {
        // English: harm, deadline, person, obligation
        "hospital", "doctor", "emergency", "accident", "injured", "sick", "pain",
        "deadline", "appointment", "meeting", "interview", "exam", "flight",
        "train", "bus", "pick up", "pickup", "school", "child", "children",
        "mother", "father", "wife", "husband", "son", "daughter", "family",
        "manager", "client", "boss", "court", "police", "fire", "flood",
        "leak", "broken pipe", "electricity", "medicine", "pharmacy", "urgent",
        "today", "tonight", "hour", "minutes", "waiting", "locked out",
        // Arabic equivalents
        "مستشفى", "طبيب", "دكتور", "طوارئ", "حادث", "مصاب", "مريض", "ألم", "وجع",
        "موعد", "مواعيد", "اجتماع", "اجتماعات", "مقابلة", "امتحان", "طائرة", "قطار", "مدرسة", "طفل",
        "طبيبة", "أطباء", "مستشفيات", "والدة", "الأم", "الأب", "ساعات", "دقائق",
        "أطفال", "أمي", "أبي", "والدتي", "والدي", "زوجتي", "زوجي", "ابني", "ابنتي",
        "مدير", "عميل", "محكمة", "شرطة", "حريق", "تسريب", "كهرباء", "دواء",
        "صيدلية", "عاجل", "اليوم", "الليلة", "ساعة", "دقيقة", "ينتظر", "منتظر",
    };

    private static readonly string[] VaguePhrases =
    {
        "something", "stuff", "whatever", "maybe", "just because", "bored",
        "tired of this", "not in the mood", "حاجة", "مش عارف", "زهقت", "ملل",
        "مش قادر أكمل", "خلاص كده",
    };

    public static ExitEvaluation Evaluate(ExitAnswers a, ExitContext ctx)
    {
        var factors = new List<ExitFactor>();
        int score = 0;
        void Apply(string code, int delta)
        {
            if (delta == 0) return;
            factors.Add(new ExitFactor(code, delta));
            score += delta;
        }

        Apply("category_" + CategoryCode(a.Category), a.Category switch
        {
            ExitCategory.Health or ExitCategory.Family => 25,
            ExitCategory.WorkUrgent => 15,
            ExitCategory.Technical => 10,
            _ => 0,
        });

        // Oversized text is penalised once, never truncated into
        // acceptance (unified with Android): any of the three free-text
        // answers past the cap costs 30, then each answer is capped for
        // the remaining checks exactly as on Android.
        if ((a.ConsequenceText?.Length ?? 0) > DocumentBounds.MaxAnswerLength
            || (a.ReasonText?.Length ?? 0) > DocumentBounds.MaxAnswerLength
            || (a.DelegateNote?.Length ?? 0) > DocumentBounds.MaxAnswerLength)
            Apply("oversized_text", -30);

        // Length is measured after normalisation with spaces excluded:
        // tatweel, diacritics, emoji, symbols, and plain padding spaces
        // cannot manufacture substance.
        string consequence = CapAnswer(a.ConsequenceText);
        if (NormalizedLength(consequence) < 20 || IsVague(consequence))
            Apply("consequence_vague", -15);
        else if (MentionsConcrete(consequence))
            Apply("consequence_concrete", 20);
        else
            Apply("consequence_vague", -15);

        if (a.SomeoneElseCanHandle)
            Apply("someone_else_can_handle", -30);
        if (a.KnewBeforeSession)
            Apply("knew_before_session", -25);

        string reason = CapAnswer(a.ReasonText);
        if (NormalizedLength(reason) < 40 || MostlyRepeatedWords(reason))
            Apply("reason_too_thin", -20);

        int rejections = Math.Clamp(ctx.SameCategoryRejectionsLast7Days, 0, DocumentBounds.MaxCounter);
        if (rejections > 0)
            Apply("repeated_category_rejections", -Math.Min(30, rejections * 10));
        if (Math.Clamp(ctx.CompletedLast7Days, 0, DocumentBounds.MaxCounter) >= 5)
            Apply("recent_completions", 10);
        if (Math.Clamp(ctx.BrokenLast7Days, 0, DocumentBounds.MaxCounter) >= 2)
            Apply("recent_broken_sessions", -15);
        if (Math.Clamp(ctx.RemainingMinutes, 0, DocumentBounds.MaxCounter) < 10)
            Apply("almost_finished", -20);

        // The recorded score is always 0..100 (schema rule, both
        // platforms); the factors still show every deduction.
        int clamped = Math.Clamp(score, 0, 100);
        return new ExitEvaluation(clamped, clamped >= ApprovalThreshold, factors);
    }

    /// <summary>Normalises text for keyword matching, identically on both
    /// platforms: hamza/ة/ى variants folded (إأآٱ→ا, ة→ه, ى→ي, ؤ→و,
    /// ئ→ي), diacritics and tatweel removed, Arabic-Indic digits folded,
    /// and every character that is not a letter or digit becomes a
    /// separator (space, never deleted — deleting would glue words
    /// together). Arabic clitic prefixes are then stripped from each
    /// word — the definite article «ال» (words of three or more letters,
    /// as on Android) and the attached conjunction/preposition forms
    /// «وال/فال/بال/كال/لل» and a leading «و/ف» — so «والمستشفى»,
    /// «بالمستشفى», «للمستشفى» and «مستشفى» are one word. Keywords pass
    /// through the same normalisation, so matching stays consistent.</summary>
    public static string NormalizeForMatch(string? text)
    {
        string input = text ?? "";
        // BOM/ZWSP at the start are removed before evaluation,
        // identically on both platforms.
        int lead = 0;
        while (lead < input.Length
               && input[lead] is '\uFEFF' or '\u200B') lead++;
        if (lead > 0) input = input[lead..];
        // İ folds to plain i (its invariant lowercase carries a
        // combining dot that would otherwise split the word).
        input = input.Replace("\u0130", "i")
            .Replace("\u00DF", "ss").Replace("\u1E9E", "ss");
        var sb = new StringBuilder();
        // Noncharacters and lone surrogates never throw here: they
        // become separators before normalisation (U+FFFE included).
        // Valid surrogate pairs survive so NFKC can fold astral
        // letters (\U0001D400 -> A); only lone surrogates separate.
        var cleanSb = new StringBuilder(input.Length);
        for (int i = 0; i < input.Length; i++)
        {
            char c = input[i];
            if (Validation.IsSeparatorControlRune(c))
                cleanSb.Append(' ');
            else if (char.IsHighSurrogate(c)
                     && i + 1 < input.Length
                     && char.IsLowSurrogate(input[i + 1])
                     && Validation.IsSeparatorControlRune(
                         char.ConvertToUtf32(c, input[i + 1])))
            { cleanSb.Append(' '); i++; }
            else if (char.IsHighSurrogate(c)
                     && i + 1 < input.Length
                     && char.IsLowSurrogate(input[i + 1]))
            {
                cleanSb.Append(c);
                cleanSb.Append(input[++i]);
            }
            else if (char.IsSurrogate(c)) cleanSb.Append(' ');
            else cleanSb.Append(c);
        }
        string cleaned = cleanSb.ToString();
        // NFKC first (unified): presentation forms and full-width
        // Latin fold to their canonical letters before matching.
        string raw;
        try
        {
            // FormKC, then decompose so accents fold away
            // (café -> cafe) before matching.
            raw = Validation.JavaLower(Validation.NormalizeSafe(
                Validation.NormalizeSafe(cleaned,
                    NormalizationForm.FormKC),
                NormalizationForm.FormD));
        }
        catch (ArgumentException)
        { raw = Validation.JavaLower(cleaned); }
        raw = raw.Replace("\u00DF", "ss");
        // Rune-wise (unified union): every NonSpacingMark,
        // astral ones included, is deleted joining; the
        // Latin letters NFKC/FormD leave unfolded fold here.
        foreach (var rune in raw.EnumerateRunes())
        {
            int v = rune.Value;
            // Tatweel, Arabic diacritics, and ZWJ/ZWNJ are removed
            // joining (وصلًا): they neither split the word nor add
            // length, and cannot hide a keyword.
            if (v is 0x0640 or 0x200C or 0x200D
                or >= 0x064B and <= 0x065F or 0x0670
                or >= 0x06D6 and <= 0x06ED
                or >= 0x08D3 and <= 0x08FF
                // Every format mark (Unicode Cf category and
                // the expanded unified set) deletes joining,
                // exactly as NonSpacingMark does: a soft
                // hyphen inside a keyword cannot split it.
                || (Validation.IsFormatRune(v)
                    && !Validation.IsSeparatorControlRune(v))
                || Unicode16.Category(v)
                    == UnicodeCategory.NonSpacingMark
                || (v > 0xFFFF && Unicode16.Category(v) is
                    UnicodeCategory.SpacingCombiningMark
                    or UnicodeCategory.EnclosingMark))
                continue;
            if (Validation.IsSeparatorControlRune(v))
            { sb.Append(' '); continue; }
            // SPEC digit fold only: Arabic-Indic/Persian,
            // astral decimal digits and circled digits fold
            // to ASCII. Other BMP Nd (Devanagari, Bengali,
            // ...) stay themselves as digit characters,
            // never folded into an ASCII number they did
            // not spell. (NFKC above already folds circled
            // and fullwidth spellings; the circled arm is
            // kept explicit so the fold list is whole.)
            // Double-circled digits U+24F5..U+24FE fold to
            // 1..10 (unified with Android); NFKC leaves them.
            if (v is >= 0x24F5 and <= 0x24FE)
            {
                sb.Append((v - 0x24F5 + 1).ToString(
                    System.Globalization.CultureInfo
                        .InvariantCulture));
                continue;
            }
            int digit = v is >= 0x0660 and <= 0x0669
                    ? v - 0x0660
                : v is >= 0x06F0 and <= 0x06F9
                    ? v - 0x06F0
                : v is >= 0x2460 and <= 0x2468
                    ? v - 0x2460 + 1
                : v == 0x24EA ? 0
                : v > 0xFFFF ? Unicode16.Digit(v)
                : -1;
            if (digit >= 0)
            { sb.Append((char)('0' + digit)); continue; }
            string? foldedText = v switch
            {
                0x00E6 => "ae", // æ
                0x0153 => "oe", // œ
                0x00F8 => "o",  // ø
                0x0142 => "l",  // ł
                0x00FE => "th", // þ
                0x0111 => "d",  // đ
                0x00F0 => "d",  // ð
                _ => null,
            };
            if (foldedText is not null)
            {
                sb.Append(foldedText);
                continue;
            }
            int folded = v switch
            {
                'إ' or 'أ' or 'آ' or 'ٱ' => 'ا',
                'ة' => 'ه',
                'ى' or 'ئ' => 'ي',
                'ؤ' => 'و',
                >= '٠' and <= '٩' => '0' + (v - '٠'),
                >= '۰' and <= '۹' => '0' + (v - '۰'),
                _ => v,
            };
            // Symbols, punctuation, emoji, marks and controls are
            // separators, never glue and never length.
            if (Unicode16.IsLetterOrDigit(folded))
                sb.Append(char.ConvertFromUtf32(folded));
            else sb.Append(' ');
        }
        var words = sb.ToString().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < words.Length; i++) words[i] = StripArabicClitics(words[i]);
        return string.Join(" ", words);
    }

    /// <summary>Short kinship/pain stems the generic clitic guards
    /// collapse or strand, ported from Android's knownArabicStem:
    /// والدتي/والدة → والده (never دت), لأمي/أمي/الأم → ام (never
    /// لام), والدي → والد, وألمك/ألمك/الألم → الم, أمه → ام,
    /// ألمه → الم, أبة → اب, كأمك → ام, أمكما → ام, ألمها → الم,
    /// فلأم → ام. باب is a door, never ب + أب: الباب/بباب → باب.
    /// Only exact stem + possessive forms match.</summary>
    private static string? KnownArabicStem(string w)
    {
        if (w == "باب") return null;
        string core = w;
        if (!core.StartsWith("والد"))
        {
            for (int i = 0; i < 3; i++)
            {
                if (core.StartsWith("والد")) break;
                if (core.StartsWith("لل") && IsKnownCoreStart(core[2..]))
                    core = core[2..];
                else if (core.StartsWith("ال") && IsKnownCoreStart(core[2..]))
                    core = core[2..];
                else if (core.Length > 1
                         && "وفبكل".Contains(core[0])
                         && (core.AsSpan(1).StartsWith("ال")
                             || KnownAfterClitics(core[1..])))
                    core = core[1..];
                else break;
            }
        }
        string[] possessive = { "هما", "هن", "هم", "كما", "كم", "كن",
            "نا", "ها", "ونا", "وك", "ي", "ك", "ه", "" };
        if (core == "والده") return "والده";
        if (core.StartsWith("والدت"))
        {
            string rest = core[5..];
            foreach (string suf in possessive)
                if (suf.Length > 0 && rest == suf) return "والده";
            return null;
        }
        foreach (string stem in new[] { "والد", "ام", "اب", "الم" })
        {
            if (!core.StartsWith(stem)) continue;
            string rest = core[stem.Length..];
            foreach (string suf in possessive)
                if (rest == suf) return stem;
            return null;
        }
        return null;
    }

    /// <summary>True when s is a known stem possibly behind more
    /// clitics: فلأم is ف + ل + أم, so the first clitic strips too
    /// and the result is ام, never لام.</summary>
    private static bool KnownAfterClitics(string s)
    {
        string core = s;
        for (int i = 0; i < 3; i++)
        {
            if (core == "باب") return false;
            if (IsKnownCoreStart(core)) return true;
            if (core.Length > 1 && "وفبكل".Contains(core[0]))
                core = core[1..];
            else return false;
        }
        return IsKnownCoreStart(core);
    }

    private static bool IsKnownCoreStart(string s) =>
        s.StartsWith("والد") || s.StartsWith("ام")
        || s.StartsWith("اب") || s.StartsWith("الم");

    /// <summary>Strips Arabic clitics to a fixed point, identically
    /// on both platforms: normalize is idempotent, so a second pass
    /// over its own output changes nothing.</summary>
    private static string StripArabicClitics(string w)
    {
        string stem = w;
        for (int pass = 0; pass < 8; pass++)
        {
            string? known = KnownArabicStem(stem);
            string next = known ?? stem;
            if (known is null)
            {
                for (int layer = 0; layer < 4; layer++)
                {
                    string step = StripOneCliticLayer(next);
                    if (step == next) break;
                    next = step;
                }
            }
            if (next == stem) return stem;
            stem = next;
        }
        return stem;
    }

    private static string StripOneCliticLayer(string stem)
    {
        // لل + stem: the article's alif is contracted away
        // (للمستشفى, للطفل). Remainder keeps at least three letters.
        if (stem.StartsWith("لل") && stem.Length - 2 >= 3)
            return stem[2..];
        // و/ف/ب/ك/ل + ال + stem, only when at least three letters
        // remain after ال: والدي would leave دي, so it stays whole.
        if (stem.Length >= 4 && "وفبكل".Contains(stem[0])
            && stem.AsSpan(1).StartsWith("ال"))
        {
            if (stem.Length - 3 >= 3) return stem[3..];
            return stem; // never fall through to a bare-clitic strip
        }
        // ال + stem, same guard: ألم (الم) and الأم keep their
        // article in the generic rule; the known-stem rule above
        // folds الأم → ام.
        if (stem.StartsWith("ال"))
        {
            if (stem.Length - 2 >= 3) return stem[2..];
            return stem;
        }
        // ة before a possessive pronoun is written ت: مدرستها and
        // طبيبتها fold back to مدرسه / طبيبه.
        foreach (string suf in new[]
                 { "تهما", "تهن", "تهم", "تكم", "تكن", "تنا", "تها",
                   "تك", "تي" })
            if (stem.Length - suf.Length >= 2 && stem.EndsWith(suf))
                return stem[..^suf.Length] + "ه";
        // و inserted before a pronoun after a short stem: أبونا,
        // أخوها fold to اب, اخ.
        foreach (string suf in new[]
                 { "وهما", "وهن", "وهم", "وكم", "وكن", "ونا", "وها",
                   "وك" })
            if (stem.Length - suf.Length >= 2 && stem.EndsWith(suf))
                return stem[..^suf.Length];
        // Possessive pronoun suffix, longest first; a two-letter
        // stem is enough for short kinship nouns (أمك → ام). Final
        // ه is never stripped generically, so دقيقة stays whole.
        foreach (string suf in new[]
                 { "هما", "هن", "هم", "كم", "كن", "نا", "ني", "ها",
                   "ك" })
            if (stem.Length - suf.Length >= 2 && stem.EndsWith(suf))
                return stem[..^suf.Length];
        // Sound feminine plural: مستشفيات, اجتماعات fold to the
        // singular stem; three letters must remain.
        if (stem.Length - 2 >= 3 && stem.EndsWith("ات"))
            return stem[..^2];
        // Final ي, real or folded from ى: أمي → ام, مستشفى →
        // مستشف, والدي → والد. دي keeps its ي.
        if (stem.Length - 1 >= 2 && stem.EndsWith('ي'))
            return stem[..^1];
        // Bare one-letter clitic without the article (لطفل,
        // بمستشفى), three-letter stem only; ك excluded (كهرباء is
        // a noun, not ك + هرباء).
        if (stem.Length - 1 >= 3 && "وفبل".Contains(stem[0])
            && stem[1] is >= '\u0627' and <= '\u064A'
            && !stem.AsSpan(1).StartsWith("ال"))
            return stem[1..];
        return stem;
    }

    /// <summary>Length after normalisation, spaces excluded (Android's
    /// normalizedLength): padding cannot manufacture the minimum.</summary>
    public static int NormalizedLength(string? text) =>
        // Rune count, not UTF-16 units: one astral letter
        // is one letter, never two toward the minimum.
        NormalizeForMatch(text).EnumerateRunes()
            .Count(r => r.Value != ' ');

    /// <summary>Answer text capped at the shared limit for evaluation and
    /// for what is sent to an AI provider; never split a surrogate pair.</summary>
    public static string CapAnswer(string? text)
    {
        // One unified path: bidi/format marks stripped, then
        // the unified trim, then the cap.
        string t = Validation.TrimUnified(
            Validation.StripBidi(text));
        // Grapheme-safe cap: never end with a base character
        // separated from its combining mark.
        return TextUtil.TruncateSafe(t,
            DocumentBounds.MaxAnswerLength);
    }

    /// <summary>Keyword match on word boundaries: "exam" inside "example"
    /// and "pain" inside "painting" are not evidence.</summary>
    private static bool ContainsKeyword(string normalizedText, string keyword)
    {
        string needle = NormalizeForMatch(keyword);
        if (needle.Length == 0) return false;
        // Java suffix set, longest first. English ASCII
        // single-word phrases only: Arabic phrases keep the
        // strict word boundary. ies/ied apply only to a
        // y-ending stem, with y replaced (emergency ->
        // emergencies), exactly as Java.
        bool englishSingle = !needle.Contains(' ')
            && needle.All(c => c is >= 'a' and <= 'z');
        string[] suffixes = { "inations", "ination", "ization",
            "isation", "izing", "ising", "ized", "ised", "ally",
            "ments", "ment", "ness", "ers", "ing", "est", "ies",
            "ied", "er", "ed", "es", "ly", "s", "d" };
        bool BoundaryAfter(int after) =>
            after >= normalizedText.Length
            || !char.IsLetterOrDigit(normalizedText[after]);
        bool SuffixOk(int after)
        {
            if (BoundaryAfter(after)) return true;
            if (!englishSingle) return false;
            foreach (string suf in suffixes)
            {
                if (suf is "ies" or "ied") continue;
                if (normalizedText.AsSpan(after).StartsWith(suf)
                    && BoundaryAfter(after + suf.Length))
                    return true;
            }
            return false;
        }
        int from = 0;
        while (true)
        {
            int at = normalizedText.IndexOf(needle, from,
                StringComparison.Ordinal);
            if (at < 0) return false;
            bool leftOk = at == 0
                || !char.IsLetterOrDigit(normalizedText[at - 1]);
            if (leftOk && SuffixOk(at + needle.Length)) return true;
            from = at + 1;
        }
        // y -> ies/ied stem replacement needs its own search:
        // the needle itself does not occur in "emergencies".
        // (Unreachable loop guard kept simple below.)
    }

    private static bool ContainsKeywordYForm(
        string normalizedText, string keyword)
    {
        string needle = NormalizeForMatch(keyword);
        if (!needle.EndsWith('y') || needle.Contains(' ')
            || !needle.All(c => c is >= 'a' and <= 'z'))
            return false;
        foreach (string form in new[]
                 { needle[..^1] + "ies", needle[..^1] + "ied" })
        {
            int from = 0;
            while (true)
            {
                int at = normalizedText.IndexOf(form, from,
                    StringComparison.Ordinal);
                if (at < 0) break;
                bool leftOk = at == 0
                    || !char.IsLetterOrDigit(normalizedText[at - 1]);
                int after = at + form.Length;
                bool rightOk = after >= normalizedText.Length
                    || !char.IsLetterOrDigit(normalizedText[after]);
                if (leftOk && rightOk) return true;
                from = at + 1;
            }
        }
        return false;
    }
    private static bool MentionsConcrete(string text)
    {
        string normalized = NormalizeForMatch(text);
        return ConcreteKeywords.Any(k => ContainsKeyword(normalized, k)
            || ContainsKeywordYForm(normalized, k));
    }

    private static bool IsVague(string text)
    {
        string normalized = NormalizeForMatch(text);
        return VaguePhrases.Any(v => ContainsKeyword(normalized, v)
                || ContainsKeywordYForm(normalized, v))
            && !MentionsConcrete(text);
    }

    /// <summary>Mostly repeated words: fewer than 40% distinct words.</summary>
    public static bool MostlyRepeatedWords(string text)
    {
        var words = NormalizeForMatch(text)
            .Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (words.Length == 0) return false;
        if (words.Length < 6) return words.Distinct().Count() <= 2;
        double distinctRatio = (double)words.Distinct().Count() / words.Length;
        return distinctRatio < 0.4;
    }

    /// <summary>Builds the context numbers from the stored record.</summary>
    public static ExitContext BuildContext(
        Session session, ExitCategory category, IEnumerable<Session> sessions,
        IEnumerable<ExitRequest> exitRequests, long nowMs)
    {
        long weekAgo = nowMs - 7L * 24 * 60 * 60000;
        // Future-dated records never count toward the last 7 days.
        var recent = sessions
            .Where(s => s.PlannedStart >= weekAgo && s.PlannedStart <= nowMs).ToList();
        int rejections = exitRequests.Count(r =>
            r.Category == category && r.Decision == ExitDecision.Rejected
            && r.At >= weekAgo && r.At <= nowMs);
        return new ExitContext(
            RemainingFocusMinutes(session, nowMs),
            rejections,
            recent.Count(s => s.State == SessionState.Completed),
            recent.Count(s => s.State == SessionState.Broken));
    }

    private static int RemainingFocusMinutes(Session s, long nowMs) =>
        Math.Clamp(SessionLifecycle.RemainingFocusMinutes(s), 0, DocumentBounds.MaxCounter);

    // ---- Cooldown -------------------------------------------------------

    /// <summary>Rejection cooldown: 10 minutes, 20 after the second rejection
    /// in the same session.</summary>
    public static int CooldownMinutes(int rejectionsInSession) =>
        rejectionsInSession <= 0 ? 0 : rejectionsInSession == 1 ? 10 : 20;

    /// <summary>Earliest moment a new request may be filed, or null if the
    /// gate is open now.</summary>
    public static long? NextRequestAllowedAt(
        IEnumerable<ExitRequest> requests, string sessionId, long nowMs)
    {
        var rejected = requests
            .Where(r => Validation.NormalizedIdKey(r.SessionId)
                    == Validation.NormalizedIdKey(sessionId)
                && r.Decision == ExitDecision.Rejected)
            .OrderBy(r => r.At).ThenBy(r => Validation.NormalizedIdKey(r.Id), StringComparer.Ordinal).ToList();
        if (rejected.Count == 0) return null;
        long until = Math.Min(DocumentBounds.MaxTimestampMs,
            Math.Max(0, rejected[^1].At)
            + CooldownMinutes(rejected.Count) * 60000L);
        return nowMs < until ? until : null;
    }

    /// <summary>True when a request was filed inside the cooldown that
    /// followed a rejection (an integrity deduction).</summary>
    public static int CountRetriesInCooldown(
        IEnumerable<ExitRequest> requests, string sessionId)
    {
        var ordered = requests.Where(r =>
            Validation.NormalizedIdKey(r.SessionId)
                == Validation.NormalizedIdKey(sessionId))
            .OrderBy(r => r.At).ThenBy(r => Validation.NormalizedIdKey(r.Id), StringComparer.Ordinal).ToList();
        int retries = 0, rejectionsSoFar = 0;
        long cooldownUntil = long.MinValue;
        foreach (var r in ordered)
        {
            if (r.At < cooldownUntil) retries++;
            if (r.Decision == ExitDecision.Rejected)
            {
                rejectionsSoFar++;
                cooldownUntil = Math.Min(
                    DocumentBounds.MaxTimestampMs,
                    Math.Max(0, r.At)
                    + CooldownMinutes(rejectionsSoFar) * 60000L);
            }
        }
        return retries;
    }

    // ---- Approval code --------------------------------------------------

    public static string GenerateCode()
    {
        Span<char> chars = stackalloc char[CodeLength];
        for (int i = 0; i < CodeLength; i++)
            chars[i] = CodeAlphabet[RandomNumberGenerator.GetInt32(CodeAlphabet.Length)];
        return new string(chars);
    }

    /// <summary>Code spelling before hashing: format/invisible
    /// and whitespace characters are removed wherever they
    /// sit, with NO case folding and NO expansion — length is
    /// preserved exactly as Android cleanExitCode.</summary>
    public static string CleanCode(string? code)
    {
        // Unified with Android cleanExitCode: format marks
        // (tags and U+180B-180D/U+180F included), DEL, NEL
        // and the C1 controls, U+2028/U+2029, noncharacters, U+FFFD,
        // whitespace and lone surrogates are deleted wherever
        // they sit. Only the SPEC fold list folds: fullwidth,
        // circled and mathematical alphanumeric (bold digits
        // included) spellings become the ASCII code character
        // they spell. No general FormKC: a superscript,
        // letterlike or squared spelling (ª, ², K, 🄰) stays
        // as typed and the length/hash checks reject it.
        string raw = code ?? "";
        var sb = new StringBuilder(raw.Length);
        for (int i = 0; i < raw.Length;)
        {
            int cp;
            if (char.IsHighSurrogate(raw[i])
                && i + 1 < raw.Length
                && char.IsLowSurrogate(raw[i + 1]))
            {
                cp = char.ConvertToUtf32(raw[i], raw[i + 1]);
                i += 2;
            }
            else
            {
                cp = raw[i];
                i++;
                if (char.IsSurrogate((char)cp)) continue;
            }
            if (Validation.IsFormatRune(cp)
                || cp == 0xFFFD
                || Validation.IsNoncharacterRune(cp)
                || cp <= 0x20
                || cp is >= 0x7F and <= 0x9F
                || cp is 0x2028 or 0x2029
                || System.Text.Rune.IsWhiteSpace(
                    new System.Text.Rune(cp))
                || System.Globalization.CharUnicodeInfo
                        .GetUnicodeCategory(cp)
                    == UnicodeCategory.SpaceSeparator)
                continue;
            int folded = cp switch
            {
                >= 0xFF01 and <= 0xFF5E => cp - 0xFEE0,
                >= 0x24B6 and <= 0x24CF => 'A' + (cp - 0x24B6),
                >= 0x24D0 and <= 0x24E9 => 'a' + (cp - 0x24D0),
                >= 0x2460 and <= 0x2468 => '1' + (cp - 0x2460),
                0x24EA => '0',
                _ => FoldMathAlnum(cp),
            };
            sb.Append(char.ConvertFromUtf32(
                folded > 0 ? folded : cp));
        }
        return sb.ToString();
    }

    private static int FoldMathAlnum(int cp)
    {
        // Bold, italic, bold-italic, script, fraktur,
        // double-struck, sans, sans-bold, sans-italic,
        // sans-bold-italic and monospace letter blocks, then
        // the five digit blocks (bold digits included) --
        // the same table as Android foldMathAlnum.
        int[] letterBases =
        {
            0x1D400, 0x1D434, 0x1D468, 0x1D49C, 0x1D504,
            0x1D538, 0x1D5A0, 0x1D5D4, 0x1D608, 0x1D63C,
            0x1D670,
        };
        foreach (int b in letterBases)
        {
            if (cp >= b && cp < b + 26) return 'A' + (cp - b);
            if (cp >= b + 26 && cp < b + 52)
                return 'a' + (cp - b - 26);
        }
        int[] digitBases =
            { 0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6 };
        foreach (int b in digitBases)
            if (cp >= b && cp < b + 10) return '0' + (cp - b);
        return -1;
    }

    /// <summary>Code case fold (Android form): ASCII a-z
    /// fold to A-Z and nothing else moves — ß, ligatures,
    /// and µ never expand or fold into another code.</summary>
    public static string AsciiUpper(string s)
    {
        var chars = s.ToCharArray();
        for (int i = 0; i < chars.Length; i++)
            if (chars[i] is >= 'a' and <= 'z')
                chars[i] = (char)(chars[i] - ('a' - 'A'));
        return new string(chars);
    }

    /// <summary>Compatibility name, ASCII-only fold.</summary>
    public static string JavaUpper(string s) => AsciiUpper(s);

    public static string HashCode(string code) =>
        Convert.ToHexString(SHA256.HashData(
            Encoding.UTF8.GetBytes(AsciiUpper(CleanCode(code)))))
            .ToLowerInvariant();

    /// <summary>Android codeExpired: wall and monotonic both
    /// decide. Expired when already seen, on a proven
    /// different boot, when wall stands before the issue
    /// window or past expiry, when mono is past its expiry,
    /// or when mono stands far before its window (reset).</summary>
    public static bool CodeExpired(long? expiresAt, long wallNowMs,
        long monoExpiryMs = 0, long monoNowMs = 0,
        bool expiredSeen = false, bool differentBoot = false)
    {
        if (expiredSeen || differentBoot) return true;
        if (expiresAt is not { } expiry) return false;
        if (expiry is < 0 or > DocumentBounds.MaxTimestampMs)
            return true;
        long window = CodeValidMinutes * 60000L + 10000;
        // Boundaries are inclusive-live: exactly at expiry
        // (wall or mono) and exactly at the issue-window
        // edge the code still stands; one ms past either
        // expiry it is expired.
        if (wallNowMs < expiry - window) return true;
        if (monoExpiryMs > 0)
        {
            if (monoNowMs < 0 || monoNowMs > monoExpiryMs)
                return true;
            if (monoExpiryMs - monoNowMs > window) return true;
        }
        return wallNowMs > expiry;
    }

    /// <summary>A pending request, saved before any AI wait. It stands as
    /// rejected until finalised, so a crash mid-decision leaves a rejection
    /// on record, never a vanished request.</summary>
    public static ExitRequest CreatePending(
        Session session, ExitAnswers answers, int localScore, long nowMs) =>
        new()
        {
            SessionId = session.Id,
            At = nowMs,
            Category = answers.Category,
            Answers = answers,
            ReasonText = answers.ReasonText,
            Decision = ExitDecision.Rejected,
            Score = StoredScore(localScore, approved: false),
            Reasons = new List<string> { "pending_interrupted" },
            DecidedBy = "local",
        };

    /// <summary>Finalises a pending request at the decision moment: the
    /// request time, cooldown, and the code's 3-minute validity all run
    /// from the decision/display, not from submission or AI dispatch.</summary>
    public static string? FinalizeDecision(
        Session session, ExitRequest request, ExitEvaluation evaluation,
        string decidedBy, IReadOnlyList<string> reasons, long decisionMs)
    {
        request.At = decisionMs;
        request.Decision = evaluation.Approved
            ? ExitDecision.Approved : ExitDecision.Rejected;
        request.Score = StoredScore(evaluation.Score, evaluation.Approved);
        request.Reasons = reasons
            .Select(r => TextUtil.TruncateSafe(
                Validation.TrimUnified(Validation.StripBidi(r)), 300))
            .Where(r => r.Length > 0).Distinct().Take(50)
            .ToList();
        request.DecidedBy = decidedBy;
        string? code = null;
        if (evaluation.Approved)
        {
            code = GenerateCode();
            request.CodeHash = HashCode(code);
            request.CodeExpiresAt = decisionMs + CodeValidMinutes * 60000L;
            request.CodeUsedAt = null;
            request.CodeAttempts = 0;
            session.ExitRequestId = request.Id;
        }
        else
        {
            // A rejected request carries no code at all (unified):
            // hash, expiry and used stamp are zeroed here, at
            // export, and nowhere left to poison a backup.
            request.CodeHash = null;
            request.CodeExpiresAt = null;
            request.CodeUsedAt = null;
            if (Validation.NormalizedIdKey(session.ExitRequestId)
                == Validation.NormalizedIdKey(request.Id))
                session.ExitRequestId = null;
        }
        return code;
    }

    /// <summary>Records a decided request. On approval, generates the code,
    /// stores only its hash, and returns the code once for display.</summary>
    public static (ExitRequest Request, string? Code) RecordDecision(
        Session session, ExitAnswers answers, ExitEvaluation evaluation,
        string decidedBy, IReadOnlyList<string> reasons, long nowMs)
    {
        var request = CreatePending(session, answers, evaluation.Score, nowMs);
        string? code = FinalizeDecision(
            session, request, evaluation, decidedBy, reasons, nowMs);
        return (request, code);
    }

    /// <summary>An exit decision may be recorded only while the session is
    /// still running. If the session ended (completed, broken, emergency)
    /// while an AI answer was in flight, the late decision is discarded.</summary>
    public static bool CanRecordDecision(Session s) =>
        s.State is SessionState.Active or SessionState.Paused or SessionState.Break;

    /// <summary>Score as stored/exported (Android's storedExitScore):
    /// bounded 0..100, and an approved decision never carries a score
    /// below the approval threshold — an AI approval scored 0 by the
    /// provider must not poison the record or its own backup.</summary>
    public static int StoredScore(int score, bool approved)
    {
        int bounded = Math.Clamp(score, 0, 100);
        return approved ? Math.Max(ApprovalThreshold, bounded) : bounded;
    }

    public const int MaxCodeAttempts = 5;

    public enum CodeCheck { Ok, WrongCode, Expired, AlreadyUsed, NotApproved, Locked, Invalid, NoExpiry }

    /// <summary>Canonical result code for the code_attempt event
    /// detail (small snake_case enum, unified).</summary>
    public static string CodeCheckCode(CodeCheck check) => check switch
    {
        CodeCheck.Ok => "ok",
        CodeCheck.WrongCode => "wrong_code",
        CodeCheck.Expired => "expired",
        CodeCheck.AlreadyUsed => "already_used",
        CodeCheck.NotApproved => "not_approved",
        CodeCheck.Locked => "locked",
        CodeCheck.NoExpiry => "no_expiry",
        _ => "invalid",
    };

    /// <summary>Verifies an entered code. At most 5 attempts, each counted on
    /// the request (the caller logs each one); a code with no expiry is
    /// invalid; comparison is constant-time. On success the code is
    /// consumed and the caller ends the session as broken.</summary>
    public static CodeCheck VerifyAndConsumeCode(ExitRequest request, string entered, long nowMs) =>
        VerifyAndConsumeCode(request, entered, nowMs, expiredSeen: false);

    /// <param name="expiredSeen">Expiry was already observed for this
    /// code (persisted device-locally, or the monotonic deadline passed
    /// this run): turning the wall clock back never revives it.</param>
    public static CodeCheck VerifyAndConsumeCode(
        ExitRequest request, string entered, long nowMs, bool expiredSeen) =>
        VerifyAndConsumeCode(request, entered, nowMs, expiredSeen,
            wallExpiryDecides: true);

    /// <param name="wallExpiryDecides">False when a monotonic
    /// deadline record decides expiry: advancing the wall clock
    /// then neither kills a live code nor spends an attempt on
    /// a correct entry.</param>
    public static CodeCheck VerifyAndConsumeCode(
        ExitRequest request, string entered, long nowMs, bool expiredSeen,
        bool wallExpiryDecides)
    {
        // Android order: not approved, then hash form, then
        // one attempt increment (unless pre-locked), then
        // used / no-expiry / expired / locked / length / hash.
        if (request.Decision != ExitDecision.Approved
            || request.CodeHash is null)
            return CodeCheck.NotApproved;
        // Uppercase or corrupt hash is invalid with NO attempt
        // spent: the stored form is lowercase hex64 only.
        if (request.CodeHash.Length != 64
            || !request.CodeHash.All(c => c is >= '0' and <= '9'
                or >= 'a' and <= 'f'))
            return CodeCheck.Invalid;
        bool preLocked = request.CodeAttempts >= MaxCodeAttempts;
        if (!preLocked) request.CodeAttempts++;
        if (request.CodeUsedAt is not null)
            return CodeCheck.AlreadyUsed;
        if (request.CodeExpiresAt is null && !expiredSeen)
            return CodeCheck.NoExpiry;
        // Wall+mono expiry as Android: expiredSeen carries the
        // monotonic/boot verdict; the wall window decides too,
        // whichever clock the caller had.
        if (wallExpiryDecides
            ? CodeExpired(request.CodeExpiresAt, nowMs,
                expiredSeen: expiredSeen)
            : expiredSeen)
            return CodeCheck.Expired;
        if (preLocked) return CodeCheck.Locked;
        bool lastAttempt = request.CodeAttempts >= MaxCodeAttempts;
        // Cleaned length is exactly the code length: a
        // shorter or longer entry is wrong even if a hash
        // for that spelling was stored.
        if (CleanCode(entered).Length != CodeLength)
            return lastAttempt ? CodeCheck.Locked
                : CodeCheck.WrongCode;
        byte[] expected = Convert.FromHexString(request.CodeHash);
        byte[] actual = Convert.FromHexString(HashCode(entered ?? ""));
        if (!CryptographicOperations.FixedTimeEquals(expected, actual))
            return lastAttempt ? CodeCheck.Locked
                : CodeCheck.WrongCode;
        request.CodeUsedAt = request.CodeExpiresAt is { } expiry
            ? Math.Min(nowMs, expiry) : nowMs;
        return CodeCheck.Ok;
    }

    /// <summary>One stored deadline: when it was set (wall and
    /// monotonic), when it ends (wall and monotonic), and its full
    /// duration. The monotonic end decides whenever it is plausible;
    /// the wall clock is only a capped fallback after a reboot.</summary>
    public sealed record DeadlineState(
        long SetWallMs, long SetMonoMs,
        long UntilWallMs, long UntilMonoMs, long DurationMs)
    {
        /// <summary>Identity of the boot/logon session the deadline
        /// was set in, from a volatile store that vanishes at
        /// logoff/reboot — never derived from the wall clock. Null
        /// for records written before boot identities existed.</summary>
        public string? BootId { get; init; }
    }

    /// <summary>Wall-clock jump since the deadline was set: how far
    /// wall elapsed time diverges from monotonic elapsed time.
    /// Zero when the set stamps are unknown.</summary>
    public static long ClockJumpMs(DeadlineState d, long wallNowMs,
        long monoNowMs) =>
        d.SetWallMs > 0 && d.SetMonoMs > 0
            ? (wallNowMs - d.SetWallMs) - (monoNowMs - d.SetMonoMs)
            : 0;

    public static bool ClockJumped(DeadlineState d, long wallNowMs,
        long monoNowMs) => Math.Abs(ClockJumpMs(d, wallNowMs, monoNowMs)) > 5000;

    /// <summary>Remaining time on a deadline. Same boot (matching
    /// boot identity, or a legacy record whose monotonic stamps
    /// are still ahead): the monotonic end decides alone, however
    /// the wall clock moved — it cannot collapse the wait, exceed
    /// the duration, or revive an expired deadline. A different
    /// boot (reboot/logoff since the deadline was set): the wall
    /// deadline is the capped fallback, and a wall clock earlier
    /// than the set stamp means the deadline is over — a code is
    /// never revived and a cooldown never resurrected by turning
    /// the clock back across a reboot.</summary>
    public static long DeadlineRemainingMs(DeadlineState d,
        long wallNowMs, long monoNowMs, string? currentBootId = null) =>
        DeadlineRemainingMs(d, wallNowMs, monoNowMs, currentBootId,
            wallBeforeSetMeansFull: false);

    /// <param name="wallBeforeSetMeansFull">Cooldown form: after
    /// a reboot, a wall clock turned back before the set stamp
    /// leaves the full cooldown standing — it is never erased
    /// by moving the clock. The code form keeps the opposite
    /// rule (expired, never revived).</param>
    public static long DeadlineRemainingMs(DeadlineState d,
        long wallNowMs, long monoNowMs, string? currentBootId,
        bool wallBeforeSetMeansFull)
    {
        long duration = Math.Max(0, d.DurationMs);
        if (SameBoot(d, monoNowMs, currentBootId))
            return Math.Clamp(d.UntilMonoMs - monoNowMs, 0, duration);
        if (d.SetWallMs > 0 && wallNowMs < d.SetWallMs)
            return wallBeforeSetMeansFull ? duration : 0;
        return Math.Clamp(d.UntilWallMs - wallNowMs, 0, duration);
    }

    private static bool SameBoot(DeadlineState d, long monoNowMs,
        string? currentBootId)
    {
        // Mono plausibility is judged even when the boot id
        // matches: a logon LUID can repeat after a reboot
        // while TickCount64 resets, and a matching id alone
        // must never revive a wall-expired cooldown at full
        // length. Implausible mono falls back to the capped
        // wall deadline.
        if (d.UntilMonoMs <= 0 || monoNowMs < 0) return false;
        long duration = Math.Max(0, d.DurationMs);
        if (d.SetMonoMs > 0)
        {
            if (monoNowMs < d.SetMonoMs) return false;
            // The recorded mono span itself must fit the
            // duration (overflow-safe: both stamps positive
            // here, and a negative span is implausible).
            long span = d.UntilMonoMs - d.SetMonoMs;
            if (span < 0 || span > duration) return false;
        }
        else if (d.UntilMonoMs > monoNowMs
            && d.UntilMonoMs - monoNowMs > duration)
            return false;
        if (!string.IsNullOrEmpty(d.BootId)
            && !string.IsNullOrEmpty(currentBootId))
            return d.BootId == currentBootId;
        // Legacy record: the plausibility checks above are
        // the whole same-boot evidence.
        return true;
    }

    /// <summary>True once the deadline has passed, by the same
    /// rule: same boot, the monotonic end decides; after a reboot
    /// the capped wall deadline decides, and a wall clock turned
    /// back before the set stamp leaves it expired.</summary>
    public static bool DeadlineExpired(DeadlineState d,
        long wallNowMs, long monoNowMs, string? currentBootId = null)
    {
        if (SameBoot(d, monoNowMs, currentBootId))
            return monoNowMs > d.UntilMonoMs;
        if (d.SetWallMs > 0 && wallNowMs < d.SetWallMs) return true;
        return d.UntilWallMs > 0 && wallNowMs > d.UntilWallMs;
    }

    /// <summary>Cooldown remaining, SPEC literal:
    /// min(1200000, max(wall, mono)) where each leg is its
    /// deadline minus now, floored at zero. No boot or
    /// set-stamp condition discards a leg: a wall clock
    /// turned back before the set stamp lengthens the wall
    /// leg by exactly the turn (capped), and after a reboot
    /// a monotonic leg past the cap still caps instead of
    /// vanishing. The set/boot parameters stay for callers
    /// that record them; they do not judge.</summary>
    public const long CooldownCapMs = 1200000;

    private static long CooldownMax(
        long wallUntilMs, long wallNowMs,
        long monoUntilTickMs, long monoNowTickMs,
        int rejectionsInSession,
        long setWallMs, long setMonoMs,
        string? storedBootId, string? currentBootId)
    {
        static long Leg(long until, long now)
        {
            if (until <= now) return 0;
            // Saturating subtraction: an extreme pair is
            // past the cap, never a wrapped negative.
            if (now < 0 && until > long.MaxValue + now)
                return CooldownCapMs;
            long diff = until - now;
            return diff > CooldownCapMs
                ? CooldownCapMs : diff;
        }
        long wall = Leg(wallUntilMs, wallNowMs);
        long mono = Leg(monoUntilTickMs, monoNowTickMs);
        return Math.Min(CooldownCapMs, Math.Max(wall, mono));
    }

    public static long CooldownRemainingMs(
        long wallUntilMs, long wallNowMs,
        long monoUntilTickMs, long monoNowTickMs, int rejectionsInSession) =>
        CooldownRemainingMs(wallUntilMs, wallNowMs, monoUntilTickMs,
            monoNowTickMs, rejectionsInSession,
            storedBootMs: 0, currentBootMs: 0);

    public static long CooldownRemainingMs(
        long wallUntilMs, long wallNowMs,
        long monoUntilTickMs, long monoNowTickMs, int rejectionsInSession,
        long storedBootMs, long currentBootMs) =>
        CooldownMax(wallUntilMs, wallNowMs, monoUntilTickMs,
            monoNowTickMs, rejectionsInSession, 0, 0, null, null);

    /// <summary>Cooldown remaining with boot identities:
    /// the same SPEC formula; boot identity never
    /// discards the monotonic leg.</summary>
    public static long CooldownRemainingMs(
        long wallUntilMs, long wallNowMs,
        long monoUntilTickMs, long monoNowTickMs, int rejectionsInSession,
        long setWallMs, long setMonoMs,
        string? storedBootId, string? currentBootId) =>
        CooldownMax(wallUntilMs, wallNowMs, monoUntilTickMs,
            monoNowTickMs, rejectionsInSession,
            setWallMs, setMonoMs, storedBootId, currentBootId);
}
