# Djn Proctor — core specification

One behaviour spec for both platforms. Android (Java) and Windows (C#)
implement this document; where they differ, this document wins.
Version of this spec: 1.

## Product in one paragraph

Djn Proctor (المراقب) is a strict deep-focus tool a person installs for
themselves. It announces the rules before a session, blocks the
distractions the user chose, records what actually happened, examines
early-exit requests instead of offering an exit button, and closes every
session with a written record. It does not record screen content,
messages, files, or location. Emergency calls and immediate danger
never wait for
the exit gate.

## Identity

- Name: **Djn Proctor**, Arabic subtitle **المراقب** under it.
- Colours: deep navy `#0E1626` background, panel `#16213A`, gold
  `#C9A227` accent, text `#F2EDE3`, muted `#9AA7BD`, danger `#C0392B`
  used sparingly.
- Mark: a round proctor's seal with clock hands, gold on navy. No eye
  imagery, nothing that looks like spyware.
- Voice: a veteran professor proctoring an exam. Calm, formal, exact.
  States facts and rules, gives reasons for decisions, never insults,
  never shouts, never accuses without a recorded fact.
- Arabic and English, full RTL for Arabic. Default language follows the
  system, changeable in settings.

## Data model

Stored locally per device as one encrypted document (see Security).
All timestamps are epoch milliseconds UTC; display uses local time.
User-created ids are UUIDv4 strings; built-in templates use stable
`builtin-*` ids. The canonical backup schema also carries `isBuiltIn`
and session counters and runtime markers; the theme is fixed dark in
the UI and is not a stored settings field.

- **Area**: id, name, goal, blockedApps[], allowedApps[],
  blockedSites[], allowedSites[], createdAt, archived.
  On Android apps are package names; on Windows they are process image
  names (e.g. `Discord.exe`). Sites are bare domains (`youtube.com`).
- **Template**: id, name, kind (`exam|deep|review|work|code|read|custom`),
  focusMinutes, breakMinutes, breaksAllowed, pausesAllowed,
  pauseMaxMinutes, strictness (`standard|strict|exam`).
  Built-ins: Exam simulation 120/0/0 pauses 0 exam; مذاكرة عميقة
  50/10; Review 25/5; Work 90/15; Programming 50/10; Reading 45/10.
  The deep template's canonical stored and exported name is
  `مذاكرة عميقة`; the older `Deep study` spelling is accepted on
  import as that same built-in and is written back in the canonical
  form. A recovered record for a missing template is named
  `قالب محذوف` in the canonical form; `Recovered template` is an
  import alias for that recovered shape, not the exported name.
  Editing a built-in template saves the edited copy under a new id;
  the six standard `builtin-*` ids keep their canonical values, and
  a template that claims one of those ids with different values is
  not a built-in. Strict import refuses any other `builtin-*` id.
  The template ceiling counts the built-ins too: 1,000 templates in
  total, built-ins included. Template values are judged together,
  not field by field alone: focusMinutes is 1-1,440, breakMinutes
  and pauseMaxMinutes are 0-720, breaksAllowed and pausesAllowed
  are 0-50, breaks need break minutes, pauses need a pause
  maximum, an exam kind or strictness allows no breaks or pauses,
  and the composite total -- every focus block
  (focusMinutes x (breaksAllowed + 1)) plus every break and
  pause (breakMinutes x breaksAllowed + pauseMaxMinutes x
  pausesAllowed) -- is at most
  10,080 minutes (one week) on both platforms, at creation, edit
  and strict import alike. A template inside every single-field
  range can still be refused on the composite total alone.
  When several template errors apply together, the composite
  error is reported before the name-too-long error on both
  platforms.
- **ScheduleRule**: id, areaId, templateId, weekdays[1..7 Mon..Sun],
  startMinuteOfDay, goalText, enabled.
- **Session**: id, areaId, templateId, scheduleRuleId?, state, goalText,
  plannedStart, plannedMinutes, startedAt?, endedAt?, breakMinutesTotal,
  pauseCount, pauseMinutesTotal, lateStartMinutes, outcome
  (doneCount, doneUnit, stuckPoint, note), focusScore?, integrityScore?,
  exitRequestId?, rescheduledFromId?. `exitRequestId` is set only
  when an exit request for that same session was approved; a pending
  or rejected request never sets it, and a session that has not
  started carries no exit request at all.
  States: `scheduled, checkin, active, paused, break, completed,
  broken, missed, cancelled`.
- **Event** (integrity log): seq, at, type, sessionId?, detail,
  prevHash, hash. `detail` is canonical, never free text: at most
  120 characters, no bidirectional or control characters, no
  spaces, commas, `|` or backslashes, and segments separated only
  by `;`. Every non-empty detail is `key=value` segments only --
  no bare words. Each type has exactly one shape. Empty detail:
  `checkin_started`, `session_locked`, `session_completed`,
  `session_broken`, `session_missed`, `device_restarted`,
  `data_imported`, `ai_unlinked`, `emergency_bypass`. The rest:
  `session_started` is `late=N`; `pause_started` is
  `reason=water`, `reason=bathroom`, `reason=prayer`,
  `reason=stretch` or `reason=other`; `pause_ended` is
  `minutes=N`, optionally `;over=N` with over at least 1;
  `break_started` is `block=N`; `break_ended` and
  `break_return_late` are `minutes=N`; `tracking_gap` is
  `seconds=N`; `distraction_attempt` is `app=<canonical package
  or program>`, `site=<valid site>`, `kind=app_too_long` or
  `kind=site_too_long`; `exit_requested` is
  `kind=cooldown_retry`, `category=<category>`, the
  two-segment reissue form `kind=code_reissued;req=<id>`, or
  the four-segment code-attempt form
  `kind=code_attempt;req=<id>;result=<result>;attempt=N` with
  result one of `ok`, `wrong_code`, `already_used`, `no_expiry`,
  `expired`, `attempts_exhausted`, `not_approved`, `locked`,
  `invalid` (so `result=locked` and `result=invalid` are part of
  the list, not local inventions); `exit_approved` and
  `exit_rejected` are `score=N;by=local`,
  `score=N;by=ai:openai-compatible`, `score=N;by=ai:anthropic`
  or `score=N;by=ai:gemini`, with `reason=session_closed` and
  `reason=pending_interrupted` allowed for a rejection only;
  `session_scheduled` is `source=manual`, `source=rule` or
  `source=recovery`; `session_rescheduled` is `from=<id>`;
  `session_cancelled` is empty or `reason=rule_changed`;
  `permission_lost` is `kind=accessibility`, `kind=dnd`,
  `kind=dnd_filter_changed`, `kind=device_admin`,
  `kind=overlay_failed`, `kind=hosts_removed`,
  `kind=hosts_block_failed` or `kind=hosts_not_applied`;
  `clock_changed` is `kind=time` or `kind=timezone`;
  `manual_edit` is `kind=outcome`, `kind=fresh_start`,
  `live_attempt=<...>` or `anchor_acknowledged=<...>`;
  `data_exported` is `format=backup`, `format=csv` or
  `format=pdf`, optionally with `;id=<canonical id>` for a
  pending export, never a chosen filename; `ai_linked` is
  `provider=openai-compatible`, `provider=anthropic` or
  `provider=gemini` only. Legacy bare-word and comma forms
  written before this rule are converted on export only;
  a legacy `pending-decision` rejection reason converts to
  `reason=pending_interrupted`, and `pause_ended` with
  `over=0` is shortened to `minutes=N`;
  nothing else is silently rewritten, and import and export both
  refuse a non-canonical detail. On append, extra segments
  never poison the record and priorities are one rule on
  both platforms: a distraction `app=` wins over `site=`
  in either order, a `code_reissued` keeps its `req=`, a
  `data_exported` keeps its `id=`, a tracking gap takes
  its first alias (`gap=` before a later `gap_seconds=`),
  and a bare pause reason stands (`water;seconds=300`
  records `reason=water`).
  Types: `session_scheduled, checkin_started, session_started,
  session_locked, distraction_attempt, pause_started, pause_ended,
  break_started, break_ended, break_return_late, exit_requested,
  exit_rejected, exit_approved, session_completed, session_broken,
  session_missed, session_cancelled, session_rescheduled,
  permission_lost, clock_changed, device_restarted, tracking_gap,
  manual_edit, data_exported, data_imported, ai_linked, ai_unlinked,
  emergency_bypass`.
- **ExitRequest**: id, sessionId, at, category
  (`health|family|work_urgent|technical|other`), answers (structured,
  see evaluator), reasonText, decision (`approved|rejected`), score,
  reasons[], decidedBy (`local|ai:<provider>`), codeHash?, codeExpiresAt?,
  codeUsedAt?, codeAttempts (derived, one formula on both
  platforms: for each request, only the code-attempt markers
  after that request's last canonical `code_reissued` marker
  count -- a reissue marker resets that request's count and
  largest attempt value to zero, a marker naming another
  session does not reset it, and an empty-session marker
  does -- and the value is min(5, max(number of those
  markers, largest attempt value in those markers)), so a
  record whose post-reissue markers were trimmed still
  cannot claim fewer attempts than its own largest
  post-reissue marker, and the pre-reissue count is not
  accepted back on import). `codeUsedAt`
  alone is canonical for a used code: it is set exactly when
  the correct code is entered, a request with it set can never
  approve again, and used-ness is never inferred from attempts,
  expiry, or any other field.
- **Settings**: language, alertsSound, alertsEscalate,
  aiProvider? (`openai-compatible|anthropic|gemini`), aiModel?,
  aiBaseUrl?, aiConsentAt?, strongerLock, dndDuringSession.

## Session lifecycle

1. A schedule rule creates `scheduled` sessions for the coming 7 days.
   A session can also be created manually for now or later today.
2. Reminders: 10 minutes before, at start, at +5 late, at +15 late.
   At plannedStart + 30 min without check-in the session becomes
   `missed` and the proctor offers one reschedule slot the same day or
   the next, or cancellation with a record. A missed session may be
   rescheduled once only, to the original day or the next day, and
   rescheduling never stacks more than 2 recovered sessions in one
   day. Starting a session more than 30 minutes before its planned
   start is refused.
3. Check-in (`checkin`): the user confirms the measurable goal, ticks
   tools ready, sees the blocked/allowed lists that will apply, and the
   app verifies required permissions. The proctor announces area, goal,
   duration and rules. Only then can the session start.
4. `active`: lists and session settings are locked. Blocking is on.
   Distraction attempts are recorded and answered with the focus screen.
5. Pause: allowed only within template limits, requires a short reason
   from a fixed list (water, bathroom, prayer, stretch, other), max
   minutes enforced; overrunning a pause is recorded and deducted.
6. Break: after each focus block in templates that have breaks, a timed
   break; return reminder at end, late return recorded per minute.
   Pause and break totals are rounded up to whole minutes (ceil), and
   an overrun counts in full minutes past the limit. Once the limit
   is exceeded, blocking comes back on; the pause or break no longer
   shelters the user from it.
7. End: outcome form (done count + unit, stuck point, note), then the
   record: times, attempts, pauses, scores, proctor's closing line.
8. Early exit only through the exit gate (below). Approved exit =
   `broken`, never `completed`.

## Scoring

Focus score 0–100, start 100:
- late start (`late_start`): −1 per minute, max −15
- distraction attempt (`distraction_attempt`): −4 each, max −32
- pause overrun (`pause_overrun`): −2 per minute, max −10
- break return late (`break_return_late`): −2 per minute, max −10
- session not completed (`not_completed_cap`; broken, missed or
  cancelled): capped at 40

Integrity score 0–100, start 100. Each item below is capped at 100:
- permission lost during session (`permission_lost`): −25
- clock changed during session (`clock_changed`): −25
- tracking gap over 2 minutes unexplained (`tracking_gap`): −15
- device restarted during session (`device_restarted`): −10
  (recorded, not assumed cheating)
- manual-edit event tied to the session (`manual_edit`): −10 and
  the edit stays visible
- exit request rejected then retried within cooldown
  (`cooldown_retry`): −5 each, capped at −15

Those eleven codes are the deduction-code set on both platforms:
`late_start`, `distraction_attempt`, `pause_overrun`,
`break_return_late`, `not_completed_cap`, `permission_lost`,
`clock_changed`, `tracking_gap`, `device_restarted`, `manual_edit`
and `cooldown_retry`.

A tracking gap or a device restart counts against a session only
inside one window, the same formula on both platforms:
[(startedAt, or plannedStart when the session never started)
− 5 minutes, end + 5 minutes], both bounds inclusive. The end
is a terminal session's usable endedAt -- at or after
plannedStart and, when startedAt is set, at or after startedAt;
a stale endedAt, or a session still open, falls back to
max(plannedStart, startedAt) plus plannedMinutes clamped to
0..100,000 minutes. A restart counts when its instant lies in
the window, bounds included. A tracking gap counts only when
it is strictly over 120 seconds, its detail is the canonical
`seconds=N` with N at most one week (604,800; a longer or
non-canonical detail earns no deduction), and its interval
[at − N seconds, at] overlaps the window: a gap that starts
before the window and ends inside it counts, one that starts
inside and ends after it counts, and one merely touching
either bound counts. A gap wholly outside the window never
counts, however long it is. One absence is never deducted
twice: a restart explains a gap only where it falls inside
[gapStart − 5 minutes, gapEnd + 5 minutes] intersected with
the session window itself, so a restart outside the window
never explains an absence inside it.

Scores are shown with the deductions listed. No hidden maths.

## Exit gate evaluator (local engine)

No exit button. The user writes the reason and answers, in order:
1. Category (fixed list above).
2. What happens if this waits until the session ends? (free text, min
   20 chars)
3. Can someone else handle it, or can it be done in under 2 minutes
   without leaving? (yes/no + who/how)
4. When did you learn about it? (before session / during, minutes ago)
5. Free reason text, min 40 chars.

Deterministic scoring, start 0:
- category health/family +25, work_urgent +15, technical +10, other 0
- consequence text mentions a concrete harm/deadline/person: +20
  (keyword sets ar+en, documented in code), vague/short: −15
- someone else can handle it or 2-minute fix exists: −30
- knew before the session and started anyway: −25
- reason text under 40 chars or mostly repeated words: −20
- same category rejected in last 7 days: −10 each, max −30
- completed sessions in last 7 days ≥ 5: +10; broken ≥ 2: −15
- less than 10 minutes left in session: −20 (finish instead)

Approve at score ≥ 45. The decision screen lists every factor that
moved the score, in plain language. Rejection starts a cooldown of
10 minutes before a new request (20 after the second rejection in one
session), and 20 minutes is the maximum: further rejections in the
same session never extend the cooldown past that cap. The remaining
cooldown is max(wall, mono) -- the larger of the wall-clock and
monotonic remainders -- capped at 20 minutes (1,200,000 ms), so
moving either clock alone neither shortens the wait below the
other remainder nor extends it past that cap.
Approval generates an 8-character ASCII code from the alphabet
`ABCDEFGHJKMNPQRSTUVWXYZ23456789` -- 31 symbols, with `0`, `O`,
`1`, `I` and `L` excluded so no character can be misread -- shown
once, valid 3 minutes, single use; only its SHA-256 hash is
stored. Entering the code ends the session as `broken`.

Safety: a clearly labelled emergency action ("Emergency — safety or
health") is available without evaluation or code (Android asks for
one confirmation tap and offers the dialer); using it ends
the session as `broken` and records the pair `emergency_bypass`
then `session_broken`, both at the same end time, and shows no
punishment language. Import still accepts the old single-event
form, a lone `emergency_bypass` carrying the broken session.
Phone/emergency calling is never blocked.

## Optional AI providers

Off by default. The user may link their own key for one provider:
OpenAI-compatible (ChatGPT and compatible endpoints), Anthropic
(Claude), or Google Gemini. Rules:
- HTTPS only, strict certificate validation, no redirects at all. A
  custom base URL must be a public HTTPS address: loopback and
  private-network addresses are refused. `aiBaseUrl` is kept in
  canonical form only: the scheme and host are lowercase, the
  default `:443` port is omitted, and a non-default port stays
  in the canonical form and is shown in the consent text, so
  the consent text and the stored value name one exact
  destination, port included. The host is ASCII only:
  an internationalised name is entered in its punycode (`xn--`)
  form, never as raw Unicode. A legacy value that differs only
  in any combination of scheme and host letter case, with or
  without an explicit `:443` port, is accepted and rewritten
  to the canonical form. The connection is opened to an
  address that passed the public-address check, and the name is
  not resolved again when connecting, so a DNS answer that changes
  after the check cannot redirect the connection to an address
  that was never checked. TLS validation uses the system trust
  store with no certificate pinning, so a certificate authority an
  administrator installed on the device can intercept this
  traffic; that limit is stated, not hidden.
- Key stored only in the OS secret store (Android Keystore-wrapped,
  Windows DPAPI). Never in exports, logs, or the data document.
- Consent screen states exactly what is sent and names the full URL
  it goes to, a non-default port included when one is set: for
  exit evaluation, the answers + session context
  numbers; for pattern advice, aggregates only, with the two
  periods named separately in the consent text and in the payload:
  calendar-week (Monday to Sunday) aggregates -- planned, completed,
  broken and missed counts, focus minutes, distraction attempts,
  and average focus and integrity scores -- and patterns computed
  over the last 30 days. On Android the pattern part also carries
  the most-attempted-app count (never its name), the worst failure
  hour and its count, the top exit category and its count, and
  break-late averages for the two halves of that 30-day period; on
  Windows it carries a pattern code and count for each pattern,
  never the app or site behind it. The calendar-week aggregates are
  not described as 30-day figures, and the 30-day patterns are not
  described as weekly figures. Nothing is sent
  before consent, and unlinking deletes the key. Consent is bound
  on both platforms to the exact provider and model approved, to
  the full final destination URL the request is posted to (the
  complete endpoint, not only the base URL), and to the payload
  version of what is sent; changing any of them stops sending
  until the user consents again. A change to the payload's shape or
  period wording is a payload-version change for this purpose, so
  consent given for an earlier payload does not carry over to the
  changed payload; a stored consent that does not name that
  destination and payload version does not authorise
  sending, and importing a backup unlinks the AI provider
  (settings and consent cleared, key deletion attempted) so
  consent never arrives on another device as a usable
  approval. A consent recorded under the legacy spelling of
  the same destination -- host in any letter case, with or
  without the explicit default `:443` port -- matches the
  canonical destination it names; a different host, port or
  path does not.
- The response body is size-limited. The decision text inside it
  must be exactly one JSON object and nothing else: no surrounding
  prose, no code fence, no second object, and no field beyond
  `decision`, `score` and `reasons`. `score` must be an integer
  lexeme from 0 to 100, so a decimal, exponent, signed or `-0`
  spelling refuses. `reasons` must be a list of at most 10 strings,
  each at most 300 characters; a list or reason past either cap
  refuses the answer rather than being truncated into acceptance.
  The whole call has one overall deadline: 90 seconds on Android,
  45 seconds on Windows, and that 45 seconds is the whole
  deadline on Windows, client timeout included, not a shorter
  per-request timeout inside a longer one; a slow drip cannot
  hold the gate past the deadline, and on expiry the local
  decision stands.
- Provider text is scrubbed for an echo of the user's own API key
  before it is stored or shown: the exact key, its reversed,
  percent-encoded, base64 (standard and URL-safe, padded or not),
  base32, HTML-entity and JSON-escape forms, hex and UTF-16LE
  encodings, folded and character-by-character separated forms,
  composite segments, JavaScript brace escapes, `chr(...)` lists,
  double and triple HTML entities, every Caesar rotation
  (shifts 1-25) of the base64 forms, UTF-32 hex and base64,
  triple percent-encoding, hex byte lists, and octal byte
  forms (`0O` and `0o`, padded and bare, bracketed byte by
  byte in parentheses or square brackets, and backslash
  escapes read as the longest valid byte), and long fragments
  of the key or its encodings are redacted. Caesar rotations
  are closed in both reversed compositions too -- a rotation
  of the reversed base64 and the reversal of a rotated form,
  padded and unpadded, standard and URL-safe. Percent and
  HTML layers compose: a percent-encoded HTML-entity form
  and an HTML-entity form whose percent signs are themselves
  entities are both redacted, and a hex byte list stays one
  echo across separators such as `~`, `_`, an Arabic comma
  or a middle dot between its `0x` groups. Octal groups may
  be separated by a run of at most 32 non-octal-digit
  characters between groups, words included, and the
  separator run may itself be made of `8` and `9` digits,
  with the groups written ASCII, fullwidth, Arabic-Indic or
  Eastern Arabic-Indic and an optional `0o`, `0O` or
  backslash prefix per group; a separator run longer than
  32 characters is outside the closed set below.
  The reasons are also judged joined and collectively: an
  echo split across reason strings does not reassemble in
  the record, and cuts padded with constant filler at their
  edges are still one echo when the padding is collapsed
  or stripped. A split echo -- the key, an encoding
  of it, or a long fragment separated character by character
  with spaces or other separators -- is redacted as one span;
  a short fragment under the fragment floor is not, which is
  part of the stated limit below. Three percent/HTML
  layers compose in any order -- percent over HTML over
  percent, HTML over percent over HTML, and every other
  ordering of the three -- and the reversed percent form
  and the percent form of the reversed key are redacted
  too. A Caesar rotation of the percent form itself, in
  the letter, alphanumeric and printable alphabets, is
  redacted, and a Caesar rotation of a base64 form stays
  redacted when it is separated character by character or
  written in fullwidth characters. Reasons split with
  variable padding around each cut are judged together
  even when the final piece is a single character, so the
  short tail of a split echo is not left standing.
  The scrubber is bounded inside itself, not only by its callers:
  provider text is cut to 16,384 characters before the variant
  scans, and a list of reasons is judged under the same 16,384
  character total, with later items emptied past that total while
  the count and order are preserved, so text past the cap is not
  returned unscanned. On Android a work budget also bounds the
  scan; if it expires at a checkpoint, the whole text is withheld
  as `[redacted]` rather than shown half-checked. Overlapping
  periodic echoes are judged as echoes, including an echo split
  across reason strings.
  Honest limit: there are infinitely
  many encodings of a string, and no scrubber closes all of
  them. The forms above are closed; an encoding or
  transformation outside that set can still carry the key into
  a reason string, which is why the decision shape above refuses
  more than 10 reasons or a reason longer than 300 characters, and
  the key itself is never sent anywhere except its own provider.
- AI returns structured JSON {decision, score, reasons[]}, in the
  exact one-object shape stated above. A provider answer that is
  not final, or that carries a filter result beside its text, is
  not a decision: a `status` of `incomplete`, `cancelled`,
  `canceled`, `blocked`, `in_progress`, `failed`, `error`,
  `refused` or `requires_action`, a true `truncated`, `flagged`,
  `blocked` or `jailbreak` flag, a non-absent `error`, `errors` or
  `blockReason` value outside the judged Gemini prompt-feedback
  exemption, a choice or candidate `index` that is present and is
  not the integer 0, and a `moderation`, `audio`,
  `web_search_call` or `incomplete_details` field or part type each
  refuse the whole answer. An Anthropic root `type`, when present,
  must be `message`. A
  `finish_reason`, `finishReason`, `stop_reason` or
  `stopReason` that is
  absent or null is accepted, by decision: some compatible
  endpoints omit it, and the structured decision is still
  judged on its own shape. A present finish or stop reason
  that is not a final one, or is not a string, is refused;
  the camelCase spellings are judged exactly as the
  snake_case ones, never ignored beside the text. Every
  structural spelling -- snake_case, camelCase, kebab-case
  and homoglyph forms alike -- is judged in every position
  it can stand: the root, the choice or candidate, and the
  message. Two forms whose final values differ conflict
  and refuse the whole answer, so `end_turn` beside
  `stop_sequence` is not one finished answer, while forms
  that agree on one final value stand. Provider
  field names are judged by their alphanumeric skeleton,
  one fold table on both platforms: NFKC then NFD with
  diacritic marks stripped, so an accented spelling folds
  to its base letters, and every look-alike decomposition
  cannot reach -- Greek, Cyrillic, Armenian, Cherokee
  (small letters as their capitals), small capitals,
  U+0501, U+0585 and kin -- folds to the Latin letter it
  impersonates. Every separator is deleted, so a name
  split by a colon or any other separator is the same
  field, and `0` folds to `o` and `1` to `l` on both
  platforms, Arabic-Indic digits folding as ASCII digits
  do.
  For Gemini the answer is one candidate only, at index 0 when
  an index is present, with role `model` when a role is present
  and a final finish reason: `STOP` exactly, so an empty
  finish reason and `FINISH_REASON_UNSPECIFIED` refuse, as
  every present finish or stop reason is exact for its
  provider (`stop` for OpenAI-compatible, `end_turn` or
  `stop_sequence` for Anthropic, `STOP` for Gemini) with no
  case or separator folding. A
  `BLOCK_REASON_UNSPECIFIED` is accepted only inside
  Gemini's own `promptFeedback`; standing anywhere else it
  refuses like any other block reason. A prompt or
  candidate block reason, a blocked safety rating, a `HIGH`
  probability (the `HARM_PROBABILITY_HIGH` spelling included),
  or a wrong-typed or unknown safety field refuses the whole
  answer, text beside it included. Parts are text only: a
  function, media, code or video part refuses even beside text,
  a thought part is skipped and is never the answer, an empty
  part or a `thought:false` part with no text refuses, and a
  thought signature is metadata beside text, never a decision
  by itself. A grounding, retrieval or error field beside
  valid text is not a finished answer, in any spelling --
  snake_case, camelCase and kebab-case name the same field --
  and an unknown field on a text part refuses the same way.
  The retrieval, grounding, filter and tool-result carriers
  refuse beside text in every structural spelling, as
  fields and as `type` values alike: `retrievalResults`,
  `groundingResults`, `searchGrounding`, `sources`,
  `contentFilterResults`, `promptFilterResults`,
  `toolResults`, `functionResults`, `codeInterpreter`,
  `fileSearch`, `computerUse` and `mcpToolUse`. A null or
  empty-list value counts as absent; any other value
  refuses.
  A safety category duplicated under its plain and prefixed
  spellings, an empty safety rating, a finish or block
  message beside the text, and a malformed thinking
  signature each refuse the whole answer. Field names are
  matched normalised across providers -- case and the
  snake_case, camelCase and kebab-case separators do not
  disguise an error or grounding field -- and Gemini's
  snake_case fields (`safety_ratings`, `finish_reason`,
  `block_reason`, `prompt_feedback`) are judged as the same
  fields, never ignored beside the text. A safety
  `probabilityScore` or `severityScore` of 0.8 or more
  refuses, and the snake_case spellings `probability_score`
  and `severity_score` are judged the same way, never
  ignored; camelCase and snake_case forms standing together
  are accepted only when each form is sound. The plain
  `HARASSMENT` category is accepted, and the image
  categories are a closed enumerated list --
  `IMAGE_HARASSMENT`, `IMAGE_HATE_SPEECH`,
  `IMAGE_SEXUALLY_EXPLICIT` and `IMAGE_DANGEROUS_CONTENT`,
  each also under its `HARM_CATEGORY_` prefix -- never
  `IMAGE_FOO`, `UNSPECIFIED`, `HARM` alone or
  `HARM_CATEGORY_UNSPECIFIED`. Probability and severity
  levels accept their prefixed spellings
  (`HARM_PROBABILITY_LOW`, `HARM_SEVERITY_LOW` and kin), a
  `HIGH` level in either spelling refuses, and an
  unspecified level -- `UNSPECIFIED`,
  `HARM_PROBABILITY_UNSPECIFIED` or
  `HARM_SEVERITY_UNSPECIFIED` -- is no classification at
  all and refuses. A rating with
  no judged field at all (an empty classification) refuses,
  and safety and prompt-feedback shapes are strict at the
  root and nested alike: a non-list rating, a rating with an
  unknown field, or an empty feedback object refuses
  wherever it stands, while a sound `prompt_feedback` is
  accepted exactly as `promptFeedback`, both forms together
  judged each on its own. A `data`, `signature` or
  `thoughtSignature` field in any spelling, anywhere in a
  provider response, refuses when its value is null, not a
  string, or shorter than 8 characters; that scan runs on
  provider responses only, never on the record. In the
  judged part contexts -- a Gemini part's thought
  signature, an Anthropic thinking block's `signature` or
  `data`, an OpenAI-compatible reasoning part's signature
  fields, and a `signature` or `data` field in any other
  position in the response, beside text or standing alone --
  the value must also be opaque base64 of the strict shape,
  bounded at 16,384 characters. That one 16,384 cap applies
  to `signature` and `data` fields in any position, for
  OpenAI-compatible, Anthropic and Gemini responses on
  Android and on Windows; free text there refuses. The
  signature key itself is judged by skeleton, so a
  homoglyph spelling of `signature` is the same field and
  is held to the same shape. The value is one base64
  alphabet only, standard or URL-safe, never mixed, with
  canonical pad bits -- the unused low bits of the final
  core character are zero -- and padding only completing
  a four-character quantum: one pad after a
  three-character remainder, two after a two-character
  remainder, and spurious padding on a whole quantum
  refuses, and an
  unknown part type -- a null part included -- refuses
  beside text. Beside valid
  text, `groundingSupport`, `retrievalMetadata`,
  `webSearchQueries`, `attributions`, a `status` of failed,
  a `message_start` type, a refusal or `refusalText` riding
  inside a reasoning or thinking part, `urlContext`,
  `sourceAttributions`, `media_resolution`,
  `search_entry_point`, and a non-empty
  `finishMessage` each refuse the whole answer. The local engine still runs; AI can only approve if local
  score ≥ 20 (it cannot
  override a clearly weak case) and can always reject. On any failure,
  local decision stands and the record says so.
- Pattern suggestions and schedule advice are advisory text; the app
  does not apply them silently. Advice text is truncated at 4,000
  characters on both platforms; longer advice is shown cut
  down to that cap, never refused for length alone. When advice is requested from a
  linked provider, its payload labels the calendar-week aggregates
  and the last-30-days patterns as the separate periods they are,
  and a payload change requires fresh consent as stated above.

## Reports and patterns

- Nightly report (generated on open after 21:00 or on demand) and
  weekly board: planned vs completed, focus minutes, average scores,
  attempts, missed, broken. Reports are text boards for today and
  the current week; cancelled sessions are excluded from averages.
  A week is the calendar week, Monday to Sunday.
- Patterns, computed locally over the last 30 days inclusive,
  [now − 30 days, now], on both platforms: most attempted
  app/site, hour with most failures, most repeated exit
  category, break-late trend. Older records and future-dated
  records never form a pattern; the period is judged by the
  attempt or exit time and by a session's planned start.
  The too-long attempt markers name no app or site and form
  no pattern in either spelling: `kind=app_too_long` and a
  bare `app_too_long` (and the site pair alike) are ignored
  together. Attempted names group in normalised form --
  lower-case,
  `www.` and a trailing dot stripped for sites, an
  ideographic full stop folds to a dot, so `example。com`
  aggregates with `example.com`, and a fullwidth app
  spelling aggregates with its ASCII twin, so a fullwidth
  `discord.exe` and `Discord.exe` are one attempted app --
  and exit categories group
  under their canonical names (`health`, `family`,
  `work_urgent`, `technical`, `other`). A pattern
  is shown only at a count of 2 or more, with its numbers and one
  practical suggestion.
- Export covers the current day or the current week, as CSV and
  PDF; there is no arbitrary-period or single-record export, and
  exports are not encrypted. CSV columns are the same on both
  platforms; PDF layout and content differ slightly by platform.
  In a CSV cell every line ending -- CR, LF, CRLF, LFCR, a
  line separator, paragraph separator or NEL (U+2028,
  U+2029, U+0085) -- becomes exactly one CRLF inside the
  quoted cell, never a raw separator that splits the
  record; a CRLF pair followed by a CR is two line endings
  and both stand, quoted, on both platforms, so no recorded
  break is folded away. A private-use or noncharacter character
  becomes a space. A cell whose first non-space character
  is a formula starter (`=`, `+`, `-`, `@`, `|`, `;` and
  their fullwidth and Arabic forms) is neutralised with an
  apostrophe: at the very start of the cell, or, when a
  line break precedes the formula, at the formula itself,
  so no line inside the quoted cell begins with a formula.
  An apostrophe already standing first is left alone, never
  doubled. Leading padding is scanned past in every spelling:
  a no-break space (U+00A0), vertical tab, form feed or BOM
  before a formula starter, and a no-break-space run before a
  `;` separator, earn the apostrophe at the cell start. The
  same positions stand on both platforms.
  Multiline text cleaning likewise turns those separators and
  private-use and noncharacter characters into a space, never
  deleting them into glue.
  PDF is a plain,
  printable proctor record: header with seal, table of sessions,
  scores, closing line. No charts that need colour to read.
  On Windows the PDF text is shaped by the app: Persian and
  Urdu letters join in their initial, medial, final and
  isolated forms -- Persian keheh (ک) and jeh (ژ), Urdu
  rreh (ڑ), noon ghunna (ں), heh goal (ہ), yeh barree (ے)
  and Farsi yeh (ی) included --
  zero-width non-joiner and joiner (ZWNJ, ZWJ) are preserved
  through shaping, and Arabic presentation forms and Hebrew
  words are reversed into visual order. A tatweel standing
  between two vowel marks is deleted without taking either
  mark with it, wasla (U+0671) shapes in its isolated and
  final forms, and heh goal with hamza above (U+06C2)
  shapes as the medial heh goal carrying its hamza mark.
  On Windows a PDF export streams through a temp beside the
  destination under a restrictive ACL, keeps the target's
  permissions, refuses a read-only target, replaces a link
  atomically instead of following it, and verifies the
  landed bytes by hash; orphaned rollback copies are swept
  only on exact name pattern, age and proof nothing holds
  them.

## Security

- Data document encrypted at rest: AES-256-GCM, key wrapped by Android
  Keystore / Windows DPAPI (CurrentUser). Atomic writes with one
  backup copy; a corrupt main file falls back to the backup and says so.
- Waiting state is encrypted too, never plain text. On Android an
  export waiting to be written is stored only wrapped by the
  Keystore key in the v2 pending-export format; a legacy plaintext
  pending file is invalid, is deleted, and is never written out.
  The Android pending close/decision state is likewise stored
  Keystore-wrapped. On Android that pending state is a
  tombstone: written and synced before the exit or decision is
  announced, carrying the closed or decided session and exit
  request, the unsaved event tail and the pending
  do-not-disturb restore, and naming the event count and hash
  it was written against. On the next load it applies before
  anything can revive the session, and it clears only after a
  successful save. A stale or superseded tombstone -- one whose
  base the record has already passed, or that names a record
  this document does not hold -- is purged quietly and never
  reverts newer work or revives a record from another document.
  A valid tail written against another base, even one
  millisecond before the loaded record's base event, is
  stale in that sense, not corrupt: it is purged quietly
  and never recorded as damage.
  A corrupt or unreadable tombstone is recorded once
  (`live_attempt=tombstone_write_failed`) and quarantined only
  after that record is saved; a transient Keystore failure
  keeps it for a later load instead. The event tail a
  tombstone carries is validated before it applies: tail
  times never run backwards from the record it was written
  against, an emergency event in the tail is stamped at
  the session's endedAt, and a tail that would revive a
  completed session to active refuses whole -- the record
  stands as it was and the tombstone takes the corrupt
  path above, never a partial apply. No unknown keys ride a
  tombstone: the current form is exactly the writer's key
  set, and an older form may omit fields but may not invent
  them. Without a new tail event proving it newer, a
  tombstone's do-not-disturb state may not revert a newer
  restore decision; only the forward steps -- a cleared
  document gaining the pending restore of the session it
  closes, an in-session intent becoming restore-due -- apply. A tombstone write failure
  never blocks leaving: the failure itself is recorded on the
  next successful save. On Windows the equivalent runtime state file
  is DPAPI-protected. If the Android Keystore key is missing
  while wrapped data, backup, anchor or AI-key files remain,
  that is key loss, not corruption: the app opens read-only,
  quarantines and overwrites nothing, and mints no new key over
  the evidence. Importing an encrypted backup or an explicit
  fresh start is the recovery; the wrapped files stay
  unreadable without that key. That recovery runs only on the
  user's explicit import or fresh-start choice: every wrapped file
  -- data, backup, anchor, AI key, pending state, pre-import
  snapshot and pending export -- is quarantined untouched first,
  and a new key is minted only after none remains at its original
  path. If any file cannot be quarantined, recovery stops with the
  evidence left in place. A permanently invalidated Keystore key
  follows the same explicit-choice path. A transient Keystore
  failure is different: it is not treated as corruption or key
  loss, nothing is quarantined or overwritten on that evidence,
  and import and fresh start wait until Keystore answers again.
  A stranded pending export with no data files beside it and no
  wrap key is undecryptable, so it does not block that recovery
  import or fresh start; the explicit choice quarantines it with
  the other wrapped files. In an ordinary import or fresh start,
  pending-export and pending-state files are moved aside under
  `.precommit-` names before the replacement document commits. If
  a move aside fails, the commit refuses with the current document
  untouched; if the commit save fails, the pending files are moved
  back; only after a successful commit are the moved-aside copies
  discarded, so a process death between the document save and the
  pending clear does not revive pending state from the replaced
  The load-time temp sweep excludes pending-export temp
  files; only the pending machinery under its lock removes those.
  The move-aside is journalled on Android before anything
  moves: a corrupt or unreadable precommit journal is a hard
  gate -- normal use pauses read-only, the aside files are
  neither revived nor deleted, and only the user's explicit
  import or fresh-start choice quarantines journal and asides
  together. On Windows an import or fresh start is likewise
  journalled before either file moves (the replace-all
  journal records the old and cleared device state and both
  document fingerprints); after a kill between the two
  writes, the document actually on disk decides which state
  stands, so old expired-code or cooldown state never stands
  over the new document and cleared state never stands over
  the old one. An unreadable replace-all journal strips the
  secrets that must never revive and says so.
- Backup export: file `*.djnproctor`, at most 64 MiB — JSON header
  (format, version, KDF params, salt, nonce) + AES-256-GCM
  ciphertext, key from the user's passphrase (12–256 characters)
  via PBKDF2-HMAC-SHA256, 600,000 iterations on export, a fresh
  16-byte salt and 12-byte nonce per file, header as AAD. The
  passphrase is normalised to NFC at export, and creating a
  backup counts its length in runes (code points) on the NFC
  form alone, on both platforms, so neither platform writes a
  file the other refuses for length; opening one is more
  forgiving, so a legacy backup whose passphrase met the old
  count -- at least 12 UTF-16 units after NFC, inside the
  same 12-256 bound -- still opens even when it is short in
  runes. At import the NFC form is tried first, then the raw
  form, then the decomposed (NFD) form, so a backup written
  before normalisation still opens whichever form is typed
  today. On Android the export is built in one byte array:
  header, exact-sized JSON and tag space in a single buffer,
  encrypted in place with AES-GCM done as CTR plus GHASH over
  that buffer, then self-verified by decrypting in place,
  checking the plaintext hash and re-encrypting in place, so
  no second near-cap copy stands beside it. Import decrypts
  through the platform `Cipher`, so the in-place export path
  is checked against the platform implementation on every
  round trip. A passphrase containing a lone surrogate is
  refused, never silently repaired. Creating a backup with
  a noncharacter (U+FFFE and family) in the passphrase is
  refused on both platforms, because it may not survive
  another platform's text handling; the Windows warning
  names it, but the refusal stands. Import on both
  platforms still opens a legacy backup that carries one. Import
  accepts 100,000–2,000,000 iterations and a 16–64 byte salt,
  and refuses anything outside that. A ciphertext shorter
  than the 16-byte authentication tag is refused before
  the key derivation runs, so a crafted header cannot make
  the app pay the full KDF cost for a file that cannot
  possibly open. Timestamps in the record
  are bounded to at most 2100-01-01 UTC on both platforms. Import is strict: it
  verifies authentication before touching current data and rejects
  a broken integrity chain, unknown or missing fields, wrong
  types, and out-of-range values;
  wrong passphrase or tampering fails cleanly. API keys are never in
  the backup. A backup never carries a live session, check-in
  included: export during one and import of a file containing one
  are both refused. Importing invalidates any outstanding exit
  codes and unlinks the AI provider on the device: settings
  and consent are cleared and deletion of the AI key is
  attempted after the imported document is safely stored; a
  key file that cannot be deleted is reported, and the
  orphaned wrapped key alone does not restore the link. The
  record has growth ceilings, identical on both platforms:
  30,000 sessions, 30,000 exit requests, 100,000 integrity events,
  and 1,000 each of areas, templates, schedule rules and list
  entries. The app warns before them and stops creating new
  sessions and exit requests at the limit; closing, reading and
  exporting stay available. Before an import replaces anything
  on Android, a pre-import
  snapshot of the current encrypted document is written first
  (`pre-import.bin`); if writing it fails while meaningful current
  data exists, the import aborts with the current data untouched.
  Import zeroes `strongerLock`: an imported backup never switches
  the stronger lock on by itself. On Android it always arrives
  off, to be re-enabled only by explicit review in Settings; on
  Windows it stays off unless the user explicitly approves that
  exact setting in a separate import confirmation. The owner's
  own record is never locked away by the ceilings it grew past.
  Integrity events are held in reserve so a live session can
  always record its closing events, and the reserve never lets
  the log pass its 100,000 ceiling. The two platforms divide
  the reserve differently, and the tables are not the same
  rule in two spellings. On Android the reserve is by class:
  ordinary events stop 16 short of the ceiling, essential
  events (pause or break start, exit decision, code marker)
  stop 4 short, closing events (pause end, break end, late
  return, anchor acknowledgement) stop 1 short, and terminal
  events -- `emergency_bypass` included -- may use the final
  slot: 16/4/1/0. On Windows the limit is per type, stated as
  the event count below which the event may still append:
  `emergency_bypass` below 99,999 (its `session_broken` pair
  still fits after it); a terminal session event below
  100,000; the anchor acknowledgement below 99,996 while a
  session is live and below 100,000 with no live session;
  `break_started` below 99,996; `pause_started`,
  `break_ended` and the code attempt/reissue markers below
  99,997; `pause_ended`, `break_return_late`, `exit_approved`
  and `exit_rejected` below 99,998; and an ordinary event
  below 99,984. So on Windows a break end is held further
  from the ceiling than a pause end, and the emergency event
  alone never takes the last slot, where on Android it may;
  neither table is a rounding of the other. Chain
  verification judges detail canonical, or a historical
  legacy spelling the export repair converts losslessly; a
  sanitised but non-canonical detail is a broken chain, not
  a document that verifies locally and strands on export.
  Import is stricter than verification: a legacy detail is
  refused on import however it would convert, and only the
  canonical form travels in a backup. A legacy detail that is
  empty, whitespace-only or format-only converts on export
  and on append to the type's neutral default, or to nothing
  where the neutral form is empty; the legacy
  `pending-decision` and `pending_decision` spellings convert
  to `reason=pending_interrupted`, and neither spelling
  travels in a backup. On Android chain
  verification also accepts a historical detail whose
  sanitised form is canonical or convertible (edge spaces, a
  trailing noncharacter); on Windows `Verify` requires the
  stored detail itself to be in sanitised form, and a loose
  session id -- spaces, a pipe, a non-GUID spelling -- is
  refused there however its hash was computed. Stored size is budgeted as well: a warning at 24 MiB,
  new sessions blocked at 40 MiB, and no save past 71 MiB on
  either platform. The ceilings are record limits, not a
  memory promise: opening and checking a record near the
  71 MiB save ceiling takes several times its size in device
  memory, the Android app does not request a larger heap, and
  a low-memory device can fail to open a record that is inside
  every ceiling.
- Integrity log: hash = SHA-256(prevHash ‖ canonical event). Verified
  on open; a broken chain is reported, not silently repaired.
- Exit codes stored hashed only. No secret is ever logged.
- Least permissions, each explained before it is requested, with the
  consequence of refusing stated plainly.
- Updates: check only the official repository,
  Ziad-Dev187/djn-proctor, connecting directly over HTTPS without
  a system proxy; a proxy-only network fails the check and
  downloads nothing. An equal or older release is refused, and a
  release is refused unless it carries exactly one usable EXE and
  exactly one sums asset, named exactly `SHA256SUMS` or
  `SHA256SUMS.txt`; both together are ambiguity and refused, and
  a differently named or differently cased sums file does not
  count. An absent `draft` or `prerelease` flag counts as false;
  a present flag that is not a boolean is refused, and a draft or
  prerelease release is refused.
  The expected hash comes from SHA256SUMS only, and the download is
  verified against it before install is offered and again after
  approval, before anything is replaced; any mismatch refuses.
  SHA256SUMS is not a signature: it travels with the same release
  and proves the file arrived intact, not who published it. The
  Windows EXE is not Authenticode-signed at present, so Windows
  may warn about an unknown publisher and there is no publisher
  fingerprint to check. No update runs during a live session. On
  approval the app closes, replaces its EXE with the verified
  file, and reopens; if the replacement cannot complete, the
  verified file stays at a shown path for manual running. On
  Windows the replacement is journalled beside the target
  before the first move: the journal names the target, old and
  staged files in their exact shapes and the SHA-256 of the
  staged file and, where recorded, of the old file, and
  recovery at the next start is decided by what the target
  actually is, whichever phase the journal reached -- a crash
  between the replace and the phase write still keeps the
  verified new file, a target that is exactly the old file
  keeps it and the abandoned attempt is reported, and a missing
  target is restored only from a staged or old file whose hash
  matches the journal. A journal that does not parse strictly
  -- capped size, known fields only, no duplicate keys, exact
  name shapes, hex hashes -- is no journal and authorises
  nothing; shape or age alone never deletes rollback files,
  and a stale journal is swept only when it names no existing
  file and no live update lock stands. A legacy journal
  carrying no old-file fingerprint never restores the
  unverified old file: a missing target restores only the
  hash-verified staged file, and hash-proven leftovers of an
  abandoned prepared update clean instead of re-noticing
  forever. The journal and the old executable are re-verified
  by hash immediately before either is deleted, so a file
  swapped after the earlier check is not deleted on the
  strength of that check: each is opened by handle, verified
  through that handle, and deleted through the same handle,
  never by a path checked earlier. The residual limit is
  stated plainly: a parent directory swapped before the
  handle is opened is outside that proof. Stale rollback
  and journal files are swept the same way on Windows:
  opened by handle, judged by the opened file's own age
  and attributes, and deleted through that handle. Off
  Windows that proof is weaker by construction -- the
  file is checked, opened exclusively, closed, and then
  deleted by path -- and that limit is stated, not
  smoothed over; the shipped program is the Windows one,
  where the handle proof holds. A target or asset
  name that is a reserved device name is refused, the
  superscript spellings `COM¹`, `COM²`, `COM³`, `LPT¹`,
  `LPT²` and `LPT³` and `CONIN$` and `CONOUT$` included,
  with or without an extension after them. An update URL is judged in its
  written form: a query is allowed and its percent-escapes
  are data, but any fragment, empty included, refuses; dot
  segments, a space, and `%2e`, `%2f` or `%5c` in the path
  refuse; the host is canonicalised to lower case, a trailing
  dot on the host refuses, and the port is absent or 443,
  nothing else. A declined update tag is a version tag or
  nothing; padded or free-form text never stands as the
  record of a declined release. The
  Android APK is signed with the project key, certificate SHA-256
  fingerprint
  `b1b5f1bd6b73fd1d2e5ca878bc77efc251068ba65e4d1a741382626e8a3f6131`.
  On Android the install grant binds the exact APK name and
  the SHA-256 verified before install, with an expiry; the
  file is re-hashed immediately before it is served to the
  system installer, so a swapped or mutated file, an expired
  grant, or an unbound grant is refused. An in-place write
  after that open remains conditional on local write access
  to app storage, and that limit is stated, not smoothed
  over.
- Honest limits, stated in the app: a device owner with root/admin can
  defeat any blocker. Android blocks apps, not websites directly, and
  blocked apps' notifications may still appear in the shade. Content
  inside an allowed app or process is not blocked. On Windows,
  renaming or copying a blocked program gets around the block, and
  subdomains or DNS-over-HTTPS get around the hosts file. Keystore and
  DPAPI protect secrets from other users of the device, not from a
  process running as the same user. The log makes tampering visible;
  it does not claim to make it impossible.

## Blocking per platform

Android: while enabled, the AccessibilityService receives
foreground-package and window-state events
(`typeWindowStateChanged|typeWindowsChanged`, flags
`flagDefault|flagRetrieveInteractiveWindows`, notification timeout
100 ms); it records and blocks only during live-session states.
Its configuration enables window-content retrieval
(`canRetrieveWindowContent="true"`), because identifying windows
needs it, but the service reads only the package name, class name and window type, its on-screen bounds, and whether it is focused or active, of each visible interactive window, to tell a
picture-in-picture or split-screen window and system doors from
the foreground app, and it recycles the window objects it is
handed: no screen text, no content descriptions, no child nodes,
and no gestures. A blocked app gets the focus screen (overlay) and an
attempt event, with duplicate suppression. Priority Do Not Disturb
via notification-policy access when granted; calls and
notifications the system priority rules allow may still pass.
System Settings, installers, permission controllers, and some OEM
security, store, wellbeing, and document-picker packages are
blocked by default during live sessions; these system doors
override the allowed list, so putting one on the allowed list does
not let it through. The phone always passes: a real dialer
application window is a door whatever the blocked and allowed
lists say, and phone and emergency calling are never blocked; a
visible blocked window beside the phone still blocks, and only an
actual emergency call beats it. In-call windows are judged by
exact trusted package, never by a look-alike suffix: a trusted
in-call window that is small and unfocused passes like any
window and hides nothing, a full-screen or focused one is a
phone door, and an unknown OEM in-call window is at most that
door, never the emergency door, and only where the lists do
not block it. The emergency door needs a trusted call package
with an emergency-call class, or a full-screen focused trusted
in-call window. Resolver and chooser windows block even when
they arrive as the foreground application window. System UI
bars and Djn Proctor itself pass as windows, but an allowed
SystemUI, OEM or resolver window never opens a door and
never early-passes a blocked foreground app: putting one on
the allowed list grants nothing.
Optional stronger lock:
device-admin (uninstall protection) with explicit warning, removable
outside sessions. Widget shows current/next session. Boot receiver
resumes an interrupted session state and records the restart.

Windows: foreground-process watcher during a session; a blocked process
gets a full-screen focus overlay and, if the user enabled the
stronger lock, the foreground instance and a bounded set of its
child processes are closed (not every process with that name, and
never Windows system processes or accessibility tools), which can
lose unsaved work in them. Sites:
optional hosts-file section (admin, clearly marked). Removal at
session end and on crash recovery is attempted and failures are
reported, but admin rights, a read-only or UTF-16 hosts file,
changed section content, or a gated recovery state can require
manual hosts-file review. Hosts blocking affects the whole device
and covers the listed domain plus `www`, not other subdomains.
Visits to hosts-blocked sites are not detected or recorded. The
section markers carry a per-install token of strict shape, so
another program's section is never mistaken for this one and a
corrupt app-state cannot inject hosts lines through the marker.
Every byte outside the section is preserved exactly, encoding,
line endings and BOM included; a UTF-16 hosts file is refused,
never appended to as ASCII. Duplicate, orphan and unterminated
markers never leave a stuck section: this install's sections
are removed, and an orphan section from another install is
swept only when its content is exactly the block shape,
otherwise it stays for manual review. The hosts path is the
one Windows reads; a registry path that is relative, network
or not a string refuses every hosts operation instead of
silently writing the default file, and a linked hosts file is
refused. Transforms run under one machine-wide lock, verify
after writing, and an oversized hosts file is removed by
streaming rather than read whole. A registry hosts path
  that cannot be read, or is present but unusable, refuses
  every hosts operation; only an absent value means the
  system default, and a quoted or extended-length local path
  is judged in its plain form. A pre-existing mapping for a
  blocked name outside the section is reported as a bypass
  beside the landed section, never as a clean success.
  Foreign lines inside the section extent, an unterminated
  section included, refuse exact removal and the legacy
  sweep; a marker padded with spaces, tabs, no-break spaces
  or format marks is still recognised, past any amount of
  leading padding in streaming removal, and a marker padded
  in its UTF-8 byte form is recognised in the byte and
  streaming forms too, not only as decoded text. One
  whitespace definition judges marker padding, blank lines
  and comment lines in every form, and a marker line with a
  giant tail -- padding or comment past any buffer -- is
  judged the same by the streaming and in-memory forms, so
  the two never disagree on the same bytes. An orphan END
  marker of this install is removed as the marker line it
  is, and shape lines stranded between a section's END and
  a later orphan END are that section's lines only when
  they name the preceding section's own domains; a shape
  line for another domain stays. An exact section line
  carrying a long tail of spaces or tabs -- 70,000
  characters of padding included -- is still the exact
  line, while garbage or a comment past the padding is
  still a mismatch, in the streaming and in-memory forms
  alike. Streaming
  removal and presence checks give the same answer as the
  in-memory forms on the same bytes, legacy unterminated
  sections included, and the outside-mapping verdict of
  `Inspect` is the `HasOutsideMapping` verdict, not a second
  judgement that can disagree with it. A zero-width space
  padding a marker, in decoded text or in its UTF-8 byte
  form, counts as marker padding on that byte path; hosts
  blocking is a Windows-only path with no Android
  counterpart, so that treatment has no cross-platform
  twin to agree with. A newly created
  hosts file gets the default hosts permissions, never a
  restrictive temp ACL that locks the DNS client out; if
  setting that DACL on a newly created hosts file fails, the
  operation reports `IoFailure` instead of leaving a file
  with the wrong permissions standing as success. The
  machine-wide lock is opened with wait access only, so
  a second account is not denied by rights the lock
  deliberately withholds. Both Windows mutexes -- the
  single-instance mutex and the hosts lock -- are created
  with one SDDL string carrying owner, group, DACL and
  integrity label together, never an access-only descriptor
  with a label appended. A hosts
  mutex name squatted by another account, or held past the
  bounded wait, is a bounded `IoFailure`: the transform
  never proceeds unlocked and never hangs. The temp spool a
  large hosts transform streams through is opened with a
  restricted share mode and its ACL tightened before any
  content is written, never shareable read-write while it
  holds the file.
Windows does
not silence system notifications through Focus Assist; it only keeps
toasts from appearing over the lock screen. Global hotkeys: start
check-in, request exit, emergency. Tray icon with session state.
DPAPI for secrets.

Both: blocking lists lock during a session; detected attempts
record time and app or program name. On Windows the program must
stay running for reminders, missed-session marking, blocking, and
focus accounting; it is not a background service and does not
autostart. Android reminders can slip with exact-alarm and
notification permissions, battery management, and OEM behaviour.
Backups carry the stronger-lock and do-not-disturb settings, which
mean different things per platform, but import zeroes
`strongerLock` as stated under Security: it never arrives switched
on without explicit review on this device.

## Canonical values and unified rules (binding on both platforms)

Built-in templates, exactly, under their canonical names
(the deep template's canonical stored and exported name is
`مذاكرة عميقة`, and a recovered missing template is
`قالب محذوف` in the canonical form, as stated in the data
model):

| id | focus | break | breaks | pauses | pause max | strictness |
|---|---|---|---|---|---|---|
| builtin-exam | 120 | 0 | 0 | 0 | 0 | exam |
| builtin-deep | 50 | 10 | 2 | 2 | 10 | strict |
| builtin-review | 25 | 5 | 2 | 1 | 5 | standard |
| builtin-work | 90 | 15 | 2 | 2 | 10 | standard |
| builtin-code | 50 | 10 | 2 | 2 | 10 | strict |
| builtin-read | 45 | 10 | 1 | 1 | 10 | standard |

- Break model: a focus block is the template's focusMinutes. A break
  runs between blocks, never after the final block, up to breaksAllowed.
  A session planned for exactly one block has no mid-session break.
- Pause and break blocking differs by platform. Android: the
  user's blocked-app list is off during a pause or break within its
  limit and returns on overrun; default system doors stay blocked.
  Windows: process blocking stays on during pauses, turns off
  during breaks until overrun, and hosts site blocking remains
  applied until session cleanup.
- Focus time is accumulated on a monotonic clock while the session is
  monitored. Wall-clock time is for scheduling and display only.
  Advancing the device clock or killing the app does not complete a
  session; unmonitored time does not count as focus.
- One live session at a time (checkin/active/paused/break). Starting
  or checking in another is refused by the engine, not only the UI.
- Check-in expires: a session not started by plannedStart + 30 minutes
  is missed, whether or not check-in was opened. Goal text must be
  non-empty. The emergency action is present on the check-in screen.
- A missed session can be rescheduled once, to the original day or the
  next day, within the 2-recovered-per-day cap. Starting more than 30
  minutes early is refused. The recovered session's goal is
  cleaned before it is judged, so a goal carrying a line
  separator or a private-use character reschedules as its
  cleaned text instead of refusing, and the move is recorded
  as `session_rescheduled` with `from=<normalised id>`.
- During a live session, importing or restoring a backup, deleting
  or archiving the live area, editing or deleting the live template,
  changing blocker settings, and linking or unlinking AI are locked
  or refused, and attempts are recorded. Non-blocker settings such
  as language and alert sound may still change.
- Integrity anchor: the last event hash and event count are also kept
  in a separate secret-store-wrapped record, updated on every save and
  verified on open, so truncating the log tail or rolling the data
  file back is detected unless the anchor is rolled back too. An
  anchor mismatch stays pending until the user acknowledges it
  on record (`anchor_acknowledged=<...>`); it is not sealed over
  silently, acknowledgement never seals a broken chain, and a
  pending close/decision state is applied on open without
  sealing the anchor over a mismatch. A prefix anchor -- the
  anchor naming an earlier point of the same verified chain
  after a crash between the data write and the anchor rewrite
  -- is accepted and rewritten, not held as a mismatch.
- If the integrity-chain check finds a broken chain, no
  encrypted-backup export and no anchor seal proceeds on
  either platform while that finding stands: acknowledgement
  does not seal it, and export repair does not re-chain a
  broken log into a valid backup. A plain report that names
  the broken state is not a backup and does not seal
  anything. Recovery is the explicit choice the gate
  offers -- import a valid encrypted backup or start
  fresh -- never a silent repair of the broken record.
- Where the standing-approval check finds an approved,
  unused exit request for the live session, its code can
  be entered or reissued from that standing approval
  instead of stacking a new request over it. A reissued
  code voids the old code at once and resets that
  request's recorded attempt count to zero; the new hash,
  expiry and zeroed count are saved, with the
  `code_reissued` marker, before the new code is shown,
  and if that save fails the old hash, expiry and attempt
  count stand exactly as they were and the new code is
  not shown, so no shown code is unpersisted and no old
  code is voided without a record. No reissue happens
  inside a rejection cooldown, and if the log cannot
  record the reissue marker the code is not reissued and
  attempts are not reset. Attempts recorded before the
  reissue stay in the log; they no longer count toward
  that request's derived `codeAttempts`, and attempts
  against the new code count from zero.
- Non-secret form drafts -- text, choices and scroll --
  are kept across a screen rebuild and process recreation
  where the platform restores form state, so a refresh
  loses no input. Passphrases, AI keys and exit codes are
  never draft material: they are not captured, not put in
  saved instance state, and not restored. On Android the draft
  store is bounded -- at most 64 entries, each text capped at
  100,000 characters, and the saved-state bundle carries at
  most 200,000 draft characters -- so a very long draft stays
  whole while the app runs, with a warning, and restoration
  after the system kills the process can be partial. Cancelling
  or submitting a form clears its drafts and suppresses
  recapture of the cleared form, so a cancelled form does not
  reappear filled. Clearing is prefix-matched, dash prefixes
  included, so every key under a cleared prefix is
  generation-guarded, and suppression guards one capture
  pass only: an early return never leaves it stuck against
  every later draft.
- Android alarms are reconciled as a set, not patched one by
  one: each scheduling pass builds the desired alarms from
  current state and planned start, sets those, and cancels
  every cached alarm that is no longer desired, closed
  sessions included, however old. A session more than eight
  days out carries a boundary wake eight days before its
  start, so its reminders enter the window even if the app
  idles. Where exact-alarm permission is absent or refused,
  the alarm falls back to inexact and the kind that actually
  stands is remembered, so a later grant retries exact instead
  of reusing the inexact alarm; granting or revoking the
  permission reschedules the set. A stale alarm that fires
  outside its kind's window, or for a session that no longer
  stands, notifies nothing and only reconciles the set.
  Cancelling the alarms of many closed sessions is deferred in
  bulk behind a generation guard, so a session that stands
  again under the same id is never cancelled by a queued
  cancel from its closed life. Past scheduled sessions never
  consume the alarm cap: the nearest future sessions inside
  the window carry alarms, at most the cap, and the boundary
  wake belongs to the first future session past the cap or
  window, so stale records cannot starve future reminders.
- On Windows, while the gate check stands (read-only
  quarantine, a future-version record, a suspicious data
  directory, or a pending anchor acknowledgement), data
  migration, hosts changes and update-ready side effects
  wait for the user's explicit decision: nothing is
  migrated, quarantined, deleted or re-keyed behind the
  gate, and a half-finished Roaming-to-Local migration
  resumes only when the gate probe allows it. The gate is
  probed before any side effect: the document is read with no
  writes, deletes, migration, quarantine or key migration
  until it is known whether a gate stands, and a reparse point
  or a write-class grant to others on the data directory is a
  gate that is never read through. A half-finished migration
  is the one resume that runs before that probe, and only
  where the shape or identical bytes prove one migration: two
  complete distinct datasets never merge, Local stands and
  Roaming is left untouched, an orphan AI key with no dataset
  beside it is never resurrected into Local, and a key deleted
  after migration completed is not brought back by its Roaming
  copy. An orphan app-state alone in Roaming is the same:
  it never migrates into an empty Local tree and resurrects
  a deleted state. Two complete datasets never merge on
  shape or marker alone; only identical bytes prove a
  crash-after-copy resume, and migration decisions use the
  snapshot taken before any file moves, never a live check
  a half-finished move has already changed. The moved marker
  alone never merges an app-state across datasets and never
  resurrects an orphan one: an app-state moves only with its
  dataset or behind the identical-main proof. An AI key with
  a `.bak` beside it does migrate with that dataset; it is
  not an orphan. A crash after main and anchor were both
  copied resumes the stranded device files only where both
  copies are byte-identical to their Roaming sources; that
  is the bound of the resume, and distinct main or anchor
  bytes never merge. The migration-in-progress marker is
  bound to a hash of what it claims to be moving -- the
  intended-file list and all five dataset files (main,
  backup, anchor, app-state and AI key, each present with
  its length and bytes or recorded absent) -- so editing
  the list, swapping a device file, or a marker planted or
  left by another dataset proves nothing; the marker
  itself is read under a 4 KiB cap, never whole, and a
  file past its per-file migration cap voids the hash. A
  copy that already landed byte-identical locally, with
  same-dataset proof, completes by renaming its Roaming
  source away instead of copying over it;
  a foreign app-state -- one that does not belong to the
  dataset beside it -- never merges, and old leftovers stuck
  without a marker stay unmerged by decision, left for
  manual review rather than guessed into either dataset.
  The completion marker follows the intended list: when a
  newly intended file joins the migration, the marker is
  rewritten to name it, while a recorded list that already
  covers the intended files stands as written. The marker
  is deleted only when every intended file has landed and
  no source rename is still pending; a missing local file,
  a pending rename, or an empty list keeps it. The data
  directory gate judges access in DACL order, exactly as
  the Windows access check walks it: an allow standing
  before a deny really grants. Creator Group is judged as
  a foreign principal, only Creator Owner is a placeholder,
  and a deny for a principal absent from an interactive
  token never nets a real grant into a false-safe verdict.
  A broad deny zeroes a grant only when the denied principal
  actually covers every principal the allow grants: a Users
  deny does not cover a named user, and a Domain Users deny
  does not cover BUILTIN\Users. An Authenticated Users deny
  does not cover the built-in Guest account (the
  `-501` account), whose token never carries Authenticated
  Users, exactly as it does not cover the Guests group.
  Higher ancestors of the data directory and of the executable
  are judged for replacement rights, a foreign owner, a null DACL
  or an unreadable owner; ordinary write access on a high ancestor
  does not by itself gate. In that ancestor verdict, Delete
  arriving only through the inherit-only child surface is not
  merged into the ancestor's own rights: the default drive-root
  ACL grants Authenticated Users inherit-only Modify, Delete
  included, toward subfolders and files, while protected children
  do not inherit it, so that default root ACL alone does not gate
  a default installation. Delete on the ancestor itself still
  judges in full, as do child-surface
  DeleteSubdirectoriesAndFiles, ChangePermissions and
  TakeOwnership. A replacement finding gates on local NTFS and
  warns on a volume without ACLs. The
  machine-owner marker is trusted only while its own ACL
  holds: a null DACL on the marker, or any writer beyond
  this account, the marker account, SYSTEM and
  Administrators -- one named account, Guest included --
  makes the marker untrustworthy. Coverage is exact, never
  approximate: an Everyone deny does not cover Anonymous or
  NETWORK, and an Authenticated Users deny does not cover
  INTERACTIVE, LOCAL, Console or NETWORK. An inherit-only
  entry is judged on the surface it reaches -- the directory
  itself and its children are separate surfaces, and an
  inherit-only deny on one does not net a grant on the
  other. The children are two surfaces themselves:
  container children (subdirectories) and object children
  (files) inherit different entries, so a deny that
  propagates only to files does not net an allow that
  propagates only to subdirectories, and the child verdict
  is the union of the two surfaces. SID comparison is
  case-insensitive, and
  MAXIMUM_ALLOWED counts as the full danger it can grant,
  never as a narrow right. OWNER RIGHTS resolves to the
  owner alone and is never counted as write access for
  others. Migration copies are capped per file and land through
  a migrating name, so a planted oversized Roaming file fills
  neither disk nor memory and a crash halfway resumes file by
  file. The one
  exception is shutdown: hosts and toast restore at
  shutdown or logoff run gated or not, so neither is
  left stuck. An update-ready proof is written only in
  the exact ready-file shape beside the executable, and
  rollback files are deleted only after that proof; a
  failed proof keeps the rollback and resumes normal
  work instead of staying frozen.
- If both data copies are corrupt, they are quarantined untouched and
  the app opens read-only with an explicit choice; nothing is
  overwritten until the user decides. Same-second quarantine
  copies order by their numeric suffix, never
  lexicographically, so the tenth copy stands after the
  second in display and pruning alike. A missing Android
  Keystore key with wrapped files present is the same read-only
  explicit choice, with nothing quarantined, overwritten or
  re-keyed: import an encrypted backup or start fresh.
- Backup document schema is one schema on both platforms (the Core
  JSON field names: scheduleRules, exitRequests including
  codeAttempts, outcome, aiProvider values
  openai-compatible|anthropic|gemini). A backup that does not match is
  rejected clearly; partial silent import is forbidden. Strict import
  also rejects a broken integrity chain, unknown or missing fields,
  wrong types, and out-of-range values, invalidates outstanding
  exit codes, and unlinks the AI provider (settings and
  consent cleared, AI-key deletion attempted and reported if
  it fails). The backup
  file is at most 64 MiB. Passphrase 12–256 characters on both
  platforms, entered twice on export, with the length counted
  in runes on the NFC form alone at creation; opening a
  legacy backup also accepts the old UTF-16-unit count, as
  stated under Security.
- Names the user gives things -- areas, templates, and list
  entries -- must contain at least one letter or digit; a name
  of only spaces, punctuation, or symbols is refused on both
  platforms, in the UI and on import alike. A stored name is
  already trimmed: Unicode-space or format-mark padding at
  either edge is non-canonical and strict import refuses it.
  Tag characters, private-use and noncharacters are name
  controls, never a name's identity. A name or a goal
  carrying a private-use or noncharacter character, any
  character of the tag
  plane, or U+180B-U+180D or U+180F is refused outright, in
  the UI and on import alike, and the same controls refuse a
  blocked or allowed target entry, an app entry included.
  Where text is normalised, stripped, cleaned or trimmed,
  and in a CSV cell, a private-use or noncharacter character
  is a separator -- a space, never glue joining two
  fragments and never a character that survives into the
  record; in exit-code entry it is deleted wherever it
  sits, as stated below. An app entry carrying an
  unassigned code point, a name control such as a soft
  hyphen, a private-use or tag character, or a lone
  surrogate is refused at entry, in canonicalisation and
  on strict import alike, on both platforms. A lone surrogate is strict-text
  damage: a name or goal carrying one is refused, and
  cleaned text replaces it with U+FFFD rather than letting
  it survive or vanish. On Android export strips a
  private-use or noncharacter character out of a stored app
  entry, and strict import refuses one written back in. In
  exit-answer
  normalisation a noncharacter separates, never joins, so it
  cannot glue two fragments into a keyword; astral marks
  drop like BMP marks and astral decimal digits fold to
  ASCII. An exit code typed in fullwidth, circled or
  mathematical spellings folds to the ASCII code it spells.
- An app entry preserves its letter case on both platforms: a
  mixed-case package name stays mixed-case in the record, in a
  backup and after import. Identity is folded: an
  impersonation spelling (circled, mathematical, squared
  or superscript forms, narrow-space underscore and small
  parenthesis forms) folds to the ASCII entry it impersonates
  when the whole result is that entry, so `Ⓓiscord.exe` is
  accepted as `discord.exe`, and a fullwidth or ligature
  spelling folds to the same identity as its ASCII twin for
  matching and list-overlap purposes. A hidden name
  (`.hidden.exe`), a double-dot stem (`a..b.exe`), a space
  before the extension (`app .exe`), a leading underscore
  and a parenthesised name are real files and are accepted
  as canonical entries, not refusals. On Windows the folded spelling is
  not itself canonical: a fullwidth or ligature image name
  never travels in a backup as written, only its folded form
  does, and strict import refuses the folded spelling. On
  Android the export likewise writes the folded form, but
  its strict-import canonical test accepts a fullwidth or
  ligature process spelling as written, where Windows
  refuses it; that difference is stated, not smoothed over.
  A decomposed spelling stays itself on both. A package
  segment may start with an underscore. An app entry
  is at most 260 characters on both platforms; a longer entry
  is refused, never truncated to fit.
- A site entry is strict on both platforms: one bare
  canonical domain, with no scheme, path, port or userinfo
  riding along. A site entry is normalised to lowercase on
  both platforms:
  an uppercase site is accepted as entered and stored
  lowercase, in the record, in a backup and after import, so
  the blocked and allowed lists compare one form only. A
  fullwidth spelling is accepted and canonicalised to the
  ASCII site it spells, an ideographic full stop and its
  small forms fold to a dot (`example。com` and
  `example︒com` are stored `example.com`), and a site
  arriving in a backup -- an encrypted backup included --
  is stored in that canonical form after import on
  Windows as on Android, duplicates under `www.`, a
  trailing dot or letter case collapsing to the one
  entry; a superscript
  spelling is not folded,
  so `youtube².com` is refused as written and never rewritten
  `youtube2.com`. The site key is idempotent: applying it to
  its own output changes nothing, repeated `www.` prefixes
  included.
- Deleting, disabling or editing a schedule rule cancels
  its future scheduled sessions as a recorded cancellation
  on both platforms, never a silent deletion: each
  cancelled session carries `session_cancelled` with
  `reason=rule_changed` and is detached from the rule, so
  an edited rule can materialise the day again. Today's
  due unstarted session is not cancelled: it detaches from
  the changed rule and becomes a missed record in its own
  time, never cancelled retroactively and never
  re-materialised by the edited rule. A cancelled future
  session carries no residue of a run that never happened:
  its counters, scores, outcome fields and emergency flag
  are zeroed on both platforms. Closed sessions
  detach the same way and stay closed; a live or check-in
  session keeps its rule, having started under it.
- Event times are non-decreasing in seq order on both platforms:
  appending clamps a wall clock turned back to the last event's
  time, strict import refuses a log whose event times run
  backwards, and export clamps a legacy backwards log to
  non-decreasing and re-chains the export copy only, leaving the
  live record untouched.
- Every terminal session state carries its terminal event:
  `completed` carries `session_completed`, `missed` carries
  `session_missed`, and `cancelled` carries
  `session_cancelled`, each exactly once. A `broken` session
  carries `session_broken`, `emergency_bypass`, or both
  together -- the two-event emergency record, both at the
  same end time when the app writes them -- each at most
  once and at least one of them; the emergency flag and the
  bypass event are two witnesses of one fact, and export
  repair makes them travel together. The emergency event's
  time is the session's endedAt: strict import refuses an
  emergency event stamped at any other time, and export
  normalises a legacy stamp to endedAt on the export copy
  -- in the two-event pair and in the old single-event
  form alike, moving the event to endedAt and never
  endedAt to the event, with later events keeping their
  order. Import accepts the old single-event form. On Windows the emergency flag is never
  erased to fit the log: export adds the bypass event, or
  converts a neutral slot at the event ceiling, so flag and
  event travel together. On Android, export at the event ceiling
  with the flag standing and no bypass event converts a
  neutral line in place -- or the session's own
  `session_broken` line, leaving the lone emergency record
  strict import accepts -- keeping the converted slot's own
  time, so the chain order stays non-decreasing and the
  export never
  refuses merely because the flag arrived without its event. A terminal record
  without its event, or with a second terminal event, is not
  a valid record on either platform. Export repairs a
  duplicated terminal event instead of producing a file
  its own import refuses: the first terminal event stays
  attached, each duplicate past it is detached from the
  session, and the export copy is re-chained, so the
  produced file re-imports on both platforms.
- No orphan is dropped silently. An event or exit request
  whose session record is missing, and a session whose area,
  template or schedule rule is missing, is recovered into a
  visible record or the export or import refuses and names
  it; orphan history is never detached or deleted without a
  record of the decision.
- A newline is allowed in note text only (the outcome note).
  Every other user text field -- names, goals, exit answers
  and reason text included -- is single-line: a newline in it
  is refused, never silently stripped or folded to a space.
- Exit-code entry: at most 5 attempts against one issued
  code, each recorded; a reissue zeroes that request's
  count, as stated above, so the new code carries its own
  5. A code with no expiry is invalid. Comparison is
  constant-time. Before hashing, DEL, NEL, U+2028, U+2029,
  noncharacters, tag-plane and format marks and lone
  surrogates are deleted wherever they sit, and only the
  fullwidth, circled and mathematical alphanumeric spellings
  fold to the ASCII character they spell; there is no
  general compatibility fold, so `ª` and `²` never fold to
  `a` and `2` and a code typed with them is simply wrong. `codeUsedAt`
  alone is canonical for a used code, as stated in the data
  model; no other field marks a code used.
- AI transport follows no redirects and uses no system proxy; it
  connects directly, so a proxy-only network fails the AI check
  and the local decision stands. A custom base URL applies only to
  the OpenAI-compatible provider, must be a public HTTPS address (no
  loopback or private-network addresses), and is named in full in the
  consent text, a non-default port included when one is set.
  `aiBaseUrl` is canonical on both platforms: scheme and host
  lowercase, the default `:443` omitted, and a non-default
  port stays in the canonical form. The host is ASCII only, an
  internationalised name in punycode (`xn--`) form; a legacy
  value differing only in any combination of scheme and host
  letter case, with or without an explicit `:443` port, is
  accepted and rewritten to the canonical form. Orphan AI
  settings are stripped, not carried: with no provider, the
  model, base URL and consent are cleared in the canonical
  record, and a base URL for a provider other than the
  OpenAI-compatible one is cleared the same way. The
  connection is opened to an address that passed the
  public-address check and the name is not resolved again when
  connecting. AI responses are size-limited, and the decision
  object refuses past 10 reasons or a reason past 300 characters
  rather than truncating either into acceptance.
- Format, site entries and network transport are one rule
  set on both platforms, not a per-platform dialect: the
  backup format and the `format=backup`, `format=csv` or
  `format=pdf` export detail mean the same bytes and the
  same refusal on either platform; a site entry is stored
  in the one lowercase form and compared in that form;
  and a network call the user starts connects directly
  over HTTPS with no system proxy on either platform:
  consented AI follows no redirects and connects to an
  address that passed the public-address check, and an
  update download follows only manual redirects that stay
  on the allowed GitHub hosts, and only the statuses that
  name a replacement location -- 301, 302, 303, 307 and 308;
  every other 3xx refuses even with a `Location` header. Response framing is exact: a framing header under a
  look-alike name refuses, judged by the alphanumeric
  skeleton above -- every separator deleted, a name split
  by a colon (`Content: Length`) included -- a duplicate
  hiding across the response
  and content header collections is still a duplicate,
  `Content-Length` is at most 15 digits, digits only with
  no sign, leading
  zero or parameters -- a NUL inside it refuses, never
  trims into acceptance -- transfer-encoding empty parts and
  parameters refuse, a trailer look-alike under any
  separator spelling (underscore, dot, space, tab, no-break
  space, slash, doubled dash and kin) is judged as its
  hyphen form and refuses, an empty content-encoding part
  is malformed, never dropped into acceptance, a doubled
  `identity, identity` content-encoding refuses, and a
  `gzip` value padded with a no-break space refuses rather
  than trimming into acceptance. A look-alike
  framing name refuses as a trailer and, where chunk
  extensions are parsed, as a chunk extension alike. A
  response with neither `Content-Length` nor
  `Transfer-Encoding` is unframed and refuses, except 204
  and 304, which carry no body by definition; and no
  framing stands on a no-body status at all: a
  `Content-Length` -- zero included -- or a
  `Transfer-Encoding` on any 1xx, 204 or 304 refuses. Any
  interim 1xx response on the AI path refuses outright on
  both platforms, and the request is never re-sent for a
  following head or on another address. The `Content-Type`
  is strict: exactly one canonical header,
  `application/json` on the AI path with only an optional
  `charset=utf-8` parameter; a missing, duplicated,
  comma-joined, look-alike-named or different content
  type, or any other parameter, refuses the whole
  response on every final status -- 204, 205 and 304
  included -- judged by the same skeleton fold as the
  framing names. A
  205 carries no chunked body and no nonzero length
  either: `Transfer-Encoding` on a 205 refuses, and a bare
  `Content-Length: 0` is its only framing. On the AI path
  a gzip body stands only as a valid empty gzip member:
  a non-empty gzip body refuses, and a zero-length body
  under a gzip header refuses too. A
  `Trailer` declaration is judged like the trailers it
  names: a declared field that is malformed, carries a
  colon-split spelling, or names a forbidden field --
  framing, encoding, `Content-Range`, authentication and
  kin -- refuses in the declaration, and a
  `Content-Range` trailer refuses as a trailer too. Gzip
  encoding on a 204, 205 or 304 refuses. A valid empty
  gzip member is accepted as an empty body on the AI path
  only; update downloads take identity encoding only, so
  any gzip update body refuses, empty or not, on both
  platforms. The empty-gzip check is
  strict single-member on both platforms: header, raw
  deflate payload judged by a strict DEFLATE validator,
  CRC and size verified, any trailing byte or garbage
  after the final deflate block refused. Stored-block
  padding bits and final padding must be zero, an
  incomplete Huffman code list refuses, and the Windows
  empty-body validator refuses a payload of more than
  10,000 DEFLATE blocks outright rather than walking it;
  on Android the strict decoder is
  written by hand because the platform inflater accepts
  nonzero padding and incomplete code lists the unified
  rule refuses. An
  update URL needs a path and may not carry dot segments or
  encoded separators that re-root it, a query is allowed, a
  fragment refuses, an uppercase scheme canonicalises to
  lower case, the host canonicalises to lower case
  with no trailing dot, and the port is absent or 443; a
  redirect target is judged in its written form before it
  is resolved -- edge spaces or controls and dot segments
  (`../`, `./`, a trailing `/.` or `/..`) refuse rather
  than normalising into acceptance, a fragment refuses,
  empty included, and a scheme-like prefix without `//`
  (`https:evil.example`, `https:/path`) refuses as
  written -- and a query-only
  redirect (`?x=1`) keeps the file it was redirected
  from; an
  AI endpoint is judged in its written form, so an empty
  userinfo, query or fragment and a `%` in the authority
  refuse.
- A backup never carries a live session (checkin/active/paused/
  break) in either direction, and the record's growth ceilings
  warn before they bite: at the limit, creating new sessions
  stops, closing and reading the record do not.
- The exit evaluator's concrete-harm detection requires documented
  keyword evidence; a bare number is not concrete evidence.
- Growth ceilings are one set of numbers on both platforms:
  30,000 sessions, 30,000 exit requests, 100,000 integrity events,
  1,000 areas, templates, schedule rules and list entries each,
  a 64 MiB backup file, and a 12–256 character passphrase. A
  record that grew past them locally stays readable, closable and
  exportable; new sessions and exit requests stop at the limit,
  with the integrity-event reserve stated under Security --
  16/4/1/0 by class on Android, the per-type Windows limits
  there, two different tables -- and stored-size budgets (warn 24 MiB, block new sessions
  40 MiB, no save past 71 MiB on either platform) applied
  before the ceilings bite. The ceilings bound the record, not
  the device heap: a near-ceiling record needs several times
  its size in memory to open and check, Android requests no
  larger heap, and a low-memory device can fail to open a
  record inside every ceiling. The heap question is
  composite, not per collection: sessions, exit requests,
  events, areas, templates and rules near their ceilings
  together need the sum of their working memory at once,
  so a record inside each ceiling separately can still
  exceed a small heap when the collections combine. The
  stored-size estimate behind those budgets counts the
  serialised document as written -- key and punctuation
  overhead, number and boolean widths, JSON escaping and
  UTF-8 width -- and its cache is fingerprinted over
  collection sizes and text, so an in-place edit to a field or
  an event detail recomputes instead of reusing a stale size.
  Where the device heap cannot hold the working set, opening
  or exporting can fail inside every ceiling; a pending export
  that cannot be loaded for memory reasons stays pending for a
  retry instead of being deleted as corrupt. A composite
  shape past the exportable bound -- collections near their
  ceilings together with text that pushes the stored size
  past the save ceiling -- carries no promise to open or
  export on a small heap either; the tested bound is the
  exportable composite inside the heap stated below. Where
  an import runs out of memory, the refusal says so plainly
  -- free memory and retry; it is not a passphrase or
  tampering problem, and current data is untouched. The Android JSON
  parser refuses a document past 4,500,000 total values during the
  parse, and number-only arrays parse into a compact form, so that
  hostile many-small-numbers shape is refused by the cap rather
  than by exhausting the heap. The bounded-heap regression for a
  near-ceiling document runs at 160 MiB; that is the tested bound
  stated here, and it is not a claim that the full near-ceiling
  document fits in 128 MiB. On Android a
  near-ceiling document is serialised and parsed as UTF-8
  bytes directly, with strict UTF-8 refusal (overlong forms,
  encoded surrogates and out-of-range code points), so the
  whole UTF-16 string never stands beside its parse tree;
  the byte and string forms emit identical JSON. The
  stored-size estimate cache is primed only once a save
  commits, and rolling an appended event back invalidates
  it, so a failed save cannot leave a stale size standing.
- Archiving an area is refused while it is the live session's
  area, while an enabled schedule rule points at it, or while a
  scheduled or check-in session for it is still inside its start
  window; disable the rule and cancel or wait out the session
  first. An archived area creates no sessions and no rule for it
  can be enabled.
- Wall-clock scheduling follows local wall time across daylight
  saving, one policy on both platforms: a wall time inside the
  spring-forward gap shifts forward by the size of the gap (a
  02:30 start in a one-hour gap runs at 03:30), an ambiguous
  fall-back wall time takes its second occurrence, and a wholly
  skipped day jumps to the next day; applying the rule twice
  gives the same instant. Day boundaries are calendar
  arithmetic, never a fixed 24 hours: a day is 23 or 25 hours
  when the clocks move, a day whose midnight does not exist
  starts at the transition instant, and the next day is
  renormalised to local midnight with no drift. The week runs
  Monday to Monday under the same rules.
- Tracking-gap and device-restart deductions use the one
  scoring window stated under Scoring -- [(startedAt or
  plannedStart) − 5 minutes, end + 5 minutes] with the end
  taken from a usable endedAt or the clamped planned end --
  and a gap is judged by interval overlap with that window,
  not just by its start instant.
- Exit-answer text is normalised by one binding union of rules on
  both platforms before keyword, repetition, and length checks:
  NFKC, then lower-case; tatweel and the Arabic diacritic and mark
  ranges removed (U+064B–U+065F, U+0670, U+06D6–U+06ED,
  U+08D3–U+08FF), with zero-width joiner and non-joiner joining
  rather than separating; Arabic-Indic and Persian digits folded
  to ASCII; hamza/alef variants folded to ا, ؤ to و, ئ and ى to ي,
  ة to ه; every other non-letter/digit character is a separator,
  never glue and never length. Arabic clitics are stripped
  repeatedly, up to four layers: لل, the وال/فال/بال/كال/لال
  forms, ال, the ة-written-ت possessive forms (مدرستها folds back
  to مدرسه), و-inserted possessives (أبونا to اب), pronoun
  suffixes, the sound feminine plural ات, final ي, and a bare
  one-letter و/ف/ب/ل prefix (ك is not stripped bare: كهرباء is a
  noun). The guards are part of the rule: ال and its compounds
  strip only when at least 3 letters remain (ألم and والدي keep
  their form), a bare one-letter prefix strips only when at
  least 3 letters remain, possessive suffixes keep a stem of at
  least 2 letters, the plural ات keeps at least 3, final ي --
  real ي and ي folded from ى alike, with no distinction kept --
  strips only when at least 2 letters remain, and a final ه,
  whether it came from ة or was always ه, is never stripped as
  a suffix. Nothing beyond this list is claimed: other Arabic
  morphology (broken plurals, verb forms, other suffixes) is
  not folded. Keywords pass through the same normalisation, the
  minimum length is counted after normalisation with no spaces
  or decoration, so spelling variants neither dodge nor fake
  evidence, and padding cannot manufacture the minimum length.
- Text cleaning is one rule where the record is written:
  U+2028 and U+2029 become a space and a private-use or
  noncharacter character is a
  separator, never glue joining two fragments and never a
  character that survives into the record. Trimming removes
  C1 controls at the edges, and a lone surrogate becomes
  U+FFFD in cleaned text rather than surviving or vanishing.
  A GUID repeated
  under two spellings -- the hyphenated form and the bare
  32-digit form, in either case -- is one id claimed twice
  and strict import refuses the duplicate; a session id in
  the bare 32-digit (N) form imports and joins its
  hyphenated record, and export prints the hyphenated
  form. GUID joins are normalised wherever ids meet --
  scoring, reports, CSV, rescheduling and the event log --
  so an uppercase, braced or parenthesised spelling joins
  its lowercase record, ordering by id orders by the
  normalised key, and a generated or rescheduled session
  stores its area and template ids normalised even when
  the rule or template was referenced in uppercase.
  At the stored-size creation block, generation skips a
  candidate whose mint cost does not fit and still mints a
  later, cheaper candidate; the expensive one is skipped,
  not a stop for the whole pass. Generation never schedules
  past the 2100-01-01 ceiling:
  a generated session's planned start plus its planned
  minutes stays at or before it. A generation time outside
  the supported range is rejected, never clamped, on both
  platforms: no scheduled sessions are generated and the
  user is told the device clock is outside the supported
  range. A braced or parenthesised
  GUID, hyphenated or in the bare 32-digit form, joins its
  record and is normalised. It is a strict-id spelling and prints
  in the lowercase hyphenated form: appended event session ids
  and detail ids,
  imported area, session, reference and event ids, joins, ordering
  and export all use that printed form. A malformed brace or
  parenthesis spelling refuses rather than being repaired.
  Truncation is
  grapheme-safe wherever text is cut to a cap -- cleaned
  text, an exit answer sent to a provider, an integrity
  detail -- a cut never splits a CRLF pair, a Hangul jamo
  sequence or a base letter from its combining marks, and
  backs off to the last whole grapheme instead of leaving
  half of one standing. A prepend character is never
  stranded from what follows it, a prepend chain is one
  cluster, and a virama conjunct -- consonant, virama, an
  intervening mark or joiner, consonant -- is one cluster
  on both platforms.
- Supplementary Unicode 16 tables sit over each runtime's
  older Unicode data -- on Windows the `Unicode16` tables,
  on Android its own -- so names, goals and
  normalisation judge newer scripts (Vithkuqi, Kawi, U+08B5
  and kin) as letters with their Unicode 16 categories and
  case mappings, letter-or-digit is judged by exact
  category, astral decimal digits fold to ASCII, and
  lower-casing keeps the contextual final sigma, astral
  cased letters around it included. The provider-name
  skeleton folds a newer astral decimal digit through the
  same unified digit table, so it never drops out of the
  skeleton, while answer folding of BMP decimal digits is
  confined to the list stated here -- Arabic-Indic and
  Persian digits, and the circled forms -- and another
  script's BMP digits do not fold to ASCII. The Unicode 16
  category tables name spacing combining marks (Mc) and
  enclosing marks (Me) as they are; the two are not
  swapped. Canonical composition never carries an Mn mark
  of combining class 0 over an intervening mark: such a
  candidate composes only beside its base, while the
  legitimate crossing over a class-230 mark still
  composes. Canonical composition
  is exact for three-mark sequences the runtime alone
  would leave decomposed, composing through the real
  intermediate pair, so a passphrase typed in the
  intermediate decomposed form opens the backup written
  with the composed form, and its length is counted in
  runes on the composed form. Exit-answer normalisation
  folds a circled digit to the digit it spells, so a
  circled nine is the number nine in an answer. The tables are
  supplementary, not a second
  Unicode implementation: canonical reordering of combining
  marks still follows the runtime's combining classes on
  both platforms, and
  that is the stated residual where the runtime is older
  than Unicode 16.
