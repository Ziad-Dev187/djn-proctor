# Changelog

## 1.0.0

Android and Windows, Arabic and English. Android versionCode: 1.

- Focus areas, templates, schedules, and a check-in before every
  session.
- Distraction blocking with allowed lists, strict breaks, and limited
  reasoned pauses.
- Early-exit gate with a local evaluator, one-time 8-character
  codes from an unambiguous alphabet (no `0`, `O`, `1`, `I` or
  `L`), a rejection cooldown whose remaining time is
  max(wall, mono), capped at 20 minutes (1,200,000 ms), and an
  emergency action that needs no evaluation
  or code. On Android the phone always passes and is never
  blocked, while system doors override the allowed list.
  Deleting, disabling or editing a schedule rule cancels its
  future sessions as a recorded cancellation
  (`session_cancelled`, `reason=rule_changed`), and
  integrity-event times are non-decreasing in sequence order.
- Session records with focus and integrity scores, nightly and weekly
  reports, pattern detection, day and week CSV and PDF export.
  Pattern detection ignores the too-long attempt markers in
  both spellings (`kind=app_too_long` and a bare
  `app_too_long` name no app and form no pattern), CSV
  neutralisation scans past a no-break space before a
  formula starter or `;` separator, generation at the
  stored-size creation block skips an over-budget candidate
  and still mints a later cheaper one, an empty legacy
  event detail converts to the type's neutral default and
  `pending-decision` to `reason=pending_interrupted`,
  same-second quarantine copies order by numeric suffix,
  an allowed SystemUI window never opens a door, and the
  Android precommit journal and Windows replace-all journal
  gate import and fresh start so a kill mid-replacement is
  decided by the document actually on disk.
- Encrypted local data, encrypted backups, and a hash-chained
  integrity log. A backup never carries a live session, check-in
  included: exporting during one and importing a file that contains
  one are both refused. Backups are at most 64 MiB with a
  12–256 character passphrase (length counted in runes
  after NFC normalisation at creation) and a strict schema on both platforms. The
  record has the same growth ceilings on both platforms
  (30,000 sessions, 30,000 exit requests, 100,000 integrity
  events) and the same stored-size budgets (a warning at
  24 MiB, new sessions blocked at 40 MiB, no save past 71 MiB);
  the app warns before
  them and stops creating new sessions at the limit instead of
  locking you out of your own record.
- Optional AI provider linking with your own key (Gemini, Claude,
  ChatGPT, or compatible), off by default. Consent is bound to the
  exact provider and model you approved, to the full final
  destination URL the request is posted to, and to the payload
  version of what is sent; changing any of them stops sending
  until you consent again. Import zeroes the stronger-lock
  setting, unlinks the AI provider (settings and consent
  cleared, key deletion attempted and reported if it fails),
  an Android pre-import snapshot is written before anything is
  replaced, and waiting export/decision state is stored
  encrypted, never in plain text. A missing Android Keystore
  key with wrapped files present opens read-only with nothing
  quarantined, overwritten or re-keyed; an anchor mismatch
  stays pending until acknowledged on record and is never
  sealed over a broken chain; provider answers are scrubbed
  for a split echo of the key separated character by
  character. If the integrity-chain check finds a broken
  chain, no encrypted-backup export and no anchor seal
  proceeds while that finding stands. Where a standing
  approved exit request is found, a reissued code voids the
  old code at once, resets that request's recorded attempt
  count to zero, and is saved with the zeroed count before
  it is shown; a failed save leaves the old code and its
  attempt count standing.
  Non-secret form drafts survive rebuild and recreation
  where the platform restores form state, and secrets are
  never draft material; on Android drafts are bounded (at
  most 64 entries, each text capped at 100,000 characters)
  and cancelling a form clears its drafts. The Android
  pending close/decision tombstone is written and synced
  before the exit or decision is announced, applies on the
  next load before anything can revive the session, clears
  only after a successful save, and a stale tombstone never
  reverts newer work; a corrupt tombstone is recorded once
  and quarantined only after that record is saved. A trusted
  in-call window that is small and unfocused passes like any
  window and hides nothing, and only an actual emergency call
  beats a visible blocked window beside it. Android alarms
  are reconciled as a set, with a boundary wake eight days
  before a far session and an inexact fallback that a later
  exact-alarm grant retries. A template is refused on its
  composite total alone -- every focus block plus every
  break and pause over 10,080 minutes (one week). A Gemini answer is
  one candidate only with a final finish reason and text
  parts only, and an echo split across reason strings does
  not reassemble in the record. On Windows, while a gate stands,
  data migration, hosts changes and update-ready side
  effects wait for an explicit decision, except shutdown
  hosts and toast restore. A half-finished Roaming-to-Local
  migration resumes only where the shape or identical bytes
  prove one migration: two complete distinct datasets never
  merge and an orphan AI key is never resurrected into Local.
  The hosts section carries a per-install token, every byte
  outside the section is preserved exactly, and a UTF-16
  hosts file is refused. The Windows update replacement is
  journalled beside the target before the first move, and
  recovery is decided by what the target actually is; shape
  or age alone never deletes rollback files. Format, site entries and
  network transport follow one rule set on both platforms.
  The growth ceilings bound the record, not the
  device heap: a near-ceiling record needs several times its
  size in memory to open, the heap question is composite
  across collections near their ceilings together, and
  Android requests no larger
  heap. AI and update traffic connect
  directly over HTTPS and do not use a system proxy, so a network
  that requires one will fail those checks. On Android a
  near-ceiling document is serialised and parsed as UTF-8
  bytes directly, the size estimate is primed only after a
  save commits, and past scheduled sessions never consume
  the alarm cap. The integrity reserve is two tables, Android by class
  and Windows per type, a broken session may carry both
  broken and emergency events together at one end time, chain verification judges detail canonical, no
  unknown keys ride a tombstone, and its do-not-disturb
  state cannot revert a newer restore decision. A grounding,
  retrieval or error field beside valid AI text refuses in
  any spelling, octal key echoes are scrubbed, and response
  framing is exact. Import tries NFC, raw and decomposed
  passphrase forms; a noncharacter in a new passphrase is
  refused at creation on both platforms, the Windows
  warning naming it notwithstanding, and a legacy backup
  carrying one still opens. On Windows access
  is judged in DACL order, an orphan app-state never
  resurrects a deleted state, a bypassing hosts mapping is
  reported beside the landed section, and a legacy update
  journal never restores the unverified old file.
- The event reserve is stated as the two tables it is:
  Android 16/4/1/0 by class, Windows per type
  (`emergency_bypass` below 99,999, terminal below 100,000,
  ordinary below 99,984), not one rule in two spellings. An
  emergency records the pair at one end time and import
  accepts the old single-event form; Android export at the
  ceiling converts a neutral line in place, keeping its
  time. Names and goals refuse private-use, tag-plane and
  U+180B-U+180D/U+180F characters; exit codes delete DEL,
  NEL, U+2028/U+2029, noncharacters, tags and format marks
  and fold only fullwidth, circled and mathematical
  alphanumeric spellings, never `ª` or `²`; a fullwidth site
  canonicalises, `youtube².com` refuses, and the site key is
  idempotent; `Ⓓiscord.exe`, `.hidden.exe` and `a..b.exe`
  are accepted, app identity folds fullwidth and ligature
  spellings, and on Windows the folded spelling is not
  canonical and never travels in a backup, while Android
  strict import accepts it as written. Legacy event detail
  is refused on import and accepted by chain verification
  in its historical spellings, and Windows `Verify` refuses
  loose session ids. A new passphrase counts runes; a
  legacy one opens on at least 12 UTF-16 units after NFC.
  Update URLs allow a query, refuse any fragment, dot
  segments, spaces and `%2e`/`%2f`/`%5c` in the path,
  canonicalise the host, refuse a trailing dot, and allow
  no port or 443. AI field names match normalised across
  providers, Gemini snake_case is judged, a
  `probabilityScore` or `severityScore` of 0.8 or more in
  either spelling and an empty safety
  classification refuse, `HARASSMENT` and the closed
  enumerated `IMAGE_*` categories are
  accepted, and grounding, retrieval, attribution,
  failed-status, `message_start`, reasoning-refusal and
  `finishMessage` fields beside the text refuse. Framing
  refuses look-alike trailers and chunk extensions, a NUL
  in `Content-Length`, gzip on a 204, 205 or 304, and an
  unframed response except 204/304; any interim 1xx
  response on the AI path refuses outright on both
  platforms and the request is never re-sent, with a
  strict `Content-Type` -- exactly one canonical
  `application/json` header, only an optional
  `charset=utf-8` parameter, missing on any final status,
  204, 205 and 304 included, refusing -- and accepts a
  valid empty gzip on the AI path only, while update
  downloads take identity encoding only and refuse any
  gzip body, empty or not;
  the empty-gzip check is strict single-member on both
  platforms, raw deflate judged by a strict validator.
  Octal key echoes scrub with a separator run of at most
  32 characters, words included, in ASCII, fullwidth or
  Arabic digits, and bracketed bytes. Cleaning
  turns U+2028/U+2029 into a space, noncharacters separate,
  a repeated GUID in two spellings refuses, truncation is
  grapheme-safe, and Android carries supplementary Unicode
  16 tables with combining reordering left to the runtime.
  On Windows a deny zeroes a grant only when it covers
  every grantee, OWNER RIGHTS is not write-others, the
  migration marker alone never merges an app-state, an AI
  key with a `.bak` migrates, a crash after copying main
  and anchor resumes only on identical bytes, padded UTF-8
  hosts markers are recognised, streaming hosts answers
  match the in-memory forms, `Inspect` agrees with
  `HasOutsideMapping`, the PDF joins Persian and Urdu
  letters and reverses presentation forms and Hebrew, the
  update journal and old executable are hash-reverified
  before deletion, both mutexes carry a complete SDDL, the
  hosts spool share is restricted, a failed DACL on a new
  hosts file is `IoFailure`, and a squatted hosts mutex is
  a bounded `IoFailure`, never an unlocked write. Android
  backup export builds one byte array and encrypts in place
  (CTR plus GHASH, self-verified), with import through the
  platform `Cipher`.
- Patterns cover the last 30 days inclusive on both
  platforms, exit categories group under their canonical
  names, and `example。com` aggregates with `example.com`.
  The scoring window is one formula: five minutes before
  the start to five minutes after the end, bounds
  inclusive, the end from a usable endedAt or
  max(plannedStart, startedAt) plus plannedMinutes clamped
  to 0..100,000; a gap strictly over 120 seconds counts
  when its interval overlaps or touches the window, and a
  restart explains a gap only inside the explanation window
  intersected with the session window. Private-use and
  noncharacter characters separate in normalisation,
  stripping, cleaning, trimming and CSV, are deleted in
  exit-code entry, refuse a name, goal or target, are
  stripped from a stored app entry on Android export, and
  refuse strict import written back. Key echoes scrub
  every Caesar shift 1-25 of the base64 forms, triple
  percent-encoding, double and triple HTML entities and
  hex byte lists, with reasons judged joined on Windows as
  on Android. Provider and framing names are judged by
  alphanumeric skeleton -- fullwidth and homoglyph folds,
  every separator deleted, a colon-split name included,
  `0` to `o` and `1` to `l` on both platforms, from one
  fold table. Finish reasons are exact per provider: an
  empty or unspecified Gemini finish refuses, an
  unspecified block reason stands only inside
  `promptFeedback`, an unspecified safety level refuses,
  and a null, non-string or under-8-character `data`,
  `signature` or `thoughtSignature` refuses anywhere in a
  provider response. Safety shapes are strict at the root and
  nested, `prompt_feedback` is accepted and both forms
  together are each judged, prefixed levels pass and
  `HIGH` refuses, thought signatures and `signature`/`data`
  fields in any position are strict opaque base64 bounded
  at 16,384 characters, an unknown
  or null part refuses, and `status` failed,
  `message_start`, `finishMessage`, `refusalText` or a
  refusal in a thinking part, `urlContext`,
  `sourceAttributions`, `media_resolution` and
  `search_entry_point` refuse beside text, with
  `finishReason` and `stopReason` judged as snake_case.
  Framing refuses a `Content-Length` past 15 digits, a
  doubled `identity, identity`, trailer and trailer-
  declaration look-alikes under every separator, a
  colon-split framing name, a `Content-Range` trailer, a
  content length -- zero included -- or transfer-encoding
  on any 1xx, 204 or 304, and a `gzip` padded with a
  no-break space; stored-block padding must be zero, the
  Windows empty-gzip validator caps DEFLATE blocks, and
  Android decodes strictly by hand. An uppercase update
  scheme canonicalises, a redirect is judged as written,
  dot segments included, and a query-only redirect keeps
  its file. CSV turns every line ending into one quoted
  CRLF, a CRLF pair followed by a CR keeping both breaks
  quoted on both platforms, neutralises a formula after a
  line break at the
  formula itself, and multiline cleaning turns separators
  into a space. Key echoes also scrub both reversed Caesar
  compositions, composed percent/HTML layers, hex lists
  across separators, octal separators built from `8`/`9`
  runs, and padded reason cuts judged joined.
  Unicode 16 tables are supplementary on both platforms,
  letter-or-digit is exact, astral digits fold, final
  sigma is kept, astral neighbours included, C1 controls
  trim, a name or goal with a lone surrogate refuses and
  cleaned text replaces one with U+FFFD, truncation is
  grapheme-safe at every cap, composition runs through
  the real intermediate pair so an intermediate decomposed
  passphrase opens, length counts runes, a circled digit
  in an answer is that digit, and combining reordering
  follows the runtime on both. The emergency event is
  stamped at endedAt, strict import refuses any other
  stamp and export normalises a legacy one in the pair
  and the old single-event form alike; a legacy backwards
  log clamps and re-chains on export only; a session id
  in bare 32-digit form imports and exports hyphenated;
  the Windows emergency flag is never erased, an event
  added or a slot converted at the ceiling instead; a
  site -- `example︒com` included -- is stored canonical
  after import, encrypted backups included, and a
  fullwidth app spelling aggregates with its ASCII twin
  in patterns. A rescheduled goal is cleaned and
  accepted, recorded as `session_rescheduled` with the
  normalised `from=` id; GUID joins and ordering are
  normalised everywhere, generated sessions store
  normalised area and template ids from an uppercase
  reference, generation never schedules past the record-timestamp ceiling,
  and deleting, disabling or editing a rule cancels only
  its future sessions while today's due unstarted one
  detaches and becomes missed. On Windows a deny covers
  exactly what it covers -- Everyone not Anonymous or
  NETWORK, Authenticated Users not INTERACTIVE, LOCAL,
  Console or NETWORK -- inherit-only entries judge self,
  container children and object children as separate
  surfaces, SIDs compare case-insensitively, and
  MAXIMUM_ALLOWED is full danger. Hosts whitespace is one
  definition, a zero-width-space padded marker counts on
  the Windows byte path, and giant marker tails judge the
  same streaming and in memory. The
  migration-in-progress marker's hash binds its intended
  list and all five dataset files, is read under a cap,
  and an identical copy already landed completes by
  renaming its source; a foreign app-state never merges,
  and old leftovers without a marker stay unmerged by
  decision. A tombstone tail is verified before it
  applies and never revives a completed session. Reserved
  names `COM¹`-`COM³`, `LPT¹`-`LPT³`, `CONIN$` and
  `CONOUT$` refuse as target or asset. The PDF shapes
  Persian keheh and jeh and the Urdu letters ڑ، ں، ہ، ے
  and ی, and preserves ZWNJ and ZWJ. The update journal
  and old executable are verified and deleted through one
  handle, with a parent directory swapped before the open
  the stated residual.
- Finish and stop fields in a provider answer are judged in
  every structural spelling and every position -- root,
  choice or candidate, and message -- and two forms whose
  final values differ conflict and refuse, so `end_turn`
  beside `stop_sequence` is not one finished answer. The
  retrieval, grounding, filter and tool-result carriers
  (`retrievalResults`, `groundingResults`,
  `searchGrounding`, `sources`, `contentFilterResults`,
  `promptFilterResults`, `toolResults`, `functionResults`,
  `codeInterpreter`, `fileSearch`, `computerUse`,
  `mcpToolUse`) refuse beside text as fields and as
  `type` values alike, a null or empty list counting as
  absent. A `signature` or `data` field in any position is
  strict base64 in one alphabet only, with canonical pad
  bits and padding only completing a four-character quantum,
  bounded at 16,384 characters under one cap for `signature`
  and `data` fields in any position in OpenAI-compatible,
  Anthropic and Gemini responses on Android and Windows,
  and a homoglyph spelling of the signature key is the same
  field. Key echoes scrub three percent/HTML layers in
  any order, the reversed percent form, a Caesar rotation
  of the percent form itself, and a Caesar rotation of a
  base64 form separated character by character or in
  fullwidth characters; reasons split with variable
  padding and a single-character final piece do not
  reassemble. A 205 carries no chunked body and no
  nonzero length, a gzip body on the AI path stands only
  as a valid empty gzip member while update downloads
  refuse any gzip body under identity-only encoding, and
  a redirect fragment
  or a scheme-like prefix without `//` refuses as
  written. A braced or parenthesised GUID, hyphenated or
  bare, joins its record and normalises on import and
  export. Deleting, disabling or editing a rule separates
  today's due session to missed and cancels only the
  future ones, whose counters, scores, outcome and
  emergency flag are zeroed; generation keeps planned
  start plus planned minutes at or before the 2100
  ceiling. An app entry with an unassigned code point, a
  name control, a private-use or tag character, or a lone
  surrogate refuses, a private-use or noncharacter
  character separates with a space in names and CSV, and
  truncation keeps prepend chains and virama conjuncts
  whole. The provider-name skeleton folds newer astral
  digits through the unified digit table while BMP digit
  folding in answers stays confined to the stated list,
  an Mn mark of combining class 0 never composes over an
  intervening mark, and the Unicode 16 tables name Mc
  and Me as they are. A tombstone tail written against
  another base is stale, not corrupt; export detaches a
  duplicated terminal event past the first and re-chains
  the copy so the file re-imports; and a consent recorded
  under the legacy `:443` or uppercase-host spelling
  matches the canonical destination. On Windows an
  Authenticated Users deny does not cover the built-in
  Guest (`-501`) account, higher ancestors are judged for
  replacement rights, and a null DACL or a named
  writer on the owner marker makes it untrustworthy; an
  orphan hosts END marker and a 70,000-character padding
  tail on an exact section line judge the same streaming
  and in memory; the PDF keeps both vowel marks around a
  deleted tatweel and shapes U+0671 and U+06C2; the
  migration marker is rewritten for a newly intended
  file and deleted only when every intended file has
  landed with no rename pending; a backup ciphertext
  shorter than the tag refuses before the KDF runs; and
  stale rollback files are deleted through a verified
  handle, with the weaker off-Windows proof stated. The
  tree check scans public documents and source for secret
  shapes and secret-bearing names, with stated limits:
  naming an AI provider as the feature is allowed, a
  generated or upcoming session is allowed, a public
  signing certificate passes while signing material
  refuses, a UTF-8 byte-order mark does not refuse, and a
  NUL byte or UTF-16/32 encoding refuses.
- Pattern advice names its periods separately: calendar-week
  (Monday to Sunday) aggregates and patterns over the last
  30 days, in the consent text and the payload; a payload shape
  or period-wording change requires fresh consent. The AI
  decision is exactly one JSON object with only `decision`,
  `score` and `reasons`, an integer score, at most 10 reasons
  and each reason at most 300 characters, with over-cap answers
  refused rather than truncated. Non-final or filtered provider
  answers refuse, including incomplete, cancelled, blocked,
  in-progress or failed status, true truncated, flagged or
  blocked flags, non-absent error or block-reason values outside
  the judged Gemini prompt-feedback exemption, a present index
  other than integer 0, and moderation, audio, web-search-call
  or incomplete-details fields or part types; an Anthropic root
  `type` other than `message` refuses when present.
  `signature` and `data` fields in any position share one
  16,384-character cap for OpenAI-compatible, Anthropic and
  Gemini responses on Android and Windows. The key scrubber
  cuts provider text to 16,384 characters, judges a reason list
  under the same total, and on Android withholds the whole text
  as `[redacted]` if its work budget expires. Deduction codes
  are one set on both platforms, including
  `distraction_attempt` and `break_return_late` with
  `late_start`, `pause_overrun`, `not_completed_cap`,
  `permission_lost`, `clock_changed`, `tracking_gap`,
  `device_restarted`, `manual_edit` and `cooldown_retry`. The
  deep template's canonical name is `مذاكرة عميقة` and a
  recovered missing template is `قالب محذوف`, with `Deep study`
  and `Recovered template` accepted as import aliases. A braced
  or parenthesised GUID prints in lowercase hyphenated form in
  appended event and detail ids, import, joins and export. The
  Android JSON parser refuses past 4,500,000 total values, and
  the near-ceiling bounded-heap regression runs at 256 MiB
  without claiming the full document fits in 128 MiB. A missing
  or invalidated Android Keystore key is recovered only on an
  explicit import or fresh-start choice, with wrapped files
  quarantined untouched before a new key is minted; a transient
  Keystore failure waits, a stranded pending export alone does
  not block recovery, and pending files move aside under
  `.precommit-` names before an import or fresh-start commit.
  Higher Windows ancestors are judged for replacement rights, so
  the default drive-root inherit-only Modify ACL does not by
  itself gate a default installation, while Delete on an
  ancestor itself and the named child-surface replacement rights
  still judge in full.
- Site entries are strict bare canonical domains, the
  remaining rejection cooldown is max(wall, mono), capped at
  20 minutes (1,200,000 ms), advice text is truncated at
  4,000 characters rather than refused for length, any
  interim 1xx response on the AI path refuses outright and
  the request is never re-sent, the
  `Content-Type` is strict -- exactly one canonical header,
  `application/json` with only an optional `charset=utf-8`
  parameter -- and a `signature` or `data` field in any
  position in a provider response is judged by the same
  strict shape, bounded at 16,384 characters, beside text or
  standing alone.
- The Android APK is signed with the project key, and its
  certificate fingerprint is published in the README and SECURITY
  files for verification. The Windows EXE is not Authenticode-signed
  yet, so Windows may warn about an unknown publisher; SHA256SUMS
  proves a download arrived intact, not who published it.
- Windows builds on the supported .NET 10 LTS line with the exact
  SDK version pinned in global.json, locked package restore from
  nuget.org only, and vulnerability auditing; unused PDFsharp
  assemblies and their embedded fonts are excluded from the
  shipped file and from its deps.json, and the release checks read
  both finished binaries against exact content allowlists to
  prove it. The Android blocking service is configured with
  window-content retrieval enabled (`canRetrieveWindowContent`)
  and reads only the package name, class name and window type, its on-screen bounds, and whether it is focused or active, of each visible interactive window; it never reads screen text,
  content descriptions or child nodes. The APK carries v2+v3
  signatures inside the file and no `.idsig` (v4 signing is off).
  Release assembly checks both binaries against exact content
  allowlists, including pinned digests of the app's own
  assemblies and dex; its one certificate-check exception,
  `DJN_SKIP_CERT_CHECK=1` for toolchain-less machines, warns
  loudly and must not be published as a verified release. Text files
  are LF only apart from the generated third-party notices,
  internal planning material is not part of the tree at any
  depth, and source comments carry no authorship credit for
  an AI tool and no unpublished-feature claims; the version
  check refuses a tree that breaks any of that, and CI job
  timeouts are ceilings, not a promise of comfortable
  headroom, with the release-assembly job the longest at
  45 minutes.
