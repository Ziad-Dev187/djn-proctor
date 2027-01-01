# Djn Proctor — المراقب

A strict focus tool for Android and Windows. You install it for
yourself, set your rules while you are calm, and then it holds you to
them like a veteran professor proctoring an exam: it announces the
session, blocks the distractions you chose, writes down what actually
happened, and closes with a written record whose edits and deletions are detectable.

There is no exit button. If you want to leave a session early, you
explain why, answer the proctor's questions, and get a reasoned
decision. A real emergency never waits for any of that.

[النسخة العربية](../README.ar.md)

## What it does

- Focus areas (study, work, research, writing, programming), each with
  its own goal and its own blocked/allowed lists.
- Schedules and ready templates: exam simulation, مذاكرة عميقة
  (deep study), review, work, programming, reading. The deep
  template's canonical stored name is `مذاكرة عميقة`; an older
  `Deep study` name in a backup imports as that template and is
  written back canonically. A recovered missing template is named
  `قالب محذوف`, with `Recovered template` accepted only as an
  import alias.
- A check-in before every session: measurable goal, tools ready, your
  lists, and the state of the blocking permissions. Android refuses
  to start without its blocking service; some other features stay
  optional and record their failure if they cannot run. Then the
  blocking rules lock for the session.
- Blocking during the session. Android: chosen apps meet a focus
  screen, and Priority Do Not Disturb is requested when you grant
  access (calls and notifications your system priority rules allow
  may still pass). System Settings, installers, permission
  controllers, and some store, wellbeing, and document-picker
  packages are blocked by default during a live session; these
  system doors override your allowed list, so putting one on it
  does not let it through; an allowed SystemUI, OEM or
  resolver window likewise never opens a door and never
  early-passes a blocked foreground app. The phone always passes: the dialer is
  never blocked, whatever your lists say, and phone and emergency
  calling are never blocked. A trusted in-call window that is
  small and unfocused passes like any window and hides nothing;
  a full-screen or focused one is a phone door, an unknown OEM
  in-call window is at most that door, and only an actual
  emergency call beats a visible blocked window beside it.
  Windows: chosen
  programs meet a focus screen, chosen sites can be blocked through
  the hosts file. Detected blocked app or program approaches are
  recorded with time and name, with duplicates suppressed; visits to
  hosts-blocked sites are not detected or recorded.
- Limited, reasoned pauses and strict timed breaks. Late returns are
  recorded and deducted.
- An early-exit gate with a deterministic local evaluator. Approval
  issues a one-time 8-character code from an unambiguous alphabet
  (`ABCDEFGHJKMNPQRSTUVWXYZ23456789`; no `0`, `O`, `1`, `I` or `L`
  to misread); rejection explains itself and starts a
  cooldown of 10 minutes, 20 after the second rejection in one
  session, and never more than that 20-minute maximum however
  often a request is rejected; the remaining cooldown is
  max(wall, mono), capped at 20 minutes (1,200,000 ms), so
  moving the device clock alone neither shortens the wait
  below the monotonic remainder nor extends it past the cap. An emergency action is available without evaluation or
  code (Android asks for one confirmation tap and offers the dialer).
- A written record for every session, with focus and integrity scores
  and every deduction listed. The deduction codes are the same set
  on both platforms: `late_start`, `distraction_attempt`,
  `pause_overrun`, `break_return_late`, `not_completed_cap`,
  `permission_lost`, `clock_changed`, `tracking_gap`,
  `device_restarted`, `manual_edit` and `cooldown_retry`. Nightly
  and weekly reports, pattern
  detection over the last 30 days inclusive, and day or week
  export as CSV and PDF. A tracking gap or device restart is
  deducted only inside one scoring window on both platforms:
  five minutes before the start to five minutes after the end,
  bounds included, the end taken from a usable recorded end
  time or the planned end.
- An integrity log chained with SHA-256 hashes. Editing or deleting
  an entry, losing a permission, changing the clock, or a tracking
  gap shows up in it. The log's tail is kept in a separate anchor
  file wrapped by the OS secret store, so truncating the log is
  detected unless the anchor is rolled back with it; deleting all
  local data and the anchor looks like a fresh start. An anchor
  mismatch stays pending until you acknowledge it on record: it
  is not sealed over silently, a broken chain is never sealed,
  and a pending close/decision state is applied on open without
  sealing the anchor over a mismatch.
- Optional AI, off by default: link your own Gemini, Claude, or
  ChatGPT (or compatible) key for deeper exit evaluation and pattern
  advice. Advice text is truncated at 4,000 characters; longer
  advice is shown cut down to that cap, never refused for
  length alone.
  A custom endpoint applies only to the OpenAI-compatible
  provider and must be a public HTTPS address; every resolved
  address is checked before connecting, the connection is opened
  to an address that passed that check, and the name is not
  resolved again when connecting. Pattern advice sends aggregates
  only, with the periods named separately: calendar-week
  (Monday to Sunday) planned, completed, broken and missed counts,
  focus minutes, distraction attempts, and average focus and
  integrity scores, plus pattern counts computed over the last
  30 days, as the consent screen lists. The local engine
  always runs, and nothing is sent anywhere before you consent to a
  screen that names the exact address it will go to. That consent is
  bound to the provider and model you approved, to the full final
  destination URL the request is posted to, and to the payload
  version of what is sent: change any of them and sending stops
  until you consent again. A change to the payload's shape or
  period wording counts as a payload change, so earlier consent
  does not carry over to the changed payload. A consent recorded
  under the
legacy spelling of the same destination -- host in any
letter case, with or without the explicit default `:443`
port -- still matches the canonical destination it
names. Android asks before
  each exit request is sent; on Windows, while AI is linked with
  consent bound, every exit request is sent, so unlink before a
  session if you do not want that. AI traffic connects directly
  over HTTPS and does not use a system proxy, so a network that
  requires one will fail the AI check and the local decision will
  stand.

## Privacy and security

Your data stays on your device. No account, no ads, no tracking,
no server of ours. The only network calls are the ones you start:
an update check, or an AI provider you linked and consented to.
Your data is encrypted on the device with keys protected by the
operating system's secret store (Android Keystore, Windows DPAPI).
Backups you export are encrypted with your passphrase
(12 to 256 characters, counted in runes after NFC
normalisation when you create one; opening an older backup
also accepts the old UTF-16-unit count, at least 12 units
after NFC, and import tries the raw and decomposed forms,
so an older backup opens whichever form you type, and a
noncharacter in a new passphrase is refused at creation on
both platforms (the Windows warning names it, but the
refusal stands; a legacy backup carrying one still opens);
PBKDF2-HMAC-SHA256, 600,000 iterations,
AES-256-GCM), are at most 64 MiB, and are verified against a
strict schema before import: unknown or missing fields, wrong
types, and out-of-range values are refused, not repaired. A backup never carries a live session, check-in
included: exporting during one, and importing a file that contains
one, are both refused, so close the session first. AI keys are kept
out of exports and logs, and importing unlinks the AI provider:
it clears the AI settings and consent and attempts to delete the
stored AI key, so consent never travels to another device as a
usable approval. If that key file cannot be deleted, the import
says so and the orphaned wrapped key alone does not restore the
link.
Import also zeroes the stronger-lock setting, so a backup never
switches it on by itself (on Windows it stays off unless you
explicitly approve that exact setting during the import), and on
Android a pre-import snapshot of your current encrypted document
is written before anything is replaced. An export waiting to be
written on Android is stored only wrapped by the Keystore key,
and the pending close/decision state is encrypted too; nothing
waiting is stored in plain text. If the Android Keystore key
itself is missing while wrapped data, backup, anchor or AI-key
files remain, the app opens read-only, quarantines and
overwrites nothing, and mints no new key over the evidence:
importing an encrypted backup or an explicit fresh start is the
recovery, and the wrapped files stay unreadable without that
key. Only on that explicit choice are the wrapped files --
data, backup, anchor, AI key, pending state, pre-import snapshot
and pending export -- quarantined untouched first; a new key is
minted only after none remains at its original path, and a file
that cannot be quarantined stops the recovery with the evidence
in place. A permanently invalidated key follows the same path.
A transient Keystore failure is not treated as key loss:
nothing is quarantined or overwritten on that evidence, and
import and fresh start wait until Keystore answers again. A
stranded pending export with no data files beside it and no wrap
key does not block that recovery choice. Before an ordinary
import or fresh start commits, pending-export and pending-state
files are moved aside under `.precommit-` names: a failed move
refuses the commit untouched, a failed commit save moves them
back, and only a successful commit discards the moved-aside
copies. The move-aside is journalled on Android first: a
corrupt or unreadable precommit journal pauses normal use
read-only, the aside files are neither revived nor deleted,
and only your explicit import or fresh-start choice
quarantines journal and asides together. On Windows the
replace-all journal lands before either file moves, and
after a kill between the writes the document actually on
disk decides which device state stands. The load-time temp
sweep does not delete pending-export temp files. Deleting, disabling or editing a schedule rule
cancels its
future sessions as a recorded cancellation
(`session_cancelled`, `reason=rule_changed`), never a silent
deletion; today's due unstarted session is not cancelled --
it detaches from the changed rule and becomes a missed
record in its own time, never cancelled retroactively --
and a cancelled future session's counters, scores,
outcome and emergency flag are zeroed, so it carries no
residue of a run that never happened. Closed sessions detach and
stay closed, while a live session keeps its rule. Integrity-event times are
non-decreasing in sequence order on both platforms. The
record itself has growth ceilings, the same on both platforms
(30,000 sessions, 30,000 exit requests, 100,000 integrity
events): the app warns as you approach them and stops creating
new sessions at the limit rather than locking you out of your own
record; closing a session and reading the record stay available.
Those ceilings are record limits, not a memory promise: a record
near the 71 MiB save ceiling needs several times its size in
device memory while it is opened and checked, and the Android
app does not request a larger heap, so a low-memory device can
fail to open a record that is inside every ceiling. The Android
JSON parser refuses a document past 4,500,000 total values during
the parse, with number-only arrays held compactly. The
bounded-heap regression for a near-ceiling document runs at
256 MiB; that tested bound is not a claim that the full
near-ceiling document fits in 128 MiB, and a composite
shape past the exportable bound carries no promise to open
or export on a small heap. An import that runs out of
memory says so plainly -- free memory and retry; it is not
a passphrase or tampering problem, and your current data is
untouched. On Android
that document is written and read as UTF-8 bytes directly, so
the whole text never stands beside its parsed form, and a
failed save cannot leave a stale size estimate standing. The
integrity reserve holds the last events back for closing,
and the two platforms divide it differently: on Android
ordinary events stop 16 short of the 100,000 ceiling,
essential ones 4 short, closing ones 1 short, and terminal
events may use the final slot; on Windows the limit is per
type, with `emergency_bypass` only below 99,999 so its
`session_broken` pair still fits, a terminal event below
100,000, and an ordinary event below 99,984. The tables are
not the same rule in two spellings. An emergency records
the pair at one end time, import accepts the old
single-event form, and Android export at the ceiling
converts a neutral line in place, keeping its time, when
the flag stands without its event. Import refuses a legacy
event detail however it would convert, while chain
verification accepts the historical spellings; on Windows
`Verify` refuses a loose session id however its hash was
computed. On Android a backup export is built in one byte
array and encrypted in place (AES-GCM as CTR plus GHASH,
self-verified in place), and import decrypts through the
platform `Cipher`. The heap
question is composite: collections near their ceilings together
need the sum of their working memory at once. If the
integrity-chain check finds a broken chain, no encrypted-backup
export and no anchor seal proceeds while that finding stands,
and export repair does not re-chain a broken log into a valid
backup; recovery is importing a valid backup or starting fresh,
by your explicit choice. Where a standing approved exit request
is found for the live session, a reissued code voids the old
code at once and resets that request's recorded attempt count
to zero; the new hash, expiry and zeroed count are saved before
the new code is shown, and a failed save leaves the old code
and its attempt count standing exactly as they were. Attempts
recorded before the reissue stay in the log but no longer
count toward that request, and attempts against the new code
count from zero. Non-secret form drafts are kept across a
screen rebuild and process recreation where the platform
restores form state; passphrases, AI keys and exit codes are
never draft material. On Windows, while a gate stands
(read-only, future-version, suspicious data directory, or a
pending anchor acknowledgement), data migration, hosts changes
and update-ready side effects wait for your explicit decision,
except hosts and toast restore at shutdown, which run gated or
not so neither is left stuck. On Android the pending
close/decision state is a tombstone written and synced before
the exit or decision is announced; on the next load it applies
before anything can revive the session and clears only after a
successful save, a stale or superseded tombstone never reverts
newer work or revives a record from another document, and a
corrupt one is recorded once and quarantined only after that
record is saved. No unknown keys ride that tombstone, and
without a newer event proving it newer, its do-not-disturb
state cannot revert a newer restore decision. Drafts are bounded on Android (at most 64
entries, each text capped at 100,000 characters), so a very
long draft stays whole while the app runs and restoration
after the system kills the process can be partial; cancelling
a form clears its drafts so it does not reappear filled. A
template is judged on its composite total -- every focus
block plus every break and every pause -- at most 10,080 minutes (one week),
so a template inside every single-field range can still be
refused. Android alarms are reconciled as a set: desired
alarms are set from current state, stale and closed-session
alarms are cancelled, a session more than eight days out
carries a boundary wake, and where exact-alarm permission is
absent the alarm falls back to inexact until a later grant
retries exact. Past scheduled sessions never consume the
alarm cap, so stale records cannot starve future reminders.
On Windows a half-finished Roaming-to-Local
migration resumes only where the shape or identical bytes
prove one migration: two complete distinct datasets never
merge, an orphan AI key is never resurrected into Local, and
an orphan app-state alone never resurrects a deleted state
either. The data-directory gate judges access in DACL
order, as Windows itself walks it, so an allow before a
deny really grants. The hosts section carries a per-install token, every byte
outside the section is preserved exactly, and a UTF-16 hosts
file is refused rather than appended to. A hosts path the
registry names but cannot be used refuses hosts work
instead of silently writing the default file, a mapping
outside the section that bypasses the block is reported
beside the landed section, and foreign lines inside the
section refuse exact removal. A marker padded in its UTF-8
byte form is recognised, streaming hosts answers match the
in-memory forms, and a squatted hosts mutex is a bounded
failure, never an unlocked write. App identity is folded:
`Ⓓiscord.exe` is accepted as `discord.exe`, `.hidden.exe`
and `a..b.exe` are real files and accepted, and a fullwidth
or ligature spelling matches its ASCII twin. Site entries
  are strict: one bare canonical domain, stored lowercase,
  with no scheme, path, port or userinfo riding along. On Windows
that folded spelling is not itself canonical and never
travels in a backup as written; on Android the export
writes the folded form but strict import accepts the
fullwidth or ligature process spelling as written, where
Windows refuses it. A name or goal carrying a private-use
or noncharacter character, a tag-plane character, or
U+180B-U+180D or
U+180F is refused, and so is a blocked or allowed target
carrying one; where text is normalised, stripped, cleaned
or trimmed, and in a CSV cell, a private-use or
noncharacter character is a space separator, never glue,
while in exit-code entry it is deleted. Android export
strips one out of a stored app entry and strict import
refuses it written back. A fullwidth site is accepted and
stored
as the ASCII site it spells, `example。com` is stored
`example.com` and a site arriving in a backup is stored
canonical after import, `youtube².com` is refused and
never rewritten, and the site key is idempotent. A site
written with a small ideographic full stop
(`example︒com`) is stored `example.com`, and a site
arriving in an encrypted backup is stored canonical after
import. The emergency event is stamped at the session's
end time -- strict import refuses any other stamp and
export normalises a legacy one, in the pair and the old
single-event form alike -- the Windows emergency flag is
never erased to fit the log, a legacy backwards event log
is clamped and re-chained on the export copy only, a
session id in bare 32-digit form imports and joins its
record, GUID joins and ordering are normalised wherever
ids meet -- a braced or parenthesised GUID, hyphenated
or in the bare 32-digit form, joins its record and
normalises on import and export, and prints in the lowercase
hyphenated form in appended event and detail ids as well; a
malformed brace or parenthesis spelling refuses -- generated
sessions store normalised area and
template ids even from an uppercase reference, and
generation never schedules past the record-timestamp ceiling,
and at the stored-size creation block it skips a candidate
whose mint cost does not fit while still minting a later,
cheaper one. A rescheduled session's goal is cleaned before it is
judged and the move records `session_rescheduled` with the
normalised `from=` id. In a CSV cell every line ending
becomes exactly one CRLF inside the quoted cell, and a CRLF
pair followed by a CR is two line endings and both stand,
quoted, on both platforms; a formula
after a line break is neutralised with an apostrophe at the
formula itself (at the cell start otherwise); leading
padding is scanned past in every spelling, so a no-break
space before a formula starter or before a `;` separator
still earns the apostrophe at the cell start, and multiline
cleaning turns line separators into a space. The too-long
attempt markers form no pattern in either spelling:
`kind=app_too_long` and a bare `app_too_long` are ignored
alike. Patterns cover
the last 30 days inclusive on both platforms, exit
categories group under their canonical names, `example。com`
aggregates with `example.com`, and a fullwidth app spelling
aggregates with its ASCII twin. A name
padded with Unicode spaces is not a stored name, and an
exit code typed in fullwidth, circled or mathematical
spellings is the code it spells, while `ª` and `²` never
fold. On Windows a broad deny zeroes a grant only when it
covers every granted principal, container and object
children are separate ACL surfaces, and higher ancestors are
judged for replacement rights rather than ordinary write access:
the default drive-root ACL's inherit-only Modify grant, Delete
included toward children, does not by itself gate a default
installation, while Delete on an ancestor itself and
child-surface DeleteSubdirectoriesAndFiles, ChangePermissions
and TakeOwnership still judge in full. OWNER RIGHTS is never
write access for others, the moved marker alone never
merges an app-state, the migration-in-progress marker's
hash binds its intended list and all five dataset files
and is read under a cap, an identical copy already landed
completes by renaming its source, an AI key with a `.bak`
beside it migrates with its dataset, and the Windows PDF
shapes
Persian and Urdu joining and reverses presentation forms
and Hebrew into visual order. Text cleaning turns U+2028
and U+2029 into a space, a noncharacter separates, a GUID
repeated in hyphenated and bare form refuses on import,
and truncation is grapheme-safe wherever text is cut to a
cap; trimming removes C1 controls at the edges, a name or
goal carrying a lone surrogate is refused, and cleaned
text replaces one with U+FFFD. Both
platforms carry supplementary Unicode 16 tables
for newer scripts -- letter-or-digit by exact category,
astral digits folded, final sigma kept, and on Android
three-mark canonical composition exact -- with
combining-mark reordering still
following the runtime on both. The Windows PDF shapes
Persian keheh and jeh and preserves ZWNJ and ZWJ through
shaping. Format, site entries and network
transport follow one rule set on both platforms: the same
backup format and export detail, site entries stored and
compared in one lowercase form, and user-started network calls
connecting directly over HTTPS with no system proxy (AI follows
no redirects; an update download follows only manual redirects
that stay on the allowed GitHub hosts, and only 301, 302,
303, 307 and 308 are followed -- every other 3xx refuses
even with a `Location` header). CSV and PDF
exports are not encrypted: they can contain your goals, outcomes,
notes, scores, and attempt names, so treat them as plain documents.

Honest limits, stated plainly:

- If you own the device and hold root or admin rights, you can defeat
  any blocker, including this one. Djn Proctor makes tampering visible
  in the record; it does not pretend to make it impossible.
- Android blocks apps, not websites directly, and notifications from
  blocked apps may still appear in the notification shade. Content
  inside an allowed app is not blocked.
- On Windows, renaming or copying a blocked program gets around the
  block, and subdomains or DNS-over-HTTPS get around the hosts file.
  Windows does not silence system notifications through Focus Assist;
  it only keeps toasts off the lock screen.
- Keystore and DPAPI protect keys from other users of the device, not
  from a program running as you.
- On Windows the program must stay running for reminders, blocking,
  and focus accounting; it is not a background service and does not
  autostart. On Android, reminders can slip with exact-alarm and
  notification permissions, battery management, and OEM behaviour.
- The optional stronger lock differs by platform: on Android it is
  device-admin uninstall protection; on Windows it closes the
  foreground instance of a blocked program and a bounded set of
  its child processes (not every process with that name, and never
  Windows system processes or accessibility tools), which can lose
  unsaved work in them.
- On Android the blocking accessibility service is configured with
  window-content retrieval enabled (`canRetrieveWindowContent`),
  because identifying windows needs it, but the service reads only
  the package name, class name and window type, its on-screen
  bounds, and whether it is focused or active, of each visible
  interactive window, to tell picture-in-picture, split-screen and
  system doors from the foreground app. It does not read screen text,
  content descriptions, or child nodes, uses no gestures, and it
  records and blocks only during live-session states.
  Without it, force-stop, disabling the blocking service,
  uninstalling, or killing the Windows program can bypass blocking;
  some of that is recorded only when detected or on next open.
- It does not record your screen, messages, files, or location — it
  is a tool you choose for yourself, not a way to watch someone else.
- AI and update traffic uses ordinary TLS certificate validation
  with no certificate pinning, by decision: pinning would break
  the app when a provider rotates certificates and would need an
  app update to recover, so the system trust store is the check.
  Provider answers are scrubbed for an echo of your own API key
  (exact, reversed, encoded, fragmented and split forms -- the
  key or a long fragment of it separated character by character
  with spaces or other separators is redacted too, JavaScript
  brace escapes, `chr(...)` lists, double and triple HTML
  entities, every Caesar rotation (shifts 1-25) of the
  base64 forms in both reversed compositions, separated
  character by character or in fullwidth characters,
  three percent/HTML layers composed in any order, the
  reversed percent form, a Caesar rotation of the percent
  form itself, hex byte lists across separators,
  UTF-32 and triple percent-encoding included, and an echo
  split across reason strings, variable padding around
  each cut and a single-character final piece included,
  does not reassemble in the record, and octal byte forms
  separated by a run of at most 32 characters, words and
  `8`/`9` runs included, in ASCII, fullwidth or Arabic
  digits, bracketed byte by byte, are redacted too; a
  longer separator run is outside the closed set), but no
  scrubber can close every possible encoding; that residual is
  stated, not hidden. The scrubber itself is bounded: provider
  text is cut to 16,384 characters before its variant scans, a
  reason list is judged under the same 16,384-character total
  with later items emptied past it, and on Android an expired
  work budget withholds the whole text as `[redacted]` instead
  of showing it half-checked. The decision text must be exactly
  one JSON object with only `decision`, `score` and `reasons`:
  surrounding prose, a code fence, an extra field, a decimal or
  exponent score, more than 10 reasons, or a reason longer than
  300 characters refuses rather than being truncated into
  acceptance. A non-final or filtered provider answer also
  refuses: an incomplete, cancelled, blocked, in-progress or
  failed status, a true truncated, flagged or blocked flag, a
  non-absent error or block-reason value outside the judged
  Gemini prompt-feedback exemption, a present choice or
  candidate index other than integer 0, or a moderation, audio,
  web-search-call or incomplete-details field or part type. An
  Anthropic root `type`, when present, must be `message`. A
  Gemini answer is one candidate only,
  with a final finish reason and text parts only: finish
  reasons are exact per provider, so an empty or
  unspecified Gemini finish refuses and an unspecified
  block reason stands only inside `promptFeedback`; a block
  reason, a blocked, `HIGH` or unspecified safety rating, a
  short or non-string `data`, `signature` or
  `thoughtSignature` anywhere in the response, or a
  function, media, code or video part refuses the whole
  answer and the local decision stands. Provider and
  framing names are judged by one skeleton fold table on
  both platforms -- accents, Greek, Cyrillic, Armenian,
  Cherokee and small-capital look-alikes fold, `0` to `o`
  and `1` to `l`. A grounding, retrieval or error
  field beside valid text, in any spelling, is not a finished
  answer either. Finish and stop fields are judged in
  every structural spelling and every position -- root,
  choice or candidate, and message -- and two forms whose
  final values differ conflict and refuse, so `end_turn`
  beside `stop_sequence` is not one answer. The retrieval,
  grounding, filter and tool-result carriers
  (`retrievalResults`, `groundingResults`,
  `searchGrounding`, `sources`, `contentFilterResults`,
  `promptFilterResults`, `toolResults`, `functionResults`,
  `codeInterpreter`, `fileSearch`, `computerUse`,
  `mcpToolUse`) refuse beside text as fields and as
  `type` values alike, in every spelling; a null or
  empty list counts as absent. A `signature` or `data` field
  in any position in the response, beside text or standing
  alone, must be
  strict base64 in one alphabet only, standard
  or URL-safe, never mixed, with canonical pad bits and
  padding only completing a four-character quantum --
  spurious padding on a whole quantum refuses -- bounded
  at 16,384 characters, one cap for `signature` and `data`
  fields in any position in OpenAI-compatible, Anthropic
  and Gemini responses on Android and on Windows; a homoglyph
  spelling of the signature key is judged
  as the same field. Field names are matched normalised across
  providers, Gemini's snake_case fields are judged as the
  same fields, a `probabilityScore` or `severityScore` of
  0.8 or more refuses in camelCase or snake_case alike,
  `HARASSMENT` is accepted and the image categories are a
  closed list (`IMAGE_HARASSMENT`, `IMAGE_HATE_SPEECH`,
  `IMAGE_SEXUALLY_EXPLICIT`, `IMAGE_DANGEROUS_CONTENT`, with
  or without the `HARM_CATEGORY_` prefix -- never
  `IMAGE_FOO` or `UNSPECIFIED`), an
  empty safety classification refuses, and
  `groundingSupport`, `retrievalMetadata`,
  `webSearchQueries`, `attributions`, a failed `status`, a
  `message_start` type, a refusal or `refusalText` inside a
  reasoning part, `urlContext`, `sourceAttributions`,
  `media_resolution`, `search_entry_point` and a non-empty
  `finishMessage` beside the text refuse.
  Response framing is exact: look-alike framing headers, as
  trailers, trailer declarations and chunk extensions
  alike, a colon-split framing name, a `Content-Range`
  trailer, a signed or parameterised content length, a
  content length past 15 digits, a NUL inside it, empty
  encoding parts, a doubled `identity, identity`, and a
  `gzip` padded with a no-break space all refuse; any
  interim 1xx response on the AI path refuses outright on
  both platforms and the request is never re-sent for a
  following head or on another address, and the
  `Content-Type` is strict: exactly one canonical header,
  `application/json` on the AI path with only an optional
  `charset=utf-8` parameter, a missing, duplicated,
  comma-joined, look-alike-named or different content type,
  or any other parameter, refusing the whole answer on
  every final status, 204, 205 and 304 included; neither
  length nor transfer-encoding refuses except on 204 and
  304, and a content length -- zero included -- or
  transfer-encoding on any 1xx, 204 or 304 refuses, gzip on
  a 204, 205 or 304 refuses, and a valid empty gzip member
  passes on the AI path only. A
  205 carries no chunked body and no nonzero length: a
  bare `Content-Length: 0` is its only framing, and on
  the AI path a gzip body stands only as a valid empty
  gzip member. Update downloads take identity encoding
  only, so any gzip update body refuses, empty or not, on
  both platforms. A
  redirect is judged as written, dot segments and edge
  spaces included, and a fragment or a scheme-like prefix
  without `//` refuses as written. The empty-gzip check is strict
  single-member on both platforms: the raw deflate payload
  is judged exactly, stored-block padding must be zero,
  and garbage after the final deflate block refuses.

## Updates

Update checks ask the official repository,
Ziad-Dev187/djn-proctor, and an equal or older release is refused.
The check connects directly over HTTPS and does not use a system
proxy, so a network that requires one will fail the check; nothing
is downloaded in that case.
A release is refused unless it carries exactly one usable EXE and
exactly one sums asset, named exactly `SHA256SUMS` or
`SHA256SUMS.txt`; both together are refused, a differently
named or differently cased sums file does not count, an absent
`draft` or `prerelease` flag counts as false, and a release
whose present flag is not a boolean, or that is a draft or
prerelease, is refused.
Downloads are checked against that
SHA256SUMS before install is offered and again after approval,
before anything is replaced. SHA256SUMS is not a signature: it
proves the file arrived intact, not who published it, because the
sums travel with the same release. The Windows EXE is not
Authenticode-signed at present, so Windows may warn about an
unknown publisher, and there is no publisher fingerprint to check
it against. No update runs during a live session; on approval the
app closes, replaces its EXE with the verified file and reopens,
and if the replacement cannot complete the verified file stays at
a shown path for manual running. The replacement is journalled
beside the target before the first move, and recovery at the
next start is decided by what the target actually is: a crash
between the replace and the phase write still keeps the
verified new file, a missing target is restored only from a
file whose hash matches the journal, and shape or age alone
never deletes rollback files. A legacy journal with no
old-file fingerprint never restores the unverified old
file; only the hash-verified staged file comes back. The
journal and the old executable are re-verified by hash
immediately before either is deleted, through the same
open handle that deletes it; a parent directory swapped
before that handle opens is the stated residual. An update
URL may
carry a query but no fragment, empty included; dot
segments, a space and `%2e`, `%2f` or `%5c` in the path
refuse; the host canonicalises to lower case, a trailing
dot refuses, and the port is absent or 443. On Android the
install grant binds the exact APK name and the SHA-256
verified before install, with an expiry, and the file is
re-hashed immediately before it is served to the system
installer, so a swapped file or an expired or unbound grant
is refused. The Android APK is signed with the project's own key;
its certificate SHA-256 fingerprint is
`b1b5f1bd6b73fd1d2e5ca878bc77efc251068ba65e4d1a741382626e8a3f6131`.
Check a downloaded APK with `apksigner verify --print-certs` before
installing: a different fingerprint means a different signer,
whatever the file is called. Each release also carries
`sbom.spdx.json`, a list of the shipped components (the app, Core,
the Android app, the shipped NuGet packages -- PDFsharp and the
two Microsoft.Extensions abstractions packages it brings -- the
.NETCore and WindowsDesktop runtime packs and the apphost pack,
which are not lock-file entries, and the BigGustave PNG reader
and sRGB2014.icc colour profile inside PdfSharp.dll; the Android
app bundles no third-party libraries, which the SBOM states
rather than leaving blank). Microsoft.NET.ILLink.Tasks is a
lock-file entry but a build tool: it is not shipped and is not
listed in the SBOM. The third-party notices in
`THIRD-PARTY-NOTICES.txt` are split by package: Part A covers
the .NETCore runtime pack and the apphost pack, Part B the
two Microsoft.Extensions abstractions packages, and Part C
the WindowsDesktop runtime pack (which ships a licence file
and no separate third-party notices file). The SBOM is
unsigned, like SHA256SUMS. The APK is signed with APK Signature Schemes v2
and v3 inside the file; v4 signing is disabled on purpose, so
there is no `.idsig` file and none is needed or shipped.

## Building

The Android app needs Android 8.0 (API 26) or later; the Windows
app needs 64-bit Windows 10 or later. To build you need JDK 17 and
the Android SDK (platform 34, build-tools 34.0.0) plus the R8 jar
for Android, and the .NET 10 SDK for Windows. `global.json` pins
one exact SDK version with `rollForward: disable`: a machine
without that exact SDK does not build at all, rather than quietly
shipping a different runtime patch. CI installs the named
version. Package restore is locked to
nuget.org only (`nuget.config` and the `packages.lock.json`
files), but the lock files pin the NuGet packages, not the runtime
packs: the .NETCore and WindowsDesktop runtime packs and the
apphost pack are not lock-file entries at all. They arrive with
the SDK at the runtime patch `TargetLatestRuntimePatch` selects,
which is why the exact SDK pin matters; the one lock entry that
tracks that patch is Microsoft.NET.ILLink.Tasks (a build tool,
not shipped), whose resolved version the release scripts use to
name the runtime patch and then verify against the finished
EXE's own runtimeconfig and deps.json, so a mismatch fails
instead of shipping. The .nupkg files themselves are bound by
pinned SHA-512 digests in the release scripts. So upgrading the SDK is one
change that must update `global.json`, the App lock file (its
ILLink entry names the runtime patch), `NOTICE` and
`THIRD-PARTY-NOTICES.txt` (via `scripts/update-notices.sh`)
together, and review the exact SDK-to-runtime map in
`scripts/check-versions.sh`; that check fails until they agree,
so changing the SDK alone refuses. The Tests lock file carries
no runtime entry and moves only when its own graph changes. And
the release checks read the runtime patch back out of the finished
EXE. The same check keeps the tree clean: text files are LF only
(the generated `THIRD-PARTY-NOTICES.txt` keeps the CRLF bytes of
the package notices it is built from), internal planning material
is not part of the tree at any depth, and source comments carry
no authorship credit for an AI tool and no unpublished-feature
claims. It also scans the public documents and source for
secret shapes and secret-bearing file names. Its deliberate
limits are stated: naming an AI provider as the feature you
link is allowed, a generated or upcoming session is the
record's own future and is allowed, a public signing
certificate passes while signing material refuses, a UTF-8
byte-order mark does not refuse, and a NUL byte or UTF-16/32
encoding refuses. CI job timeouts are ceilings, not targets; the
release-assembly job carries the longest one (45 minutes)
because it alone builds Windows, then Android, assembles
the release and its SBOM, and mutation-tests the checks last.
That 45 minutes is a ceiling, not a promise of comfortable headroom:
the mutation suite alone takes a large share of it
after both platforms are built and the release is assembled,
so a slower runner can squeeze the rest, and raising the
ceiling is a reviewed change, not a silent drift.

Android (Java, no Gradle). The script signs with the project key in
`~/workspace/djn-proctor-signing` and refuses to invent a new one:
if that key is missing it stops, unless you set
`DJN_ALLOW_GENERATE_KEY=1` for a throwaway build. A throwaway-key
APK is not signed with the project key and cannot update over the
official APK. The script expects `r8-8.5.35.jar` under
`$DJN_ANDROID_TOOLCHAIN` (default `~/workspace/android-toolchain`);
point it at your toolchain with `JAVA_HOME`, `ANDROID_BUILD_TOOLS`,
and `ANDROID_JAR` if the defaults do not fit your machine. Output
is `publish/android/djn-proctor.apk` unless `DJN_OUT_DIR` is set:

```
sh src/android/tests/run.sh
cd src/android && bash build.sh
```

Windows (.NET 10, WPF), a self-contained single file. The build
scripts do a locked-mode restore, clean `publish/windows`, and put
the licence texts beside the EXE:

```
bash src/windows/build.sh    # or src\windows\build.ps1 on Windows
```

Keep `LICENSE`, `NOTICE`, and `THIRD-PARTY-NOTICES.txt` beside the
EXE when you pass it on; the same texts are inside the program under
Settings, and inside the APK under Settings too. In the APK they
are reference copies only: the third-party components they list
are Windows-only and are not in the APK, which bundles no
third-party libraries. To assemble a
release directory (APK, EXE, licence texts, SBOM, SHA256SUMS) from
built artifacts, run `bash scripts/make-release.sh` (no arguments;
unknown arguments are refused). It first checks
version consistency, the contents of both binaries against exact
allowlists (embedded licence texts, embedded versions, package
versions in the EXE's deps.json, the excluded PDFsharp assemblies
absent from both the bundle and deps.json, the APK's entries,
package, and permissions), and every APK signing certificate
against the fingerprint above. The one exception is explicit:
`DJN_SKIP_CERT_CHECK=1` assembles without the certificate check
for machines with no Android toolchain (CI uses it with its
ephemeral key); the script warns loudly, and such an assembly
must not be published as a verified release. Verifying the EXE
needs the restored NuGet cache -- every shipped DLL is compared
with its package, and an absent cache fails rather than checking
zero files. It builds and publishes nothing by itself.

Core tests:

```
dotnet restore src/windows/DjnProctor.Tests --locked-mode
dotnet run --project src/windows/DjnProctor.Tests -c Release --no-restore
```

The behaviour both platforms share is written down in
[docs/SPEC.md](SPEC.md).

## License

Free for personal, educational, and other noncommercial use under the
PolyForm Noncommercial License 1.0.0 with additional terms. Commercial
use or resale needs prior written permission from Ziad Elbadrashini.
See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
