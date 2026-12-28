# Privacy

Djn Proctor stores your data on your device. There is no account, no
server, no advertising, and no analytics.

## What is stored

Your focus areas, schedules, sessions, records, and settings, in an
encrypted document on the device, with a backup copy, a wrapped
integrity anchor, a separately wrapped AI-key file, and platform
runtime state. Waiting state is encrypted too: on Android an
export waiting to be written is stored only wrapped by the
Keystore key in the v2 pending-export format (a legacy plaintext
pending file is invalid, deleted, and never written out), the
pending close/decision state is Keystore-wrapped, and a
pre-import snapshot of the current encrypted document is written
before an import replaces anything; on Windows the runtime state
file is DPAPI-protected. Nothing waiting is stored in plain
text. During a session, detected distraction attempts are
recorded as time and the name of the app or program; visits to
hosts-blocked sites on Windows are not detected or recorded.
Screen content, messages, files, and location are not recorded.
Non-secret form drafts are kept across a screen rebuild and
process recreation where the platform restores form state;
passphrases, AI keys and exit codes are never draft material
and are not put in saved instance state. On Android drafts are
bounded (at most 64 entries, each text capped at 100,000
characters, at most 200,000 draft characters in the
saved-state bundle), stay on the device, and cancelling a form
clears its drafts. The Android pending close/decision
tombstone is Keystore-wrapped like the other waiting state,
applies on the next load, and clears only after a successful
save; a stale tombstone never reverts newer work. If the
Android Keystore key is missing or permanently invalidated,
nothing is quarantined or overwritten until the user explicitly
chooses import or fresh start; then every wrapped file is
quarantined untouched before a new key is minted, and a file
that cannot be quarantined stops recovery. A transient Keystore
failure waits instead. A stranded pending export alone does not
block that recovery choice. Before an ordinary import or fresh
start commits, pending files move aside under `.precommit-`
names and are restored if the commit save fails or discarded
only after it succeeds. That move-aside is journalled on
Android first, and a corrupt or unreadable precommit
journal pauses normal use read-only with the aside files
kept exactly as they are until you explicitly choose
import or fresh start; on Windows the replace-all journal
records old and cleared device state before either file
moves, and the document actually on disk after a kill
decides which state stands. An empty legacy event detail
converts to the type's neutral default and
`pending-decision` to `reason=pending_interrupted` on
export; neither legacy spelling travels in a backup. A
record past the exportable composite bound carries no
promise to open or export on a small heap, and an import
that runs out of memory says so plainly -- free memory and
retry, not a passphrase or tampering problem -- with your
current data untouched. The deep template is stored as
`مذاكرة عميقة` and a recovered missing template as
`قالب محذوف`; braced or parenthesised GUIDs print in lowercase
hyphenated form. Android
alarms are reconciled on the device from current state --
desired alarms set, stale and closed-session alarms
cancelled -- and carry no session content off the device. On
Windows the hosts section carries a per-install token and
only the blocked domains you chose; visits to hosts-blocked
sites are not detected or recorded, as stated above. Format, site entries
and network transport follow one rule set on both platforms:
the same backup format and export detail, site entries stored
and compared in one lowercase form, and user-started network
calls connecting directly over HTTPS with no system proxy (AI
follows no redirects; an update download follows only manual
redirects that stay on the allowed GitHub hosts, and only
301, 302, 303, 307 and 308 are followed -- every other 3xx
refuses even with a `Location` header). A site
arriving in an encrypted backup is stored in canonical
form after import, `www.`, trailing-dot and case
duplicates collapsing to one entry. CSV and PDF exports
are not encrypted and can contain goals,
outcomes, notes, scores, and attempt names.

## What leaves the device

Nothing on its own. What you can start: if you press
"check for updates", the app asks GitHub (the official repository,
Ziad-Dev187/djn-proctor) for the latest release information. No
session data goes with that request, but GitHub sees the connection,
including your IP address, timing, and the app user agent. The
check connects directly and does not use a system proxy, so on a
proxy-only network it simply fails. If a newer release exists, the
app also downloads SHA256SUMS and the APK or EXE to verify the
hash before offering install or run. A release counts only with
exactly one sums asset, named exactly `SHA256SUMS` or
`SHA256SUMS.txt`; both together are refused, a differently named
or differently cased sums file does not count, an absent `draft`
or `prerelease` flag counts as false, and a release whose present
flag is not a boolean, or that is a draft or prerelease, is
refused. Each release also carries an unsigned `sbom.spdx.json`
listing the shipped components -- the app, Core, the Android
app, the shipped NuGet packages (PDFsharp and the two
Microsoft.Extensions abstractions packages it brings), the
.NETCore and WindowsDesktop runtime packs and the apphost pack,
which are not lock-file entries, and the BigGustave PNG reader
and sRGB2014.icc profile inside PdfSharp.
Microsoft.NET.ILLink.Tasks is a lock-file build tool, not
shipped and not listed, and the third-party notices in
`THIRD-PARTY-NOTICES.txt` are split by package: Part A covers
the .NETCore runtime pack and the apphost pack, Part B the
two Microsoft.Extensions abstractions packages, and Part C
the WindowsDesktop runtime pack (which ships a licence file
and no separate third-party notices file); the SBOM is not a
signature, like SHA256SUMS.

- If you export a backup, it is encrypted with your passphrase
  (12 to 256 characters, counted in runes after NFC
  normalisation when created; opening a legacy backup also
  accepts at least 12 UTF-16 units after NFC)
  before it is written, and a backup file
  larger than 64 MiB is refused on import. It never contains a live session, check-in
  included: exporting during one is refused, and so is importing a
  file that contains one. Your AI key is kept out of it.
  Importing a backup unlinks the AI provider: it clears AI
  settings and consent, attempts to delete the stored AI key,
  and invalidates any outstanding exit codes, so your AI consent
  does not travel to another device as a usable approval. A key
  file that cannot be deleted is reported, and the orphaned
  wrapped key alone does not restore the link. Backups also carry the stronger-lock and do-not-disturb
  settings, which mean different things on Android and Windows,
  but import zeroes the stronger-lock setting: it never arrives
  switched on by itself, and on Windows it stays off unless you
  explicitly approve that exact setting during the import.
- If you link an AI provider with your own key and consent, the app
  sends that provider only what the consent screen lists: your exit
  answers and session numbers for exit evaluation, or aggregates for
  pattern advice with the periods named separately: calendar-week
  (Monday to Sunday) planned, completed, broken and missed counts,
  focus minutes, distraction attempts, and average focus and
  integrity scores, plus patterns over the last 30 days. On
  Android the 30-day pattern part also carries the
  most-attempted-app count (never its name), the worst failure
  hour and its count, the top exit category and its count, and
  break-late averages for the two halves of that period; on
  Windows it carries a pattern code and count for each pattern,
  never the app or site behind it. The consent
  screen names the full address the data goes to. A custom address
  applies only to the OpenAI-compatible provider and must be a
  public HTTPS address; every resolved address is checked before
  connecting, the connection is opened to an address that passed
  that check, and the name is not resolved again when connecting,
  so a DNS answer that changes after the check cannot redirect it
  to an address that was never checked. Certificate validation
  uses the system trust store with no pinning, so a certificate
  authority an administrator installed on the device can intercept
  the traffic. The connection is direct and
  does not use a system proxy. Your consent is bound to the exact
  provider and model you approved, to the full final destination
  URL the request is posted to, and to the payload version of
  what is sent; changing any of them stops sending until you
  consent again. A payload shape or period-wording change counts
  as a payload change, so earlier consent does not carry over.
  A consent recorded under the legacy spelling of
  the same destination -- host in any letter case, with
  or without the explicit default `:443` port -- matches
  the canonical destination it names. Provider answers are scrubbed for an echo of
  your key before they are stored or shown -- reversed
  Caesar, three percent/HTML layers composed in any
  order, the reversed percent form, a Caesar rotation of
  the percent form, and an echo split across reason
  strings with variable padding included. The scrubber cuts
  provider text to 16,384 characters before its variant scans and
  judges a reason list under the same total; on Android an
  expired work budget withholds the whole text as `[redacted]`.
  The decision must be exactly one JSON object with only
  `decision`, `score` and `reasons`, an integer score, at most
  10 reasons and each reason at most 300 characters; anything
  past those caps refuses rather than being truncated. A
  non-final or filtered answer -- an incomplete, cancelled,
  blocked, in-progress or failed status, a true truncated,
  flagged or blocked flag, a non-absent error or block-reason
  value outside the judged Gemini prompt-feedback exemption, a
  present index other than integer 0, or a moderation, audio,
  web-search-call or incomplete-details field or part type --
  refuses whole, as does an Anthropic root `type` other than
  `message` when present. `signature` and `data` fields in
  any position in OpenAI-compatible, Anthropic and Gemini
  responses share one 16,384-character cap on both
  platforms; a Gemini answer
  that is not one candidate with a final finish reason and
  text parts only -- an empty or unspecified finish, a
  block reason, a blocked, `HIGH` or unspecified safety
  rating, a short or non-string `signature` or `data` field
  in any position in the response, or a
  function, media, code or video part -- is refused whole
  and the local decision stands. Field names are
  matched normalised across providers and Gemini's
  snake_case fields are judged as the same fields; a
  `probabilityScore` or `severityScore` of 0.8 or more in
  either spelling, an empty safety
  classification, and grounding, retrieval, attribution,
  failed-status, `message_start`, reasoning-refusal,
  `urlContext`, `sourceAttributions`, `media_resolution`,
  `search_entry_point` or
  `finishMessage` fields beside the text refuse too, while
  `HARASSMENT` and the closed enumerated `IMAGE_*`
  categories are accepted. Finish and stop fields are
  judged in every spelling and position, and two forms
  whose final values differ refuse; the retrieval,
  grounding, filter and tool-result carriers refuse
  beside text as fields and as `type` values alike. An
  octal echo of the key separated by a run of at most 32
  characters, words included, in ASCII, fullwidth or Arabic
  digits, bracketed byte by byte, is scrubbed like the
  other forms; a longer separator run is outside the
  closed set. Android asks before each exit
  request is sent; on Windows, while AI is linked with consent
  bound, every exit request is sent. Unlinking clears the settings
  and attempts to delete the key; if file deletion fails, an
  orphaned wrapped key file may remain until removed.

## Permissions

Each sensitive permission is explained in the app before it is
requested, with what happens if you refuse. Blocking needs to know
which app or program is in front. While the Android accessibility
service is enabled it receives foreground-package and window-state
events; it records and blocks only during live-session states.
Its configuration enables window-content retrieval
(`canRetrieveWindowContent="true"`), because identifying windows
needs it, but the service reads only the package name, class name and window type, its on-screen bounds, and whether it is focused or active, of each visible interactive window. It does not
read screen text, content descriptions, or child nodes, and uses
no gestures.
