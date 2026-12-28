# Security

## Design

- Data at rest: AES-256-GCM, key wrapped by Android Keystore or
  Windows DPAPI (CurrentUser). Atomic writes with one backup copy.
- Exported backups: passphrase (12–256 characters) key via
  PBKDF2-HMAC-SHA256 (600,000 iterations on export, a fresh
  16-byte salt and 12-byte nonce per file; import accepts
  100,000–2,000,000 iterations and a 16–64 byte salt, and refuses
  anything outside that), AES-256-GCM with the JSON header
  (format, version, KDF name, iterations, salt, nonce)
  authenticated as AAD, file at most 64 MiB. The passphrase is
  normalised to NFC at export, and creating a backup counts
  its length in runes on the NFC form alone; opening one
  also accepts a legacy passphrase that met the old count,
  at least 12 UTF-16 units after NFC inside the same 12-256
  bound, even when it is short in runes. At import the NFC
  form is tried first, then the raw form, then the
  decomposed form, so older backups still open whichever
  form is typed. On Android the export is built in one byte
  array and encrypted in place: AES-GCM done as CTR plus
  GHASH over the single buffer, self-verified by decrypting
  in place, checking the plaintext hash and re-encrypting in
  place, so no second near-cap copy stands beside it.
  Import decrypts through the platform `Cipher`, which is
  the check on that in-place path; the construction is the
  standard AES-256-GCM format either way, and a backup
  written on Android opens on Windows and the reverse. A
  passphrase with a lone surrogate is refused. Creating a
  backup with a noncharacter in the passphrase is refused
  on both platforms; the Windows warning names it, but the
  refusal stands, and import still opens a legacy backup
  carrying one. Record timestamps
  are bounded to at most 2100-01-01 UTC.
  One strict backup schema on both platforms. Import verifies
  before touching current data and rejects a broken integrity
  chain, unknown or missing fields, wrong types, and
  out-of-range values. The deep template's canonical name is
  `مذاكرة عميقة` (`Deep study` imports as an alias and is written
  back canonically), and a recovered missing template is
  `قالب محذوف` (`Recovered template` is an import alias only).
  A braced or parenthesised GUID, hyphenated or bare, prints in
  the lowercase hyphenated form in appended event and detail ids,
  import, joins and export; a malformed brace spelling refuses.
  Deduction codes are one set on both platforms: `late_start`,
  `distraction_attempt`, `pause_overrun`, `break_return_late`,
  `not_completed_cap`, `permission_lost`, `clock_changed`,
  `tracking_gap`, `device_restarted`, `manual_edit` and
  `cooldown_retry`. A backup never carries a live
  session, check-in included: export during one and import of a
  file containing one are both refused. Importing invalidates
  outstanding exit codes, unlinks the AI provider (settings and
  consent cleared) and attempts to delete the AI key, so consent
  never arrives on another device as a usable approval; a key
  file that cannot be deleted is reported, and the orphaned
  wrapped key alone does not restore the link. The record has the same growth ceilings on
  both platforms (30,000 sessions, 30,000 exit requests, 100,000
  integrity events) with a warning before them; at the limit new
  sessions stop being created rather than the owner being locked
  out of the record. The Android JSON parser refuses a document
  past 4,500,000 total values during the parse, with number-only
  arrays held compactly; the bounded-heap regression for a
  near-ceiling document runs at 256 MiB, and that tested bound is
  not a claim that the full near-ceiling document fits in
  128 MiB. The last events are held in reserve, and
  the two platforms divide that reserve differently: on
  Android ordinary events stop 16 short of the ceiling,
  essential ones 4 short, closing ones 1 short, and terminal
  events, `emergency_bypass` included, may use the final
  slot (16/4/1/0); on Windows the limit is per type --
  `emergency_bypass` appends only below 99,999 so its
  `session_broken` pair still fits, a terminal event below
  100,000, the anchor acknowledgement below 99,996 with a
  live session and below 100,000 without one,
  `break_started` below 99,996, `pause_started`,
  `break_ended` and code markers below 99,997,
  `pause_ended`, `break_return_late` and exit decisions
  below 99,998, and an ordinary event below 99,984. The
  tables are not the same rule in two spellings. An
  emergency writes the pair `emergency_bypass` then
  `session_broken` at one end time; import accepts the old
  single-event form, and Android export at the ceiling
  converts a neutral line in place, keeping its time, when
  the flag stands without its event. Import refuses a
  legacy event detail however it would convert -- only the
  canonical form travels; an empty, whitespace-only or
  format-only legacy detail converts on export and append
  to the type's neutral default, and `pending-decision` /
  `pending_decision` convert to `reason=pending_interrupted`
  -- while chain verification
  accepts the historical spellings the export repair
  converts; on Windows `Verify` also refuses a loose
  session id however its hash was computed. Before an import replaces anything on
  Android, a pre-import snapshot of the current encrypted
  document is written first (`pre-import.bin`); if writing it
  fails while meaningful current data exists, the import aborts
  untouched. Import zeroes `strongerLock`: a backup never
  switches the stronger lock on by itself -- on Android it
  always arrives off, on Windows it stays off unless the user
  explicitly approves that exact setting in a separate import
  confirmation.
- Waiting state is encrypted, never plain text: on Android an
  export waiting to be written is stored only wrapped by the
  Keystore key in the v2 pending-export format, a legacy
  plaintext pending file is invalid, deleted, and never written
  out, and the pending close/decision state is Keystore-wrapped.
  On Android
  that state is a tombstone written and synced before the exit
  or decision is announced, naming the event count and hash it
  was written against; it applies on the next load before
  anything can revive the session and clears only after a
  successful save. The tail is verified before it applies:
  a tail that would revive a completed session to active
  refuses whole through the corrupt path, never a partial
  apply. No unknown keys ride a tombstone, and
  without a new tail event proving it newer, its
  do-not-disturb state may not revert a newer restore
  decision. A stale or superseded tombstone is purged
  quietly and never reverts newer work or revives a record
  from another document; a corrupt or unreadable one is
  recorded once (`live_attempt=tombstone_write_failed`) and
  quarantined only after that record is saved, a transient
  Keystore failure keeps it for a later load, and a write
  failure never blocks leaving -- the failure is recorded on
  the next successful save; on Windows the runtime state file
  is DPAPI-protected. If the
  Android Keystore key is missing while wrapped data, backup,
  anchor or AI-key files remain, the app opens read-only,
  quarantines and overwrites nothing, and mints no new key over
  the evidence; importing an encrypted backup or an explicit
  fresh start is the recovery, and the wrapped files stay
  unreadable without that key. Only on that explicit choice are
  every wrapped file -- data, backup, anchor, AI key, pending
  state, pre-import snapshot and pending export -- quarantined
  untouched first; a new key is minted only after none remains at
  its original path, and a file that cannot be quarantined stops
  recovery with the evidence in place. A permanently invalidated
  key follows the same path. A transient Keystore failure is not
  key loss: nothing is quarantined or overwritten on that
  evidence, and import and fresh start wait until Keystore
  answers again. A stranded pending export with no data files
  beside it and no wrap key does not block that recovery choice.
  Before an ordinary import or fresh start commits,
  pending-export and pending-state files move aside under
  `.precommit-` names: a failed move refuses the commit
  untouched, a failed commit save moves them back, and only a
  successful commit discards the moved-aside copies. The
  move-aside is journalled first: a corrupt or unreadable
  precommit journal is a hard gate, normal use pauses
  read-only, and the aside files are neither revived nor
  deleted until the user's explicit import or fresh-start
  choice quarantines journal and asides together. On
  Windows the replace-all journal records old and cleared
  device state with both document fingerprints before
  either file moves, and the document actually on disk
  after a kill decides which state stands. Same-second
  quarantine copies order by numeric suffix, never
  lexicographically. The load-time temp sweep excludes
  pending-export temp files.
- Integrity log: SHA-256 hash chain over every recorded event,
  verified on open, with the last hash and event count kept in a
  separate anchor file wrapped by the OS secret store. Truncating
  the tail or rolling the data file back is detected unless the
  anchor is rolled back with it; deleting all local data and the
  anchor looks like a fresh start. A broken chain is reported, not
  silently fixed: if the integrity-chain check finds a broken
  chain, no encrypted-backup export and no anchor seal proceeds
  while that finding stands, and export repair does not re-chain
  a broken log into a valid backup. On Windows, while a gate
  stands, data migration, hosts changes and update-ready side
  effects wait for the user's explicit decision, except hosts
  and toast restore at shutdown, which run gated or not so
  neither is left stuck. The gate is probed before any side
  effect, and a reparse point or write-class grant to others
  on the data directory is a gate never read through; a
  half-finished Roaming-to-Local migration resumes before
  that probe only where the shape or identical bytes prove
  one migration -- two complete distinct datasets never
  merge on shape or marker alone, an orphan AI key is never
  resurrected into Local, an orphan app-state alone never
  resurrects a deleted state, copies are capped per file
  and land through a migrating name, and migration
  decisions use the snapshot taken before any file moves.
  Access is judged in DACL order, exactly as the Windows
  access check walks it: an allow before a deny really
  grants, Creator Group is a foreign principal, and a deny
  for a principal absent from an interactive token never
  nets a real grant into a false-safe verdict. A broad deny
  zeroes a grant only when it covers every principal the
  allow grants -- coverage is exact: an Everyone deny does
  not cover Anonymous or NETWORK, and an Authenticated
  Users deny does not cover INTERACTIVE, LOCAL, Console or
  NETWORK -- an inherit-only entry is judged on the surface
  it reaches, the directory itself and its children
  separately, container and object children as two
  surfaces of their own, SID comparison is
  case-insensitive,
  MAXIMUM_ALLOWED counts as the full danger it can grant,
  and OWNER RIGHTS is the owner alone, never
  write access for others. Higher ancestors are judged for
  replacement rights, not ordinary write access: Delete arriving
  only through the inherit-only child surface is not merged into
  an ancestor's own rights, so the default drive-root ACL's
  inherit-only Modify grant to Authenticated Users, Delete
  included toward children, does not by itself gate a default
  installation. Delete on the ancestor itself still judges in
  full, as do child-surface DeleteSubdirectoriesAndFiles,
  ChangePermissions and TakeOwnership. The moved marker alone
  never
  merges an app-state across datasets or resurrects an
  orphan one; the migration-in-progress marker is bound to
  a hash of its intended list and all five dataset files
  and is read under a 4 KiB cap, an identical copy already
  landed completes by renaming its source, a foreign
  app-state never merges, and old leftovers stuck without a
  marker stay unmerged by decision, left for manual review;
  an AI key with a `.bak` beside it migrates
  with its dataset; and a crash after main and anchor were
  copied resumes only where both copies are byte-identical
  to their sources. The hosts section markers carry a per-install token
  of strict shape, every byte outside the section is preserved
  exactly, a UTF-16 hosts file is refused, an orphan section
  from another install is swept only when its content is
  exactly the block shape, and transforms run under one
  machine-wide lock and verify after writing. A registry
  hosts path that cannot be read or is present but unusable
  refuses every hosts operation instead of substituting the
  default file; a mapping outside the section that bypasses
  the block is reported beside the landed section; foreign
  lines inside the section extent, unterminated included,
  refuse exact removal; padded markers are still recognised;
  and the lock is opened with wait access only. A marker
  padded in its UTF-8 byte form, zero-width space included,
  is recognised in the byte and streaming forms -- hosts
  is a Windows-only path, so that byte treatment has no
  Android twin -- one whitespace definition judges
  padding, blank and comment lines in every form, a marker
  line with a giant tail is judged the same streaming and
  in memory, streaming answers match the in-memory
  forms, and the `Inspect` outside-mapping verdict is the
  `HasOutsideMapping` verdict. Both Windows mutexes are
  created with one SDDL string carrying owner, group, DACL
  and integrity label together, a squatted or over-held hosts mutex is a bounded
  `IoFailure` and never an unlocked write, a failed DACL on
  a newly created hosts file is `IoFailure`, and the large
  transform's temp spool is share-restricted with its ACL
  tightened before content is written. An update-ready proof is written only
  in the exact ready-file shape beside the executable, and
  rollback files are deleted only after that proof. An anchor mismatch stays pending until the
  user acknowledges it on record; it is not sealed over
  silently, acknowledgement never seals a broken chain, and a
  pending close/decision state is applied on open without
  sealing the anchor over a mismatch. Event times are non-decreasing in seq order
  on both platforms: appending clamps a wall clock turned back
  to the last event's time, and strict import refuses a log
  whose event times run backwards. Deleting, disabling or
  editing a schedule rule cancels its future sessions as a
  recorded cancellation (`session_cancelled` with
  `reason=rule_changed`), never a silent deletion; today's
  due unstarted session detaches and becomes a missed
  record instead of being cancelled, closed sessions
  detach and stay closed, and a live session keeps its
  rule.
- Exit codes are 8 ASCII characters from the alphabet
  `ABCDEFGHJKMNPQRSTUVWXYZ23456789` (no `0`, `O`, `1`, `I` or
  `L`), stored as hashes only, and expire in minutes. Where a
  standing approved exit request is found for the live session,
  a reissued code voids the old code at once and resets that
  request's recorded attempt count to zero; the new hash,
  expiry and zeroed count are saved before the new code is
  shown, and a failed save leaves the old code and its attempt
  count standing exactly as they were. Attempts recorded
  before the reissue stay in the log but no longer count
  toward that request, and attempts against the new code
  count from zero, so one issued code carries at most 5
  recorded attempts. The
  remaining rejection cooldown is max(wall, mono), capped at
  20 minutes (1,200,000 ms), so moving the wall clock alone
  neither shortens it below the monotonic remainder nor
  extends it past that cap.
  On Android the phone always passes -- the dialer is never
  blocked, whatever the lists say -- while system doors
  (Settings, installers, permission controllers and the other
  default-blocked packages) override the allowed list, and
  an allowed SystemUI, OEM or resolver window never opens
  a door and never early-passes a blocked foreground app.
- AI provider traffic is HTTPS only with strict certificate
  validation, no redirects followed, and no system proxy: it
  connects directly, so a proxy-only network fails the AI check
  and the local decision stands. Consent is bound on both
  platforms to the exact provider and model approved, to the
  full final destination URL the request is posted to (the
  complete endpoint, not only the base URL), and to the payload
  version of what is sent; changing any of them stops sending
  until the user consents again. A payload shape or period-wording
  change is a payload-version change, so earlier consent does not
  carry over. Pattern advice names its periods separately:
  calendar-week (Monday to Sunday) aggregates and patterns over
  the last 30 days. A stored consent that does not name that
  destination and payload version does not authorise sending. A consent recorded under the legacy
  spelling of the same destination -- host in any letter
  case, with or without the explicit default `:443` port
  -- matches the canonical destination it names. A custom endpoint applies
  only to the OpenAI-compatible provider and must be a public HTTPS
  address; loopback and private-network addresses are refused at
  check time, and the consent screen names the full address. The
  connection is opened to an address that passed that check and
  the name is not resolved again when connecting, so a DNS answer
  that changes after the check cannot send the key to an address
  that was never checked. TLS hostname verification still
  applies, against the system trust store: with no certificate
  pinning, a certificate authority an administrator installed on
  the device can intercept this traffic. Responses are
  size-limited, and the decision text must be exactly one JSON
  object with only `decision`, `score` and `reasons`: surrounding
  prose, a code fence, an extra field, a decimal, exponent,
  signed or `-0` score, more than 10 reasons, or a reason longer
  than 300 characters refuses rather than being truncated into
  acceptance. A non-final or filtered answer refuses too: an
  `incomplete`, `cancelled`, `canceled`, `blocked`,
  `in_progress`, `failed`, `error`, `refused` or
  `requires_action` status, a true `truncated`, `flagged`,
  `blocked` or `jailbreak` flag, a non-absent `error`, `errors`
  or `blockReason` outside the judged Gemini prompt-feedback
  exemption, a present choice or candidate index other than
  integer 0, or a `moderation`, `audio`, `web_search_call` or
  `incomplete_details` field or part type. An Anthropic root
  `type`, when present, must be `message`. The key scrubber is
  bounded inside itself: provider text is cut to 16,384
  characters before variant scans, a reason list is judged under
  the same 16,384-character total with later items emptied past
  it, and on Android an expired work budget withholds the whole
  text as `[redacted]`. A Gemini answer is one candidate only,
  at index 0 when an
  index is present, with role `model` when present and a final
  finish reason; a block reason, a blocked or `HIGH` safety
  rating, a wrong-typed or unknown safety field, or a
  function, media, code or video part refuses the whole
  answer, and an empty or `thought:false` part with no text
  refuses too. A grounding, retrieval or error field beside
  valid text, in snake_case, camelCase or kebab-case
  spelling alike, an unknown field on a text part, a safety
  category duplicated under plain and prefixed spellings,
  and a finish or block message beside the text each refuse
  the whole answer. Field names are matched normalised
  across providers, Gemini's snake_case fields are judged
  as the same fields, a `probabilityScore` or
  `severityScore` of 0.8 or more
  refuses in either spelling, the plain `HARASSMENT`
  category and the closed enumerated `IMAGE_*` categories
  are accepted (never `IMAGE_FOO`, `UNSPECIFIED`, `HARM`
  alone or `HARM_CATEGORY_UNSPECIFIED`), prefixed
  probability and severity levels are accepted and `HIGH`
  refuses in either spelling, an empty safety
  classification refuses, safety and prompt-feedback shapes
  are strict at the root and nested alike while a sound
  `prompt_feedback` is accepted, a thought signature, an
  Anthropic thinking `signature` or `data` field, and a
  `signature` or `data` field in any other position in the
  response must be strict opaque base64 in one alphabet only,
  standard or URL-safe, never mixed, with canonical pad bits
  and padding only completing a four-character quantum,
  bounded at 16,384 characters under one cap for `signature`
  and `data` fields in any position in OpenAI-compatible,
  Anthropic and Gemini responses on Android and on Windows,
  a homoglyph spelling of the signature
  key judged as the same field, an unknown or null part refuses,
  and
  `groundingSupport`, `retrievalMetadata`,
  `webSearchQueries`, `attributions`, a failed `status`, a
  `message_start` type, a refusal or `refusalText` inside a
  reasoning part, `urlContext`, `sourceAttributions`,
  `media_resolution`, `search_entry_point` and a non-empty
  `finishMessage` beside the text each
  refuse; `finishReason` and `stopReason` are judged as
  their snake_case forms, in every structural spelling
  and every position -- root, choice or candidate, and
  message -- and two forms whose final values differ
  conflict and refuse. The retrieval, grounding, filter
  and tool-result carriers (`retrievalResults`,
  `groundingResults`, `searchGrounding`, `sources`,
  `contentFilterResults`, `promptFilterResults`,
  `toolResults`, `functionResults`, `codeInterpreter`,
  `fileSearch`, `computerUse`, `mcpToolUse`) refuse
  beside text as fields and as `type` values alike; a
  null or empty list counts as absent. Provider and framing names are
  judged by alphanumeric skeleton, one fold table on both
  platforms -- accents strip to base letters, fullwidth
  and Greek, Cyrillic, Armenian, Cherokee and
  small-capital homoglyph spellings fold, every separator
  is deleted, a colon-split name included, and `0` folds
  to `o` and `1` to `l` on both. Finish reasons are exact
  per provider: an empty or `FINISH_REASON_UNSPECIFIED`
  Gemini finish refuses, a `BLOCK_REASON_UNSPECIFIED`
  stands only inside `promptFeedback`, an unspecified
  safety level refuses, and a `data`, `signature` or
  `thoughtSignature` that is null, non-string or shorter
  than 8 characters refuses anywhere in a provider
  response.
  Response framing is exact: look-alike
  framing headers refuse, as trailers, trailer
  declarations and chunk extensions alike, a colon-split
  framing name and a `Content-Range` trailer included, a
  duplicate across response and content headers is still
  a duplicate, a `Content-Length` past 15 digits or with a
  NUL inside it refuses, an empty encoding part is
  malformed, a doubled `identity, identity` and a `gzip`
  padded with a no-break space refuse, a response with
  neither length nor transfer-encoding refuses except on
  204 and 304, a `Content-Length` -- zero included -- or
  `Transfer-Encoding` on any 1xx, 204 or 304 refuses, any
  interim 1xx response on the AI path refuses outright on
  both platforms and the request is never re-sent for a
  following head or on another address, the `Content-Type`
  is strict -- exactly one canonical header,
  `application/json` with only an optional
  `charset=utf-8` parameter, so a missing, duplicated,
  comma-joined, look-alike-named or unexpected content
  type, or any other parameter, refuses on every final
  status, 204, 205 and 304 included -- gzip on a 204, 205
  or 304 refuses, and a valid empty gzip member passes on
  the AI path only.
  A 205 carries no chunked body and no nonzero length,
  and on the AI path a gzip body stands only as a valid
  empty gzip member. Update downloads take identity
  encoding only, so any gzip update body refuses, empty or
  not, on both platforms.
  The empty-gzip check is strict single-member on both
  platforms: header, raw deflate payload under a strict
  DEFLATE validator, CRC and size are judged exactly,
  stored-block padding must be zero, the Windows
  validator caps the payload at 10,000 blocks, Android
  decodes by hand where its inflater would accept what
  the rule refuses, and any trailing byte or garbage
  after the final deflate block refuses. Keys
  are kept out of logs and exports.
- Updates come only from the official repository
  (Ziad-Dev187/djn-proctor); an equal or older release is refused.
  The check connects directly over HTTPS without a system proxy,
  so a proxy-only network fails the check and downloads nothing.
  A release is refused unless it carries exactly one usable EXE
  and exactly one sums asset, named exactly `SHA256SUMS` or
  `SHA256SUMS.txt`; both together are refused, a differently
  named or differently cased sums file does not count, an absent
  `draft` or `prerelease` flag counts as false, and a release
  whose present flag is not a boolean, or that is a draft or
  prerelease, is refused. Downloads are checked against
  that SHA256SUMS before install is offered and again after
  approval, before anything is replaced. That check proves the
  file arrived intact; it does not authenticate the publisher,
  because the sums are published in the same place as the files.
  SHA256SUMS is not a signature. The Windows EXE is not
  Authenticode-signed at present, so Windows cannot authenticate
  it either and may warn about an unknown publisher; there is no
  publisher fingerprint to check, so treat an EXE from anywhere
  but the official repository as untrusted. No update runs during
  a live session. The Windows replacement is journalled beside the
  target before the first move, and recovery at the next start
  is decided by what the target actually is, whichever phase
  the journal reached: a missing target is restored only from
  a staged or old file whose hash matches the journal, a
  journal that does not parse strictly is no journal and
  authorises nothing, and shape or age alone never deletes
  rollback files. A legacy journal carrying no old-file
  fingerprint never restores the unverified old file; a
  missing target restores only the hash-verified staged
  file. The journal and the old executable are re-verified
  by hash immediately before either is deleted: each is
  opened by handle, verified through that handle and
  deleted through the same handle, never by a path checked
  earlier; a parent directory swapped before the handle is
  opened is the stated residual outside that proof. A
  reserved device name as target or asset -- `COM¹` to
  `COM³`, `LPT¹` to `LPT³`, `CONIN$`, `CONOUT$`, extension
  or not -- refuses. An update
  URL may carry a query but no fragment, empty included;
  an uppercase scheme canonicalises, only 301, 302, 303,
  307 and 308 redirects are followed (every other 3xx
  refuses even with a `Location` header), a redirect is
  judged in its written form -- a fragment or a scheme-like
  prefix without `//` refuses as written -- and a query-only redirect (`?x=1`)
  keeps the file it came from;
  dot segments, a space and `%2e`, `%2f` or `%5c` in the
  path refuse; the host canonicalises to lower case, a
  trailing dot refuses, and the port is absent or 443. On
  Android the install grant binds the exact APK name and
  the SHA-256 verified before install, with an expiry, and
  the file is re-hashed immediately before it is served to
  the system installer, so a swapped file or an expired or
  unbound grant is refused; an in-place write after that
  open remains conditional on local write access to app
  storage. The Android APK is signed with the project's own key,
  certificate SHA-256 fingerprint
  `b1b5f1bd6b73fd1d2e5ca878bc77efc251068ba65e4d1a741382626e8a3f6131`.
  `scripts/make-release.sh` refuses to assemble a release whose
  APK signing certificates (every signer, not just the first)
  differ, or whose binaries break the exact content allowlists,
  embed stale licence texts, declare wrong package versions in
  deps.json, or contain the excluded PDFsharp assemblies in the
  bundle or in deps.json -- with one explicit exception:
  `DJN_SKIP_CERT_CHECK=1` skips the certificate check for
  machines with no Android toolchain (CI's ephemeral-key
  assembly check uses it), warns loudly, and its output must not
  be published as a verified release. APK Signature Scheme v4
  is disabled in the Android build, so no `.idsig` file is
  produced, shipped, or needed; a stray one beside the APK makes
  make-release.sh refuse. There is no TLS certificate pinning
  for AI or update traffic, by decision: pinning would break on
  provider certificate rotation and need an app update to
  recover, so ordinary system trust-store validation is the
  check. Each release carries an unsigned
  `sbom.spdx.json` listing the shipped components -- the app,
  Core, the Android app, the shipped NuGet packages (PDFsharp
  and the two Microsoft.Extensions abstractions packages it
  brings), the .NETCore and WindowsDesktop runtime packs and
  the apphost pack, which are not lock-file entries, and the
  BigGustave PNG reader and sRGB2014.icc profile inside
  PdfSharp -- derived from the shipped EXE's deps.json and the
  lock file. Microsoft.NET.ILLink.Tasks is a lock-file build
  tool, not shipped and not listed; the third-party notices
  in `THIRD-PARTY-NOTICES.txt` are split by package: Part A
  covers the .NETCore runtime pack and the apphost pack,
  Part B the two Microsoft.Extensions abstractions packages,
  and Part C the WindowsDesktop runtime pack (which ships a
  licence file and no separate third-party notices file).
  Neither the SBOM nor SHA256SUMS
  is a signature. Text files in the tree are LF only, apart
  from the generated `THIRD-PARTY-NOTICES.txt` with its CRLF
  package-notice bytes; internal planning material is not part
  of the tree at any depth, and source comments carry no
  authorship credit for an AI tool and no unpublished-feature
  claims. The same check scans public documents and source
  for secret shapes and secret-bearing file names, with
  stated deliberate limits: naming an AI provider as the
  feature is allowed, a generated or upcoming session is
  allowed, a public signing certificate passes while
  signing material refuses, a UTF-8 byte-order mark does
  not refuse, and a NUL byte or UTF-16/32 encoding
  refuses. `scripts/check-versions.sh` refuses a tree that
  breaks any of that, and CI job timeouts are ceilings, not
  targets, with the release-assembly job the longest at
  45 minutes because it builds Windows, then Android,
  assembles the release and its SBOM, and mutation-tests
  the checks last. That 45 minutes is a ceiling, not a
  promise of comfortable headroom: the mutation suite
  alone takes a large share of it after both platforms
  are built and the release is assembled, so a slower
  runner can squeeze the rest, and raising the ceiling
  is a reviewed change, not a silent drift.

## Signing key custody

The Android release keystore and its `signing.env` live outside the
repository and are never committed. Access is owner-only: the
build chmods the directory to 700 and both files to 600 on
every build. A setgid bit inherited from a parent directory
may remain on the directory (showing as 2700), but it grants
the group no access: the group and other permission bits stay
empty. Back both files
up together, offline and encrypted: losing either one means future
APKs cannot update over the installed app, because Android trusts
the signing certificate, not the package name. The build refuses
half-present signing material rather than generating the missing
half and silently changing identity. There is no key rotation in
use; rotating would be a deliberate, announced identity change,
not a routine operation, and a leaked key cannot be un-leaked —
the fingerprint above is how users tell the real signer from a
re-signed copy.

## Honest limits

The device owner with root or admin rights can defeat any blocker.
Android blocks apps, not websites directly; blocked apps'
notifications may still show in the shade, and content inside an
allowed app or process is not blocked. On Windows, renaming or
copying a blocked program, and subdomains or DNS-over-HTTPS against
the hosts file, get around the block; Windows does not silence system
notifications through Focus Assist, it only keeps toasts off the lock
screen. Keystore and DPAPI protect secrets from other users of the
device, not from a process running as the same user. The growth
ceilings are record limits, not a memory promise: a record near
the 71 MiB save ceiling needs several times its size in device
memory while it is opened and checked, and the Android app does
not request a larger heap, so a low-memory device can fail to
open a record that is inside every ceiling, and a composite
shape past the exportable bound carries no promise to open
or export on a small heap; an import that runs out of
memory says so plainly -- free memory and retry, not a
passphrase or tampering problem -- with current data
untouched. CSV and PDF exports are plain documents, and a
CSV formula starter behind a no-break space still earns
its neutralising apostrophe at the cell start. On Windows the program must stay
running for reminders, blocking, and accounting; it is not a
background service. The optional stronger lock is device-admin
uninstall protection on Android and, on Windows, closing the
foreground instance of a blocked program and a bounded set of its
child processes (never Windows system processes or accessibility
tools), which can lose unsaved work in them. The Android blocking
service has window-content retrieval enabled in its configuration
(`canRetrieveWindowContent="true"`) but reads only the package name, class name and window type, its on-screen bounds, and whether it is focused or active, of each visible interactive window,
never screen text, content descriptions or child nodes, and uses
no gestures. Provider answers are scrubbed for an echo of the
user's API key in its exact, reversed, percent-encoded, base64,
base32, HTML-entity and JSON-escape, hex, UTF-16LE, folded,
separated, composite-segment, octal byte (a separator
run of at most 32 characters, words and `8`/`9` runs
included, ASCII, fullwidth or Arabic digits, bracketed
byte by byte, padded and bare) and long-fragment forms, a
split echo with spaces or other separators between
characters included, JavaScript brace escapes,
`chr(...)` lists, double and triple HTML entities, every
Caesar rotation (shifts 1-25) of the base64 forms in both
reversed compositions, separated or in fullwidth
characters, three percent/HTML layers composed in any
order, the reversed percent form, a Caesar rotation of
the percent form itself, hex byte lists across separators, UTF-32 and triple
percent-encoding included, and an echo split across
reason strings, variable padding and a
single-character final piece included, does not
reassemble in the record; there are infinitely many encodings and no scrubber
closes them all,
so an encoding or transformation outside that set remains a
stated residual.

Djn Proctor's claim is narrower and real: tampering with the
record is detectable, secrets are not stored in plain text, and
data does not leave the device except through an action you start
(update check, linked AI provider, or an export you save).

## Reporting

Please report vulnerabilities privately through GitHub security
advisories on this repository rather than a public issue.
