# Contributing

Issues and pull requests are welcome. A few ground rules keep this
project what it is:

- The shared behaviour lives in `docs/SPEC.md`. Changes to rules,
  scoring, or the exit evaluator update the spec and both platforms
  together, with tests.
- No accounts, ads, analytics, or servers. Local-first is the point.
- No feature that records screen content, messages, files, or
  location, and nothing for monitoring other people. The Android
  blocking service has window-content retrieval enabled in its
  configuration (`canRetrieveWindowContent="true"`) but reads
  only the package name, class name and window type, its
  on-screen bounds, and whether it is focused or active, of each
  visible interactive window -- never screen text, content
  descriptions or child nodes, and no gestures; keep it that
  way.
- Supply chain is exact on purpose: one SDK (`global.json`,
  rollForward disabled), locked NuGet restore from nuget.org only
  (`RestoreLockedMode` is on; a deliberate package update restores
  once with `-p:RestoreLockedMode=false` and reviews the lock
  diff), PDFsharp pinned to the exact MIT release [6.2.4], and
  binary content allowlists in `scripts/verify-binaries.py`. A new
  package, entry, permission, or CI permission is a reviewed
  change to those guards, never a silent drift. Keep text files
  LF only (the generated `THIRD-PARTY-NOTICES.txt` alone keeps
  the CRLF bytes of the package notices it is built from), keep
  internal planning material out of the tree, and
  keep source comments free of authorship credit for an AI tool
  and of unpublished-feature claims; `scripts/check-versions.sh`
  refuses all three.
- Emergency access is never gated, and on Android the phone
  always passes: the dialer is never blocked, whatever the lists
  say. Safety beats strictness, always.
- Keep the proctor's voice: calm, formal, exact, never insulting.

By contributing, you license your contribution to Ziad Elbadrashini
on terms that allow him to use, modify, and relicense it, including
commercially, as part of Djn Proctor. See `LICENSE`.
