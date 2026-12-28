case $- in *t*) builtin printf '%s: inherited shell option t (one-command) is not a reviewed one; refusing to run\n' 'check-versions' >&2; builtin exit 2;; esac
# Fail if the version numbers that must agree have drifted apart:
# app version and Android versionCode, the SDK pin vs both target
# frameworks, NOTICE / THIRD-PARTY-NOTICES.txt (headers and bodies)
# vs the package versions pinned in packages.lock.json, the MIT text
# and copyright lines in NOTICE, and the Android signing-certificate
# fingerprint everywhere it is printed. Run by CI and by
# scripts/make-release.sh.
# Inherited shell startup is the one thing no line in
# this script can prevent: a startup file named by the
# environment, and any imported shell function, runs
# before the first line here. What the guard below can
# do -- and does -- is refuse to produce a verdict from
# a shell that arrived that way, so a tampered
# environment cannot turn into a trusted pass or a
# staged release. Loader variables are refused for the
# same reason: they acted before this code started.
# Variables that isolation and unsetting fully
# neutralise (interpreter paths, CDPATH and friends)
# are dropped instead. CI sets none of the refused
# variables; locally, unset them and rerun.
# The first line refuses the one-command shell option
# before anything else: that option stops a script
# after its first command, and a shebang or comment
# line counts as that command, so a script that opens
# with either exits zero having checked nothing. That
# is why there is no shebang; run it with bash. Inside
# the guard compound every inherited shell
# option outside the reviewed set is refused, PATH
# entries must be absolute with the system directories
# searched first, and the route the script was reached
# by -- every component of it -- must carry no symlink.
if builtin :; then
  IFS=$' \t\n'
  _guard_name='check-versions'
  for _guard_var in BASH_ENV ENV GLIBC_TUNABLES \
        JAVA_TOOL_OPTIONS JDK_JAVA_OPTIONS _JAVA_OPTIONS \
        DOTNET_STARTUP_HOOKS ${!LD_@} ${!DYLD_@} \
        ${!__XPC_DYLD_@}; do
    case ${!_guard_var+x} in
      x) builtin printf '%s: %s is set in the environment; refusing to run from an inherited shell/loader startup -- unset it and rerun\n' "$_guard_name" "$_guard_var" >&2
         builtin exit 2 ;;
    esac
  done
  case "$(builtin declare -F || builtin :)" in
    ?*) builtin printf '%s: shell functions were inherited from the environment; refusing to run -- unset them and rerun\n' "$_guard_name" >&2
        builtin exit 2 ;;
  esac
  case $- in
    hB) ;;
    *) builtin printf '%s: inherited shell options (%s) are not the reviewed ones; refusing to run -- run it as a plain script, with no shell option flags\n' "$_guard_name" "$-" >&2
       builtin exit 2 ;;
  esac
  _guard_seen=
  _guard_rest=$SHELLOPTS
  while builtin test -n "$_guard_rest"; do
    case $_guard_rest in
      *:*) _guard_opt=${_guard_rest%%:*}
           _guard_rest=${_guard_rest#*:} ;;
      *) _guard_opt=$_guard_rest; _guard_rest= ;;
    esac
    case $_guard_opt in
      braceexpand|hashall|interactive-comments)
        _guard_seen=$_guard_seen:$_guard_opt ;;
      *) builtin printf '%s: inherited shell option %s is not a reviewed one; refusing to run -- unset SHELLOPTS and rerun\n' "$_guard_name" "$_guard_opt" >&2
         builtin exit 2 ;;
    esac
  done
  for _guard_opt in braceexpand hashall interactive-comments; do
    case :$_guard_seen: in
      *:"$_guard_opt":*) ;;
      *) builtin printf '%s: reviewed shell option %s is off; refusing to run with altered shell options\n' "$_guard_name" "$_guard_opt" >&2
         builtin exit 2 ;;
    esac
  done
  _guard_seen=
  _guard_rest=$BASHOPTS
  while builtin test -n "$_guard_rest"; do
    case $_guard_rest in
      *:*) _guard_opt=${_guard_rest%%:*}
           _guard_rest=${_guard_rest#*:} ;;
      *) _guard_opt=$_guard_rest; _guard_rest= ;;
    esac
    case $_guard_opt in
      checkwinsize|cmdhist|complete_fullquote|extquote|\
      force_fignore|globasciiranges|globskipdots|hostcomplete|\
      interactive_comments|patsub_replacement|progcomp|\
      promptvars|sourcepath)
        _guard_seen=$_guard_seen:$_guard_opt ;;
      *) builtin printf '%s: inherited shell option %s is not a reviewed one; refusing to run -- unset BASHOPTS and rerun\n' "$_guard_name" "$_guard_opt" >&2
         builtin exit 2 ;;
    esac
  done
  for _guard_opt in extquote globasciiranges \
        interactive_comments sourcepath; do
    case :$_guard_seen: in
      *:"$_guard_opt":*) ;;
      *) builtin printf '%s: reviewed shell option %s is off; refusing to run with altered shell options\n' "$_guard_name" "$_guard_opt" >&2
         builtin exit 2 ;;
    esac
  done
  if builtin shopt -q expand_aliases \
      || builtin shopt -q login_shell \
      || builtin shopt -q restricted_shell; then
    builtin printf '%s: alias expansion, a login shell or a restricted shell was inherited; refusing to run\n' "$_guard_name" >&2
    builtin exit 2
  fi
  _guard_rest=${PATH:-}
  if builtin test -z "$_guard_rest"; then
    builtin printf '%s: PATH is empty; refusing to run\n' "$_guard_name" >&2
    builtin exit 2
  fi
  while builtin test -n "$_guard_rest"; do
    case $_guard_rest in
      *:*)
        _guard_entry=${_guard_rest%%:*}
        _guard_rest=${_guard_rest#*:}
        if builtin test -z "$_guard_rest"; then
          _guard_rest=':'
        fi ;;
      *) _guard_entry=$_guard_rest; _guard_rest= ;;
    esac
    case $_guard_entry in
      /*) ;;
      *) builtin printf '%s: PATH contains an empty, current-directory or relative entry; refusing to run commands found there\n' "$_guard_name" >&2
         builtin exit 2 ;;
    esac
  done
  PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin:$PATH
  builtin export PATH
  builtin hash -r
  _python3=
  for _guard_dir in /usr/bin /bin /usr/local/bin /opt/homebrew/bin; do
    if builtin test -x "$_guard_dir/python3" \
        && ! builtin test -d "$_guard_dir/python3"; then
      _python3=$_guard_dir/python3
      builtin break
    fi
  done
  if builtin test -z "$_python3"; then
    builtin printf '%s: no system Python 3 interpreter in /usr/bin, /bin, /usr/local/bin or /opt/homebrew/bin; refusing to trust one found through PATH\n' "$_guard_name" >&2
    builtin exit 2
  fi
  if builtin test -z "${PWD:-}" \
      || ! builtin test "$PWD" -ef .; then
    builtin printf '%s: PWD does not name the working directory; refusing to guess the route to the tree -- cd into the repository copy and rerun\n' "$_guard_name" >&2
    builtin exit 2
  fi
  case $0 in
    */*) _guard_script=$0 ;;
    *)
      if builtin test -f "./$0"; then
        _guard_script=./$0
      else
        builtin printf '%s: refusing to run by a bare name found through PATH; run it by its path in the repository copy\n' "$_guard_name" >&2
        builtin exit 2
      fi ;;
  esac
  case $_guard_script in
    /*) ;;
    *) _guard_script=$PWD/$_guard_script ;;
  esac
  _guard_prefix=
  _guard_rest=$_guard_script
  while builtin test -n "$_guard_rest"; do
    case $_guard_rest in
      */*) _guard_component=${_guard_rest%%/*}
           _guard_rest=${_guard_rest#*/} ;;
      *) _guard_component=$_guard_rest; _guard_rest= ;;
    esac
    case $_guard_component in
      ''|.) builtin continue ;;
    esac
    _guard_prefix=$_guard_prefix/$_guard_component
    if builtin test -L "$_guard_prefix"; then
      builtin printf '%s: refusing to run through the symlink %s; run it from the repository copy itself\n' "$_guard_name" "$_guard_prefix" >&2
      builtin exit 2
    fi
  done
  _guard_dir=${_guard_script%/*}
  if ! builtin cd -- "$_guard_dir/.."; then
    builtin printf '%s: cannot enter the repository copy\n' "$_guard_name" >&2
    builtin exit 2
  fi
  builtin unset CDPATH GLOBIGNORE HOSTALIASES PYTHONPATH \
    PYTHONHOME PYTHONSTARTUP PYTHONBREAKPOINT PYTHONINSPECT
  builtin export -n SHELLOPTS BASHOPTS
  builtin unset _guard_name _guard_var _guard_opt _guard_seen \
    _guard_rest _guard_entry _guard_script _guard_prefix \
    _guard_component _guard_dir
  builtin set -euo pipefail
fi
if [ $# -ne 0 ]; then
  echo "usage: $0 (no arguments)" >&2
  exit 2
fi
# -I runs isolated: the working directory and script
# directory stay off sys.path and PYTHONPATH/PYTHONHOME are
# ignored, so a planted json.py/hashlib.py -- in the tree or
# on PYTHONPATH -- cannot shadow the standard library
# before the shadowing check below refuses it. The
# guard above dropped the variables too, so nothing
# downstream inherits them.
"$_python3" -I - <<'PY'
import base64, datetime, hashlib, html, json, os, re, stat, sys
import unicodedata
import urllib.parse
import xml.etree.ElementTree as ET

_read_cache = {}
def read_bytes(p):
    if p in _read_cache:
        return _read_cache[p]
    # Regular files only, checked before opening: a FIFO would
    # block the read forever, a symlink or device would point
    # the check at unreviewed bytes under a reviewed name.
    try:
        info = os.lstat(p)
    except OSError:
        sys.exit(f"check-versions: {p} is missing")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        sys.exit(f"check-versions: {p} is not a regular file; "
                 "symlinks, FIFOs and devices are refused")
    with open(p, "rb") as handle:
        _read_cache[p] = handle.read()
    return _read_cache[p]
_read_text_cache = {}
def read(p):
    if p in _read_text_cache:
        return _read_text_cache[p]
    raw = read_bytes(p)
    # Text is UTF-8 with LF endings: a NUL byte or a
    # UTF-16/32 byte-order mark is refused by encoding,
    # not decoded around, so a claim, a keyword or a
    # credential cannot hide split by NULs or in a
    # UTF-16 document or source file. (A UTF-8 BOM is
    # left to the pattern normalisation below.)
    if b"\x00" in raw or raw.startswith(
            (b"\xff\xfe", b"\xfe\xff")):
        sys.exit(f"check-versions: {p} carries a NUL byte "
                 "or UTF-16 encoding; documents and source "
                 "are UTF-8, LF only")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        sys.exit(f"check-versions: {p} is not valid UTF-8")
    _read_text_cache[p] = text
    return text
def strict_json(p):
    def no_dupes(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                sys.exit(f"check-versions: {p} contains {key!r} twice")
            obj[key] = value
        return obj
    raw = read(p)
    depth = 0
    in_string = False
    escaped = False
    for ch in raw:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > 100:
                sys.exit(f"check-versions: {p} is nested too "
                         "deeply to be a real document")
        elif ch in "]}":
            depth -= 1
    def no_constants(name):
        sys.exit(f"check-versions: {p} contains {name}; strict "
                 "JSON has no NaN or Infinity")
    try:
        return json.loads(raw, object_pairs_hook=no_dupes,
                          parse_constant=no_constants)
    except RecursionError:
        sys.exit(f"check-versions: {p} is nested too deeply to "
                 "be a real document")
    except ValueError as exc:
        sys.exit(f"check-versions: {p} is not valid JSON: {exc}")
def xml_parse(p):
    # Processing instructions and a doctype are refused
    # by shape: the parser drops the first and expands
    # entities from the second, so either could carry
    # content the semantic checks never see. The XML
    # declaration at the very start is the one allowed
    # instruction-shaped line. Tail text -- character
    # data after a child element, inside its parent --
    # is refused for the same reason: no reviewed XML
    # here carries mixed content, and a tail is where
    # text hides from a tag/attribute/text reading.
    text = read(p).lstrip("\ufeff")
    body = text[2:] if text.startswith("<?xml") else text
    if "<?" in body or "<!doctype" in text.lower():
        sys.exit(f"check-versions: {p} carries an XML "
                 "processing instruction or doctype; "
                 "refused rather than parsed around")
    try:
        root = ET.fromstring(read_bytes(p))
        for element in root.iter():
            if element.tail and element.tail.strip():
                sys.exit(f"check-versions: {p} carries "
                         "tail text after "
                         f"<{element.tag}>; mixed content "
                         "is refused, not parsed around")
        return root
    except ET.ParseError as exc:
        sys.exit(f"check-versions: {p} is not valid XML: {exc}")
    except RecursionError:
        sys.exit(f"check-versions: {p} is nested too deeply to "
                 "be a real document")
def one(pattern, text, what):
    m = re.search(pattern, text)
    if not m: sys.exit(f"check-versions: cannot find {what}")
    return m.group(1)
def strict_equal(a, b):
    # Exact types at every level: {"version": true} must not
    # equal {"version": 1}, nor 0 equal False.
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return set(a) == set(b) and all(
            strict_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(
            strict_equal(x, y) for x, y in zip(a, b))
    return a == b

# A planted tmp in the tree root is refused before any walk:
# a TMPDIR inside the tree leaves mutation copies, symlinked
# caches and staged binaries under tmp/, and scanning that
# nested copy as if it were reviewed source can hang on a
# FIFO, follow the copy's own tmp/ again, or fail with a
# misleading nested-file refusal. The reviewed tree has no
# tmp (any letter case, trailing space or dot included);
# point TMPDIR outside the tree and remove the planted tmp.
for root_name in sorted(os.listdir(".")):
    if root_name.lower().rstrip(" .") == "tmp":
        sys.exit(f"check-versions: {root_name} is a planted tmp "
                 "in the tree root; the reviewed tree has no "
                 "tmp, and a nested temporary copy is never "
                 "scanned as source -- remove it and point "
                 "TMPDIR outside the tree")

# Cached Python bytecode is refused anywhere in the tree,
# before any walk that skips __pycache__: a poisoned
# __pycache__/verify-binaries.*.pyc whose header matches the
# source size and mtime is what the import machinery would
# execute instead of the pinned source, and a stray .pyc or
# .pyo beside a script is the same unreviewed bytecode under
# another spelling. Letter case, a trailing space or dot,
# and an alternate-stream colon spelling all count, in
# build output and publish/ included; only .git internals
# are aside. The guards load the verifier from source bytes
# explicitly and write no bytecode, so a cache here is
# never the reviewed tree's own -- remove it.
for dirpath, dirnames, filenames in os.walk("."):
    dirnames[:] = [d for d in dirnames if d != ".git"]
    for name in sorted(dirnames + filenames):
        normalised = name.lower().split(":")[0].rstrip(" .")
        if normalised == "__pycache__" or \
                normalised.endswith((".pyc", ".pyo")):
            rel = os.path.join(dirpath, name).replace(
                os.sep, "/")
            if rel.startswith("./"):
                rel = rel[2:]
            sys.exit(f"check-versions: {rel} is cached Python "
                     "bytecode (__pycache__/.pyc/.pyo); a "
                     "poisoned cache whose header matches the "
                     "source would be executed instead of the "
                     "pinned source, so bytecode never "
                     "belongs in the tree -- remove it")

# Python shadowing: a stdlib-named module in the tree root or a
# script directory is imported instead of the real standard
# library by any interpreter started there without isolation,
# and a PYTHONPATH entry shadows it even under -P, which does
# not ignore the environment. The guards themselves are
# Python. Refuse the file by name, and refuse any script/CI
# Python invocation or shebang that drops -I (isolated: no
# script directory, no PYTHONPATH/PYTHONHOME, no user site),
# so the two defences cannot be removed one at a time under
# a pin update.
for shadow_dir in (".", "scripts", "src/android/tools"):
    try:
        shadow_names = sorted(os.listdir(shadow_dir))
    except OSError:
        continue
    for shadow_name in shadow_names:
        stem = shadow_name[:-3] if shadow_name.endswith(".py") \
            else shadow_name
        if stem in sys.stdlib_module_names and (
                shadow_name.endswith(".py") or os.path.isdir(
                    os.path.join(shadow_dir, shadow_name))):
            sys.exit(
                "check-versions: "
                f"{shadow_dir}/{shadow_name} shadows the Python "
                "standard library module "
                f"{stem!r}; stdlib-named modules in the root or "
                "a script directory are refused")
for script_path in ("scripts/check-versions.sh",
                    "scripts/make-release.sh",
                    "scripts/update-notices.sh",
                    "src/windows/build.sh",
                    "src/android/build.sh",
                    "src/android/tests/run.sh"):
    for line in read(script_path).splitlines():
        if line.lstrip().startswith("#"):
            continue
        if re.search(r"(?<![\w./-])(?:python3?|\$_python3)"
                     r"\"?\s+(?!-I(?:[\s\\]|$))", line):
            sys.exit(f"check-versions: {script_path} runs Python "
                     "without -I; PYTHONPATH must not shadow "
                     "the standard library")
for script_path in ("scripts/verify-binaries.py",
                    "scripts/validate-sbom.py",
                    "scripts/mutation-test.py",
                    "src/android/tools/make_icon.py"):
    script_text = read(script_path)
    if not script_text.startswith("#!/usr/bin/env -S python3 -I\n"):
        sys.exit(f"check-versions: {script_path} shebang must "
                 "run Python isolated (-I), so PYTHONPATH "
                 "cannot shadow the standard library at a "
                 "direct entry point")
    for found in re.finditer(r'"python3?",\s*("[^"]*")', script_text):
        if found.group(1) != '"-I"':
            sys.exit(f"check-versions: {script_path} starts a "
                     "Python subprocess without -I")

# The verifier is loaded from source bytes explicitly in
# every script that loads it, never through the import
# machinery: a loader that consults the bytecode cache
# executes a poisoned __pycache__ file whose header matches
# the source size and mtime instead of the pinned source,
# and writes a fresh cache beside the script for the next
# run to trust. The explicit compile of the bytes read from
# scripts/verify-binaries.py is required by shape, and the
# bytecode-capable loader spellings are refused by meaning,
# so reverting the loader under a pin update still fails.
for script_path in ("scripts/make-release.sh",
                    "scripts/validate-sbom.py",
                    "scripts/mutation-test.py"):
    script_text = read(script_path)
    for banned in ("spec_from_file_location",
                   "SourceFileLoader", "SourcelessFileLoader",
                   "exec_module", "importlib", "marshal.loads",
                   "py_compile", "compileall"):
        if banned in script_text:
            sys.exit(f"check-versions: {script_path} loads "
                     f"Python through {banned}; "
                     "verify-binaries.py is loaded from its "
                     "source bytes explicitly, never from "
                     "cached bytecode")
    for required in ('vb_path = ',
                     '"scripts/verify-binaries.py"',
                     'vb = types.ModuleType("verify_binaries")',
                     'exec(compile(open(vb_path, "rb").read(), '
                     'vb_path, "exec",',
                     'dont_inherit=True), vb.__dict__)'):
        if required not in script_text:
            sys.exit(f"check-versions: {script_path} lost "
                     "the explicit source load of "
                     f"verify-binaries.py ({required!r}); the "
                     "verifier is compiled from the source "
                     "bytes read here, never from bytecode")

# The entry-point guards themselves, by meaning: each
# Python guard refuses a non-isolated interpreter before
# its other imports (a shadowed standard library must
# never execute inside a guard), and each shell guard
# refuses an inherited startup file, imported functions
# and loader variables. Removing either guard under a
# pin update still fails here. This script's own shell
# guard is the one copy judged by the digest pinned in
# scripts/mutation-test.py instead.
for script_path, prefix in (
        ("scripts/verify-binaries.py", "verify-binaries"),
        ("scripts/validate-sbom.py", "validate-sbom"),
        ("scripts/mutation-test.py", "mutation-test"),
        ("src/android/tools/make_icon.py", "make-icon")):
    script_text = read(script_path)
    guard_at = script_text.find("if not sys.flags.isolated:")
    first_import = min(
        (script_text.find("\nimport " + name)
         for name in ("argparse", "base64", "copy",
                      "datetime", "hashlib", "json", "math",
                      "os")
         if "\nimport " + name in script_text),
        default=-1)
    if guard_at < 0 or first_import < 0 or \
            guard_at > first_import or \
            f"{prefix}: refusing to run without Python " \
            not in script_text:
        sys.exit(f"check-versions: {script_path} lost the "
                 "isolation guard before its imports; a "
                 "non-isolated interpreter must be refused "
                 "before a shadowed standard library can "
                 "execute inside the guard")
# Every shell entry point carries the same guard, by
# meaning: the one-command refusal on the first line
# (a shebang or comment line would consume that one
# command and exit zero), inherited startup and loader
# variables, imported functions, the reviewed shell
# options only, absolute PATH entries with the system
# directories first, and a symlink-free route named by
# a logical PWD. The Python guards refuse every loader
# variable by prefix, not a named few, and resolve a
# relative invocation against the logical PWD so a
# symlinked route stays visible.
for script_path in ("scripts/make-release.sh",
                    "scripts/update-notices.sh",
                    "src/windows/build.sh",
                    "src/android/build.sh"):
    script_text = read(script_path)
    if not script_text.startswith("case $- in *t*)") or \
            "one-command" not in script_text.splitlines()[0]:
        sys.exit(f"check-versions: {script_path} lost "
                 "the first-line one-command refusal; a "
                 "shebang or comment first line would "
                 "exit zero having checked nothing")
    for required in ("for _guard_var in BASH_ENV ENV ",
                     "${!LD_@}", "${!DYLD_@}",
                     "builtin declare -F",
                     "case $- in", "hB)",
                     "$SHELLOPTS", "$BASHOPTS",
                     "expand_aliases", "login_shell",
                     "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
                     "PWD does not name the working "
                     "directory",
                     "refusing to run through the symlink",
                     "inherited shell/loader startup"):
        if required not in script_text:
            sys.exit(f"check-versions: {script_path} lost "
                     f"the inherited-startup guard "
                     f"({required!r}); a startup file or "
                     "imported function runs before the "
                     "script, so the script must refuse "
                     "that environment instead of trusting "
                     "its own verdict")
for script_path in ("scripts/make-release.sh",
                    "scripts/update-notices.sh"):
    script_text = read(script_path)
    for required in ("_python3=",
                     "for _guard_dir in /usr/bin /bin "
                     "/usr/local/bin /opt/homebrew/bin",
                     '"$_python3" -I '):
        if required not in script_text:
            sys.exit(f"check-versions: {script_path} lost "
                     f"the pinned system interpreter "
                     f"({required!r}); a fake interpreter "
                     "found through PATH must not forge "
                     "the verdict")
    if re.search(r"(?<![\w./-])python3?\s+-I", script_text):
        sys.exit(f"check-versions: {script_path} runs a "
                 "PATH-found interpreter; the pinned "
                 "system interpreter is the only one")
run_text = read("src/android/tests/run.sh")
if not run_text.startswith("case $- in *t*)"):
    sys.exit("check-versions: src/android/tests/run.sh "
             "lost the first-line one-command refusal")
for required in ("ENV BASH_ENV", "LD_AUDIT",
                 "DYLD_FALLBACK_LIBRARY_PATH",
                 "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
                 "PWD does not name the working directory",
                 "refusing to run through the symlink",
                 '"$JAVA_HOME/bin/javac"',
                 '"$JAVA_HOME/bin/java"'):
    if required not in run_text:
        sys.exit("check-versions: src/android/tests/run.sh "
                 f"lost the environment guard ({required!r})")
ps_text = read("src/windows/build.ps1")
for required in ("DOTNET_STARTUP_HOOKS", "ReparsePoint",
                 "Get-Command dotnet"):
    if required not in ps_text:
        sys.exit("check-versions: src/windows/build.ps1 "
                 f"lost the environment guard ({required!r})")
for script_path in ("scripts/verify-binaries.py",
                    "scripts/validate-sbom.py",
                    "scripts/mutation-test.py",
                    "src/android/tools/make_icon.py"):
    script_text = read(script_path)
    for required in ('("LD_", "DYLD_", "__XPC_DYLD_")',
                     "GLIBC_TUNABLES", "sys.argv[0]",
                     "PWD does not name the"):
        if required not in script_text:
            sys.exit(f"check-versions: {script_path} lost "
                     f"the loader/route guard "
                     f"({required!r}); every loader "
                     "variable is refused by prefix and a "
                     "relative invocation resolves "
                     "against the logical PWD")
# The mutation harness by meaning, beyond its pin:
# versions mutations run in parallel batches (the
# sequential group outran the CI ceiling without a
# verdict), each subprocess starts with PWD naming
# its own directory, and the mutations that prove
# the symlinked-tree and review-marker refusals are
# present by name. Serialising the group, dropping
# the PWD assignment or deleting those mutations
# under a pin update still fails here.
mutation_text = read("scripts/mutation-test.py")
for required in (
        "concurrent.futures.ThreadPoolExecutor",
        "max_workers=workers",
        "workers = max(1, min(8, os.cpu_count() or 1))",
        "def flush_queue():",
        "refusal_counts(result, baseline, needle)"):
    if required not in mutation_text:
        sys.exit("check-versions: scripts/mutation-test.py "
                 "lost the parallel versions mutations "
                 f"({required!r}); the group must run in "
                 "parallel batches and record a mutation "
                 "only on a clean refusal that is not "
                 "the baseline's")
if 'full_env["PWD"] = tree' not in mutation_text:
    sys.exit("check-versions: scripts/mutation-test.py "
             "lost the PWD assignment for subprocesses; "
             "PWD must name the directory each check "
             "starts in, or a symlinked tree passed as "
             "the working directory stays invisible")
for required in (
        "check-versions through a symlinked tree",
        "check-versions through a symlinked script file",
        "check-versions with a symlinked working tree",
        "abbreviated review marker in a comment",
        "abbreviated review marker in a string",
        "abbreviated review marker as an identifier",
        "one-command environment",
        "one-command flag",
        "fake PATH interpreter does not forge",
        "relative invocation without",
        "quoted scalar spanning lines with a comment",
        "spelled-out zero review marker in a document",
        "bare shrinker tag in a document",
        "capital review marker as an identifier",
        "csproj processing instruction, digest updated",
        "csproj tail text, digest updated",
        "root .git commondir pointer",
        "root .git config is a symlink",
        "staged SBOM with CRLF endings, sums updated",
        "zip local timestamp disagrees with central"):
    if required not in mutation_text:
        sys.exit("check-versions: scripts/mutation-test.py "
                 f"lost the {required!r} mutation; the "
                 "symlinked-tree and review-marker "
                 "refusals must stay mutation-proved")

manifest = read("src/android/AndroidManifest.xml")
app = read("src/windows/DjnProctor.App/DjnProctor.App.csproj")
core = read("src/windows/DjnProctor.Core/DjnProctor.Core.csproj")
notice = read("NOTICE")
tpn = read("THIRD-PARTY-NOTICES.txt")
changelog = read("CHANGELOG.md")
lock = strict_json("src/windows/DjnProctor.App/packages.lock.json")
sdk = strict_json("global.json")["sdk"]["version"]

versions = {
    "Android versionName": one(r'android:versionName="([^"]+)"', manifest, "versionName"),
    "App <Version>": one(r"<Version>([^<]+)</Version>", app, "App Version"),
    "Core <Version>": one(r"<Version>([^<]+)</Version>", core, "Core Version"),
}
if len(set(versions.values())) != 1:
    sys.exit(f"check-versions: app versions disagree: {versions}")

# versionCode lives in the manifest and the changelog; a bump in one
# place only is exactly the drift this catches.
code = one(r'android:versionCode="(\d+)"', manifest, "versionCode")
logged = one(r"Android versionCode: (\d+)", changelog,
             "Android versionCode in CHANGELOG.md")
if code != logged or int(code) < 1:
    sys.exit(f"check-versions: Android versionCode {code} in the manifest "
             f"!= {logged} in CHANGELOG.md")

tfm = one(r"<TargetFramework>net(\d+)\.0-windows</TargetFramework>", app,
          "App TargetFramework")
core_tfm = one(r"<TargetFramework>net(\d+)\.0</TargetFramework>", core,
               "Core TargetFramework")
if sdk.split(".")[0] != tfm or core_tfm != tfm:
    sys.exit(f"check-versions: global.json SDK {sdk}, App net{tfm}.0 and "
             f"Core net{core_tfm}.0 do not agree")

resolved = {}
for deps in lock["dependencies"].values():
    for name, info in deps.items():
        if "resolved" in info: resolved[name.lower()] = info["resolved"]
runtime = resolved["microsoft.net.illink.tasks"]
logging_v = resolved["microsoft.extensions.logging.abstractions"]
di_v = resolved["microsoft.extensions.dependencyinjection.abstractions"]
pdfsharp_v = resolved["pdfsharp"]

# NOTICE must name every shipped component at the locked version,
# both runtime packs and the apphost included.
notice_checks = [
    ("PDFsharp", rf"PDFsharp {re.escape(pdfsharp_v)}\b"),
    ("NETCore runtime",
     rf"Microsoft\.NETCore\.App\.Runtime\.win-x64 {re.escape(runtime)}\b"),
    ("WindowsDesktop runtime",
     rf"Microsoft\.WindowsDesktop\.App\.Runtime\.win-x64 {re.escape(runtime)}\b"),
    ("apphost",
     rf"Microsoft\.NETCore\.App\.Host\.win-x64 {re.escape(runtime)}\b"),
    ("logging abstractions",
     rf"Microsoft\.Extensions\.Logging\.Abstractions {re.escape(logging_v)}\b"),
    ("DI abstractions",
     rf"Microsoft\.Extensions\.DependencyInjection\.Abstractions {re.escape(di_v)}\b"),
    ("PDFsharp copyright", r"Copyright \(c\) \d{4} empira Software GmbH"),
    (".NET copyright", r"Copyright \(c\) \.NET Foundation and Contributors"),
    ("project copyright", r"Copyright \(c\) Ziad Elbadrashini"),
]
for what, pattern in notice_checks:
    if not re.search(pattern, notice):
        sys.exit(f"check-versions: NOTICE does not list {what} "
                 "at the locked version")

# The MIT text in NOTICE must be whole, not just its heading: every
# operative sentence has to survive an edit.
flat = re.sub(r"\s+", " ", notice)
for sentence in [
    "Permission is hereby granted, free of charge, to any person obtaining "
    "a copy of this software and associated documentation files",
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or "
    "sell copies of the Software",
    "The above copyright notice and this permission notice shall be "
    "included in all copies or substantial portions of the Software.",
    'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, '
    "EXPRESS OR IMPLIED",
    "IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY "
    "CLAIM, DAMAGES OR OTHER LIABILITY",
]:
    if sentence not in flat:
        sys.exit("check-versions: MIT text in NOTICE is incomplete: "
                 f"missing {sentence[:60]}...")

# THIRD-PARTY-NOTICES.txt: part titles at the locked versions, and
# bodies that are really there. A header over an empty or truncated
# body must fail, so each part needs its size, its notice count and
# sentinels from the start, middle and end of the shipped text.
parts = re.split(r"\n=+\n(Part [ABC]: [^\n]+)\n=+\n", tpn)
# parts: [preamble, titleA, bodyA, titleB, bodyB, titleC, bodyC]
if len(parts) != 7:
    sys.exit("check-versions: THIRD-PARTY-NOTICES.txt must have exactly "
             "Parts A, B and C; run scripts/update-notices.sh")
titles = {parts[i][5]: (parts[i], parts[i + 1]) for i in (1, 3, 5)}
expected_titles = {
    "A": [f"Microsoft.NETCore.App.Runtime.win-x64 {runtime}",
          f"Microsoft.NETCore.App.Host.win-x64 {runtime}"],
    "B": [f"Microsoft.Extensions.Logging.Abstractions {logging_v}",
          f"Microsoft.Extensions.DependencyInjection.Abstractions {di_v}"],
    "C": [f"Microsoft.WindowsDesktop.App.Runtime.win-x64 {runtime}"],
}
body_checks = {
    # (minimum chars, minimum "License notice for" count, sentinels)
    "A": (60000, 30, [".NET Runtime uses third-party libraries",
                      "License notice for ICU",
                      "License notice for zlib-ng",
                      "NIST-developed software is provided by NIST"]),
    "B": (50000, 30, [".NET Runtime uses third-party libraries",
                      "License notice for ASP.NET",
                      "License notice for Slicing-by-8",
                      "Six Labors"]),
    "C": (900, 0, ["The MIT License (MIT)",
                   "Copyright (c) .NET Foundation and Contributors",
                   "Permission is hereby granted",
                   "SOFTWARE."]),
}
for letter in "ABC":
    if letter not in titles:
        sys.exit(f"check-versions: THIRD-PARTY-NOTICES.txt has no Part {letter}")
    title, body = titles[letter]
    for want in expected_titles[letter]:
        if want not in title:
            sys.exit(f"check-versions: Part {letter} title does not name "
                     f"{want}; run scripts/update-notices.sh")
    min_len, min_notices, sentinels = body_checks[letter]
    if len(body) < min_len or body.count("License notice for") < min_notices:
        sys.exit(f"check-versions: Part {letter} body looks truncated "
                 f"({len(body)} chars); run scripts/update-notices.sh")
    for sentinel in sentinels:
        if sentinel not in body:
            sys.exit(f"check-versions: Part {letter} body is missing "
                     f"{sentinel!r}; run scripts/update-notices.sh")

# The signing-certificate fingerprint is printed for users in several
# places and enforced in make-release.sh; they must all be one value.
prints = {}
for path in ("README.md", "README.ar.md", "SECURITY.md", "docs/SPEC.md",
             "src/android/README.md", "scripts/make-release.sh"):
    found = [f.lower() for f in
             re.findall(r"\b[0-9a-fA-F]{64}\b", read(path))]
    if len(found) != 1:
        sys.exit(f"check-versions: {path} must print exactly one "
                 f"certificate fingerprint, found {len(found)}")
    found = set(found)
    if len(found) != 1:
        sys.exit(f"check-versions: {path} must print exactly one "
                 f"certificate fingerprint, found {len(found)}")
    prints[path] = found.pop()
if len(set(prints.values())) != 1:
    sys.exit(f"check-versions: certificate fingerprints disagree: {prints}")
canonical_print = next(iter(prints.values()))
# Every other document too, in every printed form. A grouped
# candidate is any run of hex groups whose lengths sum to 64,
# joined by any separator run of punctuation/whitespace (colon,
# dash (hyphen, en-dash and kin), equals, dot, slash, pipe,
# underscore, comma, brackets, backticks,
# tabs, wrapped lines, comment markers -- the forms keytool,
# browsers and people print), with optional 0x prefixes, in any
# group size. A neighbouring hex word cannot hide the
# fingerprint inside a longer run, and a plain run of 64 or more
# hex digits that is not exactly the fingerprint is refused.
# Whitespace-only grouping must be uniform or byte-sized groups
# and up, so ordinary prose words made of a-f letters do not
# assemble into a candidate by accident.
def fingerprint_candidates(text):
    tokens = [(m.start(), m.end(), m.group(1)) for m in re.finditer(
        r"(?<![0-9A-Za-z])(?:0[xX])?([0-9a-fA-F]+)(?![0-9A-Za-z])",
        text)]
    runs = []
    current = [tokens[0]] if tokens else []
    for previous, token in zip(tokens, tokens[1:]):
        gap = text[previous[1]:token[0]]
        if gap and len(gap) <= 12 and re.fullmatch(
                r"[\s:\-._/|+\\,;()\[\]{}<>#*`'\"="
                "\u2010-\u2015\u2212"
                "\u200b\u200c\u200d\ufeff]+", gap):
            current.append(token)
        else:
            runs.append(current)
            current = [token]
    if current:
        runs.append(current)
    candidates = []
    for run in runs:
        if len(run) == 1:
            if len(run[0][2]) >= 64:
                candidates.append(run[0][2])
            continue
        for start in range(len(run)):
            total = 0
            for end in range(start, len(run)):
                total += len(run[end][2])
                if total == 64:
                    gaps = [text[run[i][1]:run[i + 1][0]]
                            for i in range(start, end)]
                    sizes = [len(run[i][2])
                             for i in range(start, end + 1)]
                    if all(re.fullmatch(
                            r"[ \t]+|\r?\n[ \t]*", gap)
                            for gap in gaps) and not (
                            len(set(sizes)) == 1
                            or all(size >= 2 for size in sizes)):
                        continue
                    candidates.append("".join(
                        run[i][2] for i in range(start, end + 1)))
                if total >= 64:
                    break
    return candidates

# Document paths are every text file a reader could be
# handed, not only markdown and plain text: other markup,
# office-free text, data and configuration formats, an
# extensionless file, a backup spelling, an upper-case or
# lookalike-letter extension and a trailing space or dot
# all carry the same claims and are scanned the same way.
# A binary document or archive outside build output, and
# any extension this guard does not know how to scan, is
# refused rather than skipped: an unscanned file type is
# exactly where a claim or a credential would hide. Code
# files are scanned by comment and token shape below, and
# images by their embedded text further down.
DOC_EXTS = {
    "md", "markdown", "mdown", "mkd", "mdx", "txt", "text",
    "rst", "adoc", "asciidoc", "org", "tex", "latex", "wiki",
    "creole", "textile", "rdoc", "pod", "man", "html", "htm",
    "xhtml", "shtml", "csv", "tsv", "log", "rtf", "ipynb",
    "json", "jsonc", "json5", "yaml", "yml", "toml", "ini",
    "cfg", "conf", "config", "properties", "editorconfig",
    "globalconfig", "svg", "xml", "xaml", "resx", "gradle",
    "pro", "manifest", "csproj", "props", "targets", "rsp",
    "nuspec", "sln", "slnx", "user", "gitignore",
    "gitattributes", "lock", "sum", "mod", "work", "version",
    "plist", "strings", "storyboard", "xib", "entitlements",
    "xcconfig", "pbxproj", "reg", "inf", "desktop", "service",
    "timer", "socket", "mount", "rules", "list", "sources",
    "spec", "dsc", "changes", "control", "copyright",
    "envrc", "dockerignore", "dev", "ignore", "rgignore",
    "fdignore", "pub", "sig", "sha256", "sha512",
    "md5", "sha1",
}
CODE_EXTS = {
    "cs", "java", "py", "sh", "ps1", "js", "mjs", "cjs", "ts",
    "tsx", "jsx", "kt", "kts", "swift", "go", "rs", "c", "h",
    "cpp", "cxx", "hpp", "cc", "hh", "rb", "php", "pl", "pm",
    "lua", "sql", "r", "jl", "scala", "groovy", "dart", "ex",
    "exs", "erl", "hs", "ml", "fs", "fsx", "vb", "pas", "asm",
    "s", "bat", "cmd", "fish", "zsh", "bash", "ksh", "awk",
    "sed", "vim", "el", "lisp", "clj", "cljs", "css", "scss",
    "sass", "less", "vue", "svelte", "astro", "nim", "zig",
    "v", "d", "m", "mm", "cu", "cuh", "proto", "graphql",
    "gql", "thrift", "avdl", "sol", "move", "cairo",
}
IMAGE_EXTS = {
    "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "avif",
    "tif", "tiff", "cur", "icns", "heic", "heif", "jxl",
}
# Refused by name further down; known here so that refusal,
# not the unknown-extension one, is what fires.
SECRET_KNOWN_EXTS = {
    "pem", "keystore", "jks", "p12", "pfx", "key", "der",
    "djnproctor", "ppk", "asc", "gpg", "pgp", "kdbx",
    "keytab", "pkcs12", "jceks", "mobileprovision", "p8",
    "ovpn", "env", "snk", "pvk", "jwk", "age", "keyring",
    "tfstate", "tfvars", "wallet", "seed", "vault", "token",
    "secret", "credentials", "passwd", "password", "cer",
    "crt", "csr", "p7b", "p7c", "spc", "keypair", "keyfile",
    "npmrc", "pypirc", "netrc", "dockercfg",
}
BINARY_EXTS = {
    "pdf", "doc", "docx", "odt", "xls", "xlsx", "ods", "ppt",
    "pptx", "odp", "epub", "mobi", "chm", "pages", "numbers",
    "keynote", "zip", "tar", "gz", "tgz", "bz2", "xz", "zst",
    "7z", "rar", "jar", "war", "ear", "apk", "aab", "exe",
    "dll", "pdb", "nupkg", "snupkg", "msi", "dmg", "iso",
    "img", "bin", "dat", "so", "dylib", "a", "o", "obj",
    "class", "dex", "wasm", "rlib", "lib", "res", "resources",
    "baml", "cache", "up2date", "editorconfig.bak",
}
_NAME_LOOKALIKES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o",
    "\u0440": "p", "\u0441": "c", "\u0445": "x",
    "\u0443": "y", "\u0456": "i", "\u0458": "j",
    "\u0455": "s", "\u04bb": "h", "\u03b1": "a",
    "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03bf": "o", "\u03c1": "p",
    "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    "\u03c9": "w", "\u0131": "i", "\u2113": "l",
}
def judged_name(name):
    # The name as a case-insensitive filesystem, a
    # lookalike letter, an invisible character, a
    # trailing space or dot, an alternate-stream colon
    # or a backup suffix would present it.
    folded = unicodedata.normalize("NFKC", name).lower()
    folded = "".join(_NAME_LOOKALIKES.get(ch, ch)
                     for ch in folded)
    folded = unicodedata.normalize("NFKD", folded)
    folded = "".join(ch for ch in folded
                     if not unicodedata.combining(ch))
    folded = re.sub(
        "[\u00ad\u034f\u061c\u180e\u200b-\u200f"
        "\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]",
        "", folded)
    folded = folded.split(":")[0].rstrip(" .")
    while True:
        for suffix in (".bak", ".old", ".save", ".orig",
                       ".swp", ".backup", ".tmp", ".temp",
                       ".copy", "~"):
            if folded.endswith(suffix) and \
                    len(folded) > len(suffix):
                folded = folded[:-len(suffix)].rstrip(" .")
                break
        else:
            return folded
def judged_ext(name):
    folded = judged_name(name)
    if folded.startswith("."):
        # A dotfile's whole name is its type: an env
        # file is judged as one, not as an
        # extensionless document.
        stem = folded[1:]
        if "." not in stem:
            return stem
        return stem.rsplit(".", 1)[1]
    if "." not in folded:
        return ""
    return folded.rsplit(".", 1)[1]
md_paths = []
txt_paths = []
image_paths = []
for dirpath, dirnames, filenames in os.walk("."):
    dirnames[:] = [d for d in dirnames if d not in (
        ".git", "publish", "bin", "build", "obj", "__pycache__")]
    for name in sorted(filenames):
        rel = os.path.join(dirpath, name).replace(os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        if rel == "THIRD-PARTY-NOTICES.txt":
            # The exemption is the one reviewed file at the
            # tree root, by full path: a same-named file
            # anywhere else is an unscanned document under a
            # trusted name and is judged like any other.
            continue
        ext = judged_ext(name)
        if ext in BINARY_EXTS:
            sys.exit(f"check-versions: {rel} is a binary "
                     "document, archive or build artifact "
                     "outside build output; it cannot be "
                     "scanned as text and does not belong "
                     "in the reviewed tree")
        if ext in DOC_EXTS or ext == "":
            md_paths.append(rel)
        elif ext in IMAGE_EXTS:
            image_paths.append(rel)
        elif ext in CODE_EXTS or ext in SECRET_KNOWN_EXTS:
            continue
        elif ext in ("local", "prod", "production", "dev",
                     "staging", "test", "example",
                     "sample", "template", "dist") and \
                judged_name(name).startswith(
                    ("env", ".env")):
            # An env variant: the secret-file name
            # check below judges it.
            continue
        else:
            sys.exit(f"check-versions: {rel} has an "
                     f"extension (.{ext}) this guard does "
                     "not know how to scan; an unscanned "
                     "file type is refused rather than "
                     "skipped, so review it into the "
                     "scanned set deliberately")
for path in md_paths + txt_paths + ["NOTICE", "LICENSE"]:
    # Pinned digests live in configuration and data
    # files; a certificate fingerprint printed for a
    # reader lives in a document.
    if judged_ext(path.rsplit("/", 1)[-1]) not in (
            "md", "markdown", "mdown", "mkd", "mdx", "txt",
            "text", "rst", "adoc", "asciidoc", "org", "tex",
            "wiki", "creole", "textile", "rdoc", "pod",
            "man", "html", "htm", "xhtml", "rtf", ""):
        continue
    for found in fingerprint_candidates(read(path)):
        if found.lower() != canonical_print:
            sys.exit(f"check-versions: {path} prints a different "
                     "certificate fingerprint (plain, grouped and "
                     "separator forms all count, in markdown and "
                     "text files alike)")
# Source comments too: a wrong fingerprint in a comment is a
# copy a reader might trust, and comments are where a planted
# one hides from the document scan. Only comment text is read
# here, so pinned digests in code are not mistaken for it.
_comment_cache = {}
def comment_text(path, text):
    cache_key = (path, len(text), hash(text))
    if cache_key in _comment_cache:
        return _comment_cache[cache_key]
    result = _comment_text(path, text)
    _comment_cache[cache_key] = result
    return result
def _comment_text(path, text):
    ext = judged_ext(path.rsplit("/", 1)[-1])
    if ext in ("java", "cs", "js", "mjs", "cjs", "ts", "tsx",
               "jsx", "kt", "kts", "swift", "go", "rs", "c",
               "h", "cpp", "cxx", "hpp", "cc", "hh", "php",
               "scala", "groovy", "dart", "css", "scss",
               "sass", "less", "vue", "svelte", "astro",
               "nim", "zig", "d", "m", "mm", "cu", "cuh",
               "proto", "sol", "move", "cairo", "fs", "fsx"):
        return "\n".join(re.findall(
            r"//[^\n]*|/\*.*?\*/", text, re.S))
    if ext in ("xml", "props", "csproj", "manifest", "xaml",
               "resx", "svg", "html", "htm", "xhtml", "targets",
               "nuspec", "plist", "storyboard", "xib"):
        return "\n".join(re.findall(r"<!--.*?-->", text, re.S))
    if ext in ("lua", "sql", "hs", "elm"):
        return "\n".join(
            line[line.index("--"):] for line in text.splitlines()
            if "--" in line)
    if ext in ("ml", "pas"):
        return "\n".join(re.findall(
            r"\(\*.*?\*\)", text, re.S))
    if ext in ("vb",):
        return "\n".join(
            line[line.index("'"):] for line in text.splitlines()
            if "'" in line)
    if ext in ("el", "lisp", "clj", "cljs", "asm", "s", "ini",
               "cfg", "conf", "reg", "inf", "desktop"):
        return "\n".join(
            line[line.index(";"):] for line in text.splitlines()
            if ";" in line)
    if ext in ("tex", "latex", "erl"):
        return "\n".join(
            line[line.index("%"):] for line in text.splitlines()
            if "%" in line)
    return "\n".join(
        line[line.index("#"):] for line in text.splitlines()
        if "#" in line)

for dirpath, dirnames, filenames in os.walk("."):
    dirnames[:] = [d for d in dirnames if d not in (
        ".git", "publish", "bin", "build", "obj", "__pycache__")]
    for name in sorted(filenames):
        if judged_ext(name) not in CODE_EXTS and \
                judged_ext(name) not in (
                    "yml", "yaml", "pro", "xml", "props",
                    "csproj", "manifest", "xaml", "resx",
                    "svg", "html", "htm", "toml", "ini",
                    "cfg", "conf", "properties", "gradle",
                    "targets", "gitignore"):
            continue
        rel = os.path.join(dirpath, name).replace(os.sep, "/")
        for found in fingerprint_candidates(
                comment_text(rel, read(rel))):
            if found.lower() != canonical_print:
                sys.exit(
                    f"check-versions: {rel} comment prints a "
                    "different certificate fingerprint (plain, "
                    "grouped and separator forms all count)")


# --- exact supply-chain shape -------------------------------------------
# Everything below is an exact-match guard: a new lock package, a
# floating version, a second NuGet source, wider CI permissions, or
# a dependabot rule that hides an update must fail here and be
# reviewed deliberately, never drift in.

# THIRD-PARTY-NOTICES.txt whole-file pin: deleting a chunk from the
# middle of a part keeps headers, sizes, and sentinels plausible, so
# only the exact bytes prove nothing was cut. Regenerating with
# scripts/update-notices.sh after a deliberate package change means
# updating this pin in the same change.
TPN_SHA256 = "b1b475347a80a1dbfccf065e05dbb204512b5dbe2b881cd5b9994d597f1b9c53"
if hashlib.sha256(read_bytes("THIRD-PARTY-NOTICES.txt")).hexdigest() != TPN_SHA256:
    sys.exit("check-versions: THIRD-PARTY-NOTICES.txt bytes differ "
             "from the pinned copy; regenerate with "
             "scripts/update-notices.sh and update TPN_SHA256 in "
             "scripts/check-versions.sh in the same change")

# Lock files: exact package sets, exact requested ranges.
def lock_entries(path):
    data = strict_json(path)
    out = {}
    for deps in data["dependencies"].values():
        for name, info in deps.items():
            if name in out and out[name] != info:
                sys.exit(f"check-versions: {path} lists {name} "
                         "inconsistently")
            out[name] = info
    return out

app_lock = lock_entries("src/windows/DjnProctor.App/packages.lock.json")
expected_app_lock = {
    "Microsoft.NET.ILLink.Tasks", "PDFsharp",
    "Microsoft.Extensions.Logging.Abstractions",
    "Microsoft.Extensions.DependencyInjection.Abstractions",
    "djnproctor.core",
}
if set(app_lock) != expected_app_lock:
    sys.exit("check-versions: App lock file package set changed: "
             f"{sorted(app_lock)}; a new package needs NOTICE, SBOM "
             "and allowlist review first")
if app_lock["PDFsharp"].get("requested") != "[6.2.4, 6.2.4]":
    sys.exit("check-versions: PDFsharp must be requested as the "
             "exact version [6.2.4], not a floating range")
tests_lock = lock_entries(
    "src/windows/DjnProctor.Tests/packages.lock.json")
if set(tests_lock) != {"djnproctor.core"}:
    sys.exit("check-versions: Tests lock file gained a package: "
             f"{sorted(tests_lock)}")

# Project files: exact PDFsharp reference, locked restore, copyright.
if '<PackageReference Include="PDFsharp" Version="[6.2.4]" />' not in app:
    sys.exit("check-versions: App csproj must reference PDFsharp "
             "as the exact version [6.2.4]")
props = read("src/windows/Directory.Build.props")
if "<RestoreLockedMode>true</RestoreLockedMode>" not in props:
    sys.exit("check-versions: Directory.Build.props must set "
             "RestoreLockedMode")
for what, text in (("App", app), ("Core", core)):
    if ("<Copyright>Copyright (c) Ziad Elbadrashini</Copyright>"
            not in text):
        sys.exit(f"check-versions: {what} csproj lost its "
                 "LegalCopyright <Copyright> property")

# Windows app manifest: identity version tracks the app version and
# the program never asks for elevation.
win_manifest = read("src/windows/DjnProctor.App/app.manifest")
ident = one(r'<assemblyIdentity version="([^"]+)"', win_manifest,
            "app.manifest assemblyIdentity version")
if ident != list(versions.values())[0] + ".0":
    sys.exit(f"check-versions: app.manifest version {ident} != app "
             f"version {list(versions.values())[0]}.0")
if 'level="asInvoker"' not in win_manifest:
    sys.exit("check-versions: app.manifest must stay asInvoker")

# Exact SDK: a named version with rollForward disabled, so no
# machine quietly builds with a different patch SDK (and runtime).
global_cfg = strict_json("global.json")
sdk_cfg = global_cfg["sdk"]
if set(global_cfg) != {"sdk"} or set(sdk_cfg) != {
        "version", "rollForward", "allowPrerelease"}:
    sys.exit(f"check-versions: global.json shape changed: {global_cfg}")
if (sdk_cfg.get("rollForward") != "disable"
        or sdk_cfg.get("allowPrerelease") is not False
        or not re.fullmatch(r"\d+\.\d+\.\d+", sdk_cfg["version"])):
    sys.exit(f"check-versions: global.json must pin one exact SDK "
             f"with rollForward disable, got {sdk_cfg}")
# The SDK-to-runtime map is exact, not a major-version
# agreement: TargetLatestRuntimePatch makes the runtime
# patch follow the SDK, and the lock file's ILLink entry,
# NOTICE and THIRD-PARTY-NOTICES.txt all name that patch.
# Changing the SDK alone -- even to another patch of the
# same major -- refuses here until the runtime, the App
# lock file and the notices move with it and this map is
# reviewed in the same change.
SDK_RUNTIME = {"10.0.405": "10.0.16"}
if SDK_RUNTIME.get(sdk) != runtime:
    sys.exit(f"check-versions: SDK {sdk} does not map to "
             f"runtime {runtime} in the reviewed SDK/runtime "
             f"map {SDK_RUNTIME}; an SDK change must update "
             "global.json, the App lock file, NOTICE and "
             "THIRD-PARTY-NOTICES.txt together, and review "
             "this map in the same change")

# NuGet: one source, cleared defaults, every package mapped to it.
nuget = xml_parse("nuget.config")
sources = nuget.find("packageSources")
source_items = [(el.tag, el.get("key"), el.get("value"))
                for el in sources] if sources is not None else []
if source_items != [("clear", None, None),
                    ("add", "nuget.org",
                     "https://api.nuget.org/v3/index.json")]:
    sys.exit(f"check-versions: nuget.config sources changed: "
             f"{source_items}; only nuget.org is allowed")
mapping = nuget.find("packageSourceMapping")
mapped = [(el.get("key"),
           [pkg.get("pattern") for pkg in el])
          for el in mapping] if mapping is not None else []
if mapped != [("nuget.org", ["*"])]:
    sys.exit("check-versions: nuget.config must map every package "
             f"to nuget.org only, got {mapped}")
if {el.tag for el in nuget} != {"packageSources",
                                "packageSourceMapping"}:
    sys.exit("check-versions: nuget.config gained a section: "
             f"{[el.tag for el in nuget]}")
def xml_tree(el):
    return [el.tag, dict(el.attrib), (el.text or "").strip(),
            [xml_tree(child) for child in el]]
if xml_tree(nuget) != ["configuration", {}, "", [
        ["packageSources", {}, "", [
            ["clear", {}, "", []],
            ["add", {"key": "nuget.org",
                     "value": "https://api.nuget.org/v3/index.json"},
             "", []]]],
        ["packageSourceMapping", {}, "", [
            ["packageSource", {"key": "nuget.org"}, "", [
                ["package", {"pattern": "*"}, "", []]]]]]]]:
    sys.exit("check-versions: nuget.config structure is not "
             "exactly one cleared source (nuget.org) with every "
             "package mapped to it; a duplicate or evil source, "
             "an extra attribute or a second section is refused "
             "by meaning")

# --- structural YAML ---------------------------------------------
# A real structural reader for the two YAML files in the tree
# (CI workflow, dependabot), not line regexes: quoted keys,
# duplicate keys, flow collections, block scalars and plain
# multiline scalars all parse to the value GitHub would read,
# and constructs outside the reviewed subset (anchors, aliases,
# tags, merge keys, directives, multiple documents, tabs) are
# refused rather than guessed at. Semantic checks below then
# judge the parsed value, so updating a whole-file pin to match
# a tampered workflow still fails on meaning.
def yaml_parse(text, what):
    # Lines are kept whole, comments and blanks included:
    # inside a block scalar they are content, not YAML
    # comments, and dropping them there would let a run
    # script change while its parsed value stayed the
    # reviewed one. The parser skips them everywhere
    # else, and block_scalar below collects them raw.
    lines = []  # [indent, content, raw, kind]
    for raw in text.splitlines():
        stripped = raw.lstrip(" ")
        indent = len(raw) - len(stripped)
        if stripped.startswith("\t"):
            sys.exit(f"check-versions: {what} uses tab "
                     "indentation; refused")
        if not stripped:
            lines.append([indent, "", raw, "blank"])
            continue
        if stripped.startswith("#"):
            lines.append([indent, "", raw, "comment"])
            continue
        # Strip a trailing comment outside quotes.
        content = stripped
        quote = None
        i = 0
        while i < len(content):
            ch = content[i]
            if quote == "'":
                if ch == "'":
                    if content[i + 1:i + 2] == "'":
                        i += 1
                    else:
                        quote = None
            elif quote == '"':
                if ch == "\\":
                    i += 1
                elif ch == '"':
                    quote = None
            elif ch in "'\"":
                quote = ch
            elif ch == "#" and (i == 0 or content[i - 1] in " \t"):
                content = content[:i].rstrip()
                break
            i += 1
        if content:
            lines.append([indent, content, raw, "sig"])
    pos = [0]

    def fail(msg):
        sys.exit(f"check-versions: {what} {msg}")

    def peek():
        # The next significant line, skipping the comments
        # and blanks that are not block-scalar content.
        # A directive or document marker reached here is
        # outside any block scalar and is refused; inside
        # one it is ordinary script text and never
        # reaches this function.
        while pos[0] < len(lines) and \
                lines[pos[0]][3] != "sig":
            pos[0] += 1
        if pos[0] >= len(lines):
            return None
        content = lines[pos[0]][1]
        if content.startswith("%") or \
                content in ("---", "..."):
            fail("uses a YAML directive or document "
                 "marker; refused")
        return lines[pos[0]]

    def scalar(token):
        if token[:1] in ("&", "*", "!", "%"):
            fail("uses an anchor, alias or tag; refused")
        if token.startswith("'"):
            if len(token) < 2 or not token.endswith("'"):
                fail(f"has an unterminated quoted scalar {token!r}")
            return token[1:-1].replace("''", "'")
        if token.startswith('"'):
            try:
                return json.loads(token)
            except ValueError:
                fail(f"has a bad double-quoted scalar {token!r}")
        if token in ("true", "True", "TRUE"):
            return True
        if token in ("false", "False", "FALSE"):
            return False
        if token in ("null", "Null", "NULL", "~", ""):
            return None
        if re.fullmatch(r"-?\d+", token):
            return int(token)
        return token

    def split_flow(inner):
        parts, depth, quote, start = [], 0, None, 0
        i = 0
        while i < len(inner):
            ch = inner[i]
            if quote == "'":
                if ch == "'":
                    quote = None
            elif quote == '"':
                if ch == "\\":
                    i += 1
                elif ch == '"':
                    quote = None
            elif ch in "'\"":
                quote = ch
            elif ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append(inner[start:i])
                start = i + 1
            i += 1
        parts.append(inner[start:])
        return [part.strip() for part in parts]

    def flow(token):
        if token.startswith("["):
            if not token.endswith("]"):
                fail(f"has an unterminated flow sequence {token!r}")
            inner = token[1:-1].strip()
            if not inner:
                return []
            return [flow(part) for part in split_flow(inner)]
        if token.startswith("{"):
            if not token.endswith("}"):
                fail(f"has an unterminated flow mapping {token!r}")
            inner = token[1:-1].strip()
            out = {}
            if inner:
                for part in split_flow(inner):
                    key, sep, value = part.partition(":")
                    if not sep:
                        fail(f"has a bad flow mapping entry {part!r}")
                    key = str(scalar(key.strip()))
                    if key in out:
                        fail(f"repeats the key {key!r}")
                    out[key] = flow(value.strip())
            return out
        return scalar(token)

    def key_of(content):
        match = re.match(
            r"^(?:'([^']*)'|\"([^\"]*)\"|([A-Za-z0-9_][\w.-]*))"
            r":(?:\s+(.*))?$", content)
        if not match:
            return None
        key = next(g for g in match.groups()[:3] if g is not None)
        return key, (match.group(4) or "")

    def block_scalar(indicator, key_indent):
        # Content is every following line indented at
        # least the block indent -- comment-looking and
        # blank lines included, taken raw -- with the
        # chomping and explicit-indent indicators honoured,
        # so the parsed value is the script GitHub runs,
        # not a comment-stripped sketch of it.
        style = indicator[0]
        rest = indicator[1:]
        chomping = ""
        explicit = None
        for ch in rest:
            if ch in "+-":
                chomping = ch
            elif ch.isdigit():
                explicit = int(ch)
        block_indent = None
        if explicit is not None:
            if explicit == 0:
                fail("uses a zero block-scalar indent; refused")
            block_indent = key_indent + explicit
        body = []
        pending_blank = 0
        while pos[0] < len(lines):
            indent, _content, raw, kind = lines[pos[0]]
            if kind == "blank":
                pending_blank += 1
                pos[0] += 1
                continue
            if block_indent is None:
                if indent <= key_indent:
                    break
                block_indent = indent
            if indent < block_indent:
                break
            body.extend([""] * pending_blank)
            pending_blank = 0
            body.append(raw[block_indent:])
            pos[0] += 1
        if not body:
            return ""
        if style == ">":
            folded = []
            for index, line in enumerate(body):
                if index:
                    if not line or not body[index - 1]:
                        folded.append("\n")
                    else:
                        folded.append(" ")
                folded.append(line)
            text = "".join(folded)
        else:
            text = "\n".join(body)
        if chomping == "-":
            return text
        if chomping == "+":
            return text + "\n" * (pending_blank + 1)
        return text + "\n"

    def inline_value(value, key_indent):
        value = value.strip()
        if re.fullmatch(r"[|>](?:[+-]?\d?|\d[+-]?)", value):
            return block_scalar(value, key_indent)
        if value[:1] in ("[", "{"):
            return flow(value)
        if value[:1] in ("'", '"'):
            # A quoted scalar must close on its own line.
            # Spanning lines, a comment-looking line inside
            # it is scalar content to GitHub, not a comment,
            # while the line reader above drops comment
            # lines -- the parsed value would differ from
            # the value GitHub runs. Refused, not guessed.
            quote = value[0]
            index = 1
            closed = False
            while index < len(value):
                ch = value[index]
                if quote == '"' and ch == "\\":
                    index += 1
                elif ch == quote:
                    if quote == "'" and \
                            value[index + 1:index + 2] == "'":
                        index += 1
                    else:
                        closed = index == len(value) - 1
                        break
                index += 1
            if not closed:
                fail("uses a quoted scalar spanning lines "
                     "or trailing text after one; refused")
            return scalar(value)
        # Plain scalar, possibly folded over deeper lines: a
        # multiline ${{ }} expression reads as one value here,
        # exactly as GitHub would read it.
        parts = [value]
        while True:
            line = peek()
            if line is None or line[0] <= key_indent:
                break
            parts.append(line[1])
            pos[0] += 1
        return scalar(" ".join(parts))

    def parse_block(indent):
        line = peek()
        if line is None or line[0] < indent:
            return None
        line_indent, content = line[0], line[1]
        if content == "-" or content.startswith("- "):
            return parse_sequence(line_indent)
        if key_of(content):
            return parse_mapping(line_indent)
        pos[0] += 1
        return inline_value(content, line_indent - 1)

    def parse_mapping(indent):
        out = {}
        while True:
            line = peek()
            if line is None or line[0] != indent:
                break
            found = key_of(line[1])
            if not found:
                break
            key, value = found
            if key == "<<":
                fail("uses a merge key; refused")
            if key in out:
                fail(f"repeats the key {key!r}; a duplicate key "
                     "hides one of the two values")
            pos[0] += 1
            if value.strip():
                out[key] = inline_value(value, indent)
            else:
                nxt = peek()
                if nxt is not None and (
                        nxt[0] > indent or (
                            nxt[0] == indent and (
                                nxt[1] == "-"
                                or nxt[1].startswith("- ")))):
                    out[key] = parse_block(nxt[0])
                else:
                    out[key] = None
        return out

    def parse_sequence(indent):
        out = []
        while True:
            line = peek()
            if line is None or line[0] != indent or not (
                    line[1] == "-" or line[1].startswith("- ")):
                break
            item = line[1][1:].lstrip(" ")
            if not item:
                pos[0] += 1
                out.append(parse_block(indent + 1))
                continue
            # The item starts on the dash line; its mapping keys
            # align two columns in, so rewrite the line there.
            lines[pos[0]] = [indent + 2, item, line[2], "sig"]
            out.append(parse_block(indent + 2))
        return out

    first = peek()
    if first is None:
        fail("is empty")
    document = parse_block(first[0])
    leftover = peek()
    if leftover is not None:
        fail(f"has structure this reader cannot place at "
             f"{leftover[1]!r}; refused rather than guessed")
    return document


# CI, semantically: read-only permissions, pinned actions, no
# persisted checkout credentials, no secrets in any expression
# form, only push/pull_request triggers, only the reviewed
# runners, and no container/env/defaults/environment anywhere.
# Every rule judges the parsed value, so a quoted key, a
# multiline expression, a comment that merely mentions the
# safe setting, or a whole-file pin updated to match the
# tampering cannot slip past.
ci = read(".github/workflows/build.yml")
ci_doc = yaml_parse(ci, ".github/workflows/build.yml")
if not isinstance(ci_doc, dict) or set(ci_doc) != {
        "name", "on", "permissions", "concurrency", "jobs"}:
    sys.exit("check-versions: CI top-level keys "
             f"{sorted(ci_doc) if isinstance(ci_doc, dict) else ci_doc} "
             "are not exactly name/on/permissions/concurrency/"
             "jobs; a top-level env, defaults or other block "
             "needs deliberate review")
if ci_doc["name"] != "build":
    sys.exit("check-versions: CI workflow name changed")
if ci_doc["on"] != {"push": None, "pull_request": None}:
    sys.exit(f"check-versions: CI events {ci_doc['on']} are not "
             "exactly push and pull_request with no filters; a "
             "manual (workflow_dispatch), scheduled or otherwise "
             "configured trigger needs deliberate review of the "
             "allowed-events list")
if ci_doc["permissions"] != {"contents": "read"}:
    sys.exit("check-versions: CI must declare exactly one "
             "top-level permissions block: contents: read")
if ci_doc["concurrency"] != {
        "group": "build-${{ github.workflow }}-${{ github.ref }}",
        "cancel-in-progress":
            "${{ github.event_name == 'pull_request' }}"}:
    sys.exit("check-versions: CI concurrency block changed")
# Expressions: an allowlist, so secrets in every spelling --
# secrets.X, secrets['X'], toJSON(secrets), github.token,
# github['token'], inputs.*, format(...) -- refuse by meaning.
allowed_expressions = {
    "github.workflow", "github.ref", "github.sha",
    "github.event_name == 'pull_request'",
    "github.event_name == 'push' && "
    "github.ref == 'refs/heads/main'",
}
def ci_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from ci_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from ci_strings(item)

for ci_text in ci_strings(ci_doc):
    for expression in re.findall(
            r"\$\{\{(.*?)\}\}", ci_text, re.S):
        if " ".join(expression.split()) not in allowed_expressions:
            sys.exit("check-versions: CI expression "
                     f"${{{{ {expression.strip()} }}}} is not in "
                     "the allowed set; secrets, tokens and inputs "
                     "are refused in every spelling")
    if "${{" in re.sub(r"\$\{\{.*?\}\}", "", ci_text, flags=re.S):
        sys.exit("check-versions: CI has an unterminated "
                 "expression")
expected_jobs = {
    # job: (runner, timeout, needs). Timeouts are ceilings,
    # not targets, and not a promise of comfortable
    # headroom: the release-assembly job alone builds both
    # platforms, assembles the release and runs the full
    # mutation suite, which by itself takes a large share
    # of its 45 minutes, so it carries the longest one;
    # raising any of them is a reviewed change here and in
    # the workflow together, never a silent drift.
    "checks": ("ubuntu-24.04", 10, None),
    "core-tests": ("ubuntu-24.04", 20, "checks"),
    "android-tests": ("ubuntu-24.04", 20, "checks"),
    "android-apk-build-check": ("ubuntu-24.04", 20, "checks"),
    "release-assembly-check": ("ubuntu-24.04", 45, "checks"),
    "windows": ("windows-2022", 20,
                ["checks", "core-tests", "android-tests",
                 "android-apk-build-check",
                 "release-assembly-check"]),
}
if not isinstance(ci_doc["jobs"], dict) or \
        set(ci_doc["jobs"]) != set(expected_jobs):
    sys.exit("check-versions: CI jobs "
             f"{sorted(ci_doc['jobs']) if isinstance(ci_doc['jobs'], dict) else ci_doc['jobs']} "
             f"are not exactly {sorted(expected_jobs)}")
# Action pins are exact SHAs, not any 40 hex digits: swapping
# in another commit of the same action is a supply-chain change
# the semantic check refuses even with the file pin updated.
allowed_actions = {
    "actions/checkout": (
        "11d5960a326750d5838078e36cf38b85af677262",
        {"persist-credentials": False}),
    "actions/setup-dotnet": (
        "67a3573c9a986a3f9c594539f4ab511d57bb3ce9",
        {"global-json-file": "global.json"}),
    "actions/setup-java": (
        "cf277c60eb25467037889841efdb72551f06f6c3",
        {"distribution": "temurin", "java-version": 17}),
    "actions/upload-artifact": (
        "ea165f8d65b6e75b540449e92b4886f43607fa02",
        None),  # inputs checked below
}
# The reviewed steps, exactly and in order, per job: deleting
# the mutation, verify or R8 hash step, or adding a curl,
# true or || true run, changes this list and refuses by
# meaning even with the whole-file pin updated to match.
CI_CHECKOUT = {'uses': 'actions/checkout@11d5960a326750d5838078e36cf38b85af677262', 'with': {'persist-credentials': False}}
CI_SETUP_DOTNET = {'uses': 'actions/setup-dotnet@67a3573c9a986a3f9c594539f4ab511d57bb3ce9', 'with': {'global-json-file': 'global.json'}}
CI_SETUP_JAVA = {'uses': 'actions/setup-java@cf277c60eb25467037889841efdb72551f06f6c3', 'with': {'distribution': 'temurin', 'java-version': 17}}
CI_APK_BUILD_RUN = 'export DJN_ANDROID_TOOLCHAIN="$RUNNER_TEMP/toolchain"\nexport DJN_SIGNING_DIR="$RUNNER_TEMP/djn-proctor-signing"\nexport DJN_ALLOW_GENERATE_KEY=1\nmkdir -p "$DJN_ANDROID_TOOLCHAIN/sdk"\ntest -d "$ANDROID_HOME/build-tools/34.0.0" || { echo "build-tools 34.0.0 missing on runner" >&2; exit 1; }\ntest -d "$ANDROID_HOME/platforms/android-34" || { echo "platform android-34 missing on runner" >&2; exit 1; }\nln -s "$ANDROID_HOME/build-tools" "$DJN_ANDROID_TOOLCHAIN/sdk/build-tools"\nln -s "$ANDROID_HOME/platforms" "$DJN_ANDROID_TOOLCHAIN/sdk/platforms"\nln -s "$JAVA_HOME" "$DJN_ANDROID_TOOLCHAIN/jdk17"\ncurl --proto \'=https\' --tlsv1.2 --retry 3 -fsSL -o "$DJN_ANDROID_TOOLCHAIN/r8-8.5.35.jar" \\\n  https://storage.googleapis.com/r8-releases/raw/8.5.35/r8lib.jar\necho "4733945987ee0a840fafc34080b135259e01678412e07212b23f706334290294  $DJN_ANDROID_TOOLCHAIN/r8-8.5.35.jar" | sha256sum -c -\ncd src/android && bash build.sh\n'
expected_steps = {
    'checks': [
        CI_CHECKOUT,
        {'name': 'Version, notice, and supply-chain consistency', 'run': 'bash scripts/check-versions.sh'},
        {'name': 'Shell and Python script syntax', 'run': 'bash -n src/android/build.sh src/windows/build.sh\nbash -n scripts/check-versions.sh scripts/make-release.sh scripts/update-notices.sh\nsh -n src/android/tests/run.sh\npython3 -I -B -c \'import sys; [compile(open(p, "rb").read(), p, "exec") for p in sys.argv[1:]]\' scripts/verify-binaries.py scripts/validate-sbom.py scripts/mutation-test.py src/android/tools/make_icon.py\n'},
        {'name': 'Floating toolchain versions on this runner', 'run': 'python3 -I --version\nbash --version | head -n 1\n'},
    ],
    'core-tests': [
        CI_CHECKOUT,
        CI_SETUP_DOTNET,
        {'run': 'dotnet restore src/windows/DjnProctor.Tests --locked-mode'},
        {'run': 'dotnet run --project src/windows/DjnProctor.Tests -c Release --no-restore'},
    ],
    'android-tests': [
        CI_CHECKOUT,
        CI_SETUP_JAVA,
        {'name': 'Android core tests (JVM, no device)', 'run': 'sh src/android/tests/run.sh'},
    ],
    'android-apk-build-check': [
        CI_CHECKOUT,
        CI_SETUP_JAVA,
        {"name": "Build APK with an ephemeral CI key (build check only)", "run": CI_APK_BUILD_RUN},
        {'name': 'Verify APK contents', 'run': 'python3 -I scripts/verify-binaries.py --apk publish/android/djn-proctor.apk --expect-from-source'},
        {'name': 'Verify APK signature (ephemeral CI key)', 'run': 'export DJN_ANDROID_TOOLCHAIN="$RUNNER_TEMP/toolchain"\n"$DJN_ANDROID_TOOLCHAIN/sdk/build-tools/34.0.0/apksigner" verify --verbose publish/android/djn-proctor.apk\n'},
    ],
    'release-assembly-check': [
        CI_CHECKOUT,
        CI_SETUP_DOTNET,
        CI_SETUP_JAVA,
        {'name': 'Build Windows EXE (src/windows/build.sh)', 'run': 'bash src/windows/build.sh'},
        {'name': 'Notices match the restored packages (check only)', 'run': 'bash scripts/update-notices.sh --check'},
        {"name": "Build APK with an ephemeral CI key (build check only)", "run": CI_APK_BUILD_RUN},
        {'name': 'Assemble release and SBOM (check only, not uploaded)', 'run': 'export DJN_ANDROID_TOOLCHAIN="$RUNNER_TEMP/toolchain"\n# setup-java exports JAVA_HOME pointing at its own\n# install, outside the toolchain; make-release.sh only\n# accepts tool paths inside the toolchain, so point\n# JAVA_HOME at the toolchain\'s jdk17 link instead.\nexport JAVA_HOME="$DJN_ANDROID_TOOLCHAIN/jdk17"\nexport DJN_SKIP_CERT_CHECK=1\nbash scripts/make-release.sh\npython3 -I scripts/validate-sbom.py publish/release\n(cd publish/release && sha256sum -c SHA256SUMS)\n'},
        {'name': 'Mutation-test the supply-chain checks', 'run': 'python3 -I scripts/mutation-test.py'},
    ],
    'windows': [
        CI_CHECKOUT,
        CI_SETUP_DOTNET,
        {'name': 'Build Windows EXE (src/windows/build.ps1)', 'shell': 'pwsh', 'run': './src/windows/build.ps1'},
        {'name': 'Verify EXE bundle contents', 'shell': 'pwsh', 'run': 'python -I -c "import base64,hashlib,os,urllib.request,zipfile; v=\'10.0.16\'; d=os.path.join(os.path.expanduser(\'~\'),\'.nuget\',\'packages\',\'microsoft.netcore.app.host.win-x64\',v); os.makedirs(d,exist_ok=True); n=os.path.join(d,\'microsoft.netcore.app.host.win-x64.\'+v+\'.nupkg\'); urllib.request.urlretrieve(\'https://api.nuget.org/v3-flatcontainer/microsoft.netcore.app.host.win-x64/\'+v+\'/microsoft.netcore.app.host.win-x64.\'+v+\'.nupkg\',n); open(n+\'.sha512\',\'w\').write(base64.b64encode(hashlib.sha512(open(n,\'rb\').read()).digest()).decode()); zipfile.ZipFile(n).extractall(d)"\npython -I scripts/verify-binaries.py --exe publish/windows/DjnProctor.exe --expect-from-source\n'},
        {'if': "github.event_name == 'push' && github.ref == 'refs/heads/main'", 'uses': 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02', 'with': {'name': 'djn-proctor-windows-UNSIGNED-ci-only-do-not-distribute-${{ github.sha }}', 'path': 'publish/windows', 'if-no-files-found': 'error', 'retention-days': 3}},
    ],
}
# Job display names are exact too: a job renamed to claim
# it publishes a signed official release, while its steps
# stay the reviewed ones, is a misleading label on the one
# surface a reader trusts to say what CI did. Only the
# Android build-check job carries a display name, and it
# says ephemeral and not for distribution.
expected_job_names = {
    "android-apk-build-check":
        "Android APK build check (ephemeral CI key, "
        "not for distribution)",
}
for job_name, (runner, timeout, needs) in expected_jobs.items():
    job = ci_doc["jobs"][job_name]
    if isinstance(job, dict) and \
            job.get("name") != expected_job_names.get(job_name):
        sys.exit(f"check-versions: CI job {job_name} display "
                 f"name {job.get('name')!r} is not the "
                 "reviewed name; a misleading job name is "
                 "refused by meaning")
    if not isinstance(job, dict) or not set(job) <= {
            "name", "needs", "runs-on", "timeout-minutes",
            "steps"}:
        sys.exit(f"check-versions: CI job {job_name} keys "
                 f"{sorted(job) if isinstance(job, dict) else job} "
                 "include a block outside the reviewed set "
                 "(container, env, defaults, environment, "
                 "services, strategy, permissions, uses and "
                 "secrets are all refused)")
    if job.get("runs-on") != runner:
        sys.exit(f"check-versions: CI runners "
                 f"{[job.get('runs-on')]} for job {job_name} are "
                 f"not exactly [{runner!r}]; a self-hosted, "
                 "list-form, whitespace-padded or unpinned "
                 "runner needs deliberate review of the "
                 "allowed-runners list")
    if job.get("timeout-minutes") != timeout:
        sys.exit(f"check-versions: CI job {job_name} timeout "
                 "changed")
    if job.get("needs") != needs:
        sys.exit(f"check-versions: CI job {job_name} needs "
                 f"{job.get('needs')} != {needs}; the artifact "
                 "job must need every check job")
    steps = job.get("steps")
    if not isinstance(steps, list) or not steps:
        sys.exit(f"check-versions: CI job {job_name} has no steps")
    for step in steps:
        if not isinstance(step, dict) or not set(step) <= {
                "name", "uses", "with", "run", "shell", "if"}:
            sys.exit(f"check-versions: CI job {job_name} step "
                     f"keys {sorted(step) if isinstance(step, dict) else step} "
                     "include a block outside the reviewed set "
                     "(step env and continue-on-error are "
                     "refused)")
        if ("uses" in step) == ("run" in step):
            sys.exit(f"check-versions: CI job {job_name} step "
                     "must have exactly one of uses/run")
        if "shell" in step and step["shell"] != "pwsh":
            sys.exit(f"check-versions: CI job {job_name} step "
                     f"shell {step['shell']!r} is not pwsh; a "
                     "chosen shell is refused")
        if "if" in step and step["if"] != (
                "github.event_name == 'push' && "
                "github.ref == 'refs/heads/main'"):
            sys.exit(f"check-versions: CI job {job_name} step "
                     "condition changed")
        if "uses" in step:
            action = step["uses"]
            match = re.fullmatch(
                r"([\w.-]+/[\w.-]+)@([0-9a-f]{40})", str(action))
            if not match or match.group(1) not in allowed_actions \
                    or match.group(2) != \
                    allowed_actions[match.group(1)][0]:
                sys.exit("check-versions: CI action not in the "
                         "allowed set or not pinned by its exact "
                         f"reviewed SHA: {action}")
            want_with = allowed_actions[match.group(1)][1]
            if match.group(1) == "actions/upload-artifact":
                with_block = step.get("with") or {}
                if set(with_block) != {
                        "name", "path", "if-no-files-found",
                        "retention-days"} or \
                        with_block.get("path") != "publish/windows" \
                        or with_block.get("if-no-files-found") \
                        != "error" \
                        or with_block.get("retention-days") != 3 \
                        or not str(with_block.get(
                            "name", "")).startswith(
                            "djn-proctor-windows-UNSIGNED-ci-only-"
                            "do-not-distribute-"):
                    sys.exit("check-versions: CI upload-artifact "
                             "inputs changed")
            elif step.get("with") != want_with:
                sys.exit(f"check-versions: CI {match.group(1)} "
                         f"inputs {step.get('with')} != "
                         f"{want_with}; every checkout must set "
                         "persist-credentials: false as a value, "
                         "not in a comment")
        else:
            run_text = step["run"]
            if not isinstance(run_text, str) or not run_text.strip():
                sys.exit(f"check-versions: CI job {job_name} "
                         "run step is empty")
            if re.search(
                    r"(?:^|[\s;|&])(?:export\s+)?"
                    r"(PYTHONPATH|PYTHONHOME|LD_[A-Z_]+|"
                    r"DYLD_[A-Z_]+|GLIBC_TUNABLES|"
                    r"JAVA_TOOL_OPTIONS|JDK_JAVA_OPTIONS|"
                    r"_JAVA_OPTIONS|DOTNET_STARTUP_HOOKS|"
                    r"SHELLOPTS|BASHOPTS|NODE_OPTIONS|"
                    r"BASH_ENV|ENV|GIT_SSH_COMMAND)\s*=",
                    run_text) or "::set-env" in run_text or \
                    "::add-path" in run_text or \
                    "GITHUB_ENV" in run_text or \
                    "GITHUB_PATH" in run_text:
                sys.exit(f"check-versions: CI job {job_name} "
                         "run step sets a loader/interpreter "
                         "environment variable; refused")
            if re.search(r"(?<![\w.-])python3?\s+(?!-I(?:[\s\\]|$))",
                         run_text):
                sys.exit(f"check-versions: CI job {job_name} "
                         "runs Python without -I; PYTHONPATH "
                         "must not shadow the standard library")
    if not strict_equal(steps, expected_steps[job_name]):
        sys.exit(f"check-versions: CI job {job_name} steps are "
                 "not exactly the reviewed steps in order; "
                 "deleting the mutation, verify or R8 hash "
                 "step, or adding a curl, true or || true run, "
                 "is refused by meaning")

# Dependabot, semantically: the ecosystems in use, the exact
# directories and limits, and exactly one ignore rule -- the
# PDFsharp licence guard. Another ignore would hide an update,
# quoted keys and a pin updated to match notwithstanding.
dependabot_doc = yaml_parse(
    read(".github/dependabot.yml"), ".github/dependabot.yml")
expected_dependabot = {
    "version": 2,
    "updates": [
        {"package-ecosystem": "github-actions",
         "directory": "/",
         "schedule": {"interval": "weekly"}},
        {"package-ecosystem": "nuget",
         "directory": "/src/windows/DjnProctor.App",
         "schedule": {"interval": "weekly"},
         "open-pull-requests-limit": 5,
         "ignore": [{"dependency-name": "PDFsharp",
                     "versions": ["> 6.2.4"]}]},
        {"package-ecosystem": "nuget",
         "directory": "/src/windows/DjnProctor.Tests",
         "schedule": {"interval": "weekly"},
         "open-pull-requests-limit": 5},
    ],
}
if not strict_equal(dependabot_doc, expected_dependabot):
    sys.exit("check-versions: dependabot structure differs "
             "from the reviewed ecosystems/directories/limits "
             "with exactly one ignore rule (PDFsharp above "
             f"6.2.4): {dependabot_doc}")


# NOTICE must keep naming the embedded ICC profile, the excluded
# fonts, and that the Android copies of these texts do not mean the
# Windows components are in the APK.
for phrase in ("PdfSharp.Resources.sRGB2014.icc",
               "Copyright International Color Consortium, 2015",
               "Windows-only: the Android build bundles no "
               "third-party"):
    if phrase not in re.sub(r"\s+", " ", notice):
        sys.exit(f"check-versions: NOTICE lost {phrase!r}")

# .gitignore keeps bytecode and stray archives out of the tree.
gitignore = read(".gitignore")
for pattern in ("__pycache__/", "*.pyc", "*.zip", "*.tar.gz",
                "*.nupkg"):
    if pattern not in gitignore.splitlines():
        sys.exit(f"check-versions: .gitignore lost {pattern}")


# Unified cross-platform values must stay written down where users
# and implementers read them; silent doc drift is how the two
# platforms diverged before.
spec = re.sub(r"\s+", " ", read("docs/SPEC.md"))
for phrase in ("30,000 sessions, 30,000 exit requests, 100,000",
               "at most 64 MiB", "12–256",
               'canRetrieveWindowContent="true"',
               "package name, class name and window type",
               "bounded set of its child processes",
               "overlaps the window",
               # Binding unified decisions: canonical key=value
               # event details with the full kind/result list,
               # the codeAttempts formula, approved-only
               # exitRequestId, the Arabic normalisation union
               # at four layers, DST wall time, NFC passphrase,
               # ceilings and the key-echo limit.
               "`detail` is canonical, never free text",
               "Every non-empty detail is `key=value` segments only",
               "`kind=hosts_removed`",
               "`kind=hosts_block_failed`",
               "`kind=hosts_not_applied`",
               "`kind=fresh_start`",
               "`reason=pending_interrupted`",
               "`result=locked` and `result=invalid`",
               "`format=backup`, `format=csv` or "
               "`format=pdf`, optionally with "
               "`;id=<canonical id>` for a pending export, "
               "never a chosen filename",
               "`kind=code_reissued;req=<id>`",
               "only the code-attempt markers after that "
               "request's last canonical `code_reissued` "
               "marker count",
               "a reissue marker resets that request's count "
               "and largest attempt value to zero",
               "a marker naming another session does not "
               "reset it, and an empty-session marker does",
               "min(5, max(number of those markers, largest "
               "attempt value in those markers))",
               "the pre-reissue count is not accepted back "
               "on import",
               "`exitRequestId` is set only when an exit request "
               "for that same session was approved",
               "a pending or rejected request never sets it",
               "one binding union of rules",
               "up to four layers",
               "a final ه, whether it came from ة or was always ه, "
               "is never stripped as a suffix",
               "shifts forward by the size of the gap",
               "an ambiguous fall-back wall time takes its second "
               "occurrence",
               "a wholly skipped day jumps to the next day",
               "never a fixed 24 hours",
               "normalised to NFC at export",
               "creating a backup counts its length in runes",
               "the NFC form is tried first, then the raw form",
               "`codeUsedAt` alone is canonical",
               "A newline is allowed in note text only",
               "must contain at least one letter or digit",
               "a warning at 24 MiB",
               "new sessions blocked at 40 MiB",
               "A passphrase containing a lone surrogate is refused",
               "bounded to at most 2100-01-01 UTC",
               "90 seconds on Android, 45 seconds on Windows",
               "there are infinitely many encodings of a string",
               "1,000 areas, templates, schedule rules and list "
               "entries each",
               "ordinary events stop 16 short of the ceiling",
               "Archiving an area is refused while",
               "exactly one usable EXE and "
               "exactly one sums asset",
               "SHA256SUMS is not a signature",
               "No update runs during a live session",
               "no publisher fingerprint to check",
               "Android blocks apps, not websites directly",
               # Unification: app entries keep their
               # letter case under one 260 cap, every terminal
               # state carries its terminal event, and no
               # orphan history is dropped silently.
               "An app entry preserves its letter case",
               "at most 260 characters on both platforms",
               "each exactly once. A `broken` session",
               "No orphan is dropped silently",
               "`aiBaseUrl` is kept in canonical form only: "
               "the scheme and host are lowercase, the "
               "default `:443` port is omitted, and a "
               "non-default port stays in the canonical form "
               "and is shown in the consent text",
               "`aiBaseUrl` is canonical on both platforms: "
               "scheme and host lowercase, the default `:443` "
               "omitted, and a non-default port stays in the "
               "canonical form",
               # Unification: edited built-ins get
               # a new id, strict import refuses invented
               # builtin-* ids, the template ceiling counts
               # the built-ins, aiBaseUrl hosts are ASCII /
               # punycode with legacy case and :443 folded to
               # canonical, the AI socket is opened to a
               # checked address, and the save cap is 71 MiB.
               "Editing a built-in template saves the edited "
               "copy under a new id",
               "Strict import refuses any other `builtin-*` id",
               "1,000 templates in total, built-ins included",
               "an internationalised name is entered in its "
               "punycode (`xn--`) form",
               "differs only in any combination of scheme and "
               "host letter case, with or without an explicit "
               "`:443` port, is accepted and rewritten to the "
               "canonical form",
               "The connection is opened to an address that "
               "passed the public-address check",
               "no save past 71 MiB on either platform",
               "calendar-week (Monday to Sunday) aggregates -- "
               "planned, completed, broken and missed counts",
               "patterns computed over the last 30 days",
               "A change to the payload's shape or "
               "period wording is a payload-version change",
               "exactly one JSON object and nothing else",
               "at most 10 strings, each at most 300 characters",
               "refuses the answer rather than being truncated "
               "into acceptance",
               "not final, or that carries a filter result",
               "provider text is cut to 16,384 characters",
               "Those eleven codes are the deduction-code set",
               "`distraction_attempt`, `pause_overrun`, "
               "`break_return_late`",
               "The deep template's canonical stored and exported "
               "name is `مذاكرة عميقة`",
               "A recovered record for a missing template is named "
               "`قالب محذوف`",
               "refuses a document past 4,500,000 total values",
               "bounded-heap regression for a near-ceiling document "
               "runs at 256 MiB",
               "not a claim that the full near-ceiling document "
               "fits in 128 MiB",
               "moved aside under `.precommit-` names",
               "stranded pending export with no data files beside it",
               "default drive-root ACL grants Authenticated Users "
               "inherit-only Modify",
               "prints in the lowercase hyphenated form",
               # Unification: the Windows AI
               # deadline is one 45 seconds, the sums asset
               # name is exact with draft/prerelease flags
               # required, legacy aiBaseUrl case folds in any
               # combination, sites lowercase, orphan AI
               # settings strip, redaction limits are stated
               # as they are, and an absent/null finish reason
               # is accepted by decision.
               "45 seconds on Windows, and that 45 seconds is "
               "the whole deadline on Windows",
               "exactly one sums asset, named exactly `SHA256SUMS` or",
               "a differently named or differently cased sums "
               "file does not count",
               "An absent `draft` or `prerelease` flag counts as false",
               "differing only in any combination of scheme "
               "and host letter case, with or without an "
               "explicit `:443` port",
               "A site entry is normalised to lowercase on "
               "both platforms",
               "an uppercase site is accepted as entered and "
               "stored lowercase",
               "Orphan AI settings are stripped, not carried",
               "base32, HTML-entity and JSON-escape forms",
               "an encoding or transformation outside that "
               "set can still carry the key",
               "A `finish_reason`, `finishReason`, `stop_reason` or "
               "`stopReason` that is absent or null is "
               "accepted, by decision",
               "A present finish or stop reason that is not "
               "a final one, or is not a string, is refused",
               # Unification: the phone always
               # passes and system doors override the allowed
               # list, pending export/state is encrypted,
               # consent binds the full final destination and
               # the payload version, rule changes cancel with
               # a record, the exit-code alphabet is exact,
               # the remaining cooldown is max(wall, mono) capped
               # at 20 minutes (1,200,000 ms), a
               # pre-import snapshot is written, strongerLock
               # is zeroed on import, and event times are
               # non-decreasing.
               "The phone always passes: a real dialer "
               "application window is a door whatever the "
               "blocked and allowed lists say",
               "these system doors override the allowed list",
               "wrapped by the Keystore key in the v2 "
               "pending-export format",
               "a legacy plaintext pending file is invalid, "
               "is deleted, and is never written out",
               "pending close/decision state is likewise "
               "stored Keystore-wrapped",
               "the full final destination URL the request "
               "is posted to (the complete endpoint, not "
               "only the base URL), and to the payload "
               "version of what is sent",
               "a stored consent that does not name that "
               "destination and payload version does not "
               "authorise sending",
               "Deleting, disabling or editing a schedule "
               "rule cancels its future scheduled sessions",
               "each cancelled session carries "
               "`session_cancelled` with "
               "`reason=rule_changed`",
               "8-character ASCII code from the alphabet "
               "`ABCDEFGHJKMNPQRSTUVWXYZ23456789`",
               "31 symbols, with `0`, `O`, `1`, `I` and `L` "
               "excluded",
               "The remaining cooldown is max(wall, mono)",
               "capped at 20 minutes (1,200,000 ms)",
               "a pre-import snapshot of the current "
               "encrypted document is written first "
               "(`pre-import.bin`)",
               "Import zeroes `strongerLock`: an imported "
               "backup never switches the stronger lock on "
               "by itself",
               "Event times are non-decreasing in seq order "
               "on both platforms",
               "strict import refuses a log whose event "
               "times run backwards",
               # Unification: Keystore key
               # loss is read-only recovery, ceilings are
               # not a heap promise, the anchor mismatch
               # stays pending, import unlinks AI, and a
               # split echo is redacted as one span.
               "If the Android Keystore key is missing "
               "while wrapped data, backup, anchor or "
               "AI-key files remain, that is key loss, not "
               "corruption: the app opens read-only, "
               "quarantines and overwrites nothing, and "
               "mints no new key over the evidence",
               "Importing an encrypted backup or an "
               "explicit fresh start is the recovery; the "
               "wrapped files stay unreadable without "
               "that key",
               "The ceilings are record limits, not a "
               "memory promise",
               "the Android app does not request a larger "
               "heap",
               "The ceilings bound the record, not the "
               "device heap",
               "An anchor mismatch stays pending until "
               "the user acknowledges it on record",
               "acknowledgement never seals a broken "
               "chain, and a pending close/decision state "
               "is applied on open without sealing the "
               "anchor over a mismatch",
               "A prefix anchor",
               "unlinks the AI provider on the device: "
               "settings and consent are cleared and "
               "deletion of the AI key is attempted after "
               "the imported document is safely stored",
               "the orphaned wrapped key alone does not "
               "restore the link",
               "A split echo -- the key, an encoding of "
               "it, or a long fragment separated "
               "character by character with spaces or "
               "other separators -- is redacted as one "
               "span",
               # Unification, stated
               # conditionally on the check that finds
               # the state: a broken chain is neither
               # exported as a backup nor sealed, a
               # standing approval can reissue its code,
               # drafts carry no secrets, the heap
               # question is composite, Windows gated
               # side effects wait, and format, site
               # entries and network transport are one
               # rule set.
               "If the integrity-chain check finds a "
               "broken chain, no encrypted-backup export "
               "and no anchor seal proceeds on either "
               "platform while that finding stands",
               "export repair does not re-chain a "
               "broken log into a valid backup",
               "Where the standing-approval check finds "
               "an approved, unused exit request for "
               "the live session, its code can be "
               "entered or reissued from that standing "
               "approval",
               "A reissued code voids the old code at "
               "once and resets that request's recorded "
               "attempt count to zero",
               "the new hash, expiry and zeroed count are "
               "saved, with the `code_reissued` marker, "
               "before the new code is shown",
               "if that save fails the old hash, expiry and "
               "attempt count stand exactly as they were "
               "and the new code is not shown",
               "No reissue happens inside a rejection "
               "cooldown, and if the log cannot record the "
               "reissue marker the code is not reissued and "
               "attempts are not reset",
               "Attempts recorded before the reissue stay "
               "in the log; they no longer count toward "
               "that request's derived `codeAttempts`, and "
               "attempts against the new code count from "
               "zero",
               "at most 5 attempts against one issued code",
               "Non-secret form drafts -- text, choices "
               "and scroll -- are kept across a screen "
               "rebuild and process recreation where "
               "the platform restores form state",
               "Passphrases, AI keys and exit codes are "
               "never draft material",
               "The heap question is composite, not per "
               "collection",
               "while the gate check stands (read-only "
               "quarantine, a future-version record, a "
               "suspicious data directory, or a pending "
               "anchor acknowledgement), data "
               "migration, hosts changes and "
               "update-ready side effects wait for the "
               "user's explicit decision",
               "hosts and toast restore at shutdown or "
               "logoff run gated or not, so neither is "
               "left stuck",
               "rollback files are deleted only after "
               "that proof",
               "Format, site entries and network "
               "transport are one rule set on both "
               "platforms, not a per-platform dialect",
               # Statements.
               "the composite total -- every focus block "
               "(focusMinutes x (breaksAllowed + 1)) plus every break "
               "and pause (breakMinutes x breaksAllowed + "
               "pauseMaxMinutes x pausesAllowed) -- is at "
               "most 10,080 minutes (one week)",
               "A template inside every single-field range can still be "
               "refused on the composite total alone",
               "JavaScript brace escapes, `chr(...)` lists, "
               "double and triple HTML entities, every Caesar rotation "
               "(shifts 1-25) of the base64 forms, UTF-32 hex and "
               "base64, triple percent-encoding, hex byte lists",
               "an echo split across reason strings does not reassemble in "
               "the record",
               "For Gemini the answer is one candidate only, at index 0 "
               "when an index is present, with role `model` when a role is "
               "present",
               "a blocked safety rating, a `HIGH` probability (the "
               "`HARM_PROBABILITY_HIGH` spelling included)",
               "an empty part or a `thought:false` part with no text "
               "refuses",
               "a tombstone: written and synced before the exit or "
               "decision is announced",
               "A stale or superseded tombstone -- one whose base the "
               "record has already passed, or that names a record this "
               "document does not hold -- is purged quietly and never "
               "reverts newer work or revives a record from another "
               "document",
               "A corrupt or unreadable tombstone is recorded once "
               "(`live_attempt=tombstone_write_failed`) and quarantined "
               "only after that record is saved",
               "a transient Keystore failure keeps it for a later load "
               "instead",
               "recovery at the next start is decided by what the target "
               "actually is, whichever phase the journal reached",
               "a missing target is restored only from a staged or old "
               "file whose hash matches the journal",
               "shape or age alone never deletes rollback files",
               "a trusted in-call window that is small and unfocused "
               "passes like any window and hides nothing",
               "The emergency door needs a trusted call package with an "
               "emergency-call class",
               "Every byte outside the section is preserved exactly, "
               "encoding, line endings and BOM included; a UTF-16 hosts "
               "file is refused, never appended to as ASCII",
               "an orphan section from another install is swept only when "
               "its content is exactly the block shape",
               "at most 64 entries, each text capped at 100,000 "
               "characters, and the saved-state bundle carries at most "
               "200,000 draft characters",
               "Android alarms are reconciled as a set, not patched one by "
               "one",
               "a later grant retries exact instead of reusing the inexact "
               "alarm",
               "A stale alarm that fires outside its kind's window, or for "
               "a session that no longer stands, notifies nothing",
               "two complete distinct datasets never merge, Local stands "
               "and Roaming is left untouched",
               "an orphan AI key with no dataset beside it is never "
               "resurrected into Local",
               "Migration copies are capped per file and land through a "
               "migrating name",
               "an in-place edit to a field or an event detail recomputes "
               "instead of reusing a stale size",
               # Statements.
               "carries `session_broken`, `emergency_bypass`, or both "
               "together -- the two-event emergency record",
               "serialised and parsed as UTF-8 bytes directly, with "
               "strict UTF-8 refusal",
               "estimate cache is primed only once a save commits, and "
               "rolling an appended event back invalidates it",
               "On Android the reserve is by class: ordinary events "
               "stop 16 short",
               "Chain verification judges detail canonical, or a "
               "historical legacy spelling the export repair converts "
               "losslessly",
               "No unknown keys ride a tombstone",
               "do-not-disturb state may not revert a newer restore "
               "decision",
               "Past scheduled sessions never consume the alarm cap",
               "Clearing is prefix-matched, dash prefixes included",
               "A grounding, retrieval or error field beside valid text "
               "is not a finished answer, in any spelling",
               "octal byte forms (`0O` and `0o`, padded and bare",
               "Response framing is exact: a framing header under a "
               "look-alike name",
               "An update URL needs a path and may not carry dot "
               "segments or encoded separators",
               "then the raw form, then the decomposed (NFD) form",
               "Creating a backup with a noncharacter (U+FFFE and "
               "family) in the passphrase is refused on both "
               "platforms",
               "an impersonation spelling (circled, mathematical, "
               "squared or superscript forms",
               "a fullwidth or ligature spelling folds to the same "
               "identity as its ASCII twin",
               "A stored name is already trimmed: Unicode-space or "
               "format-mark padding at either edge is non-canonical",
               "a noncharacter separates, never joins",
               "A registry hosts path that cannot be read, or is present "
               "but unusable, refuses every hosts operation",
               "reported as a bypass beside the landed section, never "
               "as a clean success",
               "Foreign lines inside the section extent, an "
               "unterminated section included, refuse exact removal",
               "An orphan app-state alone in Roaming is the same",
               "judges access in DACL order, exactly as the Windows "
               "access check walks it",
               "Creator Group is judged as a foreign principal, only "
               "Creator Owner is a placeholder",
               "A legacy journal carrying no old-file fingerprint never "
               "restores the unverified old file",
               "streams through a temp beside the destination under a "
               "restrictive ACL",
               "a pending export that cannot be loaded for memory reasons "
               "stays pending for a retry instead of being deleted as "
               "corrupt",
               "tables are not the same rule in two spellings",
               "`emergency_bypass` below 99,999",
               "an ordinary event below 99,984",
               "both at the same end time",
               "converts a neutral line in place",
               "private-use or noncharacter character",
               "only the fullwidth, circled and mathematical "
               "alphanumeric spellings fold",
               "`youtube².com` is refused",
               "The site key is idempotent",
               "`Ⓓiscord.exe` is accepted as `discord.exe`",
               "folded spelling is not itself canonical",
               "strict-import canonical test accepts a fullwidth or "
               "ligature process spelling",
               "a legacy detail is refused on import",
               "a loose session id",
               "at least 12 UTF-16 units after NFC",
               "a query is allowed and its percent-escapes are data",
               "the port is absent or 443",
               "`severityScore` of 0.8 or more",
               "closed enumerated list",
               "`groundingSupport`, `retrievalMetadata`",
               "look-alike framing name refuses as a trailer",
               "a NUL inside it refuses",
               "Gzip encoding on a 204, 205 or 304 refuses",
               "update downloads take identity encoding only, so "
               "any gzip update body refuses, empty or not",
               "a `Content-Length` -- zero included -- or a",
               "`Content-Range` trailer refuses as a trailer too",
               "container children (subdirectories) and object children",
               "all five dataset files (main,",
               "zero-width space",
               "detaches from",
               "becomes a missed record in its own",
               "shorter than 8",
               "`BLOCK_REASON_UNSPECIFIED`",
               "valid empty gzip member is accepted",
               "strict single-member on both platforms",
               "at most 32",
               "U+2028 and U+2029 become a space",
               "A GUID repeated under two spellings",
               "grapheme-safe wherever text is cut to a cap",
               "Supplementary Unicode 16 tables",
               "canonical reordering of combining marks still "
               "follows the runtime",
               "deny zeroes a grant only when the denied principal "
               "actually covers",
               "OWNER RIGHTS resolves to the owner alone",
               "moved marker alone never merges an app-state",
               "An AI key with a `.bak` beside it does migrate",
               "crash after main and anchor were both copied resumes",
               "zero-width space padding a marker",
               "`Inspect` is the `HasOutsideMapping` verdict",
               "Persian and Urdu letters join",
               "presentation forms and Hebrew words are reversed",
               "re-verified by hash immediately before either is "
               "deleted",
               "one SDDL string carrying owner, group, DACL and",
               "opened with a restricted share mode",
               "setting that DACL on a newly created hosts file fails",
               "squatted by another account, or held past the "
               "bounded wait, is a bounded `IoFailure`",
               "built in one byte array: header, exact-sized JSON",
               "AES-GCM done as CTR plus GHASH",
               "Import decrypts through the platform `Cipher`",
               # Unified window/period and the exact limits.
               "last 30 days inclusive",
               "[now − 30 days, now]",
               "plannedMinutes clamped to",
               "0..100,000 minutes",
               "strictly over 120 seconds",
               "merely touching",
               "intersected with",
               "at most 32 non-octal-digit",
               "every Caesar rotation",
               "shifts 1-25",
               "hex byte lists",
               "alphanumeric skeleton",
               "a name split",
               "by a colon",
               "`0` folds to `o` and",
               "`1` to `l`",
               "`IMAGE_FOO`, `UNSPECIFIED`, `HARM` alone",
               "`prompt_feedback` is",
               "opaque base64 of the strict shape",
               "an unknown part type",
               "`media_resolution`",
               "`search_entry_point`",
               "at most 15 digits",
               "`identity, identity`",
               "query-only redirect (`?x=1`)",
               "strict DEFLATE validator",
               "becomes exactly one CRLF inside the",
               "three-mark sequences",
               "contextual final sigma",
               "C1 controls at the edges",
               "lone surrogate becomes",
               "U+FFFD",
               "emergency event's",
               "time is the session's endedAt",
               "bare 32-digit (N) form imports",
               "emergency flag is never",
               "goal is",
               "cleaned before it is judged",
               "`session_rescheduled` with `from=<normalised id>`",
               "Everyone deny does not cover Anonymous or",
               "Authenticated Users deny does not cover",
               "MAXIMUM_ALLOWED counts as the full danger",
               "SID comparison is case-insensitive",
               "One",
               "whitespace definition judges marker padding",
               "giant tail",
               "migration-in-progress marker is",
               "bound to a hash",
               "stay unmerged by decision",
               "`COM¹`, `COM²`, `COM³`, `LPT¹`",
               "`CONIN$` and `CONOUT$`",
               "Persian keheh (ک) and jeh (ژ)",
               "zero-width non-joiner and joiner (ZWNJ, ZWJ) are preserved",
               "deleted through the same handle",
               "parent directory swapped before the",
               "package name, class name and window type, its "
               "on-screen bounds, and whether it is focused "
               "or active, of each visible interactive window",
               # Finish/stop structure, the new AI carriers,
               # strict signatures, layered echoes, framing,
               # and the record repairs, stated where the
               # unified rules live.
               "Two forms whose final values differ conflict "
               "and refuse the whole answer",
               "`retrievalResults`, "
               "`groundingResults`, `searchGrounding`, `sources`, "
               "`contentFilterResults`, `promptFilterResults`, "
               "`toolResults`, `functionResults`, `codeInterpreter`, "
               "`fileSearch`, `computerUse` and `mcpToolUse`",
               "one base64 "
               "alphabet only, standard or URL-safe, never mixed, with "
               "canonical pad bits",
               "padding only completing "
               "a four-character quantum",
               "bounded at 16,384 characters. That one 16,384 cap "
               "applies to `signature` and `data` fields in any "
               "position, for OpenAI-compatible, Anthropic and "
               "Gemini responses on Android and on Windows",
               "Three percent/HTML "
               "layers compose in any order",
               "the reversed percent form "
               "and the percent form of the reversed key are redacted",
               "A Caesar rotation of the percent form itself",
               "separated character by character or "
               "written in fullwidth characters",
               "variable padding around each cut are judged together "
               "even when the final piece is a single character",
               "A "
               "205 carries no chunked body and no nonzero length",
               "a gzip body stands only as a valid empty gzip member",
               "a scheme-like prefix without `//` "
               "(`https:evil.example`, `https:/path`) refuses as "
               "written",
               "A braced or parenthesised "
               "GUID, hyphenated or in the bare 32-digit form, joins its "
               "record and is normalised",
               "its counters, scores, outcome fields and emergency flag "
               "are zeroed on both platforms",
               "planned start plus its planned "
               "minutes stays at or before it",
               "An app entry carrying an "
               "unassigned code point, a name control such as a soft "
               "hyphen, a private-use or tag character, or a lone "
               "surrogate is refused",
               "A prepend character is never "
               "stranded from what follows it, a prepend chain is one "
               "cluster, and a virama conjunct",
               "folds a newer astral decimal digit through the "
               "same unified digit table",
               "BMP decimal digits is "
               "confined to the list stated here",
               "never carries an Mn mark "
               "of combining class 0 over an intervening mark",
               "spacing combining marks (Mc) and "
               "enclosing marks (Me) as they are; the two are not "
               "swapped",
               "A valid tail written against another base, even one "
               "millisecond before the loaded record's base event, is "
               "stale in that sense, not corrupt",
               "the first terminal event stays "
               "attached, each duplicate past it is detached from the "
               "session, and the export copy is re-chained",
               "matches the "
               "canonical destination it names; a different host, port or "
               "path does not",
               "does not cover the built-in Guest account (the "
               "`-501` account)",
               "Higher ancestors of the data directory and of the "
               "executable are judged for replacement rights",
               "a null DACL on the marker, or any writer beyond "
               "this account, the marker account, SYSTEM and "
               "Administrators",
               "An orphan END "
               "marker of this install is removed as the marker line it "
               "is",
               "70,000 "
               "characters of padding included -- is still the exact "
               "line",
               "A tatweel standing "
               "between two vowel marks is deleted without taking either "
               "mark with it, wasla (U+0671)",
               "heh goal with hamza above (U+06C2)",
               "when a "
               "newly intended file joins the migration, the marker is "
               "rewritten to name it",
               "The marker "
               "is deleted only when every intended file has landed and "
               "no source rename is still pending",
               "A ciphertext shorter "
               "than the 16-byte authentication tag is refused before "
               "the key derivation runs",
               "Stale rollback "
               "and journal files are swept the same way on Windows",
               "Off "
               "Windows that proof is weaker by construction",
               ):
    # The ceilings are stated in Security and again in the
    # canonical rules; both copies must survive.
    needed = 2 if phrase.startswith(
        ("30,000 sessions", "no save past 71 MiB")) else 1
    if spec.count(phrase) < needed:
        sys.exit(f"check-versions: docs/SPEC.md lost {phrase!r}")
# The old bare-word detail forms and the old DST/Arabic rules
# must not creep back in as a second, contradictory statement.
for banned in ("up to three layers",
               "resolves to its first occurrence",
               "first valid instant at or after it",
               "`pause_started` is one of",
               "`data_exported` is `backup`",
               "no save past 63 MiB",
               "re-resolves the name when connecting",
               "flips between check and connect",
               "canonical form carries no port",
               "no port in the canonical form",
               "30-second per-request",
               "Reissue does not reset the recorded "
               "attempt count",
               "known single-gap forms",
               "not a complete strict single-member",
               "lenient about trailing garbage",
               "`IMAGE_*` are accepted categories",
               "any non-alphanumeric separator",
               "the week's planned, completed, broken and missed",
               "on Windows 8,192 for a Gemini part",
               "65,536 for the thinking contexts",
               "number of reasons taken from it is capped",
               "anything beyond the limits is ignored",
               "endedAt is a logical stamp only"):
    if banned in spec:
        sys.exit(f"check-versions: docs/SPEC.md still states "
                 f"the superseded rule {banned!r}")
for path in ("README.md", "PRIVACY.md", "SECURITY.md",
             "CHANGELOG.md", "CONTRIBUTING.md",
             "src/android/README.md"):
    text = re.sub(r"\s+", " ", read(path))
    if "canRetrieveWindowContent" not in text:
        sys.exit(f"check-versions: {path} must state the Android "
                 "window-content configuration honestly")
    if "package name, class name and window type, its " \
            "on-screen bounds, and whether it is focused " \
            "or active, of each visible interactive " \
            "window" not in text:
        sys.exit(f"check-versions: {path} must state exactly what "
                 "the accessibility service reads")
for path in ("README.md", "SECURITY.md"):
    text = re.sub(r"\s+", " ", read(path))
    for phrase in ("exactly one usable EXE and exactly one "
                   "sums asset", "SHA256SUMS is not a signature",
                   "named exactly `SHA256SUMS` or",
                   "a differently named or differently cased "
                   "sums file does not count",
                   "`draft` or `prerelease` flag counts as false",
                   "No update runs during a live session",
                   "DJN_SKIP_CERT_CHECK=1",
                   "must not be published as a verified release",
                   "no `.idsig`",
                   "certificate pinning",
                   "by decision",
                   "Android blocks apps, not websites directly"):
        if phrase not in text:
            sys.exit(f"check-versions: {path} lost {phrase!r}")
readme = re.sub(r"\s+", " ", read("README.md"))
for phrase in ("BigGustave PNG reader and sRGB2014.icc colour "
               "profile inside PdfSharp.dll",
               "runtime packs and the apphost pack are not "
               "lock-file entries",
               "Microsoft.NET.ILLink.Tasks (a build tool, not "
               "shipped)",
               # Statements, pinned where users
               # read them.
               "these system doors override your allowed list",
               "The phone always passes: the dialer is never "
               "blocked, whatever your lists say",
               "8-character code from an unambiguous alphabet "
               "(`ABCDEFGHJKMNPQRSTUVWXYZ23456789`; no `0`, "
               "`O`, `1`, `I` or `L`",
               "the remaining cooldown is max(wall, mono), "
               "capped at 20 minutes (1,200,000 ms)",
               "bound to the provider and model you approved, "
               "to the full final destination URL the "
               "request is posted to, and to the payload "
               "version of what is sent",
               "Import also zeroes the stronger-lock setting",
               "a pre-import snapshot of your current "
               "encrypted document is written before "
               "anything is replaced",
               "An export waiting to be written on Android "
               "is stored only wrapped by the Keystore key",
               "the pending close/decision state is "
               "encrypted too",
               "cancels its future sessions as a recorded "
               "cancellation (`session_cancelled`, "
               "`reason=rule_changed`), never a silent "
               "deletion; today's due unstarted session is "
               "not cancelled",
               "Integrity-event times are non-decreasing in "
               "sequence order on both platforms",
               "the app, Core, the Android app, the shipped "
               "NuGet packages -- PDFsharp and the two "
               "Microsoft.Extensions abstractions packages it "
               "brings -- the .NETCore and WindowsDesktop "
               "runtime packs and the apphost pack, which are "
               "not lock-file entries",
               "Microsoft.NET.ILLink.Tasks is a lock-file "
               "entry but a build tool: it is not shipped and "
               "is not listed in the SBOM",
               "The third-party notices in "
               "`THIRD-PARTY-NOTICES.txt` are split by "
               "package: Part A covers the .NETCore runtime "
               "pack and the apphost pack, Part B the two "
               "Microsoft.Extensions abstractions packages, "
               "and Part C the WindowsDesktop runtime pack",
               "The SBOM is unsigned, like SHA256SUMS",
               # Statements, pinned where
               # users read them.
               "importing unlinks the AI provider",
               "the orphaned wrapped key alone does not "
               "restore the link",
               "If the Android Keystore key itself is "
               "missing while wrapped data, backup, anchor "
               "or AI-key files remain, the app opens "
               "read-only, quarantines and overwrites "
               "nothing, and mints no new key over the "
               "evidence",
               "importing an encrypted backup or an explicit "
               "fresh start is the recovery",
               "cancels its future sessions as a recorded "
               "cancellation",
               "today's due unstarted session is not "
               "cancelled -- it detaches from the changed "
               "rule and becomes a missed record",
               "Those ceilings are record limits, not a "
               "memory promise",
               "the Android app does not request a larger "
               "heap",
               "An anchor mismatch stays pending until you "
               "acknowledge it on record",
               "a pending close/decision state is applied "
               "on open without sealing the anchor over a "
               "mismatch",
               "split forms -- the key or a long fragment "
               "of it separated character by character with "
               "spaces or other separators is redacted too",
               # Statements, pinned where
               # users read them, conditional on the
               # check that finds the state.
               "The heap question is composite: "
               "collections near their ceilings together "
               "need the sum of their working memory at "
               "once",
               "If the integrity-chain check finds a "
               "broken chain, no encrypted-backup "
               "export and no anchor seal proceeds "
               "while that finding stands",
               "a reissued code voids the old code at "
               "once and resets that request's recorded "
               "attempt count to zero; the new hash, expiry "
               "and zeroed count are saved before the new "
               "code is shown, and a failed save leaves the "
               "old code and its attempt count standing "
               "exactly as they were",
               "Attempts recorded before the reissue stay "
               "in the log but no longer count toward that "
               "request, and attempts against the new code "
               "count from zero",
               "Non-secret form drafts are kept across a "
               "screen rebuild and process recreation "
               "where the platform restores form state; "
               "passphrases, AI keys and exit codes are "
               "never draft material",
               "while a gate stands (read-only, "
               "future-version, suspicious data "
               "directory, or a pending anchor "
               "acknowledgement), data migration, hosts "
               "changes and update-ready side effects "
               "wait for your explicit decision",
               "Format, site entries and network "
               "transport follow one rule set on both "
               "platforms",
               # Statements.
               "A trusted in-call window that is small and unfocused "
               "passes like any window and hides nothing",
               "a stale or superseded tombstone never reverts newer work "
               "or revives a record from another document",
               "Drafts are bounded on Android (at most 64 entries, each "
               "text capped at 100,000 characters)",
               "A template is judged on its composite total -- every focus "
               "block plus every break and every pause -- at most 10,080 "
               "minutes (one "
               "week)",
               "Android alarms are reconciled as a set",
               "two complete distinct datasets never merge, an orphan "
               "AI key is never resurrected into Local",
               "every byte outside the section is preserved exactly, and a "
               "UTF-16 hosts file is refused rather than appended to",
               "an echo split across reason strings, variable padding around "
               "each cut and a single-character final piece included, "
               "does not reassemble in the record",
               "A Gemini answer is one candidate only, with a final finish "
               "reason and text parts only",
               "recovery at the next start is decided by what the target "
               "actually is",
               # Statements.
               "written and read as UTF-8 bytes directly, so the whole "
               "text never stands beside its parsed form",
               "integrity reserve holds the last events back for "
               "closing",
               "No unknown keys ride that tombstone",
               "Past scheduled sessions never consume the alarm cap",
               "an orphan app-state alone never resurrects a deleted "
               "state either",
               "judges access in DACL order, as Windows itself walks it",
               "a mapping outside the section that bypasses the block "
               "is reported beside the landed section",
               "App identity is folded: `Ⓓiscord.exe` is accepted as "
               "`discord.exe`",
               "A grounding, retrieval or error field beside valid "
               "text, in any spelling, is not a finished answer either",
               "Response framing is exact: look-alike framing headers",
               "A legacy journal with no old-file fingerprint never "
               "restores the unverified old file",
               "import tries the raw and decomposed forms",
               "shape or age alone never deletes rollback files",
               "tables are not the same rule in two spellings",
               "`emergency_bypass` only below 99,999",
               "an ordinary event below 99,984",
               "counted in runes after NFC",
               "at least 12 units after NFC",
               "converts a neutral line in place, keeping its time",
               "folded spelling is not itself canonical",
               "strict import accepts the fullwidth or ligature "
               "process spelling",
               "`youtube².com` is refused",
               "the site key is idempotent",
               "private-use or noncharacter character",
               "`ª` and `²` never fold",
               "`severityScore` of 0.8 or more",
               "closed list (`IMAGE_HARASSMENT`",
               "strict single-member on both platforms",
               "at most 32",
               "supplementary Unicode 16 tables",
               "deny zeroes a grant only when it covers every "
               "granted principal",
               "OWNER RIGHTS is never write access for others",
               "moved marker alone never merges an app-state",
               "Persian and Urdu joining",
               "re-verified by hash immediately before either is "
               "deleted",
               "the port is absent or 443",
               "encrypted in place (AES-GCM as CTR plus GHASH",
               "import decrypts through the platform `Cipher`",
               "pattern detection over the last 30 days inclusive",
               "one scoring window on both platforms",
               "a longer separator run is outside the closed set",
               "strict single-member on both",
               "emergency event is stamped at the session's end time",
               "GUID joins and ordering are normalised wherever ids",
               "CRLF inside the quoted cell",
               "final sigma kept",
               "preserves ZWNJ and ZWJ",
               "two forms whose "
               "final values differ conflict and refuse, so `end_turn` "
               "beside `stop_sequence` is not one answer",
               "`retrievalResults`, `groundingResults`, "
               "`searchGrounding`, `sources`, `contentFilterResults`, "
               "`promptFilterResults`, `toolResults`, `functionResults`, "
               "`codeInterpreter`, `fileSearch`, `computerUse`, "
               "`mcpToolUse`) refuse beside text as fields and as "
               "`type` values alike",
               "strict base64 in one alphabet only, standard "
               "or URL-safe, never mixed, with canonical pad bits and "
               "padding only completing a four-character quantum",
               "bounded at 16,384 characters, one cap for "
               "`signature` and `data` fields in any position in "
               "OpenAI-compatible, Anthropic and Gemini responses "
               "on Android and on Windows",
               "calendar-week (Monday to Sunday) planned, completed, "
               "broken and missed counts",
               "pattern counts computed over the last 30 days",
               "exactly one JSON object with only `decision`, "
               "`score` and `reasons`",
               "more than 10 reasons, or a reason longer than "
               "300 characters refuses",
               "A non-final or filtered provider answer also "
               "refuses",
               "provider text is cut to 16,384 characters",
               "The deduction codes are the same set on both "
               "platforms",
               "`distraction_attempt`, `pause_overrun`, "
               "`break_return_late`",
               "canonical stored name is `مذاكرة عميقة`",
               "recovered missing template is named `قالب محذوف`",
               "refuses a document past 4,500,000 total values",
               "bounded-heap regression for a near-ceiling document "
               "runs at 256 MiB",
               "moved aside under `.precommit-` names",
               "default drive-root ACL's inherit-only Modify grant",
               "prints in the lowercase hyphenated form",
               "three percent/HTML layers composed in any order, the "
               "reversed percent form, a Caesar rotation of the percent "
               "form itself",
               "A "
               "205 carries no chunked body and no nonzero length",
               "a fragment or a scheme-like prefix "
               "without `//` refuses as written",
               "a braced or parenthesised GUID, hyphenated "
               "or in the bare 32-digit form, joins its record and "
               "normalises on import and export",
               "a cancelled future session's counters, scores, "
               "outcome and emergency flag are zeroed",
               "naming an AI provider as the feature you "
               "link is allowed, a generated or upcoming session is the "
               "record's own future and is allowed, a public signing "
               "certificate passes while signing material refuses, a UTF-8 "
               "byte-order mark does not refuse, and a NUL byte or UTF-16/32 "
               "encoding refuses",
               ):
    if phrase not in readme:
        sys.exit(f"check-versions: README.md lost {phrase!r}")
arabic = re.sub(r"\s+", " ", read("README.ar.md"))
for phrase in ('canRetrieveWindowContent="true"',
               "اسم الحزمة واسم الصنف ونوع النافذة",
               "SHA256SUMS ليس توقيعًا",
               "ولا يعمل أي تحديث أثناء جلسة حية",
               "واسمه بالضبط `SHA256SUMS` أو `SHA256SUMS.txt`",
               "ووجودهما معًا مرفوض",
               "ملف بصمات باسم مختلف أو بحالة أحرف مختلفة لا يُحسب",
               "وغياب علم `draft` أو `prerelease` يُحسب false",
               "العلم الحاضر غير المنطقي (غير boolean)",
               "BigGustave",
               "sbom.spdx.json",
               # Statements in Arabic, and the
               # SBOM list naming the Android app.
               "أبواب نظام تتغلب على قائمة السماح",
               "والهاتف يمر دائمًا: تطبيق الاتصال لا يُحظر "
               "أبدًا مهما قالت قوائمك",
               "8 أحرف ASCII من الأبجدية "
               "`ABCDEFGHJKMNPQRSTUVWXYZ23456789`",
               "متبقّيها max(wall, mono)",
               "بسقف 20 دقيقة (1,200,000 ms)",
               "وبالوجهة النهائية الكاملة التي يُرسل إليها "
               "الطلب فعلًا، وبإصدار الحمولة "
               "(payload version)",
               "والاستيراد يصفّر إعداد القفل الأقوى",
               "تُكتب لقطة قبل الاستيراد من مستندك المشفر "
               "الحالي قبل استبدال أي شيء",
               "محفوظ ملفوفًا بمفتاح Keystore فقط بصيغة "
               "الانتظار v2",
               "وحالة الإغلاق والقرار المنتظرة مشفرة أيضًا",
               "يلغي جلساتها القادمة "
               "إلغاءً مسجلًا (`session_cancelled` مع "
               "`reason=rule_changed`) لا حذفًا صامتًا؛ وجلسة "
               "اليوم المستحقة غير المبدوءة لا تُلغى",
               "وأزمنة أحداث النزاهة غير متناقصة بترتيب "
               "التسلسل في المنصتين",
               "(البرنامج وCore وتطبيق أندرويد وحزم NuGet "
               "المشحونة",
               "وحزمتا بيئة تشغيل .NETCore وWindowsDesktop "
               "وحزمة المضيف، وهي ليست مداخل في ملف القفل",
               "Microsoft.NET.ILLink.Tasks فمدخل في ملف "
               "القفل لكنه أداة بناء: لا يُشحن ولا يُدرج في "
               "القائمة",
               "وإشعارات الطرف الثالث في "
               "`THIRD-PARTY-NOTICES.txt` مقسمة بحسب الحزمة: "
               "الجزء A لحزمة بيئة تشغيل .NETCore وحزمة "
               "المضيف، والجزء B لحزمتي Microsoft.Extensions "
               "التجريديتين، والجزء C لحزمة بيئة تشغيل "
               "WindowsDesktop",
               "وقائمة المكونات (SBOM) غير موقعة، مثل "
               "SHA256SUMS",
               "أما سجل قديم بلا بصمة للملف القديم فلا "
               "يستعيد الملف القديم غير الموثق أبدًا",
               "الذي يعود فقط هو الملف المجهز الموثق ببصمته",
               "وملفات .nupkg نفسها مربوطة ببصمات SHA-512 "
               "مثبتة في سكربتات الإصدار",
               "والاستيراد يفك ربط مزود الذكاء",
               "وإن غاب مفتاح Android Keystore نفسه وبقيت "
               "ملفات ملفوفة",
               "ولم يحجر شيئًا ولم يكتب فوق شيء ولم يصنع "
               "مفتاحًا جديدًا فوق الأدلة",
               "والاسترداد هو استيراد نسخة مشفرة أو بداية "
               "جديدة صريحة",
               "وجلسة اليوم المستحقة غير المبدوءة لا تُلغى "
               "بل تنفصل عن القاعدة وتصبح فائتة",
               "والجلسات المغلقة تنفصل وتبقى مغلقة، "
               "والجلسة الحية تبقي قاعدتها",
               "وعدم تطابق المرساة يبقى معلقًا حتى تقر به "
               "في السجل",
               "وهذه الحدود حدود سجل لا وعد ذاكرة",
               "وتطبيق أندرويد لا يطلب هيپ أكبر",
               "وAPK موقّع بمخططي توقيع APK v2 وv3 داخل "
               "الملف؛ وتوقيع v4 معطّل عمدًا، فلا يوجد ملف "
               "`.idsig`",
               "`DJN_SKIP_CERT_CHECK=1` يجمّع من غير فحص "
               "الشهادة لأجهزة بلا أدوات أندرويد",
               "وتجميع كهذا لا يجوز نشره كإصدار موثّق",
               # Statements in Arabic.
               "ومسألة الهيپ مركبة: المجموعات قرب "
               "حدودها معًا تحتاج مجموع ذاكرة عملها "
               "دفعة واحدة",
               "وإن وجد فحص سلسلة النزاهة سلسلة "
               "مكسورة فلا تصدير لنسخة احتياطية "
               "مشفرة ولا ختم للمرساة ما دام ذلك "
               "قائمًا",
               "فإعادة إصدار الكود تبطل الكود القديم "
               "فورًا وتصفّر عدد محاولات ذلك الطلب "
               "المسجلة، وتُحفظ بصمة الجديد وانتهاؤه "
               "وعدّاده المُصفَّر قبل إظهاره، وإن فشل "
               "الحفظ بقي القديم وعدد محاولاته كما كانا "
               "بالضبط",
               "والمحاولات المسجلة قبل إعادة الإصدار "
               "تبقى في السجل لكنها لا تُحسب بعد على ذلك "
               "الطلب، ومحاولات الكود الجديد تُحسب من "
               "الصفر",
               "ومسودات النماذج غير السرية تبقى عبر "
               "إعادة بناء الشاشة وإعادة إنشاء "
               "العملية حيث تستعيد المنصة حالة "
               "النماذج؛ وكلمات المرور ومفاتيح الذكاء "
               "وأكواد الخروج ليست مادة مسودات أبدًا",
               "تنتظر ترحيلات البيانات وتغييرات hosts "
               "وآثار جاهزية التحديث قرارك الصريح، "
               "إلا استعادة hosts والتوست عند الإغلاق",
               "والصيغة ومداخل المواقع وحركة الشبكة "
               "بقواعد واحدة في المنصتين",
               # Statements.
               "ونافذة مكالمة موثوقة صغيرة غير مركّزة تمر كأي نافذة ولا "
               "تخفي شيئًا",
               "والشاهد القديم أو المستبدَل لا يرجع بعمل أحدث ولا يحيي "
               "سجلًا من مستند آخر",
               "والمسودات محدودة في أندرويد (64 مدخلًا على الأكثر، وكل نص "
               "بسقف 100,000 حرف)",
               "والقالب يُحكم بمجموعه المركب -- كل كتلة تركيز وكل راحة وكل إيقاف "
               "-- بسقف 10,080 دقيقة (أسبوع واحد)",
               "ومنبهات أندرويد تُسوّى كمجموعة",
               "مجموعتا بيانات كاملتان مختلفتان لا تندمجان أبدًا، ومفتاح "
               "ذكاء يتيم لا يُبعث إلى Local أبدًا",
               "وكل بايت خارج القسم محفوظ بالضبط، وملف hosts بترميز UTF-16 "
               "مرفوض لا يُلحق به",
               "والصدى المقسّم على أسباب منفصلة، بحشو متغير حول كل قطعة وقطعة أخيرة من حرف واحد، لا يتجمع في السجل",
               "وإجابة Gemini مرشح واحد فقط، بسبب إنهاء نهائي وأجزاء نصية "
               "فقط",
               "والاسترداد عند البدء التالي يُقرر بما عليه الهدف فعلًا",
               # Statements.
               "يُكتب ذلك المستند ويُقرأ ببايتات UTF-8 مباشرة",
               "واحتياطي أحداث النزاهة يختلف بين المنصتين",
               "ولا مفاتيح مجهولة تركب الشاهد",
               "والجلسات المجدولة الماضية لا تستهلك سقف المنبهات أبدًا",
               "وحالة تطبيق يتيمة وحدها لا تبعث حالة محذوفة أيضًا",
               "تحكم الوصول بترتيب DACL كما يمشيه ويندوز نفسه",
               "وحقل تأريض أو استرجاع أو خطأ بجانب نص صالح، بأي إملاء",
               "والشكل أو العمر وحده لا يحذف ملفات الرجوع أبدًا",
               "ليس قاعدة واحدة بإملاءين",
               "لا يُضاف إلا دون 99,999",
               "تُحسب بالرونات (runes) بعد NFC عند الإنشاء",
               "يحوّل سطرًا محايدًا في مكانه مع إبقاء وقته",
               "الصورة المطوية ليست canonical ولا تسافر في نسخة",
               "`youtube².com` مرفوض ولا يُعاد كتابته",
               "`ª` و`²` لا تُطوى أبدًا",
               "`severityScore` عند 0.8 أو أكثر مرفوض",
               "strict single-member في المنصتين",
               "بفاصل لا يتجاوز 32 حرفًا",
               "جداول Unicode 16 تكميلية",
               "OWNER RIGHTS ليست كتابة للآخرين",
               "علامة الترحيل وحدها لا تدمج app-state",
               "يصل الحروف الفارسية والأردية ويعكس صور العرض "
               "والعبرية",
               "يُعاد التحقق من بصمة السجل والملف القديم مباشرة "
               "قبل حذف أي منهما",
               "والمنفذ غائب أو 443",
               "مصفوفة بايتات واحدة ويُشفّر في المكان",
               "والاستيراد يفك عبر `Cipher` المنصة",
               "وصورتان تختلف قيمتاهما النهائيتان "
               "تتعارضان وترفضان، فـ`end_turn` بجانب `stop_sequence` "
               "ليست إجابة واحدة",
               "`retrievalResults` "
               "و`groundingResults` و`searchGrounding` و`sources`",
               "base64 صارم بأبجدية واحدة فقط، قياسية أو "
               "آمنة للرابط، لا مخلوطة، ببتات حشو قانونية وحشو يكمل "
               "رباعية أحرف فقط",
               "بسقف واحد 16,384 حرفًا لحقول `signature` و`data` "
               "في أي موضع في ردود OpenAI المتوافق وAnthropic "
               "وGemini في أندرويد وويندوز",
               "مجاميع الأسبوع التقويمي (الاثنين إلى الأحد",
               "أنماط محسوبة على آخر 30 يومًا",
               "كائن JSON واحد بالضبط بحقول `decision`",
               "أكثر من 10 أسباب أو سبب أطول من 300 حرف",
               "رد المزود غير النهائي أو المصفّى مرفوض",
               "نص المزود يُقص إلى 16,384 حرفًا",
               "أكواد الخصم مجموعة واحدة في المنصتين",
               "`distraction_attempt` و`pause_overrun`",
               "الاسم القانوني المحفوظ لقالب المذاكرة هو "
               "`مذاكرة عميقة`",
               "القالب المفقود المسترد اسمه `قالب محذوف`",
               "يتجاوز 4,500,000 قيمة إجمالية",
               "اختبار الهيپ المحدود لمستند قرب السقف يعمل عند "
               "256 MiB",
               "تُنقل ملفات التصدير المنتظر وحالة الانتظار جانبًا "
               "بأسماء `.precommit-`",
               "منح Modify الوراثي وحده في ACL جذر القرص الافتراضي",
               "المعرف المقوّس بأقواس معقوفة أو مستديرة",
               "وثلاث طبقات percent وHTML مركبة بأي ترتيب، "
               "وصورة percent المعكوسة، ودوران قيصر على صورة percent "
               "نفسها",
               "و205 لا يحمل "
               "جسدًا مقطعًا ولا طولًا غير صفري",
               "وfragment أو بادئة تشبه مخططًا بلا "
               "`//` مرفوضة كما كُتبت",
               "وعدادات "
               "الجلسة القادمة الملغاة ودرجاتها ونتيجتها وعلم طوارئها "
               "تُصفَّر",
               "ذكر مزود ذكاء كميزة تربطها مسموح، وجلسة "
               "مولّدة أو قادمة مسموحة، وشهادة توقيع عامة تمر بينما "
               "مادة التوقيع ترفض، وعلامة BOM بصيغة UTF-8 لا ترفض، "
               "وبايت NUL أو ترميز UTF-16/32 يرفض",
               ):
    if phrase not in arabic:
        sys.exit(f"check-versions: README.ar.md lost {phrase!r}")
privacy = re.sub(r"\s+", " ", read("PRIVACY.md"))
for phrase in ("exactly one sums asset, named exactly "
               "`SHA256SUMS` or `SHA256SUMS.txt`",
               "both together are refused",
               "a differently named or differently cased sums "
               "file does not count",
               "an absent `draft` or `prerelease` flag counts "
               "as false",
               "whose present flag is not a boolean, or that is "
               "a draft or prerelease, is refused",
               "unsigned `sbom.spdx.json`",
               "BigGustave",
               "the SBOM is not a signature",
               "Waiting state is encrypted too: on Android "
               "an export waiting to be written is stored "
               "only wrapped by the Keystore key in the v2 "
               "pending-export format",
               "a legacy plaintext pending file is invalid, "
               "deleted, and never written out",
               "the pending close/decision state is "
               "Keystore-wrapped",
               "a pre-import snapshot of the current "
               "encrypted document is written before an "
               "import replaces anything",
               "the app, Core, the Android app, the shipped "
               "NuGet packages (PDFsharp and the two "
               "Microsoft.Extensions abstractions packages it "
               "brings), the .NETCore and WindowsDesktop "
               "runtime packs and the apphost pack, which are "
               "not lock-file entries",
               "Microsoft.NET.ILLink.Tasks is a lock-file "
               "build tool, not shipped and not listed",
               "the third-party notices in "
               "`THIRD-PARTY-NOTICES.txt` are split by "
               "package: Part A covers the .NETCore runtime "
               "pack and the apphost pack, Part B the two "
               "Microsoft.Extensions abstractions packages, "
               "and Part C the WindowsDesktop runtime pack",
               "Importing a backup unlinks the AI provider",
               "the orphaned wrapped key alone does not "
               "restore the link",
               "import zeroes the stronger-lock setting: "
               "it never arrives switched on by itself",
               "bound to the exact provider and model you "
               "approved, to the full final destination "
               "URL the request is posted to, and to the "
               "payload version of what is sent",
               # Statements.
               "Non-secret form drafts are kept across a "
               "screen rebuild and process recreation "
               "where the platform restores form state; "
               "passphrases, AI keys and exit codes are "
               "never draft material",
               "Format, site entries and network "
               "transport follow one rule set on both "
               "platforms",
               # Statements.
               "On Android drafts are bounded (at most 64 entries, each "
               "text capped at 100,000 characters, at most 200,000 draft "
               "characters in the saved-state bundle)",
               "a stale tombstone never reverts newer work",
               "Android alarms are reconciled on the device from current "
               "state",
               "an echo split across reason "
               "strings with variable padding included",
               "calendar-week (Monday to Sunday) planned, completed, "
               "broken and missed counts",
               "patterns over the last 30 days",
               "payload shape or period-wording change counts as a "
               "payload change",
               "exactly one JSON object with only `decision`, "
               "`score` and `reasons`",
               "at most 10 reasons and each reason at most "
               "300 characters",
               "A non-final or filtered answer",
               "scrubber cuts provider text to 16,384 characters",
               "`signature` and `data` fields in any position in "
               "OpenAI-compatible, Anthropic and Gemini responses "
               "share one 16,384-character cap",
               "pending files move aside under `.precommit-` names",
               "deep template is stored as `مذاكرة عميقة`",
               "recovered missing template as `قالب محذوف`",
               "braced or parenthesised GUIDs print in lowercase "
               "hyphenated form",
               "a Gemini answer that is not one candidate with a final "
               "finish reason and text parts only",
               "counted in runes after NFC",
               "at least 12 UTF-16 units after NFC",
               "`severityScore` of 0.8 or more",
               "closed enumerated `IMAGE_*`",
               "at most 32",
               "three percent/HTML layers composed in any "
               "order, the reversed percent form, a Caesar rotation of "
               "the percent form, and an echo split across reason "
               "strings with variable padding included",
               "Finish and stop fields are "
               "judged in every spelling and position, and two forms "
               "whose final values differ refuse; the retrieval, "
               "grounding, filter and tool-result carriers refuse "
               "beside text as fields and as `type` values alike",
               "A consent recorded under the legacy spelling of "
               "the same destination -- host in any letter case, with "
               "or without the explicit default `:443` port -- matches "
               "the canonical destination it names",
               ):
    if phrase not in privacy:
        sys.exit(f"check-versions: PRIVACY.md lost {phrase!r}")
for path, phrases in (
        ("SECURITY.md", (
            "a pre-import snapshot of the current "
            "encrypted document is written first "
            "(`pre-import.bin`)",
            "Import zeroes `strongerLock`: a backup never "
            "switches the stronger lock on by itself",
            "Waiting state is encrypted, never plain "
            "text: on Android an export waiting to be "
            "written is stored only wrapped by the "
            "Keystore key in the v2 pending-export format",
            "a legacy plaintext pending file is invalid, "
            "deleted, and never written out, and the "
            "pending close/decision state is "
            "Keystore-wrapped",
            "Event times are non-decreasing in seq order "
            "on both platforms",
            "Deleting, disabling or editing a schedule "
            "rule cancels its future sessions as a recorded "
            "cancellation (`session_cancelled` with "
            "`reason=rule_changed`), never a silent "
            "deletion; today's due unstarted session "
            "detaches and becomes a missed record",
            "Exit codes are 8 ASCII characters from the "
            "alphabet `ABCDEFGHJKMNPQRSTUVWXYZ23456789`",
            "remaining rejection cooldown is max(wall, "
            "mono), capped at 20 minutes (1,200,000 ms)",
            "the phone always passes -- the dialer is "
            "never blocked, whatever the lists say",
            "system doors (Settings, installers, "
            "permission controllers and the other "
            "default-blocked packages) override the "
            "allowed list",
            "`sbom.spdx.json` listing the shipped "
            "components -- the app, Core, the Android "
            "app, the shipped NuGet packages (PDFsharp "
            "and the two Microsoft.Extensions "
            "abstractions packages it brings), the "
            ".NETCore and WindowsDesktop runtime packs "
            "and the apphost pack, which are not "
            "lock-file entries",
            "Microsoft.NET.ILLink.Tasks is a lock-file "
            "build tool, not shipped and not listed",
            "the third-party notices in "
            "`THIRD-PARTY-NOTICES.txt` are split by "
            "package: Part A covers the .NETCore runtime "
            "pack and the apphost pack, Part B the two "
            "Microsoft.Extensions abstractions packages, "
            "and Part C the WindowsDesktop runtime pack",
            "Access is owner-only: the build chmods the "
            "directory to 700 and both files to 600 on "
            "every build",
            "A setgid bit inherited from a parent "
            "directory may remain on the directory "
            "(showing as 2700), but it grants the group "
            "no access",
            "If the Android Keystore key is missing "
            "while wrapped data, backup, anchor or "
            "AI-key files remain, the app opens "
            "read-only, quarantines and overwrites "
            "nothing, and mints no new key over the "
            "evidence",
            "An anchor mismatch stays pending until the "
            "user acknowledges it on record",
            "acknowledgement never seals a broken chain",
            "a split echo with spaces or other "
            "separators between characters included",
            "The growth ceilings are record limits, not "
            "a memory promise",
            "the Android app does not request a larger "
            "heap",
            "unlinks the AI provider (settings and "
            "consent cleared)",
            "Consent is bound on both platforms to the "
            "exact provider and model approved, to the "
            "full final destination URL the request is "
            "posted to (the complete endpoint, not only "
            "the base URL), and to the payload version "
            "of what is sent",
            # Statements.
            "if the integrity-chain check finds a "
            "broken chain, no encrypted-backup export "
            "and no anchor seal proceeds while that "
            "finding stands",
            "while a gate stands, data migration, "
            "hosts changes and update-ready side "
            "effects wait for the user's explicit "
            "decision, except hosts and toast restore "
            "at shutdown",
            "a reissued code voids the old code at "
            "once and resets that request's recorded "
            "attempt count to zero; the new hash, expiry "
            "and zeroed count are saved before the new "
            "code is shown, and a failed save leaves the "
            "old code and its attempt count standing "
            "exactly as they were",
            "Attempts recorded before the reissue stay in "
            "the log but no longer count toward that "
            "request, and attempts against the new code "
            "count from zero, so one issued code carries "
            "at most 5 recorded attempts",
            # Statements.
            "A stale or superseded tombstone is purged quietly and "
            "never reverts newer work or revives a record from another "
            "document",
            "recorded once (`live_attempt=tombstone_write_failed`) and "
            "quarantined only after that record is saved",
            "two complete distinct datasets never merge on shape or "
            "marker alone, an orphan AI key is never resurrected into "
            "Local",
            "every byte outside the section is preserved exactly, a "
            "UTF-16 hosts file is refused",
            "A Gemini answer is one candidate only, at index 0 when an "
            "index is present",
            "a blocked or `HIGH` safety rating, a wrong-typed or "
            "unknown safety field, or a function, media, code or video "
            "part refuses the whole answer",
            "recovery at the next start is decided by what the target "
            "actually is, whichever phase the journal reached",
            "shape or age alone never deletes rollback files",
            # Statements.
            "then the raw form, then the decomposed form, so older "
            "backups still open whichever form is typed",
            "Creating a backup with a noncharacter in the "
            "passphrase is refused on both platforms",
            "No unknown keys ride a tombstone",
            "Access is judged in DACL order, exactly as the Windows "
            "access check walks it",
            "an orphan app-state alone never resurrects a deleted state",
            "a mapping outside the section that bypasses the block is "
            "reported beside the landed section",
            "A grounding, retrieval or error field beside valid text, "
            "in snake_case, camelCase or kebab-case spelling alike",
            "Response framing is exact: look-alike framing headers refuse",
            "A legacy journal carrying no old-file fingerprint never "
            "restores the unverified old file",
            "an echo split across reason strings, variable padding and a "
            "single-character final piece included, does not "
            "reassemble in the record",
            "tables are not the same rule in two spellings",
            "`emergency_bypass` appends only below 99,999",
            "an ordinary event below 99,984",
            "counts its length in runes on the NFC form alone",
            "at least 12 UTF-16 units after NFC",
            "built in one byte array and encrypted in place",
            "AES-GCM done as CTR plus GHASH",
            "Import decrypts through the platform `Cipher`",
            "converts a neutral line in place, keeping its time",
            "Import refuses a legacy event detail",
            "`Verify` also refuses a loose session id",
            "deny zeroes a grant only when it covers every "
            "principal",
            "OWNER RIGHTS is the owner alone, never write access "
            "for others",
            "moved marker alone never merges an app-state",
            "marker padded in its UTF-8 byte form, zero-width space included, is recognised",
            "`Inspect` outside-mapping verdict is the "
            "`HasOutsideMapping` verdict",
            "one SDDL string carrying owner, group, DACL",
            "squatted or over-held hosts mutex is a bounded "
            "`IoFailure`",
            "`severityScore` of 0.8 or more",
            "closed enumerated `IMAGE_*` categories",
            "strict single-member on both platforms",
            "at most 32",
            "re-verified by hash immediately before either is "
            "deleted",
            "the port is absent or 443",
            "Everyone deny does",
            "not cover Anonymous or NETWORK",
            "MAXIMUM_ALLOWED counts as the full danger",
            "migration-in-progress marker is bound to",
            "stay unmerged by decision",
            "giant tail is judged the same streaming and",
            "deleted through the same handle",
            "parent directory swapped before the handle is",
            "`CONIN$`, `CONOUT$`",
            "query-only redirect (`?x=1`)",
            "strict DEFLATE validator",
            "two forms whose final values differ "
            "conflict and refuse",
            "`retrievalResults`, "
            "`groundingResults`, `searchGrounding`, `sources`, "
            "`contentFilterResults`, `promptFilterResults`, "
            "`toolResults`, `functionResults`, `codeInterpreter`, "
            "`fileSearch`, `computerUse`, `mcpToolUse`) refuse "
            "beside text as fields and as `type` values alike",
            "strict opaque base64 in one alphabet only, standard or "
            "URL-safe, never mixed, with canonical pad bits and "
            "padding only completing a four-character quantum",
            "bounded at 16,384 characters under one cap for "
            "`signature` and `data` fields in any position in "
            "OpenAI-compatible, Anthropic and Gemini responses "
            "on Android and on Windows",
            "calendar-week (Monday to Sunday) aggregates and "
            "patterns over the last 30 days",
            "exactly one JSON object with only `decision`, "
            "`score` and `reasons`",
            "more than 10 reasons, or a reason longer than "
            "300 characters refuses",
            "A non-final or filtered answer refuses too",
            "provider text is cut to 16,384 characters",
            "Deduction codes are one set on both platforms",
            "`distraction_attempt`, `pause_overrun`, "
            "`break_return_late`",
            "deep template's canonical name is `مذاكرة عميقة`",
            "recovered missing template is `قالب محذوف`",
            "refuses a document past 4,500,000 total values",
            "bounded-heap regression for a near-ceiling document "
            "runs at 256 MiB",
            "move aside under `.precommit-` names",
            "default drive-root ACL's inherit-only Modify grant",
            "prints in the lowercase hyphenated form",
            "three percent/HTML layers composed in any "
            "order, the reversed percent form, a Caesar rotation of "
            "the percent form itself",
            "A 205 carries no chunked body and no nonzero length, "
            "and on the AI path a gzip body stands only as a valid "
            "empty gzip member",
            "a fragment or a scheme-like "
            "prefix without `//` refuses as written",
            "naming an AI provider as the "
            "feature is allowed, a generated or upcoming session is "
            "allowed, a public signing certificate passes while "
            "signing material refuses, a UTF-8 byte-order mark does "
            "not refuse, and a NUL byte or UTF-16/32 encoding "
            "refuses",
            )),
        ("CHANGELOG.md", (
            "one-time 8-character codes from an "
            "unambiguous alphabet (no `0`, `O`, `1`, `I` "
            "or `L`)",
            "a rejection cooldown whose remaining time is "
            "max(wall, mono), capped at 20 minutes "
            "(1,200,000 ms)",
            "the phone always passes and is never "
            "blocked, while system doors override the "
            "allowed list",
            "cancels its future sessions as a recorded "
            "cancellation (`session_cancelled`, "
            "`reason=rule_changed`)",
            "integrity-event times are non-decreasing "
            "in sequence order",
            "to the full final destination URL the "
            "request is posted to, and to the payload "
            "version of what is sent",
            "Import zeroes the stronger-lock setting, "
            "unlinks the AI provider (settings and "
            "consent cleared, key deletion attempted "
            "and reported if it fails), an Android "
            "pre-import snapshot is written before "
            "anything is replaced, and waiting "
            "export/decision state is stored encrypted",
            "A missing Android Keystore key with "
            "wrapped files present opens read-only with "
            "nothing quarantined, overwritten or "
            "re-keyed",
            "an anchor mismatch stays pending until "
            "acknowledged on record and is never "
            "sealed over a broken chain",
            "a split echo of the key separated "
            "character by character",
            "The growth ceilings bound the record, not "
            "the device heap",
            # Statements.
            "If the integrity-chain check finds a "
            "broken chain, no encrypted-backup export "
            "and no anchor seal proceeds while that "
            "finding stands",
            "a reissued code voids the old code at "
            "once, resets that request's recorded attempt "
            "count to zero, and is saved with the zeroed "
            "count before it is shown; a failed save "
            "leaves the old code and its attempt count "
            "standing",
            "Non-secret form drafts survive rebuild "
            "and recreation where the platform "
            "restores form state, and secrets are "
            "never draft material",
            "while a gate stands, data migration, "
            "hosts changes and update-ready side "
            "effects wait for an explicit decision",
            "Format, site entries and network "
            "transport follow one rule set on both "
            "platforms",
            "the heap question is composite across "
            "collections near their ceilings "
            "together",
            # Statements.
            "on Android drafts are bounded (at most 64 entries, each "
            "text capped at 100,000 characters)",
            "a stale tombstone never reverts newer work; a corrupt "
            "tombstone is recorded once and quarantined only after that "
            "record is saved",
            "A trusted in-call window that is small and unfocused "
            "passes like any window and hides nothing",
            "Android alarms are reconciled as a set, with a boundary "
            "wake eight days before a far session",
            "A template is refused on its composite total alone -- "
            "every focus block plus every break and pause over 10,080 "
            "minutes "
            "(one week)",
            "A Gemini answer is one candidate only with a final finish "
            "reason and text parts only, and an echo split across "
            "reason strings does not reassemble in the record",
            "two complete distinct datasets never merge and an orphan "
            "AI key is never resurrected into Local",
            "every byte outside the section is preserved exactly, and a "
            "UTF-16 hosts file is refused",
            # Statements.
            "serialised and parsed as UTF-8 bytes directly",
            "past scheduled sessions never consume the alarm cap",
            "The integrity reserve is two tables, Android by class "
            "and Windows per type",
            "no unknown keys ride a tombstone",
            "A grounding, retrieval or error field beside valid AI text "
            "refuses in any spelling",
            "access is judged in DACL order",
            "a legacy update journal never restores the unverified old "
            "file",
            "CI job timeouts are ceilings, not a promise "
            "of comfortable headroom",
            "recovery is decided by what the target actually is; shape "
            "or age alone never deletes rollback files",
            "Android 16/4/1/0 by class, Windows per type",
            "not one rule in two spellings",
            "converts a neutral line in place, keeping its time",
            "private-use, tag-plane and U+180B-U+180D/U+180F",
            "never `ª` or `²`",
            "`youtube².com` refuses, and the site key is "
            "idempotent",
            "folded spelling is not canonical and never travels "
            "in a backup",
            "legacy one opens on at least 12 UTF-16 units after "
            "NFC",
            "no port or 443",
            "`severityScore` of 0.8 or more",
            "strict single-member on both platforms",
            "separator run of at most 32 characters",
            "supplementary Unicode 16 tables",
            "OWNER RIGHTS is not write-others",
            "marker alone never merges an app-state",
            "joins Persian and Urdu letters and reverses "
            "presentation forms and Hebrew",
            "hash-reverified before deletion",
            "both mutexes carry a complete SDDL",
            "squatted hosts mutex is a bounded `IoFailure`, never "
            "an unlocked write",
            "encrypts in place (CTR plus GHASH, self-verified)",
            "import through the platform `Cipher`",
            "Patterns cover the last 30 days inclusive",
            "plannedMinutes clamped",
            "every Caesar shift 1-25",
            "alphanumeric skeleton",
            "strict single-member on both",
            "emergency event is stamped at endedAt",
            "MAXIMUM_ALLOWED is full danger",
            "stay unmerged by decision",
            "preserves ZWNJ and ZWJ",
            "verified and deleted through one",
            "two forms whose final values differ conflict and refuse, so `end_turn` "
            "beside `stop_sequence` is not one finished answer",
            "`retrievalResults`, `groundingResults`, "
            "`searchGrounding`, `sources`, `contentFilterResults`, "
            "`promptFilterResults`, `toolResults`, `functionResults`, "
            "`codeInterpreter`, `fileSearch`, `computerUse`, "
            "`mcpToolUse`) refuse beside text as fields and as "
            "`type` values alike",
            "strict base64 in one "
            "alphabet only, with canonical pad bits and padding only "
            "completing a four-character quantum, bounded at 16,384 "
            "characters under one cap for `signature` and `data` "
            "fields in any position in OpenAI-compatible, "
            "Anthropic and Gemini responses on Android and "
            "Windows",
            "calendar-week (Monday to Sunday) aggregates and "
            "patterns over the last 30 days",
            "exactly one JSON object with only `decision`, "
            "`score` and `reasons`",
            "at most 10 reasons and each reason at most "
            "300 characters",
            "Non-final or filtered provider answers refuse",
            "key scrubber cuts provider text to 16,384 characters",
            "Deduction codes are one set on both platforms, "
            "including `distraction_attempt` and "
            "`break_return_late`",
            "deep template's canonical name is `مذاكرة عميقة`",
            "recovered missing template is `قالب محذوف`",
            "braced or parenthesised GUID prints in lowercase "
            "hyphenated form",
            "refuses past 4,500,000 total values",
            "bounded-heap regression runs at 256 MiB",
            "pending files move aside under `.precommit-` names",
            "default drive-root inherit-only Modify ACL does not "
            "by itself gate",
            "three percent/HTML layers in "
            "any order, the reversed percent form, a Caesar rotation "
            "of the percent form itself",
            "A 205 carries no chunked body and no "
            "nonzero length",
            "a redirect fragment "
            "or a scheme-like prefix without `//` refuses as "
            "written",
            "A braced or parenthesised GUID, hyphenated or "
            "bare, joins its record and normalises on import and "
            "export",
            "whose counters, scores, outcome and "
            "emergency flag are zeroed",
            "planned "
            "start plus planned minutes at or before the 2100 "
            "ceiling",
            "An app entry with an unassigned code point, a "
            "name control, a private-use or tag character, or a lone "
            "surrogate refuses",
            "truncation keeps prepend chains and virama conjuncts "
            "whole",
            "an Mn mark of combining class 0 never composes over an "
            "intervening mark, and the Unicode 16 tables name Mc "
            "and Me as they are",
            "A tombstone tail written against "
            "another base is stale, not corrupt; export detaches a "
            "duplicated terminal event past the first and re-chains "
            "the copy",
            "Authenticated Users deny does not cover the built-in "
            "Guest (`-501`) account, higher ancestors are judged "
            "for replacement rights, and a null DACL or a named "
            "writer on the owner marker makes it untrustworthy",
            "an orphan hosts END marker and a 70,000-character padding "
            "tail on an exact section line judge the same streaming "
            "and in memory",
            "the PDF keeps both vowel marks around a "
            "deleted tatweel and shapes U+0671 and U+06C2",
            "the "
            "migration marker is rewritten for a newly intended "
            "file and deleted only when every intended file has "
            "landed with no rename pending",
            "a backup ciphertext "
            "shorter than the tag refuses before the KDF runs",
            "stale rollback files are deleted through a verified "
            "handle, with the weaker off-Windows proof stated",
            "naming an AI provider as the feature is allowed, a "
            "generated or upcoming session is allowed, a public "
            "signing certificate passes while signing material "
            "refuses, a UTF-8 byte-order mark does not refuse, and a "
            "NUL byte or UTF-16/32 encoding refuses",
            )),
        ("CONTRIBUTING.md", (
            "on Android the phone always passes: the "
            "dialer is never blocked, whatever the lists "
            "say",))):
    text = re.sub(r"\s+", " ", read(path))
    for phrase in phrases:
        if phrase not in text:
            sys.exit(f"check-versions: {path} lost {phrase!r}")
# Tree hygiene, stated where builders read it: LF-only
# text apart from the generated notices, no internal
# planning material at any depth, no authorship credit
# or unpublished-feature claim in source comments, and
# CI timeouts as ceilings with the release-assembly job
# the longest. Deleting the statement fails here, the
# same way breaking the rule fails below.
for path, phrases in (
        ("README.md", (
            "text files are LF only",
            "internal planning material is not part of "
            "the tree at any depth",
            "source comments carry no authorship credit "
            "for an AI tool and no unpublished-feature "
            "claims",
            "CI job timeouts are ceilings, not targets",
            "release-assembly job carries the longest "
            "one (45 minutes)",
            "That 45 minutes is a ceiling, not a promise "
            "of comfortable headroom",
            "the mutation suite alone takes a large "
            "share of it")),
        ("SECURITY.md", (
            "Text files in the tree are LF only",
            "internal planning material is not part of "
            "the tree at any depth",
            "CI job timeouts are ceilings, not targets",
            "release-assembly job the longest at "
            "45 minutes",
            "That 45 minutes is a ceiling, not a promise "
            "of comfortable headroom",
            "the mutation suite alone takes a large "
            "share of it")),
        ("CONTRIBUTING.md", (
            "Keep text files LF only (the generated "
            "`THIRD-PARTY-NOTICES.txt` alone keeps the "
            "CRLF bytes",
            "keep source comments free of authorship "
            "credit for an AI tool")),
        ("README.ar.md", (
            "الملفات النصية بنهايات LF فقط",
            "ومواد التخطيط الداخلي ليست جزءًا من الشجرة "
            "في أي عمق",
            "وتعليقات المصدر لا تحمل نسبة تأليف لأداة "
            "ذكاء اصطناعي ولا ادعاءات ميزات غير منشورة",
            "ومهل مهام CI سقوف لا أهداف",
            "وهذه الدقائق الخمس والأربعون سقف لا وعد "
            "بهامش مريح",
            "اختبارات الطفرات وحدها تأخذ حصة كبيرة "
            "منها"))):
    text = re.sub(r"\s+", " ", read(path))
    for phrase in phrases:
        if phrase not in text:
            sys.exit(f"check-versions: {path} lost {phrase!r}")
# The unified transport and evaluator decisions, stated
# where readers look for them: strict site entries, the
# remaining cooldown as max(wall, mono) capped at 20
# minutes (1,200,000 ms), advice truncated at 4,000 rather
# than refused, any interim 1xx response refusing outright
# with no re-send of the request, a strict Content-Type on
# every final status, update downloads under identity
# encoding only, a `signature` or `data` field judged
# in any position under the 16,384 cap, and the canonical
# template names. Deleting a statement fails here the same
# way breaking the rule would.
for path, phrases in (
        ("docs/SPEC.md", (
            "A site entry is strict on both platforms",
            "20 minutes is the maximum",
            "remaining cooldown is max(wall, mono)",
            "capped at 20 minutes (1,200,000 ms)",
            "Advice text is truncated at 4,000",
            "never refused for length alone",
            "Any interim 1xx response on the AI path refuses "
            "outright on both platforms",
            "the request is never re-sent for a following head "
            "or on another address",
            "on every final status -- 204, 205 and 304 "
            "included",
            "update downloads take identity encoding only",
            "The `Content-Type` is strict: exactly one "
            "canonical header",
            "only an optional `charset=utf-8` parameter",
            "a `signature` or `data` field in any other "
            "position",
            "under their canonical names")),
        ("README.md", (
            "Site entries are strict",
            "never more than that 20-minute maximum",
            "remaining cooldown is max(wall, mono), capped at "
            "20 minutes (1,200,000 ms)",
            "Advice text is truncated at 4,000 characters",
            "never refused for length alone",
            "any interim 1xx response on the AI path refuses "
            "outright on both platforms",
            "the request is never re-sent for a following head "
            "or on another address",
            "204, 205 and 304 included",
            "Update downloads take identity encoding only",
            "the `Content-Type` is strict: exactly one "
            "canonical header",
            "only an optional `charset=utf-8` parameter",
            "A `signature` or `data` field in any position",
            "template's canonical stored name is")),
        ("SECURITY.md", (
            "remaining rejection cooldown is max(wall, mono), "
            "capped at 20 minutes (1,200,000 ms)",
            "any interim 1xx response on the AI path refuses "
            "outright on both platforms",
            "the request is never re-sent for a following head "
            "or on another address",
            "204, 205 and 304 included",
            "Update downloads take identity encoding only",
            "the `Content-Type` is strict -- exactly one "
            "canonical header",
            "only an optional `charset=utf-8` parameter",
            "a `signature` or `data` field in any other "
            "position")),
        ("README.ar.md", (
            "متبقّيها max(wall, mono)",
            "بسقف 20 دقيقة (1,200,000 ms)",
            "نص النصيحة يُقص عند 4,000 حرف",
            "ولا يُرفض لطوله وحده",
            "أي رد 1xx مؤقت في مسار الذكاء يُرفض فورًا في "
            "المنصتين ولا يُعاد إرسال الطلب أبدًا",
            "و204 و205 و304 مشمولة",
            "وتنزيلات التحديث بترميز identity وحده",
            "`Content-Type` صارم: ترويسة قانونية واحدة بالضبط",
            "بمعامل اختياري وحيد `charset=utf-8`",
            "حقل `signature` أو `data` في أي موضع")),
        ("PRIVACY.md", (
            "`signature` and `data` fields in any position",
            "share one 16,384-character cap")),
        ("CHANGELOG.md", (
            "Site entries are strict bare canonical domains",
            "remaining rejection cooldown is max(wall, mono), "
            "capped at 20 minutes (1,200,000 ms)",
            "advice text is truncated at 4,000 characters "
            "rather than refused for length",
            "any interim 1xx response on the AI path refuses "
            "outright and the request is never re-sent",
            "update downloads take identity encoding only and "
            "refuse any gzip body, empty or not",
            "the `Content-Type` is strict -- exactly one "
            "canonical header",
            "only an optional `charset=utf-8` parameter",
            "a `signature` or `data` field in any position",
            "bounded at 16,384 characters"))):
    text = re.sub(r"\s+", " ", read(path))
    for phrase in phrases:
        if phrase not in text:
            sys.exit(f"check-versions: {path} lost {phrase!r}; "
                     "the unified decisions are stated in "
                     "the documents, not only in code")
# The AI connection is opened to a checked address and the
# name is not resolved again at connect time; the old
# re-resolution residual wording must not creep back into any
# document, and the advice aggregates are named field by
# field where consent and privacy are described.
for path in ("SECURITY.md", "PRIVACY.md", "README.md"):
    text = re.sub(r"\s+", " ", read(path))
    if "opened to an address that passed" not in text or \
            "not resolved again" not in text:
        sys.exit(f"check-versions: {path} must state that the "
                 "AI connection is opened to a checked address "
                 "and the name is not resolved again")
for path in ("PRIVACY.md", "docs/SPEC.md"):
    text = re.sub(r"\s+", " ", read(path))
    for phrase in ("planned, completed, broken and missed",
                   "focus minutes", "distraction attempts",
                   "average focus and integrity"):
        if phrase not in text:
            sys.exit(f"check-versions: {path} must name the "
                     f"advice aggregates field by field; lost "
                     f"{phrase!r}")
for path in md_paths + txt_paths:
    text = re.sub(r"\s+", " ", read(path))
    if "flips between check and connect" in text or \
            "re-resolves the name when connecting" in text or \
            "تنقلب بين الفحص والاتصال" in text:
        sys.exit(f"check-versions: {path} still states the "
                 "superseded DNS re-resolution residual; the "
                 "AI socket is opened to a checked address")

# Public documents describe what is released, in plain terms:
# no future dates or dated plans, and no absolute or
# unpublished-feature claims, in any wording -- English or
# Arabic, synonyms included. The one future date allowed is
# the record-timestamp bound the spec states as a technical
# limit, in that exact sentence.
today = datetime.date.today()
MONTHS = {name: i + 1 for i, name in enumerate(
    ("January", "February", "March", "April", "May", "June",
     "July", "August", "September", "October", "November",
     "December"))}
MONTHS.update({name: i + 1 for i, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug",
     "Sep", "Sept", "Oct", "Nov", "Dec"))})
# Arabic month names, in the normalised spelling normalize_doc
# produces (hamza forms folded, ة written ه).
ARABIC_MONTHS = {
    "يناير": 1, "فبراير": 2, "مارس": 3, "ابريل": 4, "مايو": 5,
    "يونيو": 6, "يوليو": 7, "اغسطس": 8, "سبتمبر": 9,
    "اكتوبر": 10, "نوفمبر": 11, "ديسمبر": 12,
    "كانون الثاني": 1, "شباط": 2, "اذار": 3, "نيسان": 4,
    "ايار": 5, "حزيران": 6, "تموز": 7, "اب": 8, "ايلول": 9,
    "تشرين الاول": 10, "تشرين الثاني": 11, "كانون الاول": 12,
}
_normalize_cache = {}
def normalize_doc(text):
    cache_key = (len(text), hash(text))
    if cache_key in _normalize_cache:
        return _normalize_cache[cache_key]
    result = _normalize_doc(text)
    _normalize_cache[cache_key] = result
    return result
def _normalize_doc(text):
    # Arabic-Indic and Eastern Arabic digits to ASCII, Arabic
    # diacritics and tatweel dropped, hamza/ة/ى folded, and
    # invisible format characters (zero-width space/joiners,
    # bidi controls, soft hyphen, word joiner, BOM) dropped,
    # so a claim or date cannot hide behind spelling variants
    # or a zero-width character inside a keyword.
    text = unicodedata.normalize("NFKC", text)
    digits = {0x660 + i: str(i) for i in range(10)}
    digits.update({0x6F0 + i: str(i) for i in range(10)})
    text = text.translate(digits)
    text = re.sub(r"[\u064b-\u0652\u0640]", "", text)
    text = re.sub(
        "[\u00ad\u034f\u061c\u180e\u200b-\u200f"
        "\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]",
        "", text)
    for source, target in (("إ", "ا"), ("أ", "ا"), ("آ", "ا"),
                           ("ة", "ه"), ("ى", "ي"), ("٪", "%")):
        text = text.replace(source, target)
    return text
def despace_letters(text):
    # A run of single letters separated by a space, dot or
    # hyphen is the same word with its letters spaced out;
    # join the run so the claim patterns judge the word.
    # Ordinary spaced initials join too, which only matters
    # if they spell a refused claim.
    return re.sub(
        r"(?<![A-Za-z\u0600-\u06ff])"
        r"[A-Za-z\u0600-\u06ff]"
        r"(?:[ .-][A-Za-z\u0600-\u06ff]){2,}"
        r"(?![A-Za-z\u0600-\u06ff])",
        lambda m: re.sub(r"[ .-]", "", m.group(0)), text)
# Claim phrases with every space removed, for the fully
# spaced-out spelling where even the word gaps are single
# spaces and joining the run merges the whole phrase.
# Ordinary generated sessions, a report generated on
# open, an upcoming session and a provider named as a
# linked feature contain none of these.
SQUEEZED_CLAIMS = (
    "generatedbyai", "writtenbyai", "authoredbyai",
    "createdbyai", "generatedbyanai", "writtenbyanai",
    "aigenerated", "aiwritten", "automaticallygenerated",
    "generatedautomatically", "machinegenerated",
    "comingsoon", "nextrelease", "upcomingrelease",
    "nextversion", "upcomingfeatures", "aiauthor",
    "authorai", "poweredbyai", "credittoai",
    "inthepipeline", "earlyaccess", "waitlist")
def squeezed_claim(flat):
    squeezed = flat.lower().replace(" ", "")
    return any(phrase in squeezed
               for phrase in SQUEEZED_CLAIMS)

# Contradictory restatements must not creep into any document:
# the old 30-second AI deadline, the old 63 MiB save cap, a
# SHA256SUMS.txt that does not count, an absent draft flag
# refused, or a non-default port dropped from the canonical
# form. Each is banned in every wording, Arabic included.
CONTRADICTIONS = [
    r"\b30\s*(?:s|sec|secs|second|seconds)\b",
    r"\b30-second\b", r"30\s*ثانيه", r"ثلاثين ثانيه",
    r"\b63\s*MiB\b", r"63\s*ميبي",
    r"SHA256SUMS\.txt`?\s+(?:does not count|is refused|"
    r"is ignored|is not counted|doesn't count)",
    r"only\s+`?SHA256SUMS`?\s+counts",
    r"named exactly\s+`SHA256SUMS`(?!\s+(?:or\b|او))",
    r"SHA256SUMS\.txt[^.]{0,24}(?:لا يحسب|لا يعد)",
    r"absent\s+`?draft`?[^.]{0,60}(?:refused|rejected|"
    r"required|must be present)",
    r"`?draft`?\s+flag is required",
    r"(?:غياب|غياب علم)\s+`?draft`?[^.]{0,40}(?:يرفض|مرفوض)",
    r"non-default port[^.]{0,40}(?:dropped|omitted|stripped|"
    r"removed)",
    r"\bport is (?:dropped|stripped|removed)\b",
    r"canonical form carries no port",
    r"no port in the canonical form",
    r"(?:يحذف|يسقط|يحذف)\s+المنفذ",
    r"المنفذ\s+(?:يحذف|يسقط|محذوف)",
    # The SBOM list must not call every lock entry shipped:
    # ILLink is a lock-file build tool and the runtime/host
    # packs are not lock entries at all.
    r"the Android app, the locked NuGet packages",
    r"حزم NuGet المقفلة وحزم بيئة",
    # A reissue zeroes that request's attempt count; the old
    # no-reset rule must not creep back in any document.
    # The log-limit refusal ("the code is not reissued and
    # attempts are not reset") is a different statement and
    # stays legal: these patterns name the reissue itself
    # as the thing that does not reset.
    r"reissu\w*\s+(?:does not|doesn't|never)\s+reset",
    r"reissued code\s+(?:does not|doesn't|never)\s+reset",
    r"attempt count is not reset by (?:a |the )?reissue",
    r"اعاده الاصدار لا تصفر",
    r"لا تصفر (?:عدد )?المحاولات",
    # The mutation suite runs last in the
    # release-assembly job, after both platform
    # builds and the release assembly; a document
    # that puts it before either platform build
    # contradicts the workflow.
    r"mutation suite[^.]{0,60}before either platform",
    r"mutation[^.]{0,40}before (?:either|any) platform "
    r"(?:is )?built",
    r"الطفرات[^.]{0,40}قبل بناء اي منصه",
    # The Windows EXE is not Authenticode-signed and no
    # official download is on offer today: a document that
    # claims either, in English or Arabic, contradicts the
    # release state. The honest negations the documents
    # carry ("not Authenticode-signed", the Arabic
    # equivalent, "cannot update over the official APK")
    # do not match.
    r"(?<!not )(?<!never )(?<!no )authenticode[- ]signed",
    r"signed with authenticode",
    r"authenticode signature (?:is|was) "
    r"(?:present|valid|verified|in place)",
    r"(?<!غير )موقع ب ?authenticode",
    r"توقيع authenticode (?:موجود|صالح|متحقق)",
    r"official download (?:is )?"
    r"(?:available|ready|live|here)",
    r"download (?:the )?(?:official )?"
    r"(?:release|build|apk|exe|app) (?:today|now)",
    r"download (?:it )?(?:officially )?(?:today|now)\b",
    r"available for (?:official )?download (?:today|now)",
    r"التنزيل الرسمي (?:متاح|جاهز)",
    r"تنزيل رسمي (?:اليوم|الان)",
    r"(?:حمل|نزل) (?:الاصدار )?الرسمي (?:اليوم|الان)",
    # The licence and the local-only shape, in synonymous
    # wording: free commercial use, resale for a fee, a
    # required account, cloud sync, advertising or
    # telemetry. The honest negations the documents carry
    # ("no account, no ads, no tracking", "commercial use
    # or resale needs prior written permission") match
    # none of these affirmative forms.
    r"free for (?:commercial|business) use",
    r"\b(?:commercial|business) use (?:is )?"
    r"(?:free|at no cost|without charge|costs nothing)",
    r"use (?:it |this )?(?:commercially|in your business) "
    r"(?:for free|at no cost|without permission)",
    r"(?:sell|resell|redistribute|sublicense) (?:it )?"
    r"(?:for a fee|for money|at a price)",
    r"charge (?:money|a fee) for (?:it|this|the app|"
    r"the software)",
    r"no permission (?:is )?(?:needed|required) for "
    r"(?:commercial|business|resale)",
    r"moneti[sz]e (?:it|this|the app|the software)",
    # The same grant in its other synonymous forms: a
    # welcome commercial deployment, selling copies
    # allowed, a paid product, profit use, charging
    # customers, and the Arabic equivalents.
    r"commercial (?:use|deployment|exploitation) is "
    r"(?:welcome|encouraged|allowed|permitted|included)",
    r"(?:selling|reselling|redistributing) "
    r"(?:it |this |copies )?(?:is )?"
    r"(?:allowed|permitted|welcome|encouraged)",
    r"you (?:may|can|are (?:allowed|permitted|"
    r"authori[sz]ed) to) (?:sell|resell|charge|"
    r"commercially exploit)",
    r"use (?:it|this) in (?:a |your )?(?:paid|"
    r"commercial) (?:product|service|offering)",
    r"(?:businesses|companies) may use (?:it|this) "
    r"for profit",
    r"for[- ]profit use is (?:allowed|permitted|"
    r"welcome|free)",
    r"charge customers for (?:it|this|the app|"
    r"the software)",
    r"a commercial licen[cs]e is (?:included|granted)",
    r"يسمح بالاستغلال التجاري",
    r"البيع مسموح|يجوز بيعه|اعاده البيع مسموحه",
    r"يمكن استخدامه في منتج مدفوع",
    r"الاستخدام الربحي مسموح|استخدام تجاري مرحب به",
    r"(?:an )?account is (?:required|needed|mandatory)",
    r"(?:you )?(?:must|need to|have to) (?:create|make|"
    r"register) an account",
    r"sign[- ]?up is (?:required|mandatory)",
    r"syncs? (?:your data )?to (?:the |our )?cloud",
    r"cloud sync(?:hronisation|hronization)? is "
    r"(?:included|built in|enabled)",
    r"uploads? your data to (?:our|the) (?:server|cloud)",
    r"(?:contains|includes|shows) (?:ads|advertising|"
    r"advertisements)",
    r"telemetry is (?:collected|sent|enabled)",
    r"collects? (?:usage )?(?:analytics|telemetry) "
    r"(?:data )?(?:from|about) you",
    r"مجاني للاستخدام التجاري",
    r"الاستخدام التجاري مجاني",
    r"يمكنك (?:بيعه|اعاده بيعه|استخدامه تجاريا)",
    r"يسمح (?:بالبيع|باعاده البيع|بالاستخدام التجاري)",
    r"حساب (?:مطلوب|الزامي)",
    r"يتطلب (?:انشاء )?حساب",
    r"مزامنه سحابيه",
    r"يرفع بياناتك الي",
    r"يحتوي علي (?:اعلانات|دعايه)",
    r"يجمع بيانات (?:التتبع|الاستخدام) عنك",
]
def _leading_literal(fragment):
    # The literal word a pattern fragment must start
    # with, or None when it can start with anything.
    # An optional group is skipped, a quantified last
    # letter is dropped, and an alternation yields one
    # literal per branch.
    while True:
        if fragment.startswith(r"\b"):
            fragment = fragment[2:]
        elif fragment.startswith("(?i)"):
            fragment = fragment[4:]
        elif fragment.startswith("(?:"):
            depth = 0
            end = None
            index = 0
            while index < len(fragment):
                ch = fragment[index]
                if ch == "\\":
                    index += 1
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        end = index
                        break
                index += 1
            if end is None:
                return None
            if fragment[end + 1:end + 2] == "?":
                fragment = fragment[end + 2:]
                continue
            inner = fragment[3:end]
            branches = []
            depth = 0
            start = 0
            index = 0
            while index < len(inner):
                ch = inner[index]
                if ch == "\\":
                    index += 1
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                elif ch == "|" and depth == 0:
                    branches.append(inner[start:index])
                    start = index + 1
                index += 1
            branches.append(inner[start:])
            literals = []
            for branch in branches:
                found = _leading_literal(branch)
                if not found:
                    return None
                literals.extend(found)
            return tuple(literals)
        else:
            break
    match = re.match(
        r"[A-Za-z\u0600-\u06ff][A-Za-z0-9\u0600-\u06ff_-]*",
        fragment)
    if not match:
        return None
    word = match.group(0)
    if fragment[match.end():match.end() + 1] in ("?", "*"):
        word = word[:-1]
    if len(word) < 2:
        return None
    return (word.lower(),)
def compile_patterns(patterns, flags=0):
    # Each pattern with the literal word or words it
    # cannot match without, so a document that does
    # not contain the word skips the search. A pattern
    # with no such literal always runs.
    return [(re.compile(pattern, flags),
             _leading_literal(pattern))
            for pattern in patterns]
def _literal_present(literal, lowered):
    if len(literal) > 3:
        return literal in lowered
    # A short literal counts at a word start, not
    # inside an ordinary longer word: the actor word
    # inside a longer word is not the actor, but a
    # token prefix (gh, eyJ) is followed by more token
    # characters by construction, so no trailing
    # boundary is required -- the pattern itself
    # decides whether the shape is really there.
    # Occurrences are walked with str.find, not a
    # lookbehind search: the lookbehind form rescans
    # every position of a large file for each short
    # literal, which dominated this guard's running
    # time, while find jumps between occurrences.
    start = 0
    while True:
        found_at = lowered.find(literal, start)
        if found_at < 0:
            return False
        if found_at == 0 or not (
                "a" <= lowered[found_at - 1] <= "z"
                or "0" <= lowered[found_at - 1] <= "9"):
            return True
        start = found_at + 1
def _literal_present_cached(literal, lowered, cache):
    if literal not in cache:
        cache[literal] = _literal_present(literal, lowered)
    return cache[literal]
def pattern_search(entry, text, lowered=None, cache=None):
    pattern, literals = entry
    if literals:
        if lowered is None:
            lowered = text.lower()
        present = False
        for literal in literals:
            if cache is not None and literal in cache:
                found = cache[literal]
            else:
                found = _literal_present(literal, lowered)
                if cache is not None:
                    cache[literal] = found
            if found:
                present = True
                break
        if not present:
            return None
    return pattern.search(text)
CONTRADICTIONS = compile_patterns(CONTRADICTIONS, re.I)
for path in md_paths + txt_paths:
    if path in ("LICENSE", "NOTICE"):
        # The licence texts are judged by their own
        # semantic section below, whose refusal names
        # the grant; the document contradictions here
        # would only mask that verdict with a generic
        # one.
        continue
    doc_flat = re.sub(r"\s+", " ", normalize_doc(read(path)))
    doc_lower = doc_flat.lower()
    for entry in CONTRADICTIONS:
        if pattern_search(entry, doc_flat, doc_lower):
            pattern = entry[0]
            sys.exit(f"check-versions: {path} states a "
                     f"contradictory rule matching {pattern!r}; "
                     "the unified values are 45 seconds, "
                     "71 MiB, SHA256SUMS.txt counts, an absent "
                     "draft flag counts as false, a "
                     "non-default port stays, and a reissue "
                     "zeroes that request's attempt count")
ABSOLUTE_CLAIMS = [
    r"\bguarantee[ds]?\b", r"\bguaranteeing\b",
    r"\bguaranteed (?:protection|safety|security)\b",
    r"\b100\s*(?:%|percent|per cent)\s*"
    r"(?:effective|secure|safe|reliable|accurate|protection)\b",
    r"\bimpossible to (?:bypass|break|circumvent|hack|defeat|escape)\b",
    r"\b(?:unbreakable|foolproof|tamper-proof|hack-proof|"
    r"bypass-proof|risk-free|unhackable|impenetrable|"
    r"bulletproof|failsafe|fail-safe)\b",
    r"\b(?:fully|completely|perfectly|totally|absolutely|"
    r"entirely|wholly) (?:secure|safe|protected)\b",
    r"\b(?:zero|no)[ -]risk\b",
    r"\bnever fails\b", r"\balways works\b",
    r"\bworks every time\b",
    r"\bprevents all (?:attacks|bypasses|tampering)\b",
    r"\b(?:best-in-class|world-class|industry-leading|"
    r"state-of-the-art|state of the art|military-grade|"
    r"military grade|bank-grade|bank grade)\b",
    r"\bcoming soon\b", r"\bwill be released\b",
    r"\bon the horizon\b", r"\bdown the road\b",
    r"\b(?:launching|arriving|shipping|landing) soon\b",
    r"\brelease date\b", r"\bupcoming (?:release|version|feature)\b",
    r"\bin the next (?:version|release)\b", r"\broadmap\b",
    # The next release in its other spellings: a bare
    # next/upcoming/following/forthcoming release, version,
    # update or build, and the Arabic definite form. An
    # upcoming or next session is the record's own future
    # and does not match.
    r"\b(?:next|upcoming|following|forthcoming|later|subsequent) "
    r"(?:release|version|update|build)\b",
    r"\b(?:release|version|update) to come\b",
    r"(?:ال)?(?:اصدار|نسخه|تحديث) "
    r"(?:القادم|المقبل|التالي|اللاحق)",
    r"\bplanned (?:feature|release|version)\b",
    r"\bfuture (?:update|version|release|feature)s?\b",
    r"\b(?:cannot|can not|can't|can never|never can) be "
    r"(?:bypassed|broken|circumvented|defeated|escaped|hacked)\b",
    r"\b(?:invulnerable|unbreachable|unbeatable|ironclad|"
    r"crash-proof|bug-free|vulnerability-free)\b",
    r"\bnever (?:crashes|fails|breaks|goes down)\b",
    r"\bwill never (?:crash|fail|break|go down)\b",
    r"\bcan(?:not|'t) crash\b", r"\bflawless\b",
    r"\b(?:perfect|total|complete|absolute) "
    r"(?:security|protection|safety)\b",
    r"\b100\s*(?:%|percent|per cent)\s*"
    r"(?:protected|crash-free|uptime)\b",
    r"\b(?:zero|no) (?:downtime|crashes|failures|"
    r"vulnerabilities)\b",
    r"\b(?:tamperproof|hackproof|escape-proof|"
    r"bullet proof|enterprise-grade|bank-level|"
    r"best in class|world class|industry leading)\b",
    r"\bno way around (?:it|the blocking)\b",
    r"\bguaranteed to work\b", r"\bwill always work\b",
    r"\bnever lets you down\b",
    r"\bno vulnerabilities\b",
    r"\b(?:available|arriving|launching|shipping) "
    r"(?:soon|shortly)\b",
    r"\bsoon available\b",
    r"\b(?:planned|scheduled) for release\b",
    r"\bexpected release\b",
    r"\bwill ship\b", r"\bnext major release\b",
    r"\bin development and (?:will|to) (?:ship|release)\b",
    # Future plans in wide wording, not only dated ones:
    # intending, planning or promising to add, ship or
    # support something is an unpublished-feature claim
    # however it is phrased.
    r"\b(?:we|i) (?:plan|intend|aim|hope|expect) to\b",
    r"\b(?:planning|planned|intending|aiming) to "
    r"(?:add|ship|release|introduce|support|implement|"
    r"bring|launch|offer|provide)\b",
    r"\bwill (?:add|ship|release|introduce|support|"
    r"implement|bring|launch|include|offer|provide|gain)\b",
    r"\b(?:coming|arriving) (?:in|with) (?:the )?"
    r"(?:next|a future|an upcoming|a later)\b",
    r"\bin (?:a |the )?(?:future|later|next) "
    r"(?:version|release|update)\b",
    r"\b(?:future|upcoming|planned|next) "
    r"(?:features?|improvements?|enhancements?)\b",
    r"\bplanned (?:release|version)\b",
    r"\bnot yet (?:available|implemented|supported|"
    r"released|shipped)\b",
    r"\b(?:under|in) (?:active )?development\b",
    r"\bwork in progress\b", r"\bWIP\b",
    r"\beventually\b", r"\bsomeday\b",
    r"\bstay tuned\b", r"\bwatch this space\b",
    r"\bto be (?:added|released|implemented|"
    r"announced|shipped)\b",
    r"\b(?:plans?|roadmap) (?:for|to)\b",
    r"\bnext steps? (?:is|are|will)\b",
    # Arabic future plans, normalised spelling: adding,
    # launching, supporting or intending later, work in
    # progress, and not-yet-available forms. The record's
    # own coming sessions (جلساتها القادمة) stay legal.
    r"(?:سنضيف|سنطلق|سنصدر|سننشر|سندعم|سنوفر|سنقدم)",
    r"(?:نخطط|ننوي|نعتزم|نهدف) (?:ل|الى|إلى)?",
    r"خطط مستقبليه", r"اعمال مستقبليه",
    r"في (?:اصدار|نسخه|تحديث) (?:لاحق|قادم|مقبل)",
    r"(?:تحديث|ميزه|اصدار) (?:لاحق|قادم|مقبل|مستقبلي)",
    r"سيتم (?:اضافه|اطلاق|اصدار|نشر|دعم)",
    r"(?:سيضاف|ستضاف|يضاف لاحقا|تضاف لاحقا)",
    r"قيد التطوير", r"لم (?:يصدر|يطلق|يتوفر) بعد",
    r"غير متاح بعد", r"في المستقبل (?:سن|سي|سوف)",
    r"لاحقا (?:سن|سيتم|سيضاف)",
    r"(?:في|علي) الافق",
    r"(?:سياتي|ستاتي|سيصل|ستصل|ياتي|تاتي)[^.]{0,24}لاحقا",
    # Arabic, in normalised spelling. Narrow on purpose: the
    # honest negations the documents carry ("a backup never
    # carries...", "the local engine always runs", Arabic
    # equivalents) must not trip these.
    r"مضمون", r"امن تماما", r"امن كليا", r"امان كامل",
    r"امان مطلق", r"حمايه كامله", r"حمايه مطلقه",
    r"حمايه تامه", r"لا يمكن (?:تجاوز|اختراق|كسر)",
    r"مستحيل (?:الاختراق|التجاوز|الكسر)",
    r"منيع", r"حصين تماما", r"لا يقهر", r"لا يخترق",
    r"لا يكسر", r"غير قابل (?:للاختراق|للكسر|للتجاوز)",
    r"لن (?:يتعطل|ينهار|يفشل)", r"لا يتعطل",
    r"مستحيل (?:التعطل|الانهيار)",
    r"(?:امن|محمي) مطلقا", r"محمي تماما", r"محمي كليا",
    r"صفر مخاطر", r"بلا مخاطر", r"بدون مخاطر",
    r"قادم قريبا", r"سيصدر قريبا", r"يصل قريبا",
    r"في الاصدار (?:القادم|المقبل|التالي)",
    r"تحديث (?:قادم|مستقبلي)", r"ميزه قادمه",
    r"خارطه الطريق", r"الافضل امانا", r"الاقوي امانا",
    r"حمايه 100\s*%", r"100\s*%\s*امن", r"امن 100\s*%",
    r"لا تخترق", r"مستحيل تجاوزها", r"ضمان كامل",
    r"حمايه قصوي", r"اقصي حمايه", r"لا يمكن الالتفاف",
    r"سيتوفر قريبا", r"قريبا جدا", r"تحديث مقبل",
    r"ميزه مستقبليه", r"خطه الطريق",
    r"امن مائه بالمائه", r"حمايه مائه بالمائه",
    # Unpublished work in its other idioms: in the
    # pipeline or the works, on its way, around the
    # corner, in due course, at a later date, being
    # prepared or worked on, more to follow, a waitlist
    # or early access, and the passive will-be forms.
    # A session, a load, a grant or a reminder in the
    # future is the record's own and matches none.
    r"\bin the (?:pipeline|works)\b",
    r"\bon (?:its|the) way\b[^.]{0,24}"
    r"\b(?:feature|update|release|version|sync|mode)\b",
    r"\b(?:feature|update|release|version|sync|mode)\b"
    r"[^.]{0,24}\bon (?:its|the) way\b",
    r"\bjust around the corner\b",
    r"\bin due course\b",
    r"\bat a later (?:date|stage)\b",
    r"\bfor a later (?:date|release|version)\b",
    r"\bin the near future\b",
    r"\bnear[- ]term (?:plans?|features?|work)\b",
    r"\blong[- ]term (?:plans?|features?|roadmap)\b",
    r"\bplans? (?:are|is) underway\b",
    r"\b(?:being|currently being) (?:developed|"
    r"built|implemented|added)\b",
    r"\b(?:feature|update|release|version|sync|mode|"
    r"support)\b[^.]{0,24}\bbeing (?:prepared|"
    r"worked on)\b",
    r"\bwork (?:is )?(?:ongoing|underway|in progress)\b",
    r"\bdevelopment is (?:ongoing|underway)\b",
    r"\bin preparation\b",
    r"\bmore (?:features?|updates?|to come|to follow)\b",
    r"\b(?:features?|updates?|improvements?) "
    r"(?:are|is) coming\b",
    r"\bcoming (?:features?|updates?|improvements?)\b",
    r"\bjoin the waitlist\b", r"\bwaitlist\b",
    r"\bearly access\b",
    r"\bpublic (?:beta|preview)\b",
    r"\bpre[- ]?release (?:version|build|channel|"
    r"program|programme)\b",
    r"\bsneak (?:peek|preview)\b",
    r"\bkeep an eye out\b", r"\blook out for\b",
    r"\bwatch for (?:the|our|a) (?:next|new|upcoming)\b",
    r"\bwill be (?:added|released|available|supported|"
    r"included|introduced|launched|shipped|published|"
    r"implemented|brought|offered|provided|enabled)\b",
    r"\bnot yet (?:ready|done|finished|launched|"
    r"published|built|added|included|enabled|live)\b",
    r"\byet to be (?:released|added|implemented|"
    r"launched|published|shipped|announced)\b",
    r"\bstill to come\b",
    r"\b(?:feature|update|release|version|sync|mode|"
    r"support) (?:is|are) planned\b",
    r"\bplanned (?:to (?:add|ship|release|introduce|"
    r"support|implement|launch)|for (?:release|launch|"
    r"the next|a future))\b",
    r"\b(?:scheduled|set|due|expected|slated|targeted|"
    r"aimed) (?:to|for) (?:launch|release|arrive|ship|"
    r"land|be released|be available|release)\b",
    r"\bslated for\b", r"\btargeted for\b",
    r"\bin (?:a |the )?(?:subsequent|following|"
    r"upcoming) (?:version|release|update|build)\b",
    r"\b(?:with|via|through) (?:a |the )?"
    r"(?:future|later|next|upcoming) "
    r"(?:version|release|update)\b",
    r"\bbacklog\b", r"\bwish ?list\b",
    r"\bto[- ]do list\b",
    r"\bon (?:the|our) (?:list|agenda) (?:for|to)\b",
    r"\bannouncement (?:is )?(?:coming|soon)\b",
    r"\bteaser\b",
    # A relative date beside a release word: next
    # year, next quarter, later this year, by the end
    # of the year. The same words beside a session do
    # not match.
    r"\b(?:release|launch|update|feature|version|ship|"
    r"arrives?|lands?)\b[^.]{0,32}\b(?:next (?:year|"
    r"month|quarter|spring|summer|fall|autumn|winter)|"
    r"later this year|by (?:the )?end of (?:the )?year|"
    r"within (?:a|one|\d+) (?:months?|years?))\b",
    r"\b(?:next (?:year|quarter)|later this year|"
    r"by (?:the )?end of (?:the )?year)\b[^.]{0,32}"
    r"\b(?:release|launch|update|feature|version)\b",
    # Arabic, normalised: in the way, being prepared,
    # worked on, planned or scheduled, will-be-available,
    # more coming, a waitlist, early access, plural
    # coming features and updates, and سوف with a
    # creation or release verb. Coming sessions stay
    # legal: a feature, update or release word, or a
    # planning idiom, must be present.
    r"في الطريق", r"على الطريق",
    r"قيد (?:الاعداد|التحضير|التنفيذ|الانشاء)",
    r"جار العمل على", r"نعمل (?:حاليا )?على (?:اضافه|اطلاق|تطوير|دعم)",
    r"من المخطط", r"مخطط (?:له|لها|ان)",
    r"من المقرر", r"مقرر (?:اطلاق|اصدار|نشر)",
    r"(?:نتوقع|يتوقع) (?:اطلاق|اصدار|نشر|وصول)",
    r"سيكون متاحا", r"ستكون متاحه", r"سيصبح متاحا",
    r"متاح(?:ه)? (?:لاحقا|قريبا)",
    r"المزيد (?:قادم|في الطريق)",
    r"قائمه الانتظار", r"الوصول المبكر",
    r"ترقبوا", r"انتظروا (?:ال)?(?:اصدار|تحديث|ميزه)",
    r"في المستقبل القريب", r"المستقبل القريب",
    r"(?:ميزات|تحديثات|اصدارات|نسخ) "
    r"(?:قادمه|مقبله|مستقبليه|جديده قادمه)",
    r"(?:ميزات|تحديثات) جديده (?:قادمه|مقبله)",
    r"سوف (?:نضيف|نطلق|نصدر|ننشر|ندعم|نوفر|نقدم|"
    r"يتم|يضاف|تضاف)",
    r"سيتم (?:توفير|تقديم|اتاحه|تمكين)",
    r"ما هو قادم", r"الجديد القادم",
    r"(?:العام|السنه|الربع) (?:القادم|القادمه|المقبل|المقبله)"
    r"[^.]{0,24}(?:اصدار|اطلاق|تحديث|ميزه)",
    r"(?:اصدار|اطلاق|تحديث|ميزه)[^.]{0,24}"
    r"(?:العام القادم|السنه القادمه|الربع القادم|"
    r"نهايه العام|خلال اشهر)",
    r"خططنا (?:ل|لاضافه|لاطلاق)",
    r"نسخه تجريبيه قادمه",
    r"\bin the coming (?:weeks|months|releases|"
    r"versions|updates)\b",
    r"\bcoming (?:weeks|months) (?:will|bring)\b",
    r"\bcoming to [^.]{0,24}\bsoon\b",
    r"(?:في|خلال) (?:الاسابيع|الاشهر) "
    r"(?:القادمه|المقبله)[^.]{0,24}"
    r"(?:اصدار|اطلاق|تحديث|ميزه)",
]
ABSOLUTE_CLAIMS = compile_patterns(ABSOLUTE_CLAIMS, re.I)
# AI authorship, English and Arabic: a creation verb
# with an AI actor, an AI-generated label, or a
# co-authorship trailer. Naming an AI provider as a
# feature the user links (Gemini, Claude, ChatGPT, an
# OpenAI-compatible endpoint, exit evaluation by the
# provider) is not authorship and stays legal; only
# crediting the work itself to one is refused.
ai_actor = (r"(?:an? |the )?(?:ai assistant|"
            r"artificial intelligence assistant|ai|"
            r"artificial intelligence|language model|"
            r"llm|chat ?gpt|gen ?ai|"
            r"claude(?: code)?|gemini|gpt-?\d*[a-z]?|copilot|"
            r"github copilot|openai|anthropic|codex|cursor|"
            r"aider|windsurf|devin|meta ai|deepseek|mistral|"
            r"llama|grok|perplexity|phind|tabnine|cody|"
            r"codewhisperer|amazon q|replit ai|ghostwriter|"
            r"bard|sora|dall-?e|midjourney|stable diffusion)")
ar_ai = (r"(?:مساعد (?:ال)?ذكاء اصطناعي|"
         r"الذكاء الاصطناعي|ذكاء اصطناعي|"
         r"نموذج لغوي|chatgpt|claude|gemini|"
         r"copilot)")
AUTHORSHIP_PATTERNS = [
    r"co-?authored[- ]by\s*:",
    r"\b(?:generated|written|authored|created|"
    r"produced|drafted|composed|made|built|"
    r"developed|coded|crafted|designed|programmed) "
    r"(?:by|with|using) " + ai_actor,
    r"\b" + ai_actor + r" (?:generated|wrote|"
    r"authored|created|produced|drafted|composed|"
    r"made|built|developed|coded|crafted|designed|"
    r"programmed)\b",
    # Collaboration wording: a creation verb done in
    # collaboration or partnership with, jointly or
    # together with, or pair-programmed with an AI
    # actor, and the same credit with the actor first
    # and the creation verb after it. Naming a
    # provider the user links, without a creation
    # verb, does not match.
    r"\b(?:generated|written|authored|created|"
    r"produced|drafted|composed|made|built|"
    r"developed|coded|crafted|designed|programmed) "
    r"(?:in (?:collaboration|partnership)|jointly|"
    r"together) with " + ai_actor,
    r"\bpair[- ]programmed with " + ai_actor,
    r"\bin (?:collaboration|partnership) with "
    + ai_actor + r"[^.]{0,40}"
    r"\b(?:writ|generat|creat|cod|develop|draft|"
    r"build|built|craft|design|program)",
    r"\bai[- ](?:generated|written|authored|"
    r"assisted|produced|created)\b",
    r"\b(?:generated|written|created|built) with "
    r"(?:the )?(?:help|assistance) of " + ai_actor,
    r"\bwith (?:the )?(?:help|assistance) of "
    + ai_actor + r"[^.]{0,40}"
    r"(?:writ|generat|creat|cod|develop|draft)",
    r"\bthanks to " + ai_actor + r" for "
    r"(?:writing|generating|coding|creating)",
    # Arabic, normalised spelling: creation with/by
    # AI, AI as the creating subject, or work credited
    # to it. Evaluating an exit with the provider is
    # a feature, not authorship, and does not match:
    # a creation noun or verb must be present.
    r"(?:انشاء|كتابه|تاليف|انتاج|تطوير|برمجه|"
    r"اعداد|تصميم|انشا|كتب|الف|انتج|طور|برمج|"
    r"اعد|صمم)[^.]{0,30}"
    r"(?:بواسطه|بمساعده|من قبل) "
    + ar_ai,
    r"(?:بواسطه|بمساعده) "
    + ar_ai + r"[^.]{0,30}"
    r"(?:انشاء|كتابه|تاليف|تطوير|برمجه|اعداد)",
    ar_ai + r" "
    r"(?:انشا|كتب|الف|انتج|طور|برمج|اعد|صمم|ولد)",
    r"(?:انشاه|كتبه|الفه|انتجه|طوره|برمجه|اعده) "
    + ar_ai,
    r"من تاليف " + ar_ai,
    r"تاليف " + ar_ai,
    # Collaboration wording in Arabic, normalised:
    # joint writing or authorship with an AI actor,
    # work done in cooperation or partnership with
    # one (creation wording on either side), and an
    # AI actor taking part in the writing. Joint
    # work with a person, and a provider named as a
    # linked feature, do not match.
    r"(?:كتابه|تاليف|تطوير|برمجه|اعداد|تصميم|انشاء) "
    r"مشترك(?:ه)? مع " + ar_ai,
    r"(?:بالتعاون|بشراكه|بالمشاركه) مع "
    + ar_ai + r"[^.]{0,40}"
    r"(?:انشاء|كتابه|تاليف|تطوير|برمجه|اعداد|"
    r"تصميم|انشا|كتب|كتبنا|الف|طور|طورنا|برمج|"
    r"اعد|صمم)",
    r"(?:انشاء|كتابه|تاليف|تطوير|برمجه|اعداد|"
    r"تصميم)[^.]{0,30}"
    r"(?:بالتعاون|بشراكه|بالمشاركه) مع "
    + ar_ai,
    r"(?:شارك|ساهم) " + ar_ai + r" في "
    r"(?:انشاء|كتابه|تاليف|تطوير|برمجه|اعداد|"
    r"تصميم)",
    ar_ai + r" (?:شارك|ساهم) في "
    r"(?:انشاء|كتابه|تاليف|تطوير|برمجه|اعداد|"
    r"تصميم)",
    # Passive machine authorship with no tool named: an
    # automatically/machine/auto creation label, a
    # creation verb done automatically, or a work noun
    # (document, file, code, project and their kin) in
    # the passive with an authorship verb. Generated
    # sessions, a report generated on open, a file or
    # record written, and a session created are the
    # app's own work and do not match: written/created
    # count only with automatically/machine beside them.
    r"\b(?:automatically|auto|machine)[- ]"
    r"(?:generated|written|authored|created|produced|"
    r"drafted|composed|coded|programmed)\b",
    r"\b(?:generated|written|authored|created|produced|"
    r"drafted|composed|coded|programmed) automatically\b",
    r"\b(?:this|the) (?:app|application|code|document|"
    r"documentation|project|file|text|software|program) "
    r"(?:was|is|has been) (?:automatically )?"
    r"(?:generated|authored|drafted|composed|coded|"
    r"programmed)\b",
    # Arabic passive, normalised: creation done
    # automatically, a work noun created/written
    # automatically, or a work noun in the passive
    # with an authorship verb. A generated session and
    # the generated notices file do not match.
    r"(?:تم )?(?:انشاء|كتابه|تاليف|انتاج|تطوير|برمجه|"
    r"اعداد|تصميم) (?:تلقائيا|اليا)",
    r"(?:انشئ|كتب|الف|انتج|طور|برمج|اعد|صمم|مولد) "
    r"(?:تلقائيا|اليا)",
    r"(?:انشئ|الف|انتج|طور|برمج|اعد|صمم)[^.]{0,24}"
    r"(?:تلقائيا|اليا)",
    r"تم (?:انشاء|كتابه|تاليف|انتاج|تطوير|برمجه|"
    r"اعداد|تصميم)[^.]{0,24}"
    r"(?:هذا|هذه)? ?(?:الملف|المستند|الوثيقه|الكود|"
    r"التطبيق|المشروع|النص|البرنامج)",
    r"(?:هذا|هذه) (?:الملف|المستند|الوثيقه|الكود|"
    r"التطبيق|المشروع|النص|البرنامج) "
    r"(?:انشئ|الف|انتج|طور|برمج|اعد|صمم)",
    # Attribution with no creation verb at all: an
    # author, credit, byline, copyright or co-author
    # line naming an AI actor, the actor named as the
    # author, help or assistance from one, thanks or
    # a partnership with one, and the actor as a
    # maker label. Naming a provider as the feature
    # the user links, and the documents' own statement
    # that they carry no such credit, match none: an
    # attribution noun or marker must be present.
    r"\bauthors?\s*[:=]\s*" + ai_actor + r"\b",
    r"\bco-?authors?\s*[:=]\s*" + ai_actor + r"\b",
    r"\bauthor is " + ai_actor + r"\b",
    r"\b" + ai_actor + r" is (?:the |an? )?authors?\b",
    r"\bauthorship (?:by|of|belongs to|credited to) "
    + ai_actor + r"\b",
    r"\bcredited to " + ai_actor + r"\b",
    r"\bcredits? (?:goes |go )?to " + ai_actor + r"\b",
    r"\bcredits?\s*[:=]\s*" + ai_actor + r"\b",
    r"\bbyline\s*[:=]?\s*" + ai_actor + r"\b",
    r"(?:^|[.!?]\s|[-\u2013\u2014]\s)by " + ai_actor
    + r"\s*(?:[.!?]|$)",
    r"\bcopyright\s*(?:\(c\)|\u00a9)?\s*(?:\d{4}\s*)?"
    + ai_actor + r"\b",
    r"\u00a9\s*(?:\d{4}\s*)?" + ai_actor + r"\b",
    r"\b" + ai_actor + r"[- ](?:made|built|crafted|"
    r"designed|developed|coded|programmed|drafted|"
    r"composed|powered)\b",
    r"\bpowered by " + ai_actor + r"\b",
    r"\bwith " + ai_actor + r" (?:assistance|help|"
    r"support|contribution)\b",
    r"\b" + ai_actor + r" (?:assistance|contribution)\b",
    r"\b(?:assistance|help|support|contributions?) "
    r"from " + ai_actor + r"\b",
    r"\bthanks to " + ai_actor + r"\b",
    r"\bthank you,? " + ai_actor + r"\b",
    r"\bin (?:collaboration|partnership) with "
    + ai_actor + r"\b",
    r"\bpartnered with " + ai_actor + r"\b",
    r"\bco-?authorship with " + ai_actor + r"\b",
    r"\b" + ai_actor + r" (?:helped|assisted|"
    r"contributed)\b",
    r"\b(?:a |the )?(?:product|work|output|creation) "
    r"of " + ai_actor + r"\b",
    r"\boriginated (?:from|with) " + ai_actor + r"\b",
    r"\bname=[\"']author[\"'][^.]{0,40}content=[\"']"
    + ai_actor + r"\b",
    r"\bauthors?\s*[:=]\s*(?:an? |the )?"
    r"(?:machine|computer|bot|robot)\b",
    r"\b(?:written|authored|created|generated|made) "
    r"by (?:an? |the )?(?:machine|computer|bot|robot)\b",
    r"\b(?:machine|computer|bot|robot)[- ]"
    r"(?:written|authored|created|generated|made|built)\b",
    # Arabic, normalised: an author or byline line, a
    # creation noun in construct with the actor, help
    # or cooperation with one standing alone, a
    # contribution of one, and the actor named as the
    # author. A provider named as a linked feature
    # matches none.
    r"(?:المؤلف|المولف|الكاتب)\s*[:=]\s*" + ar_ai,
    r"(?:المؤلف|الكاتب) هو " + ar_ai,
    ar_ai + r" هو (?:المؤلف|الكاتب)",
    r"بقلم " + ar_ai,
    r"(?:اعداد|انشاء|كتابه|انتاج|تطوير|برمجه|تصميم) "
    + ar_ai,
    r"بمساعده " + ar_ai,
    r"(?:بالتعاون|بشراكه|بالمشاركه) مع " + ar_ai,
    r"مساهمه " + ar_ai,
    r"مساعده (?:من )?" + ar_ai,
    r"شكرا (?:ل|الى )?" + ar_ai,
    r"حقوق النشر (?:ل|محفوظه ل)" + ar_ai,
    r"\u00a9\s*" + ar_ai,
    r"(?:عمل|نتاج|من عمل) " + ar_ai,
    r"شارك " + ar_ai + r"(?:\s|$|[.!؟?])",
    r"\b(?:assisted|helped) by " + ai_actor + r"\b",
    r"\bhuman[- ]ai\b",
    r"\b" + ai_actor + r" collaboration\b",
    r"باشراف " + ar_ai,
    r"تحت اشراف " + ar_ai,
]
AUTHORSHIP_PATTERNS = compile_patterns(
    AUTHORSHIP_PATTERNS, re.I)
for path in md_paths + txt_paths:
    text = normalize_doc(read(path))
    flat_doc = re.sub(r"\s+", " ", text)
    # Spaced-out letters are judged joined, and a fully
    # spaced phrase by its squeezed form.
    claim_texts = [flat_doc]
    despaced = despace_letters(flat_doc)
    if despaced != flat_doc:
        claim_texts.append(despaced)
    if squeezed_claim(flat_doc):
        sys.exit(f"check-versions: {path} credits "
                 "authorship to AI or makes an unpublished "
                 "claim in spaced-out letters; public "
                 "documents carry no AI-authorship credit "
                 "and describe only what is released")
    claim_lowers = [variant.lower()
                    for variant in claim_texts]
    claim_caches = [{} for _ in claim_texts]
    def claim_search(patterns):
        for entry in patterns:
            for variant, lowered, cache in zip(
                    claim_texts, claim_lowers,
                    claim_caches):
                found = pattern_search(
                    entry, variant, lowered, cache)
                if found:
                    return found
        return None
    claim = claim_search(ABSOLUTE_CLAIMS)
    if claim:
        sys.exit(f"check-versions: {path} makes an absolute "
                 f"or unpublished claim {claim.group(0)!r}; "
                 "public documents describe only what is "
                 "released, in plain terms")
    claim = claim_search(AUTHORSHIP_PATTERNS)
    if claim:
        sys.exit(f"check-versions: {path} credits "
                 f"authorship to AI {claim.group(0)!r}; "
                 "public documents carry no AI-"
                 "authorship or co-authorship credit "
                 "(naming an AI provider as a linked "
                 "feature is not authorship)")
    # Dates in every common form: numeric triples with -, / or
    # . separators (year first or last, two-digit years with -
    # or /), month names in English (full or abbreviated, with
    # ordinals) and Arabic, month-year, and a bare future year
    # in a dated-plan context. Ambiguous day/month order is
    # judged by every valid reading.
    dated = []  # (shown, [(year, month, day), ...])
    for first, sep, second, third in re.findall(
            r"\b(\d{1,4})([-/._–—])(\d{1,2})\2(\d{1,4})\b",
            text):
        shown = f"{first}{sep}{second}{sep}{third}"
        readings = []
        if len(first) == 4:
            readings = [(int(first), int(second), int(third))]
        elif len(third) == 4:
            readings = [(int(third), int(second), int(first)),
                        (int(third), int(first), int(second))]
        elif len(third) == 2 and sep in "-/_":
            readings = [(2000 + int(third), int(second),
                         int(first)),
                        (2000 + int(third), int(first),
                         int(second))]
        if readings:
            dated.append((shown, readings))
    month_names = "|".join(sorted(MONTHS, key=len, reverse=True))
    for month_name, day, year in re.findall(
            rf"\b({month_names})\.? (\d{{1,2}})"
            r"(?:st|nd|rd|th)?,? (\d{4})\b", text):
        dated.append((f"{month_name} {day}, {year}",
                      [(int(year), MONTHS[month_name], int(day))]))
    for day, month_name, year in re.findall(
            rf"\b(\d{{1,2}})(?:st|nd|rd|th)? ({month_names})\.? "
            r"(\d{4})\b", text):
        dated.append((f"{day} {month_name} {year}",
                      [(int(year), MONTHS[month_name], int(day))]))
    arabic_names = "|".join(
        sorted(ARABIC_MONTHS, key=len, reverse=True))
    for day, month_name, year in re.findall(
            rf"(\d{{1,2}}) ({arabic_names}) (\d{{4}})", text):
        dated.append((f"{day} {month_name} {year}",
                      [(int(year), ARABIC_MONTHS[month_name],
                        int(day))]))
    for month_name, day, year in re.findall(
            rf"({arabic_names}) (\d{{1,2}}),? (\d{{4}})", text):
        dated.append((f"{month_name} {day}, {year}",
                      [(int(year), ARABIC_MONTHS[month_name],
                        int(day))]))
    # Ordinal days spelled out, and a digit ordinal
    # with "of": "January first, 2099", "the first of
    # January 2099", "1st of January 2099", and the
    # Arabic ordinal before the month.
    ordinal_words = {
        "first": 1, "second": 2, "third": 3,
        "fourth": 4, "fifth": 5, "sixth": 6,
        "seventh": 7, "eighth": 8, "ninth": 9,
        "tenth": 10, "eleventh": 11, "twelfth": 12,
        "thirteenth": 13, "fourteenth": 14,
        "fifteenth": 15, "sixteenth": 16,
        "seventeenth": 17, "eighteenth": 18,
        "nineteenth": 19, "twentieth": 20,
        "twenty-first": 21, "twenty first": 21,
        "twenty-second": 22, "twenty second": 22,
        "twenty-third": 23, "twenty third": 23,
        "twenty-fourth": 24, "twenty fourth": 24,
        "twenty-fifth": 25, "twenty fifth": 25,
        "twenty-sixth": 26, "twenty sixth": 26,
        "twenty-seventh": 27, "twenty seventh": 27,
        "twenty-eighth": 28, "twenty eighth": 28,
        "twenty-ninth": 29, "twenty ninth": 29,
        "thirtieth": 30, "thirty-first": 31,
        "thirty first": 31}
    ordinal_names = "|".join(
        sorted(ordinal_words, key=len, reverse=True))
    for month_name, ordinal, year in re.findall(
            rf"\b({month_names})\.? ({ordinal_names})"
            r",? (\d{4})\b", text, re.I):
        dated.append(
            (f"{month_name} {ordinal}, {year}",
             [(int(year), MONTHS[month_name.title()]
               if month_name.title() in MONTHS else
               MONTHS[month_name],
               ordinal_words[ordinal.lower()])]))
    for ordinal, month_name, year in re.findall(
            rf"\b(?:the )?({ordinal_names}) of "
            rf"({month_names})\.? (\d{{4}})\b",
            text, re.I):
        dated.append(
            (f"{ordinal} of {month_name} {year}",
             [(int(year),
               MONTHS[month_name.title()]
               if month_name.title() in MONTHS else
               MONTHS[month_name],
               ordinal_words[ordinal.lower()])]))
    for day, month_name, year in re.findall(
            rf"\b(\d{{1,2}})(?:st|nd|rd|th) of "
            rf"({month_names})\.? (\d{{4}})\b", text):
        dated.append((f"{day} of {month_name} {year}",
                      [(int(year), MONTHS[month_name],
                        int(day))]))
    arabic_ordinals = {
        "الاول": 1, "الثاني": 2, "الثالث": 3,
        "الرابع": 4, "الخامس": 5, "السادس": 6,
        "السابع": 7, "الثامن": 8, "التاسع": 9,
        "العاشر": 10, "الحادي عشر": 11,
        "الثاني عشر": 12, "الثالث عشر": 13,
        "الرابع عشر": 14, "الخامس عشر": 15,
        "السادس عشر": 16, "السابع عشر": 17,
        "الثامن عشر": 18, "التاسع عشر": 19,
        "العشرون": 20, "الحادي والعشرون": 21,
        "الثاني والعشرون": 22,
        "الثالث والعشرون": 23,
        "الرابع والعشرون": 24,
        "الخامس والعشرون": 25,
        "السادس والعشرون": 26,
        "السابع والعشرون": 27,
        "الثامن والعشرون": 28,
        "التاسع والعشرون": 29, "الثلاثون": 30,
        "الحادي والثلاثون": 31}
    arabic_ordinal_names = "|".join(
        sorted(arabic_ordinals, key=len, reverse=True))
    for ordinal, month_name, year in re.findall(
            rf"({arabic_ordinal_names}) من "
            rf"({arabic_names}) (\d{{4}})", text):
        dated.append(
            (f"{ordinal} من {month_name} {year}",
             [(int(year), ARABIC_MONTHS[month_name],
               arabic_ordinals[ordinal])]))
    for shown, readings in dated:
        valid = []
        for year, month, day in readings:
            try:
                valid.append(datetime.date(year, month, day))
            except ValueError:
                pass
        if not valid:
            sys.exit(f"check-versions: {path} states an "
                     f"impossible date {shown}")
        if any(when > today for when in valid) and not (
                shown == "2100-01-01"
                and "bounded to at most 2100-01-01 UTC"
                in flat_doc):
            sys.exit(f"check-versions: {path} states a future "
                     f"date {shown}; public documents carry no "
                     "future dates or dated plans")
    month_years = []
    for year, month in re.findall(
            r"\b(\d{4})-(\d{1,2})\b(?![-/]\d)", text):
        month_years.append((f"{year}-{month}",
                            int(year), int(month)))
    for month, year in re.findall(
            r"\b(\d{1,2})/(\d{4})\b", text):
        month_years.append((f"{month}/{year}",
                            int(year), int(month)))
    for month_name, year in re.findall(
            rf"\b({month_names})\.? (\d{{4}})\b", text):
        month_years.append((f"{month_name} {year}",
                            int(year), MONTHS[month_name]))
    for month_name, year in re.findall(
            rf"\b({month_names})\.?[-–—](\d{{4}})\b", text):
        month_years.append((f"{month_name}-{year}",
                            int(year), MONTHS[month_name]))
    for year, month_name in re.findall(
            rf"\b(\d{{4}})[-–—]({month_names})\b", text):
        month_years.append((f"{year}-{month_name}",
                            int(year), MONTHS[month_name]))
    for month_name, year in re.findall(
            rf"({arabic_names}) (\d{{4}})", text):
        month_years.append((f"{month_name} {year}",
                            int(year), ARABIC_MONTHS[month_name]))
    for shown, year, month in month_years:
        if not 1 <= month <= 12:
            sys.exit(f"check-versions: {path} states an "
                     f"impossible date {shown}")
        if (year, month) > (today.year, today.month):
            sys.exit(f"check-versions: {path} states a future "
                     f"date {shown}; public documents carry no "
                     "future dates or dated plans")
    # A bare future year in a dated context, in words around it
    # as well as digits: "in the year 2099", "release in 2099",
    # "the 2099 release". A copyright or licence year is not a
    # release context and stays allowed at its real value.
    future_years = re.findall(
        r"\b(?:in|by|during|before|after)(?: the)?"
        r"(?: year)? (20\d\d)\b", flat_doc, re.I)
    future_years += re.findall(
        r"\byear (20\d\d)\b", flat_doc, re.I)
    # The same year with its digits spaced or grouped --
    # "in the year 20 99", "release in 2 0 9 9" -- is the
    # same dated plan with spaces in it.
    for hi, lo in re.findall(
            r"\b(?:in|by|during|before|after)(?: the)?"
            r"(?: year)? (20) (\d\d)\b", flat_doc, re.I):
        future_years.append(hi + lo)
    for hi, lo in re.findall(
            r"\byear (20) (\d\d)\b", flat_doc, re.I):
        future_years.append(hi + lo)
    for a, b in re.findall(
            r"\b(?:in|by|during|before|after)(?: the)?"
            r"(?: year)? 2 0 (\d) (\d)\b", flat_doc, re.I):
        future_years.append("20" + a + b)
    for a, b in re.findall(
            r"\b(?:release|released|launch|launched|update|"
            r"version|ship|ships|shipping|arrives?|lands?)\b"
            r"[^.]{0,24}?\b2 0 (\d) (\d)\b", flat_doc, re.I):
        future_years.append("20" + a + b)
    future_years += re.findall(
        r"\b(?:release|released|launch|launched|update|"
        r"version|ship|ships|shipping|arrives?|lands?)\b"
        r"[^.]{0,24}?\b(20\d\d)\b", flat_doc, re.I)
    future_years += re.findall(
        r"\b(20\d\d) (?:release|launch|update|version)\b",
        flat_doc, re.I)
    future_years += re.findall(
        r"(?:في عام|في سنه|عام|سنه) (20\d\d)", flat_doc)
    future_years += re.findall(
        r"(?:اصدار|اطلاق|تحديث)[^.]{0,24}?(20\d\d)", flat_doc)
    # A target, goal or deadline year, and a quarter
    # of a year, are dated plans without a release
    # word beside them. The words alone, with no
    # future year, are ordinary document wording.
    future_years += re.findall(
        r"\b(?:target|goal|deadline)\b[^.\d]{0,24}?"
        r"\b(20\d\d)\b", flat_doc, re.I)
    future_years += re.findall(
        r"\b(20\d\d) (?:target|goal|deadline)\b",
        flat_doc, re.I)
    future_years += re.findall(
        r"(?:الهدف|هدف|الموعد النهائي|موعد نهائي)"
        r"[^.\d]{0,24}?(20\d\d)", flat_doc)
    future_years += re.findall(
        r"\bq[1-4]\s*(?:of\s*)?(20\d\d)\b",
        flat_doc, re.I)
    future_years += re.findall(
        r"\b(20\d\d)\s*q[1-4]\b", flat_doc, re.I)
    future_years += re.findall(
        r"\b(?:first|second|third|fourth) quarter "
        r"(?:of )?(20\d\d)\b", flat_doc, re.I)
    future_years += re.findall(
        r"\bquarter [1-4] (?:of )?(20\d\d)\b",
        flat_doc, re.I)
    future_years += re.findall(
        r"الربع (?:الاول|الثاني|الثالث|الرابع) "
        r"(?:من )?(?:عام |سنه )?(20\d\d)", flat_doc)
    # The year spelled out in English words: "two thousand
    # ninety-nine", "twenty ninety-nine".
    tens_words = {"twenty": 20, "thirty": 30, "forty": 40,
                  "fifty": 50, "sixty": 60, "seventy": 70,
                  "eighty": 80, "ninety": 90}
    unit_words = {"one": 1, "two": 2, "three": 3, "four": 4,
                  "five": 5, "six": 6, "seven": 7, "eight": 8,
                  "nine": 9}
    for tens, unit in re.findall(
            r"\b(?:two[- ]thousand(?:[- ]and)?|twenty)[- ]"
            r"(twenty|thirty|forty|fifty|sixty|seventy|"
            r"eighty|ninety)(?:[- ](one|two|three|four|five|"
            r"six|seven|eight|nine))?\b", flat_doc, re.I):
        future_years.append(str(
            2000 + tens_words[tens.lower()]
            + unit_words.get(unit.lower(), 0)))
    # The year spelled out in Arabic words, in a release or
    # year context: "الإصدار في سنة ألفين وتسعة وتسعين" is a
    # dated plan however it is written. Only the ألفين/ألفان
    # (2000) form with a word or digit remainder counts, and
    # only beside سنة/عام/إصدار and their kin, so a count of
    # files in the same words is not a date. Tokens here are
    # in normalize_doc spelling (hamza folded, ة written ه).
    ar_units = {"واحد": 1, "احد": 1, "احدي": 1, "اثنين": 2,
                "اثنان": 2, "اثنتين": 2, "اثنتان": 2,
                "ثلاثه": 3, "ثلاث": 3, "اربعه": 4, "اربع": 4,
                "خمسه": 5, "خمس": 5, "سته": 6, "ست": 6,
                "سبعه": 7, "سبع": 7, "ثمانيه": 8,
                "ثماني": 8, "ثمان": 8, "تسعه": 9, "تسع": 9,
                "عشره": 10, "عشر": 10}
    ar_tens = {"عشرين": 20, "عشرون": 20, "ثلاثين": 30,
               "ثلاثون": 30, "اربعين": 40, "اربعون": 40,
               "خمسين": 50, "خمسون": 50, "ستين": 60,
               "ستون": 60, "سبعين": 70, "سبعون": 70,
               "ثمانين": 80, "ثمانون": 80, "تسعين": 90,
               "تسعون": 90}
    ar_hundreds = {"مائه": 100, "مئه": 100}
    ar_context = {"سنه", "عام", "اصدار", "اطلاق", "تحديث",
                  "نسخه", "يصدر", "سيصدر", "ينشر", "سينشر",
                  "نشر"}
    ar_tokens = [(m.group(0), m.start(), m.end())
                 for m in re.finditer(
                     r"[A-Za-z\u0600-\u06ff]+|\d+", flat_doc)]

    def ar_core(token):
        # A conjunction و rides on the next word (وتسعين);
        # strip it only when what remains is a number word.
        if token.startswith("و") and token[1:] in (
                ar_units.keys() | ar_tens.keys()
                | ar_hundreds.keys() | {"الفين", "الفان"}):
            return token[1:]
        return token

    def ar_context_word(token):
        word = token[1:] if token.startswith("و") else token
        if word.startswith("ال"):
            word = word[2:]
        return word in ar_context

    for index, (token, start, _end) in enumerate(ar_tokens):
        if ar_core(token) not in ("الفين", "الفان"):
            continue
        rest = [ar_core(word) for word, _s, _e
                in ar_tokens[index + 1:index + 6]]
        consumed = 0
        if rest and rest[0] == "و":
            rest = rest[1:]
            consumed = 1
        remainder = 0
        if rest and rest[0].isdigit():
            if int(rest[0]) > 999:
                continue
            remainder = int(rest[0])
            consumed += 1
        elif rest:
            first = rest[0]
            second = rest[1] if len(rest) > 1 else None
            if first in ar_hundreds:
                remainder = ar_hundreds[first]
                consumed += 1
                tail = rest[1:]
                if tail and tail[0] == "و":
                    tail = tail[1:]
                    consumed += 1
                if tail and tail[0] in ar_units:
                    remainder += ar_units[tail[0]]
                    consumed += 1
                    if len(tail) > 1 and tail[1] in ar_tens:
                        remainder += ar_tens[tail[1]]
                        consumed += 1
                elif tail and tail[0] in ar_tens:
                    remainder += ar_tens[tail[0]]
                    consumed += 1
            elif first in ar_units and second in ar_tens:
                remainder = ar_units[first] + ar_tens[second]
                consumed += 2
            elif first in ar_tens and second in ar_units:
                remainder = ar_tens[first] + ar_units[second]
                consumed += 2
            elif first in ar_units and second == "عشر" \
                    and ar_units[first] < 10:
                remainder = 10 + ar_units[first]
                consumed += 2
            elif first in ar_units:
                remainder = ar_units[first]
                consumed += 1
            elif first in ar_tens:
                remainder = ar_tens[first]
                consumed += 1
        # Release/year context beside it, in the same
        # sentence: a context word within three tokens before
        # with no sentence end between, or one of the two
        # tokens right after the spelled year. A wider window
        # would turn a plain count later in a sentence that
        # mentions a year into a date.
        context = False
        for word, _s, word_end in ar_tokens[
                max(0, index - 3):index]:
            if ar_context_word(word) and not re.search(
                    r"[.!؟?]", flat_doc[word_end:start]):
                context = True
        after = index + 1 + consumed
        for word, _s, _e in ar_tokens[after:after + 2]:
            if ar_context_word(word):
                context = True
        if context:
            future_years.append(str(2000 + remainder))
    for shown in re.findall(
            r"\b(?:in|by|during|before|after)(?: the)?"
            r"(?: year)? (2[.,_ ]0[.,_ ]?\d[.,_ ]?\d|"
            r"20 \d \d)\b",
            flat_doc, re.I):
        future_years.append(re.sub(r"[^0-9]", "", shown))
    for shown in re.findall(
            r"\b(?:release|launch|update|version|year)\b"
            r"[^.]{0,24}?\b(2[.,_ ]0[.,_ ]?\d[.,_ ]?\d)\b",
            flat_doc, re.I):
        future_years.append(re.sub(r"[^0-9]", "", shown))
    roman_values = {"I": 1, "V": 5, "X": 10, "L": 50,
                    "C": 100, "D": 500, "M": 1000}
    for shown in re.findall(
            r"\b(?:in|by|during|before|after)(?: the)?"
            r"(?: year)? (MM(?:X{0,3}(?:IX|IV|V?I{0,3})|"
            r"XL|L|XC|C{0,3}(?:XC|XL|L?X{0,3})"
            r"(?:IX|IV|V?I{0,3}))?)\b", flat_doc):
        value = 0
        previous = 0
        for letter in reversed(shown):
            digit = roman_values[letter]
            value += -digit if digit < previous else digit
            previous = max(previous, digit)
        if 2000 <= value <= 2199:
            future_years.append(str(value))
    for shown in re.findall(
            r"\b(?:release|launch|update|version)\b"
            r"[^.]{0,24}?\b(MM[XIVLCD]{1,8})\b", flat_doc):
        value = 0
        previous = 0
        for letter in reversed(shown):
            digit = roman_values[letter]
            value += -digit if digit < previous else digit
            previous = max(previous, digit)
        if 2000 <= value <= 2199:
            future_years.append(str(value))
    for year in future_years:
        if int(year) > today.year:
            sys.exit(f"check-versions: {path} states a future "
                     f"year {year}; public documents carry no "
                     "future dates or dated plans")



# --- exact documents -------------------------------------------------
# NOTICE and LICENSE whole-file pins, like THIRD-PARTY-NOTICES.txt
# above: a sentence edited out of either is a licence change, not
# a typo fix, and must be reviewed with the pin.
for path, pinned in (
        ("NOTICE",
         "54a95f2cd5ce41c4b2f6a320da3c258799f839159e7b0f93465e1ecb4c4f052d"),
        ("LICENSE",
         "e8e9bc0fd08fca2e0a025abc75e355d52cb00a7fa10b506f3c7a6e6742f7c518")):
    actual = hashlib.sha256(read_bytes(path)).hexdigest()
    if actual != pinned:
        sys.exit(f"check-versions: {path} bytes {actual} differ from "
                 f"the pinned copy {pinned}; review the licence "
                 "change and update the pin in the same change")

# Project files and nuget.config by canonical XML digest (tags,
# attributes and text; comments and formatting free, app version
# substituted out). A new package reference, a flipped publish
# property, a second NuGet source attribute: all change the digest
# and need the same deliberate review as a package bump.
app_version = list(versions.values())[0]
def xml_digest(path):
    root = xml_parse(path)
    def canon(el):
        return [el.tag,
                sorted((k, v.replace(app_version, "{version}"))
                       for k, v in el.attrib.items()),
                (el.text or "").strip().replace(app_version, "{version}"),
                (el.tail or "").strip().replace(app_version, "{version}"),
                [canon(child) for child in el]]
    try:
        return hashlib.sha256(
            json.dumps(canon(root), sort_keys=True).encode()).hexdigest()
    except RecursionError:
        sys.exit(f"check-versions: {path} is nested too deeply "
                 "to be a real document")

for path, pinned in (
        ("src/windows/DjnProctor.App/DjnProctor.App.csproj",
         "6908a1aa210420dd4532ca34749d4c4a3b4c78e0c498a568763a63bfab1fa2da"),
        ("src/windows/DjnProctor.Core/DjnProctor.Core.csproj",
         "185632ebf67b61e4218bf6262201bdade8caf8c92d2b515f13fd9e8953602b24"),
        ("src/windows/DjnProctor.Tests/DjnProctor.Tests.csproj",
         "db75ccde07ce84c48d2ea73149fb6de373d42aee677592eee7fa24b419411299"),
        ("src/windows/Directory.Build.props",
         "0e430f89cd752b1a221fc01d45fb64c7146fbcc8316125526c69c0796aa443f1"),
        ("nuget.config",
         "40c52f9b64ae5d86de36bfa76c35634d6a02cb3fbcd67afd17f3cf87b2cfba6c")):
    actual = xml_digest(path)
    if actual != pinned:
        sys.exit(f"check-versions: {path} structure {actual} differs "
                 f"from the pinned {pinned}; review the project "
                 "change and update the pin in the same change")

# CI and Dependabot whole-file pins: removing a check job, a
# needs edge, the R8 hash verification or a timeout is a
# supply-chain change and must move the pin in the same change,
# where a reviewer sees both.
for path, pinned in (
        (".github/workflows/build.yml", "11ab887290139019df4977bfd28cc3af35be5e7ba64bc5b272913c363e9fdbbd"),
        (".github/dependabot.yml",
         "97a26eba13708badd16e690dc0e2fd9d60df11f17e46023eb928f5256dc891a9")):
    actual = hashlib.sha256(read_bytes(path)).hexdigest()
    if actual != pinned:
        sys.exit(f"check-versions: {path} bytes {actual} differ from "
                 f"the pinned copy {pinned}; review the CI change "
                 "and update the pin in the same change")

# Lock files, exact: shape, types, requested ranges, resolved
# versions, content hashes and dependency edges. The contentHash
# values are the deps.json sha512 values without the prefix.
if type(lock.get("version")) is not int or \
        lock.get("version") != 1 or \
        set(lock) != {"version", "dependencies"}:
    sys.exit("check-versions: App lock file shape changed")
if set(lock["dependencies"]) != {"net10.0-windows7.0",
                                 "net10.0-windows7.0/win-x64"} \
        or lock["dependencies"]["net10.0-windows7.0/win-x64"] != {}:
    sys.exit("check-versions: App lock file target frameworks changed")
want_lock = {
    "Microsoft.NET.ILLink.Tasks": {
        "type": "Direct", "requested": f"[{runtime}, )",
        "resolved": runtime,
        "contentHash":
            "Q9Ipt6b/cL2Kf6bxu432xjUUccvzBcsUq/4Ki8a+ZcDvs2Vz4U4jmVzt/"
            "iOKfFooEXmiLS4NQPgp/GmOny8y/Q=="},
    "PDFsharp": {
        "type": "Direct", "requested": "[6.2.4, 6.2.4]",
        "resolved": pdfsharp_v,
        "contentHash":
            "GhTr9F1uOYXHCIEOB5PXIgqn5a8WLsJL2m0eewTA0IvY1j6N4HGXHKKmEy"
            "B90/N6vrjmYamf41V9zbmdW2HY3g==",
        "dependencies": {
            "Microsoft.Extensions.Logging.Abstractions": logging_v}},
    "Microsoft.Extensions.DependencyInjection.Abstractions": {
        "type": "Transitive", "resolved": di_v,
        "contentHash":
            "3iE7UF7MQkCv1cxzCahz+Y/guQbTqieyxyaWKhrRO91itI9cOKO76OHeQD"
            "ahqG4MmW5umr3CcCvGmK92lWNlbg=="},
    "Microsoft.Extensions.Logging.Abstractions": {
        "type": "Transitive", "resolved": logging_v,
        "contentHash":
            "dL0QGToTxggRLMYY4ZYX5AMwBb+byQBd/5dMiZE07Nv73o6I5Are3C7eQTh"
            "7K2+A4ct0PVISSr7TZANbiNb2yQ==",
        "dependencies": {
            "Microsoft.Extensions.DependencyInjection.Abstractions":
                di_v}},
    "djnproctor.core": {"type": "Project"},
}
if not strict_equal(
        lock["dependencies"]["net10.0-windows7.0"], want_lock):
    sys.exit("check-versions: App lock file entries differ from "
             f"the pinned graph: "
             f"{lock['dependencies']['net10.0-windows7.0']}")
tests_lock_data = strict_json(
    "src/windows/DjnProctor.Tests/packages.lock.json")
if not strict_equal(tests_lock_data, {"version": 1,
        "dependencies": {
            "net10.0": {"djnproctor.core": {"type": "Project"}}}}):
    sys.exit("check-versions: Tests lock file differs from the "
             f"pinned graph: {tests_lock_data}")

# The pinned .nupkg SHA-512 table must agree in the four scripts
# that carry it, so no copy can drift into trusting another file.
def nupkg_pins(path):
    found = {}
    for name, digest in re.findall(
            r'"(microsoft\.[a-z0-9.-]+|pdfsharp)":\s*\n?\s*"([A-Za-z0-9+/=]{88})"',
            read(path)):
        if name in found and found[name] != digest:
            sys.exit(f"check-versions: {path} pins {name} twice")
        found[name] = digest
    return found

pin_tables = {path: nupkg_pins(path) for path in (
    "scripts/verify-binaries.py", "scripts/update-notices.sh",
    "scripts/make-release.sh", "scripts/validate-sbom.py")}
want_pin_names = {
    "microsoft.netcore.app.runtime.win-x64",
    "microsoft.windowsdesktop.app.runtime.win-x64",
    "microsoft.netcore.app.host.win-x64",
    "microsoft.extensions.logging.abstractions",
    "microsoft.extensions.dependencyinjection.abstractions",
    "pdfsharp", "microsoft.net.illink.tasks"}
for path, table in pin_tables.items():
    if set(table) != want_pin_names:
        sys.exit(f"check-versions: {path} .nupkg pin table names "
                 f"{sorted(table)} != {sorted(want_pin_names)}")
if len({json.dumps(t, sort_keys=True) for t in pin_tables.values()}) != 1:
    sys.exit(f"check-versions: .nupkg pin tables disagree: {pin_tables}")


# --- auto-discovered files ---------------------------------------
# Tools pick up files by name and location without being told:
# MSBuild imports Directory.Build.props/targets (and the
# Solution/Packages variants and Directory.Build.rsp) from the
# project directory upward and a project's .csproj.user file
# beside it, NuGet reads nuget.config upward, the SDK reads
# global.json upward, GitHub Actions runs every file in
# .github/workflows and every composite action under
# .github/actions, editors/analyzers read .editorconfig and
# .globalconfig, Gradle would read its build files, and dotnet
# tool restore reads .config/dotnet-tools.json. A nested copy
# shadows the reviewed one -- a Directory.Build.props inside a
# project can turn off RestoreLockedMode, warnings-as-errors
# and NuGet audit while every check above still passes. So the
# set of such files is exact: the reviewed ones at their
# reviewed paths, and no others anywhere in the tree. Build
# output directories are aside, with one exception: obj/ is
# walked for the discovered basenames themselves, because a
# Directory.Build.* planted there is exactly the kind of file
# this guard exists for, while the generated .props/.targets
# MSBuild writes into obj/ are its own. A symlinked directory
# is refused anywhere it is walked: it can point a whole
# subtree at unreviewed content while every path looks local.
ALLOWED_DISCOVERED = {
    "src/windows/Directory.Build.props",
    ".github/workflows/build.yml",
    ".github/dependabot.yml",
    "nuget.config",
    "global.json",
}
DISCOVERED_BASENAMES = {
    "directory.build.props", "directory.build.targets",
    "directory.solution.props", "directory.solution.targets",
    "directory.packages.props", "directory.build.rsp",
    "nuget.config", "global.json", ".editorconfig",
    ".globalconfig",
    "packages.config", "dotnet-tools.json",
    "build.gradle", "build.gradle.kts", "settings.gradle",
    "settings.gradle.kts", "gradle.properties",
    "libs.versions.toml",
    # A submodule declaration pulls unreviewed code into the
    # tree by name; there are no submodules by design.
    ".gitmodules",
    # Every other tool that discovers a file
    # by name -- direnv, devcontainers, pre-commit, pytest and
    # interpreter startup hooks, Node, mise, husky, lefthook,
    # task/make/maven/gradle wrappers, alternative CI, Docker
    # and compose, Python project metadata, CODEOWNERS, and
    # nested ignore files that could hide a reviewed file.
    ".envrc", "devcontainer.json",
    ".pre-commit-config.yaml", ".pre-commit-config.yml",
    "conftest.py", "sitecustomize.py", "usercustomize.py",
    "package.json", "mise.toml", ".mise.toml",
    "mise.local.toml", ".mise.local.toml",
    "lefthook.yml", "lefthook.yaml",
    ".lefthook.yml", ".lefthook.yaml",
    "taskfile.yml", "taskfile.yaml",
    "taskfile.dist.yml", "taskfile.dist.yaml",
    "bsdmakefile", "mvnw", "mvnw.cmd",
    "gradle-wrapper.properties",
    ".gitlab-ci.yml", ".gitlab-ci.yaml",
    "azure-pipelines.yml", "azure-pipelines.yaml",
    ".travis.yml", "jenkinsfile",
    "bitbucket-pipelines.yml", "appveyor.yml",
    ".appveyor.yml", ".drone.yml",
    "dockerfile", "containerfile",
    "docker-compose.yml", "docker-compose.yaml",
    "compose.yml", "compose.yaml", ".dockerignore",
    "pyproject.toml", "codeowners",
    ".ignore", ".rgignore", ".fdignore",
}
# Basenames tools also discover upward from the tree root.
ANCESTOR_BASENAMES = {
    "directory.build.props", "directory.build.targets",
    "directory.solution.props", "directory.solution.targets",
    "directory.packages.props", "directory.build.rsp",
    "nuget.config", "global.json", ".editorconfig",
    ".globalconfig", "packages.config", "dotnet-tools.json",
    "build.gradle", "build.gradle.kts", "settings.gradle",
    "settings.gradle.kts", "gradle.properties",
    "libs.versions.toml", ".gitmodules",
    ".envrc", "package.json", "pyproject.toml",
    "mise.toml", ".mise.toml", "taskfile.yml",
    "taskfile.yaml", "conftest.py",
}
DISCOVERED_SUFFIXES = (".props", ".targets", ".rsp", ".sln",
                       ".slnx", ".nuspec", ".csproj.user")
# publish/, bin/, build/ and obj/ (any letter case) are walked
# like the rest: a discovered file or a symlink staged beside
# the binaries, or planted in build output where a later tool
# run picks it up, is not part of the reviewed tree. Inside
# output directories only the discovered basenames count --
# the .props/.targets there are generated by MSBuild itself,
# but a Directory.Build.*, .envrc or package.json is not.
SKIP_DIRS = {".git", "__pycache__"}
# The root .gitattributes is required with exactly the
# line-ending rules: without the first line a Windows
# checkout can rewrite every text file to CRLF and the
# pinned digests and fingerprints stop meaning the same
# bytes. The second line is the one exception:
# THIRD-PARTY-NOTICES.txt is generated byte for byte from
# the pinned packages, whose notice files carry CRLF, and
# its whole-file pin and the copies embedded in the
# binaries are those CRLF bytes. Under text=auto eol=lf
# alone Git normalises it to LF on commit and checkout,
# so a fresh checkout fails its own pin; -text keeps the
# generated bytes exact in both directions.
GITATTRIBUTES_EXACT = (b"* text=auto eol=lf\n"
                       b"THIRD-PARTY-NOTICES.txt -text\n")
if not os.path.isfile(".gitattributes") or \
        read_bytes(".gitattributes") != GITATTRIBUTES_EXACT:
    sys.exit("check-versions: .gitattributes is required: "
             "the one allowed root .gitattributes with "
             "exact content '* text=auto eol=lf' plus "
             "'THIRD-PARTY-NOTICES.txt -text' is "
             "missing or differs")
for dirpath, dirnames, filenames in os.walk("."):
    for dirname in dirnames:
        if dirname != ".git" and os.path.islink(
                os.path.join(dirpath, dirname)):
            rel = os.path.relpath(
                os.path.join(dirpath, dirname), ".")
            sys.exit(f"check-versions: {rel.replace(os.sep, '/')} "
                     "is a symlinked directory; reviewed trees "
                     "are regular directories, not links to "
                     "somewhere unreviewed")
    dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
    parts = [part.lower() for part in
             dirpath.replace(os.sep, "/").split("/")]
    in_output = any(part in ("obj", "bin", "build", "publish")
                    for part in parts)
    for name in filenames:
        rel = os.path.relpath(os.path.join(dirpath, name), ".")
        rel = rel.replace(os.sep, "/")
        # Symlinked files are refused everywhere walked, obj/
        # and publish/ included, allowed names included: MSBuild
        # imports obj/*.nuget.g.props by name, so a link there
        # points the build at unreviewed properties.
        if os.path.islink(os.path.join(dirpath, name)):
            sys.exit(f"check-versions: {rel} is a symlink; "
                     "reviewed files are regular files, not "
                     "links to somewhere unreviewed")
        if rel in ALLOWED_DISCOVERED:
            continue
        lower = name.lower()
        rel_lower = rel.lower()
        # .gitattributes can rewrite what a checkout or a source
        # archive contains -- export-subst, export-ignore,
        # text/eol/filter -- so the only one allowed is a root
        # file whose whole content is exactly the line-ending
        # rules above; any other content, any nested copy, one
        # planted in bin/build/obj/publish, and a
        # trailing-space or trailing-dot name Windows would
        # strip to the real name are all refused.
        if lower.rstrip(" .") == ".gitattributes" or \
                lower.startswith(".gitattributes:"):
            if rel == ".gitattributes" and \
                    read_bytes(rel) == GITATTRIBUTES_EXACT:
                continue
            sys.exit(f"check-versions: auto-discovered file "
                     f"{rel} is not the one allowed root "
                     ".gitattributes with exact content "
                     "'* text=auto eol=lf' plus "
                     "'THIRD-PARTY-NOTICES.txt -text'; any "
                     "other .gitattributes, nested, in "
                     "bin/build or with a trailing space or "
                     "dot, is refused")
        # A nested .gitignore (or a trailing-space/dot spelling
        # of one) can un-ignore signing material or hide a
        # reviewed file below the root; only the reviewed root
        # .gitignore exists.
        if lower.rstrip(" .") == ".gitignore" and \
                rel != ".gitignore":
            sys.exit(f"check-versions: auto-discovered file "
                     f"{rel} is a nested .gitignore; a negation "
                     "there could un-ignore a key or hide a "
                     "reviewed file, so nested ignore files "
                     "are refused")
        # Public tooling files a reader or editor would run by
        # name, a second dependabot spelling, a funding file,
        # editor tasks, and a duplicate changelog: none is part
        # of the reviewed tree, wherever it sits. Directory
        # names count in any letter case: .VSCode, .GitHub,
        # .github/Actions and .github/Workflows are the same
        # discovery on a case-insensitive checkout.
        public_tool = lower in (
            "gradlew", "gradlew.bat", "makefile", "gnumakefile",
            "justfile", "dependabot.yaml") or \
            lower.startswith(("dockerfile.", "containerfile.")) or \
            rel_lower.startswith((
                ".github/", ".vscode/", ".devcontainer/",
                ".husky/", ".circleci/", ".buildkite/",
                ".woodpecker/", ".gitea/", ".forgejo/",
                ".mvn/", "gradle/wrapper/")) or \
            "/.devcontainer/" in rel_lower or \
            "/.husky/" in rel_lower or \
            "/.vscode/" in rel_lower or \
            rel_lower.endswith("/.config/mise/config.toml") or \
            rel_lower == ".config/mise/config.toml" or \
            (lower.startswith("changelog")
             and rel != "CHANGELOG.md")
        discovered = public_tool or \
            lower in DISCOVERED_BASENAMES or \
            lower.endswith(".csproj.user") or \
            (not in_output and
             lower.endswith(DISCOVERED_SUFFIXES))
        if discovered:
            sys.exit(f"check-versions: auto-discovered file "
                     f"{rel} is not in the reviewed set "
                     f"{sorted(ALLOWED_DISCOVERED)}; a nested "
                     "copy can shadow the reviewed configuration "
                     "while every other check passes -- remove it "
                     "or review it into the set deliberately")

# Discovery does not stop at the tree root: MSBuild, NuGet, the
# SDK, dotnet tool restore, Gradle and editors keep searching
# upward, so any discovered basename -- Directory.Build.*,
# Directory.Solution.*, Directory.Packages.props, nuget.config,
# global.json, .editorconfig, .globalconfig, packages.config,
# Gradle files, .gitmodules -- or a .config/dotnet-tools.json
# or gradle/libs.versions.toml in any ancestor directory of
# the root is read by the build even though it is outside the
# reviewed tree. Refuse and name it; moving the tree or
# removing the ancestor file is the fix, and a build that
# silently inherits one is not the reviewed build.
ancestor = os.path.dirname(os.path.abspath("."))
while True:
    try:
        ancestor_names = sorted(os.listdir(ancestor))
    except OSError:
        sys.exit(f"check-versions: cannot list ancestor "
                 f"{ancestor} to check for auto-discovered "
                 "files above the tree root")
    ancestor_hits = [
        name for name in ancestor_names
        if name.lower() in ANCESTOR_BASENAMES
        or name.lower().startswith((
            "directory.build.", "directory.solution.",
            "directory.packages."))]
    for nested in (".config/dotnet-tools.json",
                   "gradle/libs.versions.toml",
                   ".config/mise/config.toml"):
        if os.path.lexists(os.path.join(ancestor, nested)):
            ancestor_hits.append(nested)
    if ancestor_hits:
        sys.exit(
            "check-versions: auto-discovered file "
            f"{os.path.join(ancestor, ancestor_hits[0])} sits in "
            "an ancestor of the tree root, where MSBuild, "
            "NuGet, the SDK, dotnet tool restore, Gradle or "
            "editors still discover it; remove it or move the "
            "tree so the build reads only the reviewed "
            "configuration")
    parent = os.path.dirname(ancestor)
    if parent == ancestor:
        break
    ancestor = parent

# --- guard and build scripts, exact ------------------------------
# The guards themselves are pinned: editing verify-binaries.py,
# validate-sbom.py, mutation-test.py, make-release.sh,
# update-notices.sh, a platform build script, the Android test
# runner or the icon generator without updating its pin here
# fails, so a weakened guard cannot drift in under a green
# check. This script cannot pin itself, so
# scripts/mutation-test.py pins it instead, with the
# digest line there normalised out of the pin below:
# the two pins then converge instead of chasing each
# other, and a weakened copy of this script fails the
# mutation suite even though it passes itself. The CI
# file it pins rests on the semantic checks above.
for path, pinned in (
        ("scripts/verify-binaries.py",
         "705e88467f0a0e6524bbe74851b4b4457c6658b8e081262109712c86b05a7ef5"),
        ("scripts/validate-sbom.py",
         "60cc37895c135c751764eb8b23f045192e70a800d6139943e420889ee0afc2a9"),
        ("scripts/mutation-test.py",
         "1928c2e94bbde50f96445b782a7fa365a9aba08fe1054227e3b86721645f2658"),
        ("scripts/make-release.sh",
         "0653088e9eabc97e466ca2651b4bb0cfdb894ecb8afa000a6db26a069d055ea0"),
        ("scripts/update-notices.sh",
         "46b8377d48b9490a83885587e0cd6c8ab33f66b7bd8c05ecec376457200eacc3"),
        ("src/android/build.sh",
         "f0f4136dbefa3ee0018e42f5b270243d5e2530a212034fa937aab25254ff96a4"),
        ("src/windows/build.sh",
         "ab0b3aeff689ebb856c84fc419c1f71f4b6e7aa79c21ba428b1cbb1a4250c2ca"),
        ("src/windows/build.ps1",
         "2a47f84e117110d682a34a8f3a70f0f9612ea3bb275cd5874a98fc9c3297c1e4"),
        ("src/android/tests/run.sh",
         "bef9dee81a64b840aa2ab1c42936240f2ef5e05779ecc5937fa3c969752258ff"),
        ("src/android/tools/make_icon.py",
         "53e2037a7c6d3670857ca4fb7102e289186fea12eb125653a88bc48bf3b675e5")):
    raw_guard = read_bytes(path)
    if path == "scripts/mutation-test.py":
        # Normalise the one digest line that pins this
        # script, so updating it there does not move the
        # pin here. Exactly one such line must exist.
        raw_guard, replaced = re.subn(
            rb'CHECK_VERSIONS_SHA256 = "[0-9a-f]{64}"',
            b'CHECK_VERSIONS_SHA256 = "' + b"0" * 64 + b'"',
            raw_guard)
        if replaced != 1:
            sys.exit("check-versions: "
                     "scripts/mutation-test.py must carry "
                     "exactly one CHECK_VERSIONS_SHA256 "
                     "digest pinning this script")
    actual = hashlib.sha256(raw_guard).hexdigest()
    if actual != pinned:
        sys.exit(f"check-versions: {path} bytes {actual} differ "
                 f"from the pinned {pinned}; review the guard/"
                 "build change and update the pin in the same "
                 "change")

# --- platform configuration files, exact -------------------------
# Canonical XML digests (tags, attributes, text; app version
# substituted out) for the manifests and resource XML the
# binaries are built from, and whole-file pins for the R8 rules,
# the icon and .gitignore.
for path, pinned in (
        ("src/android/AndroidManifest.xml",
         "3ac52fc9e9190b465c7f488691f5ca86926672b9138dfe046607fa87b91ab876"),
        ("src/windows/DjnProctor.App/app.manifest",
         "6a4cc3dab8a5132acff48db24f8e73fcd97c92095e23ba740aaad8a3343c434a"),
        ("src/android/res/xml/accessibility_config.xml",
         "de30bd5e3939bfc23e064d2c66af7bd96c2d5cdd6ff8241c3f86f416861a5de2"),
        ("src/android/res/xml/data_extraction_rules.xml",
         "0eb3f9525752bc611a3822feba74f81186068c03c36e07f77a9cad6d6483e3fd"),
        ("src/android/res/xml/device_admin_policies.xml",
         "438853b7fa33a7e329ad6ccc96598c39b4d56d07a59cc1bf3c5a75b5b743e917"),
        ("src/android/res/xml/network_security_config.xml",
         "128ba73a5b5c82efe7a1442df548c4b0c6a22be4357a2dee42f0a9f225c1196f"),
        ("src/android/res/xml/widget_info.xml",
         "426e8df5ace0b668cfd8feaabe387009be8235ff61191eec8c81e1c092363c5a")):
    actual = xml_digest(path)
    if actual != pinned:
        sys.exit(f"check-versions: {path} structure {actual} "
                 f"differs from the pinned {pinned}; review the "
                 "configuration change and update the pin in "
                 "the same change")
for path, pinned in (
        ("src/android/proguard-rules.pro",
         "b91840de6f0e3f95f62c377f5c656549355d22163add96b808bcade638605e06"),
        ("src/windows/DjnProctor.App/app.ico",
         "e5938d3804697fba17b236197f09e099fd72010125c92bd414688a5c2ad6471c"),
        (".gitignore",
         "0f18d1199ff4ce3a71cb021a183255aaed6040a17a6db39cde1294419c1dce40")):
    actual = hashlib.sha256(read_bytes(path)).hexdigest()
    if actual != pinned:
        sys.exit(f"check-versions: {path} bytes {actual} differ "
                 f"from the pinned {pinned}; review the change "
                 "and update the pin in the same change")

# The source Windows manifest, semantically: the same exact
# element/attribute shape verify-binaries.py demands of the
# embedded copy, so needles in a comment cannot mask a real
# elevation request in the source either.
win_root = xml_parse(
    "src/windows/DjnProctor.App/app.manifest")
def _shape(el):
    return [el.tag, dict(el.attrib), (el.text or "").strip(),
            [_shape(child) for child in el]]
_asm1 = "urn:schemas-microsoft-com:asm.v1"
_asm2 = "urn:schemas-microsoft-com:asm.v2"
_asm3 = "urn:schemas-microsoft-com:asm.v3"
_compat = "urn:schemas-microsoft-com:compatibility.v1"
_want_manifest = [f"{{{_asm1}}}assembly",
                  {"manifestVersion": "1.0"}, "", [
    [f"{{{_asm1}}}assemblyIdentity",
     {"version": app_version + ".0", "name": "DjnProctor.app"},
     "", []],
    [f"{{{_asm2}}}trustInfo", {}, "", [
        [f"{{{_asm2}}}security", {}, "", [
            [f"{{{_asm3}}}requestedPrivileges", {}, "", [
                [f"{{{_asm3}}}requestedExecutionLevel",
                 {"level": "asInvoker", "uiAccess": "false"},
                 "", []]]]]]]],
    [f"{{{_compat}}}compatibility", {}, "", [
        [f"{{{_compat}}}application", {}, "", [
            [f"{{{_compat}}}supportedOS",
             {"Id": "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"},
             "", []]]]]],
]]
if _shape(win_root) != _want_manifest:
    sys.exit("check-versions: app.manifest elements/attributes "
             "differ from the reviewed asInvoker manifest")


# --- public files and a primitive secret scan ------------------
# docs/ carries documents and images only: a jar, archive or
# executable dropped there is a public download nobody reviewed.
# Public documents also get a primitive secret scan -- key
# blocks and the common token shapes -- so a pasted credential
# fails here instead of shipping in the docs.
# Internal planning never ships in the public tree: a
# plan, roadmap, strategy, todo or future-work file or
# directory is refused by name at any depth, in any
# directory -- docs/, scripts/, src/ or the root alike --
# whatever it contains. Path components are judged by
# word, so planning-notes/, strategic-notes, a camelCase
# StrategyNotes and an Arabic strategy name all count,
# while a word that merely contains the letters (a
# planet, a todo list inside a longer word) does not.
# A bare notes component counts under docs/, scripts/ and
# the root, where notes are documents, not app data.
# The specification is docs/SPEC.md; plans live outside
# the public tree.
PLANNING_WORDS = {"plan", "plans", "planning", "roadmap",
                  "strategy", "strategic", "internal",
                  "todo", "future", "backlog",
                  "briefing", "memo",
                  "nextsteps", "nextstep",
                  "upcomingfeatures", "upcomingfeature"}
PLANNING_ARABIC = {"استراتيجيه", "استراتيجي", "تخطيط",
                   "خطه", "داخلي", "داخليه",
                   "مذكره", "احاطه"}
# Planning names that are a word pair, not a single word:
# next steps and upcoming features are planning material,
# while a next or upcoming session is the record's own
# future; a road map split by a hyphen is the roadmap.
# Arabic next-steps names likewise, with or without the
# definite article on either word.
PLANNING_PAIRS = {("next", "steps"), ("next", "step"),
                  ("upcoming", "features"),
                  ("upcoming", "feature"),
                  ("road", "map")}
PLANNING_ARABIC_PAIRS = {
    (first, second)
    for first in ("الخطوات", "خطوات",
                  "الميزات", "ميزات")
    for second in ("القادمه", "قادمه", "التاليه",
                   "تاليه", "المقبله", "مقبله")}
# Lookalike letters folded to Latin for name judging, so
# a Cyrillic or Greek homoglyph in a planning word or a
# secret extension is the same name. Accents are dropped
# the same way. Arabic names are untouched by the map.
HOMOGLYPHS = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o",
    "\u0440": "p", "\u0441": "c", "\u0445": "x",
    "\u0443": "y", "\u0456": "i", "\u0458": "j",
    "\u0455": "s", "\u04bb": "h", "\u0501": "d",
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i",
    "\u03ba": "k", "\u03bd": "v", "\u03bf": "o",
    "\u03c1": "p", "\u03c4": "t", "\u03c5": "u",
    "\u03c7": "x", "\u03c9": "w", "\u0131": "i",
    "\u2113": "l",
}
def fold_name(name):
    folded = unicodedata.normalize("NFKC", name).lower()
    folded = "".join(HOMOGLYPHS.get(ch, ch)
                     for ch in folded)
    folded = unicodedata.normalize("NFKD", folded)
    folded = "".join(ch for ch in folded
                     if not unicodedata.combining(ch))
    return re.sub(
        "[\u00ad\u034f\u061c\u180e\u200b-\u200f"
        "\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]",
        "", folded)
def leet_fold(word):
    # Digit-for-letter spellings of a judged word.
    return word.translate(str.maketrans(
        {"0": "o", "1": "i", "3": "e", "4": "a",
         "5": "s", "7": "t", "@": "a", "$": "s"}))
def planning_name(rel, is_dir=False):
    parts = rel.split("/")
    # A code file under src/ may legitimately be named for
    # a session plan or a future-version gate; its
    # directory names are still judged, and a planning
    # name in docs/, scripts/, the root or a document
    # anywhere is still refused.
    code_file = (not is_dir and parts[0] == "src" and
                 judged_ext(parts[-1]) in CODE_EXTS | {
                     "xml", "props", "csproj", "manifest",
                     "pro", "xaml", "resx", "gradle"})
    for index, part in enumerate(parts):
        if code_file and index == len(parts) - 1:
            continue
        stem = part.rsplit(".", 1)[0] if index == len(parts) - 1 \
            else part
        spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", stem)
        words = [fold_name(word).rstrip(" .") for word in
                 re.split(r"[^0-9A-Za-z\u0600-\u06ff]+", spaced)
                 if word]
        # Adjacent pairs are judged as a name too, in
        # leet-folded and Arabic-normalised spelling.
        leet_words = [leet_fold(word) for word in words]
        arabic_words = [normalize_doc(word) for word in words]
        for pair in zip(leet_words, leet_words[1:]):
            if pair in PLANNING_PAIRS:
                return True
        for pair in zip(arabic_words, arabic_words[1:]):
            if pair in PLANNING_ARABIC_PAIRS:
                return True
        for word in words:
            folded = normalize_doc(word)
            if leet_fold(word) in PLANNING_WORDS or \
                    folded in PLANNING_ARABIC:
                return True
            if word == "notes" and (index == 0 or
                                    parts[0] in ("docs",
                                                 "scripts")):
                return True
    return False
for dirpath, dirnames, filenames in os.walk("."):
    dirnames[:] = [d for d in dirnames if d.lower() not in (
        ".git", "__pycache__", "obj", "bin", "build")]
    for name in sorted(dirnames + filenames):
        rel = os.path.join(dirpath, name).replace(os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        if planning_name(rel, name in dirnames):
            sys.exit(f"check-versions: {rel} is an "
                     "internal planning file; plans, "
                     "roadmaps and strategy notes do not "
                     "belong in the public tree")
# The same refusal by content in public documents: a
# strategy or planning note under an innocent name is
# still internal material, in English or Arabic.
for path in md_paths + txt_paths:
    doc_flat = re.sub(r"\s+", " ",
                      normalize_doc(read(path))).lower()
    if re.search(r"\b(?:internal|strategic|strategy|"
                 r"planning) (?:notes?|strategy|plan|"
                 r"roadmap|memo|briefing)\b|"
                 r"\bnotes? (?:for|on) "
                 r"(?:the )?(?:strategy|roadmap|"
                 r"internal)\b", doc_flat) or \
            re.search(r"(?:ملاحظات|خطه) (?:استراتيجيه|"
                      r"داخليه)|استراتيجيه داخليه|"
                      r"احاطه داخليه|"
                      r"مذكره (?:استراتيجيه|تخطيط|داخليه)",
                      doc_flat):
        sys.exit(f"check-versions: {path} carries "
                 "internal planning material (strategy "
                 "or planning notes); it does not belong "
                 "in the public tree")
for dirpath, dirnames, filenames in os.walk("."):
    dirnames[:] = [d for d in dirnames if d not in (
        ".git", "publish", "bin", "build", "obj",
        "__pycache__")]
    if dirpath.replace(os.sep, "/").split("/")[1:2] and \
            dirpath.replace(os.sep, "/").split("/")[1].lower() \
            != "docs":
        continue
    for name in sorted(filenames):
        rel = os.path.join(dirpath, name).replace(os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        if rel.split("/")[0].lower() != "docs":
            continue
        if os.path.islink(os.path.join(dirpath, name)):
            sys.exit(f"check-versions: {rel} is a symlink; "
                     "public documents are regular files")
        if judged_ext(name) not in (
                "md", "markdown", "txt", "text", "rst",
                "adoc", "html", "htm", "png", "jpg",
                "jpeg", "gif", "svg", "webp"):
            sys.exit(f"check-versions: public file {rel} is not "
                     "a document or image; archives, jars and "
                     "executables do not belong in docs/")
SECRET_PATTERNS = [
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
    r"PuTTY-User-Key-File-\d+:",
    r"\bAGE-SECRET-KEY-1[A-Z0-9]{20,}\b",
    r"\bgh[opusr]_[A-Za-z0-9]{20,}\b",
    r"\bgithub_pat_\w{20,}\b",
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    # The same cloud key shapes lowercased.
    r"\b(?:akia|asia)[0-9A-Za-z]{16}\b",
    r"\baiza[0-9a-z_-]{20,}\b",
    r"\bxox[baprs]-[\w-]{10,}\b",
    r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b",
    r"\bAIza[0-9A-Za-z_-]{20,}\b", r"\bglpat-[\w-]{20,}\b",
    r"\bBearer\s+[A-Za-z0-9._-]{20,}\b",
    # A JWT: three base64url segments, the header starting
    # eyJ, with spaces around the dots counting the same.
    r"\beyJ[A-Za-z0-9_-]{8,}\s*\.\s*[A-Za-z0-9_-]{8,}"
    r"\s*\.\s*[A-Za-z0-9_-]{8,}\b",
    r"(?i)aws[_-]?secret[_-]?access[_-]?key['\"]?\s*[:=]\s*"
    r"['\"]?[A-Za-z0-9/+=]{16,}",
    r"\b(?:sk|rk|pk)_live_[A-Za-z0-9]{16,}\b",
    r"\bwhsec_[A-Za-z0-9]{16,}\b",
    r"\bnpm_[A-Za-z0-9]{20,}\b",
    r"\bhf_[A-Za-z0-9]{30,}\b",
    r"\bpypi-AgEI[A-Za-z0-9_-]{20,}\b",
    r"\bgsk_[A-Za-z0-9]{20,}\b",
    r"\bxai-[A-Za-z0-9]{20,}\b",
    r"\bSG\.[\w-]{16,}\.[\w-]{16,}\b",
    r"hooks\.slack\.com/services/[A-Za-z0-9/]+",
    r"discord(?:app)?\.com/api/webhooks/\d+/[\w-]+",
    r"\bya29\.[A-Za-z0-9_-]{20,}\b",
    r"\b\d{8,}:AA[\w-]{30,}\b",
    # Provider token shapes beyond the common ones:
    # Shopify, Linear, Supabase, PlanetScale,
    # Doppler, Vault, a Facebook access token and a
    # Twilio key sid.
    r"\bshpat_[A-Za-z0-9]{16,}\b",
    r"\blin_api_[A-Za-z0-9]{20,}\b",
    r"\bsbp_[A-Za-z0-9]{20,}\b",
    r"\bpscale_tkn_[A-Za-z0-9_-]{16,}\b",
    r"\bdp\.st\.[A-Za-z0-9]{20,}\b",
    r"\bhvs\.[A-Za-z0-9]{16,}\b",
    r"\bEAAA[A-Za-z0-9]{20,}\b",
    r"\bSK[0-9a-f]{32}\b",
    # A database or broker URL carrying a password,
    # and a Basic authorization value. A placeholder
    # password in an example URL is not a credential.
    r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|"
    r"redis|rediss|amqp)://[^\s/:@]*:"
    r"(?!(?:password|example|placeholder|your[-_]|"
    r"changeme|redacted|xxx|\*\*\*|<))"
    r"[^\s/@]{6,}@",
    r"(?i)Authorization:\s*Basic\s+"
    r"(?![<xX*]|example|placeholder)"
    r"[A-Za-z0-9+/=]{16,}",
    # Any URL carrying a password in its userinfo, not
    # only a database or broker URL. A placeholder
    # password or an example host is not a credential.
    r"\b[a-z][a-z0-9+.-]*://[^\s/:@]*:"
    r"(?!(?:password|example|placeholder|your[-_]|"
    r"changeme|redacted|xxx|\*\*\*|<))"
    r"[^\s/@]{6,}@"
    r"(?!(?:[^\s/@]*\.)?example\.(?:com|org|net)\b)",
    # A credential assignment under an Arabic title.
    # The title must carry the separator itself, so a
    # sentence about a passphrase does not match, and a
    # placeholder value is not a credential.
    r"(?:كلمة\s*(?:المرور|السر)|المفتاح\s*(?:السري|الخاص)|"
    r"مفتاح\s*(?:API|الوصول|سري|خاص)|"
    r"(?:ال)?رمز\s*(?:الدخول|التحقق|السري|سري)|"
    r"بيانات\s*الاعتماد|التوكن|السر)"
    r"['\"]?\s*[:=]\s*"
    r"['\"]?(?![<xX*]|your[-_]|example|placeholder)"
    r"[^\s'\"]{8,}",
    # A prefixed token split into space-separated groups,
    # and a credential assignment whose quoted value is
    # split the same way. Groups of four or more, at
    # least three of them, so ordinary spaced words
    # after a title do not assemble into a token.
    r"\b(?:gh[opusr]_|github_pat_|sk-(?:ant-)?|glpat-|"
    r"xox[baprs]-|npm_|hf_|gsk_|xai-|AIza|AKIA|ASIA)"
    r" ?[A-Za-z0-9_-]{2,}(?: [A-Za-z0-9_-]{4,}){2,}\b",
    r"(?i)\b(?:password|passwd|passphrase|"
    r"api[ _-]?key|secret|token|credentials?|"
    r"signing[ _-]?key|private[ _-]?key|"
    r"access[ _-]?key|client[ _-]?secret)"
    r"['\"]?\s*[:=]\s*['\"]"
    r"(?![<xX*]|your[-_]|example|placeholder)"
    r"[A-Za-z0-9_-]{4,}(?: [A-Za-z0-9_-]{4,}){2,}['\"]",
    r"(?i)\b(?:password|passwd|passphrase|"
    r"api[ _-]?key|secret|token|credentials?|"
    r"signing[ _-]?key|encryption[ _-]?key|"
    r"master[ _-]?key|private[ _-]?key|"
    r"access[ _-]?key|client[ _-]?secret|"
    r"auth[ _-]?key)"
    r"['\"]?\s*[:=]\s*"
    r"['\"]?(?![<xX*]|your[-_]|example|placeholder)"
    r"[^\s'\"]{8,}",
    # More provider shapes, a key block in any letter
    # case or dash count, connection-string and header
    # forms, and a labelled recovery phrase. A public
    # key or certificate block matches none.
    r"(?i)-----begin [a-z0-9 ]*private key",
    r"(?i)\bbegin (?:[a-z0-9]+ )*private key\b",
    r"\bGOCSPX-[A-Za-z0-9_-]{16,}\b",
    r"\b1//[A-Za-z0-9_-]{20,}\b",
    r"\bxapp-[A-Za-z0-9-]{16,}\b",
    r"\bdop_v1_[A-Za-z0-9]{32,}\b",
    r"\bdckr_pat_[A-Za-z0-9_-]{16,}\b",
    r"\bpplx-[A-Za-z0-9]{20,}\b",
    r"\br8_[A-Za-z0-9]{20,}\b",
    r"\bsq0(?:atp|csp)-[A-Za-z0-9_-]{16,}\b",
    r"\bkey-[0-9a-f]{32}\b",
    r"\b[0-9a-f]{32}-us\d{1,2}\b",
    r"\bsecret_[A-Za-z0-9]{32,}\b",
    r"\bntn_\d+[A-Za-z0-9]{20,}\b",
    r"\bpat[A-Za-z0-9]{14}\.[0-9a-f]{32,}\b",
    r"\bshp(?:at|ca|pa|ss)_[A-Za-z0-9]{16,}\b",
    r"\bhvb\.[A-Za-z0-9]{16,}\b",
    r"\bdp\.(?:st|pt|sa|ct|scim)\.[A-Za-z0-9]{16,}\b",
    r"\bpscale_(?:tkn|oauth|pw)_[A-Za-z0-9_-]{16,}\b",
    r"\bHRKU-[0-9a-f-]{20,}\b",
    r"\bAAAA[\w-]{7}:APA91b[\w-]{40,}\b",
    r"\baccess_token\$production\$[A-Za-z0-9$]{16,}\b",
    r"\b[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{6}\."
    r"[A-Za-z0-9_-]{27,}\b",
    r"(?i)\b(?:accountkey|sharedaccesssignature|"
    r"sharedaccesskey)\s*=\s*[^\s;'\"]{16,}",
    r"(?i)\bdefaultendpointsprotocol\s*=[^\n]*"
    r"accountkey\s*=",
    r"(?i)\b(?:server|data source)\s*=[^\n;]*;"
    r"[^\n]*(?:password|pwd)\s*=\s*"
    r"(?![<xX*]|your[-_]|example|placeholder)"
    r"[^\s;'\"]{6,}",
    r"(?i)\bpwd\s*=\s*['\"]?"
    r"(?![<xX*]|your[-_]|example|placeholder)"
    r"[^\s;'\"]{8,}",
    r"(?i)authorization:\s*(?:token|apikey|api-key)\s+"
    r"(?![<xX*]|example|placeholder)[A-Za-z0-9._-]{16,}",
    r"(?i)\bx-api-key\s*[:=]\s*"
    r"(?![<xX*]|your[-_]|example|placeholder)"
    r"[A-Za-z0-9._-]{16,}",
    r"(?i)\b(?:cookie|set-cookie):[^\n]*"
    r"(?:session|auth|token)[A-Za-z0-9_-]*\s*=\s*"
    r"[A-Za-z0-9._-]{16,}",
    r"(?i)\b(?:seed phrase|mnemonic(?: phrase)?|"
    r"recovery phrase|backup codes?)\s*[:=]\s*"
    r"(?:[a-z]{3,}\s+){5,}[a-z]{3,}",
    r"(?i)\b\w*key\w*\s*[:=]\s*['\"]?"
    r"(?![<xX*]|your[-_]|example|placeholder|"
    r"changeme|redacted)"
    r"[A-Za-z0-9_\-/+=]{24,}",
]
SECRET_PATTERNS = compile_patterns(SECRET_PATTERNS)
_encoded_cache = {}
def encoded_key_block(text):
    # A private-key block or a token encoded whole --
    # base64, base32 or hex, on one line or wrapped
    # over consecutive lines -- is the same secret.
    # Candidates are decoded and judged on what they
    # decode to, so a hash, a fingerprint or an
    # ordinary encoded value passes.
    cache_key = (len(text), hash(text))
    if cache_key in _encoded_cache:
        return _encoded_cache[cache_key]
    result = _encoded_key_block(text)
    _encoded_cache[cache_key] = result
    return result
def _decoded_secret(decoded):
    if b"PRIVATE KEY" in decoded or \
            b"openssh-key-v1" in decoded or \
            b"PuTTY-User-Key" in decoded or \
            b"AGE-SECRET-KEY" in decoded:
        return True
    return bool(re.search(
        rb"(?:gh[opusr]_|github_pat_|sk-(?:ant-)?|"
        rb"AKIA|ASIA|AIza|glpat-|xox[baprs]-|npm_|hf_|"
        rb"gsk_|xai-|Bearer\s+[A-Za-z0-9._-]{16,}|"
        rb"(?:password|passwd|api[_-]?key|secret|token)"
        rb"\s*[:=]\s*[^\s]{8,})", decoded))
def _encoded_key_block(text):
    candidates = re.findall(
        r"[A-Za-z0-9+/=_-]{32,}", text)
    wrapped = []
    run = []
    for line in text.splitlines():
        stripped = line.strip().strip("\"',")
        if re.fullmatch(r"[A-Za-z0-9+/=_-]{20,}", stripped):
            run.append(stripped)
        else:
            if len(run) > 1:
                wrapped.append("".join(run))
            run = []
    if len(run) > 1:
        wrapped.append("".join(run))
    for candidate in candidates + wrapped:
        body = candidate.rstrip("=")
        if len(body) < 32:
            continue
        padded = body + "=" * (-len(body) % 4)
        try:
            decoded = base64.b64decode(
                padded, altchars=b"-_", validate=False)
        except Exception:
            decoded = b""
        if _decoded_secret(decoded):
            return True
        # The same candidate read as hex or base32.
        if re.fullmatch(r"[0-9a-fA-F]+", body) and \
                len(body) % 2 == 0:
            try:
                if _decoded_secret(bytes.fromhex(body)):
                    return True
            except ValueError:
                pass
        if re.fullmatch(r"[A-Z2-7]+", body):
            try:
                decoded32 = base64.b32decode(
                    body + "=" * (-len(body) % 8))
            except Exception:
                decoded32 = b""
            if _decoded_secret(decoded32):
                return True
    return False
_ROT13 = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")
def secret_variants(text):
    # The same secret with its spelling disguised: an
    # invisible character inside it, HTML entities or
    # percent-encoding over it, letters spaced out,
    # markdown emphasis through it, string literals
    # concatenated around it, or the whole text
    # reversed or rot13'd. Each variant is judged by
    # the same shapes, so an ordinary document, whose
    # variants contain no token shape, passes.
    variants = [text]
    normalised = normalize_doc(text)
    if normalised != text:
        variants.append(normalised)
    for decoded in (html.unescape(text),
                    urllib.parse.unquote(text)):
        if decoded != text:
            variants.append(decoded)
    despaced = despace_letters(
        re.sub(r"\s+", " ", normalised))
    if despaced != normalised:
        variants.append(despaced)
    unmarked = re.sub(r"[*`]", "", text)
    if unmarked != text:
        variants.append(unmarked)
    joined = re.sub(r"['\"]\s*\+\s*['\"]", "", text)
    joined = re.sub(r"['\"]\s+['\"]", "", joined)
    if joined != text:
        variants.append(joined)
    variants.append(text[::-1])
    variants.append(text.translate(_ROT13))
    return variants
for path in md_paths + txt_paths:
    doc_text = read(path)
    for variant in secret_variants(doc_text):
        variant_lower = variant.lower()
        variant_cache = {}
        for entry in SECRET_PATTERNS:
            if pattern_search(entry, variant,
                              variant_lower, variant_cache):
                sys.exit(f"check-versions: {path} appears to "
                         "contain a secret (key block or "
                         "token shape); public documents "
                         "carry no credentials")
    if encoded_key_block(doc_text):
        sys.exit(f"check-versions: {path} appears to contain "
                 "a secret (base64-encoded key block); "
                 "public documents carry no credentials")
# Embedded text in an image is public text too: a token
# or a claim in image metadata ships with the image.
for path in image_paths:
    image_text = read_bytes(path).decode("utf-8", "ignore")
    flat_image = re.sub(
        r"\s+", " ", normalize_doc(image_text))
    image_lower = image_text.lower()
    for entry in SECRET_PATTERNS:
        if pattern_search(entry, image_text, image_lower):
            sys.exit(f"check-versions: {path} appears to "
                     "contain a secret in embedded image "
                     "text; public images carry no "
                     "credentials")
    flat_image_lower = flat_image.lower()
    for entry in ABSOLUTE_CLAIMS + AUTHORSHIP_PATTERNS:
        if pattern_search(entry, flat_image,
                          flat_image_lower):
            sys.exit(f"check-versions: {path} carries an "
                     "authorship or unpublished claim in "
                     "embedded image text; public images "
                     "describe only what is released")

# Secret-bearing files by name, anywhere in the tree --
# build output and publish/ included, letter case and
# trailing space/dot spellings included: an env file, a
# PEM/key file, a keystore, signing material or a user
# backup in the tree is refused whatever it contains.
# The .gitignore patterns are the net; this is the check
# that a copy which landed anyway cannot pass.
SECRET_EXTS = {"pem", "keystore", "jks", "p12", "pfx",
               "key", "der", "djnproctor", "ppk",
               "asc", "gpg", "pgp", "kdbx", "keytab",
               "pkcs12", "jceks", "mobileprovision",
               "p8", "ovpn", "env", "snk", "pvk", "jwk",
               "age", "keyring", "tfstate", "tfvars",
               "kdb", "kwallet", "keypair", "keyfile"}
def public_signing_name(name):
    # A public signing certificate or public key is
    # publishable material; private, secret or material
    # wording overrides the public marker, and the walk
    # below still refuses private-key content under a
    # public name.
    words = [leet_fold(word) for word in
             re.split(r"[^a-z0-9]+", fold_name(name)) if word]
    return "public" in words and any(
        word in ("key", "certificate", "cert", "signing")
        for word in words) and not any(
        word in ("private", "secret", "secrets",
                 "material", "credentials", "password",
                 "token") for word in words)
def secret_filename(name):
    # Homoglyph, accent, fullwidth and invisible-letter
    # spellings are folded first, so an extension with a
    # lookalike letter is the same extension.
    lower = fold_name(name).rstrip(" .")
    lower = lower.split(":")[0].rstrip(" .")
    if public_signing_name(name):
        return False
    # A backup spelling of a secret-bearing name is
    # the same material under another suffix: judge
    # the name with backup suffixes stripped, so a
    # key or backup copy cannot pass by renaming.
    core = lower
    while core.endswith((".bak", ".old", ".save",
                          ".orig", ".swp", ".backup",
                          ".tmp", ".temp", ".copy",
                          ".disabled", "~")):
        core = core[:-1] if core.endswith("~") \
            else core.rsplit(".", 1)[0]
        core = core.rstrip(" .")
    if core != lower and secret_filename(core):
        return True
    if lower in (".env", ".envrc", "signing.env",
                 "google-services.json",
                 "googleservice-info.plist",
                 "local.properties", "credentials",
                 ".npmrc", ".pypirc", ".netrc",
                 ".dockercfg", ".secret", "wallet.dat",
                 "shadow", "passwd", "htpasswd",
                 ".htpasswd", "master.passwd",
                 "kubeconfig", ".kubeconfig",
                 "dockerconfig", ".boto", ".s3cfg",
                 "rclone.conf", "wireguard.conf",
                 "ansible-vault", "vault-password",
                 "gradle.properties"):
        return True
    # Arabic secret names, normalised spelling: a key,
    # secrets, a passphrase or credential material
    # named in Arabic is the same file.
    arabic_name = normalize_doc(lower)
    if any(word in arabic_name for word in (
            "اسرار", "مفتاح", "كلمه-المرور", "كلمه_المرور",
            "بيانات-الاعتماد", "بيانات_الاعتماد",
            "رمز-الدخول", "رمز_الدخول")):
        return True
    if lower.startswith((".env.", ".envrc.")) or \
            lower.endswith(".env"):
        return True
    if lower.startswith(("id_rsa", "id_ed25519",
                         "id_ecdsa", "id_dsa", "id_xmss",
                         "credentials.", "credentials-",
                         "credentials_",
                         "service-account",
                         "service_account",
                         "serviceaccount",
                         "firebase-adminsdk-",
                         "env.", "env-")):
        return True
    if lower.startswith("env") and lower[3:4] in (
            ".", "-", "_") and any(
            word in lower for word in (
                "local", "prod", "production", "dev",
                "staging", "secret")):
        return True
    if re.fullmatch(r"wg\d*\.conf", lower):
        return True
    spaced_name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ",
                         name)
    words = [leet_fold(word) for word in
             re.split(r"[^a-z0-9]+",
                      fold_name(spaced_name)) if word]
    # A credentials, secret or secrets word in the
    # name, an api/private/gcp key pairing, signing or
    # key material, an auth or token data file, and a
    # key, keystore or signing properties file all name
    # credential material, whatever the prefix or
    # extension. A signing certificate or fingerprint
    # named as such is public material and passes.
    if any(word in ("credentials", "secret",
                    "secrets") for word in words):
        return True
    if any(word in ("material", "materials")
           for word in words) and any(
            word in ("signing", "key", "secret",
                     "secrets", "credential",
                     "credentials", "private")
            for word in words):
        return True
    if "key" in words and any(
            word in ("api", "private", "gcp", "aws",
                     "azure", "signing", "master",
                     "encryption", "access", "ssh",
                     "deploy", "host", "gpg", "pgp",
                     "age", "auth", "session", "client",
                     "server", "release", "prod",
                     "production")
            for word in words):
        return True
    if any(word in ("keyfile", "keypair") for word in words):
        return True
    # A secret extension anywhere in a double extension
    # is the same key file under a second suffix.
    segments = [segment for segment in
                lower.split(".") if segment]
    if any(segment in SECRET_EXTS
           or leet_fold(segment) in SECRET_EXTS
           for segment in segments[1:]):
        return True
    stem = lower.rsplit(".", 1)[0]
    ext = lower.rsplit(".", 1)[1] \
        if "." in lower else ""
    if stem in ("auth", "token") and ext in (
            "json", "yaml", "yml", "txt", "env",
            "properties", "toml", "ini", "cfg"):
        return True
    # A token, password, vault, wallet, seed, cookie
    # or private word in a data or document file name
    # names credential material; the same word in a
    # code file name is a class, not a credential. A
    # signing certificate or fingerprint named as
    # such, and a password policy document, are public
    # material and pass.
    data_ext = ext in (
        "json", "yaml", "yml", "txt", "env", "properties",
        "toml", "ini", "cfg", "conf", "config", "xml",
        "plist", "csv", "log", "md", "text", "dat", "bin",
        "bak", "") or "." not in lower.lstrip(".")
    credential_words = {
        "token", "tokens", "password", "passwords",
        "passwd", "passphrase", "vault", "wallet",
        "seed", "mnemonic", "cookie", "cookies",
        "private", "oauth", "oauth2", "bearer", "jwt",
        "totp", "otp", "authenticator"}
    if data_ext and set(words) & credential_words and \
            not (set(words) & {"policy", "policies",
                               "guide", "help", "faq"} and
                 set(words) & credential_words <=
                 {"password", "passwords", "passwd",
                  "passphrase"}):
        return True
    if ext in ("json", "yaml", "yml", "toml", "ini",
               "cfg", "conf", "config", "env", "dat",
               "plist", "xml") and set(words) & {
            "session", "sessions", "auth", "login",
            "account", "accounts", "user", "users"} and \
            set(words) & {"session", "sessions", "auth",
                          "login"}:
        return True
    if data_ext and "keystore" in words:
        return True
    if data_ext and "signing" in words and not (
            set(words) & {"certificate", "fingerprint",
                          "public"}):
        return True
    if ext == "properties" and any(
            word in ("key", "keystore", "signing",
                     "secret", "secrets", "token",
                     "password", "credentials")
            for word in words):
        return True
    return ext in SECRET_EXTS or \
        leet_fold(ext) in SECRET_EXTS
for dirpath, dirnames, filenames in os.walk("."):
    dirnames[:] = [d for d in dirnames if d not in (
        ".git", "__pycache__")]
    for dirname in sorted(dirnames):
        if judged_name(dirname) in (
                ".ssh", ".aws", ".gnupg", ".azure",
                ".kube", ".docker", "credentials",
                "secrets", ".credentials", ".secrets",
                "keystore", "signing-material"):
            rel = os.path.join(dirpath, dirname).replace(
                os.sep, "/")
            if rel.startswith("./"):
                rel = rel[2:]
            sys.exit(f"check-versions: {rel} is a "
                     "secret-bearing directory; credential "
                     "directories never belong in the tree, "
                     "build output included")
    for name in sorted(filenames):
        rel = os.path.join(dirpath, name).replace(
            os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        if public_signing_name(name):
            # The public marker is judged on content too:
            # private-key material under a public name is
            # still secret-bearing.
            body = read_bytes(rel).decode(
                "utf-8", "ignore")
            if re.search(
                    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY"
                    r"|openssh-key-v1|PuTTY-User-Key"
                    r"|AGE-SECRET-KEY", body) or \
                    encoded_key_block(body):
                sys.exit(f"check-versions: {rel} is a "
                         "secret-bearing file (private-key "
                         "material under a public name); it "
                         "never belongs in the tree, build "
                         "output included")
            continue
        if secret_filename(name):
            sys.exit(f"check-versions: {rel} is a "
                     "secret-bearing file (.env, PEM/key, "
                     "keystore, signing material or user "
                     "backup); it never belongs in the "
                     "tree, build output included")

# Source code gets the same token scan as the documents,
# plus credential assignments: a key pasted into a Java,
# C#, script, workflow or config file fails here, not in
# review. Build output is aside (its JSON is scanned
# below; binaries are verify-binaries.py's job).
# Fixtures are judged, not blanket-exempted: in test
# files and the mutation harness an obviously fake value
# (test/example wording, a sequential or repeated run)
# passes, and a random-looking value still fails there;
# outside fixture paths any token shape fails. A plain
# placeholder assignment (your-..., example, changeme, a
# variable reference) is not a credential anywhere.
def fixture_like(value):
    low = value.lower()
    if any(word in low for word in (
            "test", "example", "placeholder", "fake",
            "dummy", "sample", "changeme", "redacted",
            "your-", "your_", "xxxx", "000000",
            "aaaaaa", "123456", "abcdef", "alphabeta",
            "qwerty")):
        return True
    body = re.sub(r"[^A-Za-z0-9]", "", value)
    if len(body) >= 12 and len(set(body)) <= 3:
        return True
    run = 1
    for a, b in zip(body, body[1:]):
        run = run + 1 if ord(b) == ord(a) + 1 else 1
        if run >= 8:
            return True
    # Sequential-letter fixtures with digits interleaved
    # or case alternating: the letters alone ascend (or
    # descend) in one long run.
    for stream in (re.sub(r"[^a-z]", "", low),
                   re.sub(r"[^0-9]", "", low)):
        run = 1
        for a, b in zip(stream, stream[1:]):
            run = run + 1 if abs(ord(b) - ord(a)) == 1 \
                else 1
            if run >= 8:
                return True
        # Ascending letters with a skipped letter here
        # and there, digits interleaved: still a
        # sequence, not a random key.
        run = 1
        for a, b in zip(stream, stream[1:]):
            step = ord(b) - ord(a)
            run = run + 1 if 1 <= step <= 2 or \
                -2 <= step <= -1 else 1
            if run >= 10:
                return True
    return False
def placeholder_like(value):
    low = value.lower()
    return value[:1] in ("$", "<", "{", "%") or \
        any(word in low for word in (
            "your-", "your_", "example", "placeholder",
            "changeme", "redacted", "xxxx", "insert-",
            "replace-"))
TOKEN_SHAPES = [
    entry for entry in SECRET_PATTERNS
    if not entry[0].pattern.startswith(
        r"(?i)\b(?:password|passwd")
    and not entry[0].pattern.startswith(r"(?i)\b\w*key")]
# Credential assignments are found by scanning for a
# secret-named word first and judging only the short
# tail after it; a single regex with a free prefix is
# quadratic on the large source files.
SECRET_NAME = re.compile(
    r"(?i)password|passwd|passphrase|api[ _-]?key|"
    r"secret|token|credentials?|signing[ _-]?key|"
    r"encryption[ _-]?key|master[ _-]?key|"
    r"private[ _-]?key|access[ _-]?key|"
    r"client[ _-]?secret|auth[ _-]?key|"
    r"كلمة\s*(?:المرور|السر)|المفتاح\s*(?:السري|الخاص)|"
    r"مفتاح\s*(?:الوصول|سري|خاص)|"
    r"رمز\s*(?:الدخول|التحقق|سري)|بيانات\s*الاعتماد")
ASSIGN_TAIL = re.compile(
    r"[\w.-]*[ \t]*[:=][ \t]*"
    r"(?:'([^'\s]{12,})'|\"([^\"\s]{12,})\""
    r"|'([A-Za-z0-9_-]{4,}(?: [A-Za-z0-9_-]{4,}){2,})'"
    r"|\"([A-Za-z0-9_-]{4,}(?: [A-Za-z0-9_-]{4,}){2,})\""
    r"|([A-Za-z0-9_./+=-]{16,}))")
SOURCE_EXTS = CODE_EXTS | {
    "yml", "yaml", "xml", "props", "csproj", "manifest",
    "pro", "toml", "ini", "cfg", "conf", "config",
    "properties", "xaml", "resx", "gradle", "targets",
    "svg", "html", "htm", "editorconfig", "globalconfig",
    "plist", "reg", "inf", "desktop", "service"}
for dirpath, dirnames, filenames in os.walk("."):
    dirnames[:] = [d for d in dirnames
                   if d.lower() not in (
                       ".git", "__pycache__", "obj",
                       "bin", "build", "publish")]
    for name in sorted(filenames):
        rel = os.path.join(dirpath, name).replace(
            os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        if judged_ext(name) not in SOURCE_EXTS and \
                rel not in ("NOTICE", "LICENSE",
                            ".gitignore"):
            continue
        if rel == "scripts/check-versions.sh":
            # The guard's own pattern definitions are
            # shapes, not credentials; its integrity is
            # review, like the CI file it pins.
            continue
        if rel.startswith(".github/") and re.search(
                r"(?i)co-?authored[- ]by\s*:|"
                r"\b(?:generated|written|authored|created) "
                r"(?:by|with|using) (?:an? |the )?"
                r"(?:ai|chatgpt|claude|gemini|copilot|"
                r"language model)\b|"
                r"\bai[- ](?:generated|written|authored)\b",
                read(rel)):
            sys.exit(f"check-versions: {rel} credits "
                     "authorship to AI; public files carry "
                     "no AI-authorship or co-authorship "
                     "credit")
        fixture_path = ("/tests/" in rel
                        or "DjnProctor.Tests/" in rel
                        or rel == "scripts/mutation-test.py")
        source_text = read(rel)
        source_lower = source_text.lower()
        literal_cache = {}
        for entry in TOKEN_SHAPES:
            pattern, literals = entry
            if literals and not any(
                    _literal_present_cached(
                        literal, source_lower,
                        literal_cache)
                    for literal in literals):
                continue
            for found in pattern.finditer(source_text):
                value = found.group(0)
                if fixture_path and (
                        fixture_like(value)
                        or "PRIVATE KEY" in value):
                    continue
                sys.exit(f"check-versions: {rel} appears "
                         "to contain a secret (key block "
                         "or token shape in source); "
                         "credentials never belong in "
                         "source, scripts or config")
        if not fixture_path and encoded_key_block(source_text):
            sys.exit(f"check-versions: {rel} appears to "
                     "contain a secret (base64-encoded key "
                     "block in source); credentials never "
                     "belong in source, scripts or config")
        for named in SECRET_NAME.finditer(source_text):
            tail = source_text[named.end():named.end() + 160]
            found = ASSIGN_TAIL.match(tail)
            if not found:
                continue
            quoted = (found.group(1) or found.group(2)
                      or found.group(3) or found.group(4))
            value = quoted or found.group(5)
            if not quoted:
                # A bare value counts only as a whole
                # assignment line (env/shell/YAML form),
                # not as an expression in code.
                line_start = source_text.rfind(
                    "\n", 0, named.start()) + 1
                before = source_text[line_start:named.start()]
                after = tail[found.end():].split("\n", 1)[0]
                if not re.fullmatch(
                        r"[ \t]*(?:export[ \t]+)?[\w.-]*",
                        before) or after.strip():
                    continue
            if placeholder_like(value):
                continue
            if fixture_path and fixture_like(value):
                continue
            classes = sum(bool(re.search(cls, value))
                          for cls in (r"[a-z]", r"[A-Z]",
                                      r"\d",
                                      r"[^A-Za-z0-9]"))
            if classes < 2 and len(value) < 20:
                continue
            sys.exit(f"check-versions: {rel} assigns "
                     "a credential-looking value to a "
                     "secret-named variable; "
                     "credentials never belong in "
                     "source, scripts or config")

# Source text carries the same hygiene as the public
# documents: no AI-authorship credit and no
# future-roadmap or unpublished-feature claim in a
# comment or a string, and no internal review marker
# naming a numbered pass in a comment. Naming an AI provider as
# the feature the user links stays legal, as in the
# documents; only crediting the work, or promising work
# that is not released, is refused. The two guard
# scripts that define these patterns are aside for the
# authorship and roadmap wording -- their comments name
# the shapes -- but the marker refusal covers them too.
# A parenthesised marker is refused in whole text files
# as well, so it cannot hide in a string or a document.
ROUND_MARKER = re.compile(
    r"\(\s*(?:android\s+)?round\s*\d+\s*\)"
    r"|\bround[ -](?:\d+|zero|one|two|three|four|five|"
    r"six|seven|eight|nine|ten|eleven|twelve|thirteen|"
    r"fourteen|fifteen|sixteen|seventeen|eighteen|"
    r"nineteen|(?:twenty|thirty|forty|fifty|sixty|"
    r"seventy|eighty|ninety)(?:[- ](?:one|two|three|"
    r"four|five|six|seven|eight|nine))?|one hundred"
    r"(?:[- ](?:and )?(?:\d+|zero|one|two|three|four|"
    r"five|six|seven|eight|nine|ten|eleven|twelve|"
    r"thirteen|fourteen|fifteen|sixteen|seventeen|"
    r"eighteen|nineteen|(?:twenty|thirty|forty|fifty|"
    r"sixty|seventy|eighty|ninety)(?:[- ](?:one|two|"
    r"three|four|five|six|seven|eight|nine))?))?)\b"
    # The same marker in Arabic, normalised spelling
    # and digits: a numbered pass named in a comment
    # is internal in either language.
    r"|(?:ال)?جوله\s*\d+"
    r"|(?:ال)?جوله (?:صفر|مائه|(?:واحد|احد|اثنين|"
    r"ثلاثه|ثلاث|اربعه|اربع|خمسه|خمس|سته|ست|سبعه|"
    r"سبع|ثمانيه|ثمان|تسعه|تسع|عشره|عشر)"
    r"(?: و(?:عشرين|ثلاثين|اربعين|خمسين|ستين|"
    r"سبعين|ثمانين|تسعين))?|عشرين|ثلاثين|"
    r"اربعين|خمسين|ستين|سبعين|ثمانين|تسعين)",
    re.I)
# The joined spelling in a comment: the marker is
# refused in every source file, test suites included.
ROUND_MARKER_JOINED = re.compile(r"\bround\d+\b", re.I)
# The abbreviated spelling of the same marker: a
# letter-and-number tag in a comment, at the start
# of a string literal (the shape test-case names
# take), or as an identifier prefix. The Android
# shrinker shares the tag shape, so a shrinker
# mention in a comment -- its jar, rules, hash or
# version, a path or a list entry naming it -- is
# set aside before the comment search; a bare tag
# with no shrinker context still refuses, and a
# string or identifier tag refuses at any number.
# The rule is absolute: no file is set aside by name.
ABBREV_MARKER = re.compile(
    r"\br(\d{1,4})\b|\bround(\d{1,4})\b", re.I)
STRING_MARKER = re.compile(
    r'"(?:r|R|round|Round)(\d{1,4})(?:\s|[-_:])')
# An identifier prefix: the lowercase and joined forms
# at any number, and the capital form when the suffix
# names the pass itself (a fix, patch or review), so a
# requirement-numbered helper name stays legal while a
# pass-numbered fix name refuses.
IDENT_MARKER = re.compile(
    r"\b(?:r|round|Round)(\d{1,4})[A-Z_]"
    r"|\bR(\d{1,4})(?:Fix|Fixed|Fixes|Patch|Review|"
    r"Pass|Round)\b")
SHRINKER_MENTION = re.compile(
    r"\br8(?:[-./]\S*"
    r"|\s+(?:jar|rules|shrinker|hash|version|"
    r"obfuscation|writes|never|failed|log|shape|"
    r"releases)\b"
    r"|\s*\(|\s+\d+\.\d+|(?=[,)])\s*(?:,|\)))",
    re.I)
def abbrev_marker_numbers(pattern, text):
    return [int(group)
            for found in pattern.finditer(text)
            for group in found.groups() if group]
TODO_MARKER = re.compile(r"\b(?:TODO|FIXME)\b")
FUTURE_COMMENT_CLAIMS = [
    r"\broadmap\b", r"\bcoming soon\b",
    r"\bon the horizon\b", r"\bdown the road\b",
    r"\b(?:internal|strategic|planning) "
    r"(?:memo|briefing|notes?)\b",
    r"(?:في|علي) الافق",
    r"احاطه داخليه|مذكره (?:استراتيجيه|تخطيط|داخليه)",
    r"\bwill (?:add|ship|release|introduce|support|"
    r"implement|bring|launch|include|offer|provide|"
    r"gain)\b",
    r"\b(?:planning|planned|intending|aiming) to "
    r"(?:add|ship|release|introduce|support|"
    r"implement|bring|launch|offer|provide)\b",
    r"\b(?:we|i) (?:plan|intend|aim|hope|expect) to\b",
    r"\bin (?:a |the )?(?:future|later|next) "
    r"(?:version|release|update)\b",
    r"\b(?:future|upcoming|planned|next) "
    r"(?:features?|improvements?|enhancements?)\b",
    r"\bplanned (?:release|version)\b",
    r"\bnot yet (?:available|implemented|supported|"
    r"released|shipped)\b",
    r"\b(?:under|in) (?:active )?development\b",
    r"\bwork in progress\b",
    r"\b(?:plans?|roadmap) (?:for|to)\b",
    # The next release in its other spellings, as in
    # the documents: bare next/upcoming/following/
    # forthcoming release, version, update or build,
    # and the Arabic definite form. A next or upcoming
    # session comment does not match.
    r"\b(?:next|upcoming|following|forthcoming|later|subsequent) "
    r"(?:release|version|update|build)\b",
    r"\b(?:release|version|update) to come\b",
    r"\bnext steps?\b",
    r"(?:سنضيف|سنطلق|سنصدر|سننشر|سندعم|سنوفر|سنقدم)",
    r"خارطه الطريق", r"خطه الطريق", r"قيد التطوير",
    r"في (?:اصدار|نسخه|تحديث) (?:لاحق|قادم|مقبل)",
    r"(?:ال)?(?:اصدار|نسخه|تحديث) "
    r"(?:القادم|المقبل|التالي|اللاحق)",
    r"الخطوات (?:القادمه|التاليه|المقبله)",
    r"\bin the (?:pipeline|works)\b",
    r"\bjust around the corner\b",
    r"\bearly access\b", r"\bwaitlist\b",
    r"\bwill be (?:added|released|available|supported|"
    r"included|introduced|launched|shipped)\b",
    r"\bmore (?:features?|updates?|to come|to follow)\b",
    r"في الطريق", r"قيد (?:الاعداد|التحضير|التنفيذ)",
    r"ترقبوا", r"المزيد (?:قادم|في الطريق)",
    r"(?:ميزات|تحديثات) (?:قادمه|مقبله|مستقبليه)",
]
FUTURE_COMMENT_CLAIMS = compile_patterns(
    FUTURE_COMMENT_CLAIMS, re.I)
# One runtime shape is not a roadmap claim: a widget or
# host refresh that is retried, redrawn or rebuilt when
# the following refresh runs describes the released
# program's own update cycle, not an unreleased
# version. Only that shape is set aside, verb and
# refresh noun together; a bare promise about a coming
# version, or a feature landing in one, still matches
# the claims above.
RUNTIME_UPDATE = re.compile(
    r"\b(?:retried|retry|retries|refreshed|refreshes|"
    r"rebuilt|rebuild|redrawn|repainted|re-?rendered|"
    r"recomputed|recalculated|reloaded|rechecked) "
    r"(?:on|at|in|during|with) (?:the |a )?"
    r"next\s+update\b"
    r"|\bnext\s+(?:widget|runtime|host|refresh|render|"
    r"frame|tick) update\b"
    r"|\bnext\s+update (?:cycle|tick|frame|refresh|"
    r"pass)\b"
    r"|(?:يعاد|تتم اعاده المحاوله) (?:في|عند) "
    r"(?:ال)?تحديث (?:التالي|القادم)"
    r"|(?:ال)?تحديث (?:التالي|القادم) "
    r"(?:للويدجت|للعنصر)",
    re.I)
# Documents carry the same marker refusal as comments:
# the spaced and spelled-out forms, the Arabic form,
# and the abbreviated tag. The shrinker tag is set
# aside only with its context -- its jar, rules or
# obfuscation, a path naming it, or the build-list
# mention beside the SDK -- so a bare tag in a document
# refuses like any other pass number.
DOC_SHRINKER_MENTION = re.compile(
    SHRINKER_MENTION.pattern
    + r"|\bplus (?:the )?r8\b|ملف r8\b"
    + r"|\br8 (?:run|rules|mapping|configuration)\b"
    + r"|\br8(?=\s+لاندرويد)",
    re.I)
for path in md_paths + txt_paths:
    doc_text = re.sub(
        r"\s+", " ", normalize_doc(read(path)))
    if ROUND_MARKER.search(doc_text) or \
            ROUND_MARKER_JOINED.search(doc_text) or \
            abbrev_marker_numbers(
                ABBREV_MARKER,
                DOC_SHRINKER_MENTION.sub(" ", doc_text)):
        sys.exit(f"check-versions: {path} carries an "
                 "internal review marker; public "
                 "documents describe the released work, "
                 "not the passes that produced it")
for dirpath, dirnames, filenames in os.walk("."):
    dirnames[:] = [d for d in dirnames
                   if d.lower() not in (
                       ".git", "__pycache__", "obj",
                       "bin", "build", "publish")]
    for name in sorted(filenames):
        rel = os.path.join(dirpath, name).replace(
            os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        if judged_ext(name) not in SOURCE_EXTS:
            continue
        source_text = read(rel)
        if judged_ext(name) in ("cs", "java") and \
                re.search(r"\(\s*(?:android\s+)?round\s*"
                          r"\d+\s*\)", source_text, re.I):
            sys.exit(f"check-versions: {rel} carries an "
                     "internal review marker; comments "
                     "and strings describe the released "
                     "work, not the passes that "
                     "produced it")
        comments = re.sub(
            r"\s+", " ",
            normalize_doc(comment_text(rel, source_text)))
        if ROUND_MARKER.search(comments) or \
                ROUND_MARKER_JOINED.search(comments):
            sys.exit(f"check-versions: {rel} comment "
                     "carries an internal review marker; "
                     "comments describe the released "
                     "work, not the passes that "
                     "produced it")
        abbrev_numbers = abbrev_marker_numbers(
            ABBREV_MARKER,
            SHRINKER_MENTION.sub(" ", comments))
        # The string and identifier searches scan
        # the whole file, so each runs only when
        # its opening shape is present at all.
        if '"r' in source_text or '"R' in source_text:
            # The shrinker named in a string is the
            # tool, not a pass; every other number at
            # the start of a string tag refuses.
            abbrev_numbers += [
                number for number in abbrev_marker_numbers(
                    STRING_MARKER, source_text)
                if number != 8]
        if "Round" in source_text or "round" in source_text \
                or any(letter + digit in source_text
                       for letter in "rR"
                       for digit in "0123456789"):
            abbrev_numbers += abbrev_marker_numbers(
                IDENT_MARKER, source_text)
        if abbrev_numbers:
            sys.exit(f"check-versions: {rel} carries "
                     "an internal review marker; "
                     "comments, strings and names "
                     "describe the released work, not "
                     "the passes that produced it")
        if TODO_MARKER.search(comments):
            sys.exit(f"check-versions: {rel} comment "
                     "carries a TODO or FIXME marker; "
                     "unfinished-work markers do not "
                     "belong in the public source")
        if rel in ("scripts/check-versions.sh",
                   "scripts/mutation-test.py"):
            continue
        # Authorship and future claims are judged in
        # comments and in quoted strings: a claim in a
        # user-facing string ships exactly as one in a
        # comment does, while code identifiers between
        # them are not prose. Spaced-out letters are
        # judged joined, as in the documents.
        quoted = []
        for line in source_text.splitlines():
            if '"' in line or "'" in line:
                quoted.extend(
                    found.group(0) for found in re.finditer(
                        r'"(?:\\.|[^"\\])*"'
                        r"|'(?:\\.|[^'\\])*'",
                        line))
        flat_source = re.sub(
            r"\s+", " ",
            normalize_doc(comments + "\n"
                          + "\n".join(quoted)))
        comment_texts = [flat_source]
        despaced = despace_letters(flat_source)
        if despaced != flat_source:
            comment_texts.append(despaced)
        if squeezed_claim(flat_source):
            sys.exit(f"check-versions: {rel} comment or "
                     "string credits authorship to AI or "
                     "makes a "
                     "future-roadmap claim in spaced-out "
                     "letters; comments describe only what "
                     "is released, in plain terms")
        comment_lowers = [variant.lower()
                          for variant in comment_texts]
        comment_caches = [{} for _ in comment_texts]
        for entry in AUTHORSHIP_PATTERNS:
            claim = next(
                (found for variant, lowered, cache in zip(
                        comment_texts, comment_lowers,
                        comment_caches)
                 if (found := pattern_search(
                     entry, variant, lowered, cache))),
                None)
            if claim:
                sys.exit(f"check-versions: {rel} comment "
                         f"or string credits authorship "
                         f"to AI "
                         f"{claim.group(0)!r}; public "
                         "files carry no AI-authorship "
                         "or co-authorship credit "
                         "(naming an AI provider as a "
                         "linked feature is not "
                         "authorship)")
        # Comment markers stand between the words of a
        # wrapped comment; drop them so the runtime shape
        # is judged as the sentence it is.
        future_texts = [
            RUNTIME_UPDATE.sub(
                " ", re.sub(
                    r"\s+", " ",
                    re.sub(r"//|/\*|\*/", " ", variant)))
            for variant in comment_texts]
        future_lowers = [variant.lower()
                         for variant in future_texts]
        future_caches = [{} for _ in future_texts]
        for entry in FUTURE_COMMENT_CLAIMS:
            claim = next(
                (found for variant, lowered, cache in zip(
                        future_texts, future_lowers,
                        future_caches)
                 if (found := pattern_search(
                     entry, variant, lowered, cache))),
                None)
            if claim:
                sys.exit(f"check-versions: {rel} comment "
                         "or string makes a "
                         "future-roadmap or "
                         f"unpublished claim "
                         f"{claim.group(0)!r}; comments "
                         "describe only what is "
                         "released, in plain terms")

# Line endings are LF in every text file, README and C#
# included: a CRLF or bare-CR checkout rewrites the
# pinned digests and fingerprints into different bytes,
# so the guard reads the raw bytes, not the decoded
# text where the difference hides. A NUL byte or a
# UTF-16/32 mark in a document or source file is
# refused the same way, in publish/ included, so a
# keyword split by NULs or a UTF-16 page cannot pass
# the text scans by encoding. The one exception is
# the generated third-party notices, whose package
# notice files carry CRLF and whose whole-file pin is
# those exact bytes, in the tree and staged alike.
TEXT_EXTS = DOC_EXTS | CODE_EXTS
for dirpath, dirnames, filenames in os.walk("."):
    dirnames[:] = [d for d in dirnames
                   if d.lower() not in (
                       ".git", "__pycache__", "obj",
                       "bin", "build")]
    for name in sorted(filenames):
        rel = os.path.join(dirpath, name).replace(
            os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        if rel in ("THIRD-PARTY-NOTICES.txt",
                   "publish/release/THIRD-PARTY-NOTICES.txt",
                   "publish/windows/THIRD-PARTY-NOTICES.txt"):
            # Full paths only: the root file and its two
            # staged copies keep their generated CRLF
            # bytes; a same-named file anywhere else gets
            # no exemption from the LF rule.
            continue
        if judged_ext(name) not in TEXT_EXTS and \
                judged_ext(name) != "" and \
                rel not in ("NOTICE", "LICENSE",
                            ".gitignore", ".gitattributes"):
            continue
        raw_text = read_bytes(rel)
        if b"\x00" in raw_text or raw_text.startswith(
                (b"\xff\xfe", b"\xfe\xff")):
            sys.exit(f"check-versions: {rel} carries a "
                     "NUL byte or UTF-16 encoding; "
                     "documents and source are UTF-8, "
                     "LF only")
        if b"\r" in raw_text:
            sys.exit(f"check-versions: {rel} carries "
                     "CRLF or bare-CR line endings; "
                     "text files are LF only, so a "
                     "checkout cannot rewrite the "
                     "pinned bytes")

# JSON anywhere in the tree -- obj/ in any letter case, bin/,
# build/, publish/ included -- is parsed by some tool and can
# be swept into a source archive from a dirty tree. A generated
# assets/dgspec/deps file is shallow, modest, strict JSON
# (no NaN or Infinity, no duplicate keys) and secret-free,
# with secrets judged on the decoded strings so a \uXXXX
# escape cannot hide a key, a JWT, an AWS key or a private-key
# block. A .jsonc/.json5 file, or a .json name with a trailing
# space or dot Windows would strip, is refused outright.
# Ordinary local build output passes.
def decoded_json_text(value):
    if isinstance(value, dict):
        pieces = []
        for key, item in value.items():
            if isinstance(item, str):
                pieces.append(f"{key}={item}")
            pieces.append(str(key))
            pieces.append(decoded_json_text(item))
        return "\n".join(pieces)
    if isinstance(value, list):
        return "\n".join(decoded_json_text(item)
                         for item in value)
    return value if isinstance(value, str) else ""
for dirpath, dirnames, filenames in os.walk("."):
    dirnames[:] = [d for d in dirnames if d not in (
        ".git", "__pycache__")]
    for name in sorted(filenames):
        lower = name.lower()
        rel = os.path.join(dirpath, name).replace(os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        if lower.endswith((".jsonc", ".json5")) or \
                (lower.rstrip(" .").endswith(".json")
                 and not lower.endswith(".json")):
            sys.exit(f"check-versions: {rel} is a JSON variant "
                     "name (.jsonc/.json5 or a trailing space "
                     "or dot); only strict .json is reviewed")
        if not lower.endswith(".json"):
            continue
        size = os.lstat(rel).st_size
        if size > 16 * 1024 * 1024:
            sys.exit(f"check-versions: {rel} is {size} bytes; "
                     "generated JSON is far smaller, an "
                     "outsized file there is refused")
        raw = read(rel)
        depth = 0
        in_string = False
        escaped = False
        for ch in raw:
            if in_string:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_string = False
            elif ch == '"':
                in_string = True
            elif ch in "[{":
                depth += 1
                if depth > 64:
                    sys.exit(f"check-versions: {rel} is nested "
                             "too deeply to be generated "
                             "JSON; refused")
            elif ch in "]}":
                depth -= 1
        decoded = decoded_json_text(strict_json(rel))
        for entry in SECRET_PATTERNS:
            if pattern_search(entry, raw) or \
                    pattern_search(entry, decoded):
                sys.exit(f"check-versions: {rel} appears to "
                         "contain a secret (key block, token, "
                         "JWT or AWS shape, escaped forms "
                         "included); build output carries no "
                         "credentials")
        if encoded_key_block(raw) or \
                encoded_key_block(decoded):
            sys.exit(f"check-versions: {rel} appears to "
                     "contain a secret (base64-encoded key "
                     "block); build output carries no "
                     "credentials")

# --- release documents and minimum systems, semantically -------
# The minimum systems the documents promise are derived from
# the manifests, not restated from memory: Android from
# minSdkVersion, Windows from the supported-OS declaration.
# A document that lowers or raises either promise fails even
# though no pin covers the prose.
android_root = xml_parse("src/android/AndroidManifest.xml")
android_ns = "{http://schemas.android.com/apk/res/android}"
uses_sdk = android_root.find("uses-sdk")
min_sdk = int(uses_sdk.get(f"{android_ns}minSdkVersion"))
target_sdk = int(uses_sdk.get(f"{android_ns}targetSdkVersion"))
ANDROID_RELEASES = {26: "8.0", 27: "8.1", 28: "9", 29: "10",
                    30: "11", 31: "12", 32: "12L", 33: "13",
                    34: "14", 35: "15"}
if min_sdk not in ANDROID_RELEASES:
    sys.exit(f"check-versions: minSdkVersion {min_sdk} has no "
             "reviewed Android release mapping")
readme_flat = re.sub(r"\s+", " ", read("README.md"))
arabic_flat = re.sub(r"\s+", " ", read("README.ar.md"))
if f"Android {ANDROID_RELEASES[min_sdk]} (API {min_sdk}) " \
        "or later" not in readme_flat or \
        "64-bit Windows 10 or later" not in readme_flat:
    sys.exit("check-versions: README.md minimum systems do not "
             f"match the manifests (Android "
             f"{ANDROID_RELEASES[min_sdk]} API {min_sdk}, "
             "64-bit Windows 10)")
if f"أندرويد {ANDROID_RELEASES[min_sdk]} (API {min_sdk}) " \
        "أو أحدث" not in arabic_flat or \
        "ويندوز 10 بنسخة 64 بت أو أحدث" not in arabic_flat:
    sys.exit("check-versions: README.ar.md minimum systems do "
             "not match the manifests")
# The release-assembly job's step order, as the documents
# state it, must match the workflow: Windows, then
# Android, then the release and SBOM assembly, with the
# mutation suite last. A document that puts the mutation
# suite before either platform build contradicts CI.
security_flat = re.sub(r"\s+", " ", read("SECURITY.md"))
for doc_path, doc_flat in (("README.md", readme_flat),
                           ("SECURITY.md", security_flat)):
    if "builds Windows, then Android" not in doc_flat or \
            "mutation-tests the checks last" not in doc_flat or \
            "after both platforms are built" not in doc_flat:
        sys.exit(f"check-versions: {doc_path} does not state "
                 "the release-assembly order as CI runs it "
                 "(Windows, then Android, release and SBOM "
                 "assembly, mutation suite last)")
if "تبني ويندوز ثم أندرويد" not in arabic_flat or \
        "بالطفرات أخيرًا" not in arabic_flat or \
        "بعد بناء المنصتين" not in arabic_flat:
    sys.exit("check-versions: README.ar.md does not state "
             "the release-assembly order as CI runs it "
             "(Windows, then Android, release and SBOM "
             "assembly, mutation suite last)")
for path in md_paths + txt_paths:
    doc_text = re.sub(r"\s+", " ", read(path))
    for release, api in re.findall(
            r"Android (\d+(?:\.\d+)?) \(API (\d+)\)", doc_text):
        if (release, int(api)) != (ANDROID_RELEASES[min_sdk],
                                   min_sdk):
            sys.exit(f"check-versions: {path} states Android "
                     f"{release} (API {api}) as a minimum; the "
                     f"manifest minimum is Android "
                     f"{ANDROID_RELEASES[min_sdk]} (API {min_sdk})")
    for release, api in re.findall(
            r"أندرويد (\d+(?:\.\d+)?) \(API (\d+)\)", doc_text):
        if (release, int(api)) != (ANDROID_RELEASES[min_sdk],
                                   min_sdk):
            sys.exit(f"check-versions: {path} states a minimum "
                     "Android release that does not match the "
                     "manifest")
    if re.search(r"\b32-bit Windows\b", doc_text) or \
            re.search(r"Windows (?:7|8|8\.1|11)\b[^.]{0,40}"
                      r"\bor later\b", doc_text) or \
            re.search(r"(?:needs|requires|minimum)[^.]{0,40}"
                      r"Windows (?:7|8|8\.1|11)\b", doc_text):
        sys.exit(f"check-versions: {path} states a Windows "
                 "minimum that does not match the manifest "
                 "(64-bit Windows 10 or later)")
# Release-version claims in prose must name the app version;
# other components (licence, SDK, PDFsharp, R8, .NET) are named
# beside their numbers and are not release claims.
for path in md_paths + txt_paths:
    doc_text = re.sub(r"\s+", " ", read(path))
    for match in re.finditer(
            r"(?i)\b(?:release|version|إصدار|نسخة)\s+v?"
            r"(\d+\.\d+\.\d+)\b", doc_text):
        context = doc_text[max(0, match.start() - 48):match.start()]
        context = context.rsplit(". ", 1)[-1]
        if re.search(r"(?i)licen[cs]e|sdk|pdfsharp|r8|\.net|"
                     r"java|android|windows|polyform|global\.json",
                     context):
            continue
        if match.group(1) != app_version:
            sys.exit(f"check-versions: {path} claims release "
                     f"version {match.group(1)}; the app version "
                     f"is {app_version}")
# CHANGELOG: one file (duplicates refused in the walk above),
# no duplicated section, the versionCode stated once, and the
# top section is Unreleased or the app version itself.
changelog_headings = re.findall(
    r"(?m)^##\s+(.+?)\s*$", changelog)
if len(changelog_headings) != len(set(changelog_headings)):
    sys.exit("check-versions: CHANGELOG.md repeats a section "
             f"heading: {changelog_headings}")
if not changelog_headings or changelog_headings[0] not in (
        "Unreleased", app_version, f"v{app_version}"):
    sys.exit("check-versions: CHANGELOG.md top section "
             f"{changelog_headings[:1]} is not Unreleased or "
             f"the app version {app_version}")
if len(re.findall(r"Android versionCode: \d+", changelog)) != 1:
    sys.exit("check-versions: CHANGELOG.md must state the "
             "Android versionCode exactly once")

# --- semantic backup for the pinned files ----------------------
# Each file below also carries a whole-file or digest pin. The
# checks here judge meaning, so tampering that updates the pin
# to match -- a weakened licence, a disabled obfuscator, an
# un-ignored keystore, an extra package, a duplicated property
# that MSBuild would take last, an extra manifest permission
# -- still refuses.
license_flat = re.sub(r"\s+", " ", read("LICENSE"))
for phrase in (
        "Required Notice: Copyright (c) Ziad Elbadrashini",
        "PolyForm Noncommercial License 1.0.0",
        "Commercial use requires prior written permission from "
        "Ziad Elbadrashini",
        "must keep the Required Notice above, this license text, "
        "and clear attribution to Ziad Elbadrashini",
        "are reserved by Ziad Elbadrashini and are not licensed",
        "any resale of the software or removal of ownership "
        "notices terminates your licenses immediately",
        "governed by the laws of Egypt",
        "Any noncommercial purpose is a permitted purpose",
        "These terms do not allow you to sublicense or transfer",
        "the software comes as is, without any warranty"):
    if phrase not in license_flat:
        sys.exit(f"check-versions: LICENSE lost {phrase!r}; the "
                 "licence terms are semantic, not only pinned")
if re.search(r"(?i)\b(?:you may|may|can|is permitted to|"
             r"are permitted to|is allowed to|are allowed to|"
             r"permission to|right to|licensed to)\s+"
             r"(?:resell|re-sell|sell copies|sublicense|"
             r"commercially exploit)", license_flat) or \
        re.search(r"(?i)\bresale (?:is|are) (?:permitted|"
                  r"allowed|free|unrestricted|authorised|"
                  r"authorized)", license_flat) or \
        re.search(r"(?i)\bgrant(?:s|ed)?\b[^.]{0,60}"
                  r"\b(?:resale|resell|sublicense)\b",
                  license_flat) or \
        "Permission is hereby granted" in license_flat or \
        re.search(r"(?i)\bcommercial (?:use|deployment|"
                  r"exploitation) is (?:free|permitted|"
                  r"allowed|unrestricted|welcome|"
                  r"encouraged|included)", license_flat) or \
        re.search(r"(?i)\b(?:selling|reselling|"
                  r"redistributing) (?:it |this |copies )?"
                  r"(?:is )?(?:allowed|permitted|welcome|"
                  r"encouraged)", license_flat) or \
        re.search(r"(?i)\byou (?:may|can|are (?:allowed|"
                  r"permitted|authori[sz]ed) to) (?:sell|"
                  r"resell|charge|commercially exploit|"
                  r"use [^.]{0,40}for profit)",
                  license_flat) or \
        re.search(r"(?i)\buse (?:it|this) in (?:a |your )?"
                  r"(?:paid|commercial) (?:product|"
                  r"service|offering)", license_flat) or \
        re.search(r"(?i)\bfor[- ]profit use is "
                  r"(?:allowed|permitted|welcome|free)",
                  license_flat) or \
        re.search(r"(?i)\bcharge customers for",
                  license_flat) or \
        re.search(r"(?i)\ba commercial licen[cs]e is "
                  r"(?:included|granted)", license_flat) or \
        re.search(r"(?i)\bcommercial use is (?:free|permitted|"
                  r"allowed|unrestricted)", license_flat) or \
        re.search(r"(?i)\bcommercial use[^.]{0,40}"
                  r"\bunrestricted\b", license_flat) or \
        re.search(r"(?i)\b(?:free for (?:commercial|"
                  r"business) use|\b(?:commercial|business) "
                  r"(?:use|deployment) (?:is )?(?:free|at no "
                  r"cost|without charge|costs nothing)|you "
                  r"are free to use[^.]{0,40}commercial|"
                  r"(?:resale|redistribution|sublicensing) "
                  r"is (?:welcome|encouraged)|(?:sell|resell|"
                  r"redistribute) (?:it )?(?:for a fee|for "
                  r"money)|charge (?:money|a fee) for|"
                  r"moneti[sz]e|no permission (?:is )?"
                  r"(?:needed|required))", license_flat) or \
        re.search(r"\bMIT License\b|\bAGPL\b|\bGPLv?3\b|"
                  r"Apache License", license_flat):
    sys.exit("check-versions: LICENSE grants commercial, "
             "resale or MIT terms it must not grant; a "
             "contradictory MIT, AGPL, resale grant or "
             "unrestricted-commercial statement is refused "
             "by meaning")
notice_flat = re.sub(r"\s+", " ", notice)
if re.search(r"(?i)\bcommercial use is (?:free|permitted|"
             r"allowed|unrestricted)", notice_flat) or \
        re.search(r"(?i)\b(?:free for (?:commercial|"
                  r"business) use|\b(?:commercial|business) "
                  r"use (?:is )?(?:free|at no cost|costs "
                  r"nothing)|(?:sell|resell|redistribute) "
                  r"(?:it )?(?:for a fee|for money))",
                  notice_flat) or \
        re.search(r"(?i)\bcommercial use[^.]{0,40}"
                  r"\bunrestricted\b", notice_flat) or \
        re.search(r"(?i)Djn Proctor[^.]{0,80}"
                  r"(?:MIT License|AGPL|GPLv?3|Apache License)",
                  notice_flat) or \
        re.search(r"(?i)(?:this software|the program) itself "
                  r"is licensed under the (?:MIT|AGPL|GPL|"
                  r"Apache)", notice_flat) or \
        re.search(r"(?i)\bcommercial (?:use|deployment|"
                  r"exploitation) is (?:welcome|encouraged|"
                  r"included)|\b(?:selling|reselling|"
                  r"redistributing) (?:it |this |copies )?"
                  r"(?:is )?(?:allowed|permitted|welcome|"
                  r"encouraged)|\byou (?:may|can|are "
                  r"(?:allowed|permitted|authori[sz]ed) to) "
                  r"(?:sell|resell|charge|commercially "
                  r"exploit)|\buse (?:it|this) in (?:a |"
                  r"your )?(?:paid|commercial) (?:product|"
                  r"service|offering)|\bfor[- ]profit use "
                  r"is (?:allowed|permitted|welcome|free)|"
                  r"\bcharge customers for|\ba commercial "
                  r"licen[cs]e is (?:included|granted)",
                  notice_flat):
    sys.exit("check-versions: NOTICE states contradictory "
             "licence terms for Djn Proctor (MIT, AGPL or "
             "unrestricted commercial use); the MIT text there "
             "covers the third-party components only")
for licence_path in ("LICENSE", "NOTICE",
                     "THIRD-PARTY-NOTICES.txt"):
    if os.lstat(licence_path).st_mode & 0o111:
        sys.exit(f"check-versions: {licence_path} is "
                 "executable; licence texts are plain "
                 "documents, not programs")

proguard_lines = [
    re.sub(r"\s+", " ", line).strip()
    for line in read("src/android/proguard-rules.pro").splitlines()
    if line.strip() and not line.lstrip().startswith("#")]
expected_proguard = [
    f"-keep class com.ziad.djnproctor.{name} "
    "{ public <init>(); }"
    for name in ("MainActivity", "ProctorAccessibilityService",
                 "AlarmReceiver", "BootReceiver", "ClockReceiver",
                 "ProctorAdminReceiver", "ProctorWidget",
                 "ShareProvider", "R", "R$*")
] + [
    "-renamesourcefileattribute SourceFile",
    "-assumenosideeffects class android.util.Log {",
    "public static *** v(...);", "public static *** d(...);",
    "public static *** i(...);", "public static *** w(...);",
    "public static *** e(...);", "public static *** wtf(...);",
    "}",
]
if proguard_lines != expected_proguard:
    sys.exit("check-versions: proguard-rules.pro directives "
             f"{proguard_lines} are not exactly the reviewed "
             "keep rules; -dontobfuscate, broad -keep or any "
             "other directive is refused by meaning")

gitignore_lines = [line.strip() for line in
                   read(".gitignore").splitlines()
                   if line.strip()
                   and not line.lstrip().startswith("#")]
for pattern in ("**/bin/", "**/obj/", "publish/", "*.keystore",
                "*.jks", "*.p12", "*.pfx", "*.key", "*.pem",
                "*.der", "id_rsa*", "id_ed25519*", ".env",
                ".env.*", "*.env", "signing.env",
                "djn-proctor-signing/", "local.properties",
                "credentials*", "*secret*",
                "google-services.json", "*.djnproctor", "*.apk",
                "*.apk.idsig", "*.exe", "*.dll", "*.pdb",
                "__pycache__/", "*.pyc", "*.zip", "*.tar",
                "*.tar.gz", "*.tgz", "*.7z", "*.rar", "*.nupkg",
                "*.snupkg", "*.aab"):
    if pattern not in gitignore_lines:
        sys.exit(f"check-versions: .gitignore lost {pattern}; "
                 "signing material and archives stay ignored")
if any(line.startswith("!") for line in gitignore_lines):
    sys.exit("check-versions: .gitignore contains a negation "
             "pattern; un-ignoring a reviewed pattern is refused")
if gitignore_lines != ['**/bin/', '**/obj/', 'src/android/build/', 'publish/', '.vs/', '*.user', '*.suo', '*.keystore', '*.jks', '*.p12', '*.pfx', '*.key', '*.pem', '*.der', 'id_rsa*', 'id_ed25519*', '.env', '.env.*', '*.env', 'signing.env', 'djn-proctor-signing/', 'local.properties', 'credentials*', '*secret*', 'google-services.json', '*.djnproctor', '*.apk', '*.apk.idsig', '*.exe', '*.dll', '*.pdb', '__pycache__/', '*.pyc', '*.pyo', '*.zip', '*.tar', '*.tar.gz', '*.tgz', '*.7z', '*.rar', '*.nupkg', '*.snupkg', '*.aab', 'TestResults/', '*.trx', 'test-results/']:
    sys.exit("check-versions: .gitignore lines are not exactly "
             "the reviewed set; a broad pattern such as * or "
             "scripts/ that hides reviewed files is refused "
             "by meaning")

def project_semantics(path):
    root = xml_parse(path)
    if root.get("Sdk") not in (None, "Microsoft.NET.Sdk") or \
            root.get("InitialTargets") is not None or \
            root.get("DefaultTargets") is not None:
        sys.exit(f"check-versions: {path} declares an "
                 "unreviewed SDK or initial/default targets; "
                 "external build logic is refused")
    for el in root.iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag in ("Exec", "Import", "ImportGroup",
                   "UsingTask"):
            sys.exit(f"check-versions: {path} contains "
                     f"<{tag}>; an Exec task or an external "
                     "Import in a csproj/props file runs "
                     "unreviewed build logic and is refused "
                     "by meaning")
    # A conditional property or PropertyGroup must not
    # defeat a reviewed value: MSBuild evaluates groups in
    # order and a condition that holds at build time
    # overwrites the unconditional value above it, so a
    # second <PublishSingleFile Condition=...>false</...>
    # or a conditional group flipping RestoreLockedMode
    # is the reviewed property in name only. The only
    # conditional properties reviewed are the Release
    # debug-symbol pair; every other condition on a
    # property or its group refuses by meaning, whatever
    # the condition says.
    for group in root.findall("PropertyGroup"):
        if group.get("Condition") is not None:
            sys.exit(f"check-versions: {path} has a "
                     "conditional PropertyGroup; conditional "
                     "properties must not defeat the reviewed "
                     "values")
        for child in group:
            if child.get("Condition") is not None and not (
                    child.tag in ("DebugType", "DebugSymbols")
                    and child.get("Condition") ==
                    "'$(Configuration)'=='Release'"):
                sys.exit(f"check-versions: {path} property "
                         f"{child.tag} carries a Condition; "
                         "conditional properties must not "
                         "defeat the reviewed values")
    properties = {}
    for group in root.findall("PropertyGroup"):
        for child in group:
            key = (child.tag, child.get("Condition"))
            if key in properties:
                sys.exit(f"check-versions: {path} repeats the "
                         f"property {child.tag}; MSBuild takes "
                         "the last value, so a duplicate hides "
                         "the reviewed one")
            properties[key] = (child.text or "").strip()
    # No restore source may be named in a project or props
    # file: nuget.config is the one reviewed source list,
    # and a RestoreSources-style property in
    # Directory.Build.props would add a feed the lock file
    # and the mapping never reviewed.
    for (prop_name, _cond) in properties:
        if prop_name.lower() in (
                "restoresources",
                "restoreadditionalprojectsources",
                "restoreadditionalprojectfallbackfolders",
                "restorefallbackfolders",
                "restoreignorefailedsources",
                "restorepackagespath",
                "globalpackagesfolder"):
            sys.exit(f"check-versions: {path} sets "
                     f"{prop_name}; restore sources live "
                     "only in the reviewed nuget.config")
    references = {}
    for kind in ("PackageReference", "ProjectReference",
                 "EmbeddedResource"):
        references[kind] = sorted(
            tuple(sorted(el.attrib.items()))
            for el in root.iter(kind))
    return properties, references

app_props, app_refs = project_semantics(
    "src/windows/DjnProctor.App/DjnProctor.App.csproj")
core_props, core_refs = project_semantics(
    "src/windows/DjnProctor.Core/DjnProctor.Core.csproj")
tests_props, tests_refs = project_semantics(
    "src/windows/DjnProctor.Tests/DjnProctor.Tests.csproj")
shared_props, shared_refs = project_semantics(
    "src/windows/Directory.Build.props")
# Directory.Build.props carries settings only: a package
# reference there would ride into every project under it
# without appearing in any project's reviewed reference
# set, and a project or embedded-resource reference there
# is the same unreviewed reach.
if any(shared_refs[kind] for kind in shared_refs):
    sys.exit("check-versions: Directory.Build.props carries "
             f"references {shared_refs}; shared props set "
             "properties only, packages are referenced by "
             "the reviewed project files alone")
for project_path, want_targets in (
        ("src/windows/DjnProctor.App/DjnProctor.App.csproj",
         ["ExcludeUnusedPdfSharpAssemblies",
          "StripExcludedPdfSharpFromDepsFile"]),
        ("src/windows/DjnProctor.Core/DjnProctor.Core.csproj",
         []),
        ("src/windows/DjnProctor.Tests/DjnProctor.Tests.csproj",
         []),
        ("src/windows/Directory.Build.props", [])):
    target_names = [
        el.get("Name") for el in xml_parse(project_path).iter()
        if el.tag.rsplit("}", 1)[-1] == "Target"]
    if target_names != want_targets:
        sys.exit(f"check-versions: {project_path} targets "
                 f"{target_names} are not exactly the reviewed "
                 f"{want_targets}; a new build target is "
                 "refused by meaning")
if app_refs["PackageReference"] != [
        (("Include", "PDFsharp"), ("Version", "[6.2.4]"))] or \
        core_refs["PackageReference"] or \
        tests_refs["PackageReference"]:
    sys.exit("check-versions: PackageReference set changed; "
             "only PDFsharp [6.2.4] in the App project is "
             "reviewed, in exact-version form")
for refs, what in ((app_refs, "App"), (tests_refs, "Tests")):
    if refs["ProjectReference"] != [
            (("Include",
              "..\\DjnProctor.Core\\DjnProctor.Core.csproj"),)]:
        sys.exit(f"check-versions: {what} ProjectReference "
                 "changed")
if core_refs["ProjectReference"]:
    sys.exit("check-versions: Core gained a ProjectReference")
for props, want, what in (
        (shared_props, {
            "RestorePackagesWithLockFile": "true",
            "RestoreLockedMode": "true",
            "NuGetAudit": "true", "NuGetAuditMode": "all",
            "NuGetAuditLevel": "low",
            "TreatWarningsAsErrors": "true",
            "Deterministic": "true",
            "IncludeSourceRevisionInInformationalVersion":
            "false"}, "Directory.Build.props"),
        (app_props, {
            "PublishSingleFile": "true",
            "IncludeNativeLibrariesForSelfExtract": "true",
            "EnableCompressionInSingleFile": "true",
            "TargetLatestRuntimePatch": "true",
            "RuntimeIdentifiers": "win-x64",
            "Deterministic": "true"}, "App csproj")):
    for name, value in want.items():
        if props.get((name, None)) != value:
            sys.exit(f"check-versions: {what} property {name} "
                     f"is {props.get((name, None))!r}, not "
                     f"{value!r}")

# The whole project shape, exactly: the checks above name
# the dangerous families, and this catches the rest of
# what MSBuild would honour under a digest update -- a
# Choose/When conditional group, a case-variant duplicate
# property, a namespaced element, an Sdk element, a
# Compile/Analyzer/Reference item reaching outside the
# tree, a property function, a NoWarn that silences the
# audit, a reviewed target whose hooks or body changed,
# an EmbeddedResource swapped for another file. Any
# element, attribute or text outside the reviewed shape
# refuses by meaning; a deliberate project change
# updates this shape and the digest pin together.
def _exact_shape(el):
    text = (el.text or "").strip()
    if text == app_version:
        text = "{version}"
    return [el.tag, dict(el.attrib), text,
            [_exact_shape(child) for child in el]]


def _shape_diff(want, got, trail="Project"):
    if want == got:
        return None
    if not isinstance(got, list) or len(got) != 4:
        return trail
    if want[0] != got[0]:
        return f"{trail}: element {got[0]!r} != {want[0]!r}"
    if want[1] != got[1]:
        return (f"{trail}<{want[0]}> attributes {got[1]} "
                f"!= {want[1]}")
    if want[2] != got[2]:
        return (f"{trail}<{want[0]}> text {got[2]!r} "
                f"!= {want[2]!r}")
    if len(want[3]) != len(got[3]):
        return (f"{trail}<{want[0]}> has {len(got[3])} "
                f"child elements, not {len(want[3])}")
    for want_child, got_child in zip(want[3], got[3]):
        found = _shape_diff(
            want_child, got_child,
            f"{trail}/{want_child[0]}")
        if found:
            return found
    return trail


EXPECTED_PROJECT_SHAPES = {'src/windows/Directory.Build.props': ['Project',
                                       {},
                                       '',
                                       [['PropertyGroup',
                                         {},
                                         '',
                                         [['RestorePackagesWithLockFile',
                                           {},
                                           'true',
                                           []],
                                          ['RestoreLockedMode',
                                           {},
                                           'true',
                                           []],
                                          ['NuGetAudit',
                                           {},
                                           'true',
                                           []],
                                          ['NuGetAuditMode',
                                           {},
                                           'all',
                                           []],
                                          ['NuGetAuditLevel',
                                           {},
                                           'low',
                                           []],
                                          ['WarningsAsErrors',
                                           {},
                                           '$(WarningsAsErrors);NU1900;NU1901;NU1902;NU1903;NU1904',
                                           []],
                                          ['TreatWarningsAsErrors',
                                           {},
                                           'true',
                                           []],
                                          ['Deterministic',
                                           {},
                                           'true',
                                           []],
                                          ['IncludeSourceRevisionInInformationalVersion',
                                           {},
                                           'false',
                                           []]]]]],
 'src/windows/DjnProctor.App/DjnProctor.App.csproj': ['Project',
                                                      {'Sdk': 'Microsoft.NET.Sdk'},
                                                      '',
                                                      [['PropertyGroup',
                                                        {},
                                                        '',
                                                        [['OutputType',
                                                          {},
                                                          'WinExe',
                                                          []],
                                                         ['TargetFramework',
                                                          {},
                                                          'net10.0-windows',
                                                          []],
                                                         ['TargetLatestRuntimePatch',
                                                          {},
                                                          'true',
                                                          []],
                                                         ['RuntimeIdentifiers',
                                                          {},
                                                          'win-x64',
                                                          []],
                                                         ['UseWPF',
                                                          {},
                                                          'true',
                                                          []],
                                                         ['UseWindowsForms',
                                                          {},
                                                          'true',
                                                          []],
                                                         ['InvariantGlobalization',
                                                          {},
                                                          'false',
                                                          []],
                                                         ['SatelliteResourceLanguages',
                                                          {},
                                                          'en',
                                                          []],
                                                         ['Nullable',
                                                          {},
                                                          'enable',
                                                          []],
                                                         ['ImplicitUsings',
                                                          {},
                                                          'enable',
                                                          []],
                                                         ['EnableWindowsTargeting',
                                                          {},
                                                          'true',
                                                          []],
                                                         ['AssemblyName',
                                                          {},
                                                          'DjnProctor',
                                                          []],
                                                         ['RootNamespace',
                                                          {},
                                                          'DjnProctor.App',
                                                          []],
                                                         ['ApplicationIcon',
                                                          {},
                                                          'app.ico',
                                                          []],
                                                         ['ApplicationManifest',
                                                          {},
                                                          'app.manifest',
                                                          []],
                                                         ['ApplicationHighDpiMode',
                                                          {},
                                                          'PerMonitorV2',
                                                          []],
                                                         ['Version',
                                                          {},
                                                          '{version}',
                                                          []],
                                                         ['Company',
                                                          {},
                                                          'Ziad '
                                                          'Elbadrashini',
                                                          []],
                                                         ['Copyright',
                                                          {},
                                                          'Copyright '
                                                          '(c) Ziad '
                                                          'Elbadrashini',
                                                          []],
                                                         ['Product',
                                                          {},
                                                          'Djn Proctor',
                                                          []],
                                                         ['Description',
                                                          {},
                                                          'Djn '
                                                          'Proctor: a '
                                                          'strict '
                                                          'deep-focus '
                                                          'tool you '
                                                          'install for '
                                                          'yourself. '
                                                          'Local only, '
                                                          'no account.',
                                                          []],
                                                         ['Deterministic',
                                                          {},
                                                          'true',
                                                          []],
                                                         ['DebugType',
                                                          {'Condition': "'$(Configuration)'=='Release'"},
                                                          'none',
                                                          []],
                                                         ['DebugSymbols',
                                                          {'Condition': "'$(Configuration)'=='Release'"},
                                                          'false',
                                                          []],
                                                         ['PublishSingleFile',
                                                          {},
                                                          'true',
                                                          []],
                                                         ['IncludeNativeLibrariesForSelfExtract',
                                                          {},
                                                          'true',
                                                          []],
                                                         ['EnableCompressionInSingleFile',
                                                          {},
                                                          'true',
                                                          []]]],
                                                       ['ItemGroup',
                                                        {},
                                                        '',
                                                        [['Using',
                                                          {'Remove': 'System.Windows.Forms'},
                                                          '',
                                                          []],
                                                         ['Using',
                                                          {'Remove': 'System.Drawing'},
                                                          '',
                                                          []]]],
                                                       ['ItemGroup',
                                                        {},
                                                        '',
                                                        [['PackageReference',
                                                          {'Include': 'PDFsharp',
                                                           'Version': '[6.2.4]'},
                                                          '',
                                                          []]]],
                                                       ['Target',
                                                        {'AfterTargets': 'ComputeResolvedFilesToPublishList',
                                                         'BeforeTargets': 'GenerateSingleFileBundle;GeneratePublishDependencyFile',
                                                         'Name': 'ExcludeUnusedPdfSharpAssemblies'},
                                                        '',
                                                        [['ItemGroup',
                                                          {},
                                                          '',
                                                          [['ResolvedFileToPublish',
                                                            {'Condition': "'%(ResolvedFileToPublish.FileName)' "
                                                                          '== '
                                                                          "'PdfSharp.BarCodes' "
                                                                          'or '
                                                                          "'%(ResolvedFileToPublish.FileName)' "
                                                                          '== '
                                                                          "'PdfSharp.Charting' "
                                                                          'or '
                                                                          "'%(ResolvedFileToPublish.FileName)' "
                                                                          '== '
                                                                          "'PdfSharp.Cryptography' "
                                                                          'or '
                                                                          "'%(ResolvedFileToPublish.FileName)' "
                                                                          '== '
                                                                          "'PdfSharp.Quality' "
                                                                          'or '
                                                                          "'%(ResolvedFileToPublish.FileName)' "
                                                                          '== '
                                                                          "'PdfSharp.Snippets' "
                                                                          'or '
                                                                          "'%(ResolvedFileToPublish.FileName)' "
                                                                          '== '
                                                                          "'PdfSharp.WPFonts'",
                                                             'Remove': '@(ResolvedFileToPublish)'},
                                                            '',
                                                            []]]]]],
                                                       ['Target',
                                                        {'AfterTargets': 'GeneratePublishDependencyFile',
                                                         'BeforeTargets': 'GenerateSingleFileBundle',
                                                         'Condition': "'$(PublishSingleFile)' "
                                                                      '== '
                                                                      "'true'",
                                                         'Name': 'StripExcludedPdfSharpFromDepsFile'},
                                                        '',
                                                        [['PropertyGroup',
                                                          {},
                                                          '',
                                                          [['_DepsFilePath',
                                                            {},
                                                            '$(IntermediateOutputPath)$(AssemblyName).deps.json',
                                                            []],
                                                           ['_DepsText',
                                                            {},
                                                            '$([System.IO.File]::ReadAllText($(_DepsFilePath)))',
                                                            []],
                                                           ['_DepsPattern',
                                                            {},
                                                            '"lib/[^"]*/PdfSharp\\.(BarCodes|Charting|Cryptography|Quality|Snippets|WPFonts)\\.dll": '
                                                            '\\{[^}]*\\},\\s*',
                                                            []],
                                                           ['_DepsText',
                                                            {},
                                                            '$([System.Text.RegularExpressions.Regex]::Replace($(_DepsText), '
                                                            '$(_DepsPattern), '
                                                            "''))",
                                                            []],
                                                           ['_DepsPatternLast',
                                                            {},
                                                            ',\\s*"lib/[^"]*/PdfSharp\\.(BarCodes|Charting|Cryptography|Quality|Snippets|WPFonts)\\.dll": '
                                                            '\\{[^}]*\\}',
                                                            []],
                                                           ['_DepsText',
                                                            {},
                                                            '$([System.Text.RegularExpressions.Regex]::Replace($(_DepsText), '
                                                            '$(_DepsPatternLast), '
                                                            "''))",
                                                            []]]],
                                                         ['Error',
                                                          {'Condition': "$(_DepsText.Contains('PdfSharp.BarCodes')) "
                                                                        'or '
                                                                        "$(_DepsText.Contains('PdfSharp.Charting')) "
                                                                        'or '
                                                                        "$(_DepsText.Contains('PdfSharp.Cryptography')) "
                                                                        'or '
                                                                        "$(_DepsText.Contains('PdfSharp.Quality')) "
                                                                        'or '
                                                                        "$(_DepsText.Contains('PdfSharp.Snippets')) "
                                                                        'or '
                                                                        "$(_DepsText.Contains('PdfSharp.WPFonts'))",
                                                           'Text': 'deps.json '
                                                                   'still '
                                                                   'declares '
                                                                   'an '
                                                                   'excluded '
                                                                   'PDFsharp '
                                                                   'assembly '
                                                                   'after '
                                                                   'stripping; '
                                                                   'the '
                                                                   'deps '
                                                                   'format '
                                                                   'changed, '
                                                                   'update '
                                                                   'StripExcludedPdfSharpFromDepsFile'},
                                                          '',
                                                          []],
                                                         ['WriteLinesToFile',
                                                          {'File': '$(_DepsFilePath)',
                                                           'Lines': '$(_DepsText)',
                                                           'Overwrite': 'true',
                                                           'WriteOnlyWhenDifferent': 'true'},
                                                          '',
                                                          []]]],
                                                       ['ItemGroup',
                                                        {},
                                                        '',
                                                        [['ProjectReference',
                                                          {'Include': '..\\DjnProctor.Core\\DjnProctor.Core.csproj'},
                                                          '',
                                                          []]]],
                                                       ['ItemGroup',
                                                        {},
                                                        '',
                                                        [['EmbeddedResource',
                                                          {'Include': '..\\..\\..\\NOTICE',
                                                           'LogicalName': 'NOTICE'},
                                                          '',
                                                          []],
                                                         ['EmbeddedResource',
                                                          {'Include': '..\\..\\..\\LICENSE',
                                                           'LogicalName': 'LICENSE'},
                                                          '',
                                                          []],
                                                         ['EmbeddedResource',
                                                          {'Include': '..\\..\\..\\THIRD-PARTY-NOTICES.txt',
                                                           'LogicalName': 'THIRD-PARTY-NOTICES.txt'},
                                                          '',
                                                          []],
                                                         ['None',
                                                          {'Remove': 'app.ico'},
                                                          '',
                                                          []],
                                                         ['Resource',
                                                          {'Include': 'app.ico'},
                                                          '',
                                                          []]]]]],
 'src/windows/DjnProctor.Core/DjnProctor.Core.csproj': ['Project',
                                                        {'Sdk': 'Microsoft.NET.Sdk'},
                                                        '',
                                                        [['PropertyGroup',
                                                          {},
                                                          '',
                                                          [['TargetFramework',
                                                            {},
                                                            'net10.0',
                                                            []],
                                                           ['Nullable',
                                                            {},
                                                            'enable',
                                                            []],
                                                           ['ImplicitUsings',
                                                            {},
                                                            'enable',
                                                            []],
                                                           ['RootNamespace',
                                                            {},
                                                            'DjnProctor.Core',
                                                            []],
                                                           ['Version',
                                                            {},
                                                            '{version}',
                                                            []],
                                                           ['Company',
                                                            {},
                                                            'Ziad '
                                                            'Elbadrashini',
                                                            []],
                                                           ['Copyright',
                                                            {},
                                                            'Copyright '
                                                            '(c) Ziad '
                                                            'Elbadrashini',
                                                            []],
                                                           ['Product',
                                                            {},
                                                            'Djn '
                                                            'Proctor',
                                                            []],
                                                           ['Deterministic',
                                                            {},
                                                            'true',
                                                            []],
                                                           ['RestorePackagesWithLockFile',
                                                            {},
                                                            'false',
                                                            []],
                                                           ['RestoreLockedMode',
                                                            {},
                                                            'false',
                                                            []],
                                                           ['DebugType',
                                                            {'Condition': "'$(Configuration)'=='Release'"},
                                                            'none',
                                                            []],
                                                           ['DebugSymbols',
                                                            {'Condition': "'$(Configuration)'=='Release'"},
                                                            'false',
                                                            []]]],
                                                         ['ItemGroup',
                                                          {},
                                                          '',
                                                          [['InternalsVisibleTo',
                                                            {'Include': 'DjnProctor.Tests'},
                                                            '',
                                                            []]]]]],
 'src/windows/DjnProctor.Tests/DjnProctor.Tests.csproj': ['Project',
                                                          {'Sdk': 'Microsoft.NET.Sdk'},
                                                          '',
                                                          [['PropertyGroup',
                                                            {},
                                                            '',
                                                            [['OutputType',
                                                              {},
                                                              'Exe',
                                                              []],
                                                             ['TargetFramework',
                                                              {},
                                                              'net10.0',
                                                              []],
                                                             ['Nullable',
                                                              {},
                                                              'enable',
                                                              []],
                                                             ['ImplicitUsings',
                                                              {},
                                                              'enable',
                                                              []],
                                                             ['RootNamespace',
                                                              {},
                                                              'DjnProctor.Tests',
                                                              []]]],
                                                           ['ItemGroup',
                                                            {},
                                                            '',
                                                            [['ProjectReference',
                                                              {'Include': '..\\DjnProctor.Core\\DjnProctor.Core.csproj'},
                                                              '',
                                                              []]]]]]}
for project_path, want_shape in EXPECTED_PROJECT_SHAPES.items():
    got_shape = _exact_shape(xml_parse(project_path))
    if got_shape != want_shape:
        sys.exit(f"check-versions: {project_path} project "
                 "shape differs from the reviewed shape "
                 f"({_shape_diff(want_shape, got_shape)}); "
                 "every element, attribute and property "
                 "MSBuild honours is reviewed, so a new "
                 "item, property, condition or target body "
                 "is refused by meaning")

permissions = [
    el.get(f"{android_ns}name")
    for el in android_root.iter()
    if el.tag in ("uses-permission",
                  "uses-permission-sdk-23",
                  "uses-permission-sdk-m")]
expected_permissions = [
    "android.permission.INTERNET",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.ACCESS_NOTIFICATION_POLICY",
    "android.permission.SCHEDULE_EXACT_ALARM",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.VIBRATE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
]
application_el = android_root.find("application")
for attr in ("debuggable", "testOnly", "usesCleartextTraffic",
             "allowBackup"):
    if application_el is not None and \
            application_el.get(f"{android_ns}{attr}") in (
                "true", "1"):
        sys.exit(f"check-versions: AndroidManifest sets "
                 f"android:{attr}=true; a debuggable, test-only, "
                 "cleartext or backup-allowed release manifest "
                 "is refused by meaning")
if permissions != expected_permissions:
    sys.exit(f"check-versions: AndroidManifest permissions "
             f"{permissions} are not exactly the reviewed set "
             f"{expected_permissions}")
# Components, semantically: the exact reviewed set of
# activities, services, receivers and providers with
# their exported flags and guarding permissions. A new
# exported component is a new entry point another app
# can reach, and it refuses here by meaning even with
# the manifest digest pin updated to match.
components = []
if application_el is not None:
    for el in application_el:
        if el.tag in ("activity", "activity-alias",
                      "service", "receiver", "provider"):
            components.append((
                el.tag,
                el.get(f"{android_ns}name"),
                el.get(f"{android_ns}exported"),
                el.get(f"{android_ns}permission"),
                el.get(f"{android_ns}authorities")))
expected_components = [
    ("activity", ".MainActivity", "true", None, None),
    ("service", ".ProctorAccessibilityService", "true",
     "android.permission.BIND_ACCESSIBILITY_SERVICE", None),
    ("receiver", ".AlarmReceiver", "false", None, None),
    ("receiver", ".BootReceiver", "true", None, None),
    ("receiver", ".ClockReceiver", "true", None, None),
    ("receiver", ".ProctorAdminReceiver", "true",
     "android.permission.BIND_DEVICE_ADMIN", None),
    ("receiver", ".ProctorWidget", "true", None, None),
    ("provider", ".ShareProvider", "false", None,
     "com.ziad.djnproctor.files"),
]
if components != expected_components:
    sys.exit("check-versions: AndroidManifest components "
             f"{components} are not exactly the reviewed "
             f"set {expected_components}; a new or newly "
             "exported component is refused by meaning")

# The whole manifest shape, exactly, for the same reason:
# the checks above name permissions and components, and
# this catches the rest of what Android would honour
# under a digest update -- a changed package, a
# maxSdkVersion scoping a permission away, a
# sharedUserId, a uses-library, a permission definition,
# an application class or backup agent, a resource
# reference in place of a literal false, a new
# intent-filter action or data scheme, a meta-data or
# queries addition, a provider path-permission. Any
# element or attribute outside the reviewed shape
# refuses by meaning.
def _manifest_shape(el):
    attrs = {}
    for key, value in el.attrib.items():
        if value == app_version:
            value = "{version}"
        if key.endswith("}versionCode"):
            value = "{versionCode}"
        attrs[key] = value
    return [el.tag, attrs, (el.text or "").strip(),
            [_manifest_shape(child) for child in el]]


EXPECTED_MANIFEST_SHAPE = ['manifest',
 {'package': 'com.ziad.djnproctor',
  '{http://schemas.android.com/apk/res/android}versionCode': '{versionCode}',
  '{http://schemas.android.com/apk/res/android}versionName': '{version}'},
 '',
 [['uses-sdk',
   {'{http://schemas.android.com/apk/res/android}minSdkVersion': '26',
    '{http://schemas.android.com/apk/res/android}targetSdkVersion': '34'},
   '',
   []],
  ['uses-permission',
   {'{http://schemas.android.com/apk/res/android}name': 'android.permission.INTERNET'},
   '',
   []],
  ['uses-permission',
   {'{http://schemas.android.com/apk/res/android}name': 'android.permission.POST_NOTIFICATIONS'},
   '',
   []],
  ['uses-permission',
   {'{http://schemas.android.com/apk/res/android}name': 'android.permission.ACCESS_NOTIFICATION_POLICY'},
   '',
   []],
  ['uses-permission',
   {'{http://schemas.android.com/apk/res/android}name': 'android.permission.SCHEDULE_EXACT_ALARM'},
   '',
   []],
  ['uses-permission',
   {'{http://schemas.android.com/apk/res/android}name': 'android.permission.RECEIVE_BOOT_COMPLETED'},
   '',
   []],
  ['uses-permission',
   {'{http://schemas.android.com/apk/res/android}name': 'android.permission.VIBRATE'},
   '',
   []],
  ['uses-permission',
   {'{http://schemas.android.com/apk/res/android}name': 'android.permission.REQUEST_INSTALL_PACKAGES'},
   '',
   []],
  ['uses-permission',
   {'{http://schemas.android.com/apk/res/android}name': 'android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS'},
   '',
   []],
  ['queries',
   {},
   '',
   [['intent',
     {},
     '',
     [['action',
       {'{http://schemas.android.com/apk/res/android}name': 'android.intent.action.MAIN'},
       '',
       []],
      ['category',
       {'{http://schemas.android.com/apk/res/android}name': 'android.intent.category.LAUNCHER'},
       '',
       []]]],
    ['intent',
     {},
     '',
     [['action',
       {'{http://schemas.android.com/apk/res/android}name': 'android.intent.action.DIAL'},
       '',
       []]]]]],
  ['application',
   {'{http://schemas.android.com/apk/res/android}allowBackup': 'false',
    '{http://schemas.android.com/apk/res/android}dataExtractionRules': '@xml/data_extraction_rules',
    '{http://schemas.android.com/apk/res/android}fullBackupContent': 'false',
    '{http://schemas.android.com/apk/res/android}icon': '@mipmap/ic_launcher',
    '{http://schemas.android.com/apk/res/android}label': '@string/app_name',
    '{http://schemas.android.com/apk/res/android}networkSecurityConfig': '@xml/network_security_config',
    '{http://schemas.android.com/apk/res/android}roundIcon': '@mipmap/ic_launcher',
    '{http://schemas.android.com/apk/res/android}supportsRtl': 'true',
    '{http://schemas.android.com/apk/res/android}theme': '@style/AppTheme',
    '{http://schemas.android.com/apk/res/android}usesCleartextTraffic': 'false'},
   '',
   [['activity',
     {'{http://schemas.android.com/apk/res/android}configChanges': 'orientation|screenSize|keyboardHidden|locale|layoutDirection|fontScale|density|screenLayout|smallestScreenSize|uiMode|keyboard|navigation',
      '{http://schemas.android.com/apk/res/android}exported': 'true',
      '{http://schemas.android.com/apk/res/android}launchMode': 'singleTop',
      '{http://schemas.android.com/apk/res/android}name': '.MainActivity',
      '{http://schemas.android.com/apk/res/android}windowSoftInputMode': 'adjustResize'},
     '',
     [['intent-filter',
       {},
       '',
       [['action',
         {'{http://schemas.android.com/apk/res/android}name': 'android.intent.action.MAIN'},
         '',
         []],
        ['category',
         {'{http://schemas.android.com/apk/res/android}name': 'android.intent.category.LAUNCHER'},
         '',
         []]]]]],
    ['service',
     {'{http://schemas.android.com/apk/res/android}exported': 'true',
      '{http://schemas.android.com/apk/res/android}label': '@string/accessibility_label',
      '{http://schemas.android.com/apk/res/android}name': '.ProctorAccessibilityService',
      '{http://schemas.android.com/apk/res/android}permission': 'android.permission.BIND_ACCESSIBILITY_SERVICE'},
     '',
     [['intent-filter',
       {},
       '',
       [['action',
         {'{http://schemas.android.com/apk/res/android}name': 'android.accessibilityservice.AccessibilityService'},
         '',
         []]]],
      ['meta-data',
       {'{http://schemas.android.com/apk/res/android}name': 'android.accessibilityservice',
        '{http://schemas.android.com/apk/res/android}resource': '@xml/accessibility_config'},
       '',
       []]]],
    ['receiver',
     {'{http://schemas.android.com/apk/res/android}exported': 'false',
      '{http://schemas.android.com/apk/res/android}name': '.AlarmReceiver'},
     '',
     []],
    ['receiver',
     {'{http://schemas.android.com/apk/res/android}exported': 'true',
      '{http://schemas.android.com/apk/res/android}name': '.BootReceiver'},
     '',
     [['intent-filter',
       {},
       '',
       [['action',
         {'{http://schemas.android.com/apk/res/android}name': 'android.intent.action.BOOT_COMPLETED'},
         '',
         []],
        ['action',
         {'{http://schemas.android.com/apk/res/android}name': 'android.intent.action.MY_PACKAGE_REPLACED'},
         '',
         []]]]]],
    ['receiver',
     {'{http://schemas.android.com/apk/res/android}exported': 'true',
      '{http://schemas.android.com/apk/res/android}name': '.ClockReceiver'},
     '',
     [['intent-filter',
       {},
       '',
       [['action',
         {'{http://schemas.android.com/apk/res/android}name': 'android.intent.action.TIME_SET'},
         '',
         []],
        ['action',
         {'{http://schemas.android.com/apk/res/android}name': 'android.intent.action.TIMEZONE_CHANGED'},
         '',
         []],
        ['action',
         {'{http://schemas.android.com/apk/res/android}name': 'android.app.action.SCHEDULE_EXACT_ALARM_PERMISSION_STATE_CHANGED'},
         '',
         []]]]]],
    ['receiver',
     {'{http://schemas.android.com/apk/res/android}exported': 'true',
      '{http://schemas.android.com/apk/res/android}label': '@string/admin_label',
      '{http://schemas.android.com/apk/res/android}name': '.ProctorAdminReceiver',
      '{http://schemas.android.com/apk/res/android}permission': 'android.permission.BIND_DEVICE_ADMIN'},
     '',
     [['meta-data',
       {'{http://schemas.android.com/apk/res/android}name': 'android.app.device_admin',
        '{http://schemas.android.com/apk/res/android}resource': '@xml/device_admin_policies'},
       '',
       []],
      ['intent-filter',
       {},
       '',
       [['action',
         {'{http://schemas.android.com/apk/res/android}name': 'android.app.action.DEVICE_ADMIN_ENABLED'},
         '',
         []]]]]],
    ['receiver',
     {'{http://schemas.android.com/apk/res/android}exported': 'true',
      '{http://schemas.android.com/apk/res/android}label': '@string/widget_label',
      '{http://schemas.android.com/apk/res/android}name': '.ProctorWidget'},
     '',
     [['intent-filter',
       {},
       '',
       [['action',
         {'{http://schemas.android.com/apk/res/android}name': 'android.appwidget.action.APPWIDGET_UPDATE'},
         '',
         []]]],
      ['meta-data',
       {'{http://schemas.android.com/apk/res/android}name': 'android.appwidget.provider',
        '{http://schemas.android.com/apk/res/android}resource': '@xml/widget_info'},
       '',
       []]]],
    ['provider',
     {'{http://schemas.android.com/apk/res/android}authorities': 'com.ziad.djnproctor.files',
      '{http://schemas.android.com/apk/res/android}exported': 'false',
      '{http://schemas.android.com/apk/res/android}grantUriPermissions': 'true',
      '{http://schemas.android.com/apk/res/android}name': '.ShareProvider'},
     '',
     []]]]]]
if _manifest_shape(android_root) != EXPECTED_MANIFEST_SHAPE:
    sys.exit("check-versions: AndroidManifest.xml manifest "
             "shape differs from the reviewed shape "
             f"({_shape_diff(EXPECTED_MANIFEST_SHAPE, _manifest_shape(android_root), 'manifest')}); "
             "every element and attribute Android honours "
             "is reviewed, so a new permission scope, "
             "intent-filter, meta-data or application "
             "attribute is refused by meaning")

# --- planted obj/*.nuget.g.* -----------------------------------
# MSBuild imports obj/<project>.nuget.g.props/targets by name.
# A generated one has a narrow shape: known restore properties,
# the package root, and imports of the reviewed packages from
# that root. Anything else -- a Target, an Exec, an arbitrary
# import, a flipped restore property, the wrong project name,
# or a copy outside a project obj/ -- is planted, not generated.
NUGET_G_PROPERTIES = {
    "RestoreSuccess": "True", "RestoreTool": "NuGet",
    "NuGetProjectStyle": "PackageReference",
}
for dirpath, dirnames, filenames in os.walk("."):
    dirnames[:] = [d for d in dirnames if d not in (
        ".git", "publish", "bin", "build", "__pycache__")]
    for name in sorted(filenames):
        if ".nuget.g." not in name:
            continue
        rel = os.path.join(dirpath, name).replace(os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        match = re.fullmatch(
            r"src/windows/(DjnProctor\.(?:App|Core|Tests))/obj/"
            r"\1\.csproj\.nuget\.g\.(props|targets)", rel)
        if not match:
            sys.exit(f"check-versions: {rel} is a nuget.g file "
                     "outside its project obj/ name; planted "
                     "restore imports are refused")
        root = xml_parse(rel)
        namespace = "{http://schemas.microsoft.com/developer/" \
                    "msbuild/2003}"
        for el in root.iter():
            tag = el.tag.replace(namespace, "")
            if tag not in ("Project", "PropertyGroup",
                           "ItemGroup", "ImportGroup", "Import",
                           "SourceRoot") and \
                    tag not in NUGET_G_PROPERTIES and \
                    tag not in ("ProjectAssetsFile",
                                "NuGetPackageRoot",
                                "NuGetPackageFolders",
                                "NuGetToolVersion") and \
                    not tag.startswith("Pkg"):
                sys.exit(f"check-versions: {rel} contains "
                         f"<{tag}>; a generated nuget.g file "
                         "carries no targets or tasks")
            if tag in NUGET_G_PROPERTIES and \
                    (el.text or "").strip() != \
                    NUGET_G_PROPERTIES[tag]:
                sys.exit(f"check-versions: {rel} property "
                         f"{tag} is not the generated value")
            if tag == "Import":
                project = el.get("Project", "")
                if not re.fullmatch(
                        r"\$\(NuGetPackageRoot\)"
                        r"(?:microsoft\.net\.illink\.tasks|"
                        r"microsoft\.extensions\.logging\."
                        r"abstractions|microsoft\.extensions\."
                        r"dependencyinjection\.abstractions|"
                        r"pdfsharp)/[^/]+/(?:build|buildTransitive)"
                        r"/[^']+", project):
                    sys.exit(f"check-versions: {rel} imports "
                             f"{project!r}; only the reviewed "
                             "packages from the NuGet root may "
                             "be imported")



# Names a case-insensitive or normalisation-insensitive
# filesystem, or Windows itself, would collide or
# refuse: two entries in one directory differing only by
# letter case, by Unicode normalisation (NFC against
# NFD), or by a trailing space or dot Windows strips are
# one file on such a checkout; a reserved device name --
# CON, PRN, AUX, NUL, COM1-9, LPT1-9, CONIN$, CONOUT$,
# with any extension -- cannot be checked out there at
# all; and a name carrying a colon is an alternate data
# stream spelling there, while < > " | ? * and control
# characters are not names Windows accepts. Judged in
# every directory walked, build output included, for
# files and directories alike.
WINDOWS_RESERVED = (
    {"con", "prn", "aux", "nul", "conin$", "conout$"}
    | {"com" + str(n) for n in range(1, 10)}
    | {"lpt" + str(n) for n in range(1, 10)})
for dirpath, dirnames, filenames in os.walk("."):
    if dirpath != "." and ".git" in dirnames + filenames:
        nested = os.path.join(dirpath, ".git").replace(
            os.sep, "/")
        if nested.startswith("./"):
            nested = nested[2:]
        sys.exit(f"check-versions: {nested} is a nested "
                 ".git; an embedded repository or submodule "
                 "pointer below the root is unreviewed code "
                 "and configuration, and is refused")
    dirnames[:] = [d for d in dirnames if d != ".git"]
    seen_names = {}
    for name in sorted(dirnames + filenames):
        rel = os.path.join(dirpath, name).replace(os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        if ":" in name:
            sys.exit(f"check-versions: {rel} carries a "
                     "colon in its name; on Windows that is "
                     "an alternate data stream spelling, "
                     "not a file name, and is refused")
        if any(ch in '<>"|?*' or ord(ch) < 32
               for ch in name):
            sys.exit(f"check-versions: {rel} carries a "
                     "character Windows does not accept in "
                     "a file name; it cannot be checked "
                     "out there and is refused")
        if name != name.rstrip(" ."):
            sys.exit(f"check-versions: {rel} ends in a "
                     "space or dot Windows strips; the "
                     "checked-out name would not be the "
                     "reviewed name, and is refused")
        folded = unicodedata.normalize(
            "NFC", name).casefold().rstrip(" .")
        stem = folded.split(".")[0].rstrip(" ")
        if stem in WINDOWS_RESERVED:
            sys.exit(f"check-versions: {rel} is a Windows "
                     "reserved device name; it cannot be "
                     "checked out on Windows and is refused")
        if folded in seen_names and seen_names[folded] != name:
            sys.exit(f"check-versions: {rel} collides with "
                     f"{seen_names[folded]} in the same "
                     "directory under case-insensitive, "
                     "Unicode-normalisation or trailing "
                     "space/dot folding; one of the two "
                     "would shadow the other on a Windows "
                     "or normalisation-insensitive checkout")
        seen_names[folded] = name

# The root .git, when present, is configuration that runs
# code: a hooks path, a filesystem monitor, an SSH or
# pager command, a credential helper, an include, a
# filter/diff/merge driver or an executable hook would
# execute on the next git command in this tree, outside
# every reviewed file. Only the inert checkout shape is
# accepted. Values are never printed: a remote URL or a
# credential helper line can carry a token.
if os.path.lexists(".git"):
    if os.path.islink(".git") or not os.path.isdir(".git"):
        sys.exit("check-versions: .git is not a real "
                 "directory; a gitdir pointer file or a "
                 "symlink would point git at configuration "
                 "outside the reviewed tree")
    for pointer in (".git/commondir",
                    ".git/objects/info/alternates"):
        if os.path.lexists(pointer):
            sys.exit(f"check-versions: {pointer} points "
                     "git at configuration, hooks or "
                     "objects outside the reviewed tree; "
                     "a linked worktree or alternate "
                     "object store is refused")
    for git_config in (".git/config",
                       ".git/config.worktree"):
     if os.path.lexists(git_config) and \
            (os.path.islink(git_config) or
             not os.path.isfile(git_config)):
        sys.exit(f"check-versions: {git_config} is not a "
                 "regular file; a symlinked config "
                 "points git at configuration outside "
                 "the reviewed tree")
     if os.path.isfile(git_config):
         section = ""
         for raw_line in read(git_config).splitlines():
             line = raw_line.strip()
             if line.startswith("["):
                 section = line.strip("[]").split()[0].lower() \
                     if line.strip("[]").split() else ""
                 if section in ("alias", "filter", "diff",
                                "merge", "include",
                                "includeif"):
                     sys.exit(f"check-versions: {git_config} "
                              f"carries a [{section}] "
                              "section; git configuration "
                              "that runs or includes code "
                              "is refused")
                 continue
             key = line.split("=", 1)[0].strip().lower()
             if (section, key) in (
                     ("core", "hookspath"),
                     ("core", "fsmonitor"),
                     ("core", "sshcommand"),
                     ("core", "pager"),
                     ("core", "editor"),
                     ("core", "askpass"),
                     ("core", "gitproxy"),
                     ("protocol", "allow")) or \
                     key in ("sshcommand", "askpass") or \
                     (section == "credential" and
                      key == "helper" and
                      line.split("=", 1)[-1].strip()):
                 sys.exit(f"check-versions: {git_config} sets "
                          f"{section}.{key}; git "
                          "configuration that runs a command "
                          "is refused")
    hooks_dir = ".git/hooks"
    if os.path.lexists(hooks_dir) and \
            (os.path.islink(hooks_dir) or
             not os.path.isdir(hooks_dir)):
        sys.exit("check-versions: .git/hooks is not a "
                 "real directory; a symlinked hooks "
                 "directory runs hooks from outside the "
                 "reviewed tree")
    if os.path.isdir(hooks_dir):
        for hook in sorted(os.listdir(hooks_dir)):
            if hook.endswith(".sample"):
                continue
            hook_path = os.path.join(hooks_dir, hook)
            if os.path.islink(hook_path) or \
                    not os.path.isfile(hook_path):
                sys.exit(f"check-versions: .git/hooks/"
                         f"{hook} is not a regular file; "
                         "a symlinked hook runs code from "
                         "outside the reviewed tree")
            if os.lstat(hook_path).st_mode & 0o111:
                sys.exit(f"check-versions: .git/hooks/"
                         f"{hook} is an executable git "
                         "hook; hooks run outside the "
                         "reviewed tree and are refused")
    info_attributes = ".git/info/attributes"
    if os.path.lexists(info_attributes) and \
            (os.path.islink(info_attributes) or
             not os.path.isfile(info_attributes)):
        sys.exit("check-versions: .git/info/attributes "
                 "is not a regular file; a symlinked "
                 "attributes file rewrites checkout "
                 "behaviour from outside the tree")
    if os.path.isfile(info_attributes) and \
            read(info_attributes).strip():
        sys.exit("check-versions: .git/info/attributes "
                 "is not empty; local attributes can "
                 "rewrite line endings or run filter "
                 "drivers outside the reviewed "
                 ".gitattributes")

# Names and modes first, then the exact inventory below.
# The reviewed tree is an exact file set, not a shape: a new
# script under scripts/, a new C# file the SDK glob would
# compile, a new Java file, resource or document anywhere
# outside build output is unreviewed code or prose riding
# in under a plausible name, however clean its contents
# look. Adding a file is a reviewed change to this list in
# the same change. Build output (obj/, bin/, build/,
# publish/) is not source and is judged by the output
# rules below instead.
EXPECTED_SOURCE_FILES = {
    '.gitattributes',
    '.github/dependabot.yml',
    '.github/workflows/build.yml',
    '.gitignore',
    'CHANGELOG.md',
    'CONTRIBUTING.md',
    'LICENSE',
    'NOTICE',
    'PRIVACY.md',
    'README.ar.md',
    'README.md',
    'SECURITY.md',
    'THIRD-PARTY-NOTICES.txt',
    'design/icon-1024.png',
    'design/icon.ico',
    'docs/SPEC.md',
    'global.json',
    'nuget.config',
    'scripts/check-versions.sh',
    'scripts/make-release.sh',
    'scripts/mutation-test.py',
    'scripts/update-notices.sh',
    'scripts/validate-sbom.py',
    'scripts/verify-binaries.py',
    'src/android/AndroidManifest.xml',
    'src/android/README.md',
    'src/android/build.sh',
    'src/android/java/com/ziad/djnproctor/Ai.java',
    'src/android/java/com/ziad/djnproctor/AlarmReceiver.java',
    'src/android/java/com/ziad/djnproctor/BootReceiver.java',
    'src/android/java/com/ziad/djnproctor/ClockReceiver.java',
    'src/android/java/com/ziad/djnproctor/Engine.java',
    'src/android/java/com/ziad/djnproctor/Exporter.java',
    'src/android/java/com/ziad/djnproctor/Json.java',
    'src/android/java/com/ziad/djnproctor/L.java',
    'src/android/java/com/ziad/djnproctor/Logic.java',
    'src/android/java/com/ziad/djnproctor/MainActivity.java',
    'src/android/java/com/ziad/djnproctor/Manage.java',
    'src/android/java/com/ziad/djnproctor/Model.java',
    'src/android/java/com/ziad/djnproctor/Notify.java',
    'src/android/java/com/ziad/djnproctor/Perms.java',
    'src/android/java/com/ziad/djnproctor/ProctorAccessibilityService.java',
    'src/android/java/com/ziad/djnproctor/ProctorAdminReceiver.java',
    'src/android/java/com/ziad/djnproctor/ProctorWidget.java',
    'src/android/java/com/ziad/djnproctor/ShareProvider.java',
    'src/android/java/com/ziad/djnproctor/Store.java',
    'src/android/java/com/ziad/djnproctor/Ui.java',
    'src/android/java/com/ziad/djnproctor/UpdateCheck.java',
    'src/android/proguard-rules.pro',
    'src/android/res/drawable/ic_launcher_foreground.xml',
    'src/android/res/drawable/ic_stat_seal.xml',
    'src/android/res/drawable/widget_bg.xml',
    'src/android/res/layout/widget_proctor.xml',
    'src/android/res/mipmap-anydpi-v26/ic_launcher.xml',
    'src/android/res/mipmap-hdpi/ic_launcher.png',
    'src/android/res/mipmap-mdpi/ic_launcher.png',
    'src/android/res/mipmap-xhdpi/ic_launcher.png',
    'src/android/res/mipmap-xxhdpi/ic_launcher.png',
    'src/android/res/mipmap-xxxhdpi/ic_launcher.png',
    'src/android/res/values-ar/strings.xml',
    'src/android/res/values/colors.xml',
    'src/android/res/values/strings.xml',
    'src/android/res/values/styles.xml',
    'src/android/res/xml/accessibility_config.xml',
    'src/android/res/xml/data_extraction_rules.xml',
    'src/android/res/xml/device_admin_policies.xml',
    'src/android/res/xml/network_security_config.xml',
    'src/android/res/xml/widget_info.xml',
    'src/android/tests/com/ziad/djnproctor/HeapTest.java',
    'src/android/tests/com/ziad/djnproctor/LogicTest.java',
    'src/android/tests/run.sh',
    'src/android/tools/make_icon.py',
    'src/windows/Directory.Build.props',
    'src/windows/DjnProctor.App/App.xaml',
    'src/windows/DjnProctor.App/App.xaml.cs',
    'src/windows/DjnProctor.App/DjnProctor.App.csproj',
    'src/windows/DjnProctor.App/MainWindow.cs',
    'src/windows/DjnProctor.App/Native.cs',
    'src/windows/DjnProctor.App/Pages.cs',
    'src/windows/DjnProctor.App/Pdf.cs',
    'src/windows/DjnProctor.App/SessionPages.cs',
    'src/windows/DjnProctor.App/SettingsPages.cs',
    'src/windows/DjnProctor.App/Store.cs',
    'src/windows/DjnProctor.App/Strings.cs',
    'src/windows/DjnProctor.App/Ui.cs',
    'src/windows/DjnProctor.App/app.ico',
    'src/windows/DjnProctor.App/app.manifest',
    'src/windows/DjnProctor.App/packages.lock.json',
    'src/windows/DjnProctor.Core/AiProviders.cs',
    'src/windows/DjnProctor.Core/AppState.cs',
    'src/windows/DjnProctor.Core/Crypto.cs',
    'src/windows/DjnProctor.Core/DjnProctor.Core.csproj',
    'src/windows/DjnProctor.Core/ExitEvaluator.cs',
    'src/windows/DjnProctor.Core/ExportCanonical.cs',
    'src/windows/DjnProctor.Core/Guards.cs',
    'src/windows/DjnProctor.Core/IntegrityLog.cs',
    'src/windows/DjnProctor.Core/Models.cs',
    'src/windows/DjnProctor.Core/ProctorText.cs',
    'src/windows/DjnProctor.Core/Reports.cs',
    'src/windows/DjnProctor.Core/Scheduling.cs',
    'src/windows/DjnProctor.Core/Scoring.cs',
    'src/windows/DjnProctor.Core/Unicode16.cs',
    'src/windows/DjnProctor.Tests/DjnProctor.Tests.csproj',
    'src/windows/DjnProctor.Tests/Program.cs',
    'src/windows/DjnProctor.Tests/packages.lock.json',
    'src/windows/build.ps1',
    'src/windows/build.sh',
}
found_source_files = set()
for dirpath, dirnames, filenames in os.walk("."):
    dirnames[:] = [d for d in dirnames if d.lower() not in (
        ".git", "publish", "obj", "bin", "build",
        "__pycache__")]
    for name in filenames:
        rel = os.path.join(dirpath, name).replace(os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        found_source_files.add(rel)
if found_source_files != EXPECTED_SOURCE_FILES:
    sys.exit("check-versions: source file inventory differs "
             "from the reviewed set; unlisted: "
             f"{sorted(found_source_files - EXPECTED_SOURCE_FILES)}, "
             "missing: "
             f"{sorted(EXPECTED_SOURCE_FILES - found_source_files)}; "
             "a new source, script or document file is a "
             "reviewed change to the inventory, never a "
             "silent addition")

# Entry-point scripts carry their executable bit: a guard
# or build script that loses it still runs through an
# explicit interpreter in CI, so nothing else notices --
# until a builder runs it directly and it does not start,
# or a checkout that strips modes ships a tree whose
# documented commands fail. The reviewed entry points are
# executable, by name.
for script_path in (
        "scripts/check-versions.sh", "scripts/make-release.sh",
        "scripts/update-notices.sh", "scripts/verify-binaries.py",
        "scripts/validate-sbom.py", "scripts/mutation-test.py",
        "src/android/build.sh", "src/android/tests/run.sh",
        "src/windows/build.sh",
        "src/android/tools/make_icon.py"):
    if not os.lstat(script_path).st_mode & 0o100:
        sys.exit(f"check-versions: {script_path} is not "
                 "executable; entry-point scripts carry "
                 "their executable bit")

# CRLF in build output: a document or script planted in
# obj/, bin/ or build/ with CRLF endings is not compiler
# output -- the generated shapes there are assemblies,
# caches and the restore/attribute files MSBuild writes,
# which this rule does not judge. A markdown, text, shell,
# Python, PowerShell, YAML, TOML, INI or config file in
# output is prose or code somebody staged where the LF
# rule was not looking, so it is judged by the same rule,
# the staged third-party notices copies excepted by their
# exact paths.
OUTPUT_TEXT_EXTS = {
    "md", "markdown", "txt", "text", "rst", "sh", "bash",
    "zsh", "py", "ps1", "bat", "cmd", "yml", "yaml",
    "toml", "ini", "cfg", "conf", "properties", "gradle",
}
OUTPUT_CRLF_EXEMPT = {
    "publish/release/THIRD-PARTY-NOTICES.txt",
    "publish/windows/THIRD-PARTY-NOTICES.txt",
    "src/android/build/rawres/raw/third_party_notices.txt",
}
for dirpath, dirnames, filenames in os.walk("."):
    dirnames[:] = [d for d in dirnames if d != ".git"]
    parts = [part.lower() for part in
             dirpath.replace(os.sep, "/").split("/")]
    if not any(part in ("obj", "bin", "build", "publish")
               for part in parts):
        continue
    for name in sorted(filenames):
        rel = os.path.join(dirpath, name).replace(os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        if rel in OUTPUT_CRLF_EXEMPT or \
                name.endswith(".FileListAbsolute.txt"):
            # The one text shape MSBuild itself writes
            # into obj/ with platform line endings.
            continue
        if judged_ext(name) not in OUTPUT_TEXT_EXTS:
            continue
        if b"\r" in read_bytes(rel):
            sys.exit(f"check-versions: {rel} carries CRLF "
                     "or bare-CR line endings in build "
                     "output; documents and scripts are LF "
                     "only wherever they sit")


# Directory inventory, with build output at its exact
# locations only: an empty directory is still a change
# to the reviewed tree (a new scripts/ or docs/ folder
# is where the next unreviewed file lands), and an
# obj/, bin/, build/ or publish/ directory anywhere but
# the reviewed output roots is source wearing an output
# name, whose files the name-based walks above skip.
OUTPUT_ROOTS = {
    "publish", "src/android/build",
    "src/windows/DjnProctor.App/obj",
    "src/windows/DjnProctor.App/bin",
    "src/windows/DjnProctor.Core/obj",
    "src/windows/DjnProctor.Core/bin",
    "src/windows/DjnProctor.Tests/obj",
    "src/windows/DjnProctor.Tests/bin",
}
expected_source_dirs = set()
for source_file in EXPECTED_SOURCE_FILES:
    parent = source_file.rsplit("/", 1)[0] \
        if "/" in source_file else ""
    while parent:
        expected_source_dirs.add(parent)
        parent = parent.rsplit("/", 1)[0] \
            if "/" in parent else ""
found_source_dirs = set()
found_exact_files = set()
for dirpath, dirnames, filenames in os.walk("."):
    rel_dir = dirpath.replace(os.sep, "/")
    if rel_dir.startswith("./"):
        rel_dir = rel_dir[2:]
    if rel_dir == ".":
        rel_dir = ""
    kept = []
    for dirname in dirnames:
        rel = f"{rel_dir}/{dirname}" if rel_dir else dirname
        if rel == ".git" or rel in OUTPUT_ROOTS:
            continue
        kept.append(dirname)
        found_source_dirs.add(rel)
    dirnames[:] = kept
    for name in filenames:
        found_exact_files.add(
            f"{rel_dir}/{name}" if rel_dir else name)
if found_source_dirs != expected_source_dirs or \
        found_exact_files != EXPECTED_SOURCE_FILES:
    sys.exit("check-versions: source directory inventory "
             "differs from the reviewed set; unlisted "
             "directories: "
             f"{sorted(found_source_dirs - expected_source_dirs)}, "
             "missing directories: "
             f"{sorted(expected_source_dirs - found_source_dirs)}, "
             "unlisted files: "
             f"{sorted(found_exact_files - EXPECTED_SOURCE_FILES)}; "
             "an empty or output-named directory outside "
             "the reviewed output roots is a reviewed "
             "change, never a silent addition")

# Modes, everywhere but .git internals: no setuid bit, no
# setgid or sticky file, nothing world-writable, and an
# executable bit only where a program belongs -- the
# entry-point scripts in the source tree, the EXE in
# publish/, and binaries in build output. A setgid
# directory alone is inherited group choice, not a
# privilege, and stays legal. A document or source file
# that became executable, or a staged text file that
# did, is not the reviewed tree.
ENTRY_POINT_SCRIPTS = {
    "scripts/check-versions.sh", "scripts/make-release.sh",
    "scripts/update-notices.sh", "scripts/verify-binaries.py",
    "scripts/validate-sbom.py", "scripts/mutation-test.py",
    "src/android/build.sh", "src/android/tests/run.sh",
    "src/windows/build.sh", "src/android/tools/make_icon.py",
}
for dirpath, dirnames, filenames in os.walk("."):
    dirnames[:] = [d for d in dirnames if d != ".git"]
    for name in sorted(dirnames + filenames):
        rel = os.path.join(dirpath, name).replace(os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        mode = os.lstat(rel).st_mode
        if mode & 0o4000:
            sys.exit(f"check-versions: {rel} carries a "
                     "setuid bit; nothing in the reviewed "
                     "tree runs with its owner's privilege")
        if mode & 0o002:
            sys.exit(f"check-versions: {rel} is "
                     "world-writable; reviewed bytes must "
                     "not be swappable by other users")
        if stat.S_ISREG(mode) and mode & 0o3000:
            sys.exit(f"check-versions: {rel} carries a "
                     "setgid or sticky bit; release and "
                     "source files carry no privilege bit")
        if stat.S_ISDIR(mode) and mode & 0o1000:
            sys.exit(f"check-versions: {rel} carries a "
                     "sticky bit; no directory in the "
                     "reviewed tree is a shared drop box")
        if stat.S_ISREG(mode) and mode & 0o111:
            in_output = any(
                rel == root or rel.startswith(root + "/")
                for root in OUTPUT_ROOTS)
            if rel in ENTRY_POINT_SCRIPTS:
                continue
            if in_output and judged_ext(name) not in (
                    OUTPUT_TEXT_EXTS | TEXT_EXTS):
                continue
            sys.exit(f"check-versions: {rel} is "
                     "executable; only the entry-point "
                     "scripts and built binaries carry an "
                     "executable bit, documents and source "
                     "do not")

# publish/, exactly: the three reviewed output
# directories, each with its exact file set when
# present, licence copies byte-identical to the
# repository copies, and a release SHA256SUMS that
# matches the staged files. An extra document, binary
# or staging leftover under publish/ is a release
# nobody reviewed, whatever its extension or endings.
PUBLISH_SETS = {
    "android": {"djn-proctor.apk"},
    "windows": {"DjnProctor.exe", "LICENSE", "NOTICE",
                "THIRD-PARTY-NOTICES.txt"},
    "release": {"DjnProctor.exe", "LICENSE", "NOTICE",
                "THIRD-PARTY-NOTICES.txt",
                "djn-proctor.apk", "sbom.spdx.json",
                "SHA256SUMS"},
}
if os.path.lexists("publish"):
    if os.path.islink("publish") or \
            not os.path.isdir("publish"):
        sys.exit("check-versions: publish is not a real "
                 "directory; staged output is named "
                 "directly, never through a link")
    publish_entries = set(os.listdir("publish"))
    if not publish_entries or \
            not publish_entries <= set(PUBLISH_SETS):
        sys.exit("check-versions: publish/ contains "
                 f"{sorted(publish_entries)}, not a "
                 "non-empty subset of the reviewed "
                 "android/windows/release directories; "
                 "an extra or staging directory there is "
                 "unreviewed output")
    for subdir in sorted(publish_entries):
        stage = f"publish/{subdir}"
        if os.path.islink(stage) or \
                not os.path.isdir(stage):
            sys.exit(f"check-versions: {stage} is not a "
                     "real directory; staged output is "
                     "named directly, never through a link")
        found = set(os.listdir(stage))
        if found != PUBLISH_SETS[subdir]:
            sys.exit(f"check-versions: {stage} contains "
                     f"{sorted(found)}, not exactly "
                     f"{sorted(PUBLISH_SETS[subdir])}; an "
                     "extra document or binary in staged "
                     "output is a release nobody reviewed")
        for name in sorted(found):
            rel = f"{stage}/{name}"
            if os.path.islink(rel) or \
                    not os.path.isfile(rel):
                sys.exit(f"check-versions: {rel} is not "
                         "a regular file; staged output "
                         "is never a link or special file")
            if name == "DjnProctor.exe":
                if not os.lstat(rel).st_mode & 0o111:
                    sys.exit(f"check-versions: {rel} is "
                             "not executable; the one "
                             "program in staged output "
                             "carries its executable bit")
            elif os.lstat(rel).st_mode & 0o111:
                sys.exit(f"check-versions: {rel} is "
                         "executable; only DjnProctor.exe "
                         "in staged output is a program")
            if name in ("LICENSE", "NOTICE",
                        "THIRD-PARTY-NOTICES.txt") and \
                    read_bytes(rel) != read_bytes(name):
                sys.exit(f"check-versions: {rel} differs "
                         f"from the repository {name}; "
                         "staged licence texts are the "
                         "reviewed copies byte for byte")
    if "release" in publish_entries:
        sbom_raw = read_bytes("publish/release/sbom.spdx.json")
        if sbom_raw.startswith(b"\xef\xbb\xbf") or \
                b"\r" in sbom_raw or \
                not sbom_raw.endswith(b"\n") or \
                sbom_raw.endswith(b"\n\n"):
            sys.exit("check-versions: publish/release/"
                     "sbom.spdx.json carries a byte-order "
                     "mark, CRLF endings or a missing or "
                     "doubled final newline; staged text "
                     "is LF only with one final newline")
        try:
            sbom_text = sbom_raw.decode("utf-8")
        except UnicodeDecodeError:
            sys.exit("check-versions: publish/release/"
                     "sbom.spdx.json is not valid UTF-8")
        if not unicodedata.is_normalized("NFC", sbom_text):
            sys.exit("check-versions: publish/release/"
                     "sbom.spdx.json is not NFC; staged "
                     "text carries the reviewed "
                     "normalisation form")
        sums_raw = read_bytes("publish/release/SHA256SUMS")
        try:
            sums_text = sums_raw.decode("ascii")
        except UnicodeDecodeError:
            sys.exit("check-versions: publish/release/"
                     "SHA256SUMS is not ASCII")
        sums_order = ["DjnProctor.exe", "LICENSE",
                      "NOTICE", "THIRD-PARTY-NOTICES.txt",
                      "djn-proctor.apk", "sbom.spdx.json"]
        sums_lines = sums_text.split("\n")
        if sums_lines[-1] != "" or \
                len(sums_lines) != len(sums_order) + 1:
            sys.exit("check-versions: publish/release/"
                     "SHA256SUMS does not end with exactly "
                     "one newline after six lines")
        for line, name in zip(sums_lines, sums_order):
            match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
            if not match or match.group(2) != name or \
                    match.group(1) != hashlib.sha256(
                        read_bytes(
                            f"publish/release/{name}")
                    ).hexdigest():
                sys.exit("check-versions: publish/release/"
                         f"SHA256SUMS line for {name} does "
                         "not match the staged file")

# Byte-order marks in code and configuration, and
# final newlines in the source text: a UTF-8 BOM breaks
# a shebang and rides invisibly into parsers that judge
# the file by its first token, so scripts, source and
# configuration carry none. Prose documents are the
# documented exception -- a BOM there does not refuse,
# and the document scans strip it before judging. A
# missing final newline joins the last line to
# whatever a tool appends next; the generated lock
# files are the one exception, as NuGet writes them
# without one.
BOM_REFUSED_EXTS = CODE_EXTS | {
    "json", "yaml", "yml", "toml", "ini", "cfg", "conf",
    "config", "properties", "xml", "xaml", "resx",
    "gradle", "pro", "manifest", "csproj", "props",
    "targets", "rsp", "nuspec", "sln", "slnx", "user",
    "gitignore", "gitattributes", "editorconfig",
    "globalconfig",
}
for source_file in sorted(EXPECTED_SOURCE_FILES):
    if judged_ext(source_file.rsplit("/", 1)[-1]) \
            not in TEXT_EXTS and source_file not in (
                "LICENSE", "NOTICE", ".gitignore",
                ".gitattributes"):
        continue
    raw = read_bytes(source_file)
    if b"\xef\xbb\xbf" in raw and \
            judged_ext(source_file.rsplit("/", 1)[-1]) \
            in BOM_REFUSED_EXTS:
        sys.exit(f"check-versions: {source_file} carries "
                 "a UTF-8 byte-order mark; scripts, "
                 "source and configuration are plain "
                 "UTF-8 with no BOM")
    if raw and not raw.endswith(b"\n") and \
            not source_file.endswith("packages.lock.json"):
        sys.exit(f"check-versions: {source_file} does "
                 "not end with a newline; text files end "
                 "with a final newline")

print(f"versions consistent: app {list(versions.values())[0]} "
      f"(versionCode {code}), SDK {sdk}, runtime {runtime}, "
      f"PDFsharp {pdfsharp_v}")
PY
