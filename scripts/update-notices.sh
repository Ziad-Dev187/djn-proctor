case $- in *t*) builtin printf '%s: inherited shell option t (one-command) is not a reviewed one; refusing to run\n' 'update-notices' >&2; builtin exit 2;; esac
# Regenerate THIRD-PARTY-NOTICES.txt from the exact package versions
# pinned in packages.lock.json, using the notice files as shipped
# inside those packages in the local NuGet cache. Run after any
# dependency or SDK/runtime change, then update NOTICE to match;
# scripts/check-versions.sh refuses while the versions in NOTICE,
# the lock file, and this file disagree.
#
# The cache is not trusted blindly: for every package in the lock
# file, the cache copy's content hash must equal the locked one, and
# for the runtime packs (which the lock file does not pin; see the
# README building notes) the .nupkg on disk must hash to the SHA-512
# recorded beside it. The recorded SHA-512 sidecar is required for
# every package, never optional, and each notice text taken from the
# extracted cache is compared byte for byte with the same member
# inside the .nupkg itself, so a tampered extraction cannot slip a
# different text into the notices. The new file is written to a
# temporary file and renamed over the old one, so a failed run
# never leaves a truncated notices file behind.
#
# With --check nothing is written: the regenerated text must equal
# the committed THIRD-PARTY-NOTICES.txt byte for byte. CI runs it
# that way after a restore has populated the NuGet cache.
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
  _guard_name='update-notices'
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
NUGET="${NUGET_PACKAGES:-$HOME/.nuget/packages}"
CHECK=0
case $# in
  0) ;;
  1) [ "$1" = "--check" ] && CHECK=1 || {
       echo "usage: $0 [--check]" >&2; exit 2; } ;;
  *) echo "usage: $0 [--check]" >&2; exit 2 ;;
esac
LOCK=src/windows/DjnProctor.App/packages.lock.json

# One python pass: resolve versions from the lock file, verify the
# cache against it, verify the "same notice file" claims byte for
# byte, and print the part list for the shell to assemble.
PLAN="$("$_python3" -I - "$LOCK" "$NUGET" <<'PY'
import base64, hashlib, json, os, re, sys, zipfile
import xml.etree.ElementTree as ET
lock_path, nuget = sys.argv[1], sys.argv[2]
def _no_dupes(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            sys.exit(f"update-notices: JSON contains {key!r} twice")
        obj[key] = value
    return obj
def _strict_json_bytes(raw):
    # UTF-8 only: json.loads on bytes auto-detects
    # UTF-16/32, which no other text check here accepts.
    if b"\x00" in raw or raw.startswith(
            (b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        raise ValueError("NUL byte or byte-order mark")
    def _no_constants(name):
        raise ValueError(
            f"{name}; strict JSON has no NaN or Infinity")
    return json.loads(raw.decode("utf-8"),
                      object_pairs_hook=_no_dupes,
                      parse_constant=_no_constants)
lock = _strict_json_bytes(open(lock_path, "rb").read())
pinned = {}
for deps in lock["dependencies"].values():
    for name, info in deps.items():
        if "resolved" in info:
            pinned[name.lower()] = (name, info["resolved"],
                                    info.get("contentHash"))
# The lock set is exact here too, not only in
# check-versions.sh: an extra package in the lock file
# would otherwise be silently ignored by the notices
# regeneration while shipping in the EXE without a
# notice, and a missing one would drop its notice.
EXPECTED_LOCK = {
    "microsoft.net.illink.tasks", "pdfsharp",
    "microsoft.extensions.logging.abstractions",
    "microsoft.extensions.dependencyinjection.abstractions",
}
if set(pinned) != EXPECTED_LOCK:
    sys.exit("update-notices: lock file package set "
             f"{sorted(pinned)} is not exactly the reviewed "
             f"set {sorted(EXPECTED_LOCK)}; an extra or "
             "missing package needs NOTICE, SBOM and "
             "allowlist review first")

def fail(msg): sys.exit(f"update-notices: {msg}")

# SHA-512 of each .nupkg, pinned. The sidecar beside a cache copy
# is self-referential (a tampered package can carry a matching
# sidecar), and the runtime/host packs are not in the lock file at
# all, so this table is what binds the cache to the reviewed
# packages. scripts/verify-binaries.py, scripts/make-release.sh
# and scripts/validate-sbom.py carry the same table;
# scripts/check-versions.sh keeps the four copies equal.
PINNED_NUPKG_SHA512 = {
    "microsoft.netcore.app.runtime.win-x64": "gnVIqE78xDQTDYvgtPmXeD34YvMTOsNE31MFmnYTA3C+WtfW89ZOdaNaSsA44q5dKJwxEtxy1WKgVhJQmFxW9A==",
    "microsoft.windowsdesktop.app.runtime.win-x64": "ypeUolAcxuzC9byZ7Aq3u5/PkYAfKZmcF3s/6awb+D7n3mfPvsY5IZOonfGu83vSWNVHLrO1FbjwBOuST2cTHQ==",
    "microsoft.netcore.app.host.win-x64": "FA8DSWVEJ9Skq8/aHvJjddf8/yeOthgNK0EO82vMq+y9vr7hlLAD8ZA3Nw6IQU0kyWF2aLfo2yt9eZL/U3IvZA==",
    "microsoft.extensions.logging.abstractions": "5onsHiy50vr6n9n2q4YaCJWqmhy8n7N+ndhWyNFwkATrFFXmRXC1EBO+iLYOmuDET4+FOTLZzeqzPdtC/OwZmw==",
    "microsoft.extensions.dependencyinjection.abstractions": "uhlg7xEKxzh6Kgbu/ALFnOV7D+WLPgzMt5scjyFQEFxdH0tl4O2V/1DXDygUKRfGpzW4P05UBrsdj53R+WNdfQ==",
    "pdfsharp": "K1/qaAyYQxf4g57OGAS21RxDbi5nAX4TrWjt8RBwdTC2NAwO8vPFeGC0sfc1LvQsFitepCXFs6CGhanA1NRfDg==",
    "microsoft.net.illink.tasks": "sgI8rcPxXLAOOISqIU+dkepnoIcblXM8JztjDEeXauzBYU5Ca3oKxPOezZqad/QmGrjFhS5DC42rNiasjOB8qg==",
}

def mit_declared(nuspec_bytes, what):
    # The MIT declaration judged by meaning, not by one
    # literal spelling: exactly one <license> element,
    # type="expression", whose text is exactly MIT.
    # Attribute order, whitespace and namespace spelling
    # are free; a second licence element, a licence URL
    # in place of the expression, or an expression that
    # is MIT joined to anything else refuses.
    try:
        root_el = ET.fromstring(nuspec_bytes)
    except ET.ParseError:
        fail(f"{what} nuspec is not valid XML; refusing to "
             "take notices from it")
    licences = [el for el in root_el.iter()
                if el.tag.rsplit("}", 1)[-1] == "license"]
    if len(licences) != 1 or \
            licences[0].get("type") != "expression" or \
            (licences[0].text or "").strip() != "MIT" or \
            set(licences[0].attrib) != {"type"}:
        fail(f"{what} nuspec no longer declares exactly "
             "the MIT licence expression; a licence "
             "decision is needed before shipping")

def package_dir(name, version):
    path = os.path.join(nuget, name.lower(), version)
    if not os.path.isdir(path):
        fail(f"{name} {version} not in the NuGet cache at {path}; "
             "restore the Windows project first")
    return path

def verify_nupkg(name, version, members=()):
    # The .nupkg on disk must hash to the SHA-512 recorded beside
    # it (sidecar required), and every notice member taken from the
    # extracted cache must equal the member inside the .nupkg.
    path = package_dir(name, version)
    nupkg = os.path.join(path, f"{name.lower()}.{version}.nupkg")
    sidecar = nupkg + ".sha512"
    if not os.path.isfile(nupkg) or not os.path.isfile(sidecar):
        fail(f"{name} {version} cache copy is incomplete (missing "
             ".nupkg or its .sha512 sidecar); restore first")
    digest = base64.b64encode(
        hashlib.sha512(open(nupkg, "rb").read()).digest()).decode()
    sidecar_raw = open(sidecar, "rb").read()
    try:
        sidecar_text = sidecar_raw.decode("ascii")
    except UnicodeDecodeError:
        fail(f"cache copy of {name} {version} sidecar is not ASCII")
    if not re.fullmatch(r"[A-Za-z0-9+/]{86}==\n?", sidecar_text):
        fail(f"cache copy of {name} {version} sidecar is padded "
             "or malformed; refusing to take notices from it")
    if digest != sidecar_text.rstrip("\n"):
        fail(f"cache copy of {name} {version} fails its recorded "
             "SHA-512; refusing to take notices from it")
    pinned = PINNED_NUPKG_SHA512.get(name.lower())
    if pinned is None or digest != pinned:
        fail(f"cache copy of {name} {version} SHA-512 {digest} != "
             f"pinned {pinned}; a deliberate package change "
             "updates the pin after review")
    with zipfile.ZipFile(nupkg) as z:
        all_names = z.namelist()
        dupes = sorted({n for n in all_names
                        if all_names.count(n) > 1})
        if dupes:
            fail(f"{name} {version} .nupkg contains duplicated "
                 f"members: {dupes}")
        names = set(all_names)
        # Every package taken from must still declare the MIT
        # licence expression in its nuspec, PDFsharp included: a
        # package that quietly changed licence terms fails here,
        # not just in review.
        nuspecs = [n for n in names if n.lower().endswith(".nuspec")]
        if len(nuspecs) != 1:
            fail(f"{name} {version} .nupkg nuspec members {nuspecs}")
        mit_declared(z.read(nuspecs[0]), f"{name} {version}")
        for member in members:
            if member not in names:
                fail(f"{name} {version} .nupkg has no {member}; the "
                     "package layout changed, update this script")
            extracted = os.path.join(path, member)
            if not os.path.isfile(extracted):
                # NuGet lower-cases the extracted .nuspec name.
                for entry in os.listdir(path):
                    if entry.lower() == member.lower():
                        extracted = os.path.join(path, entry)
                        break
            if not os.path.isfile(extracted):
                fail(f"extracted {member} missing for {name} "
                     f"{version}; restore again")
            if z.read(member) != open(extracted, "rb").read():
                fail(f"extracted {member} of {name} {version} "
                     "differs from the .nupkg member; refusing to "
                     "take notices from a tampered extraction")
    return path

def verify_locked(name, members=()):
    _proper, version, content_hash = pinned[name.lower()]
    path = package_dir(name, version)
    meta = os.path.join(path, ".nupkg.metadata")
    try:
        metadata = _strict_json_bytes(open(meta, "rb").read())
    except SystemExit:
        raise
    except Exception:
        fail(f"cannot read {meta}; restore again so the cache is whole")
    if not isinstance(metadata, dict) or \
            set(metadata) != {"version", "contentHash", "source"} or \
            type(metadata.get("version")) is not int or \
            metadata.get("version") != 2 or \
            not isinstance(metadata.get("contentHash"), str) or \
            metadata.get("source") != \
            "https://api.nuget.org/v3/index.json":
        fail(f"{meta} shape {metadata} is not the nuget.org "
             "restore record; refusing to take notices from it")
    cached = metadata["contentHash"]
    if cached != content_hash:
        fail(f"cache copy of {name} {version} does not match the lock "
             "file content hash; refusing to take notices from it")
    verify_nupkg(name, version, members)
    return version, path

def verify_pack(name, version, members=()):
    # Runtime/host packs are not in the lock file, so bind the cache
    # copy to the SHA-512 NuGet recorded for the .nupkg beside it,
    # and compare the extracted notice members with the .nupkg.
    return verify_nupkg(name, version, members)

def same_file(a, b, what):
    if open(a, "rb").read() != open(b, "rb").read():
        fail(f"{what} notice files are no longer identical; "
             "update this script to include both instead of claiming "
             "they are the same")

# The ILLink tasks package version tracks the runtime patch the SDK
# ships (TargetLatestRuntimePatch), so it names the runtime packs
# that land in the EXE. Verify it against the lock like the rest.
runtime, _ = verify_locked("Microsoft.NET.ILLink.Tasks")
logging_v, logging_dir = verify_locked(
    "Microsoft.Extensions.Logging.Abstractions",
    ("THIRD-PARTY-NOTICES.TXT",))
di_v, di_dir = verify_locked(
    "Microsoft.Extensions.DependencyInjection.Abstractions",
    ("THIRD-PARTY-NOTICES.TXT",))
# PDFsharp ships no notice file of its own; what must stay true is
# the MIT licence expression in its nuspec. A package that quietly
# changed licence terms must fail here, not just in review.
pdf_v, pdf_dir = verify_locked("PDFsharp", ("PDFsharp.nuspec",))
mit_declared(open(os.path.join(pdf_dir, "pdfsharp.nuspec"),
                  "rb").read(), "PDFsharp")
runtime_dir = verify_pack("Microsoft.NETCore.App.Runtime.win-x64",
                          runtime, ("THIRD-PARTY-NOTICES.TXT",))
host_dir = verify_pack("Microsoft.NETCore.App.Host.win-x64", runtime,
                       ("THIRD-PARTY-NOTICES.TXT",))
desktop_dir = verify_pack(
    "Microsoft.WindowsDesktop.App.Runtime.win-x64", runtime,
    ("LICENSE",))

same_file(os.path.join(logging_dir, "THIRD-PARTY-NOTICES.TXT"),
          os.path.join(di_dir, "THIRD-PARTY-NOTICES.TXT"),
          "Logging/DI abstractions")
same_file(os.path.join(runtime_dir, "THIRD-PARTY-NOTICES.TXT"),
          os.path.join(host_dir, "THIRD-PARTY-NOTICES.TXT"),
          "runtime/host")

parts = [
    (f"Part A: Microsoft.NETCore.App.Runtime.win-x64 {runtime} and "
     f"Microsoft.NETCore.App.Host.win-x64 {runtime} "
     "(same notice file in both packages)",
     os.path.join(runtime_dir, "THIRD-PARTY-NOTICES.TXT")),
    (f"Part B: Microsoft.Extensions.Logging.Abstractions {logging_v} and "
     f"Microsoft.Extensions.DependencyInjection.Abstractions {di_v} "
     "(same notice file in both packages)",
     os.path.join(logging_dir, "THIRD-PARTY-NOTICES.TXT")),
    # The WindowsDesktop pack ships no THIRD-PARTY-NOTICES file of
    # its own, only its MIT licence; say so instead of implying a
    # notices file that is not in the package.
    (f"Part C: Microsoft.WindowsDesktop.App.Runtime.win-x64 {runtime} "
     "(the pack ships this licence file and no separate "
     "third-party notices file)",
     os.path.join(desktop_dir, "LICENSE")),
]
for title, path in parts:
    if not os.path.isfile(path):
        fail(f"missing notice file: {path} (restore first)")
    print(f"{title}\t{path}")
print(f"runtime={runtime} logging={logging_v} di={di_v}", file=sys.stderr)
PY
)"

TMP="$(mktemp .THIRD-PARTY-NOTICES.txt.tmp.XXXXXX)"
trap 'rm -f "$TMP"' EXIT
{
  printf 'Third-party notices for the Windows build of Djn Proctor.\n'
  printf 'Generated by scripts/update-notices.sh from the pinned packages;\n'
  printf 'do not edit by hand.\n'
  while IFS="$(printf '\t')" read -r title file; do
    printf '\n======================================================================\n%s\n======================================================================\n\n' "$title"
    cat "$file"
    printf '\n'
  done <<< "$PLAN"
} > "$TMP"
chmod 644 "$TMP"
if [ "$CHECK" = "1" ]; then
  if cmp -s "$TMP" THIRD-PARTY-NOTICES.txt; then
    echo "THIRD-PARTY-NOTICES.txt matches the pinned packages"
  else
    echo "THIRD-PARTY-NOTICES.txt differs from the pinned packages;" >&2
    echo "run scripts/update-notices.sh and commit the result" >&2
    exit 1
  fi
else
  mv "$TMP" THIRD-PARTY-NOTICES.txt
  echo "THIRD-PARTY-NOTICES.txt regenerated"
fi
rm -f "$TMP"
trap - EXIT
