case $- in *t*) builtin printf '%s: inherited shell option t (one-command) is not a reviewed one; refusing to run\n' 'make-release' >&2; builtin exit 2;; esac
# Assemble publish/release from already-built artifacts. This script
# builds nothing and publishes nothing: it collects the APK and EXE,
# the licence texts, an SBOM, and SHA256SUMS, and verifies what it
# collected before swapping the release directory.
#
# Verification is by content, not timestamps: scripts/verify-binaries.py
# reads the EXE bundle manifest and the APK, and checks the embedded
# licence texts byte for byte, the embedded runtimeconfig and
# deps.json versions against the source, and that the excluded
# PDFsharp assemblies and SegoeWP fonts really are absent. The APK
# signing certificate is checked against the fingerprint below.
#
# Environment:
#   DJN_ANDROID_TOOLCHAIN  Android toolchain root (default
#                          ~/workspace/android-toolchain). apksigner
#                          and the JDK are taken from under it;
#                          APKSIGNER/JAVA_HOME from the environment
#                          are only accepted if they name a path
#                          inside that root (its jdk17/sdk entries
#                          may be symlinks, as in CI) or resolve
#                          inside it.
#   DJN_SKIP_CERT_CHECK=1  Assemble without verifying the APK
#                          certificate. Only for machines with no
#                          Android toolchain; the result must not be
#                          published as a verified release, and the
#                          script says so loudly.
#   NUGET_PACKAGES         NuGet cache root, for the SBOM package
#                          checksums (default ~/.nuget/packages).
#                          Restore the Windows project first.
#
# Honest limits, by design: the Windows EXE is not Authenticode
# signed, and SHA256SUMS and the SBOM travel with the release they
# describe, so they prove the files arrived intact, not who
# published them. The Android signing certificate fingerprint below
# is the publisher check for the APK; it is also printed in
# README.md and SECURITY.md, and check-versions.sh keeps every
# printed copy equal to this one.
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
  _guard_name='make-release'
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
# No arguments: an unknown flag must not be silently ignored by
# a script that assembles a release.
if [ $# -ne 0 ]; then
  echo "usage: $0 (no arguments; see the header for environment)" >&2
  exit 2
fi
case "${DJN_SKIP_CERT_CHECK:-0}" in
  0|1) ;;
  *) echo "DJN_SKIP_CERT_CHECK must be 0 or 1, got '${DJN_SKIP_CERT_CHECK}'" >&2
     exit 2 ;;
esac
APK="publish/android/djn-proctor.apk"
EXE="publish/windows/DjnProctor.exe"
# SHA-256 fingerprint of the project Android signing certificate,
# as reported by `apksigner verify --print-certs` on the real APK.
EXPECTED_CERT_SHA256="b1b5f1bd6b73fd1d2e5ca878bc77efc251068ba65e4d1a741382626e8a3f6131"

for f in "$APK" "$EXE" LICENSE NOTICE THIRD-PARTY-NOTICES.txt; do
  [ -f "$f" ] || { echo "missing $f — build both platforms first" >&2; exit 1; }
done
# APK Signature Scheme v4 is disabled in src/android/build.sh, so
# no .idsig is produced or shipped. A stray one beside the APK
# is a stale v4 signature from another build; refuse rather than
# leave it to be mistaken for part of this release.
if [ -e "$APK.idsig" ]; then
  echo "stray $APK.idsig beside the APK; v4 signing is disabled" >&2
  echo "and no .idsig ships -- remove it and rebuild Android" >&2
  exit 1
fi
bash scripts/check-versions.sh

# --- tool paths, checked before any expensive verification ------------------
TC="${DJN_ANDROID_TOOLCHAIN:-$HOME/workspace/android-toolchain}"
under_toolchain() { # path -> succeeds only inside $TC
  # Two ways in, both deliberate. The path as named may sit
  # inside the toolchain directory: in CI the toolchain's jdk17
  # and sdk entries are symlinks to the runner's JDK and SDK, so
  # $TC/jdk17 resolves outside $TC by design, and the toolchain
  # directory itself is the trusted boundary (whoever can plant
  # a symlink in it can replace the JDK anyway). Or the path,
  # with every symlink resolved, may land inside the resolved
  # toolchain, which covers $TC itself being reached through a
  # symlink. A path that is neither -- JAVA_HOME pointing
  # straight at some other JDK, say -- is refused.
  local named root resolved resolved_root
  named="$(realpath -ms "$1")"
  root="$(realpath -ms "$TC")"
  case "$named" in "$root"/*) return 0 ;; esac
  resolved="$(realpath -m "$1")"
  resolved_root="$(realpath -m "$TC")"
  case "$resolved" in "$resolved_root"/*) return 0 ;; *) return 1 ;; esac
}
APKSIGNER="${APKSIGNER:-$TC/sdk/build-tools/34.0.0/apksigner}"
JAVA_HOME="${JAVA_HOME:-$TC/jdk17}"
for tool_path in "$APKSIGNER" "$JAVA_HOME"; do
  under_toolchain "$tool_path" || {
    echo "refusing tool path outside the Android toolchain: $tool_path" >&2
    echo "point DJN_ANDROID_TOOLCHAIN at the toolchain instead" >&2
    exit 1; }
done

# --- binary contents: versions, embedded notices, exclusions ---------------
"$_python3" -I scripts/verify-binaries.py --exe "$EXE" --apk "$APK" \
  --expect-from-source

# --- APK publisher check -----------------------------------------------------
check_apk_cert() { # apk path; every signer, not just the first
  local apk="$1" certs cert count=0
  if [ -x "$APKSIGNER" ] && [ -x "$JAVA_HOME/bin/java" ]; then
    PATH="$JAVA_HOME/bin:$PATH" "$APKSIGNER" verify "$apk" \
      || { echo "APK signature verification failed: $apk" >&2; return 1; }
    certs="$(PATH="$JAVA_HOME/bin:$PATH" "$APKSIGNER" verify \
      --print-certs "$apk" \
      | sed -n 's/.*certificate SHA-256 digest: //p')"
    [ -n "$certs" ] || {
      echo "apksigner printed no certificate for $apk" >&2; return 1; }
    while IFS= read -r cert; do
      count=$((count + 1))
      if [ "${DJN_SKIP_CERT_CHECK:-0}" = "1" ]; then
        echo "WARNING: DJN_SKIP_CERT_CHECK=1, signer $count certificate $cert NOT checked against the project certificate" >&2
      elif [ "$cert" != "$EXPECTED_CERT_SHA256" ]; then
        echo "APK signer $count certificate $cert does not match the project certificate" >&2
        echo "expected $EXPECTED_CERT_SHA256 — refusing to assemble" >&2
        return 1
      fi
    done <<< "$certs"
    if [ "${DJN_SKIP_CERT_CHECK:-0}" = "1" ]; then
      echo "WARNING: do not publish this assembly as a verified release" >&2
    else
      echo "APK certificate verified ($count signer(s)): $EXPECTED_CERT_SHA256"
    fi
  elif [ "${DJN_SKIP_CERT_CHECK:-0}" = "1" ]; then
    echo "WARNING: DJN_SKIP_CERT_CHECK=1, APK certificate NOT verified;" >&2
    echo "WARNING: do not publish this assembly as a verified release" >&2
  else
    echo "apksigner/JDK not found under $TC; set DJN_ANDROID_TOOLCHAIN" >&2
    echo "or DJN_SKIP_CERT_CHECK=1 for an unverified assembly" >&2
    return 1
  fi
}
check_apk_cert "$APK"

# --- assemble in staging, verify, then swap ----------------------------------
# Exclusive, freshly created staging directory: mktemp -d fails
# rather than reusing a directory someone else planted, and the
# directory starts empty by construction, so nothing stale or
# foreign can ride into the release.
mkdir -p publish
STAGE="$(mktemp -d publish/.release-staging.XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT
[ -z "$(ls -A "$STAGE")" ] || {
  echo "staging directory $STAGE is not empty; refusing" >&2; exit 1; }
cp "$APK" "$STAGE/djn-proctor.apk"
cp "$EXE" "$STAGE/DjnProctor.exe"
cp LICENSE NOTICE THIRD-PARTY-NOTICES.txt "$STAGE/"
# Deterministic modes, not whatever the build outputs
# carried: only the EXE is a program; the APK, licence
# texts and (below) the SBOM and SHA256SUMS are plain
# files. scripts/validate-sbom.py refuses an executable
# bit on any of them.
chmod 755 "$STAGE/DjnProctor.exe"
chmod 644 "$STAGE/djn-proctor.apk" "$STAGE/LICENSE" \
  "$STAGE/NOTICE" "$STAGE/THIRD-PARTY-NOTICES.txt"

# Re-verify the copies that will actually ship, not only the
# sources they came from: byte identity with the sources, the full
# binary content checks on the staged files, and every APK signer
# on the staged APK.
cmp "$APK" "$STAGE/djn-proctor.apk"
cmp "$EXE" "$STAGE/DjnProctor.exe"
for f in LICENSE NOTICE THIRD-PARTY-NOTICES.txt; do
  cmp "$f" "$STAGE/$f"
done
"$_python3" -I scripts/verify-binaries.py --exe "$STAGE/DjnProctor.exe" \
  --apk "$STAGE/djn-proctor.apk" --expect-from-source
check_apk_cert "$STAGE/djn-proctor.apk"

# SBOM (SPDX 2.3 JSON). Shipped components only, derived from the
# staged EXE's embedded deps.json and cross-checked against the
# lock file -- never a hand-maintained component list that can
# drift from what shipped. The Android app (which bundles no
# third-party libraries, stated rather than left blank) and the
# apphost pack (which deps.json does not name; its version is the
# runtime patch deps.json does name) are the two stated additions.
# Microsoft.NET.ILLink.Tasks is a build tool and is left out on
# purpose. Package checksums are the SHA-512 of the actual .nupkg
# files in the NuGet cache, each verified against the recorded
# SHA-512 sidecar, which is required, not optional; the lock
# file's contentHash is a different hash (of the extracted package
# contents) and is not presented as a file checksum. The extracted
# licence info carries the full LICENSE text. Unsigned, like
# SHA256SUMS.
NUGET_PACKAGES="${NUGET_PACKAGES:-$HOME/.nuget/packages}" \
"$_python3" -I - "$STAGE" <<'PY'
import base64, datetime, hashlib, json, os, re, sys, types, zipfile
stage = sys.argv[1]
nuget = os.environ["NUGET_PACKAGES"]

def fail(msg): sys.exit(f"make-release SBOM: {msg}")

# SHA-512 of each .nupkg, pinned: the sidecar beside a cache copy
# is self-referential, so this table binds the SBOM checksums to
# the reviewed packages. scripts/verify-binaries.py,
# scripts/update-notices.sh and scripts/validate-sbom.py
# carry the same table; scripts/check-versions.sh keeps
# the four copies equal.
PINNED_NUPKG_SHA512 = {
    "microsoft.netcore.app.runtime.win-x64": "gnVIqE78xDQTDYvgtPmXeD34YvMTOsNE31MFmnYTA3C+WtfW89ZOdaNaSsA44q5dKJwxEtxy1WKgVhJQmFxW9A==",
    "microsoft.windowsdesktop.app.runtime.win-x64": "ypeUolAcxuzC9byZ7Aq3u5/PkYAfKZmcF3s/6awb+D7n3mfPvsY5IZOonfGu83vSWNVHLrO1FbjwBOuST2cTHQ==",
    "microsoft.netcore.app.host.win-x64": "FA8DSWVEJ9Skq8/aHvJjddf8/yeOthgNK0EO82vMq+y9vr7hlLAD8ZA3Nw6IQU0kyWF2aLfo2yt9eZL/U3IvZA==",
    "microsoft.extensions.logging.abstractions": "5onsHiy50vr6n9n2q4YaCJWqmhy8n7N+ndhWyNFwkATrFFXmRXC1EBO+iLYOmuDET4+FOTLZzeqzPdtC/OwZmw==",
    "microsoft.extensions.dependencyinjection.abstractions": "uhlg7xEKxzh6Kgbu/ALFnOV7D+WLPgzMt5scjyFQEFxdH0tl4O2V/1DXDygUKRfGpzW4P05UBrsdj53R+WNdfQ==",
    "pdfsharp": "K1/qaAyYQxf4g57OGAS21RxDbi5nAX4TrWjt8RBwdTC2NAwO8vPFeGC0sfc1LvQsFitepCXFs6CGhanA1NRfDg==",
    "microsoft.net.illink.tasks": "sgI8rcPxXLAOOISqIU+dkepnoIcblXM8JztjDEeXauzBYU5Ca3oKxPOezZqad/QmGrjFhS5DC42rNiasjOB8qg==",
}

def read(p): return open(p, encoding="utf-8").read()
version = re.search(r"<Version>([^<]+)</Version>",
                    read("src/windows/DjnProctor.App/DjnProctor.App.csproj")
                    ).group(1)
def _no_dupes(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            fail(f"lock file contains {key!r} twice")
        obj[key] = value
    return obj
# UTF-8 only: json.loads on bytes auto-detects UTF-16/32,
# which no other text check in the tree accepts.
_lock_raw = open("src/windows/DjnProctor.App/packages.lock.json",
                 "rb").read()
if b"\x00" in _lock_raw or _lock_raw.startswith(
        (b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
    fail("packages.lock.json carries a NUL byte or a "
         "byte-order mark; JSON here is UTF-8 without a mark")
lock = json.loads(_lock_raw.decode("utf-8"),
                  object_pairs_hook=_no_dupes,
                  parse_constant=lambda name: fail(
                      f"packages.lock.json contains {name}; "
                      "strict JSON has no NaN or Infinity"))
pinned = {}
for deps in lock["dependencies"].values():
    for name, info in deps.items():
        if "resolved" in info:
            pinned[name] = info["resolved"]
runtime = pinned["Microsoft.NET.ILLink.Tasks"]

# Components come from the staged EXE itself: its embedded
# deps.json library set and dependency graph, read with the same
# bundle parser the verifier uses. The verifier is loaded from
# its source bytes explicitly: the import machinery would
# honour a cached bytecode file whose header matches the
# source size and mtime, executing unreviewed bytecode instead
# of the pinned source. Compiling the bytes read here never
# consults or writes bytecode.
vb_path = "scripts/verify-binaries.py"
vb = types.ModuleType("verify_binaries")
vb.__file__ = vb_path
exec(compile(open(vb_path, "rb").read(), vb_path, "exec",
             dont_inherit=True), vb.__dict__)
exe_data = open(os.path.join(stage, "DjnProctor.exe"), "rb").read()
entries, (deps_off, deps_size) = vb.bundle_entries(exe_data)
deps = vb.strict_json(exe_data[deps_off:deps_off + deps_size],
                      "staged deps.json")
libraries = {}
for lib, info in deps["libraries"].items():
    name, _, ver = lib.rpartition("/")
    libraries[name] = (ver, info.get("type"))
# Cross-check against the lock: every shipped package in deps.json
# is locked at that version, and every locked package except the
# ILLink build tool ships.
for name, (ver, kind) in libraries.items():
    if kind == "package" and pinned.get(name) != ver:
        fail(f"deps.json package {name} {ver} is not the locked "
             f"{pinned.get(name)}; refusing to describe it")
for name, ver in pinned.items():
    if name == "Microsoft.NET.ILLink.Tasks":
        continue
    if libraries.get(name, (None,))[0] != ver:
        fail(f"locked package {name} {ver} is not in deps.json; "
             "the SBOM would omit a shipped component")
graph = {}
for libs in deps["targets"].values():
    for lib, info in libs.items():
        name = lib.rpartition("/")[0]
        edges = sorted(info.get("dependencies", {}))
        if name in graph and graph[name] != edges:
            fail(f"deps.json lists {name} with two dependency sets")
        graph[name] = edges

def nupkg_checksum(name, ver):
    path = os.path.join(nuget, name.lower(), ver,
                        f"{name.lower()}.{ver}.nupkg")
    if not os.path.isfile(path):
        fail(f"{name} {ver} not in the NuGet cache at {path}; "
             "restore the Windows project first")
    sidecar = path + ".sha512"
    if not os.path.isfile(sidecar):
        fail(f"{name} {ver} has no recorded SHA-512 sidecar at "
             f"{sidecar}; restore the Windows project first")
    digest = hashlib.sha512(open(path, "rb").read()).digest()
    sidecar_raw = open(sidecar, "rb").read()
    try:
        sidecar_text = sidecar_raw.decode("ascii")
    except UnicodeDecodeError:
        fail(f"{name} {ver} sidecar is not ASCII")
    if not re.fullmatch(r"[A-Za-z0-9+/]{86}==\n?", sidecar_text):
        fail(f"{name} {ver} sidecar is padded or malformed; "
             "refusing it")
    recorded = sidecar_text.rstrip("\n")
    if base64.b64encode(digest).decode() != recorded:
        fail(f"cache copy of {name} {ver} fails its recorded SHA-512")
    pinned = PINNED_NUPKG_SHA512.get(name.lower())
    if pinned is None or recorded != pinned:
        fail(f"cache copy of {name} {ver} SHA-512 {recorded} != "
             f"pinned {pinned}; a deliberate package change "
             "updates the pin after review")
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        dupes = sorted({n for n in names if names.count(n) > 1})
        if dupes:
            fail(f"{name} {ver} .nupkg contains duplicated "
                 f"members: {dupes}")
    return [{"algorithm": "SHA512", "checksumValue": digest.hex()}]

def package(name, ver, supplier, licence, comment=None, download=True,
            copyright_text="NOASSERTION"):
    # No version is asserted where none is known:
    # versionInfo is omitted, never filled with a
    # placeholder that reads as a version.
    entry = {
        "name": name,
        **({"versionInfo": ver} if ver is not None else {}),
        "SPDXID": "SPDXRef-Package-" + re.sub(r"[^A-Za-z0-9.-]", "-",
                                             name),
        "supplier": supplier,
        "downloadLocation": (f"https://www.nuget.org/packages/{name}/{ver}"
                             if download else "NOASSERTION"),
        "filesAnalyzed": False,
        "licenseConcluded": licence,
        "licenseDeclared": licence,
        "copyrightText": copyright_text,
        "externalRefs": [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": f"pkg:nuget/{name.lower()}@{ver}",
        }] if download else [],
    }
    if comment:
        entry["comment"] = comment
    if download:
        entry["checksums"] = nupkg_checksum(name, ver)
    return entry

MIT = "MIT"
DOTNET = "Organization: .NET Foundation and Contributors"
APP_COPYRIGHT = "Copyright (c) Ziad Elbadrashini"
DOTNET_COPYRIGHT = "Copyright (c) .NET Foundation and Contributors"
app_licence = "LicenseRef-PolyForm-Noncommercial-1.0.0-additional-terms"
biggustave_licence = "LicenseRef-BigGustave-Public-Domain"
packages = [
    package("DjnProctor", version, "Organization: Ziad Elbadrashini",
            app_licence, download=False,
            copyright_text=APP_COPYRIGHT,
            comment="Windows app (DjnProctor.exe). Licence text and "
                    "additional terms are in the LICENSE file shipped "
                    "with the release."),
    package("DjnProctor.Core", version,
            "Organization: Ziad Elbadrashini", app_licence,
            download=False, copyright_text=APP_COPYRIGHT,
            comment="Shared Windows core library, bundled inside "
                    "DjnProctor.exe."),
    package("DjnProctor-Android", version,
            "Organization: Ziad Elbadrashini", app_licence,
            download=False, copyright_text=APP_COPYRIGHT,
            comment="Android app (djn-proctor.apk). It bundles no "
                    "third-party libraries; it uses only the Android "
                    "platform APIs provided by the device, so there "
                    "are no Android components to list."),
]
# Supplier/licence metadata for the components deps.json can name.
# An unknown component fails here: describing a new shipped
# package needs a deliberate NOTICE/SBOM decision, not a guess.
SUPPLIERS = {
    "PDFsharp": "Organization: empira Software GmbH",
    "Microsoft.Extensions.Logging.Abstractions": DOTNET,
    "Microsoft.Extensions.DependencyInjection.Abstractions": DOTNET,
    "Microsoft.NETCore.App.Runtime.win-x64": DOTNET,
    "Microsoft.WindowsDesktop.App.Runtime.win-x64": DOTNET,
    "Microsoft.NETCore.App.Host.win-x64": DOTNET,
}
for name in sorted(libraries):
    ver, kind = libraries[name]
    if kind == "project":
        continue  # DjnProctor / DjnProctor.Core, added above
    bare = name[len("runtimepack."):] if name.startswith(
        "runtimepack.") else name
    if bare not in SUPPLIERS:
        fail(f"deps.json ships {name} {ver}, which has no SBOM "
             "supplier/licence metadata; review NOTICE first")
    packages.append(package(
        bare, ver, SUPPLIERS[bare], MIT,
        copyright_text="Copyright (c) 2026 empira Software GmbH"
        if bare == "PDFsharp" else DOTNET_COPYRIGHT))
# The apphost is the one shipped pack deps.json does not name; it
# is the same runtime patch the runtime packs above carry.
packages.append(package("Microsoft.NETCore.App.Host.win-x64", runtime,
                        DOTNET, MIT,
                        copyright_text=DOTNET_COPYRIGHT,
                        comment="The apphost inside DjnProctor.exe; "
                                "deps.json does not name it, so it "
                                "is listed at the runtime patch "
                                "deps.json does name."))
# The ICC profile embedded in PdfSharp.dll, detected in the staged
# bundle rather than asserted from memory.
pdfsharp_dll = vb.entry_bytes(exe_data, entries, "PdfSharp.dll")
if set(vb.manifest_resources(pdfsharp_dll, "PdfSharp.dll")) != {
        vb.ICC_RESOURCE}:
    fail("staged PdfSharp.dll does not carry exactly the "
         "sRGB2014.icc manifest resource; refusing to describe it")
# The ICC profile's licence is not asserted: no licence
# text for it ships in the PDFsharp package, so
# NOASSERTION is the honest conclusion there, and no
# version is known, so versionInfo is omitted.
packages.append(package(
    "sRGB2014.icc", None,
    "Organization: International Color Consortium", "NOASSERTION",
    download=False,
    copyright_text="Copyright International Color Consortium, "
                   "2015",
    comment="ICC colour profile embedded as the resource "
            "PdfSharp.Resources.sRGB2014.icc inside "
            "PdfSharp.dll; see NOTICE."))
# BigGustave, the PNG reader PdfSharp contains, is a shipped
# component like the ICC profile: NOTICE names it, so the SBOM
# lists it instead of leaving PdfSharp looking self-contained.
# Its public-domain statement is known, so it is concluded
# as that statement (extracted below), not left unasserted
# and not renamed to a listed licence it was never
# released under.
packages.append(package(
    "BigGustave", None, "Person: Eliot Jones",
    biggustave_licence, download=False,
    comment="PNG reader contained in PdfSharp, released into "
            "the public domain by its author "
            "(https://github.com/EliotJones/BigGustave), as "
            "stated in NOTICE; no version is asserted because "
            "the PDFsharp package does not state one."))

def pid(name):
    return "SPDXRef-Package-" + re.sub(r"[^A-Za-z0-9.-]", "-", name)

files = []
file_hashes = {}
for name in ("djn-proctor.apk", "DjnProctor.exe"):
    data = open(os.path.join(stage, name), "rb").read()
    digest = hashlib.sha256(data).hexdigest()
    file_hashes[name] = digest
    files.append({"fileName": "./" + name,
                  "SPDXID": "SPDXRef-File-" + name,
                  "fileTypes": ["BINARY"],
                  "checksums": [{"algorithm": "SHA256",
                                 "checksumValue": digest}],
                  "licenseConcluded": "NOASSERTION",
                  "copyrightText": "NOASSERTION"})

relationships = []
def rel(element, kind, related):
    relationships.append({"spdxElementId": element,
                          "relationshipType": kind,
                          "relatedSpdxElement": related})

for described in (pid("DjnProctor"), pid("DjnProctor-Android"),
                  "SPDXRef-File-DjnProctor.exe",
                  "SPDXRef-File-djn-proctor.apk"):
    rel("SPDXRef-DOCUMENT", "DESCRIBES", described)
rel("SPDXRef-File-DjnProctor.exe", "GENERATED_FROM", pid("DjnProctor"))
rel("SPDXRef-File-djn-proctor.apk", "GENERATED_FROM",
    pid("DjnProctor-Android"))
def bare(name):
    return (name[len("runtimepack."):]
            if name.startswith("runtimepack.") else name)

for name, deps_of in sorted(graph.items()):
    for dep in deps_of:
        rel(pid(bare(name)), "DEPENDS_ON", pid(bare(dep)))
rel(pid("DjnProctor"), "DEPENDS_ON",
    pid("Microsoft.NETCore.App.Host.win-x64"))
rel(pid("PDFsharp"), "CONTAINS", pid("sRGB2014.icc"))
rel(pid("PDFsharp"), "CONTAINS", pid("BigGustave"))

# Unique per release: version plus a digest of the two shipped files.
namespace_digest = hashlib.sha256(
    (file_hashes["DjnProctor.exe"] + file_hashes["djn-proctor.apk"]
     ).encode()).hexdigest()[:16]
sbom = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": f"djn-proctor-{version}",
    "documentNamespace":
        "https://github.com/Ziad-Dev187/djn-proctor/sbom/"
        f"{version}-{namespace_digest}",
    "creationInfo": {
        "created": datetime.datetime.now(datetime.timezone.utc)
                   .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "creators": ["Tool: scripts/make-release.sh",
                     "Organization: Ziad Elbadrashini"],
    },
    "comment": "Shipped components only. Build tools (the .NET SDK, "
               "Microsoft.NET.ILLink.Tasks, JDK, R8) are not listed: "
               "ILLink is a lock-file build tool, not a shipped "
               "package. The .NETCore and WindowsDesktop runtime "
               "packs and the apphost pack are shipped but are not "
               "lock-file entries; the shipped NuGet packages are "
               "PDFsharp and the two Microsoft.Extensions "
               "abstractions packages it brings. The third-party "
               "notices in THIRD-PARTY-NOTICES.txt are split by "
               "package: Part A covers the .NETCore runtime "
               "pack and the apphost pack, Part B the two "
               "Microsoft.Extensions abstractions packages, "
               "and Part C the WindowsDesktop runtime pack. "
               "Unsigned; it "
               "proves what the release claims to "
               "contain, not who published it.",
    "hasExtractedLicensingInfos": [{
        "licenseId": app_licence,
        "name": "PolyForm Noncommercial License 1.0.0 with additional "
                "terms",
        "comment": "Full text in the LICENSE file shipped with the "
                   "release. Commercial use or resale needs prior "
                   "written permission from Ziad Elbadrashini.",
        "extractedText": read("LICENSE"),
    }, {
        "licenseId": biggustave_licence,
        "name": "BigGustave public-domain statement",
        "comment": "Statement as carried in NOTICE; no "
                   "licence text for BigGustave is shipped "
                   "in the PDFsharp package.",
        "extractedText":
            "PdfSharp contains BigGustave, a PNG reader "
            "released into the public domain by its author "
            "(https://github.com/EliotJones/BigGustave), as "
            "stated in the PDFsharp project documentation.",
    }],
    "documentDescribes": [pid("DjnProctor"), pid("DjnProctor-Android"),
                          "SPDXRef-File-DjnProctor.exe",
                          "SPDXRef-File-djn-proctor.apk"],
    "packages": packages,
    "files": files,
    "relationships": relationships,
}
with open(os.path.join(stage, "sbom.spdx.json"), "w") as fh:
    json.dump(sbom, fh, indent=2)
    fh.write("\n")
print(f"SBOM: {len(packages)} packages, {len(files)} files, "
      f"{len(relationships)} relationships (unsigned)")
PY

# The staged set is exact: nothing extra may ship. Sums are
# taken, then the SBOM must re-derive cleanly from the staged
# binaries, the lock file, the licence texts and SHA256SUMS
# itself before the swap.
"$_python3" -I - "$STAGE" <<'PYEOF'
import os, sys
stage = sys.argv[1]
expected = {"DjnProctor.exe", "LICENSE", "NOTICE",
            "THIRD-PARTY-NOTICES.txt", "djn-proctor.apk",
            "sbom.spdx.json"}
found = set(os.listdir(stage))
if found != expected:
    sys.exit(f"make-release: staged files {sorted(found)} != "
             f"{sorted(expected)}; refusing to assemble")
print("staged set exact")
PYEOF

(cd "$STAGE" && sha256sum DjnProctor.exe LICENSE NOTICE THIRD-PARTY-NOTICES.txt \
  djn-proctor.apk sbom.spdx.json > SHA256SUMS && sha256sum -c SHA256SUMS)
# SHA256SUMS shape is exact too: six lines, this order, two-space
# separators, lowercase digests, no trailing junk. A sums file a
# downloader cannot parse line for line proves nothing.
"$_python3" -I - "$STAGE" <<'PYEOF'
import hashlib, os, re, sys
stage = sys.argv[1]
names = ["DjnProctor.exe", "LICENSE", "NOTICE",
         "THIRD-PARTY-NOTICES.txt", "djn-proctor.apk", "sbom.spdx.json"]
raw = open(os.path.join(stage, "SHA256SUMS"), "rb").read().decode()
lines = raw.split("\n")
if lines[-1] != "" or len(lines) != len(names) + 1:
    sys.exit("make-release: SHA256SUMS does not end with exactly "
             "one newline after six lines")
for line, name in zip(lines, names):
    match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
    if not match or match.group(2) != name:
        sys.exit(f"make-release: SHA256SUMS line {line!r} is not "
                 f"'<sha256>  {name}'")
    actual = hashlib.sha256(
        open(os.path.join(stage, name), "rb").read()).hexdigest()
    if match.group(1) != actual:
        sys.exit(f"make-release: SHA256SUMS digest for {name} "
                 "does not match the staged file")
print("SHA256SUMS exact: 6 files")
PYEOF
chmod 644 "$STAGE/sbom.spdx.json" "$STAGE/SHA256SUMS"
"$_python3" -I scripts/validate-sbom.py "$STAGE"

# Swap through a unique holding name, never a fixed release.old
# that could be planted or left over; roll back if the swap fails.
OLD=""
if [ -e publish/release ]; then
  OLD="$(mktemp -d publish/.release-old.XXXXXX)"
  rmdir "$OLD"
  mv publish/release "$OLD"
fi
if ! mv "$STAGE" publish/release; then
  [ -n "$OLD" ] && mv "$OLD" publish/release
  echo "release swap failed; previous release restored" >&2
  exit 1
fi
trap - EXIT
[ -n "$OLD" ] && rm -rf "$OLD"
(cd publish/release && sha256sum -c SHA256SUMS)
echo "--- publish/release ---"
ls -lh publish/release
cat publish/release/SHA256SUMS
echo "Note: EXE is not Authenticode-signed; SHA256SUMS proves integrity, not publisher."
