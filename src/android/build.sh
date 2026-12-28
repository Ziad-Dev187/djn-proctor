case $- in *t*) builtin printf '%s: inherited shell option t (one-command) is not a reviewed one; refusing to run\n' 'android build' >&2; builtin exit 2;; esac
# Djn Proctor Android manual build (no Gradle):
# aapt2 -> javac -> R8 (obfuscate/shrink; fail-closed) -> zipalign -> apksigner.
# Signing key lives ONLY in ~/workspace/djn-proctor-signing, never in src/.
# Access is owner-only: the build chmods the directory to 700 and both
# files to 600 on every build. A setgid bit inherited from a parent
# directory may remain on the directory (showing as 2700), but it grants
# the group no access: the group and other permission bits stay empty.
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
  _guard_name='android build'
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
  if ! builtin cd -- "$_guard_dir"; then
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
  echo "usage: $0 (no arguments; see the header for environment)" >&2
  exit 2
fi
TC="${DJN_ANDROID_TOOLCHAIN:-$HOME/workspace/android-toolchain}"
export JAVA_HOME="${JAVA_HOME:-$TC/jdk17}"
export PATH="$JAVA_HOME/bin:$PATH"
BT="${ANDROID_BUILD_TOOLS:-$TC/sdk/build-tools/34.0.0}"
ANDROID_JAR="${ANDROID_JAR:-$TC/sdk/platforms/android-34/android.jar}"
SIGN_DIR="${DJN_SIGNING_DIR:-$HOME/workspace/djn-proctor-signing}"
OUT_DIR="${DJN_OUT_DIR:-$(cd ../.. && pwd)/publish/android}"
R8_JAR="${DJN_R8_JAR:-$TC/r8-8.5.35.jar}"
# SHA-256 of the official R8 8.5.35 jar, verified against the file
# CI downloads from storage.googleapis.com/r8-releases. The jar runs
# with the build's privileges, so a swapped jar must fail here, not
# run. Update this only together with the R8 version, from the
# publisher's copy.
R8_SHA256="4733945987ee0a840fafc34080b135259e01678412e07212b23f706334290294"
mkdir -p "$OUT_DIR"

# --- toolchain presence, with honest messages --------------------------------
for tool in "$JAVA_HOME/bin/java" "$JAVA_HOME/bin/javac" "$JAVA_HOME/bin/keytool" \
            "$BT/aapt2" "$BT/zipalign" "$BT/apksigner" "$ANDROID_JAR" "$R8_JAR"; do
  [ -e "$tool" ] || { echo "missing toolchain file: $tool" >&2
    echo "point DJN_ANDROID_TOOLCHAIN/JAVA_HOME/ANDROID_BUILD_TOOLS/ANDROID_JAR at your toolchain" >&2
    exit 1; }
done
echo "$R8_SHA256  $R8_JAR" | sha256sum -c - >/dev/null 2>&1 || {
  echo "R8 jar checksum mismatch: $R8_JAR" >&2
  echo "refusing to run an unverified R8; re-download 8.5.35 from the publisher" >&2
  exit 1; }

# --- signing key (generate once, never printed) -----------------------------
mkdir -p "$SIGN_DIR"
chmod 700 "$SIGN_DIR"
# Never silently mint a new signing identity: a missing keystore
# would change who the app is, and an APK signed with a new key
# cannot update over the official one. CI opts in explicitly for
# its throwaway build-check key, and only when BOTH files are
# absent: a half-present signing dir means something was lost or
# half-restored, and generating the other half would orphan the
# existing identity, so that always stops the build.
HAVE_ENV=0; HAVE_KS=0
[ -f "$SIGN_DIR/signing.env" ] && HAVE_ENV=1
[ -f "$SIGN_DIR/djn-proctor-release.keystore" ] && HAVE_KS=1
if [ "$HAVE_ENV" != "$HAVE_KS" ]; then
  echo "partial signing material in $SIGN_DIR (signing.env: $HAVE_ENV, keystore: $HAVE_KS)." >&2
  echo "Restore both files from backup together; refusing to generate the missing half." >&2
  exit 1
fi
if [ "$HAVE_ENV" = "0" ] && [ "${DJN_ALLOW_GENERATE_KEY:-0}" != "1" ]; then
  echo "signing material missing in $SIGN_DIR; refusing to generate a new key." >&2
  echo "Restore the project keystore and signing.env from backup, or set" >&2
  echo "DJN_ALLOW_GENERATE_KEY=1 for a throwaway build that cannot update the official APK." >&2
  exit 1
fi
if [ ! -f "$SIGN_DIR/signing.env" ]; then
  # PKCS12 keystores effectively require key password == store password.
  KS_PASS="$(head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  umask 077
  printf 'KEYSTORE_PASSWORD=%s\nKEY_PASSWORD=%s\nKEY_ALIAS=djnproctor\n' \
    "$KS_PASS" "$KS_PASS" > "$SIGN_DIR/signing.env"
  chmod 600 "$SIGN_DIR/signing.env"
fi
# Parse signing.env as data, never execute it: a tampered file in the
# signing dir must not run code in the build shell.
KEYSTORE_PASSWORD="" KEY_PASSWORD="" KEY_ALIAS=""
while IFS='=' read -r k v || [ -n "$k" ]; do
  case "$k" in
    KEYSTORE_PASSWORD) KEYSTORE_PASSWORD="$v" ;;
    KEY_PASSWORD) KEY_PASSWORD="$v" ;;
    KEY_ALIAS) KEY_ALIAS="$v" ;;
  esac
done < "$SIGN_DIR/signing.env"
if [ -z "$KEYSTORE_PASSWORD" ] || [ -z "$KEY_PASSWORD" ] || [ -z "$KEY_ALIAS" ]; then
  echo "signing.env is incomplete (need KEYSTORE_PASSWORD, KEY_PASSWORD, KEY_ALIAS)" >&2; exit 1
fi
case "$KEY_ALIAS" in
  *[!A-Za-z0-9_.-]*) echo "KEY_ALIAS contains unexpected characters" >&2; exit 1 ;;
esac
# Passwords are handed only to the two commands that need them
# (keytool, apksigner), as per-command environment, never exported
# to the whole build: aapt2, javac, and R8 never see them.
if [ ! -f "$SIGN_DIR/djn-proctor-release.keystore" ]; then
  KEYSTORE_PASSWORD="$KEYSTORE_PASSWORD" KEY_PASSWORD="$KEY_PASSWORD" \
  "$JAVA_HOME/bin/keytool" -genkeypair -v \
    -keystore "$SIGN_DIR/djn-proctor-release.keystore" \
    -storepass:env KEYSTORE_PASSWORD -keypass:env KEY_PASSWORD \
    -alias "$KEY_ALIAS" -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Djn Proctor, O=Ziad, C=EG" >/dev/null 2>&1
  chmod 600 "$SIGN_DIR/djn-proctor-release.keystore"
  echo "generated new release keystore in $SIGN_DIR (passwords stored there only)"
fi
chmod 600 "$SIGN_DIR/signing.env" "$SIGN_DIR/djn-proctor-release.keystore"

# --- resources + manifest ----------------------------------------------------
rm -rf build && mkdir -p build/compiled build/classes build/dex build/gen build/rawres/raw
# Licence texts travel inside the APK, copied from the repo root so
# there is one source of truth.
cp ../../LICENSE build/rawres/raw/license.txt
cp ../../NOTICE build/rawres/raw/notice.txt
cp ../../THIRD-PARTY-NOTICES.txt build/rawres/raw/third_party_notices.txt
"$BT/aapt2" compile --dir res -o build/compiled/app.zip
"$BT/aapt2" compile --dir build/rawres -o build/compiled/raw.zip
"$BT/aapt2" link -o build/unsigned.apk \
  -I "$ANDROID_JAR" \
  --manifest AndroidManifest.xml \
  --java build/gen \
  -c ar,en \
  build/compiled/app.zip build/compiled/raw.zip

# --- compile Java (no vendored dependencies) ---------------------------------
find java build/gen -name '*.java' > build/sources.txt
"$JAVA_HOME/bin/javac" -encoding UTF-8 --release 8 \
  -cp "$ANDROID_JAR" \
  -d build/classes @build/sources.txt
(cd build/classes && zip -qr ../classes.jar .)

# --- dex: R8 obfuscation, fail-closed (d8 only behind explicit flag) ---------
DEX_MODE="r8"
if ! "$JAVA_HOME/bin/java" -cp "$R8_JAR" com.android.tools.r8.R8 \
      --release --min-api 26 \
      --lib "$ANDROID_JAR" \
      --pg-conf proguard-rules.pro \
      --output build/dex \
      build/classes.jar 2>build/r8.log; then
  if [ "${DJN_ALLOW_D8:-0}" != "1" ]; then
    echo "R8 failed — refusing silent d8 downgrade (see build/r8.log). Set DJN_ALLOW_D8=1 only for a debug build." >&2
    tail -20 build/r8.log || true
    exit 1
  fi
  echo "R8 failed, DJN_ALLOW_D8=1: falling back to d8 (see build/r8.log)"
  tail -20 build/r8.log || true
  DEX_MODE="d8-fallback"
  rm -rf build/dex && mkdir -p build/dex
  "$BT/d8" --release --min-api 26 --lib "$ANDROID_JAR" \
    --output build/dex build/classes.jar
fi
echo "dex mode: $DEX_MODE"
(cd build/dex && zip -q ../unsigned.apk classes*.dex)

# --- align + sign -----------------------------------------------------------------
"$BT/zipalign" -f -p 4 build/unsigned.apk build/aligned.apk
# v4 signing off on purpose: the release is the APK alone, and a
# stray .idsig beside it would be a second signature artefact
# nothing here verifies or ships. v2+v3 in the APK are the
# signature; make-release.sh refuses a stray .idsig.
KEYSTORE_PASSWORD="$KEYSTORE_PASSWORD" KEY_PASSWORD="$KEY_PASSWORD" \
"$BT/apksigner" sign \
  --ks "$SIGN_DIR/djn-proctor-release.keystore" \
  --ks-pass env:KEYSTORE_PASSWORD \
  --key-pass env:KEY_PASSWORD \
  --ks-key-alias "$KEY_ALIAS" \
  --v4-signing-enabled false \
  --out "$OUT_DIR/djn-proctor.apk" build/aligned.apk

unset KEYSTORE_PASSWORD KEY_PASSWORD KS_PASS
echo "--- verify ---"
"$BT/apksigner" verify --verbose --print-certs "$OUT_DIR/djn-proctor.apk"
"$BT/aapt2" dump badging "$OUT_DIR/djn-proctor.apk" | awk "NR<=6"
ls -lh "$OUT_DIR/djn-proctor.apk"
sha256sum "$OUT_DIR/djn-proctor.apk"
