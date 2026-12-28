case $- in *t*) printf '%s: inherited shell option t (one-command) is not a reviewed one; refusing to run\n' 'android tests' >&2; exit 2;; esac
# JVM tests for the deterministic core (no device needed).
# The first line refuses the one-command shell option
# before anything else: that option stops a script
# after its first command, and a shebang or comment
# line counts as that command, so a script that opens
# with either exits zero having checked nothing. That
# is why there is no shebang; run it with sh.
# Inherited shell startup runs before the first line
# here; the guard refuses to produce a verdict from a
# shell that arrived that way. Loader variables are
# refused for the same reason. PATH entries must be
# absolute with the system directories searched first,
# the JDK is taken from JAVA_HOME by absolute path,
# and the route the script was reached by must carry
# no symlink.
if :; then
  IFS=' 	
'
  case $- in
    ''|hB) ;;
    *) printf '%s: inherited shell options (%s) are not the reviewed ones; refusing to run\n' 'android tests' "$-" >&2
       exit 2 ;;
  esac
  for _guard_var in ENV BASH_ENV GLIBC_TUNABLES \
        JAVA_TOOL_OPTIONS JDK_JAVA_OPTIONS _JAVA_OPTIONS \
        DOTNET_STARTUP_HOOKS \
        LD_PRELOAD LD_AUDIT LD_LIBRARY_PATH LD_DEBUG \
        LD_DEBUG_OUTPUT LD_DYNAMIC_WEAK LD_HWCAP_MASK \
        LD_ORIGIN_PATH LD_POINTER_GUARD LD_PROFILE \
        LD_PROFILE_OUTPUT LD_SHOW_AUXV LD_USE_LOAD_BIAS \
        LD_BIND_NOW LD_BIND_NOT LD_TRACE_LOADED_OBJECTS \
        LD_WARN LD_ASSUME_KERNEL \
        DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH \
        DYLD_FALLBACK_LIBRARY_PATH DYLD_FRAMEWORK_PATH \
        DYLD_FALLBACK_FRAMEWORK_PATH \
        DYLD_VERSIONED_LIBRARY_PATH \
        DYLD_VERSIONED_FRAMEWORK_PATH DYLD_IMAGE_SUFFIX \
        DYLD_FORCE_FLAT_NAMESPACE DYLD_BIND_AT_LAUNCH \
        DYLD_SHARED_REGION DYLD_ROOT_PATH; do
    eval "case \${$_guard_var+x} in x) _guard_set=1;; *) _guard_set=;; esac"
    if [ -n "$_guard_set" ]; then
      printf '%s: %s is set in the environment; refusing to run from an inherited shell/loader startup -- unset it and rerun\n' 'android tests' "$_guard_var" >&2
      exit 2
    fi
  done
  if [ -n "${BASH_VERSION:-}" ]; then
    case "$(declare -F 2>/dev/null)" in
      ?*) printf '%s: shell functions were inherited from the environment; refusing to run -- unset them and rerun\n' 'android tests' >&2
          exit 2 ;;
    esac
  fi
  _guard_rest=${PATH:-}
  if [ -z "$_guard_rest" ]; then
    printf '%s: PATH is empty; refusing to run\n' 'android tests' >&2
    exit 2
  fi
  while [ -n "$_guard_rest" ]; do
    case $_guard_rest in
      *:*)
        _guard_entry=${_guard_rest%%:*}
        _guard_rest=${_guard_rest#*:}
        if [ -z "$_guard_rest" ]; then
          _guard_rest=':'
        fi ;;
      *) _guard_entry=$_guard_rest; _guard_rest= ;;
    esac
    case $_guard_entry in
      /*) ;;
      *) printf '%s: PATH contains an empty, current-directory or relative entry; refusing to run commands found there\n' 'android tests' >&2
         exit 2 ;;
    esac
  done
  PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin:$PATH
  export PATH
  hash -r 2>/dev/null || :
  if [ -z "${PWD:-}" ] || ! [ "$PWD" -ef . ]; then
    printf '%s: PWD does not name the working directory; refusing to guess the route to the tree -- cd into the repository copy and rerun\n' 'android tests' >&2
    exit 2
  fi
  case $0 in
    */*) _guard_script=$0 ;;
    *)
      if [ -f "./$0" ]; then
        _guard_script=./$0
      else
        printf '%s: refusing to run by a bare name found through PATH; run it by its path in the repository copy\n' 'android tests' >&2
        exit 2
      fi ;;
  esac
  case $_guard_script in
    /*) ;;
    *) _guard_script=$PWD/$_guard_script ;;
  esac
  _guard_prefix=
  _guard_rest=$_guard_script
  while [ -n "$_guard_rest" ]; do
    case $_guard_rest in
      */*) _guard_component=${_guard_rest%%/*}
           _guard_rest=${_guard_rest#*/} ;;
      *) _guard_component=$_guard_rest; _guard_rest= ;;
    esac
    case $_guard_component in
      ''|.) continue ;;
    esac
    _guard_prefix=$_guard_prefix/$_guard_component
    if [ -L "$_guard_prefix" ]; then
      printf '%s: refusing to run through the symlink %s; run it from the repository copy itself\n' 'android tests' "$_guard_prefix" >&2
      exit 2
    fi
  done
  _guard_dir=${_guard_script%/*}
  if ! cd -- "$_guard_dir/.."; then
    printf '%s: cannot enter the repository copy\n' 'android tests' >&2
    exit 2
  fi
  unset CDPATH GLOBIGNORE HOSTALIASES PYTHONPATH PYTHONHOME \
    PYTHONSTARTUP PYTHONBREAKPOINT PYTHONINSPECT
  unset _guard_var _guard_set _guard_rest _guard_entry \
    _guard_script _guard_prefix _guard_component _guard_dir
  set -eu
fi
if [ $# -ne 0 ]; then
  echo "usage: $0 (no arguments)" >&2
  exit 2
fi
TC="${DJN_ANDROID_TOOLCHAIN:-${HOME:-}/workspace/android-toolchain}"
JAVA_HOME="${JAVA_HOME:-$TC/jdk17}"
case $JAVA_HOME in
  /*) ;;
  *) echo "JAVA_HOME must be an absolute path: $JAVA_HOME" >&2; exit 2 ;;
esac
export JAVA_HOME
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
"$JAVA_HOME/bin/javac" -encoding UTF-8 --release 8 -d "$OUT" \
  java/com/ziad/djnproctor/Json.java \
  java/com/ziad/djnproctor/Model.java \
  java/com/ziad/djnproctor/Logic.java \
  java/com/ziad/djnproctor/L.java \
  tests/com/ziad/djnproctor/LogicTest.java \
  tests/com/ziad/djnproctor/HeapTest.java
"$JAVA_HOME/bin/java" -cp "$OUT" com.ziad.djnproctor.LogicTest
# Near-cap document inside a bounded heap (OOM regression guard).
"$JAVA_HOME/bin/java" -Xmx256m -cp "$OUT" com.ziad.djnproctor.HeapTest
