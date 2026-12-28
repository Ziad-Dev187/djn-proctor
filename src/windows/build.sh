case $- in *t*) builtin printf '%s: inherited shell option t (one-command) is not a reviewed one; refusing to run\n' 'windows build' >&2; builtin exit 2;; esac
# Build the Windows single-file EXE into publish/windows, with the
# licence texts beside it. Restore is locked-mode against
# packages.lock.json; the SDK must satisfy global.json at the repo
# root (.NET 10 LTS), so an older SDK fails here instead of silently
# shipping an older runtime.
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
  _guard_name='windows build'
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
  if ! builtin cd -- "$_guard_dir/../.."; then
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
# The SDK is taken from an explicit DOTNET, a system
# install, or the per-user installs, in that order; a
# PATH lookup is the last resort and a dotnet inside
# the tree or the working directory is refused, so a
# planted executable cannot pose as the SDK.
if [ -n "${DOTNET:-}" ]; then
  case $DOTNET in
    /*) ;;
    *) echo "DOTNET must be an absolute path: $DOTNET" >&2; exit 2 ;;
  esac
else
  DOTNET=
  for candidate in /usr/share/dotnet/dotnet \
        /usr/lib/dotnet/dotnet \
        /usr/local/share/dotnet/dotnet \
        "${HOME:-}/.dotnet/dotnet" \
        "${HOME:-}/.dotnet10/dotnet"; do
    if [ -x "$candidate" ] && [ ! -d "$candidate" ]; then
      DOTNET=$candidate
      break
    fi
  done
  if [ -z "$DOTNET" ]; then
    DOTNET=$(command -v dotnet || :)
  fi
fi
case ${DOTNET:-} in
  "$PWD"/*)
    echo "refusing a dotnet inside the tree: $DOTNET" >&2
    exit 2 ;;
esac
[ -n "${DOTNET:-}" ] && [ -x "$DOTNET" ] && [ ! -d "$DOTNET" ] || {
  echo "dotnet not found; install the .NET 10 SDK (see global.json) or set DOTNET" >&2; exit 1; }
echo "SDK: $("$DOTNET" --version)"
rm -rf publish/windows
"$DOTNET" restore src/windows/DjnProctor.App -r win-x64 --locked-mode
"$DOTNET" publish src/windows/DjnProctor.App -c Release -r win-x64 \
  --self-contained true --no-restore -o publish/windows
cp LICENSE NOTICE THIRD-PARTY-NOTICES.txt publish/windows/
ls -lh publish/windows
sha256sum publish/windows/DjnProctor.exe
