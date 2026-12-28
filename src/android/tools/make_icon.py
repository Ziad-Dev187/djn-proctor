#!/usr/bin/env -S python3 -I
"""Draw the Djn Proctor seal icon: gold round seal with clock hands on
deep navy. Generates legacy launcher PNGs in res/mipmap-*/.
The adaptive icon uses the matching vector in res/drawable/."""
import sys
# Isolation is checked before any other import: sys is a
# built-in module no path entry can shadow, while every
# import below could be replaced by a module planted on
# PYTHONPATH or beside this script when the interpreter
# was started without -I. Refusing here, before those
# imports run, keeps a shadowed standard library from
# ever executing inside a guard. The shebang carries -I
# for direct runs; an explicit interpreter invocation
# must carry it too.
if not sys.flags.isolated:
    sys.exit("make-icon: refusing to run without Python "
             "isolation; rerun with the -I flag so "
             "PYTHONPATH and the script directory cannot "
             "shadow the standard library")
import math
import os

# Loader variables act before this code starts, so their
# presence is refused rather than scrubbed: a preloaded
# library has already run inside the guard. Interpreter
# and shell startup variables are dropped instead, so
# nothing this process starts inherits them; isolation
# already kept them from acting here.
for _loader_var in sorted(os.environ):
    if _loader_var.startswith(
            ("LD_", "DYLD_", "__XPC_DYLD_")) or \
            _loader_var in ("GLIBC_TUNABLES",
                            "JAVA_TOOL_OPTIONS",
                            "JDK_JAVA_OPTIONS",
                            "_JAVA_OPTIONS",
                            "DOTNET_STARTUP_HOOKS"):
        sys.exit(f"make-icon: {_loader_var} is set; "
                 "refusing to run with a loader variable "
                 "in the environment")
for _startup_var in ("PYTHONPATH", "PYTHONHOME",
                     "PYTHONSTARTUP", "PYTHONBREAKPOINT",
                     "PYTHONINSPECT", "BASH_ENV", "ENV",
                     "SHELLOPTS", "BASHOPTS"):
    os.environ.pop(_startup_var, None)
del _loader_var, _startup_var


def _symlink_component(path):
    """The first symlink among a path's own components,
    parents included."""
    parts = []
    rest = path
    while True:
        head, tail = os.path.split(rest)
        if tail:
            parts.append(tail)
            rest = head
        elif head:
            parts.append(head)
            break
        else:
            break
    parts.reverse()
    prefix = ""
    for part in parts:
        prefix = os.path.join(prefix, part) if prefix else part
        if os.path.islink(prefix):
            return prefix
    return None


def _script_route():
    """The path this script was reached by, route intact:
    a relative invocation is resolved against the logical
    working directory PWD names, not the physical one, so
    a symlinked route stays visible; with no logical PWD
    naming the working directory a relative invocation
    is refused rather than guessed. Windows has no PWD
    convention in PowerShell, so there the physical
    resolution stands."""
    # __file__ is already physical; argv[0] is the
    # route the caller actually took.
    script = sys.argv[0] or __file__
    if not os.path.isabs(script):
        logical = os.environ.get("PWD")
        logical_ok = False
        if logical and os.path.isabs(logical):
            try:
                logical_ok = os.path.samefile(logical, ".")
            except OSError:
                logical_ok = False
        if logical_ok:
            script = os.path.join(logical, script)
        elif os.name != "nt":
            sys.exit("make-icon: PWD does not name the "
                     "working directory; refusing to "
                     "guess the route to the tree -- cd "
                     "into the repository copy and rerun")
    return os.path.abspath(script)


NAVY = (14, 22, 38, 255)      # #0E1626
GOLD = (201, 162, 39, 255)    # #C9A227
CREAM = (242, 237, 227, 255)  # #F2EDE3

SIZES = {"mdpi": 48, "hdpi": 72, "xhdpi": 96, "xxhdpi": 144, "xxxhdpi": 192}


def draw(size):
    from PIL import Image, ImageDraw
    scale = 8
    s = size * scale
    img = Image.new("RGBA", (s, s), NAVY)
    d = ImageDraw.Draw(img)
    c = s / 2
    r = s * 0.36
    # outer and inner seal rings
    d.ellipse([c - r, c - r, c + r, c + r], outline=GOLD, width=int(s * 0.035))
    r2 = r * 0.82
    d.ellipse([c - r2, c - r2, c + r2, c + r2], outline=GOLD, width=int(s * 0.014))
    # hour ticks
    for i in range(12):
        ang = math.radians(i * 30 - 90)
        inner = r2 * (0.78 if i % 3 == 0 else 0.86)
        x1, y1 = c + inner * math.cos(ang), c + inner * math.sin(ang)
        x2, y2 = c + r2 * 0.96 * math.cos(ang), c + r2 * 0.96 * math.sin(ang)
        d.line([x1, y1, x2, y2], fill=GOLD, width=int(s * (0.02 if i % 3 == 0 else 0.012)))
    # clock hands: minute to twelve, hour toward four
    d.line([c, c, c, c - r2 * 0.62], fill=CREAM, width=int(s * 0.032))
    ang = math.radians(50)
    d.line([c, c, c + r2 * 0.48 * math.cos(ang), c + r2 * 0.48 * math.sin(ang)],
           fill=CREAM, width=int(s * 0.032))
    pin = s * 0.028
    d.ellipse([c - pin, c - pin, c + pin, c + pin], fill=GOLD)
    return img.resize((size, size), Image.LANCZOS)


def main():
    if len(sys.argv) != 1:
        sys.exit("usage: make_icon.py (no arguments)")
    route = _script_route()
    linked = _symlink_component(route)
    if linked is not None:
        sys.exit(f"make-icon: the generator was reached "
                 f"through the symlink {linked}; run "
                 "src/android/tools/make_icon.py from "
                 "the repository copy itself")
    root = os.path.join(os.path.dirname(route), "..", "res")
    for density, size in SIZES.items():
        out_dir = os.path.join(root, "mipmap-" + density)
        out_file = os.path.join(out_dir, "ic_launcher.png")
        # A symlinked output directory or file would
        # write the icons outside the tree under the
        # reviewed names; refuse instead of following.
        for target in (root, out_dir, out_file):
            if os.path.islink(target):
                sys.exit(f"make-icon: {target} is a "
                         "symlink; refusing to write "
                         "through it")
        os.makedirs(out_dir, exist_ok=True)
        draw(size).save(out_file)
        print(density, size)


if __name__ == "__main__":
    main()
