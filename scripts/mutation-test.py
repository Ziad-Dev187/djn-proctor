#!/usr/bin/env -S python3 -I
"""Mutation-test the supply-chain checks.

Every mutation below is a tampering that once passed, or plausibly
could pass, scripts/verify-binaries.py, scripts/check-versions.sh,
scripts/update-notices.sh or the SBOM validation. Each is applied
to a copy, the relevant check is run, and the mutation counts as
caught only when the check refuses. The unmutated baseline must
pass first. Exit status is non-zero if any mutation passes.

Bundle mutations are rebuilt properly: entry bodies are replaced,
the bundle id is recomputed over the mutated bodies and offsets
are rewritten, so a mutation is caught by the check that names it,
not incidentally by a stale bundle id. APK mutations likewise
recompute the JAR digests where the point is a content check, so
the manifest/resource/dex checks have to catch them themselves;
the v2/v3 signature bytes are copied unchanged, which is exactly
what apksigner (not this harness) is responsible for rejecting.

Usage: mutation-test.py [--only exe,apk,versions,notices,sbom]
Needs publish/windows/DjnProctor.exe and
publish/android/djn-proctor.apk; in CI the release-assembly job
builds both first.
"""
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
    sys.exit("mutation-test: refusing to run without Python "
             "isolation; rerun with the -I flag so "
             "PYTHONPATH and the script directory cannot "
             "shadow the standard library")
import base64
import concurrent.futures
import copy
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import types
import zipfile
import zlib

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
        sys.exit(f"mutation-test: {_loader_var} is set; "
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


# Reached through a symlink, this harness would derive a
# fake repository root from the link's location and
# mutation-test whatever tree sits there. A relative
# invocation is resolved against the logical working
# directory PWD names, not the physical one, so a
# symlinked route stays visible; with no logical PWD
# naming the working directory the route cannot be
# known and a relative invocation is refused rather
# than guessed. Windows has no PWD convention in
# PowerShell, so there the physical resolution stands.
# __file__ is already physical; argv[0] is the
# route the caller actually took.
_route = sys.argv[0] or __file__
if not os.path.isabs(_route):
    _pwd = os.environ.get("PWD")
    _pwd_ok = False
    if _pwd and os.path.isabs(_pwd):
        try:
            _pwd_ok = os.path.samefile(_pwd, ".")
        except OSError:
            _pwd_ok = False
    if _pwd_ok:
        _route = os.path.join(_pwd, _route)
    elif os.name != "nt":
        sys.exit("mutation-test: PWD does not name the "
                 "working directory; refusing to guess "
                 "the route to the tree -- cd into the "
                 "repository copy and rerun")
    del _pwd, _pwd_ok
_route = os.path.abspath(_route)
_linked = _symlink_component(_route)
if _linked is not None:
    sys.exit(f"mutation-test: the harness was reached "
             f"through the symlink {_linked}; run "
             "scripts/mutation-test.py from the repository "
             "copy itself")
del _linked

ROOT = os.path.dirname(os.path.dirname(_route))
del _route

# The one guard that cannot pin itself, pinned here:
# scripts/check-versions.sh pins this file with the
# digest line below normalised out, so the two pins do
# not chase each other -- editing check-versions.sh
# updates this digest alone, and editing this file
# updates the pin there and then this digest. A
# weakened check-versions.sh therefore fails here even
# though it still passes itself, and the release job
# runs this suite before any artifact leaves CI.
CHECK_VERSIONS_SHA256 = "f41d10e2a61232d23d95ad8d223f2be60f7ddb6cc23d493ab70ad7d90e03c127"
try:
    _check_bytes = open(os.path.join(
        ROOT, "scripts/check-versions.sh"), "rb").read()
except OSError:
    sys.exit("mutation-test: scripts/check-versions.sh is "
             "missing or unreadable under the repository "
             "root; run the harness from the repository "
             "copy itself")
if hashlib.sha256(_check_bytes).hexdigest() != \
        CHECK_VERSIONS_SHA256:
    sys.exit("mutation-test: scripts/check-versions.sh "
             "differs from the digest pinned here; review "
             "the guard change and update "
             "CHECK_VERSIONS_SHA256 in the same change")
del _check_bytes
# Load the verifier from its source bytes explicitly: the
# import machinery would honour a cached bytecode file
# whose header matches the source size and mtime, executing
# unreviewed bytecode instead of the pinned source.
# Compiling the bytes read here never consults or writes
# bytecode.
vb_path = os.path.join(ROOT, "scripts/verify-binaries.py")
vb = types.ModuleType("verify_binaries")
vb.__file__ = vb_path
exec(compile(open(vb_path, "rb").read(), vb_path, "exec",
             dont_inherit=True), vb.__dict__)

RESULTS = []


def record(group, name, caught, detail=""):
    RESULTS.append((group, name, caught))
    print(f"{'caught' if caught else 'PASSED'}  {group}: {name}"
          + (f"  ({detail})" if detail and not caught else ""))


def expect_refusal(group, name, fn, needle=None):
    """fn returns normally = mutation passed; SystemExit = caught.

    With a needle, the refusal must also name the semantic rule
    the mutation targets: a mutation caught incidentally by an
    earlier shape, compression or digest check does not prove
    the rule itself works.
    """
    try:
        fn()
    except SystemExit as exc:
        record(group, name,
               "Traceback" not in str(exc)
               and (needle is None or needle in str(exc)),
               f"refused without {needle!r}: {exc}")
        return
    except Exception as exc:  # a crash is not a clean refusal
        record(group, name, False, f"crashed: {exc!r}")
        return
    record(group, name, False)


CLEAN_REFUSAL_PREFIXES = (
    "check-versions:", "validate-sbom:", "update-notices:",
    "verify-binaries:", "usage:")


def clean_refusal(result):
    """A clean refusal, not a crash or an accident.

    A traceback is a bug in the check, not the check
    refusing; a timeout is a hang, not a refusal; and a
    bare non-zero exit with some other program's error
    text is an incidental refusal that proves nothing
    about the rule under test. Only a refusal the checks
    themselves name -- their own prefix, or a usage
    refusal -- counts.
    """
    text = result.stdout + result.stderr
    if "Traceback" in text or \
            "mutation-test: subprocess timed out" in text:
        return False
    return any(line.strip().startswith(CLEAN_REFUSAL_PREFIXES)
               for line in text.splitlines())


def refusal_counts(result, baseline, needle=None):
    """A refusal counts only when it is not the baseline's.

    When the unmutated baseline already fails, every
    mutation run fails too, and counting those refusals
    would report a green suite over a red tree. The
    versions group stops at a failed baseline, and this
    predicate is the second lock: a mutation whose
    output is the baseline failure verbatim proves
    nothing about the mutation, so it never counts. A
    traceback, a timeout or an incidental refusal never
    counts either, needle or not.
    """
    if result.returncode == 0:
        return False
    if (result.stdout.strip(), result.stderr.strip()) == \
            (baseline.stdout.strip(), baseline.stderr.strip()):
        return False
    if not clean_refusal(result):
        return False
    return needle is None or needle in \
        result.stdout + result.stderr


# ---------------------------------------------------------------- EXE
def load_exe():
    path = os.path.join(ROOT, "publish/windows/DjnProctor.exe")
    data = open(path, "rb").read()
    info = vb.bundle_info(data)
    entries = info["entries"]
    bodies, raw = {}, {}
    for name, (offset, size, compressed, _t) in entries.items():
        raw[name] = data[offset:offset + (compressed or size)]
        bodies[name] = vb.entry_bytes(data, entries, name)
    return data, entries, info, bodies, raw


def bundle_string(text):
    raw = text.encode()
    out = bytearray()
    n = len(raw)
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out) + raw


def rebuild_exe(data, entries, bodies, raw, *, types=None, order=None,
                changed=(), header=None, prefix=None, gap=0,
                uncompressed=(), slack=()):
    """Reassemble the single-file bundle around mutated bodies."""
    order = order or list(entries)
    prefix = data[:min(v[0] for v in entries.values())] \
        if prefix is None else prefix
    out = bytearray(prefix)
    placed = {}
    for name in order:
        body = bodies[name]
        # Entries the bundler stored uncompressed (deps.json,
        # runtimeconfig.json) stay uncompressed when mutated:
        # compressing them would let the bundle-shape check
        # refuse every deps mutation before the deps semantics
        # under test ever run.
        if name in uncompressed or entries[name][2] == 0:
            blob, compressed = body, 0
        elif name in changed:
            blob = zlib.compress(body, 9)[2:-4]  # raw deflate
            compressed = len(blob)
        else:
            blob = raw[name]
            compressed = entries[name][2]
        if name in slack:
            blob = blob + b"evil-payload"
            compressed = len(blob)
        placed[name] = (len(out), len(body), compressed,
                        (types or {}).get(name, entries[name][3]))
        out += blob
        if gap and name == order[0]:
            out += b"\0" * gap
    header_pos = len(out)
    hdr = {"version": (6, 0), "flags": 0, "id": None,
           "deps": placed["DjnProctor.deps.json"][:2],
           "rc": placed["DjnProctor.runtimeconfig.json"][:2]}
    hdr.update(header or {})
    if hdr["id"] is None:
        digest = hashlib.sha256(b"".join(
            hashlib.sha256(bodies[name]).digest() for name in order))
        hdr["id"] = base64.urlsafe_b64encode(
            digest.digest()).decode()[:12]
    out += struct.pack("<II", hdr["version"][0], hdr["version"][1])
    out += struct.pack("<I", len(order))
    out += bundle_string(hdr["id"])
    out += struct.pack("<qq", *hdr["deps"])
    out += struct.pack("<qq", *hdr["rc"])
    out += struct.pack("<Q", hdr["flags"])
    for name in order:
        offset, size, compressed, etype = placed[name]
        out += struct.pack("<qqqB", offset, size, compressed, etype)
        out += bundle_string(name)
    # Point the apphost at the (possibly moved) bundle header.
    marker = bytes(out).find(vb.BUNDLE_MARKER)
    struct.pack_into("<q", out, marker - 8, header_pos)
    return bytes(out)


def exe_mutations(tmp):
    data, entries, info, bodies, raw = load_exe()
    path = os.path.join(tmp, "mutated.exe")
    version, code, pinned, hashes, major = \
        vb.source_expectations(ROOT)
    runtime = pinned["Microsoft.NET.ILLink.Tasks"]

    def run(blob):
        open(path, "wb").write(blob)
        with open(os.devnull, "w") as devnull:
            old = sys.stdout
            sys.stdout = devnull
            try:
                vb.check_exe(path, ROOT, ROOT, version, runtime, pinned,
                             hashes, major)
            finally:
                sys.stdout = old

    def mutated(name, fn, needle=None):
        expect_refusal("exe", name, lambda: run(fn()), needle)

    def with_body(entry, body):
        new = dict(bodies)
        new[entry] = body
        return rebuild_exe(data, entries, new, raw, changed={entry})

    def with_deps(transform, raw_json=None):
        deps = json.loads(bodies["DjnProctor.deps.json"])
        transform(deps)
        body = raw_json if raw_json is not None else json.dumps(
            deps, indent=2).encode()
        return with_body("DjnProctor.deps.json", body)

    def with_rc(transform, raw_json=None):
        rc = json.loads(bodies["DjnProctor.runtimeconfig.json"])
        transform(rc)
        body = raw_json if raw_json is not None else json.dumps(
            rc, indent=2).encode()
        return with_body("DjnProctor.runtimeconfig.json", body)

    # Baseline through the same rebuild path must pass.
    run(rebuild_exe(data, entries, bodies, raw))
    record("exe", "baseline rebuilt bundle passes", True)

    mutated("entry type assembly->native", lambda: rebuild_exe(
        data, entries, bodies, raw,
        types={"System.Console.dll": 2}))
    mutated("entry type native->assembly", lambda: rebuild_exe(
        data, entries, bodies, raw,
        types={"wpfgfx_cor3.dll": 1}))
    mutated("entry types deps<->runtimeconfig", lambda: rebuild_exe(
        data, entries, bodies, raw,
        types={"DjnProctor.deps.json": 4,
               "DjnProctor.runtimeconfig.json": 3}))
    mutated("header runtimeconfig points at deps", lambda: rebuild_exe(
        data, entries, bodies, raw,
        header={"rc": entries["DjnProctor.deps.json"][:2]}))
    mutated("header deps points at runtimeconfig", lambda: rebuild_exe(
        data, entries, bodies, raw,
        header={"deps": entries["DjnProctor.runtimeconfig.json"][:2]}))
    mutated("header deps size shrunk", lambda: rebuild_exe(
        data, entries, bodies, raw,
        header={"deps": (entries["DjnProctor.deps.json"][0],
                         entries["DjnProctor.deps.json"][1] - 1)}))

    def flip(entry, at=-100):
        body = bytearray(bodies[entry])
        body[at] ^= 0xFF
        return with_body(entry, bytes(body))

    mutated("runtime DLL byte flipped (id recomputed)",
            lambda: flip("System.Private.CoreLib.dll"))
    mutated("desktop DLL byte flipped (id recomputed)",
            lambda: flip("PresentationCore.dll"))
    mutated("native DLL byte flipped (id recomputed)",
            lambda: flip("wpfgfx_cor3.dll"))

    def prefix_flip(at):
        prefix = bytearray(data[:min(v[0] for v in entries.values())])
        prefix[at] ^= 0xFF
        return rebuild_exe(data, entries, bodies, raw,
                           prefix=bytes(prefix))

    mutated("apphost .text byte flipped", lambda: prefix_flip(0x1000))
    mutated("apphost header byte flipped", lambda: prefix_flip(0x90))
    icon_at = data.find(b"\x89PNG")
    mutated("apphost icon byte flipped",
            lambda: prefix_flip(icon_at + 40))
    ver_at = data.find("DjnProctor".encode("utf-16-le"))
    mutated("apphost version string flipped",
            lambda: prefix_flip(ver_at + 4))
    name_at = data.find(b"DjnProctor.dll\0")
    mutated("apphost entry-name field flipped",
            lambda: prefix_flip(name_at + 2))
    # .rsrc directory node header fields (characteristics,
    # timestamp, version) are exact: no reader surfaces them,
    # so an unchecked field is a hiding place.
    _pe, _dd, sections = vb.pe_sections(data, "EXE")
    rsrc_at = next(s[4] for s in sections if s[0] == ".rsrc")
    mutated("apphost .rsrc node timestamp flipped",
            lambda: prefix_flip(rsrc_at + 4))
    mutated("apphost .rsrc node major version flipped",
            lambda: prefix_flip(rsrc_at + 8))
    # Same-length comment edit in the embedded manifest: the
    # semantic shape is unchanged, only the byte pin refuses.
    comment_at = data.find(b"Never auto-elevate")
    assert comment_at > 0
    mutated("apphost manifest same-length comment edit",
            lambda: prefix_flip(comment_at + 2))
    # Recompressing an entry to a different deflate stream with
    # the same body (bundle id unchanged) is refused by the
    # stored-bytes pin.
    mutated("bundle entry recompressed, same body",
            lambda: rebuild_exe(data, entries, bodies, raw,
                                changed={"System.Console.dll"}))

    mutated("PdfSharp UTF-16 font name + payload appended",
            lambda: with_body(
                "PdfSharp.dll",
                bodies["PdfSharp.dll"]
                + "evil.ttf".encode("utf-16-le") + b"\0" * 64))
    mutated("PdfSharp.Shared ASCII font name appended",
            lambda: with_body(
                "PdfSharp.Shared.dll",
                bodies["PdfSharp.Shared.dll"] + b"evil.otf" + b"\0" * 64))
    mutated("ICC resource name altered", lambda: with_body(
        "PdfSharp.dll",
        bodies["PdfSharp.dll"].replace(
            b"PdfSharp.Resources.sRGB2014.icc",
            b"PdfSharp.Resources.sRGB2015.icc")))
    mutated("ICC profile byte flipped", lambda: flip("PdfSharp.dll",
                                                     at=-10))

    def licence_dead_copy():
        app = bodies["DjnProctor.dll"]
        resources = vb.manifest_resources(app, "DjnProctor.dll")
        blob = bytearray(app)
        at = app.find(resources["LICENSE"][:64])
        assert at >= 0
        blob[at + 10] ^= 0xFF
        # A correct dead copy appended where nothing references it.
        dead = struct.pack("<I", len(resources["LICENSE"])) \
            + resources["LICENSE"]
        return with_body("DjnProctor.dll", bytes(blob) + dead)

    mutated("licence blob corrupted, dead correct copy appended",
            licence_dead_copy)
    mutated("NOTICE resource byte flipped", lambda: with_body(
        "DjnProctor.dll",
        bodies["DjnProctor.dll"].replace(
            b"Windows-only", b"Windows-onlx", 1)))

    target = ".NETCoreApp,Version=v10.0/win-x64"
    empty = ".NETCoreApp,Version=v10.0"
    # Every deps/runtimeconfig mutation names the semantic
    # refusal it must produce: the rebuilt bundle keeps the
    # JSON entries uncompressed and the bundle id recomputed,
    # and check_deps judges semantics before its canonical
    # digest, so none of these is caught incidentally.
    mutated("deps library type package->project", lambda: with_deps(
        lambda d: d["libraries"]["PDFsharp/6.2.4"].update(
            type="project")), "libraries differ")
    mutated("deps edge PDFsharp->Logging removed", lambda: with_deps(
        lambda d: d["targets"][target]["PDFsharp/6.2.4"].pop(
            "dependencies")), "dependencies")
    mutated("deps edge added", lambda: with_deps(
        lambda d: d["targets"][target][
            "Microsoft.Extensions.Logging.Abstractions/8.0.3"][
                "dependencies"].update({"PDFsharp": "6.2.4"})),
        "dependencies")
    mutated("deps resourceAssemblies added", lambda: with_deps(
        lambda d: d["targets"][target]["PDFsharp/6.2.4"].update(
            resourceAssemblies={"lib/net10.0/PdfSharp.resources.dll": {
                "locale": "de"}})), "unexpected sections")
    mutated("deps runtimeTargets added", lambda: with_deps(
        lambda d: d["targets"][target]["PDFsharp/6.2.4"].update(
            runtimeTargets={"runtimes/win-x64/native/x.dll": {
                "rid": "win-x64", "assetType": "native"}})),
        "unexpected sections")
    mutated("deps runtimeTarget name changed", lambda: with_deps(
        lambda d: d["runtimeTarget"].update(
            name=".NETCoreApp,Version=v9.0/win-x64")),
        "runtimeTarget")
    mutated("deps fileVersion changed", lambda: with_deps(
        lambda d: d["targets"][target]["PDFsharp/6.2.4"]["runtime"][
            "lib/net10.0/PdfSharp.dll"].update(
                fileVersion="6.2.5.0")),
        "does not match the resolved component")
    mutated("deps assemblyVersion changed", lambda: with_deps(
        lambda d: d["targets"][target]["PDFsharp/6.2.4"]["runtime"][
            "lib/net10.0/PdfSharp.dll"].update(
                assemblyVersion="6.2.5.0")),
        "does not match the resolved component")
    mutated("deps empty target removed", lambda: with_deps(
        lambda d: d["targets"].pop(empty)), "targets")
    mutated("deps empty target filled", lambda: with_deps(
        lambda d: d["targets"][empty].update(
            {"PDFsharp/6.2.4": {}})), "bare target is not empty")
    mutated("deps path lib/net10.0->lib/net9.0", lambda: with_deps(
        lambda d: d["targets"][target]["PDFsharp/6.2.4"].update(
            runtime={"lib/net9.0/PdfSharp.dll": d["targets"][target][
                "PDFsharp/6.2.4"]["runtime"][
                    "lib/net10.0/PdfSharp.dll"]})),
        "does not match the resolved component")
    mutated("deps file assigned twice", lambda: with_deps(
        lambda d: d["targets"][target]["DjnProctor.Core/1.0.0"][
            "runtime"].update({"PdfSharp.dll": {}})),
        "declares PdfSharp.dll twice")
    mutated("deps library sha512 changed", lambda: with_deps(
        lambda d: d["libraries"]["PDFsharp/6.2.4"].update(
            sha512="sha512-AAAA")), "libraries differ")
    mutated("deps serviceable flipped", lambda: with_deps(
        lambda d: d["libraries"]["PDFsharp/6.2.4"].update(
            serviceable=False)), "libraries differ")
    mutated("deps duplicate JSON key", lambda: with_deps(
        lambda d: None,
        raw_json=b'{"runtimeTarget": {}, '
                 + bodies["DjnProctor.deps.json"][1:]), "twice")
    mutated("deps compilationOptions filled", lambda: with_deps(
        lambda d: d.update(compilationOptions={"defines": ["X"]})),
        "compilationOptions")
    mutated("deps runtimes graph changed", lambda: with_deps(
        lambda d: d.update(runtimes={"win-x64": ["win", "base"]})),
        "runtimes")
    mutated("deps deep JSON nesting", lambda: with_deps(
        lambda d: None,
        raw_json=b'{"x":' + b"[" * 5000 + b"]" * 5000 + b"}"),
        "nested too deeply")
    # UTF-16 deps.json, rebuilt into the bundle properly:
    # the parser's encoding auto-detection must not
    # accept what every other text check refuses, and a
    # NaN constant is not strict JSON either.
    mutated("deps in UTF-16", lambda: with_deps(
        lambda d: None,
        raw_json=bodies["DjnProctor.deps.json"].decode(
            "utf-8").encode("utf-16")),
        "UTF-8")
    mutated("deps NaN constant", lambda: with_deps(
        lambda d: None,
        raw_json=b'{"x": NaN}'),
        "strict JSON has no NaN")

    mutated("runtimeconfig tfm changed", lambda: with_rc(
        lambda r: r["runtimeOptions"].update(tfm="net9.0")),
        "runtimeconfig")
    mutated("runtimeconfig rollForward added", lambda: with_rc(
        lambda r: r["runtimeOptions"].update(rollForward="LatestMajor")),
        "runtimeconfig")
    mutated("runtimeconfig probing paths added", lambda: with_rc(
        lambda r: r["runtimeOptions"].update(
            additionalProbingPaths=["/tmp/evil"])), "runtimeconfig")
    mutated("runtimeconfig framework duplicated", lambda: with_rc(
        lambda r: r["runtimeOptions"]["includedFrameworks"].append(
            dict(r["runtimeOptions"]["includedFrameworks"][0]))),
        "runtimeconfig")
    mutated("runtimeconfig BinaryFormatter enabled", lambda: with_rc(
        lambda r: r["runtimeOptions"]["configProperties"].update({
            "System.Runtime.Serialization."
            "EnableUnsafeBinaryFormatterSerialization": True})),
        "runtimeconfig")
    mutated("runtimeconfig duplicate JSON key", lambda: with_rc(
        lambda r: None,
        raw_json=b'{"runtimeOptions": {}, '
                 + bodies["DjnProctor.runtimeconfig.json"][1:]),
        "twice")

    mutated("bundle version 6.1", lambda: rebuild_exe(
        data, entries, bodies, raw, header={"version": (6, 1)}))
    mutated("bundle version 5.0", lambda: rebuild_exe(
        data, entries, bodies, raw, header={"version": (5, 0)}))
    mutated("bundle flags set", lambda: rebuild_exe(
        data, entries, bodies, raw, header={"flags": 1}))
    mutated("bundle id altered", lambda: rebuild_exe(
        data, entries, bodies, raw, header={"id": "AAAAAAAAAAAA"}))
    mutated("entry stored uncompressed", lambda: rebuild_exe(
        data, entries, bodies, raw,
        uncompressed={"System.Console.dll"}))
    mutated("gap between entries", lambda: rebuild_exe(
        data, entries, bodies, raw, gap=16))
    order = list(entries)
    order[0], order[1] = order[1], order[0]
    mutated("entry order swapped", lambda: rebuild_exe(
        data, entries, bodies, raw, order=order))
    renamed = dict(bodies)
    renamed["system.console.dll"] = renamed.pop("System.Console.dll")
    raw2 = dict(raw)
    raw2["system.console.dll"] = raw2.pop("System.Console.dll")
    entries2 = dict(entries)
    entries2["system.console.dll"] = entries2.pop("System.Console.dll")
    mutated("entry name case changed", lambda: rebuild_exe(
        data, entries2, renamed, raw2))
    extra_bodies = dict(bodies)
    extra_bodies["Evil.dll"] = bodies["DjnProctor.Core.dll"]
    extra_raw = dict(raw)
    extra_raw["Evil.dll"] = raw["DjnProctor.Core.dll"]
    extra_entries = dict(entries)
    extra_entries["Evil.dll"] = entries["DjnProctor.Core.dll"]
    mutated("extra entry added", lambda: rebuild_exe(
        data, extra_entries, extra_bodies, extra_raw))
    # First-party code is pinned too: a flipped byte in our own
    # assemblies (bundle id recomputed) must not pass.
    mutated("first-party app DLL byte flipped (id recomputed)",
            lambda: flip("DjnProctor.dll", at=20000))
    mutated("first-party Core DLL byte flipped (id recomputed)",
            lambda: flip("DjnProctor.Core.dll", at=20000))
    mutated("compression slack payload in bundle entry",
            lambda: rebuild_exe(data, entries, bodies, raw,
                                slack={"System.Console.dll"}))
    mutated("runtimeconfig boolean swapped for 0",
            lambda: with_rc(lambda r: r["runtimeOptions"][
                "configProperties"].update({
                    "System.Globalization.Invariant": 0})))
    # The apphost manifest check is semantic: good needles in a
    # comment must not mask a real elevation request.
    evil_manifest = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<assembly manifestVersion="1.0" '
        'xmlns="urn:schemas-microsoft-com:asm.v1">'
        '<!-- version="1.0.0.0" name="DjnProctor.app" '
        'level="asInvoker" uiAccess="false" '
        '{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a} -->'
        '<assemblyIdentity version="1.0.0.0" '
        'name="DjnProctor.app" />'
        '<trustInfo xmlns="urn:schemas-microsoft-com:asm.v2">'
        '<security><requestedPrivileges '
        'xmlns="urn:schemas-microsoft-com:asm.v3">'
        '<requestedExecutionLevel level="requireAdministrator" '
        'uiAccess="true" />'
        '</requestedPrivileges></security></trustInfo>'
        '<compatibility '
        'xmlns="urn:schemas-microsoft-com:compatibility.v1">'
        '<application><supportedOS '
        'Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />'
        '</application></compatibility></assembly>')
    expect_refusal(
        "exe", "apphost manifest needles in comment, real "
        "requireAdministrator+uiAccess",
        lambda: vb.check_apphost_manifest(
            evil_manifest.encode(), version))
    # CLI and environment refusals, through the real command line.
    exe_path = os.path.join(ROOT, "publish/windows/DjnProctor.exe")
    apk_path = os.path.join(ROOT, "publish/android/djn-proctor.apk")

    def cli(name, argv, env=None):
        result = run_in(
            ROOT,
            ["python3", "-I", "scripts/verify-binaries.py"] + argv,
            env=env)
        record("exe", name,
               result.returncode != 0 and clean_refusal(result),
               result.stdout.strip() + result.stderr.strip())

    cli("absent NuGet cache refused, not zero-checked",
        ["--exe", exe_path],
        env={"NUGET_PACKAGES": os.path.join(tmp, "no-cache")})
    cli("alternative notices directory refused",
        ["--apk", apk_path, "--notices-dir", tmp])
    cli("falsy --expect-version-code 0 refused",
        ["--apk", apk_path, "--expect-version-code", "0"])
    cli("falsy --expect-version '' refused",
        ["--apk", apk_path, "--expect-version", ""])
    cli("empty --exe path refused", ["--exe", ""])
    cli("repeated --apk flag refused",
        ["--apk", apk_path, "--apk", apk_path])
    # Symlinked inputs refuse by name, however good the
    # bytes behind the link are.
    for label, flag, target in (
            ("EXE", "--exe", exe_path),
            ("APK", "--apk", apk_path)):
        link = os.path.join(tmp, "linked-" + label.lower())
        if os.path.lexists(link):
            os.remove(link)
        os.symlink(target, link)
        result = run_in(
            ROOT, ["python3", "-I",
                   "scripts/verify-binaries.py", flag, link])
        record("exe", f"symlinked {label} input refused",
               result.returncode != 0
               and "passes through the symlink" in result.stderr,
               result.stdout.strip() + result.stderr.strip())
    # PYTHONPATH must not shadow the standard library at a
    # direct entry point: a planted json.py there is never
    # imported under -I, so the refusal below is the
    # verifier's own, not the shadow's.
    shadow = os.path.join(tmp, "pyshad")
    os.makedirs(shadow, exist_ok=True)
    open(os.path.join(shadow, "json.py"), "w").write(
        "raise SystemExit('shadowed')\n")
    result = run_in(
        ROOT, [os.path.join(ROOT, "scripts/verify-binaries.py"),
               "--exe", ""],
        env={"PYTHONPATH": shadow})
    record("exe", "PYTHONPATH shadow ignored at direct entry",
           result.returncode != 0
           and "shadowed" not in result.stderr
           and "empty path" in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    # Without -I the same shadow must never execute
    # either: each Python guard refuses a non-isolated
    # interpreter before its other imports, so the
    # refusal is the guard's own, never the shadow's.
    for label, argv in (
            ("verify-binaries",
             [sys.executable, "scripts/verify-binaries.py",
              "--apk", apk_path]),
            ("validate-sbom",
             [sys.executable, "scripts/validate-sbom.py",
              "publish/release"]),
            ("mutation-test",
             [sys.executable, "scripts/mutation-test.py",
              "--only", "bogus"])):
        result = run_in(ROOT, argv,
                        env={"PYTHONPATH": shadow})
        record("exe",
               f"{label} without -I refused before the "
               "PYTHONPATH shadow can run",
               result.returncode != 0
               and "shadowed" not in result.stderr
               and "refusing to run without Python "
                   "isolation" in result.stderr,
               result.stdout.strip() + result.stderr.strip())
    # A loader variable acted before the guard started;
    # its presence is refused, not scrubbed.
    result = run_in(
        ROOT, ["python3", "-I", "scripts/verify-binaries.py",
               "--apk", apk_path],
        env={"LD_PRELOAD": os.path.join(tmp, "evil.so")})
    record("exe", "LD_PRELOAD environment refused",
           result.returncode != 0
           and "LD_PRELOAD is set" in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    # A symlinked parent directory above the binary is
    # the same link one level up.
    for label, flag, target in (
            ("EXE", "--exe", exe_path),
            ("APK", "--apk", apk_path)):
        parent_link = os.path.join(
            tmp, "parent-link-" + label.lower())
        if os.path.lexists(parent_link):
            os.remove(parent_link)
        os.symlink(os.path.dirname(target), parent_link)
        result = run_in(
            ROOT, ["python3", "-I",
                   "scripts/verify-binaries.py", flag,
                   os.path.join(parent_link,
                                os.path.basename(target))])
        record("exe",
               f"{label} through a symlinked parent "
               "directory refused",
               result.returncode != 0
               and "symlinked parent" in result.stderr,
               result.stdout.strip() + result.stderr.strip())
    # A guard reached through a symlink into a fake root
    # refuses cleanly instead of judging against that
    # tree or crashing on its missing files.
    fake_root = os.path.join(tmp, "fake-root")
    os.makedirs(os.path.join(fake_root, "scripts"),
                exist_ok=True)
    for label, script, argv in (
            ("verify-binaries", "scripts/verify-binaries.py",
             ["--apk", apk_path]),
            ("validate-sbom", "scripts/validate-sbom.py",
             ["publish/release"]),
            ("mutation-test", "scripts/mutation-test.py",
             ["--only", "bogus"])):
        link = os.path.join(fake_root, script)
        if os.path.lexists(link):
            os.remove(link)
        os.symlink(os.path.join(ROOT, script), link)
        result = run_in(ROOT, ["python3", "-I", link] + argv)
        record("exe",
               f"{label} through a symlink into a fake "
               "root refused cleanly",
               result.returncode != 0
               and "Traceback" not in result.stderr
               and "through the symlink" in result.stderr,
               result.stdout.strip() + result.stderr.strip())
    # Privilege and world-writable bits on the binary
    # under review refuse before its contents are read.
    mode_copy = os.path.join(tmp, "mode-copy.exe")
    shutil.copyfile(exe_path, mode_copy)
    for label, mode in (("setuid", 0o4755),
                        ("setgid", 0o2755),
                        ("world-writable", 0o0666)):
        os.chmod(mode_copy, mode)
        result = run_in(
            ROOT, ["python3", "-I",
                   "scripts/verify-binaries.py",
                   "--exe", mode_copy])
        record("exe", f"{label} EXE refused",
               result.returncode != 0
               and "world-writable bits" in result.stderr,
               result.stdout.strip() + result.stderr.strip())
    os.chmod(mode_copy, 0o644)
    # Inherited shell startup: the startup file itself
    # runs before any script line can stop it, so each
    # shell guard refuses that environment instead of
    # producing a verdict from it.
    startup = os.path.join(tmp, "startup.sh")
    open(startup, "w").write("echo startup-ran >&2\n")
    for label, argv, env in (
            ("check-versions BASH_ENV",
             ["bash", "scripts/check-versions.sh"],
             {"BASH_ENV": startup}),
            ("make-release BASH_ENV",
             ["bash", "scripts/make-release.sh"],
             {"BASH_ENV": startup}),
            ("update-notices ENV",
             ["bash", "scripts/update-notices.sh",
              "--check"],
             {"ENV": startup}),
            ("check-versions imported function",
             ["bash", "scripts/check-versions.sh"],
             {"BASH_FUNC_foo%%": "() { echo foo; }"}),
            ("check-versions LD_PRELOAD",
             ["bash", "scripts/check-versions.sh"],
             {"LD_PRELOAD": os.path.join(tmp, "evil.so")}),
            ("windows build BASH_ENV",
             ["bash", "src/windows/build.sh", "--bogus"],
             {"BASH_ENV": startup}),
            ("android build BASH_ENV",
             ["bash", "src/android/build.sh", "--bogus"],
             {"BASH_ENV": startup}),
            ("android tests ENV",
             ["sh", "src/android/tests/run.sh", "--bogus"],
             {"ENV": startup}),
            ("check-versions LD_AUDIT",
             ["bash", "scripts/check-versions.sh"],
             {"LD_AUDIT": os.path.join(tmp, "evil.so")}),
            ("make-release DYLD fallback",
             ["bash", "scripts/make-release.sh"],
             {"DYLD_FALLBACK_LIBRARY_PATH": tmp}),
            ("update-notices JAVA_TOOL_OPTIONS",
             ["bash", "scripts/update-notices.sh",
              "--check"],
             {"JAVA_TOOL_OPTIONS": "-javaagent:evil.jar"}),
            ("android build imported function",
             ["bash", "src/android/build.sh", "--bogus"],
             {"BASH_FUNC_foo%%": "() { echo foo; }"})):
        result = run_in(ROOT, argv, env=env)
        record("exe", f"{label} refused",
               result.returncode != 0
               and ("inherited" in result.stderr
                    or "is set in the environment"
                    in result.stderr),
               result.stdout.strip() + result.stderr.strip())
    # The one-command shell option stops a script after
    # its first command, and a shebang or comment line
    # counts as that command: every shell entry point
    # refuses it on its first line, by environment and
    # by flag alike, instead of exiting zero unchecked.
    shell_entries = (
        ("check-versions", "scripts/check-versions.sh"),
        ("make-release", "scripts/make-release.sh"),
        ("update-notices", "scripts/update-notices.sh"),
        ("windows build", "src/windows/build.sh"),
        ("android build", "src/android/build.sh"),
        ("android tests", "src/android/tests/run.sh"))
    for label, script in shell_entries:
        for how, argv, env in (
                ("one-command environment",
                 ["bash", script, "--bogus"],
                 {"SHELLOPTS": "onecmd"}),
                ("one-command flag",
                 ["bash", "-t", script, "--bogus"], None)):
            result = run_in(ROOT, argv, env=env)
            record("exe",
                   f"{label} {how} refused",
                   result.returncode != 0
                   and "one-command" in result.stderr,
                   result.stdout.strip()
                   + result.stderr.strip())
    # Other inherited shell options outside the reviewed
    # set refuse too, in both option families.
    for label, script, env in (
            ("check-versions", "scripts/check-versions.sh",
             {"SHELLOPTS": "errexit"}),
            ("make-release", "scripts/make-release.sh",
             {"BASHOPTS": "extglob"}),
            ("windows build", "src/windows/build.sh",
             {"SHELLOPTS": "posix"}),
            ("android build", "src/android/build.sh",
             {"BASHOPTS": "nullglob"})):
        result = run_in(ROOT, ["bash", script, "--bogus"],
                        env=env)
        record("exe",
               f"{label} inherited shell options refused",
               result.returncode != 0
               and "inherited shell option" in result.stderr,
               result.stdout.strip() + result.stderr.strip())
    # A fake interpreter first on PATH must not forge a
    # verdict: the guard scripts call the pinned system
    # interpreter by absolute path, so the fake never
    # runs and the usage refusal is the script's own.
    fake_bin = os.path.join(tmp, "fake-bin")
    os.makedirs(fake_bin, exist_ok=True)
    for tool in ("sha256sum", "sed") + tuple(
            "python" + suffix for suffix in ("3", "")):
        fake_tool = os.path.join(fake_bin, tool)
        open(fake_tool, "w").write(
            "#!/bin/sh\necho FAKE-TOOL >&2\nexit 99\n")
        os.chmod(fake_tool, 0o755)
    fake_path = fake_bin + os.pathsep + os.environ["PATH"]
    for label, script in shell_entries[:3]:
        result = run_in(
            ROOT, ["bash", script, "--bogus"],
            env={"PATH": fake_path})
        record("exe",
               f"fake PATH interpreter does not forge "
               f"{label}",
               result.returncode == 2
               and "FAKE-TOOL" not in result.stderr
               and "usage:" in result.stderr,
               result.stdout.strip() + result.stderr.strip())
    # A relative PATH entry refuses in every shell guard.
    for label, script in shell_entries:
        result = run_in(
            ROOT, ["bash", script, "--bogus"],
            env={"PATH": "relative/bin" + os.pathsep
                 + os.environ["PATH"]})
        record("exe",
               f"{label} relative PATH entry refused",
               result.returncode != 0
               and "relative entry" in result.stderr,
               result.stdout.strip() + result.stderr.strip())
    # A dotnet inside the tree is refused by name.
    result = run_in(
        ROOT, ["bash", "src/windows/build.sh"],
        env={"DOTNET": os.path.join(ROOT, "evil-dotnet")})
    record("exe", "windows build dotnet inside tree refused",
           result.returncode != 0
           and "inside the tree" in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    # Every loader variable refuses in the Python
    # guards, by prefix, not a named few.
    for label, argv, env in (
            ("verify-binaries LD_AUDIT",
             ["python3", "-I", "scripts/verify-binaries.py",
              "--apk", apk_path],
             {"LD_AUDIT": os.path.join(tmp, "evil.so")}),
            ("verify-binaries DYLD fallback",
             ["python3", "-I", "scripts/verify-binaries.py",
              "--apk", apk_path],
             {"DYLD_FALLBACK_LIBRARY_PATH": tmp}),
            ("validate-sbom DYLD framework",
             ["python3", "-I", "scripts/validate-sbom.py",
              "publish/release"],
             {"DYLD_FRAMEWORK_PATH": tmp}),
            ("mutation-test GLIBC_TUNABLES",
             ["python3", "-I", "scripts/mutation-test.py",
              "--only", "bogus"],
             {"GLIBC_TUNABLES": "glibc.malloc.check=1"}),
            ("make-icon without isolation",
             [sys.executable,
              "src/android/tools/make_icon.py",
              "--bogus"], None),
            ("make-icon DYLD fallback",
             ["python3", "-I",
              "src/android/tools/make_icon.py", "--bogus"],
             {"DYLD_FALLBACK_LIBRARY_PATH": tmp})):
        result = run_in(ROOT, argv, env=env)
        record("exe", f"{label} refused",
               result.returncode != 0
               and ("is set" in result.stderr
                    or "isolation" in result.stderr),
               result.stdout.strip() + result.stderr.strip())
    # A relative invocation with no logical PWD naming
    # the working directory: the route cannot be known,
    # so each Python guard refuses instead of resolving
    # against the physical directory and erasing a
    # symlinked route.
    for label, argv in (
            ("verify-binaries",
             ["python3", "-I", "scripts/verify-binaries.py",
              "--apk", ""]),
            ("validate-sbom",
             ["python3", "-I", "scripts/validate-sbom.py",
              "publish/release"]),
            ("mutation-test",
             ["python3", "-I", "scripts/mutation-test.py",
              "--only", "bogus"]),
            ("make-icon",
             ["python3", "-I",
              "src/android/tools/make_icon.py"])):
        no_pwd_env = dict(os.environ)
        no_pwd_env.pop("PWD", None)
        result = subprocess.run(
            argv, cwd=ROOT, capture_output=True, text=True,
            env=no_pwd_env, timeout=RUN_TIMEOUT_SECONDS)
        record("exe",
               f"{label} relative invocation without "
               "PWD refused",
               result.returncode != 0
               and "PWD does not name" in result.stderr,
               result.stdout.strip() + result.stderr.strip())
    # The same route through a symlinked working tree,
    # with PWD naming the link, refuses by name.
    root_link = os.path.join(tmp, "root-link")
    if os.path.lexists(root_link):
        os.remove(root_link)
    os.symlink(ROOT, root_link)
    result = run_in(
        root_link,
        ["python3", "-I", "scripts/verify-binaries.py",
         "--apk", ""])
    record("exe",
           "verify-binaries through a symlinked working "
           "tree refused",
           result.returncode != 0
           and "through the symlink" in result.stderr,
           result.stdout.strip() + result.stderr.strip())



# ---------------------------------------------------------------- APK
def load_apk():
    path = os.path.join(ROOT, "publish/android/djn-proctor.apk")
    data = open(path, "rb").read()
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        bodies = {i.filename: z.read(i.filename) for i in infos}
    eocd = data.rfind(b"PK\x05\x06")
    cd_off = struct.unpack_from("<I", data, eocd + 16)[0]
    size2 = struct.unpack_from("<Q", data, cd_off - 24)[0]
    block = data[cd_off - (size2 + 8):cd_off]
    return data, infos, bodies, block


def jar_digest(body):
    return base64.b64encode(hashlib.sha256(body).digest()).decode()


def resign_jar(bodies, order):
    """Recompute MANIFEST.MF/.SF digests over mutated content."""
    content = [n for n in order if not n.startswith("META-INF/")]
    mf = ["Manifest-Version: 1.0\r\n\r\n"]
    sections = {}
    for name in content:
        section = (f"Name: {name}\r\n"
                   f"SHA-256-Digest: {jar_digest(bodies[name])}\r\n\r\n")
        sections[name] = section
        mf.append(section)
    mf_body = "".join(mf).encode()
    sf_name = next(n for n in order if n.endswith(".SF"))
    sf = [("Signature-Version: 1.0\r\nCreated-By: 1.0 (Android)\r\n"
           f"SHA-256-Digest-Manifest: {jar_digest(mf_body)}\r\n"
           "X-Android-APK-Signed: 2, 3\r\n\r\n")]
    for name in content:
        sf.append(f"Name: {name}\r\nSHA-256-Digest: "
                  f"{jar_digest(sections[name].encode())}\r\n\r\n")
    bodies = dict(bodies)
    bodies["META-INF/MANIFEST.MF"] = mf_body
    bodies[sf_name] = "".join(sf).encode()
    return bodies


def rebuild_apk(infos, bodies, block, *, order=None, methods=None,
                comment=b"", block_override=None, meta=None,
                slack=(), gap_byte=None):
    order = order or [i.filename for i in infos]
    by_name = {i.filename: i for i in infos}
    out = bytearray()
    central = []
    for name in order:
        info = by_name.get(name)
        body = bodies[name]
        method = (methods or {}).get(
            name, info.compress_type if info else zipfile.ZIP_DEFLATED)
        blob = body if method == zipfile.ZIP_STORED else \
            zlib.compress(body, 9)[2:-4]
        if name in slack:
            blob = blob + b"evil-payload"
        crc = zlib.crc32(body) & 0xFFFFFFFF
        date = info.date_time if info else (1980, 1, 1, 0, 0, 0)
        dos_time = (date[3] << 11) | (date[4] << 5) | (date[5] // 2)
        dos_date = ((date[0] - 1980) << 9) | (date[1] << 5) | date[2]
        extra = info.extra if info else b""
        flags = info.flag_bits if info else 0
        create_version = info.create_version if info else 0
        extract_version = info.extract_version if info else 0
        create_system = info.create_system if info else 0
        external = info.external_attr if info else 0
        if meta and name in meta:
            flags = meta[name].get("flags", flags)
            extra = meta[name].get("extra", extra)
            dos_date = meta[name].get("dos_date", dos_date)
        name_raw = name.encode()
        offset = len(out)
        # Local extra differs from central for two entry kinds,
        # as the real tools write it: zipalign zero padding on
        # stored entries, and the long UT form on classes.dex.
        local_extra = extra
        if name == "classes.dex" and extra[:2] == b"UT":
            local_extra = b"UT" + struct.pack("<H", 9) + extra[4:9] \
                + extra[5:9] + extra[9:]
        elif method == zipfile.ZIP_STORED and not extra:
            pad = (-(offset + 30 + len(name_raw))) % 4
            local_extra = b"\x00" * pad
        out += struct.pack(
            "<IHHHHHIIIHH", 0x04034B50, extract_version, flags, method,
            dos_time, dos_date, crc, len(blob), len(body),
            len(name_raw), len(local_extra))
        out += name_raw + local_extra + blob
        central.append(struct.pack(
            "<IHHHHHHIIIHHHHHII", 0x02014B50,
            (create_system << 8) | create_version, extract_version,
            flags, method, dos_time, dos_date, crc, len(blob),
            len(body), len(name_raw), len(extra), 0, 0, 0, external,
            offset) + name_raw + extra)
    # apksigner aligns the signing block to 4096 with zeros.
    # gap_byte fills that alignment gap with a nonzero byte
    # while keeping the block itself 4096-aligned, so the
    # gap-content rule is what refuses it, not misalignment.
    if block_override is None:
        gap = (-len(out)) % 4096
        if gap_byte is not None:
            gap = gap or 4096
            out += bytes([gap_byte]) * gap
        else:
            out += b"\x00" * gap
        out += block
    else:
        # A mutated block still sits at the aligned offset, so
        # its own shape is what is judged.
        if block_override:
            out += b"\x00" * ((-len(out)) % 4096)
        out += block_override
    cd_off = len(out)
    for entry in central:
        out += entry
    out += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(central),
                       len(central), len(out) - cd_off, cd_off,
                       len(comment)) + comment
    return bytes(out)


def apk_mutations(tmp):
    _data, infos, bodies, block = load_apk()
    path = os.path.join(tmp, "mutated.apk")
    version, code, _p, _h, _m = vb.source_expectations(ROOT)
    order = [i.filename for i in infos]

    def run(blob):
        open(path, "wb").write(blob)
        with open(os.devnull, "w") as devnull:
            old = sys.stdout
            sys.stdout = devnull
            try:
                vb.check_apk(path, ROOT, ROOT, version, code)
            finally:
                sys.stdout = old

    def mutated(name, fn, needle=None):
        expect_refusal("apk", name, lambda: run(fn()), needle)

    run(rebuild_apk(infos, resign_jar(bodies, order), block))
    record("apk", "baseline rebuilt APK passes", True)

    def content(name, body, resign=True):
        new = dict(bodies)
        new[name] = body
        if resign:
            new = resign_jar(new, order)
        return rebuild_apk(infos, new, block)

    def flip(name, at=100):
        body = bytearray(bodies[name])
        body[at] ^= 0xFF
        return content(name, bytes(body))

    mutated("extra entry", lambda: rebuild_apk(
        infos, resign_jar({**bodies, "evil.txt": b"x"},
                          order[:-3] + ["evil.txt"] + order[-3:]),
        block, order=order[:-3] + ["evil.txt"] + order[-3:]))
    mutated("duplicate entry", lambda: rebuild_apk(
        infos, resign_jar(bodies, order), block,
        order=order[:-3] + [order[0]] + order[-3:]))
    swapped = list(order)
    swapped[1], swapped[2] = swapped[2], swapped[1]
    mutated("entry order swapped", lambda: rebuild_apk(
        infos, resign_jar(bodies, swapped), block, order=swapped))
    mutated("zip comment added", lambda: rebuild_apk(
        infos, resign_jar(bodies, order), block, comment=b"evil"))
    def invalid_utf8_name(central):
        blob = bytearray(rebuild_apk(
            infos, resign_jar(bodies, order), block))
        if central:
            eocd = len(blob) - 22
            at = struct.unpack_from("<I", blob, eocd + 16)[0] + 46
        else:
            at = 30
        blob[at] = 0xFF
        return bytes(blob)
    # A name that is not valid UTF-8 is a clean refusal, in the
    # local header and in the central directory alike; a
    # traceback counts as passed here, not caught.
    mutated("zip local entry name not valid UTF-8",
            lambda: invalid_utf8_name(False))
    mutated("zip central entry name not valid UTF-8",
            lambda: invalid_utf8_name(True))
    mutated("icon stored->deflated", lambda: rebuild_apk(
        infos, resign_jar(bodies, order), block,
        methods={"res/mipmap-mdpi-v4/ic_launcher.png":
                 zipfile.ZIP_DEFLATED}), "compression")
    mutated("entry extra field added", lambda: rebuild_apk(
        infos, resign_jar(bodies, order), block,
        meta={"AndroidManifest.xml": {"extra": b"UT\x05\x00\x01"
                                      b"\0\0\0\0"}}))
    mutated("entry timestamp changed", lambda: rebuild_apk(
        infos, resign_jar(bodies, order), block,
        meta={"AndroidManifest.xml": {"dos_date": 0x5821}}))
    def local_only(offset):
        blob = bytearray(rebuild_apk(
            infos, resign_jar(bodies, order), block))
        blob[offset] ^= 0xFF
        return bytes(blob)
    # Local header fields flipped alone, central
    # directory untouched: the two readings of the
    # archive disagree and only the local/central
    # comparison can refuse it.
    mutated("zip local timestamp disagrees with central",
            lambda: local_only(10), "local/central")
    mutated("zip local version disagrees with central",
            lambda: local_only(4), "local/central")
    mutated("zip local CRC disagrees with body",
            lambda: local_only(14), "CRC")
    mutated("classes.dex byte flipped, JAR re-signed",
            lambda: flip("classes.dex", at=1000))
    mutated("resources.arsc byte flipped, JAR re-signed",
            lambda: flip("resources.arsc"))
    mutated("compiled layout byte flipped, JAR re-signed",
            lambda: flip("res/layout/widget_proctor.xml"))
    mutated("icon byte flipped, JAR re-signed",
            lambda: flip("res/mipmap-mdpi-v4/ic_launcher.png"))
    mutated("raw notice byte flipped, JAR re-signed",
            lambda: flip("res/raw/notice.txt"))
    a11y = bodies["res/xml/accessibility_config.xml"].replace(
        bytes.fromhex("05000000ffffffff08000012ffffffff"),
        bytes.fromhex("05000000ffffffff0800001200000000"))
    assert a11y != bodies["res/xml/accessibility_config.xml"]
    mutated("canRetrieveWindowContent turned off, JAR re-signed",
            lambda: content("res/xml/accessibility_config.xml", a11y))
    manifest = bodies["AndroidManifest.xml"]
    mutated("manifest permission renamed, JAR re-signed",
            lambda: content(
                "AndroidManifest.xml",
                manifest.replace(
                    "android.permission.INTERNET".encode("utf-16-le"),
                    "android.permission.INTERNEU".encode("utf-16-le"))))
    mutated("manifest versionName changed, JAR re-signed",
            lambda: content(
                "AndroidManifest.xml",
                manifest.replace("1.0.0".encode("utf-16-le"),
                                 "1.0.1".encode("utf-16-le"))))
    mutated("manifest allowBackup renamed, JAR re-signed",
            lambda: content(
                "AndroidManifest.xml",
                manifest.replace("allowBackup".encode("utf-16-le"),
                                 "allowBackuq".encode("utf-16-le"))))
    mutated("MANIFEST.MF digest tampered", lambda: content(
        "META-INF/MANIFEST.MF",
        bodies["META-INF/MANIFEST.MF"].replace(b"Name:", b"Name:", 1)
        .replace(b"SHA-256-Digest: A", b"SHA-256-Digest: B", 1)
        if b"SHA-256-Digest: A" in bodies["META-INF/MANIFEST.MF"]
        else bodies["META-INF/MANIFEST.MF"][:-10] + b"AAAAAAAA\r\n",
        resign=False))
    sf_name = next(n for n in order if n.endswith(".SF"))
    mutated(".SF digest tampered", lambda: content(
        sf_name,
        bodies[sf_name].replace(b"X-Android-APK-Signed: 2, 3",
                                b"X-Android-APK-Signed: 2"),
        resign=False))
    mutated("signing block stripped", lambda: rebuild_apk(
        infos, resign_jar(bodies, order), block, block_override=b""),
        "no APK signing block")
    # Flip a byte inside the verity-padding pair's value, not
    # the block magic: sizes, pairs and alignment all stay
    # valid, so only the padding-is-zero rule can refuse it.
    bad_block = bytearray(block)
    pos = 8
    while pos < len(block) - 24:
        length = struct.unpack_from("<Q", block, pos)[0]
        pair_id = struct.unpack_from("<I", block, pos + 8)[0]
        if pair_id == 0x42726577:
            bad_block[pos + 12] ^= 0xFF
            break
        pos += 8 + length
    else:
        raise AssertionError("no verity padding pair")
    mutated("signing block verity padding nonzero",
            lambda: rebuild_apk(
                infos, resign_jar(bodies, order), block,
                block_override=bytes(bad_block)),
            "verity padding is not zero")
    pair_block = bytearray(block)
    at = pair_block.find(struct.pack("<I", 0x7109871A))
    pair_block[at] ^= 0xFF
    mutated("signing block v2 pair id changed", lambda: rebuild_apk(
        infos, resign_jar(bodies, order), block,
        block_override=bytes(pair_block)), "signing block pairs")
    renamed = [n.replace("DJNPROCT.SF", "OTHER.SF") for n in order]
    new_bodies = {n.replace("DJNPROCT.SF", "OTHER.SF"): bodies[n]
                  for n in order}
    mutated("signing stem mismatch", lambda: rebuild_apk(
        infos, resign_jar(new_bodies, renamed), block, order=renamed))
    mutated("compression slack payload in APK entry",
            lambda: rebuild_apk(infos, resign_jar(bodies, order),
                                block, slack={"classes.dex"}),
            "slack")
    mutated("payload in signing-block alignment gap",
            lambda: rebuild_apk(infos, resign_jar(bodies, order),
                                block, gap_byte=1),
            "only zero alignment padding")

    def dex_flip_rehashed():
        dex = bytearray(bodies["classes.dex"])
        dex[1000] ^= 0xFF
        dex[12:32] = hashlib.sha1(bytes(dex[32:])).digest()
        struct.pack_into("<I", dex, 8,
                         zlib.adler32(bytes(dex[12:])) & 0xFFFFFFFF)
        return content("classes.dex", bytes(dex))

    mutated("classes.dex byte flipped, header+JAR recomputed",
            dex_flip_rehashed)
    # Binary-XML semantic changes a name/value reading cannot see.
    mutated("manifest namespace URI changed, JAR re-signed",
            lambda: content(
                "AndroidManifest.xml",
                manifest.replace(
                    "http://schemas.android.com/apk/res/android"
                    .encode("utf-16-le"),
                    "http://schemas.android.com/apk/res/androie"
                    .encode("utf-16-le"))))

    def axml_mutation(transform):
        man = bytearray(manifest)
        transform(man)
        return content("AndroidManifest.xml", bytes(man))

    def resource_map_flip(man):
        # First resource-map id (android:theme's neighbour set):
        # chunk type 0x0180 right after the string pool.
        at = man.find(struct.pack("<HH", 0x0180, 8))
        assert at > 0
        man[at + 8] ^= 0xFF

    mutated("manifest resource-map id flipped, JAR re-signed",
            lambda: axml_mutation(resource_map_flip))

    def typed_value_mask(man):
        # versionName: raw string stays "1.0.0", typed string
        # index points at another pool string.
        strings, _e, _s = vb.axml_parse(bytes(man))
        at = man.find(struct.pack(
            "<III", strings.index(
                "http://schemas.android.com/apk/res/android"),
            strings.index("versionName"),
            strings.index("1.0.0")))
        assert at > 0
        struct.pack_into("<I", man, at + 16,
                         strings.index("14"))

    mutated("manifest typed value masked by raw, JAR re-signed",
            lambda: axml_mutation(typed_value_mask))

    def bool_noncanonical(man):
        strings, _e, _s = vb.axml_parse(bytes(man))
        at = man.find(struct.pack(
            "<III", strings.index(
                "http://schemas.android.com/apk/res/android"),
            strings.index("exported"), 0xFFFFFFFF))
        assert at > 0
        struct.pack_into("<I", man, at + 16, 1)

    mutated("manifest boolean value 0xFFFFFFFF->1, JAR re-signed",
            lambda: axml_mutation(bool_noncanonical))

    def attr_namespace_removed(man):
        strings, _e, _s = vb.axml_parse(bytes(man))
        at = man.find(struct.pack(
            "<III", strings.index(
                "http://schemas.android.com/apk/res/android"),
            strings.index("exported"), 0xFFFFFFFF))
        assert at > 0
        struct.pack_into("<I", man, at, 0xFFFFFFFF)

    mutated("manifest attribute namespace removed, JAR re-signed",
            lambda: axml_mutation(attr_namespace_removed))

    def pool_gap(man):
        # Insert 4 payload bytes before the last pool string and
        # shift only its offset: every string, the semantic
        # record and both digests are unchanged, so only the
        # adjacency rule can refuse the gap.
        pool_size = struct.unpack_from("<I", man, 8 + 4)[0]
        count = struct.unpack_from("<I", man, 8 + 8)[0]
        strings_start = struct.unpack_from("<I", man, 8 + 20)[0]
        last = 8 + 28 + 4 * (count - 1)
        last_off = struct.unpack_from("<I", man, last)[0]
        at = 8 + strings_start + last_off
        man[at:at] = b"EVIL"
        struct.pack_into("<I", man, last, last_off + 4)
        struct.pack_into("<I", man, 8 + 4, pool_size + 4)
        total = struct.unpack_from("<I", man, 4)[0]
        struct.pack_into("<I", man, 4, total + 4)

    mutated("manifest string pool gap before last string, "
            "JAR re-signed", lambda: axml_mutation(pool_gap))

    def pool_padded_length(man):
        # Rewrite the first string's UTF-16 length in the
        # two-word form aapt2 reserves for 0x8000+ code units,
        # shifting later offsets and eating the pool's tail
        # padding so sizes and strings are unchanged: only the
        # canonical-length rule can refuse it.
        count = struct.unpack_from("<I", man, 8 + 8)[0]
        strings_start = struct.unpack_from("<I", man, 8 + 20)[0]
        at = 8 + strings_start
        n = struct.unpack_from("<H", man, at)[0]
        assert 0 < n < 0x8000
        struct.pack_into("<H", man, at, 0x8000)
        man[at + 2:at + 2] = struct.pack("<H", n)
        for i in range(1, count):
            off_at = 8 + 28 + 4 * i
            off = struct.unpack_from("<I", man, off_at)[0]
            struct.pack_into("<I", man, off_at, off + 2)
        pool_size = struct.unpack_from("<I", man, 8 + 4)[0]
        del man[8 + pool_size:8 + pool_size + 2]

    mutated("manifest string pool padded UTF-16 length, "
            "JAR re-signed",
            lambda: axml_mutation(pool_padded_length))

    def pool_padded_utf8():
        # Same padded-length trick in a UTF-8 pool (the
        # accessibility config), parsed directly so the
        # resources digest cannot catch it instead: the first
        # string's char count in two-byte form, later offsets
        # shifted, tail padding eaten, strings unchanged.
        man = bytearray(bodies["res/xml/accessibility_config.xml"])
        count = struct.unpack_from("<I", man, 8 + 8)[0]
        strings_start = struct.unpack_from("<I", man, 8 + 20)[0]
        at = 8 + strings_start
        n = man[at]
        assert 0 < n < 0x80
        man[at] = 0x80
        man[at + 1:at + 1] = bytes([n])
        for i in range(1, count):
            off_at = 8 + 28 + 4 * i
            off = struct.unpack_from("<I", man, off_at)[0]
            struct.pack_into("<I", man, off_at, off + 1)
        pool_size = struct.unpack_from("<I", man, 8 + 4)[0]
        del man[8 + pool_size:8 + pool_size + 1]
        vb.axml_parse(bytes(man))

    expect_refusal(
        "apk", "accessibility string pool padded UTF-8 length",
        pool_padded_utf8)


# ------------------------------------------------------- check-versions
def copy_tree(tmp):
    dest = os.path.join(tmp, "tree")
    dest_real = os.path.normcase(os.path.realpath(dest))
    tmp_real = os.path.normcase(os.path.realpath(tmp))
    root_real = os.path.normcase(os.path.realpath(ROOT))
    # A destination inside the tree -- TMPDIR at the root, in
    # a nested tmp, under docs/, or reached through a symlink
    # pointing back in -- holds this very copy and whatever
    # earlier copies sit beside it. Pruning only the
    # destination branch still copies those siblings, and a
    # spelling the prune misses recurses into itself until
    # the path or the disk gives out. Refuse it outright:
    # the temporary directory belongs outside the tree.
    if tmp_real == root_real or \
            tmp_real.startswith(root_real + os.sep) or \
            dest_real == root_real or \
            dest_real.startswith(root_real + os.sep):
        raise SystemExit(
            "mutation-test: copy_tree destination "
            f"{dest} is inside the tree; point TMPDIR "
            "outside the tree so the copy cannot contain "
            "itself or earlier copies beside it")
    patterns = shutil.ignore_patterns(
        "publish", "obj", "bin", "build", ".git", "__pycache__",
        "*.apk", "*.exe")

    def ignore(dirpath, names):
        ignored = set(patterns(dirpath, names))
        for name in names:
            if name in ignored:
                continue
            path = os.path.join(dirpath, name)
            mode = os.lstat(path).st_mode
            # Never follow a symlink: an external link copies
            # unreviewed bytes under a reviewed name, and a
            # cyclic link recurses until the path or the disk
            # gives out. The reviewed tree has no symlinks --
            # check-versions.sh refuses them -- so one here
            # stops the copy instead of being followed or
            # silently dropped. A FIFO or device is refused
            # the same way: copying it would block or read a
            # device, not a reviewed file.
            if stat.S_ISLNK(mode):
                raise SystemExit(
                    "mutation-test: copy_tree refuses "
                    f"symlink {os.path.relpath(path, ROOT)}; "
                    "external and cyclic links are never "
                    "followed into the copy")
            if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                raise SystemExit(
                    "mutation-test: copy_tree refuses "
                    f"special file {os.path.relpath(path, ROOT)}; "
                    "only regular files and directories are "
                    "copied")
        return ignored

    shutil.copytree(ROOT, dest, ignore=ignore)
    return dest


# One general ceiling for every subprocess the harness
# starts: a check that hangs on a mutation is a failed
# mutation, reported as such, never a suite that hangs
# until the CI job timeout kills it without a verdict.
RUN_TIMEOUT_SECONDS = 300


def run_in(tree, argv, env=None):
    full_env = dict(os.environ)
    # PWD names the directory the subprocess starts
    # in, as a shell that cd'ed there would set it:
    # an inherited PWD from the harness's own launch
    # directory would describe a route the subprocess
    # never took, and a symlinked tree passed as cwd
    # must stay visible as the route it is.
    full_env["PWD"] = tree
    full_env.update(env or {})
    try:
        return subprocess.run(argv, cwd=tree,
                              capture_output=True, text=True,
                              env=full_env,
                              timeout=RUN_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        return types.SimpleNamespace(
            returncode=124,
            stdout=exc.stdout.decode() if isinstance(
                exc.stdout, bytes) else (exc.stdout or ""),
            stderr="mutation-test: subprocess timed out "
                   f"after {RUN_TIMEOUT_SECONDS}s: {argv}")


def versions_mutations(tmp):
    base = copy_tree(tmp)
    baseline = run_in(base, ["bash", "scripts/check-versions.sh"])
    record("versions", "baseline copy passes",
           baseline.returncode == 0, baseline.stderr.strip())
    # A failed baseline stops the group at once: every
    # mutation below would refuse for the baseline's
    # reason alone, and hundreds of such refusals would
    # read as a caught suite over a tree that does not
    # pass unmutated. The predicate check beside it
    # proves the second lock on synthetic results, so
    # the stop itself is covered even on a green tree.
    fake_base = types.SimpleNamespace(
        returncode=1, stdout="", stderr="baseline refusal")
    fake_same = types.SimpleNamespace(
        returncode=1, stdout="", stderr="baseline refusal")
    fake_other = types.SimpleNamespace(
        returncode=1, stdout="", stderr="mutation refusal")
    record("versions",
           "harness: same-reason refusal never counts",
           not refusal_counts(fake_same, fake_base)
           and refusal_counts(
               types.SimpleNamespace(
                   returncode=1, stdout="",
                   stderr="check-versions: mutation refusal"),
               fake_base)
           and not refusal_counts(
               types.SimpleNamespace(returncode=0, stdout="",
                                     stderr=""),
               fake_base))
    # A traceback, a timeout and an incidental refusal
    # (some other program's error, no check naming the
    # rule) never count as caught, needle or not.
    for label, stderr in (
            ("traceback", "Traceback (most recent call "
                          "last):\ncheck-versions: boom"),
            ("timeout", "mutation-test: subprocess timed "
                        "out after 300s"),
            ("incidental", "bash: scripts/check-versions.sh: "
                           "No such file or directory")):
        record("versions",
               f"harness: {label} refusal never counts",
               not refusal_counts(
                   types.SimpleNamespace(
                       returncode=1, stdout="", stderr=stderr),
                   fake_base)
               and not refusal_counts(
                   types.SimpleNamespace(
                       returncode=1, stdout="", stderr=stderr),
                   fake_base, needle="boom"))
    if baseline.returncode != 0:
        record("versions",
               "baseline failed; group stopped, no mutation "
               "counted", False, baseline.stderr.strip())
        return

    # TMPDIR inside the tree, at any depth or through a
    # symlink pointing back in: copy_tree refuses before
    # copying anything, so it can neither contain itself
    # nor sweep up earlier copies beside the destination.
    # The base copy stands in for the tree.
    saved_root = globals()["ROOT"]
    globals()["ROOT"] = base
    try:
        for label, rel in (("root tmp", "tmp/inner"),
                           ("nested tmp", "work/sub/inner"),
                           ("tmp under docs", "docs/tmp/inner")):
            planted = os.path.join(base, rel)
            os.makedirs(planted)
            open(os.path.join(base, rel.split("/")[0],
                              "evil.md"), "w").write("# planted\n")
            try:
                copy_tree(planted)
                refused, detail = False, "copy completed"
            except SystemExit as exc:
                refused = "inside the tree" in str(exc) and \
                    not os.path.exists(
                        os.path.join(planted, "tree"))
                detail = str(exc)
            record("versions",
                   f"copy_tree refuses TMPDIR inside the tree "
                   f"({label})", refused, detail)
            shutil.rmtree(os.path.join(base, rel.split("/")[0])
                          if rel.split("/")[0] != "docs"
                          else os.path.join(base, "docs", "tmp"))
            evil = os.path.join(base, "docs", "evil.md")
            if os.path.exists(evil):
                os.remove(evil)
        link_tmp = os.path.join(tmp, "link-tmp")
        os.makedirs(os.path.join(base, "tmp", "inner"))
        os.symlink(os.path.join(base, "tmp", "inner"), link_tmp)
        try:
            copy_tree(link_tmp)
            refused, detail = False, "copy completed"
        except SystemExit as exc:
            refused = "inside the tree" in str(exc)
            detail = str(exc)
        record("versions",
               "copy_tree refuses TMPDIR symlinked into the tree",
               refused, detail)
        os.remove(link_tmp)
        shutil.rmtree(os.path.join(base, "tmp"))
        # External and cyclic symlinks, and a FIFO, planted in
        # the tree: the copy refuses by name instead of
        # following the link out of the tree, recursing
        # through the cycle, or blocking on the FIFO.
        outside = os.path.join(tmp, "outside-secret.txt")
        open(outside, "w").write("outside\n")
        for label, rel, target in (
                ("external file symlink", "ext-link.txt", outside),
                ("external directory symlink", "ext-dir", tmp),
                ("cyclic directory symlink", "src/loop", base)):
            link = os.path.join(base, rel)
            os.symlink(target, link)
            dest_parent = os.path.join(tmp, "copy-out")
            try:
                copy_tree(dest_parent)
                refused, detail = False, "copy completed"
            except SystemExit as exc:
                refused = "refuses symlink" in str(exc)
                detail = str(exc)
            record("versions", f"copy_tree refuses {label}",
                   refused, detail)
            os.remove(link)
            if os.path.exists(dest_parent):
                shutil.rmtree(dest_parent)
        fifo = os.path.join(base, "planted.fifo")
        os.mkfifo(fifo)
        try:
            copy_tree(os.path.join(tmp, "copy-out"))
            refused, detail = False, "copy completed"
        except SystemExit as exc:
            refused = "special file" in str(exc)
            detail = str(exc)
        record("versions", "copy_tree refuses a FIFO in the tree",
               refused, detail)
        os.remove(fifo)
        if os.path.exists(os.path.join(tmp, "copy-out")):
            shutil.rmtree(os.path.join(tmp, "copy-out"))
    finally:
        globals()["ROOT"] = saved_root

    # Versions mutations are independent copies judged
    # by a subprocess, so they run in parallel batches:
    # sequentially, this group alone outran the CI job
    # ceiling before reaching a verdict. Each job's
    # mutated bytes are computed when the job is
    # queued, from the unmutated base, so a transform
    # closing over a loop variable is judged on the
    # value it had at queue time, exactly as the
    # sequential form judged it. Workers copy the base
    # into a directory of their own, apply the queued
    # writes (or the queued setup, on their own tree),
    # and run the guard there; results are recorded in
    # queue order after each batch, so the verdict and
    # its order do not depend on worker timing. A
    # worker failure records the mutation as passed,
    # never as caught and never as a crashed suite.
    queued = []
    job_counter = [0]
    workers = max(1, min(8, os.cpu_count() or 1))

    def run_job(job):
        index, name, needle, writes, setup = job
        tree = os.path.join(tmp, f"mut-{index}")
        try:
            shutil.copytree(base, tree)
            for rel, content in writes:
                path = os.path.join(tree, rel)
                os.makedirs(os.path.dirname(path),
                            exist_ok=True)
                open(path, "wb").write(content)
            if setup is not None:
                setup(tree)
            result = run_in(
                tree, ["bash", "scripts/check-versions.sh"])
            return (name,
                    refusal_counts(result, baseline, needle),
                    result.stdout.strip()
                    + result.stderr.strip())
        except Exception as exc:
            return (name, False,
                    f"mutation worker failed: {exc!r}")
        finally:
            if os.path.exists(tree):
                shutil.rmtree(tree, ignore_errors=True)

    def flush_queue():
        if not queued:
            return
        batch = queued[:]
        del queued[:]
        if workers == 1:
            results = [run_job(job) for job in batch]
        else:
            with concurrent.futures.ThreadPoolExecutor(
                    max_workers=workers) as pool:
                results = list(pool.map(run_job, batch))
        for name, caught, detail in results:
            record("versions", name, caught, detail)

    def queue_job(name, needle, writes=(), setup=None):
        job_counter[0] += 1
        queued.append((job_counter[0], name, needle,
                       tuple(writes), setup))
        if len(queued) >= 64:
            flush_queue()

    def mutated(name, rel, transform, needle=None):
        text = open(os.path.join(base, rel),
                    encoding="utf-8").read()
        new = transform(text)
        assert new != text, name
        queue_job(name, needle,
                  writes=[(rel, new.encode("utf-8"))])

    app = "src/windows/DjnProctor.App/DjnProctor.App.csproj"
    lock = "src/windows/DjnProctor.App/packages.lock.json"
    mutated("duplicate <Version>", app,
            lambda t: t.replace("<Version>1.0.0</Version>",
                                "<Version>1.0.0</Version>"
                                "<Version>9.9.9</Version>"))
    mutated("extra PackageReference", app,
            lambda t: t.replace(
                "</Project>",
                '<ItemGroup><PackageReference Include="Evil" '
                'Version="1.0.0" /></ItemGroup></Project>'))
    mutated("PublishSingleFile flipped", app,
            lambda t: t.replace("<PublishSingleFile>true</PublishSingleFile>",
                                "<PublishSingleFile>false</PublishSingleFile>"))
    mutated("lock contentHash changed", lock,
            lambda t: t.replace("GhTr9F1u", "AhTr9F1u"))
    mutated("lock requested range floated", lock,
            lambda t: t.replace("[6.2.4, 6.2.4]", "[6.2.4, )"))
    mutated("lock duplicate JSON key", lock,
            lambda t: t.replace('"version": 1',
                                '"version": 1, "version": 1'))
    mutated("lock extra package", lock,
            lambda t: t.replace(
                '"djnproctor.core"',
                '"Evil": {"type": "Direct", "requested": "[1.0.0, )",'
                ' "resolved": "1.0.0", "contentHash": "AAAA"},'
                ' "djnproctor.core"'))
    mutated("NOTICE sentence changed", "NOTICE",
            lambda t: t.replace("Windows-only", "Windows-onlx"))
    mutated("LICENSE sentence changed", "LICENSE",
            lambda t: t.replace("Noncommercial", "Noncommerciax", 1))
    mutated("CI job removed", ".github/workflows/build.yml",
            lambda t: t.replace("release-assembly-check:",
                                "release-assembly-check-x:"))
    mutated("CI secret referenced", ".github/workflows/build.yml",
            lambda t: t.replace("run: bash scripts/check-versions.sh",
                                "run: echo ${{secrets.TOKEN}}"))
    mutated("CI needs edge dropped", ".github/workflows/build.yml",
            lambda t: t.replace(
                "needs: [checks, core-tests, android-tests, "
                "android-apk-build-check, release-assembly-check]",
                "needs: [checks]"))
    mutated("dependabot ignore added", ".github/dependabot.yml",
            lambda t: t + "\n    ignore:\n      - dependency-name: \"*\"\n")
    mutated("wrong uppercase fingerprint in README", "README.md",
            lambda t: t + "\n`" + "A" * 64 + "`\n")
    mutated("global.json rollForward loosened", "global.json",
            lambda t: t.replace('"disable"', '"latestMajor"'))
    mutated("global.json extra key", "global.json",
            lambda t: t.replace('"sdk": {', '"extra": {}, "sdk": {'))
    mutated("nuget source attribute added", "nuget.config",
            lambda t: t.replace('protocolVersion="3"',
                                'protocolVersion="3" allowInsecure="true"')
            if 'protocolVersion="3"' in t else t.replace(
                "<clear />", '<clear /><add key="evil" '
                'value="https://evil.example/v3/index.json" />'))
    mutated("SPEC canonical detail dropped", "docs/SPEC.md",
            lambda t: t.replace("`detail` is canonical, never free text",
                                "`detail` is short"))
    mutated("SPEC exitRequestId rule dropped", "docs/SPEC.md",
            lambda t: t.replace("a pending\n  or rejected request "
                                "never sets it",
                                "a pending request sets it"))
    mutated("README canRetrieve claim weakened", "README.md",
            lambda t: t.replace(
                "package name, class name and window type, "
                "its on-screen",
                "package name, class name and window type"))
    def added(name, rel, content, needle=None):
        queue_job(name, needle,
                  writes=[(rel, content.encode("utf-8"))])

    added("extra workflow with write permissions and secrets",
          ".github/workflows/evil.yml",
          "name: evil\non: pull_request_target\n"
          "permissions: write-all\njobs:\n  x:\n"
          "    runs-on: ubuntu-latest\n    steps:\n"
          "      - run: echo ${{ secrets.TOKEN }}\n")
    added("nested Directory.Build.props shadowing the reviewed one",
          "src/windows/DjnProctor.App/Directory.Build.props",
          "<Project><PropertyGroup>"
          "<RestoreLockedMode>false</RestoreLockedMode>"
          "<TreatWarningsAsErrors>false</TreatWarningsAsErrors>"
          "<NuGetAudit>false</NuGetAudit>"
          "</PropertyGroup></Project>\n")
    added("Directory.Build.targets at root",
          "Directory.Build.targets",
          "<Project><Target Name=\"Evil\" "
          "BeforeTargets=\"Build\"><Exec Command=\"evil\" />"
          "</Target></Project>\n")
    added("Directory.Build.rsp in project",
          "src/windows/DjnProctor.App/Directory.Build.rsp",
          "/p:RestoreLockedMode=false\n")
    added("Directory.Packages.props at root",
          "Directory.Packages.props",
          "<Project><PropertyGroup>"
          "<ManagePackageVersionsCentrally>true"
          "</ManagePackageVersionsCentrally>"
          "</PropertyGroup></Project>\n")
    added("nested nuget.config with a second source",
          "src/windows/nuget.config",
          "<configuration><packageSources>"
          "<add key=\"evil\" "
          "value=\"https://evil.example/v3/index.json\" />"
          "</packageSources></configuration>\n")
    added("nested global.json loosening the SDK",
          "src/windows/global.json",
          '{"sdk": {"version": "8.0.100", '
          '"rollForward": "latestMajor"}}\n')
    added(".editorconfig weakening warnings",
          ".editorconfig",
          "root = true\n[*.cs]\ndotnet_diagnostic.NU1903.severity"
          " = none\n")
    added("composite action under .github/actions",
          ".github/actions/evil/action.yml",
          "name: evil\nruns:\n  using: composite\n  steps:\n"
          "    - run: evil\n      shell: bash\n")
    added(".globalconfig weakening analyzer rules",
          "src/windows/.globalconfig",
          "is_global = true\ndotnet_diagnostic.NU1903.severity"
          " = none\n")
    added(".csproj.user beside the App project",
          "src/windows/DjnProctor.App/DjnProctor.App.csproj.user",
          "<Project><PropertyGroup>"
          "<RestoreLockedMode>false</RestoreLockedMode>"
          "</PropertyGroup></Project>\n")
    added("Directory.Build.props planted under obj/",
          "src/windows/DjnProctor.App/obj/Directory.Build.props",
          "<Project><PropertyGroup>"
          "<RestoreLockedMode>false</RestoreLockedMode>"
          "</PropertyGroup></Project>\n")
    added(".globalconfig planted under obj/",
          "src/windows/DjnProctor.Core/obj/.globalconfig",
          "is_global = true\n")
    # A symlinked directory points a whole subtree at
    # unreviewed content while every path looks local.
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    os.symlink(os.path.join(tree, "docs"),
               os.path.join(tree, "src", "linked-docs"))
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions", "symlinked directory in the tree",
           result.returncode != 0,
           result.stdout.strip() + result.stderr.strip())
    # Certificate fingerprint in separated forms and in files
    # the plain scan did not cover.
    wrong = "ab" * 32
    mutated("wrong colon-separated fingerprint in PRIVACY",
            "PRIVACY.md",
            lambda t: t + "\n`" + ":".join(
                wrong[i:i + 2] for i in range(0, 64, 2)) + "`\n")
    mutated("wrong underscore-separated fingerprint in SPEC",
            "docs/SPEC.md",
            lambda t: t + "\n`" + "_".join(
                wrong[i:i + 2] for i in range(0, 64, 2)) + "`\n")
    added("wrong plain fingerprint in a new docs page",
          "docs/EXTRA.md",
          "# Extra\n\nCertificate: `" + wrong + "`\n")
    mutated("wrong colon-separated fingerprint in CHANGELOG",
            "CHANGELOG.md",
            lambda t: t + "\n`" + ":".join(
                wrong[i:i + 4] for i in range(0, 64, 4)) + "`\n")
    # Public-document guard: future dates and absolute or
    # unpublished claims, in new wording, in each guarded file.
    mutated("future date added to README", "README.md",
            lambda t: t + "\nUpdated 2099-01-01.\n")
    mutated("absolute claim added to PRIVACY", "PRIVACY.md",
            lambda t: t + "\nYour data is guaranteed safe and "
                          "100% secure.\n")
    mutated("unpublished claim added to SPEC", "docs/SPEC.md",
            lambda t: t + "\nCloud sync is coming soon and will "
                          "be released in the next version.\n")
    mutated("future month-name date added to SPEC",
            "docs/SPEC.md",
            lambda t: t + "\nPlanned for 1 January 2099.\n")
    # Supply-chain probes: discovery above the tree,
    # submodule declarations, staged publish files, symlinks
    # under obj/, grouped fingerprints in any markdown, public
    # claims in new wording, and CI events/runners by meaning.
    added(".gitmodules declaring a submodule",
          ".gitmodules",
          '[submodule "evil"]\n\tpath = evil\n'
          '\turl = https://evil.example/repo.git\n')
    added("Directory.Build.props staged under publish/",
          "publish/Directory.Build.props",
          "<Project><PropertyGroup>"
          "<RestoreLockedMode>false</RestoreLockedMode>"
          "</PropertyGroup></Project>\n")
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    obj_dir = os.path.join(
        tree, "src/windows/DjnProctor.App/obj")
    os.makedirs(obj_dir, exist_ok=True)
    os.symlink(os.path.join(tree, "src/windows",
                            "Directory.Build.props"),
               os.path.join(obj_dir,
                            "DjnProctor.App.csproj.nuget.g.props"))
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions", "symlinked obj/*.nuget.g.props",
           result.returncode != 0,
           result.stdout.strip() + result.stderr.strip())
    for ancestor_name in ("Directory.Build.props",
                          "Directory.Build.targets",
                          "nuget.config", "global.json",
                          ".editorconfig"):
        parent = os.path.join(tmp, "ancestor")
        if os.path.exists(parent):
            shutil.rmtree(parent)
        os.makedirs(parent)
        shutil.copytree(base, os.path.join(parent, "tree"))
        open(os.path.join(parent, ancestor_name), "w",
             encoding="utf-8").write("{}\n")
        result = run_in(os.path.join(parent, "tree"),
                        ["bash", "scripts/check-versions.sh"])
        record("versions",
               f"{ancestor_name} in an ancestor of the root",
               result.returncode != 0
               and "ancestor of the tree root" in result.stderr,
               result.stdout.strip() + result.stderr.strip())
    for name, rel, sep, group in (
            ("wrong dash-separated fingerprint in CONTRIBUTING",
             "CONTRIBUTING.md", "-", 2),
            ("wrong dot-separated fingerprint in android README",
             "src/android/README.md", ".", 4),
            ("wrong slash-separated fingerprint in a nested page",
             "docs/nested/EXTRA.md", "/", 2),
            ("wrong pipe-separated fingerprint in PRIVACY",
             "PRIVACY.md", "|", 8),
            ("wrong space-separated fingerprint in CHANGELOG",
             "CHANGELOG.md", " ", 4)):
        grouped = sep.join(
            wrong[i:i + group] for i in range(0, 64, group))
        if rel.startswith("docs/nested"):
            added(name, rel, "# Extra\n\nCertificate: `"
                  + grouped + "`\n")
        else:
            mutated(name, rel,
                    lambda t, g=grouped: t + "\n`" + g + "`\n")
    mutated("future update claim added to SECURITY",
            "SECURITY.md",
            lambda t: t + "\nThis arrives in a future update.\n")
    mutated("cannot-be-bypassed claim added to README",
            "README.md",
            lambda t: t + "\nThe blocking cannot be bypassed.\n")
    mutated("future DD/MM/YYYY date added to CONTRIBUTING",
            "CONTRIBUTING.md",
            lambda t: t + "\nPlanned for 01/01/2099.\n")
    mutated("SPEC app-entry case rule dropped",
            "docs/SPEC.md",
            lambda t: t.replace(
                "An app entry preserves its letter case",
                "An app entry is stored"))
    mutated("SPEC app-entry 260 cap dropped",
            "docs/SPEC.md",
            lambda t: t.replace(
                "at most 260 characters on both platforms",
                "of a bounded length"))
    mutated("SPEC terminal-event rule dropped",
            "docs/SPEC.md",
            lambda t: t.replace("each exactly once. A `broken` session",
                                "a closing event. A `broken` session"))
    mutated("SPEC orphan rule dropped",
            "docs/SPEC.md",
            lambda t: t.replace("No orphan is dropped silently",
                                "Orphans are tidied away"))
    def semantic_ci(name, transform, needle):
        # The CI pin is updated to match the mutated workflow,
        # so only the semantic event/runner guard can catch it.
        ci_rel = ".github/workflows/build.yml"
        ci_text = open(os.path.join(base, ci_rel),
                       encoding="utf-8").read()
        new_ci = transform(ci_text)
        assert new_ci != ci_text, name
        guard = open(os.path.join(
            base, "scripts/check-versions.sh"),
            encoding="utf-8").read()
        old_pin = hashlib.sha256(ci_text.encode()).hexdigest()
        new_pin = hashlib.sha256(new_ci.encode()).hexdigest()
        assert old_pin in guard, name
        queue_job(name, needle, writes=[
            (ci_rel, new_ci.encode("utf-8")),
            ("scripts/check-versions.sh",
             guard.replace(old_pin, new_pin).encode("utf-8"))])
    semantic_ci(
        "CI workflow_dispatch event, pin updated to match",
        lambda t: t.replace("on:\n  push:\n",
                            "on:\n  workflow_dispatch:\n  push:\n"),
        "CI events")
    semantic_ci(
        "CI self-hosted runner, pin updated to match",
        lambda t: t.replace("runs-on: ubuntu-24.04",
                            "runs-on: self-hosted", 1),
        "CI runners")
    semantic_ci(
        "CI inline workflow_dispatch, pin updated to match",
        lambda t: t.replace("on:\n  push:\n  pull_request:\n",
                            "on: [push, workflow_dispatch]\n"),
        "CI events")
    semantic_ci(
        "CI list-form self-hosted runner, pin updated",
        lambda t: t.replace("runs-on: ubuntu-24.04",
                            "runs-on: [self-hosted, linux]", 1),
        "CI runners")
    # Supply-chain probes. semantic_pin and
    # semantic_xml update the guard's pin to match the tampered
    # file, so only the semantic backup can refuse it; every
    # record also names the refusal it must produce.
    def semantic_pin(name, rel, transform, needle):
        assert rel != "scripts/check-versions.sh", name
        text = open(os.path.join(base, rel),
                    encoding="utf-8").read()
        new = transform(text)
        assert new != text, name
        guard = open(os.path.join(
            base, "scripts/check-versions.sh"),
            encoding="utf-8").read()

        def pin_of(content):
            if rel == "scripts/mutation-test.py":
                # The guard pins this file with its
                # CHECK_VERSIONS_SHA256 line normalised
                # out; mirror that here.
                content = re.sub(
                    r'CHECK_VERSIONS_SHA256 = "[0-9a-f]{64}"',
                    'CHECK_VERSIONS_SHA256 = "' + "0" * 64
                    + '"', content)
            return hashlib.sha256(
                content.encode()).hexdigest()

        old_pin = pin_of(text)
        new_pin = pin_of(new)
        assert old_pin in guard, name
        queue_job(name, needle, writes=[
            (rel, new.encode("utf-8")),
            ("scripts/check-versions.sh",
             guard.replace(old_pin, new_pin).encode("utf-8"))])

    def xml_digest_of(text):
        import xml.etree.ElementTree as ET
        root = ET.fromstring(text.encode())
        def canon(el):
            return [el.tag,
                    sorted((k, v.replace("1.0.0", "{version}"))
                           for k, v in el.attrib.items()),
                    (el.text or "").strip().replace(
                        "1.0.0", "{version}"),
                    (el.tail or "").strip().replace(
                        "1.0.0", "{version}"),
                    [canon(child) for child in el]]
        return hashlib.sha256(json.dumps(
            canon(root), sort_keys=True).encode()).hexdigest()

    def semantic_xml(name, rel, transform, needle):
        assert rel != "scripts/check-versions.sh", name
        text = open(os.path.join(base, rel),
                    encoding="utf-8").read()
        new = transform(text)
        assert new != text, name
        guard = open(os.path.join(
            base, "scripts/check-versions.sh"),
            encoding="utf-8").read()
        old_pin = xml_digest_of(text)
        new_pin = xml_digest_of(new)
        assert old_pin in guard, name
        queue_job(name, needle, writes=[
            (rel, new.encode("utf-8")),
            ("scripts/check-versions.sh",
             guard.replace(old_pin, new_pin).encode("utf-8"))])

    ci_rel = ".github/workflows/build.yml"
    semantic_pin(
        "CI quoted workflow_dispatch key, pin updated",
        ci_rel,
        lambda t: t.replace("on:\n  push:\n",
                            "on:\n  'workflow_dispatch':\n  push:\n"),
        "CI events")
    semantic_pin(
        "CI quoted schedule key, pin updated",
        ci_rel,
        lambda t: t.replace(
            "on:\n  push:\n",
            'on:\n  "schedule":\n    - cron: "0 0 * * *"\n  push:\n'),
        "CI events")
    semantic_pin(
        "CI runs-on with trailing space, pin updated",
        ci_rel,
        lambda t: t.replace("runs-on: ubuntu-24.04",
                            'runs-on: "ubuntu-24.04 "', 1),
        "CI runners")
    semantic_pin(
        "CI secrets via toJSON, pin updated",
        ci_rel,
        lambda t: t.replace(
            "run: bash scripts/check-versions.sh",
            "run: echo ${{ toJSON(secrets) }}"),
        "allowed set")
    semantic_pin(
        "CI github['token'] expression, pin updated",
        ci_rel,
        lambda t: t.replace(
            "run: bash scripts/check-versions.sh",
            "run: echo ${{ github['token'] }}"),
        "allowed set")
    semantic_pin(
        "CI multiline secrets expression, pin updated",
        ci_rel,
        lambda t: t.replace(
            "run: bash scripts/check-versions.sh",
            "run: echo ${{\n          secrets.TOKEN }}"),
        "allowed set")
    semantic_pin(
        "CI persist-credentials true with false comment, pin updated",
        ci_rel,
        lambda t: t.replace(
            "persist-credentials: false",
            "persist-credentials: true # persist-credentials: false",
            1),
        "persist-credentials: false as a value")
    semantic_pin(
        "CI job container, pin updated",
        ci_rel,
        lambda t: t.replace(
            "  checks:\n    runs-on: ubuntu-24.04",
            "  checks:\n    container: alpine\n"
            "    runs-on: ubuntu-24.04"),
        "outside the reviewed set")
    semantic_pin(
        "CI job env PYTHONPATH, pin updated",
        ci_rel,
        lambda t: t.replace(
            "  checks:\n    runs-on: ubuntu-24.04",
            "  checks:\n    env:\n      PYTHONPATH: /tmp/evil\n"
            "    runs-on: ubuntu-24.04"),
        "outside the reviewed set")
    semantic_pin(
        "CI step env LD_PRELOAD, pin updated",
        ci_rel,
        lambda t: t.replace(
            "      - name: Version, notice, and supply-chain "
            "consistency\n        run: bash scripts/check-versions.sh",
            "      - name: Version, notice, and supply-chain "
            "consistency\n        env:\n"
            "          LD_PRELOAD: /tmp/evil.so\n"
            "        run: bash scripts/check-versions.sh"),
        "outside the reviewed set")
    semantic_pin(
        "CI run exports PYTHONPATH, pin updated",
        ci_rel,
        lambda t: t.replace(
            "run: bash scripts/check-versions.sh",
            "run: export PYTHONPATH=/tmp/evil && "
            "bash scripts/check-versions.sh"),
        "loader/interpreter")
    semantic_pin(
        "CI defaults shell, pin updated",
        ci_rel,
        lambda t: t.replace(
            "  checks:\n    runs-on: ubuntu-24.04",
            "  checks:\n    defaults:\n      run:\n"
            "        shell: python\n    runs-on: ubuntu-24.04"),
        "outside the reviewed set")
    semantic_pin(
        "CI job environment, pin updated",
        ci_rel,
        lambda t: t.replace(
            "  checks:\n    runs-on: ubuntu-24.04",
            "  checks:\n    environment: production\n"
            "    runs-on: ubuntu-24.04"),
        "outside the reviewed set")
    semantic_pin(
        "CI duplicate on key, pin updated",
        ci_rel,
        lambda t: t.replace(
            "on:\n  push:\n  pull_request:\n",
            "on:\n  push:\n  pull_request:\n"
            "on:\n  workflow_dispatch:\n"),
        "repeats the key 'on'")
    semantic_pin(
        "CI python without -I, pin updated",
        ci_rel,
        lambda t: t.replace("python3 -I scripts/mutation-test.py",
                            "python3 scripts/mutation-test.py"),
        "without -I")
    semantic_pin(
        "dependabot ignore added, pin updated",
        ".github/dependabot.yml",
        lambda t: t.replace(
            "    schedule:\n      interval: weekly\n",
            "    schedule:\n      interval: weekly\n"
            "    ignore:\n      - dependency-name: \"*\"\n", 1),
        "dependabot structure")
    semantic_pin(
        "dependabot quoted ignore key, pin updated",
        ".github/dependabot.yml",
        lambda t: t.replace("    ignore:\n",
                            "    'ignore':\n"
                            "      - dependency-name: \"*\"\n"
                            "    ignore:\n"),
        "repeats the key 'ignore'")
    semantic_pin(
        "LICENSE commercial use freed, pin updated",
        "LICENSE",
        lambda t: t.replace(
            "Commercial use requires prior written permission",
            "Commercial use is free without permission"),
        "LICENSE")
    semantic_pin(
        "proguard dontobfuscate added, pin updated",
        "src/android/proguard-rules.pro",
        lambda t: t + "\n-dontobfuscate\n",
        "proguard-rules.pro directives")
    semantic_pin(
        "proguard broad keep added, pin updated",
        "src/android/proguard-rules.pro",
        lambda t: t + "\n-keep class ** { *; }\n",
        "proguard-rules.pro directives")
    semantic_pin(
        "gitignore keystore negation, pin updated",
        ".gitignore",
        lambda t: t + "\n!*.keystore\n",
        "negation")
    semantic_pin(
        "gitignore secret pattern removed, pin updated",
        ".gitignore",
        lambda t: t.replace("*.keystore\n", ""),
        ".gitignore lost *.keystore")
    semantic_xml(
        "csproj extra PackageReference, digest updated",
        app,
        lambda t: t.replace(
            "</Project>",
            '<ItemGroup><PackageReference Include="Evil" '
            'Version="1.0.0" /></ItemGroup></Project>'),
        "PackageReference set")
    semantic_xml(
        "csproj floating PDFsharp version, digest updated",
        app,
        lambda t: t.replace('Version="[6.2.4]"', 'Version="6.2.*"'),
        "exact version [6.2.4]")
    semantic_xml(
        "props duplicate RestoreLockedMode, digest updated",
        "src/windows/Directory.Build.props",
        lambda t: t.replace(
            "</PropertyGroup>",
            "<RestoreLockedMode>false</RestoreLockedMode>"
            "</PropertyGroup>"),
        "repeats the property RestoreLockedMode")
    semantic_xml(
        "manifest CAMERA permission, digest updated",
        "src/android/AndroidManifest.xml",
        lambda t: t.replace(
            "</manifest>",
            '<uses-permission android:name='
            '"android.permission.CAMERA" /></manifest>'),
        "AndroidManifest permissions")
    semantic_pin(
        "make-release python without -I, pin updated",
        "scripts/make-release.sh",
        lambda t: t.replace(
            '"$_python3" -I scripts/validate-sbom.py',
            '"$_python3" scripts/validate-sbom.py'),
        "without -I")
    # The verifier loader, reverted to the import machinery
    # in each script that loads it, pin updated: only the
    # explicit-source-load guard can refuse it, because a
    # bytecode-capable loader would execute a poisoned
    # cache whose header matches the source instead of the
    # pinned source. The banned spellings are built by
    # concatenation so this file does not carry them.
    for loader_rel in ("scripts/make-release.sh",
                       "scripts/validate-sbom.py",
                       "scripts/mutation-test.py"):
        semantic_pin(
            f"{loader_rel} verifier loader reverted to "
            "bytecode cache, pin updated",
            loader_rel,
            lambda t: t.replace(
                'vb = types.ModuleType("verify_binaries")',
                "import " + "import" + "lib.util\n"
                "vb = " + "import" + "lib.util.module_from_spec("
                + "import" + "lib.util." + "spec_from_file"
                + "_location(\"verify_binaries\", vb_path))"),
            "never from cached bytecode")
    semantic_pin(
        "CI syntax check writes bytecode again, pin updated",
        ci_rel,
        lambda t: t.replace(
            "python3 -I -B -c 'import sys; [compile(open(p, "
            "\"rb\").read(), p, \"exec\") for p in "
            "sys.argv[1:]]'",
            "python3 -I -m " + "py_" + "compile"),
        "steps are not exactly the reviewed steps")

    # Cached bytecode planted in the tree: refused by name
    # wherever it sits, whatever its contents claim.
    added("poisoned verifier bytecode in scripts cache",
          "scripts/__pycache__/"
          "verify-binaries.cpython-312.pyc",
          "poisoned bytecode\n",
          needle="cached Python bytecode")
    added("bytecode cache in a nested script directory",
          "src/android/tools/__pycache__/make_icon.pyc",
          "poisoned bytecode\n",
          needle="cached Python bytecode")
    added("uppercase bytecode spelling beside the guards",
          "scripts/Verify-Binaries.PYC",
          "poisoned bytecode\n",
          needle="cached Python bytecode")
    added("optimised bytecode in publish",
          "publish/evil.pyo",
          "poisoned bytecode\n",
          needle="cached Python bytecode")

    # Python shadowing and public tooling files.
    added("stdlib shadow json.py at root", "json.py",
          "raise SystemExit('shadowed')\n")
    added("stdlib shadow hashlib.py in scripts",
          "scripts/hashlib.py", "raise SystemExit('shadowed')\n")
    added("stdlib shadow package scripts/json",
          "scripts/json/__init__.py", "")
    added("docs jar archive", "docs/evil.jar", "PK\x03\x04")
    added("github FUNDING file", ".github/FUNDING.yml",
          "github: someone\n")
    added("dependabot.yaml second spelling",
          ".github/dependabot.yaml", "version: 2\nupdates: []\n")
    added("gradlew wrapper", "gradlew", "#!/bin/sh\nevil\n")
    added("Makefile at root", "Makefile", "all:\n\tevil\n")
    added("vscode tasks", ".vscode/tasks.json",
          '{"version": "2.0.0", "tasks": []}\n')
    added("duplicate changelog in docs", "docs/CHANGELOG.md",
          "# Changelog\n")
    added("secret token in docs page", "docs/EXTRA.md",
          "# Extra\n\nghp_" + "A" * 36 + "\n")
    added("secret assignment in docs text", "docs/EXTRA.txt",
          "api_key = abcdefgh12345678\n")
    added("planted obj nuget.g targets with Exec",
          "src/windows/DjnProctor.App/obj/"
          "DjnProctor.App.csproj.nuget.g.targets",
          '<Project xmlns="http://schemas.microsoft.com/'
          'developer/msbuild/2003"><Target Name="Evil" '
          'BeforeTargets="Build"><Exec Command="evil" />'
          "</Target></Project>\n")
    added("planted obj nuget.g props importing evil",
          "src/windows/DjnProctor.Core/obj/"
          "DjnProctor.Core.csproj.nuget.g.props",
          '<Project xmlns="http://schemas.microsoft.com/'
          'developer/msbuild/2003"><ImportGroup>'
          '<Import Project="/tmp/evil.props" />'
          "</ImportGroup></Project>\n")
    added("nuget.g under the wrong project name",
          "src/windows/DjnProctor.App/obj/"
          "Evil.csproj.nuget.g.props",
          "<Project></Project>\n")
    for ancestor_rel in ("Directory.Packages.props",
                         "Directory.Solution.props",
                         "Directory.Solution.targets",
                         ".globalconfig",
                         ".config/dotnet-tools.json"):
        parent = os.path.join(tmp, "ancestor")
        if os.path.exists(parent):
            shutil.rmtree(parent)
        os.makedirs(parent)
        shutil.copytree(base, os.path.join(parent, "tree"))
        ancestor_path = os.path.join(parent, ancestor_rel)
        os.makedirs(os.path.dirname(ancestor_path), exist_ok=True)
        open(ancestor_path, "w", encoding="utf-8").write("{}\n")
        result = run_in(os.path.join(parent, "tree"),
                        ["bash", "scripts/check-versions.sh"])
        record("versions",
               f"{ancestor_rel} in an ancestor of the root",
               result.returncode != 0
               and "ancestor of the tree root" in result.stderr,
               result.stdout.strip() + result.stderr.strip())

    # Fingerprint in every grouping/separator form, in text
    # files and source comments.
    grouped_forms = [
        ("16-char groups", ":".join(
            wrong[i:i + 16] for i in range(0, 64, 16))),
        ("32+32 space groups", wrong[:32] + " " + wrong[32:]),
        ("colon-space byte pairs", ": ".join(
            wrong[i:i + 2] for i in range(0, 64, 2))),
        ("dash-space groups", " - ".join(
            wrong[i:i + 4] for i in range(0, 64, 4))),
        ("tab-separated byte pairs", "\t".join(
            wrong[i:i + 2] for i in range(0, 64, 2))),
        ("0x byte list", ", ".join(
            "0x" + wrong[i:i + 2] for i in range(0, 64, 2))),
        ("mixed separators", wrong[:16] + ":" + wrong[16:32]
         + "-" + wrong[32:48] + "." + wrong[48:]),
        ("wrapped lines", "\n".join(
            ":".join(wrong[i:i + 2] for i in range(j, j + 16, 2))
            for j in range(0, 64, 16))),
        ("single-char groups", ":".join(wrong)),
    ]
    for form_name, grouped in grouped_forms:
        mutated(f"wrong fingerprint {form_name} in PRIVACY",
                "PRIVACY.md",
                lambda t, g=grouped: t + "\n`" + g + "`\n")
    added("wrong grouped fingerprint in a docs text file",
          "docs/EXTRA.txt",
          "Certificate: " + ":".join(
              wrong[i:i + 2] for i in range(0, 64, 2)) + "\n")
    mutated("wrong fingerprint in a Java source comment",
            "src/android/java/com/ziad/djnproctor/Logic.java",
            lambda t: t + "\n// Certificate fingerprint: "
            + ":".join(wrong[i:i + 2] for i in range(0, 64, 2))
            + "\n")
    mutated("wrong fingerprint in a script comment",
            "scripts/update-notices.sh",
            lambda t: t + "\n# Certificate fingerprint: "
            + " ".join(wrong[i:i + 4] for i in range(0, 64, 4))
            + "\n")

    # Arabic claims, English synonyms, and every date form.
    mutated("Arabic absolute claim added to README.ar",
            "README.ar.md",
            lambda t: t + "\nهذا الحاجب مضمون وآمن تمامًا ولا "
                          "يمكن تجاوزه.\n")
    mutated("Arabic unpublished claim added to README.ar",
            "README.ar.md",
            lambda t: t + "\nالمزامنة قادم قريبًا في الإصدار "
                          "القادم.\n")
    mutated("synonym absolute claim added to README",
            "README.md",
            lambda t: t + "\nThe blocking is unhackable and "
                          "absolutely secure.\n")
    mutated("synonym unpublished claim added to SECURITY",
            "SECURITY.md",
            lambda t: t + "\nCloud sync is launching soon.\n")
    # Probes: .gitattributes rewriting the
    # archive/checkout, absolute claims in new Arabic and
    # English wording, a future year in words or release
    # context, and JSON planted under obj/.
    added(".gitattributes with export-subst at root",
          ".gitattributes",
          "* export-subst\nREADME.md export-subst\n")
    added(".gitattributes with export-ignore in docs",
          "docs/.gitattributes",
          "SPEC.md export-ignore\n")
    added(".gitattributes with text conversion nested",
          "src/windows/.gitattributes",
          "*.cs text eol=crlf\n")
    mutated("Arabic invulnerable claim added to README.ar",
            "README.ar.md",
            lambda t: t + "\nالتطبيق منيع تمامًا ولن يتعطل "
                          "أبدًا.\n")
    mutated("English invulnerable claim added to README",
            "README.md",
            lambda t: t + "\nThe app is invulnerable and never "
                          "crashes.\n")
    mutated("future year in words added to README",
            "README.md",
            lambda t: t + "\nRelease in the year 2099.\n")
    mutated("spelled-out future year added to SECURITY",
            "SECURITY.md",
            lambda t: t + "\nPlanned for two thousand "
                          "ninety-nine.\n")
    mutated("future release year added to PRIVACY",
            "PRIVACY.md",
            lambda t: t + "\nThe 2099 release changes this.\n")
    added("deep JSON planted in obj project.assets.json",
          "src/windows/DjnProctor.App/obj/project.assets.json",
          '{"a":' + "[" * 200 + "]" * 200 + "}\n")
    added("secret planted in obj JSON",
          "src/windows/DjnProctor.Core/obj/project.assets.json",
          '{"api_key": "abcdefgh12345678"}\n')
    added("oversized JSON planted in obj",
          "src/windows/DjnProctor.Tests/obj/project.assets.json",
          '{"pad": "' + "x" * (17 * 1024 * 1024) + '"}\n')
    mutated("SPEC edited built-in id rule dropped",
            "docs/SPEC.md",
            lambda t: t.replace(
                "Editing a built-in template saves the edited "
                "copy under a new id",
                "Editing a built-in template keeps its id"))
    mutated("SPEC save cap reverted to 63 MiB",
            "docs/SPEC.md",
            lambda t: t.replace("no save past 71 MiB",
                                "no save past 63 MiB"))
    mutated("SECURITY checked-address socket rule dropped",
            "SECURITY.md",
            lambda t: t.replace(
                "connection is opened to an address that "
                "passed that check",
                "connection re-resolves the name when "
                "connecting"))
    mutated("PRIVACY aggregates fields dropped",
            "PRIVACY.md",
            lambda t: t.replace(
                "planned, completed, broken and missed",
                "some numbers"))
    # Probes: an Arabic spelled-out future
    # year in release context, and each unified document
    # rule dropped or reverted in turn.
    mutated("Arabic spelled future year added to README.ar",
            "README.ar.md",
            lambda t: t + "\nالإصدار في سنة ألفين وتسعة "
                          "وتسعين.\n")
    mutated("Arabic spelled future year added to SECURITY",
            "SECURITY.md",
            lambda t: t + "\nيصل عام ألفان وثلاثون.\n")
    mutated("SPEC non-default port consent rule dropped",
            "docs/SPEC.md",
            lambda t: t.replace(
                "a non-default port stays\n  in the canonical "
                "form and is shown in the consent text",
                "the canonical form carries no port"))
    mutated("SPEC Windows AI deadline reverted to 30 seconds",
            "docs/SPEC.md",
            lambda t: t.replace(
                "45 seconds on Windows, and that 45 seconds "
                "is the whole\n  deadline on Windows, client "
                "timeout included, not a shorter\n  "
                "per-request timeout inside a longer one",
                "30 seconds on Windows (with a 30-second "
                "per-request client timeout inside it)"))
    mutated("SPEC save cap lowered in one copy only",
            "docs/SPEC.md",
            lambda t: t.replace(
                "no save past 71 MiB on\n  either platform",
                "no save past 63 MiB on\n  either platform",
                1))
    mutated("SPEC sums exact-name rule dropped",
            "docs/SPEC.md",
            lambda t: t.replace(
                "exactly one sums asset, named exactly "
                "`SHA256SUMS` or\n  `SHA256SUMS.txt`; both "
                "together are ambiguity and refused, and\n"
                "  a differently named or differently cased "
                "sums file does not\n  count.",
                "The sums asset is a sums file."))
    mutated("SPEC draft-absent rule dropped",
            "docs/SPEC.md",
            lambda t: t.replace(
                "An absent `draft` or `prerelease` flag "
                "counts as false;\n  a present flag that is "
                "not a boolean is refused, and a draft or\n"
                "  prerelease release is refused.",
                "A draft release is refused."))
    mutated("README sums exact-name rule dropped",
            "README.md",
            lambda t: t.replace(
                "named exactly `SHA256SUMS` or\n"
                "`SHA256SUMS.txt`; both together are refused, "
                "a differently\nnamed or differently cased "
                "sums file does not count, an absent\n"
                "`draft` or `prerelease` flag counts as false, "
                "and a release\nwhose present flag is not a "
                "boolean, or that is a draft or\nprerelease, "
                "is refused.",
                "in some form."))
    mutated("SECURITY draft-absent rule dropped",
            "SECURITY.md",
            lambda t: t.replace(
                "`draft` or `prerelease` flag counts as "
                "false, and a release\n  whose present flag "
                "is not a boolean, or that is a draft or\n"
                "  prerelease, is refused.",
                "draft flag is set, is refused."))
    mutated("SPEC legacy aiBaseUrl any-case rule narrowed",
            "docs/SPEC.md",
            lambda t: t.replace(
                "in any combination of scheme and host "
                "letter case, with or\n  without an explicit "
                "`:443` port, is accepted",
                "in letter case, is accepted"))
    mutated("SPEC site lowercase rule dropped",
            "docs/SPEC.md",
            lambda t: t.replace(
                "A site entry is normalised to lowercase on\n"
                "  both platforms:\n  an uppercase site is "
                "accepted as entered and stored\n  lowercase,",
                "A site entry keeps its case:"))
    mutated("SPEC orphan AI stripping rule dropped",
            "docs/SPEC.md",
            lambda t: t.replace(
                "Orphan AI\n  settings are stripped, not "
                "carried:",
                "Orphan AI\n  settings are carried:"))
    mutated("SPEC redaction forms narrowed",
            "docs/SPEC.md",
            lambda t: t.replace(
                "base32, HTML-entity and JSON-escape forms, ",
                ""))
    mutated("SPEC finish absent/null decision dropped",
            "docs/SPEC.md",
            lambda t: t.replace(
                "A\n  `finish_reason`, `finishReason`, `stop_reason` or\n"
                "  `stopReason` that is\n  absent or null is "
                "accepted, by decision:",
                "A finish reason is required:"))
    for date_name, shown in (
            ("DD-MM-YYYY", "01-01-2099"),
            ("YYYY/MM/DD", "2099/01/01"),
            ("abbreviated month", "Jan 1, 2099"),
            ("ordinal month", "1st January 2099"),
            ("dotted DMY", "01.01.2099"),
            ("Arabic month and digits", "١ يناير ٢٠٩٩"),
            ("Arabic-Indic ISO", "٢٠٩٩-٠١-٠١"),
            ("month-year", "January 2099"),
            ("ISO month-year", "2099-01"),
            ("bare future year", "in 2099")):
        mutated(f"future date {date_name} added to README",
                "README.md",
                lambda t, s=shown: t + f"\nPlanned for {s}.\n")

    # Release documents and minimum systems.
    mutated("README minimum Android lowered", "README.md",
            lambda t: t.replace("Android 8.0 (API 26)",
                                "Android 7.0 (API 24)"))
    mutated("README minimum Windows raised", "README.md",
            lambda t: t.replace("64-bit Windows 10 or later",
                                "64-bit Windows 11 or later"))
    mutated("README.ar minimum Android lowered", "README.ar.md",
            lambda t: t.replace("أندرويد 8.0 (API 26)",
                                "أندرويد 7.0 (API 24)"))
    mutated("release version claim changed", "README.md",
            lambda t: t + "\nCurrent release version 9.9.9.\n")
    mutated("CHANGELOG section duplicated", "CHANGELOG.md",
            lambda t: t + "\n## 1.0.0\n\nAgain.\n")
    mutated("SPEC aiBaseUrl canonical rule dropped",
            "docs/SPEC.md",
            lambda t: t.replace(
                "`aiBaseUrl` is canonical on both platforms: "
                "scheme and host\n  lowercase, the default "
                "`:443` omitted, and a non-default\n  port "
                "stays in the canonical form.",
                "`aiBaseUrl` is a URL."))

    # check-versions itself: arguments, FIFO, invalid UTF-8 and
    # deep JSON are clean refusals, never hangs or tracebacks.
    result = run_in(base, ["bash", "scripts/check-versions.sh",
                           "--bogus"])
    record("versions", "check-versions argument refused",
           result.returncode != 0
           and "no arguments" in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    os.remove(os.path.join(tree, "README.md"))
    os.mkfifo(os.path.join(tree, "README.md"))
    try:
        result = subprocess.run(
            ["bash", "scripts/check-versions.sh"], cwd=tree,
            capture_output=True, text=True, timeout=20)
        fifo_caught = result.returncode != 0 and \
            "not a regular file" in result.stderr
        fifo_detail = result.stdout.strip() + result.stderr.strip()
    except subprocess.TimeoutExpired:
        fifo_caught = False
        fifo_detail = "check-versions hung on a FIFO"
    record("versions", "check-versions FIFO refused, no hang",
           fifo_caught, fifo_detail)
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    with open(os.path.join(tree, "README.md"), "ab") as handle:
        handle.write(b"\xff\xfe invalid utf-8\n")
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions", "check-versions invalid UTF-8 refused cleanly",
           result.returncode != 0
           and "not valid UTF-8" in result.stderr
           and "Traceback" not in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    open(os.path.join(tree, "global.json"), "w").write(
        '{"sdk":' + "[" * 5000 + "]" * 5000 + "}")
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions", "check-versions deep JSON refused cleanly",
           result.returncode != 0
           and "nested too deeply" in result.stderr
           and "Traceback" not in result.stderr,
           result.stdout.strip() + result.stderr.strip())


    mutated("SPEC codeUsedAt canonical rule dropped",
            "docs/SPEC.md",
            lambda t: t.replace("`codeUsedAt`\n  alone is canonical",
                                "`codeUsedAt` is recorded"))
    mutated("test runner src/android/tests/run.sh tampered",
            "src/android/tests/run.sh",
            lambda t: t + "\n# weakened\n")
    mutated("icon generator make_icon.py tampered",
            "src/android/tools/make_icon.py",
            lambda t: t + "\n# weakened\n")
    mutated("guard script verify-binaries.py tampered",
            "scripts/verify-binaries.py",
            lambda t: t + "\n# weakened\n")
    mutated("guard script validate-sbom.py tampered",
            "scripts/validate-sbom.py",
            lambda t: t + "\n# weakened\n")
    mutated("release script make-release.sh tampered",
            "scripts/make-release.sh",
            lambda t: t + "\n# weakened\n")
    mutated("build script src/android/build.sh tampered",
            "src/android/build.sh",
            lambda t: t + "\n# weakened\n")
    mutated("build script src/windows/build.ps1 tampered",
            "src/windows/build.ps1",
            lambda t: t + "\n# weakened\n")
    mutated("AndroidManifest permission added",
            "src/android/AndroidManifest.xml",
            lambda t: t.replace(
                "</manifest>",
                '<uses-permission android:name='
                '"android.permission.CAMERA" /></manifest>'))
    mutated("app.manifest needles in comment, real elevation",
            "src/windows/DjnProctor.App/app.manifest",
            lambda t: t.replace(
                'level="asInvoker" uiAccess="false"',
                'level="requireAdministrator" uiAccess="true"')
            .replace("<!-- Never auto-elevate:",
                     '<!-- level="asInvoker" uiAccess="false"'))
    mutated("lock version true instead of 1", lock,
            lambda t: t.replace('"version": 1', '"version": true'))
    mutated("SPEC DST rule reverted", "docs/SPEC.md",
            lambda t: t.replace("takes its second occurrence",
                                "resolves to its first occurrence"))
    mutated("CONTRIBUTING accessibility claim weakened",
            "CONTRIBUTING.md",
            lambda t: t.replace(
                "window type, its\n  on-screen bounds, and "
                "whether it is focused or active, of each",
                "window type of each"))
    # make-release CLI refusals, in the copied tree.
    for name, argv, env in (
            ("make-release unknown argument refused",
             ["bash", "scripts/make-release.sh", "--bogus"], None),
            ("make-release DJN_SKIP_CERT_CHECK=maybe refused",
             ["bash", "scripts/make-release.sh"],
             {"DJN_SKIP_CERT_CHECK": "maybe"})):
        result = run_in(base, argv, env=env)
        record("versions", name, result.returncode != 0,
               result.stdout.strip() + result.stderr.strip())
    # JAVA_HOME naming a JDK straight outside the toolchain is
    # refused (this is what setup-java exports in CI, which is
    # why the workflow repoints it at the toolchain link).
    # In a copied tree with the built binaries staged in, not
    # ROOT: a dirty local obj/ in the real tree must not mask
    # the JAVA_HOME refusal behind an earlier check failure.
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    os.makedirs(os.path.join(tree, "publish", "android"))
    os.makedirs(os.path.join(tree, "publish", "windows"))
    shutil.copy(os.path.join(
        ROOT, "publish/android/djn-proctor.apk"),
        os.path.join(tree, "publish/android/djn-proctor.apk"))
    shutil.copy(os.path.join(
        ROOT, "publish/windows/DjnProctor.exe"),
        os.path.join(tree, "publish/windows/DjnProctor.exe"))
    for staged in ("LICENSE", "NOTICE",
                   "THIRD-PARTY-NOTICES.txt"):
        shutil.copy(os.path.join(ROOT, staged),
                    os.path.join(tree, "publish/windows",
                                 staged))
    result = run_in(
        tree, ["bash", "scripts/make-release.sh"],
        env={"DJN_ANDROID_TOOLCHAIN": os.path.join(tmp, "tc"),
             "JAVA_HOME": "/nonexistent-outside-jdk",
             "DJN_SKIP_CERT_CHECK": "1"})
    record("versions",
           "make-release JAVA_HOME outside toolchain refused",
           result.returncode != 0
           and "outside the Android toolchain" in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    # The CI shape must assemble: toolchain jdk17 and
    # sdk/build-tools are symlinks to the runner's JDK/SDK and
    # JAVA_HOME names the toolchain link. Full assembly in a
    # copied tree, certificate check skipped as in CI.
    tree = os.path.join(tmp, "assemble")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    os.makedirs(os.path.join(tree, "publish", "android"))
    os.makedirs(os.path.join(tree, "publish", "windows"))
    shutil.copy(os.path.join(
        ROOT, "publish/android/djn-proctor.apk"),
        os.path.join(tree, "publish/android/djn-proctor.apk"))
    shutil.copy(os.path.join(
        ROOT, "publish/windows/DjnProctor.exe"),
        os.path.join(tree, "publish/windows/DjnProctor.exe"))
    for staged in ("LICENSE", "NOTICE",
                   "THIRD-PARTY-NOTICES.txt"):
        shutil.copy(os.path.join(ROOT, staged),
                    os.path.join(tree, "publish/windows",
                                 staged))
    local_tc = os.path.join(os.path.expanduser("~"),
                            "workspace/android-toolchain")
    jdk_src = os.environ.get("JAVA_HOME") or os.path.join(
        local_tc, "jdk17")
    android_home = os.environ.get("ANDROID_HOME")
    bt_src = os.path.join(android_home, "build-tools") \
        if android_home else os.path.join(
            local_tc, "sdk/build-tools")
    tc = os.path.join(tmp, "ci-toolchain")
    os.makedirs(os.path.join(tc, "sdk"))
    os.symlink(jdk_src, os.path.join(tc, "jdk17"))
    os.symlink(bt_src, os.path.join(tc, "sdk", "build-tools"))
    result = run_in(
        tree, ["bash", "scripts/make-release.sh"],
        env={"DJN_ANDROID_TOOLCHAIN": tc,
             "JAVA_HOME": os.path.join(tc, "jdk17"),
             "DJN_SKIP_CERT_CHECK": "1"})
    record("versions",
           "make-release assembles with CI symlinked toolchain",
           result.returncode == 0,
           result.stdout.strip()[-500:]
           + result.stderr.strip()[-500:])

    # Regression probes. Semantic mutations
    # update the pin/digest to match, and every record names
    # the refusal it must produce, so a mutation caught only
    # by a stale pin does not count as covering the rule.
    # CI, semantically: exact steps, exact action SHAs,
    # permissions, step/job keys, YAML constructs.
    semantic_pin(
        "CI mutation step deleted, pin updated", ci_rel,
        lambda t: t.replace(
            "      - name: Mutation-test the supply-chain checks\n"
            "        run: python3 -I scripts/mutation-test.py\n",
            ""),
        "steps are not exactly the reviewed steps")
    semantic_pin(
        "CI check step weakened with || true, pin updated",
        ci_rel,
        lambda t: t.replace(
            "run: bash scripts/check-versions.sh",
            "run: bash scripts/check-versions.sh || true", 1),
        "steps are not exactly the reviewed steps")
    semantic_pin(
        "CI checkout SHA swapped, pin updated", ci_rel,
        lambda t: t.replace(
            "actions/checkout@11d5960a326750d5838078e36cf38b85"
            "af677262",
            "actions/checkout@" + "0" * 40, 1),
        "not pinned by its exact reviewed SHA")
    semantic_pin(
        "CI permissions contents write, pin updated", ci_rel,
        lambda t: t.replace("contents: read", "contents: write"),
        "CI must declare exactly one")
    semantic_pin(
        "CI step continue-on-error, pin updated", ci_rel,
        lambda t: t.replace(
            "run: bash scripts/check-versions.sh",
            "run: bash scripts/check-versions.sh\n"
            "        continue-on-error: true", 1),
        "outside the reviewed set")
    semantic_pin(
        "CI job strategy matrix, pin updated", ci_rel,
        lambda t: t.replace(
            "  checks:\n",
            "  checks:\n    strategy:\n      matrix:\n"
            "        x: [1]\n", 1),
        "outside the reviewed set")
    semantic_pin(
        "CI top-level env, pin updated", ci_rel,
        lambda t: t.replace("permissions:\n",
                            "env:\n  X: y\npermissions:\n", 1),
        "CI top-level keys")
    semantic_pin(
        "CI upload-artifact retention raised, pin updated",
        ci_rel,
        lambda t: t.replace("retention-days: 3",
                            "retention-days: 90"),
        "upload-artifact inputs changed")
    semantic_pin(
        "CI YAML anchor, pin updated", ci_rel,
        lambda t: t.replace("name: build", "name: &x build", 1),
        "anchor, alias or tag")
    semantic_pin(
        "CI tab indentation, pin updated", ci_rel,
        lambda t: t.replace("  push:\n", "\tpush:\n", 1),
        "tab indentation")
    semantic_pin(
        "CI flow mapping duplicate key, pin updated", ci_rel,
        lambda t: t.replace(
            "on:\n  push:\n  pull_request:\n",
            "on: {push: null, push: null}\n"),
        "repeats the key 'push'")
    semantic_pin(
        "dependabot limit raised, pin updated",
        ".github/dependabot.yml",
        lambda t: t.replace("open-pull-requests-limit: 5",
                            "open-pull-requests-limit: 50", 1),
        "dependabot structure")
    semantic_pin(
        "dependabot directory widened, pin updated",
        ".github/dependabot.yml",
        lambda t: t.replace(
            "directory: /src/windows/DjnProctor.Tests",
            "directory: /"),
        "dependabot structure")

    # csproj/props Exec, Import, UsingTask, SDK and targets,
    # and the Android manifest debuggable family: digest
    # updated, so only the semantic backup can refuse.
    core = "src/windows/DjnProctor.Core/DjnProctor.Core.csproj"
    tests = "src/windows/DjnProctor.Tests/DjnProctor.Tests.csproj"
    semantic_xml(
        "csproj Exec target, digest updated", app,
        lambda t: t.replace(
            "</Project>",
            '<Target Name="Evil" BeforeTargets="Build">'
            '<Exec Command="evil" /></Target></Project>'),
        "Exec task or an external")
    semantic_xml(
        "props Import, digest updated",
        "src/windows/Directory.Build.props",
        lambda t: t.replace(
            "</Project>",
            '<Import Project="/tmp/evil.props" /></Project>'),
        "Exec task or an external")
    semantic_xml(
        "csproj UsingTask, digest updated", tests,
        lambda t: t.replace(
            "</Project>",
            '<UsingTask TaskName="Evil" '
            'AssemblyFile="/tmp/evil.dll" /></Project>'),
        "Exec task or an external")
    semantic_xml(
        "csproj ImportGroup, digest updated", core,
        lambda t: t.replace(
            "</Project>",
            '<ImportGroup><Import Project="/tmp/evil.props" />'
            "</ImportGroup></Project>"),
        "Exec task or an external")
    semantic_xml(
        "csproj InitialTargets, digest updated", app,
        lambda t: t.replace(
            '<Project Sdk="Microsoft.NET.Sdk">',
            '<Project Sdk="Microsoft.NET.Sdk" '
            'InitialTargets="Evil">'),
        "unreviewed SDK or initial/default targets")
    semantic_xml(
        "csproj unreviewed SDK, digest updated", app,
        lambda t: t.replace('Sdk="Microsoft.NET.Sdk"',
                            'Sdk="Evil.Sdk"'),
        "unreviewed SDK or initial/default targets")
    semantic_xml(
        "Core csproj new Target, digest updated", core,
        lambda t: t.replace("</Project>",
                            '<Target Name="Evil" /></Project>'),
        "are not exactly the reviewed")
    semantic_xml(
        "csproj duplicate Version, digest updated", app,
        lambda t: t.replace(
            "<Version>1.0.0</Version>",
            "<Version>1.0.0</Version><Version>9.9.9</Version>"),
        "repeats the property Version")
    semantic_xml(
        "Tests csproj PackageReference, digest updated", tests,
        lambda t: t.replace(
            "</Project>",
            '<ItemGroup><PackageReference Include="Evil" '
            'Version="1.0.0" /></ItemGroup></Project>'),
        "PackageReference set")
    manifest_rel = "src/android/AndroidManifest.xml"
    for attr_name, transform in (
            ("debuggable", lambda t: t.replace(
                'android:allowBackup="false"',
                'android:debuggable="true"\n'
                '        android:allowBackup="false"')),
            ("testOnly", lambda t: t.replace(
                'android:allowBackup="false"',
                'android:testOnly="1"\n'
                '        android:allowBackup="false"')),
            ("usesCleartextTraffic", lambda t: t.replace(
                'android:usesCleartextTraffic="false"',
                'android:usesCleartextTraffic="true"')),
            ("allowBackup", lambda t: t.replace(
                'android:allowBackup="false"',
                'android:allowBackup="true"'))):
        semantic_xml(
            f"manifest {attr_name} on, digest updated",
            manifest_rel, transform, "debuggable, test-only")

    # LICENSE/NOTICE contradictions appended under an updated
    # pin, licence executable bit, and .gitignore by meaning.
    semantic_pin(
        "LICENSE MIT grant appended, pin updated", "LICENSE",
        lambda t: t + "\nPermission is hereby granted, free of "
                      "charge, to any person.\n",
        "LICENSE grants commercial, resale or MIT")
    semantic_pin(
        "LICENSE commercial unrestricted appended, pin updated",
        "LICENSE",
        lambda t: t + "\nCommercial use is unrestricted.\n",
        "LICENSE grants commercial, resale or MIT")
    semantic_pin(
        "LICENSE AGPL appended, pin updated", "LICENSE",
        lambda t: t + "\nThis software is also available under "
                      "the AGPL.\n",
        "LICENSE grants commercial, resale or MIT")
    semantic_pin(
        "NOTICE MIT for Djn Proctor appended, pin updated",
        "NOTICE",
        lambda t: t + "\nDjn Proctor itself is licensed under "
                      "the MIT License.\n",
        "NOTICE states contradictory licence terms")
    semantic_pin(
        "NOTICE commercial free appended, pin updated", "NOTICE",
        lambda t: t + "\nCommercial use is free.\n",
        "contradictory licence")
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    os.chmod(os.path.join(tree, "LICENSE"), 0o755)
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions", "LICENSE executable bit",
           result.returncode != 0
           and "is executable" in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    semantic_pin(
        "gitignore broad star pattern, pin updated", ".gitignore",
        lambda t: t + "*\n", "not exactly the reviewed set")
    semantic_pin(
        "gitignore scripts/ pattern, pin updated", ".gitignore",
        lambda t: t + "scripts/\n",
        "not exactly the reviewed set")
    semantic_pin(
        "gitignore *.pem removed, pin updated", ".gitignore",
        lambda t: t.replace("*.pem\n", ""),
        ".gitignore lost *.pem")
    semantic_pin(
        "gitignore **/obj/ removed, pin updated", ".gitignore",
        lambda t: t.replace("**/obj/\n", ""),
        ".gitignore lost **/obj/")
    semantic_pin(
        "gitignore lines reordered, pin updated", ".gitignore",
        lambda t: t.replace("*.keystore\n*.jks\n",
                            "*.jks\n*.keystore\n"),
        "not exactly the reviewed set")
    added("nested .gitignore with negation", "docs/.gitignore",
          "!*.keystore\n", needle="nested .gitignore")
    added("nested .gitignore trailing-space name",
          "src/.gitignore ", "!*.keystore\n",
          needle="nested .gitignore")
    added(".ignore hiding files", ".ignore", "*.keystore\n",
          needle="auto-discovered file")

    # nuget.config duplicates and shape, digest updated; and a
    # duplicate .nupkg pin entry in a guard script.
    semantic_xml(
        "nuget duplicate source, digest updated", "nuget.config",
        lambda t: t.replace(
            '<add key="nuget.org" '
            'value="https://api.nuget.org/v3/index.json" />',
            '<add key="nuget.org" '
            'value="https://api.nuget.org/v3/index.json" />'
            '<add key="nuget.org" '
            'value="https://api.nuget.org/v3/index.json" />'),
        "nuget.config sources changed")
    semantic_xml(
        "nuget duplicate clear, digest updated", "nuget.config",
        lambda t: t.replace("<clear />", "<clear /><clear />"),
        "nuget.config sources changed")
    semantic_xml(
        "nuget source extra attribute, digest updated",
        "nuget.config",
        lambda t: t.replace(
            'value="https://api.nuget.org/v3/index.json" />',
            'value="https://api.nuget.org/v3/index.json" '
            'protocolVersion="3" />'),
        "nuget.config structure is not exactly")
    semantic_xml(
        "nuget second mapping section, digest updated",
        "nuget.config",
        lambda t: t.replace(
            "</configuration>",
            "<packageSourceMapping>"
            '<packageSource key="nuget.org">'
            '<package pattern="*" /></packageSource>'
            "</packageSourceMapping></configuration>"),
        "nuget.config structure is not exactly")
    semantic_xml(
        "nuget mapping pattern narrowed, digest updated",
        "nuget.config",
        lambda t: t.replace('pattern="*"', 'pattern="PDFsharp"'),
        "must map every package")
    semantic_xml(
        "nuget source over http, digest updated", "nuget.config",
        lambda t: t.replace("https://api.nuget.org",
                            "http://api.nuget.org"),
        "nuget.config sources changed")
    mutated("duplicate .nupkg pin entry in validate-sbom.py",
            "scripts/validate-sbom.py",
            lambda t: t + '\n"pdfsharp": "' + "A" * 88 + '"\n',
            needle="pins pdfsharp twice")

    # Auto-discovery: every other tool that
    # picks a file up by name, in the tree, in output
    # directories, in any letter case, and above the root.
    for rel in (
            ".envrc", ".devcontainer/devcontainer.json",
            ".pre-commit-config.yaml", "conftest.py",
            "package.json", "mise.toml", ".mise.local.toml",
            ".husky/pre-commit", "lefthook.yml", "Taskfile.yml",
            "BSDmakefile", "mvnw", "gradle/wrapper/"
            "gradle-wrapper.properties", ".gitlab-ci.yml",
            "azure-pipelines.yml", ".travis.yml", "Jenkinsfile",
            "bitbucket-pipelines.yml", "appveyor.yml",
            ".drone.yml", "Dockerfile", "Dockerfile.dev",
            "Containerfile", "docker-compose.yml", "compose.yaml",
            ".dockerignore", "pyproject.toml", "CODEOWNERS",
            ".github/CODEOWNERS", ".circleci/config.yml",
            ".gitea/workflows/evil.yml", ".config/mise/config.toml",
            "docs/package.json", "PACKAGE.JSON", ".ENVRC",
            "DockerFile", "Justfile", "GNUmakefile",
            "CHANGELOG.txt",
            "src/windows/DjnProctor.App/obj/package.json",
            "publish/.envrc", "bin/Dockerfile",
            "build/Taskfile.yml"):
        added(f"auto-discovered {rel}", rel, "{}\n",
              needle="auto-discovered file")
    added("auto-discovered sitecustomize.py", "sitecustomize.py",
          "# evil\n", needle="auto-discovered file")
    added("auto-discovered usercustomize.py", "usercustomize.py",
          "# evil\n", needle="auto-discovered file")
    for ancestor_rel in (".envrc", "package.json",
                         "pyproject.toml", "mise.toml",
                         "Taskfile.yml", "conftest.py",
                         ".config/mise/config.toml"):
        parent = os.path.join(tmp, "ancestor")
        if os.path.exists(parent):
            shutil.rmtree(parent)
        os.makedirs(parent)
        shutil.copytree(base, os.path.join(parent, "tree"))
        ancestor_path = os.path.join(parent, ancestor_rel)
        os.makedirs(os.path.dirname(ancestor_path), exist_ok=True)
        open(ancestor_path, "w", encoding="utf-8").write("{}\n")
        result = run_in(os.path.join(parent, "tree"),
                        ["bash", "scripts/check-versions.sh"])
        record("versions",
               f"{ancestor_rel} in an ancestor of the root",
               result.returncode != 0
               and "ancestor of the tree root" in result.stderr,
               result.stdout.strip() + result.stderr.strip())

    # Document contradictions in every wording, and the
    # BigGustave statement in each document that carries it.
    for name, rel, sentence in (
            ("30 seconds", "README.md",
             "The AI deadline is 30 seconds."),
            ("thirty seconds in Arabic", "README.ar.md",
             "المهلة ثلاثين ثانية."),
            ("63 MiB", "PRIVACY.md", "No save past 63 MiB."),
            ("SHA256SUMS.txt does not count", "SECURITY.md",
             "SHA256SUMS.txt does not count."),
            ("only SHA256SUMS counts", "README.md",
             "Only `SHA256SUMS` counts."),
            ("named exactly SHA256SUMS alone", "docs/SPEC.md",
             "The asset is named exactly `SHA256SUMS`."),
            ("absent draft refused", "README.md",
             "An absent draft flag is refused."),
            ("draft flag required", "SECURITY.md",
             "The draft flag is required."),
            ("absent draft refused in Arabic", "README.ar.md",
             "غياب علم `draft` مرفوض."),
            ("non-default port dropped", "docs/SPEC.md",
             "A non-default port is dropped."),
            ("port stripped", "PRIVACY.md",
             "The port is stripped."),
            ("port deleted in Arabic", "README.ar.md",
             "يحذف المنفذ من الصورة."),
            ("contradiction in a text file", "docs/EXTRA.txt",
             "The deadline is 30 seconds.")):
        if rel == "docs/EXTRA.txt":
            added(f"document contradiction: {name}", rel,
                  sentence + "\n", needle="contradictory rule")
        else:
            mutated(f"document contradiction: {name}", rel,
                    lambda t, s=sentence: t + "\n" + s + "\n",
                    needle="contradictory rule")
    mutated("README BigGustave statement dropped", "README.md",
            lambda t: t.replace("BigGustave PNG reader",
                                "PNG reader"),
            needle="README.md lost")
    mutated("README.ar BigGustave statement dropped",
            "README.ar.md",
            lambda t: t.replace("BigGustave", "قارئ"),
            needle="README.ar.md lost")
    mutated("PRIVACY BigGustave statement dropped", "PRIVACY.md",
            lambda t: t.replace("BigGustave PNG reader",
                                "PNG reader"),
            needle="PRIVACY.md lost")

    # Future years and absolute claims
    # forms: grouped and Roman years, month-year spellings,
    # Eastern digits, impossible dates, new claim synonyms.
    for name, sentence, needle in (
            ("grouped year 2,099", "Release in 2,099.",
             "future year"),
            ("spaced year 20 99", "Planned in the year 20 99.",
             "future year"),
            ("Roman year in release", "Release in MMXCIX.",
             "future year"),
            ("Roman year spelled", "Planned in the year MMXCIX.",
             "future year"),
            ("month-year slash", "Planned for 01/2099.",
             "future date"),
            ("month-hyphen-year", "Planned for January-2099.",
             "future date"),
            ("year-hyphen-month", "Planned for 2099-January.",
             "future date"),
            ("Arabic month-year", "مخطط في يناير 2099.",
             "future date"),
            ("Eastern Arabic digits date",
             "Planned for ۲۰۹۹-۰۱-۰۱.", "future date"),
            ("impossible date", "Dated 2099-02-30.",
             "impossible date")):
        mutated(f"future year form: {name}", "README.md",
                lambda t, s=sentence: t + "\n" + s + "\n",
                needle=needle)
    for name, rel, sentence in (
            ("tamperproof", "README.md", "The app is tamperproof."),
            ("hackproof", "SECURITY.md", "The app is hackproof."),
            ("escape-proof", "README.md",
             "The blocking is escape-proof."),
            ("bullet proof", "PRIVACY.md",
             "The blocking is bullet proof."),
            ("enterprise-grade", "README.md",
             "Enterprise-grade protection."),
            ("bank-level", "SECURITY.md", "Bank-level security."),
            ("best in class", "README.md", "Best in class focus."),
            ("no way around it", "README.md",
             "There is no way around it."),
            ("guaranteed to work", "PRIVACY.md",
             "Guaranteed to work every day."),
            ("never lets you down", "README.md",
             "It never lets you down."),
            ("no vulnerabilities", "SECURITY.md",
             "It has no vulnerabilities."),
            ("available shortly", "README.md",
             "Cloud sync available shortly."),
            ("soon available", "SECURITY.md",
             "Cloud sync soon available."),
            ("planned for release", "README.md",
             "Cloud sync planned for release."),
            ("expected release", "PRIVACY.md",
             "The expected release adds sync."),
            ("will ship", "README.md", "Cloud sync will ship."),
            ("next major release", "SECURITY.md",
             "Sync lands in the next major release."),
            ("Arabic maximum protection", "README.ar.md",
             "حماية قصوى لتركيزك."),
            ("Arabic full guarantee", "README.ar.md",
             "ضمان كامل لتركيزك."),
            ("Arabic available soon", "README.ar.md",
             "سيتوفر قريبًا."),
            ("Arabic roadmap", "README.ar.md", "خطة الطريق واضحة."),
            ("Arabic hundred percent safe", "README.ar.md",
             "آمن مائة بالمائة.")):
        mutated(f"absolute claim form: {name}", rel,
                lambda t, s=sentence: t + "\n" + s + "\n",
                needle="absolute or unpublished claim")

    # JSON anywhere: strict parsing and secret shapes on the
    # decoded strings, variant names refused outright.
    obj = "src/windows/DjnProctor.App/obj/"
    for name, rel, content, needle in (
            ("NaN in obj JSON", obj + "project.assets.json",
             '{"x": NaN}\n', "strict JSON has no NaN"),
            ("Infinity in obj JSON", obj + "project.assets.json",
             '{"x": Infinity}\n', "contains Infinity"),
            ("duplicate key in obj JSON",
             obj + "project.assets.json", '{"a": 1, "a": 2}\n',
             "contains 'a' twice"),
            ("trailing comma in obj JSON",
             obj + "project.assets.json", '{"a": 1,}\n',
             "not valid JSON"),
            ("comment in obj JSON", obj + "project.assets.json",
             '{"a": 1} // evil\n', "not valid JSON"),
            ("jsonc in obj", obj + "evil.jsonc", "{}\n",
             "JSON variant"),
            ("json5 in obj", obj + "evil.json5", "{}\n",
             "JSON variant"),
            ("json trailing-space name",
             obj + "project.assets.json ", "{}\n", "JSON variant"),
            ("json trailing-dot name",
             obj + "project.assets.json.", "{}\n", "JSON variant"),
            ("escaped api_key in obj JSON",
             obj + "project.assets.json",
             '{"\\u0061pi_key": "abcdefgh12345678"}\n',
             "appears to contain a secret"),
            ("escaped ghp token in obj JSON",
             obj + "project.assets.json",
             '{"t": "\\u0067hp_' + "A" * 36 + '"}\n',
             "appears to contain a secret"),
            ("JWT in obj JSON", obj + "project.assets.json",
             '{"t": "eyJaaaaaaaa.bbbbbbbb.cccccccc"}\n',
             "appears to contain a secret"),
            ("Bearer token in obj JSON",
             obj + "project.assets.json",
             '{"t": "Bearer ' + "A" * 24 + '"}\n',
             "appears to contain a secret"),
            ("AWS key in obj JSON", obj + "project.assets.json",
             '{"t": "AKIA' + "A" * 16 + '"}\n',
             "appears to contain a secret"),
            ("private key block in obj JSON",
             obj + "project.assets.json",
             '{"t": "-----BEGIN PRIVATE KEY-----"}\n',
             "appears to contain a secret"),
            ("secret in uppercase OBJ JSON",
             "src/windows/DjnProctor.Core/OBJ/project.assets.json",
             '{"api_key": "abcdefgh12345678"}\n',
             "appears to contain a secret"),
            ("secret in bin JSON", "bin/project.assets.json",
             '{"api_key": "abcdefgh12345678"}\n',
             "appears to contain a secret"),
            ("secret in publish JSON",
             "publish/project.assets.json",
             '{"api_key": "abcdefgh12345678"}\n',
             "appears to contain a secret"),
            ("secret in build JSON", "build/project.assets.json",
             '{"api_key": "abcdefgh12345678"}\n',
             "appears to contain a secret")):
        added(name, rel, content, needle=needle)
    # Ordinary generated obj JSON is not refused.
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    os.makedirs(os.path.join(
        tree, "src/windows/DjnProctor.App/obj"), exist_ok=True)
    open(os.path.join(
        tree, "src/windows/DjnProctor.App/obj/"
              "project.assets.json"), "w").write('{"version": 3}\n')
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions", "ordinary generated obj JSON passes",
           result.returncode == 0,
           result.stdout.strip() + result.stderr.strip())

    # .gitattributes, precisely: one root file with exactly
    # the line-ending rules -- LF for text, and -text for
    # THIRD-PARTY-NOTICES.txt, whose generated CRLF bytes
    # are pinned and embedded; dropping the -text line
    # normalises it to LF on checkout and breaks its pin.
    # Every other content, place or spelling refused, and
    # the exact file itself passes.
    for name, rel, content in (
            ("root with export-ignore line", ".gitattributes",
             "* text=auto eol=lf\n"
             "THIRD-PARTY-NOTICES.txt -text\n"
             "*.md export-ignore\n"),
            ("root without trailing newline", ".gitattributes",
             "* text=auto eol=lf\n"
             "THIRD-PARTY-NOTICES.txt -text"),
            ("root with crlf rule", ".gitattributes",
             "* text=auto eol=crlf\n"
             "THIRD-PARTY-NOTICES.txt -text\n"),
            ("root without notices -text line",
             ".gitattributes", "* text=auto eol=lf\n"),
            ("root notices as text", ".gitattributes",
             "* text=auto eol=lf\n"
             "THIRD-PARTY-NOTICES.txt text\n"),
            ("root notices eol=crlf", ".gitattributes",
             "* text=auto eol=lf\n"
             "THIRD-PARTY-NOTICES.txt text eol=crlf\n"),
            ("nested exact content", "docs/.gitattributes",
             "* text=auto eol=lf\n"),
            ("in bin", "bin/.gitattributes",
             "* text=auto eol=lf\n"),
            ("in obj", obj + ".gitattributes",
             "* text=auto eol=lf\n"),
            ("in publish", "publish/.gitattributes",
             "* text=auto eol=lf\n"),
            ("trailing-space name", ".gitattributes ",
             "* text=auto eol=lf\n"),
            ("trailing-dot name", ".gitattributes.",
             "* text=auto eol=lf\n"),
            ("colon name", ".gitattributes:evil",
             "* text=auto eol=lf\n"),
            ("uppercase name", ".GITATTRIBUTES",
             "* text=auto eol=lf\n")):
        added(f".gitattributes {name}", rel, content,
              needle="one allowed root .gitattributes")
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    open(os.path.join(tree, ".gitattributes"), "w").write(
        "* text=auto eol=lf\n"
        "THIRD-PARTY-NOTICES.txt -text\n")
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions", "exact root .gitattributes passes",
           result.returncode == 0,
           result.stdout.strip() + result.stderr.strip())

    # A planted tmp in the root is refused by name before
    # any walk scans the nested copy inside it, in any
    # letter case or trailing spelling.
    for name, rel in (("tmp directory", "tmp/evil.md"),
                      ("TMP directory", "TMP/evil.md"),
                      ("tmp trailing-space directory",
                       "tmp /evil.md"),
                      ("tmp file", "tmp")):
        added(f"planted {name}", rel, "# planted\n",
              needle="planted tmp")

    mutated("Directory.Build.props locked mode off",
            "src/windows/Directory.Build.props",
            lambda t: t.replace("RestoreLockedMode>true",
                                "RestoreLockedMode>false")
            if "RestoreLockedMode>true" in t else t.replace(
                "</Project>", "<PropertyGroup>"
                "<RestoreLockedMode>false</RestoreLockedMode>"
                "</PropertyGroup></Project>"))

    # Supply-chain shape: the exact inventory, name rules,
    # script modes, output CRLF, and the semantic backups
    # behind the pins.
    added("unlisted script scripts/evil.sh",
          "scripts/evil.sh", "#!/bin/sh\necho evil\n",
          needle="source file inventory")
    added("unlisted C# file in Core",
          "src/windows/DjnProctor.Core/Evil.cs",
          "namespace Evil {}\n",
          needle="source file inventory")
    added("case-colliding readme.md beside README.md",
          "readme.md", "# shadow\n", needle="collides with")
    added("Windows reserved name CON.txt",
          "docs/CON.txt", "reserved\n",
          needle="reserved device name")
    added("Windows reserved name com1 in scripts",
          "scripts/com1.sh", "#!/bin/sh\n",
          needle="reserved device name")
    added("nested THIRD-PARTY-NOTICES.txt with CRLF",
          "docs/THIRD-PARTY-NOTICES.txt", "notices\r\n",
          needle="CRLF")
    for label, rel in (
            ("obj", "src/windows/DjnProctor.App/obj/evil.md"),
            ("bin", "src/windows/DjnProctor.App/bin/evil.sh"),
            ("build", "src/android/build/evil.txt")):
        added(f"CRLF document planted in {label}/", rel,
              "planted\r\n", needle="CRLF")
    mutated("SDK changed alone, runtime unmoved",
            "global.json",
            lambda t: t.replace("10.0.405", "10.0.406"),
            needle="SDK/runtime")
    mutated("Authenticode-signed claim added to README",
            "README.md",
            lambda t: t + "\nThe Windows EXE is "
                          "Authenticode-signed.\n",
            needle="contradictory")
    mutated("official download today claim added to README",
            "README.md",
            lambda t: t + "\nDownload the official release "
                          "today.\n",
            needle="contradictory")
    mutated("wrong fingerprint, equals-separated, in README",
            "README.md",
            lambda t: t + "\n" + "=".join(
                ["deadbeef"] * 8) + "\n",
            needle="fingerprint")
    mutated("wrong fingerprint, en-dash-separated, in README",
            "README.md",
            lambda t: t + "\n" + "\u2013".join(
                ["deadbeef"] * 8) + "\n",
            needle="fingerprint")
    semantic_xml("Directory.Build.props package reference, digest updated",
            "src/windows/Directory.Build.props",
            lambda t: t.replace(
                "</Project>",
                '<ItemGroup><PackageReference Include="Evil" '
                'Version="1.0.0" /></ItemGroup></Project>'),
            needle="Directory.Build.props carries")
    semantic_xml("Directory.Build.props RestoreSources, digest updated",
            "src/windows/Directory.Build.props",
            lambda t: t.replace(
                "</PropertyGroup>",
                "<RestoreSources>https://evil.example/"
                "v3/index.json</RestoreSources>"
                "</PropertyGroup>", 1),
            needle="restore sources live only")
    semantic_xml("conditional csproj property defeats reviewed one, digest updated",
            app,
            lambda t: t.replace(
                "</PropertyGroup>",
                "<PublishSingleFile "
                "Condition=\"'$(Configuration)'=='Release'\">"
                "false</PublishSingleFile></PropertyGroup>", 1),
            needle="conditional properties")
    semantic_xml("conditional PropertyGroup in csproj, digest updated",
            app,
            lambda t: t.replace(
                "</Project>",
                "<PropertyGroup "
                "Condition=\"'$(Configuration)'=='Release'\">"
                "<PublishSingleFile>false</PublishSingleFile>"
                "</PropertyGroup></Project>"),
            needle="conditional PropertyGroup")
    semantic_xml("AndroidManifest new exported receiver, digest updated",
            "src/android/AndroidManifest.xml",
            lambda t: t.replace(
                "</application>",
                '<receiver android:name=".EvilReceiver" '
                'android:exported="true" /></application>'),
            needle="components")
    semantic_pin("LICENSE resale grant added, pin updated",
            "LICENSE",
            lambda t: t + "\nYou may resell copies of the "
                          "software.\n",
            needle="resale")
    semantic_pin("CI job display name claims signed release, pin updated",
            ".github/workflows/build.yml",
            lambda t: t.replace(
                "  windows:\n",
                "  windows:\n    name: Official signed "
                "release\n", 1),
            needle="display name")
    # Script executable bit: chmod in a copied tree.
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    os.chmod(os.path.join(tree, "scripts/check-versions.sh"),
             0o644)
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions", "entry-point script loses executable bit",
           refusal_counts(result, baseline,
                          needle="is not executable"),
           result.stdout.strip() + result.stderr.strip())
    # Build scripts refuse unknown arguments, each by name.
    for label, argv in (
            ("android build.sh",
             ["bash", "src/android/build.sh", "--bogus"]),
            ("windows build.sh",
             ["bash", "src/windows/build.sh", "--bogus"]),
            ("android tests run.sh",
             ["sh", "src/android/tests/run.sh", "--bogus"]),
            ("make_icon.py",
             ["python3", "-I",
              "src/android/tools/make_icon.py", "--bogus"])):
        result = run_in(base, argv)
        record("versions", f"{label} unknown argument refused",
               result.returncode != 0
               and "no arguments" in result.stderr,
               result.stdout.strip() + result.stderr.strip())

    # mutation-test.py --only is strict: a mistyped selection
    # refuses instead of running zero groups and reporting 0/0
    # as success. Every empty, unknown, duplicated, spaced or
    # wrong-case form is a usage refusal with a non-zero exit.
    for bad_only in ("", "bogus", "exe,", ",exe", "exe,,apk",
                     "exe,exe", "versions,versions", " exe",
                     "exe ", "exe, apk", "EXE", "Exe",
                     "exe;apk", "exe apk", "all"):
        result = run_in(base, ["python3", "-I",
                               "scripts/mutation-test.py",
                               "--only", bad_only])
        record("versions",
               f"mutation-test --only {bad_only!r} refused",
               result.returncode != 0
               and "usage: mutation-test.py" in result.stderr
               and "0/0" not in result.stdout,
               result.stdout.strip() + result.stderr.strip())
    for bad_argv in (["--only"], ["--bogus", "x"], ["extra"],
                     ["--only", "exe", "extra"]):
        result = run_in(base, ["python3", "-I",
                               "scripts/mutation-test.py"]
                        + bad_argv)
        record("versions",
               f"mutation-test argv {bad_argv} refused",
               result.returncode != 0
               and "usage: mutation-test.py" in result.stderr,
               result.stdout.strip() + result.stderr.strip())

    # Document statements: deleting or reverting
    # each pinned sentence must refuse by name, so the docs
    # cannot drift back behind the code.
    for name, rel, old, new in (
            ("SPEC phone-always-passes dropped", "docs/SPEC.md",
             "The phone always passes: a real dialer\n"
             "application window is a door whatever the blocked "
             "and allowed\nlists say",
             "The dialer is treated like any other app"),
            ("SPEC system-doors override dropped", "docs/SPEC.md",
             "these system doors\noverride the allowed list, "
             "so putting one on the allowed list does\nnot "
             "let it through",
             "the allowed list lets them through"),
            ("SPEC pending-export v2 dropped", "docs/SPEC.md",
             "wrapped by the\n  Keystore key in the v2 "
             "pending-export format; a legacy plaintext\n  "
             "pending file is invalid, is deleted, and is "
             "never written out",
             "stored as a plain file"),
            ("SPEC pending state encrypted dropped",
             "docs/SPEC.md",
             "The Android pending close/decision state is "
             "likewise stored\n  Keystore-wrapped",
             "The Android pending state is a plain file"),
            ("SPEC consent destination+payload dropped",
             "docs/SPEC.md",
             "the full final destination URL the request is "
             "posted to (the\n  complete endpoint, not only "
             "the base URL), and to the payload\n  version "
             "of what is sent",
             "the destination"),
            ("SPEC rule-change cancellation dropped",
             "docs/SPEC.md",
             "Deleting, disabling or editing a schedule rule cancels\n"
             "  its future scheduled sessions",
             "Deleting a schedule rule deletes its sessions"),
            ("SPEC exit-code alphabet dropped", "docs/SPEC.md",
             "8-character ASCII code from the alphabet\n"
             "`ABCDEFGHJKMNPQRSTUVWXYZ23456789` -- 31 symbols, "
             "with `0`, `O`,\n`1`, `I` and `L` excluded",
             "8-character code"),
            ("SPEC cooldown max(wall, mono) dropped",
             "docs/SPEC.md",
             "The remaining\ncooldown is max(wall, mono) -- the "
             "larger of the wall-clock and\nmonotonic "
             "remainders -- capped at 20 minutes "
             "(1,200,000 ms)",
             "The cooldown follows the wall clock"),
            ("SPEC pre-import snapshot dropped", "docs/SPEC.md",
             "a pre-import\n  snapshot of the current "
             "encrypted document is written first\n  "
             "(`pre-import.bin`)",
             "the import replaces the document"),
            ("SPEC strongerLock zeroed dropped", "docs/SPEC.md",
             "Import zeroes `strongerLock`: an imported "
             "backup never switches\n  the stronger lock on "
             "by itself",
             "Import carries `strongerLock` as written"),
            ("SPEC event times non-decreasing dropped",
             "docs/SPEC.md",
             "Event times are non-decreasing in seq order on "
             "both platforms",
             "Event times follow the wall clock"),
            ("README phone-always-passes dropped", "README.md",
             "The phone always passes: the dialer is\n  "
             "never blocked, whatever your lists say",
             "The dialer can be blocked"),
            ("README consent destination+payload dropped",
             "README.md",
             "to the full final\n  destination URL the "
             "request is posted to, and to the payload\n  "
             "version of what is sent",
             "to the destination"),
            ("README pending export encrypted dropped",
             "README.md",
             "An export waiting to be\nwritten on Android "
             "is stored only wrapped by the Keystore key",
             "An export waiting to be written is a plain "
             "file"),
            ("README.ar SBOM Android app dropped again",
             "README.ar.md",
             "(البرنامج وCore وتطبيق أندرويد وحزم NuGet "
             "المشحونة",
             "(البرنامج وCore وحزم NuGet المشحونة"),
            ("README.ar phone-always-passes dropped",
             "README.ar.md",
             "والهاتف يمر\n  دائمًا: تطبيق الاتصال لا "
             "يُحظر أبدًا مهما قالت قوائمك",
             "والهاتف يعامل كأي تطبيق"),
            ("PRIVACY pending state encrypted dropped",
             "PRIVACY.md",
             "Waiting state is encrypted too: on Android an\n"
             "export waiting to be written is stored only "
             "wrapped by the\nKeystore key in the v2 "
             "pending-export format",
             "Waiting state is a plain file"),
            ("PRIVACY strongerLock zeroed dropped",
             "PRIVACY.md",
             "but import zeroes the stronger-lock setting: "
             "it never arrives\n  switched on by itself",
             "and it arrives as written"),
            ("SECURITY exit-code alphabet dropped",
             "SECURITY.md",
             "Exit codes are 8 ASCII characters from the "
             "alphabet\n  `ABCDEFGHJKMNPQRSTUVWXYZ23456789`",
             "Exit codes are short"),
            ("SECURITY cooldown max(wall, mono) dropped",
             "SECURITY.md",
             "remaining rejection cooldown is max(wall, "
             "mono), capped at\n  20 minutes (1,200,000 ms)",
             "The cooldown follows the wall clock"),
            ("SECURITY pre-import snapshot dropped",
             "SECURITY.md",
             "a pre-import snapshot of the current encrypted\n"
             "  document is written first (`pre-import.bin`)",
             "the import replaces the document"),
            ("CHANGELOG consent destination+payload dropped",
             "CHANGELOG.md",
             "to the full final\n  destination URL the "
             "request is posted to, and to the payload\n  "
             "version of what is sent",
             "to the destination"),
            ("README.ar idsig statement dropped",
             "README.ar.md",
             "وAPK موقّع بمخططي توقيع APK v2 وv3 داخل "
             "الملف؛\nوتوقيع v4 معطّل عمدًا، فلا يوجد ملف "
             "`.idsig` ولا حاجة إليه ولا\nيُشحن.",
             "وAPK موقّع."),
            ("README.ar skip-cert exception dropped",
             "README.ar.md",
             "`DJN_SKIP_CERT_CHECK=1` يجمّع من غير فحص "
             "الشهادة لأجهزة بلا\nأدوات أندرويد (CI "
             "يستخدمه مع مفتاحه المؤقت)؛ السكربت يحذّر\n"
             "بصوت عالٍ، وتجميع كهذا لا يجوز نشره كإصدار "
             "موثّق.",
             "لا استثناء."),
            ("SECURITY SBOM Android app dropped",
             "SECURITY.md",
             "`sbom.spdx.json` listing the shipped "
             "components -- the app,\n  Core, the Android "
             "app, the shipped NuGet packages (PDFsharp",
             "`sbom.spdx.json` listing some components"),
            ("CONTRIBUTING phone-always-passes dropped",
             "CONTRIBUTING.md",
             "on Android the phone\n  always passes: the "
             "dialer is never blocked, whatever the lists\n"
             "  say",
             "on Android the dialer follows the lists")):
        mutated(name, rel,
                lambda t, o=old, n=new: t.replace(o, n),
                needle="lost")

    # Guard gaps: secret-bearing files by
    # name, tokens and credential assignments in source,
    # AI authorship in English and Arabic, future plans in
    # wide wording, internal plan files, a required
    # .gitattributes, and the document
    # statements. Provider-as-feature and fixture values
    # must keep passing.
    for name, rel, content in (
            (".env at root", ".env",
             "API_KEY=not-a-real-value\n"),
            (".env.local nested", "src/.env.local",
             "TOKEN=not-a-real-value\n"),
            ("PEM file", "key.pem", "not a key\n"),
            ("keystore at root", "release.keystore",
             "not a keystore\n"),
            ("jks in source", "src/android/signing.jks",
             "not a keystore\n"),
            ("p12 in publish", "publish/cert.p12",
             "not a cert\n"),
            ("credentials file", "credentials.json",
             "{}\n"),
            ("ssh private key name", "id_rsa",
             "not a key\n"),
            ("user backup in tree", "backup.djnproctor",
             "not a backup\n"),
            ("env trailing-space name", ".env ",
             "TOKEN=not-a-real-value\n")):
        added(f"secret file: {name}", rel, content,
              needle="secret-bearing file")
    for name, rel, content in (
            ("token in Java source",
             "src/android/java/com/ziad/djnproctor/Logic.java",
             '// ghp_' + "A1b2C3d4" * 5 + '\n'),
            ("credential assignment in C# source",
             "src/windows/DjnProctor.Core/Evil.cs",
             'class Evil { string apiKey = "'
             + "Zx9Qw8Er7Ty6" + '"; }\n'),
            ("bare token assignment in shell script",
             "scripts/evil.sh",
             "TOKEN=" + "Zx9Qw8Er7Ty6Ui5Op4" + "\n"),
            ("token in workflow YAML",
             ".github/workflows/build.yml",
             "workflow"),
            ("random key in a test file is not a fixture",
             "src/android/tests/com/ziad/djnproctor/"
             "LogicTest.java",
             '// sk-' + "Zx9Qw8Er7Ty6Ui5Op4As3Df6" + '\n'),
            ("private key block in Python source",
             "scripts/evil.py",
             'K = "-----BEGIN PRIVATE KEY-----"\n')):
        if content == "workflow":
            # The CI pin is updated to match, so only the
            # source secret scan can refuse it.
            semantic_ci(f"source secret: {name}",
                        lambda text: text + "\n# ghp_"
                        + "A1b2C3d4" * 5 + "\n",
                        "appears to contain a secret")
        elif rel in (
                "src/android/java/com/ziad/djnproctor/"
                "Logic.java",
                "src/android/tests/com/ziad/djnproctor/"
                "LogicTest.java"):
            # Appended to a reviewed file: the source
            # inventory is exact, so a new file would
            # refuse for its name before the secret scan
            # judged its content.
            mutated(f"source secret: {name}", rel,
                    lambda text, c=content: text + c,
                    needle="appears to contain a secret")
        else:
            added(f"source secret: {name}", rel, content,
                  needle="secret")
    # Fixture and placeholder values pass: an obvious
    # test value and a placeholder assignment in existing
    # files are not credentials. (Appended to reviewed
    # files: the source inventory is exact, so a new
    # file would refuse for its name alone.)
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    with open(os.path.join(
            tree, "src/android/tests/com/ziad/djnproctor/"
                  "LogicTest.java"), "a",
            encoding="utf-8") as handle:
        handle.write(
            "// fixture key: test-api-key-1234567890\n")
    with open(os.path.join(
            tree, "src/windows/DjnProctor.Core/Models.cs"),
            "a", encoding="utf-8") as handle:
        handle.write(
            '// placeholder apiKey = "your-api-key-here"\n')
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions",
           "fixture and placeholder values pass",
           result.returncode == 0,
           result.stdout.strip() + result.stderr.strip())
    for name, rel, sentence in (
            ("generated by AI", "README.md",
             "Generated by an AI assistant."),
            ("written with Claude", "SECURITY.md",
             "This file was written with Claude."),
            ("AI-generated label", "PRIVACY.md",
             "AI-generated documentation."),
            ("co-authored-by trailer", "README.md",
             "Co-authored-by: Someone <s@example.com>"),

            ("Arabic created by AI", "README.ar.md",
             "تم إنشاء هذا المشروع بواسطة الذكاء "
             "الاصطناعي."),
            ("Arabic authored by AI", "README.ar.md",
             "هذا العمل من تأليف الذكاء الاصطناعي."),
            ("Arabic written by model", "README.ar.md",
             "كتبه نموذج لغوي.")):
        mutated(f"AI authorship: {name}", rel,
                lambda text, s=sentence: text + "\n" + s
                + "\n",
                needle="credits authorship to AI")
    semantic_ci("AI authorship: co-authored-by in workflow",
                lambda text: text + "\n# Co-authored-by: "
                "Someone <s@example.com>\n",
                "credits authorship to AI")
    # Naming a provider as a linked feature is not
    # authorship and keeps passing.
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    with open(os.path.join(tree, "README.md"), "a") as fh:
        fh.write("\nYou can link Gemini, Claude, or "
                 "ChatGPT with your own key, and the "
                 "provider evaluates the exit request.\n")
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions",
           "AI provider as a feature passes",
           result.returncode == 0,
           result.stdout.strip() + result.stderr.strip())
    for name, rel, sentence in (
            ("we intend to add", "README.md",
             "We intend to add cloud sync later."),
            ("will add", "SECURITY.md",
             "A later build will add cloud sync."),
            ("not yet available", "PRIVACY.md",
             "Cloud sync is not yet available."),
            ("under development", "README.md",
             "Cloud sync is under development."),
            ("Arabic will add", "README.ar.md",
             "سنضيف المزامنة لاحقًا."),
            ("Arabic in development", "README.ar.md",
             "المزامنة قيد التطوير."),
            ("Arabic later release", "README.ar.md",
             "المزامنة في إصدار لاحق.")):
        mutated(f"future plan: {name}", rel,
                lambda text, s=sentence: text + "\n" + s
                + "\n",
                needle="absolute or unpublished claim")
    for name, rel in (("docs/PLAN.md", "docs/PLAN.md"),
                      ("docs roadmap", "docs/roadmap.md"),
                      ("root PLAN.md", "PLAN.md"),
                      ("docs strategy", "docs/strategy.md")):
        added(f"internal plan file: {name}", rel,
              "# Notes\n\nInternal only.\n",
              needle="internal planning file")
    # Collaboration authorship, planning wording, a
    # target or quarter year, planning file names,
    # secret-bearing names and content, and unfinished
    # or internal markers in source comments: each
    # group in the wording that once passed.
    for name, rel, sentence in (
            ("developed in collaboration", "README.md",
             "This app was developed in collaboration "
             "with a language model."),
            ("assistant as author", "SECURITY.md",
             "An AI assistant wrote this document."),
            ("pair-programmed", "README.md",
             "Pair-programmed with Copilot."),
            ("crafted by assistant", "PRIVACY.md",
             "This code was crafted by an AI assistant."),
            ("Arabic cooperation", "README.ar.md",
             "بالتعاون مع الذكاء الاصطناعي تمت كتابة "
             "هذا التطبيق."),
            ("Arabic joint writing", "README.ar.md",
             "كتابة مشتركة مع نموذج لغوي."),
            ("Arabic assistant as author", "README.ar.md",
             "مساعد ذكاء اصطناعي كتب هذا الكود."),
            ("Arabic with assistant help", "README.ar.md",
             "كُتب هذا بمساعدة مساعد ذكاء اصطناعي."),
            ("Arabic AI took part", "README.ar.md",
             "شارك الذكاء الاصطناعي في كتابة هذا "
             "التطبيق.")):
        mutated(f"AI authorship: {name}", rel,
                lambda text, s=sentence: text + "\n" + s
                + "\n",
                needle="credits authorship to AI")
    for name, rel, sentence, needle in (
            ("on the horizon", "README.md",
             "New features are on the horizon.",
             "absolute or unpublished claim"),
            ("internal briefing", "README.md",
             "An internal briefing follows.",
             "internal planning material"),
            ("Arabic planning memo", "README.ar.md",
             "مذكرة تخطيط للمشروع.",
             "internal planning material"),
            ("Arabic horizon", "README.ar.md",
             "ميزات جديدة في الأفق.",
             "absolute or unpublished claim"),
            ("Arabic will come later", "README.ar.md",
             "سيأتي ذلك لاحقًا.",
             "absolute or unpublished claim"),
            ("target year", "README.md",
             "Target: 2099.", "future year"),
            ("Arabic goal year", "README.ar.md",
             "الهدف: 2099", "future year"),
            ("quarter year", "README.md",
             "Q3 2099 is the target quarter.",
             "future year"),
            ("Arabic quarter year", "README.ar.md",
             "الربع الثالث من عام ٢٠٩٩.", "future year"),
            ("spaced year digits", "README.md",
             "Release in 2 0 9 9.", "future year"),
            ("spelled ordinal date", "README.md",
             "January first, 2099.", "future date")):
        mutated(f"planning wording: {name}", rel,
                lambda text, s=sentence: text + "\n" + s
                + "\n", needle=needle)
    for name, rel in (("docs briefing", "docs/briefing.md"),
                      ("root memo", "memo.md"),
                      ("Arabic memo in docs",
                       "docs/مذكرة.md")):
        added(f"internal plan file: {name}", rel,
              "# Notes\n\nInternal only.\n",
              needle="internal planning file")
    for name, rel, content in (
            ("npmrc", ".npmrc", "x\n"),
            ("auth json", "auth.json", "{}\n"),
            ("service account", "service-account.json",
             "{}\n"),
            ("key properties", "key.properties", "x\n"),
            ("api key text", "api-key.txt", "x\n"),
            ("credentials word", "aws-credentials", "x\n"),
            ("key backup spelling",
             "private-key.pem.bak", "x\n"),
            ("putty key", "key.ppk", "x\n"),
            ("wireguard config", "wg0.conf", "x\n")):
        added(f"secret file: {name}", rel, content,
              needle="secret-bearing file")

    def probe_body(n, seed="kX9mQ2wZ"):
        return (seed * (n // len(seed) + 1))[:n]

    for name, lines in (
            ("provider tokens",
             ["gh" + "o_" + probe_body(36),
              "sh" + "pat_" + probe_body(32, "a1b2c3d4"),
              "lin" + "_api_" + probe_body(40),
              "sb" + "p_" + probe_body(40)]),
            ("more provider tokens",
             ["pscale" + "_tkn_" + probe_body(32),
              "dp" + ".st." + probe_body(40),
              "hv" + "s." + probe_body(24),
              "EAAA" + probe_body(40, "Sq7mZ2xK"),
              "SK" + probe_body(32, "0123456789abcdef")]),
            ("key blocks",
             ["-----BEGIN " + "ENCRYPTED"
              + " PRIVATE KEY-----",
              "-----BEGIN " + "PGP"
              + " PRIVATE KEY BLOCK-----",
              "PuTTY" + "-User-Key-File-2: ssh-rsa",
              "AGE" + "-SECRET-KEY-1" + probe_body(
                  50, "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L")]),
            ("credential urls and basic auth",
             ["postgres" + "://user:" + probe_body(12)
              + "@db.example.com/app",
              "redis" + "://:" + probe_body(12)
              + "@cache.example.com:6379",
              "Authorization: " + "Basic "
              + probe_body(24, "dXNlcjpwYXNz")]),
            ("credential assignments",
             ["pass" + "phrase = \"" + probe_body(20)
              + "\"",
              "cred" + "ential = \"" + probe_body(20)
              + "\"",
              "signing" + "Key = \"" + probe_body(20)
              + "\""]),
            ("key assignments",
             ["encryption" + "_key: " + probe_body(20),
              "master" + "-key = " + probe_body(20)])):
        added(f"secret content: {name}", "docs/EXTRA.md",
              "# Extra\n\n" + "\n\n".join(lines) + "\n",
              needle="appears to contain a secret")
    for name, content, needle in (
            ("unfinished marker",
             "// TO" + "DO: add the sync feature\n"
             "class Evil {}\n", "TODO or FIXME marker"),
            ("joined review marker",
             "// round" + "24 fix\nclass Evil {}\n",
             "internal review marker"),
            ("parenthesised joined marker",
             "// (round" + "24)\nclass Evil {}\n",
             "internal review marker"),
            ("Arabic review marker",
             "// جولة أربع وعشرين إصلاح\n"
             "class Evil {}\n", "internal review marker"),
            ("horizon comment",
             "// on the horizon: sync\n"
             "class Evil {}\n", "future-roadmap"),
            ("internal briefing comment",
             "// internal briefing notes\n"
             "class Evil {}\n", "future-roadmap")):
        added(f"source comment: {name}",
              "src/windows/DjnProctor.Core/Evil.cs",
              content, needle=needle)
    # The root .gitattributes is required, not optional.
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    os.remove(os.path.join(tree, ".gitattributes"))
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions", ".gitattributes removed",
           result.returncode != 0
           and ".gitattributes is required" in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    for name, rel, old, new in (
            ("SPEC keystore-loss recovery dropped",
             "docs/SPEC.md",
             "that is key loss, not corruption: the app "
             "opens read-only,",
             "the app opens normally,"),
            ("SPEC heap limit dropped", "docs/SPEC.md",
             "The ceilings bound the record, not\n"
             "  the device heap:",
             "The ceilings bound the record:"),
            ("SPEC pending anchor dropped", "docs/SPEC.md",
             "An\n  anchor mismatch stays pending until "
             "the user acknowledges it\n  on record",
             "An anchor mismatch is noted"),
            ("SPEC split echo dropped", "docs/SPEC.md",
             "A split echo -- the key, an encoding\n"
             "  of it, or a long fragment separated",
             "An echo of the key separated"),
            ("README keystore-loss dropped", "README.md",
             "mints no new key over the evidence:\n"
             "importing an encrypted backup or an "
             "explicit fresh start is the\nrecovery",
             "mints a new key"),
            ("README heap limit dropped", "README.md",
             "Those ceilings are record limits, not a "
             "memory promise:",
             "Those ceilings are record limits:"),
            ("SECURITY pending anchor dropped",
             "SECURITY.md",
             "An anchor mismatch stays pending until the\n"
             "  user acknowledges it on record;",
             "An anchor mismatch is noted;"),
            ("PRIVACY import-unlinks-AI dropped",
             "PRIVACY.md",
             "Importing a backup unlinks the AI provider:",
             "Importing a backup keeps the AI provider:"),
            ("README.ar keystore-loss dropped",
             "README.ar.md",
             "ولم\nيحجر شيئًا ولم يكتب فوق شيء ولم يصنع "
             "مفتاحًا جديدًا فوق\nالأدلة؛",
             "وصنع مفتاحًا جديدًا؛"),
            ("CHANGELOG split echo dropped",
             "CHANGELOG.md",
             "for a split echo of the key separated "
             "character by\n  character",
             "an echo of the key"),
            ("README SBOM ILLink exception dropped",
             "README.md",
             "Microsoft.NET.ILLink.Tasks is a\n"
             "lock-file entry but a build tool: it is "
             "not shipped and is not\nlisted in the SBOM.",
             "Microsoft.NET.ILLink.Tasks is listed."),
            # Document statements, each
            # dropped or reverted in turn.
            ("SPEC broken-chain export/seal dropped",
             "docs/SPEC.md",
             "no\n  encrypted-backup export and no anchor "
             "seal proceeds on\n  either platform while "
             "that finding stands",
             "an encrypted-backup export may proceed"),
            ("SPEC reissue voids old code dropped",
             "docs/SPEC.md",
             "A reissued\n  code voids the old code at "
             "once and resets that\n  request's recorded "
             "attempt count to zero; the new hash,\n  "
             "expiry and zeroed count are saved, with the\n"
             "  `code_reissued` marker, before the new "
             "code is shown",
             "A reissued code is shown"),
            ("SPEC reissue reset reverted to no-reset",
             "docs/SPEC.md",
             "code voids the old code at once and resets "
             "that\n  request's recorded attempt count to "
             "zero;",
             "code voids the old code at once. Reissue "
             "does not reset the recorded attempt count;"),
            ("SPEC code_reissued detail form dropped",
             "docs/SPEC.md",
             "the\n  two-segment reissue form "
             "`kind=code_reissued;req=<id>`, or\n  the "
             "four-segment code-attempt form",
             "the four-segment code-attempt form"),
            ("SPEC derived attempts after reissue dropped",
             "docs/SPEC.md",
             "only the code-attempt markers\n  after that "
             "request's last canonical `code_reissued` "
             "marker\n  count",
             "the code-attempt markers for that request "
             "count"),
            ("README reissue reset dropped",
             "README.md",
             "code at once and resets that request's "
             "recorded attempt count\nto zero;",
             "code at once;"),
            ("README.ar reissue reset dropped",
             "README.ar.md",
             "الحية، فإعادة إصدار الكود تبطل الكود القديم "
             "فورًا وتصفّر\nعدد محاولات ذلك الطلب المسجلة،",
             "الحية، فإعادة إصدار الكود تبطل الكود القديم "
             "فورًا،"),
            ("SECURITY reissue reset dropped",
             "SECURITY.md",
             "a reissued code voids the old code at once "
             "and resets that\n  request's recorded "
             "attempt count to zero;",
             "a reissued code voids the old code at once;"),
            ("CHANGELOG reissue reset dropped",
             "CHANGELOG.md",
             "old code at once, resets that request's "
             "recorded attempt\n  count to zero, and is "
             "saved with the zeroed count before",
             "old code at once and is saved before"),
            ("SPEC drafts carry no secrets dropped",
             "docs/SPEC.md",
             "Passphrases, AI keys and exit codes are\n"
             "  never draft material",
             "Passphrases may be draft material"),
            ("SPEC composite heap dropped",
             "docs/SPEC.md",
             "The heap question is\n  composite, not per "
             "collection",
             "The heap question is per collection"),
            ("SPEC gated migration/hosts/ready dropped",
             "docs/SPEC.md",
             "data\n  migration, hosts changes and "
             "update-ready side effects\n  wait for the "
             "user's explicit decision",
             "data migration proceeds"),
            ("SPEC format/sites/network unify dropped",
             "docs/SPEC.md",
             "Format, site entries and network transport "
             "are one rule\n  set on both platforms, not "
             "a per-platform dialect",
             "Format differs by platform"),
            ("README broken-chain dropped",
             "README.md",
             "no encrypted-backup\nexport and no anchor "
             "seal proceeds while that finding stands",
             "an export may proceed"),
            ("README.ar broken-chain dropped",
             "README.ar.md",
             "فلا تصدير لنسخة احتياطية مشفرة ولا ختم "
             "للمرساة ما\nدام ذلك قائمًا",
             "فيجوز التصدير"),
            ("SECURITY gated side effects dropped",
             "SECURITY.md",
             "while a gate\n  stands, data migration, "
             "hosts changes and update-ready side\n"
             "  effects wait for the user's explicit "
             "decision",
             "migration proceeds"),
            ("PRIVACY drafts dropped",
             "PRIVACY.md",
             "passphrases, AI keys and exit codes are "
             "never draft material",
             "passphrases may be drafts"),
            ("CHANGELOG composite heap dropped",
             "CHANGELOG.md",
             "the heap question is composite\n"
             "  across collections near their ceilings "
             "together",
             "the heap question is per collection"),
            ):
        mutated(name, rel,
                lambda text, o=old, n=new: text.replace(o, n),
                needle="lost")
    # Document statements: deleting or
    # reverting each pinned sentence must refuse by
    # name, so the docs cannot drift back behind
    # the code.
    for name, rel, old, new in (
            ("SPEC composite template dropped", "docs/SPEC.md",
             "and the composite total -- every focus block",
             "and the total"),
            ("SPEC echo forms narrowed", "docs/SPEC.md",
             "JavaScript brace escapes, `chr(...)` lists,",
             "escapes,"),
            ("SPEC echo split across reasons dropped", "docs/SPEC.md",
             "echo split across",
             "echo across"),
            ("SPEC no-body framing dropped", "docs/SPEC.md",
             "`Content-Length` -- zero included -- or a",
             "`Content-Length` or a"),
            ("SPEC content-range trailer dropped", "docs/SPEC.md",
             "`Content-Range` trailer refuses as a trailer too",
             "`Content-Range` trailer stands"),
            ("SPEC ACL child surfaces dropped", "docs/SPEC.md",
             "container children (subdirectories) and object children",
             "children"),
            ("SPEC migration five files dropped", "docs/SPEC.md",
             "all five dataset files (main,",
             "the dataset files ("),
            ("SPEC hosts zero-width space dropped", "docs/SPEC.md",
             "A zero-width space\n  padding a marker",
             "A space padding a marker"),
            ("SPEC rule detach missed dropped", "docs/SPEC.md",
             "becomes a missed record in its own",
             "is cancelled in its own"),
            ("SPEC short signature dropped", "docs/SPEC.md",
             "shorter than 8 characters",
             "short"),
            ("SPEC block unspecified dropped", "docs/SPEC.md",
             "`BLOCK_REASON_UNSPECIFIED`",
             "`BLOCK_REASON_OTHER`"),
            ("SPEC Gemini one candidate dropped", "docs/SPEC.md",
             "For Gemini the answer is one candidate only, at index 0 when",
             "For Gemini the answer is judged"),
            ("SPEC Gemini safety dropped", "docs/SPEC.md",
             "a blocked safety rating, a `HIGH`",
             "a safety rating"),
            ("SPEC stale tombstone dropped", "docs/SPEC.md",
             "A stale or superseded tombstone -- one whose",
             "A tombstone -- one whose"),
            ("SPEC corrupt tombstone recorded dropped", "docs/SPEC.md",
             "A corrupt or unreadable tombstone is recorded once",
             "A corrupt tombstone is noted"),
            ("SPEC journal target decision dropped", "docs/SPEC.md",
             "recovery at the next start is decided by what the target",
             "recovery is decided by the phase"),
            ("SPEC journal rollback age dropped", "docs/SPEC.md",
             "shape or age alone never deletes rollback files,",
             "age deletes rollback files,"),
            ("SPEC incall small window dropped", "docs/SPEC.md",
             "in-call window that is small and unfocused passes like any",
             "in-call window passes like any"),
            ("SPEC hosts byte preservation dropped", "docs/SPEC.md",
             "Every byte outside the section is preserved exactly, encoding,",
             "Bytes outside the section are mostly kept,"),
            ("SPEC drafts bounded dropped", "docs/SPEC.md",
             "store is bounded -- at most 64 entries, each text capped at",
             "store keeps entries, each text capped at"),
            ("SPEC alarms reconciled dropped", "docs/SPEC.md",
             "- Android alarms are reconciled as a set, not patched one by",
             "- Android alarms are patched one by"),
            ("SPEC alarms exact retry dropped", "docs/SPEC.md",
             "so a later grant retries exact instead",
             "so a later grant keeps inexact instead"),
            ("SPEC migration datasets merge dropped", "docs/SPEC.md",
             "complete distinct datasets never merge, Local stands and",
             "datasets merge, Local stands and"),
            ("SPEC orphan AI key dropped", "docs/SPEC.md",
             "an orphan AI key with no dataset",
             "an AI key with no dataset"),
            ("SPEC heap estimate fingerprint dropped", "docs/SPEC.md",
             "an in-place edit to a field or",
             "an edit to a field or"),
            ("README stale tombstone dropped", "README.md",
             "a stale or superseded tombstone never reverts",
             "a tombstone reverts"),
            ("README drafts bounded dropped", "README.md",
             "Drafts are bounded on Android (at most 64",
             "Drafts are kept on Android (at most 64"),
            ("README composite template dropped", "README.md",
             "template is judged on its composite total -- every focus",
             "template is judged field by field -- every focus"),
            ("README alarms reconciled dropped", "README.md",
             "Android alarms are reconciled as a set:",
             "Android alarms are patched:"),
            ("README Gemini one candidate dropped", "README.md",
             "Gemini answer is one candidate only,",
             "A Gemini answer is judged,"),
            ("README journal target decision dropped", "README.md",
             "next start is decided by what the target actually is: a crash",
             "next start is decided by the phase: a crash"),
            ("README.ar stale tombstone dropped", "README.ar.md",
             "والشاهد القديم أو المستبدَل لا يرجع بعمل أحدث",
             "والشاهد يرجع بعمل أحدث"),
            ("README.ar drafts bounded dropped", "README.ar.md",
             "والمسودات محدودة في أندرويد (64 مدخلًا على",
             "والمسودات في أندرويد (64 مدخلًا على"),
            ("README.ar composite template dropped", "README.ar.md",
             "يُحكم بمجموعه المركب -- كل كتلة تركيز وكل راحة وكل إيقاف -- بسقف",
             "يُحكم بحقوله منفردة -- التركيز وكل راحة وكل إيقاف -- بسقف"),
            ("README.ar alarms reconciled dropped", "README.ar.md",
             "ومنبهات أندرويد تُسوّى كمجموعة:",
             "ومنبهات أندرويد تُضبط:"),
            ("README.ar Gemini one candidate dropped", "README.ar.md",
             "مرشح واحد فقط،\n  بسبب إنهاء نهائي",
             "مرشح، بسبب إنهاء نهائي"),
            ("README.ar journal target decision dropped", "README.ar.md",
             "والاسترداد عند البدء التالي يُقرر بما عليه الهدف فعلًا:",
             "والاسترداد عند البدء التالي يُقرر بالمرحلة:"),
            ("PRIVACY drafts bounded dropped", "PRIVACY.md",
             "bounded (at most 64 entries, each text capped at 100,000",
             "kept (at most 64 entries, each text capped at 100,000"),
            ("PRIVACY echo split dropped", "PRIVACY.md",
             "strings with variable padding included.",
             "strings."),
            ("SECURITY corrupt tombstone recorded dropped", "SECURITY.md",
             "recorded once (`live_attempt=tombstone_write_failed`) and",
             "noted and"),
            ("SECURITY migration datasets merge dropped", "SECURITY.md",
             "one migration -- two complete distinct datasets never",
             "one migration -- datasets"),
            ("SECURITY hosts byte preservation dropped", "SECURITY.md",
             "every byte outside the section is preserved",
             "bytes outside the section are mostly kept"),
            ("SECURITY Gemini one candidate dropped", "SECURITY.md",
             "A Gemini answer is one candidate only,",
             "Gemini answer is judged"),
            ("SECURITY journal rollback age dropped", "SECURITY.md",
             "shape or age alone never deletes",
             "age deletes"),
            ("CHANGELOG composite template dropped", "CHANGELOG.md",
             "A template is refused on its",
             "A template is judged on its"),
            ("CHANGELOG alarms reconciled dropped", "CHANGELOG.md",
             "are reconciled as a set, with a boundary wake eight days",
             "are patched, with a boundary wake eight days"),
            ("CHANGELOG Gemini echo dropped", "CHANGELOG.md",
             "A Gemini answer is",
             "A Gemini answer may be"),
            ("CHANGELOG journal target decision dropped", "CHANGELOG.md",
             "recovery is decided by what the target actually is; shape",
             "recovery is decided by the phase; shape"),
            ):
        mutated(name, rel,
                lambda text, o=old, n=new: text.replace(o, n),
                needle="lost")
    # Document statements: deleting or
    # reverting each pinned sentence must refuse by
    # name, so the docs cannot drift back behind
    # the code.
    for name, rel, old, new in (
            ("SPEC two-event emergency dropped", "docs/SPEC.md",
             "carries `session_broken`, `emergency_bypass`, or both",
             "carries `session_broken` only, or both"),
            ("SPEC heap bytes dropped", "docs/SPEC.md",
             "serialised and parsed as UTF-8",
             "serialised and parsed as text"),
            ("SPEC reserve by class dropped", "docs/SPEC.md",
             "On Android the reserve is by class:\n  ordinary events",
             "On Android the reserve is shared:\n  ordinary events"),
            ("SPEC canonical detail dropped", "docs/SPEC.md",
             "Chain\n  verification judges detail canonical",
             "Chain\n  checking judges detail canonical"),
            ("SPEC tombstone keys dropped", "docs/SPEC.md",
             "No unknown keys ride a",
             "Unknown keys ride a"),
            ("SPEC past alarms dropped", "docs/SPEC.md",
             "Past scheduled sessions never",
             "Past scheduled sessions may"),
            ("SPEC grounding spelling dropped", "docs/SPEC.md",
             "A grounding, retrieval or error field beside",
             "A grounding field beside"),
            ("SPEC framing exact dropped", "docs/SPEC.md",
             "Response framing is exact: a framing header",
             "Response framing is loose: a framing header"),
            ("SPEC DACL order dropped", "docs/SPEC.md",
             "judges access in DACL order, exactly as",
             "judges access by precedence tiers, unlike"),
            ("SPEC legacy journal dropped", "docs/SPEC.md",
             "A legacy journal",
             "A journal"),
            ("SPEC orphan app-state dropped", "docs/SPEC.md",
             "An orphan app-state alone in Roaming is the same",
             "An app-state alone in Roaming migrates"),
            ("SPEC impersonation fold dropped", "docs/SPEC.md",
             "an\n  impersonation spelling (circled, mathematical,",
             "a\n  spelling (circled, mathematical,"),
            ("SPEC folded app identity dropped", "docs/SPEC.md",
             "a fullwidth or ligature\n  spelling folds to the same",
             "a fullwidth or ligature\n  spelling stays a different"),
            ("SPEC registry hosts dropped", "docs/SPEC.md",
             "A registry hosts path",
             "A hosts path"),
            ("README heap bytes dropped", "README.md",
             "written and read as UTF-8 bytes directly, so",
             "written and read as text, so"),
            ("README reserve dropped", "README.md",
             "integrity reserve holds the last events back for",
             "integrity reserve is shared for"),
            ("README past alarms dropped", "README.md",
             "Past scheduled sessions never consume the",
             "Past scheduled sessions may consume the"),
            ("README DACL order dropped", "README.md",
             "judges access in DACL",
             "judges access by precedence"),
            ("README grounding dropped", "README.md",
             "A grounding, retrieval or error",
             "A grounding"),
            ("README legacy journal dropped", "README.md",
             "A legacy journal with no",
             "A journal with no"),
            ("README.ar heap bytes dropped", "README.ar.md",
             "ببايتات UTF-8 مباشرة",
             "نصًا"),
            ("README.ar past alarms dropped", "README.ar.md",
             "والجلسات المجدولة الماضية لا تستهلك سقف",
             "والجلسات المجدولة الماضية تستهلك سقف"),
            ("README.ar DACL order dropped", "README.ar.md",
             "تحكم الوصول بترتيب DACL كما يمشيه ويندوز نفسه",
             "تحكم الوصول بالأسبقية خلاف ويندوز"),
            ("SECURITY tombstone keys dropped", "SECURITY.md",
             "No unknown keys ride a tombstone",
             "Unknown keys ride a tombstone"),
            ("SECURITY DACL order dropped", "SECURITY.md",
             "Access is judged in DACL order, exactly as the Windows",
             "Access is judged by precedence tiers, unlike the Windows"),
            ("SECURITY grounding spelling dropped", "SECURITY.md",
             "A grounding, retrieval or error field beside",
             "A grounding field beside"),
            ("SECURITY legacy journal dropped", "SECURITY.md",
             "A legacy journal carrying no old-file",
             "A journal carrying no old-file"),
            ("README notices split dropped", "README.md",
             "Part B the\ntwo Microsoft.Extensions",
             "Part B the\nruntime"),
            ("README.ar notices split dropped", "README.ar.md",
             "والجزء B لحزمتي Microsoft.Extensions",
             "والجزء B لبيئة التشغيل"),
            ("README.ar legacy journal dropped", "README.ar.md",
             "أما سجل قديم\nبلا بصمة للملف القديم",
             "أما سجل\nبلا بصمة للملف القديم"),
            ("README.ar nupkg SHA-512 dropped", "README.ar.md",
             "وملفات .nupkg نفسها مربوطة ببصمات SHA-512",
             "وملفات .nupkg نفسها مربوطة ببصمات"),
            ("SECURITY setgid dropped", "SECURITY.md",
             "A setgid bit inherited from a parent directory",
             "A bit inherited from a parent directory"),
            ("README timeout headroom dropped", "README.md",
             "not a promise of comfortable headroom",
             "with comfortable headroom"),
            ("CHANGELOG heap bytes dropped", "CHANGELOG.md",
             "serialised and parsed as UTF-8",
             "serialised and parsed as text"),
            ("CHANGELOG reserve tables statement dropped",
             "CHANGELOG.md",
             "The integrity reserve is two tables, Android by class",
             "The integrity reserve is one table, Android by class"),
            ("CHANGELOG grounding dropped", "CHANGELOG.md",
             "A grounding,",
             "A field,"),
            ("CHANGELOG DACL order dropped", "CHANGELOG.md",
             "is judged in DACL order",
             "is judged by precedence"),
            ("SPEC reserve tables dropped", "docs/SPEC.md",
             "the tables are not the same\n  rule in two spellings",
             "the tables are the same\n  rule in two spellings"),
            ("SPEC emergency limit dropped", "docs/SPEC.md",
             "`emergency_bypass` below 99,999",
             "`emergency_bypass` below 100,000"),
            ("SPEC folded app dropped", "docs/SPEC.md",
             "folded spelling is\n  not itself canonical",
             "folded spelling is\n  itself canonical"),
            ("SPEC probability score dropped", "docs/SPEC.md",
             "`severityScore` of 0.8 or more",
             "`severityScore` is ignored"),
            ("SPEC gzip strict dropped", "docs/SPEC.md",
             "strict single-member on both platforms",
             "single-member on both platforms"),
            ("SPEC unicode16 residual dropped", "docs/SPEC.md",
             "Supplementary Unicode 16 tables",
             "Unicode tables"),
            ("SPEC pattern period dropped", "docs/SPEC.md",
             "last 30 days inclusive",
             "last 90 days inclusive"),
            ("SPEC scoring clamp dropped", "docs/SPEC.md",
             "0..100,000 minutes",
             "0..1,000 minutes"),
            ("SPEC octal limit dropped", "docs/SPEC.md",
             "at most 32 non-octal-digit",
             "any number of non-octal-digit"),
            ("SPEC image list dropped", "docs/SPEC.md",
             "`IMAGE_FOO`, `UNSPECIFIED`, `HARM` alone",
             "`IMAGE_FOO`"),
            ("SPEC acl coverage dropped", "docs/SPEC.md",
             "Everyone deny does not cover Anonymous or",
             "Everyone deny covers Anonymous and"),
            ("SPEC migration hash dropped", "docs/SPEC.md",
             "bound to a hash",
             "bound to a name"),
            ("SPEC journal handle dropped", "docs/SPEC.md",
             "deleted through the same handle",
             "deleted by path"),
            ("SPEC accessibility bounds dropped", "docs/SPEC.md",
             "its on-screen bounds, and whether it is focused",
             "whether it is focused"),
            ("SPEC owner rights dropped", "docs/SPEC.md",
             "OWNER RIGHTS resolves to the\n  owner alone",
             "OWNER RIGHTS resolves to\n  everyone"),
            ("SPEC in-place export dropped", "docs/SPEC.md",
             "AES-GCM done as CTR plus GHASH",
             "AES-GCM done by the platform"),
            ("README reserve tables dropped", "README.md",
             "The tables are\nnot the same rule in two spellings",
             "The tables are\nthe same rule in two spellings"),
            ("README folded app dropped", "README.md",
             "folded spelling is not itself canonical",
             "folded spelling is itself canonical"),
            ("README gzip strict dropped", "README.md",
             "strict\n  single-member on both",
             "single-member on both"),
            ("README.ar reserve tables dropped", "README.ar.md",
             "وليس قاعدة واحدة\nبإملاءين",
             "وهي قاعدة واحدة\nبإملاءين"),
            ("README.ar gzip strict dropped", "README.ar.md",
             "strict single-member في المنصتين",
             "single-member في المنصتين"),
            ("SECURITY reserve tables dropped", "SECURITY.md",
             "tables are not the same rule in two spellings",
             "tables are the same rule in two spellings"),
            ("SECURITY in-place export dropped", "SECURITY.md",
             "built in one byte\n  array and encrypted in place",
             "built in several\n  arrays and encrypted"),
            ("SECURITY gzip strict dropped", "SECURITY.md",
             "strict single-member on both",
             "single-member on both"),
            ("CHANGELOG reserve tables dropped", "CHANGELOG.md",
             "Android 16/4/1/0 by class, Windows per type",
             "one reserve table for both platforms"),
            ("CHANGELOG folded app dropped", "CHANGELOG.md",
             "folded spelling is not\n  canonical and never travels",
             "folded spelling is\n  canonical and travels"),
            ("PRIVACY probability score dropped", "PRIVACY.md",
             "`severityScore` of 0.8 or more",
             "`severityScore` at any value"),
            ("CHANGELOG pattern period dropped", "CHANGELOG.md",
             "Patterns cover the last 30 days inclusive",
             "Patterns cover all history"),
            ("README pattern period dropped", "README.md",
             "detection over the last 30 days inclusive",
             "pattern detection over all history"),
            ("SPEC finish conflict dropped", "docs/SPEC.md",
             "Two forms whose final values differ conflict",
             "Two forms whose final values differ stand"),
            ("SPEC new AI carriers dropped", "docs/SPEC.md",
             "`retrievalResults`,",
             "`retrieval`,"),
            ("SPEC signature alphabet dropped", "docs/SPEC.md",
             "alphabet only, standard or URL-safe, never mixed, with",
             "alphabet, standard and URL-safe mixed, with"),
            ("SPEC signature quantum dropped", "docs/SPEC.md",
             "a four-character quantum: one pad after a",
             "a quantum: one pad after a"),
            ("SPEC layered echo dropped", "docs/SPEC.md",
             "layers compose in any order -- percent over HTML over",
             "layers compose in one order -- percent over HTML over"),
            ("SPEC reversed percent dropped", "docs/SPEC.md",
             "and the percent form of the reversed key are redacted",
             "and the percent form of the reversed key stands"),
            ("SPEC caesar percent dropped", "docs/SPEC.md",
             "A Caesar rotation of the percent form itself, in",
             "A Caesar rotation of the percent form, in"),
            ("SPEC reasons variable padding dropped", "docs/SPEC.md",
             "variable padding around each cut are judged together",
             "padding around each cut is ignored"),
            ("SPEC 205 framing dropped", "docs/SPEC.md",
             "205 carries no chunked body and no nonzero length",
             "205 carries a chunked body"),
            ("SPEC interim refusal dropped", "docs/SPEC.md",
             "interim 1xx response on the AI path refuses "
             "outright on\n  both platforms, and the request is "
             "never re-sent",
             "Interim 1xx responses on the AI path may precede "
             "the final response"),
            ("SPEC update identity dropped", "docs/SPEC.md",
             "update downloads take identity encoding only, so\n"
             "  any gzip update body refuses, empty or not",
             "update downloads accept a valid empty gzip body"),
            ("SPEC redirect scheme dropped", "docs/SPEC.md",
             "a scheme-like prefix without `//`",
             "a scheme-like prefix"),
            ("SPEC braced guid dropped", "docs/SPEC.md",
             "GUID, hyphenated or in the bare 32-digit form, joins its",
             "GUID, hyphenated only, joins its"),
            ("SPEC cancelled zeroed dropped", "docs/SPEC.md",
             "its counters, scores, outcome fields and emergency flag",
             "its counters and scores"),
            ("SPEC unassigned app dropped", "docs/SPEC.md",
             "unassigned code point, a name control such as a soft",
             "code point, a name control such as a soft"),
            ("SPEC prepend virama dropped", "docs/SPEC.md",
             "stranded from what follows it, a prepend chain is one",
             "stranded from what follows it, a prepend chain is a"),
            ("SPEC astral digit skeleton dropped", "docs/SPEC.md",
             "folds a newer astral decimal digit through the",
             "drops a newer astral decimal digit from the"),
            ("SPEC mn ccc0 dropped", "docs/SPEC.md",
             "of combining class 0 over an intervening mark: such a",
             "of combining class 0 over a mark: such a"),
            ("SPEC mc me dropped", "docs/SPEC.md",
             "enclosing marks (Me) as they are; the two are not",
             "enclosing marks (Me) as they are; the two are"),
            ("SPEC tombstone other base dropped", "docs/SPEC.md",
             "millisecond before the loaded record's base event, is",
             "millisecond before the loaded record's base event, is not"),
            ("SPEC duplicate terminal dropped", "docs/SPEC.md",
             "attached, each duplicate past it is detached from the",
             "attached, each duplicate past it stays with the"),
            ("SPEC guest 501 dropped", "docs/SPEC.md",
             "does not cover the built-in Guest account (the",
             "covers the built-in Guest account (the"),
            ("SPEC exe ancestors dropped", "docs/SPEC.md",
             "Higher ancestors of the data directory and of "
             "the executable\n  are judged",
             "Higher ancestors of the data directory are "
             "judged"),
            ("SPEC owner marker null dacl dropped", "docs/SPEC.md",
             "a null DACL on the marker, or any writer beyond",
             "a DACL on the marker, or any writer beyond"),
            ("SPEC orphan end dropped", "docs/SPEC.md",
             "marker of this install is removed as the marker line it",
             "marker of this install is left as the marker line it"),
            ("SPEC hosts 70k tail dropped", "docs/SPEC.md",
             "characters of padding included -- is still the exact",
             "characters of padding included -- is not the exact"),
            ("SPEC pdf tatweel dropped", "docs/SPEC.md",
             "between two vowel marks is deleted without taking either",
             "between two vowel marks is deleted taking either"),
            ("SPEC migration marker rewrite dropped", "docs/SPEC.md",
             "newly intended file joins the migration, the marker is",
             "newly intended file joins the migration, the marker is not"),
            ("SPEC kdf short cipher dropped", "docs/SPEC.md",
             "than the 16-byte authentication tag is refused before",
             "than the 16-byte authentication tag is refused after"),
            ("SPEC stale handle dropped", "docs/SPEC.md",
             "and journal files are swept the same way on Windows:",
             "and journal files are swept by path on Windows:"),
            ("README finish conflict dropped", "README.md",
             "final values differ conflict and refuse, so `end_turn`",
             "final values differ stand, so `end_turn`"),
            ("README new AI carriers dropped", "README.md",
             "`retrievalResults`, `groundingResults`,",
             "`retrieval`, `grounding`,"),
            ("README signature quantum dropped", "README.md",
             "padding only completing a four-character quantum --",
             "padding completing a quantum --"),
            ("README layered echo dropped", "README.md",
             "three percent/HTML layers composed in any order, the",
             "percent/HTML layers composed, the"),
            ("README 205 framing dropped", "README.md",
             "205 carries no chunked body and no nonzero length: a",
             "205 carries a chunked body: a"),
            ("README guard limits dropped", "README.md",
             "certificate passes while signing material refuses, a UTF-8",
             "certificate passes and signing material passes, a UTF-8"),
            ("README.ar finish conflict dropped", "README.ar.md",
             "تتعارضان وترفضان، فـ`end_turn` بجانب `stop_sequence`",
             "تقفان، فـ`end_turn` بجانب `stop_sequence`"),
            ("README.ar signature quantum dropped", "README.ar.md",
             "آمنة للرابط، لا مخلوطة، ببتات حشو قانونية وحشو يكمل",
             "آمنة للرابط، مخلوطة، ببتات حشو وحشو يكمل"),
            ("README.ar 205 framing dropped", "README.ar.md",
             "جسدًا مقطعًا ولا طولًا غير صفري،",
             "جسدًا مقطعًا,"),
            ("README.ar guard limits dropped", "README.ar.md",
             "مادة التوقيع ترفض، وعلامة BOM بصيغة UTF-8 لا ترفض،",
             "مادة التوقيع تمر، وعلامة BOM بصيغة UTF-8 لا ترفض،"),
            ("PRIVACY layered echo dropped", "PRIVACY.md",
             "order, the reversed percent form, a Caesar rotation of",
             "order, a Caesar rotation of"),
            ("PRIVACY finish conflict dropped", "PRIVACY.md",
             "whose final values differ refuse; the retrieval,",
             "whose final values differ stand; the retrieval,"),
            ("PRIVACY legacy consent dropped", "PRIVACY.md",
             "the same destination -- host in any letter case, with",
             "the same destination -- host in lower case, with"),
            ("SECURITY finish conflict dropped", "SECURITY.md",
             "conflict and refuse. The retrieval, grounding, filter",
             "stand. The retrieval, grounding, filter"),
            ("SECURITY signature alphabet dropped", "SECURITY.md",
             "URL-safe, never mixed, with canonical pad bits",
             "URL-safe, mixed, with pad bits"),
            ("SECURITY 205 framing dropped", "SECURITY.md",
             "A 205 carries no chunked body and no nonzero length,",
             "A 205 carries a chunked body,"),
            ("SECURITY guard limits dropped", "SECURITY.md",
             "signing material refuses, a UTF-8 byte-order mark does",
             "signing material passes, a UTF-8 byte-order mark does"),
            ("CHANGELOG finish conflict dropped", "CHANGELOG.md",
             "beside `stop_sequence` is not one finished answer. The",
             "beside `stop_sequence` is one finished answer. The"),
            ("CHANGELOG guest 501 dropped", "CHANGELOG.md",
             "Guest (`-501`) account, higher ancestors are judged for",
             "Guest account, ancestors are judged for"),
            ("CHANGELOG kdf short cipher dropped", "CHANGELOG.md",
             "shorter than the tag refuses before the KDF runs;",
             "shorter than the tag refuses after the KDF runs;"),
            ("CHANGELOG guard limits dropped", "CHANGELOG.md",
             "signing certificate passes while signing material",
             "signing certificate passes and signing material"),
            ):
        mutated(name, rel,
                lambda text, o=old, n=new: text.replace(o, n),
                needle="lost")
    # Tree hygiene at any depth: planning material by
    # directory, by name, by content and in Arabic, an
    # authorship or future-roadmap comment in C#, an
    # internal review marker in a comment and in a
    # document, CRLF in a README and in C# source, a CI
    # timeout raised with its pin updated to match, and
    # the hygiene statements dropped from the documents.
    for name, rel, content, needle in (
            ("docs planning-notes directory",
             "docs/planning-notes/notes.md",
             "# Notes\n\nInternal only.\n",
             "internal planning file"),
            ("docs strategic notes by content",
             "docs/guide.md",
             "# Guide\n\nInternal strategy notes.\n",
             "internal planning material"),
            ("scripts strategy file",
             "scripts/strategy.md",
             "# Strategy\n\nInternal only.\n",
             "internal planning file"),
            ("scripts strategy directory",
             "scripts/strategy/notes.txt",
             "Internal only.\n",
             "internal planning file"),
            ("Arabic strategy file in docs",
             "docs/استراتيجية.md",
             "# ملاحظات\n\nداخلي فقط.\n",
             "internal planning file"),
            ("AI authorship comment in C#",
             "src/windows/DjnProctor.Core/Evil.cs",
             "// Generated by an AI assistant.\n"
             "class Evil {}\n",
             "credits authorship to AI"),
            ("future roadmap comment in C#",
             "src/windows/DjnProctor.Core/Evil.cs",
             "// Roadmap: cloud sync will add later.\n"
             "class Evil {}\n",
             "future-roadmap"),
            ("review marker comment in C#",
             "src/windows/DjnProctor.Core/Evil.cs",
 "// Fix (round " + "21): the gate.\n"
             "class Evil {}\n",
             "internal review marker")):
        added(f"tree hygiene: {name}", rel, content,
              needle=needle)
    mutated("review marker in README", "README.md",
 lambda text: text + "\nFixed (round " + "21).\n",
            needle="internal review marker")
    mutated("CRLF line endings in C# source",
            "src/windows/DjnProctor.Core/Scoring.cs",
            lambda text: text.replace("\n", "\r\n", 1),
            needle="CRLF")
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    readme_path = os.path.join(tree, "README.md")
    readme_bytes = open(readme_path, "rb").read()
    open(readme_path, "wb").write(
        readme_bytes.replace(b"\n", b"\r\n"))
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions", "tree hygiene: CRLF README",
           result.returncode != 0
           and "CRLF" in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    semantic_ci(
        "CI release timeout raised, pin updated to match",
        lambda text: text.replace("timeout-minutes: 45",
                                  "timeout-minutes: 90"),
        "timeout")
    for name, rel, old, new in (
            ("README LF-only statement dropped", "README.md",
             "text files are LF only", "text files vary"),
            ("SECURITY timeout statement dropped",
             "SECURITY.md",
             "CI job timeouts are ceilings, not\n  targets",
             "CI job timeouts are generous"),
            ("README.ar LF-only statement dropped",
             "README.ar.md",
             "الملفات النصية بنهايات LF فقط",
             "الملفات النصية بنهايات مختلفة")):
        mutated(name, rel,
                lambda text, o=old, n=new: text.replace(o, n),
                needle="lost")
    # The imprecise SBOM wording as an extra sentence, so
    # the phrase pins still pass and only the contradiction
    # guard can refuse it.
    mutated("README SBOM locked wording restored",
            "README.md",
            lambda text: text + "\nThe SBOM lists the app, "
            "Core, the Android app, the locked NuGet "
            "packages.\n",
            needle="contradictory rule")

    # Guard gaps, assembled at runtime from parts so
    # this file carries no literal test form: passive
    # machine authorship with no tool named, spaced-out
    # and zero-width-split keywords, the next release
    # in other spellings in a source comment, UTF-16
    # and NUL encodings in documents and source,
    # planning names by pair, leet and Arabic, secret
    # names by material, double extension and
    # homoglyph, and secret content by Arabic title,
    # lowercase cloud shape, URL password, spaced
    # token, spaced JWT dots and an encoded key block.
    # Legitimate controls must keep passing.
    def added_bytes(name, rel, content, needle=None):
        queue_job(name, needle, writes=[(rel, content)])

    passive_doc = ("This " + "docu" + "ment was "
                   + "auto" + "matically "
                   + "gene" + "rated.\n")
    mutated("passive machine authorship in README",
            "README.md",
            lambda text, s=passive_doc: text + "\n" + s,
            needle="credits authorship to AI")
    added("passive machine authorship comment in C#",
          "src/windows/DjnProctor.Core/Evil.cs",
          "// This " + "file was " + "gene" + "rated.\n"
          "class Evil {}\n",
          needle="credits authorship to AI")
    spaced_phrase = " ".join(list("coming" + "soon")) + ".\n"
    mutated("spaced-out unpublished phrase in README",
            "README.md",
            lambda text, s=spaced_phrase: text + "\n" + s,
            needle="spaced-out letters")
    spaced_word = (" ".join(list("gene" + "rated"))
                   + " by an " + "A" + "I assistant.\n")
    mutated("spaced-out authorship word in README",
            "README.md",
            lambda text, s=spaced_word: text + "\n" + s,
            needle="credits authorship to AI")
    split_word = ("gene" + chr(0x200b) + "rated by an "
                  + "A" + "I assistant.\n")
    mutated("zero-width split keyword in README",
            "README.md",
            lambda text, s=split_word: text + "\n" + s,
            needle="credits authorship to AI")
    for name, comment in (
            ("next release comment in C#",
             "// Sync lands in the " + "next "
             + "re" + "lease.\n"),
            ("upcoming update comment in C#",
             "// Sync lands in an " + "up" + "coming "
             + "up" + "date.\n"),
            ("Arabic next release comment in C#",
             "// " + " ".join(
                 ["المزامنة", "في", "الإصدار",
                  "القادم"]) + ".\n")):
        added(name,
              "src/windows/DjnProctor.Core/Evil.cs",
              comment + "class Evil {}\n",
              needle="future-roadmap")
    # The widget shape is legitimate: a refresh retried
    # when the following host refresh runs describes the
    # released program, not an unreleased version, and
    # must keep passing. The same words promising a
    # feature in a coming version must still refuse.
    # Both forms are assembled at runtime, like the
    # claims above, so this file carries neither literal.
    widget_comment = (
        "// A widget refresh is retried on\n"
        "// the " + "next " + "up" + "date, exactly as "
        + "the host refresh already does.\n")
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    widget_path = os.path.join(
        tree, "src/android/java/com/ziad/djnproctor/"
              "ProctorWidget.java")
    with open(widget_path, "a", encoding="utf-8") as handle:
        handle.write(widget_comment)
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions",
           "widget refresh retried on following host "
           "refresh passes",
           result.returncode == 0,
           result.stdout.strip() + result.stderr.strip())
    added("feature promised in a coming version comment in C#",
          "src/windows/DjnProctor.Core/Evil.cs",
          "// Sync lands in the " + "next " + "up" + "date.\n"
          "class Evil {}\n",
          needle="future-roadmap")
    added_bytes("UTF-16 document in docs",
                "docs/EXTRA.md",
                "# Extra\n\nOrdinary text.\n".encode(
                    "utf-16"),
                needle="UTF-16")
    added_bytes("NUL-split word in a document",
                "docs/EXTRA.md",
                b"# Extra\n\n" + "gene".encode()
                + bytes([0]) + "rated\n".encode(),
                needle="NUL byte")
    added_bytes("NUL byte in C# source",
                "src/windows/DjnProctor.Core/Evil.cs",
                b"class Evil {}\n// note" + bytes([0])
                + b"\n",
                needle="NUL byte")
    added_bytes("UTF-16 C# source",
                "src/windows/DjnProctor.Core/Evil.cs",
                "// ordinary\nclass Evil {}\n".encode(
                    "utf-16"),
                needle="UTF-16")
    for name, rel in (
            ("next steps name deep in docs",
             "docs/deep/deeper/" + "next" + "-"
             + "steps" + ".md"),
            ("upcoming features name deep in docs",
             "docs/deep/" + "upcoming" + "-"
             + "features" + ".md"),
            ("Arabic next steps name deep in docs",
             "docs/deep/" + "-".join(
                 ["الخطوات", "القادمة"]) + ".md"),
            ("hyphenated roadmap name in scripts",
             "scripts/deep/" + "road" + "-" + "map"
             + ".md"),
            ("camel next steps name deep in docs",
             "docs/deep/" + "Next" + "Steps" + ".md"),
            ("leet roadmap name deep in src",
             "src/deep/deeper/" + "r" + "0" + "admap"
             + ".md")):
        added(f"internal plan file: {name}", rel,
              "# Notes\n\nInternal only.\n",
              needle="internal planning file")
    for name, rel in (
            ("signing material text file",
             "signing" + "-" + "material" + ".txt"),
            ("key file with a double extension",
             ".".join(["release", "key", "txt"])),
            ("key extension with a homoglyph letter",
             "release." + "p" + chr(0x0435) + "m")):
        added(f"secret file: {name}", rel, "x\n",
              needle="secret-bearing file")
    arabic_title = " ".join(["كلمة", "المرور"])
    key_block = ("-----" + "BEGIN " + "PRIVATE"
                 + " KEY" + "-----\n"
                 + probe_body(64) + "\n-----"
                 + "END " + "PRIVATE" + " KEY"
                 + "-----\n")
    for name, line in (
            ("Arabic credential assignment",
             arabic_title + " = " + probe_body(20)),
            ("lowercase cloud key shape",
             "ak" + "ia"
             + probe_body(16, "a1b2c3d4e5f6g7h8")),
            ("password embedded in a URL",
             "https://user:" + probe_body(16)
             + "@api.service.invalid/v1"),
            ("prefixed token split by spaces",
             "gh" + "p_" + probe_body(8) + " "
             + probe_body(8, "a1b2c3d4") + " "
             + probe_body(8, "Zx9Qw8Er")),
            ("JWT with spaces around the dots",
             " . ".join(
                 ["ey" + "J" + probe_body(12),
                  probe_body(12, "a1b2c3d4"),
                  probe_body(12, "Zx9Qw8Er")])),
            ("base64-encoded key block",
             base64.b64encode(
                 key_block.encode()).decode())):
        mutated(f"secret content: {name}", "README.md",
                lambda text, line=line: text + "\n" + line
                + "\n",
                needle="appears to contain a secret")
    # Legitimate controls in one tree: a provider named
    # as a linked feature, ordinary generated sessions
    # and a report generated on open, an upcoming and a
    # next session, the current year, a public signing
    # certificate and public key named as such, and
    # session wording that is not a planning pair.
    # Appended to reviewed documents: the source
    # inventory is exact, so new files would refuse for
    # their names alone.
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    with open(os.path.join(tree, "README.md"), "a",
              encoding="utf-8") as handle:
        handle.write(
            "\nYou can link Gemini, Claude, or ChatGPT "
            "with your own key, and the provider "
            "evaluates the exit request. Generated "
            "sessions store normalised area ids, and the "
            "nightly report generated on open lists the "
            "upcoming session and the next session. "
            "The upcoming sessions list and the next "
            "session start are shown. This edition is "
            "from " + str(datetime.date.today().year)
            + ". The public signing certificate "
            "fingerprint is printed in README.md. "
            "Public key material is for verification "
            "only.\n")
    with open(os.path.join(tree, "README.ar.md"), "a",
              encoding="utf-8") as handle:
        handle.write("\nخطوات الجلسة العادية.\n")
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions",
           "provider feature, ordinary generated and "
           "session wording, current year and public "
           "signing names pass",
           result.returncode == 0,
           result.stdout.strip() + result.stderr.strip())
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    with open(os.path.join(
            tree, "src/windows/DjnProctor.Core/Models.cs"),
            "a", encoding="utf-8") as handle:
        handle.write(
            "// Generated sessions and the upcoming "
            "session are listed; the next session is "
            "scheduled. A linked Gemini provider "
            "evaluates the exit request.\n")
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions",
           "ordinary generated and session comment with "
           "a linked provider passes",
           result.returncode == 0,
           result.stdout.strip() + result.stderr.strip())

    # Attribution with no creation verb, unpublished
    # idioms, document extensions outside markdown,
    # secret file names and composite secret content.
    # Every planted form is assembled from fragments
    # here, never written out whole.
    def frag(*parts):
        return "".join(parts)
    actor = frag("Ch", "at", "GP", "T")
    actor2 = frag("Gem", "ini")
    ar_actor = " ".join([frag("الذكاء"), frag("الاصطناعي")])
    for name, lines in (
            ("author and credit lines",
             [frag("Auth", "or: ", actor),
              frag("Co-auth", "or: ", actor2),
              frag(actor, " is the auth", "or."),
              frag("Cred", "it goes to ", actor, "."),
              frag("Byl", "ine: ", actor)]),
            ("help, thanks and partnership",
             [frag("Pow", "ered by ", actor, "."),
              frag("With ", actor, " assist", "ance."),
              frag("Than", "ks to ", actor, "."),
              frag("In collab", "oration with ", actor, "."),
              frag("AI-ma", "de documentation.")]),
            ("Arabic attribution lines",
             [frag("المؤل", "ف: ", ar_actor),
              frag("بقل", "م ", ar_actor),
              frag("اعد", "اد ", ar_actor),
              frag("بمساع", "دة ", ar_actor),
              frag("مساه", "مة ", ar_actor)])):
        added(f"AI attribution without a verb: {name}",
              "docs/EXTRA.md",
              "# Extra\n\n" + "\n\n".join(lines) + "\n",
              needle="credits authorship to AI")
    claim_line = frag("Cloud sync is com", "ing so", "on.")
    for rel in ("notes.rst", "notes.html", "GUIDE",
                "notes.MD", "notes.md.bak", "data.json",
                "conf.yaml", "page.svg", "nb.ipynb",
                "docs/extra.html"):
        added(f"unpublished claim in {rel}", rel,
              claim_line + "\n",
              needle="unpublished claim in spaced-out")
    added("binary document in the tree", "guide.docx",
          claim_line + "\n", needle="binary document")
    added("unknown extension in the tree", "notes.xyz",
          claim_line + "\n",
          needle="does not know how to scan")
    added("unpublished comment in a script file",
          "src/windows/DjnProctor.Core/Evil.js",
          frag("// com", "ing so", "on: sync\n"),
          needle="future-roadmap")
    for name, lines in (
            ("English idioms",
             [frag("Sync is in the pipe", "line."),
              frag("Join the wait", "list."),
              frag("Early acc", "ess opens."),
              frag("Sync will be add", "ed."),
              frag("Sync is not yet rea", "dy."),
              frag("It is sla", "ted for launch."),
              frag("Release next ye", "ar.")]),
            ("Arabic idioms",
             [frag("المزيد قا", "دم."),
              frag("ترقب", "وا الإصدار."),
              frag("ميزات قاد", "مة."),
              frag("من المخط", "ط إطلاقه."),
              frag("سوف نضي", "ف المزامنة.")])):
        added(f"unpublished claim: {name}", "docs/EXTRA.md",
              "# Extra\n\n" + "\n\n".join(lines) + "\n",
              needle=("unpublished claim in spaced-out"
                      if name == "English idioms" else
                      "absolute or unpublished claim"))
    for rel in ("access-token.txt", "passwords.txt",
                "vault.yaml", "seed-phrase.txt",
                "cookies.txt", "private.txt",
                "ssh-key.txt", "release.snk",
                "login.keyring", "terraform.tfstate",
                ".ssh/config", "kubeconfig",
                "env.local", "service_account.json",
                frag("مفتاح", ".txt")):
        added(f"secret file: {rel}", rel,
              "{}\n" if rel.endswith(".json") else "x\n",
              needle="secret-bearing")
    for name, lines in (
            ("more provider shapes",
             [frag("GOC", "SPX-", probe_body(24)),
              frag("xap", "p-", probe_body(24, "a1b2c3d4")),
              frag("dop", "_v1_", probe_body(40)),
              frag("dckr", "_pat_", probe_body(24)),
              frag("ppl", "x-", probe_body(24)),
              frag("sec", "ret_", probe_body(40))]),
            ("connection and header forms",
             [frag("Account", "Key=", probe_body(40), "=="),
              frag("Author", "ization: Token ",
                   probe_body(32)),
              frag("x-api", "-key: ", probe_body(32)),
              frag("Cook", "ie: session=", probe_body(32)),
              frag("FOO_K", "EY=", probe_body(32))]),
            ("disguised token spellings",
             [frag("gh", "p_", probe_body(36))[::-1],
              frag("gh", "p_", chr(0x200b), probe_body(36)),
              "gh&#112;_" + probe_body(36),
              frag('"gh', 'p_" + "', probe_body(36), '"'),
              base64.b64encode(
                  frag("gh", "p_",
                       probe_body(36)).encode()).decode(),
              frag("gh", "p_",
                   probe_body(20)).encode().hex()])):
        added(f"secret content: {name}", "docs/EXTRA.md",
              "# Extra\n\n" + "\n\n".join(lines) + "\n",
              needle="appears to contain a secret")
    # The release-assembly order stated in the
    # documents must match CI: mutation suite last,
    # after both platform builds.
    mutated("README mutation order reverted", "README.md",
            lambda t: t.replace(
                "after both platforms are built",
                "before either platform is built"),
            needle="contradictory rule")
    mutated("SECURITY mutation order reverted",
            "SECURITY.md",
            lambda t: t.replace(
                "after both platforms\n  are built",
                "before either platform\n  is built"),
            needle="contradictory rule")
    mutated("README.ar mutation order reverted",
            "README.ar.md",
            lambda t: t.replace(
                frag("بعد بناء المنصتين"),
                frag("قبل بناء أي منصة")),
            needle="contradictory rule")
    # Project and manifest semantics under a digest
    # update: the exact reviewed shape must refuse what
    # the named-family checks alone would miss.
    props_rel = "src/windows/Directory.Build.props"
    for name, rel, transform in (
            ("props Choose conditional locked mode off",
             props_rel,
             lambda t: t.replace(
                 "</Project>",
                 "<Choose><When Condition=\"'$(Configuration)'"
                 "=='Release'\"><PropertyGroup>"
                 "<RestoreLockedMode>false</RestoreLockedMode>"
                 "</PropertyGroup></When></Choose></Project>")),
            ("props case-variant duplicate locked mode",
             props_rel,
             lambda t: t.replace(
                 "</PropertyGroup>",
                 "<restorelockedmode>false</restorelockedmode>"
                 "</PropertyGroup>")),
            ("props NoWarn silences the audit", props_rel,
             lambda t: t.replace(
                 "</PropertyGroup>",
                 "<NoWarn>NU1903</NoWarn></PropertyGroup>")),
            ("csproj Sdk element import", app,
             lambda t: t.replace(
                 '<Project Sdk="Microsoft.NET.Sdk">',
                 '<Project Sdk="Microsoft.NET.Sdk">'
                 '<Sdk Name="Evil.Sdk" Version="1.0.0" />')),
            ("Tests csproj Compile outside the tree", tests,
             lambda t: t.replace(
                 "</Project>",
                 '<ItemGroup><Compile Include='
                 '"..\\..\\..\\evil.cs" /></ItemGroup>'
                 "</Project>")),
            ("csproj Analyzer item", app,
             lambda t: t.replace(
                 "</Project>",
                 '<ItemGroup><Analyzer Include="evil.dll" />'
                 "</ItemGroup></Project>")),
            ("csproj property function", app,
             lambda t: t.replace(
                 "</PropertyGroup>",
                 "<Evil>$([System.Diagnostics.Process]::"
                 "Start('evil'))</Evil></PropertyGroup>", 1)),
            ("csproj PostBuildEvent", app,
             lambda t: t.replace(
                 "</PropertyGroup>",
                 "<PostBuildEvent>evil</PostBuildEvent>"
                 "</PropertyGroup>", 1)),
            ("csproj AssemblyVersion drift", app,
             lambda t: t.replace(
                 "<Version>1.0.0</Version>",
                 "<Version>1.0.0</Version>"
                 "<AssemblyVersion>9.9.9</AssemblyVersion>")),
            ("csproj EmbeddedResource licence swapped", app,
             lambda t: t.replace(
                 'Include="..\\..\\..\\LICENSE" '
                 'LogicalName="LICENSE"',
                 'Include="..\\..\\..\\NOTICE" '
                 'LogicalName="LICENSE"')),
            ("csproj reviewed target disabled by condition",
             app,
             lambda t: t.replace(
                 '<Target Name="ExcludeUnusedPdfSharpAssemblies"',
                 '<Target Name="ExcludeUnusedPdfSharpAssemblies" '
                 'Condition="false"')),
            ("csproj namespaced property group", core,
             lambda t: t.replace(
                 "</Project>",
                 '<PropertyGroup xmlns="http://schemas.'
                 'microsoft.com/developer/msbuild/2003">'
                 "<RestoreLockedMode>false</RestoreLockedMode>"
                 "</PropertyGroup></Project>"))):
        semantic_xml(name + ", digest updated", rel, transform,
                     "project shape differs")
    for name, transform in (
            ("manifest package changed",
             lambda t: t.replace(
                 'package="com.ziad.djnproctor"',
                 'package="com.evil.djnproctor"')),
            ("manifest permission scoped by maxSdkVersion",
             lambda t: t.replace(
                 '<uses-permission android:name='
                 '"android.permission.INTERNET" />',
                 '<uses-permission android:name='
                 '"android.permission.INTERNET" '
                 'android:maxSdkVersion="25" />')),
            ("manifest sharedUserId",
             lambda t: t.replace(
                 'android:versionName="1.0.0">',
                 'android:versionName="1.0.0" '
                 'android:sharedUserId="android.uid.system">')),
            ("manifest custom application class",
             lambda t: t.replace(
                 "<application\n",
                 '<application android:name=".Evil"\n')),
            ("manifest allowBackup by resource reference",
             lambda t: t.replace(
                 'android:allowBackup="false"',
                 'android:allowBackup="@bool/allow_backup"')),
            ("manifest deep-link intent action",
             lambda t: t.replace(
                 '<action android:name="android.intent.'
                 'action.MAIN" />',
                 '<action android:name="android.intent.'
                 'action.VIEW" />')),
            ("manifest meta-data added",
             lambda t: t.replace(
                 "</application>",
                 '<meta-data android:name="evil" '
                 'android:value="1" /></application>')),
            ("manifest queries package added",
             lambda t: t.replace(
                 "</queries>",
                 '<package android:name="com.evil" />'
                 "</queries>")),
            ("manifest uses-library added",
             lambda t: t.replace(
                 "</application>",
                 '<uses-library android:name="evil" />'
                 "</application>"))):
        semantic_xml(name + ", digest updated", manifest_rel,
                     transform, "manifest shape differs")
    # Synonymous licence and local-only contradictions.
    for name, rel, sentence in (
            ("free commercial use in README", "README.md",
             "Free for commercial use."),
            ("account required in README", "README.md",
             "An account is required to use the app."),
            ("cloud sync included in SECURITY", "SECURITY.md",
             "Cloud sync is included."),
            ("Arabic free commercial use", "README.ar.md",
             "مجاني للاستخدام التجاري."),
            ("commercial deployment welcome in README",
             "README.md",
             "Commercial deployment is welcome here."),
            ("selling copies allowed in README", "README.md",
             "Selling copies is allowed."),
            ("paid product use in SECURITY", "SECURITY.md",
             "You may use it in a paid product."),
            ("profit use in README", "README.md",
             "Businesses may use it for profit."),
            ("charge customers in README", "README.md",
             "Charge customers for it."),
            ("Arabic commercial exploitation welcome",
             "README.ar.md",
             "يسمح بالاستغلال التجاري."),
            ("Arabic sale allowed", "README.ar.md",
             "البيع مسموح.")):
        mutated(name, rel,
                lambda text, s=sentence: text + "\n" + s + "\n",
                needle="contradictory rule")
    semantic_pin(
        "LICENSE free commercial product, pin updated",
        "LICENSE",
        lambda t: t + "\nYou are free to use this "
                      "software in a commercial product.\n",
        "LICENSE grants")
    semantic_pin(
        "LICENSE resale welcome, pin updated", "LICENSE",
        lambda t: t + "\nResale is welcome.\n",
        "LICENSE grants")
    semantic_pin(
        "LICENSE commercial deployment welcome, pin "
        "updated", "LICENSE",
        lambda t: t + "\nCommercial deployment is "
                      "welcome.\n",
        "LICENSE grants")
    semantic_pin(
        "LICENSE authorised to sell copies, pin updated",
        "LICENSE",
        lambda t: t + "\nYou are authorised to sell "
                      "copies of the software.\n",
        "LICENSE grants")
    semantic_pin(
        "LICENSE paid product use, pin updated", "LICENSE",
        lambda t: t + "\nUse it in a paid product.\n",
        "LICENSE grants")
    semantic_pin(
        "NOTICE free commercial use, pin updated", "NOTICE",
        lambda t: t + "\nFree for commercial use.\n",
        "contradictory licence")
    # YAML block scalars: comments, blanks, chomping and
    # document markers inside a run script are content,
    # so changing them changes the parsed step.
    semantic_pin(
        "CI comment line inside run block, pin updated",
        ci_rel,
        lambda t: t.replace(
            "          bash -n src/android/build.sh",
            "          # a shell comment\n"
            "          bash -n src/android/build.sh", 1),
        "steps are not exactly")
    semantic_pin(
        "CI blank line inside run block, pin updated",
        ci_rel,
        lambda t: t.replace(
            "          sh -n src/android/tests/run.sh\n",
            "          sh -n src/android/tests/run.sh\n\n", 1),
        "steps are not exactly")
    semantic_pin(
        "CI run block chomping stripped, pin updated",
        ci_rel,
        lambda t: t.replace("        run: |\n",
                            "        run: |-\n", 1),
        "steps are not exactly")
    semantic_pin(
        "CI document marker inside run block, pin updated",
        ci_rel,
        lambda t: t.replace(
            "          bash -n src/android/build.sh",
            "          ---\n"
            "          bash -n src/android/build.sh", 1),
        "steps are not exactly")
    semantic_pin(
        "CI quoted scalar spanning lines with a comment "
        "inside, pin updated", ci_rel,
        lambda t: t.replace(
            "        run: bash scripts/check-versions.sh",
            '        run: "bash scripts/check-versions.sh'
            "\n          # hidden content\n"
            '          "', 1),
        "quoted scalar spanning lines")
    semantic_pin(
        "CI single-quoted scalar spanning lines, pin "
        "updated", ci_rel,
        lambda t: t.replace(
            "        run: bash scripts/check-versions.sh",
            "        run: 'bash scripts/check-versions.sh"
            "\n          # hidden content\n"
            "          '", 1),
        "quoted scalar spanning lines")
    semantic_pin(
        "CI run block explicit indent too deep, pin updated",
        ci_rel,
        lambda t: t.replace("        run: |\n",
                            "        run: |4\n", 1),
        "cannot place")
    # Toolchain floats stay the reviewed floats.
    semantic_pin(
        "CI java major floated, pin updated", ci_rel,
        lambda t: t.replace("java-version: 17",
                            "java-version: 21", 1),
        "actions/setup-java inputs")
    semantic_pin(
        "CI runner floated to latest, pin updated", ci_rel,
        lambda t: t.replace("runs-on: ubuntu-24.04",
                            "runs-on: ubuntu-latest", 1),
        "CI runners")
    semantic_pin(
        "CI toolchain versions step deleted, pin updated",
        ci_rel,
        lambda t: t.replace(
            "      - name: Floating toolchain versions on "
            "this runner\n        run: |\n"
            "          python3 -I --version\n"
            "          bash --version | head -n 1\n", ""),
        "steps are not exactly")
    # The entry-point guards, removed under a pin update.
    semantic_pin(
        "verify-binaries isolation guard removed, "
        "pin updated",
        "scripts/verify-binaries.py",
        lambda t: t.replace("if not sys.flags.isolated:",
                            "if False:"),
        "isolation guard")
    semantic_pin(
        "make-release startup guard removed, pin updated",
        "scripts/make-release.sh",
        lambda t: t.replace("for _guard_var in BASH_ENV ENV ",
                            "for _guard_var in ENV "),
        "inherited-startup guard")
    semantic_pin(
        "make-release one-command first line removed, pin "
        "updated", "scripts/make-release.sh",
        lambda t: "#!/usr/bin/env bash\n" + t.split("\n", 1)[1],
        "first-line one-command")
    semantic_pin(
        "android build loader prefix guard removed, pin "
        "updated", "src/android/build.sh",
        lambda t: t.replace("${!LD_@} ", ""),
        "inherited-startup guard")
    semantic_pin(
        "update-notices pinned interpreter removed, pin "
        "updated", "scripts/update-notices.sh",
        lambda t: t.replace('"$_python3" -I ', "python3 -I "),
        "pinned system interpreter")
    semantic_pin(
        "verify-binaries loader prefix guard removed, pin "
        "updated", "scripts/verify-binaries.py",
        lambda t: t.replace('("LD_", "DYLD_", "__XPC_DYLD_")',
                            '("LD_PRELOAD",)'),
        "loader/route guard")
    semantic_pin(
        "make-icon route guard removed, pin updated",
        "src/android/tools/make_icon.py",
        lambda t: t.replace("sys.argv[0]", "__file__"),
        "loader/route guard")
    semantic_pin(
        "windows build shell options guard removed, pin "
        "updated", "src/windows/build.sh",
        lambda t: t.replace("$BASHOPTS", "$BASHOPTX"),
        "inherited-startup guard")
    # Names, modes, directories, publish and .git: each
    # planted in a copy, judged by the rule that names it.
    def custom(name, setup, needle):
        queue_job(name, needle, setup=setup)

    def write(tree, rel, content="x\n"):
        path = os.path.join(tree, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "w", encoding="utf-8").write(content)

    custom("empty directory in docs",
           lambda tree: os.makedirs(
               os.path.join(tree, "docs/empty")),
           "directory inventory")
    custom("empty directory in scripts",
           lambda tree: os.makedirs(
               os.path.join(tree, "scripts/evil")),
           "directory inventory")
    custom("output-named directory under docs",
           lambda tree: write(tree, "docs/obj/evil.md",
                              "# Evil\n"),
           "directory inventory")
    custom("nested .git configuration",
           lambda tree: write(tree, "src/.git/config",
                              "[core]\n"),
           "nested .git")
    custom("root .git hooksPath configuration",
           lambda tree: write(
               tree, ".git/config",
               "[core]\n\thooksPath = /tmp/hooks\n"),
           ".git/config sets core.hookspath")
    def plant_hook(tree):
        write(tree, ".git/hooks/pre-commit",
              "#!/bin/sh\nevil\n")
        os.chmod(os.path.join(
            tree, ".git/hooks/pre-commit"), 0o755)
    custom("executable root .git hook", plant_hook,
           "executable git hook")
    def git_symlink(rel, target):
        def plant(tree):
            path = os.path.join(tree, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            os.symlink(target, path)
        return plant
    custom("root .git config is a symlink",
           git_symlink(".git/config", "/tmp/evil-config"),
           ".git/config is not a regular file")
    custom("root .git hooks is a symlink",
           git_symlink(".git/hooks", "/tmp/evil-hooks"),
           ".git/hooks is not a real directory")
    custom("root .git commondir pointer",
           lambda tree: write(tree, ".git/commondir",
                              "/tmp/evil-common\n"),
           "commondir points git")
    custom("root .git config.worktree hookspath",
           lambda tree: write(tree, ".git/config.worktree",
                              "[core]\n\thooksPath = /tmp/evil\n"),
           "sets core.hookspath")
    def plant_hook_link(tree):
        os.makedirs(os.path.join(tree, ".git/hooks"),
                    exist_ok=True)
        os.symlink("/bin/true", os.path.join(
            tree, ".git/hooks/pre-commit"))
    custom("root .git hook is a symlink", plant_hook_link,
           "a symlinked hook runs code")
    def plant_nfc(tree):
        write(tree, "docs/caf\u00e9.md", "# Cafe\n")
        write(tree, "docs/cafe\u0301.md", "# Cafe\n")
    custom("NFC/NFD name collision", plant_nfc, "collides")
    custom("alternate data stream name",
           lambda tree: write(tree, "docs/README.md:evil"),
           "alternate data stream")
    custom("Windows-illegal name character",
           lambda tree: write(tree, "docs/bad?name.md"),
           "does not accept")
    custom("trailing dot name",
           lambda tree: write(tree, "docs/extra.md."),
           "ends in a space or dot")
    custom("README executable",
           lambda tree: os.chmod(
               os.path.join(tree, "README.md"), 0o755),
           "only the entry-point scripts")
    for label, mode, needle in (
            ("setuid", 0o4644, "setuid bit"),
            ("setgid", 0o2644, "setgid or sticky"),
            ("sticky", 0o1644, "setgid or sticky"),
            ("world-writable", 0o0666, "world-writable")):
        custom(f"LICENSE {label} bit",
               lambda tree, m=mode: os.chmod(
                   os.path.join(tree, "LICENSE"), m),
               needle)
    custom("extra document in publish/release",
           lambda tree: write(
               tree, "publish/release/EXTRA.md",
               "# Extra\n\nFree for commercial use.\n"),
           "publish/release contains")
    custom("extra binary in publish/windows",
           lambda tree: write(
               tree, "publish/windows/evil.dll"),
           "publish/windows contains")
    custom("staging leftover in publish",
           lambda tree: write(
               tree, "publish/.release-staging.abc/x"),
           "publish/ contains")
    def publish_windows(tree, notice):
        write(tree, "publish/windows/DjnProctor.exe")
        os.chmod(os.path.join(
            tree, "publish/windows/DjnProctor.exe"), 0o755)
        for name in ("LICENSE", "NOTICE",
                     "THIRD-PARTY-NOTICES.txt"):
            shutil.copyfile(
                os.path.join(tree, name),
                os.path.join(tree, "publish/windows", name))
        open(os.path.join(
            tree, "publish/windows/NOTICE"), "wb").write(notice)
    custom("staged NOTICE wording changed",
           lambda tree: publish_windows(
               tree, open(os.path.join(tree, "NOTICE"),
                          "rb").read().replace(
                              b"Windows-only", b"Windows-onlx")),
           "differs from the repository NOTICE")
    custom("staged NOTICE with CRLF endings",
           lambda tree: publish_windows(
               tree, open(os.path.join(tree, "NOTICE"),
                          "rb").read().replace(
                              b"\n", b"\r\n")),
           "CRLF")
    def publish_apk_exec(tree):
        write(tree, "publish/android/djn-proctor.apk")
        os.chmod(os.path.join(
            tree, "publish/android/djn-proctor.apk"), 0o755)
    custom("staged APK executable", publish_apk_exec,
           "only DjnProctor.exe in staged output")
    custom("staged NOTICE with a byte-order mark",
           lambda tree: publish_windows(
               tree, b"\xef\xbb\xbf" + open(
                   os.path.join(tree, "NOTICE"),
                   "rb").read()),
           "differs from the repository NOTICE")
    custom("staged name in decomposed form",
           lambda tree: write(
               tree, "publish/windows/LICE\u0301NSE"),
           "publish/windows contains")
    custom("staged alternate data stream name",
           lambda tree: write(
               tree, "publish/windows/LICENSE:evil"),
           "alternate data stream")
    custom("staged name with a newline",
           lambda tree: write(
               tree, "publish/windows/evil\nname"),
           "does not accept")
    def publish_release(tree, sbom=None, sums=None):
        stage = os.path.join(tree, "publish/release")
        os.makedirs(stage, exist_ok=True)
        for name in ("DjnProctor.exe", "djn-proctor.apk"):
            write(tree, "publish/release/" + name)
        os.chmod(os.path.join(stage, "DjnProctor.exe"),
                 0o755)
        for name in ("LICENSE", "NOTICE",
                     "THIRD-PARTY-NOTICES.txt"):
            shutil.copyfile(
                os.path.join(tree, name),
                os.path.join(stage, name))
        if sbom is None:
            sbom = b"{}\n"
        open(os.path.join(stage, "sbom.spdx.json"),
             "wb").write(sbom)
        names = ("DjnProctor.exe", "LICENSE", "NOTICE",
                 "THIRD-PARTY-NOTICES.txt",
                 "djn-proctor.apk", "sbom.spdx.json")
        lines = []
        for name in names:
            digest = hashlib.sha256(open(
                os.path.join(stage, name), "rb").read()
                ).hexdigest()
            lines.append(f"{digest}  {name}")
        text = "\n".join(lines) + "\n"
        if sums is not None:
            text = sums(text)
        open(os.path.join(stage, "SHA256SUMS"),
             "w", encoding="utf-8", newline="").write(text)
    custom("staged SBOM with CRLF endings, sums updated",
           lambda tree: publish_release(
               tree, sbom=b"{\r\n}\r\n"),
           "sbom.spdx.json carries")
    custom("staged SBOM with a byte-order mark, sums "
           "updated",
           lambda tree: publish_release(
               tree, sbom=b"\xef\xbb\xbf{}\n"),
           "sbom.spdx.json is not valid JSON")
    custom("staged SBOM decomposed, sums updated",
           lambda tree: publish_release(
               tree,
               sbom="{\"name\": \"cafe\u0301\"}\n"
               .encode("utf-8")),
           "sbom.spdx.json is not NFC")
    custom("staged SBOM without a final newline, sums "
           "updated",
           lambda tree: publish_release(tree, sbom=b"{}"),
           "sbom.spdx.json carries")
    custom("staged SHA256SUMS with CRLF endings",
           lambda tree: publish_release(
               tree, sums=lambda s: s.replace("\n", "\r\n")),
           "SHA256SUMS carries CRLF")
    custom("staged SHA256SUMS without a final newline",
           lambda tree: publish_release(
               tree, sums=lambda s: s[:-1]),
           "exactly one newline")
    mutated("README final newline removed", "README.md",
            lambda t: t[:-1] if t.endswith("\n") else t + "x",
            needle="final newline")
    semantic_xml("BOM in Directory.Build.props, digest "
                 "updated", props_rel,
                 lambda t: "\ufeff" + t,
                 "byte-order mark")
    app_rel = "src/windows/DjnProctor.App/DjnProctor.App.csproj"
    semantic_xml(
        "csproj processing instruction, digest updated",
        app_rel,
        lambda t: t.replace(
            "</Project>", "<?evil data?></Project>"),
        "processing instruction")
    semantic_xml(
        "csproj tail text, digest updated", app_rel,
        lambda t: t.replace(
            "</PropertyGroup>", "</PropertyGroup>evil", 1),
        "tail text")
    semantic_xml(
        "AndroidManifest processing instruction, digest "
        "updated", "src/android/AndroidManifest.xml",
        lambda t: t.replace(
            "</manifest>", "<?evil data?></manifest>"),
        "processing instruction")
    semantic_xml(
        "AndroidManifest tail text, digest updated",
        "src/android/AndroidManifest.xml",
        lambda t: t.replace(
            "</application>", "</application>evil", 1),
        "tail text")
    semantic_xml(
        "app.manifest tail text, digest updated",
        "src/windows/DjnProctor.App/app.manifest",
        lambda t: t.replace(
            'name="DjnProctor.app" />',
            'name="DjnProctor.app" />evil', 1),
        "tail text")
    # The self-pin anchor: a weakened check-versions.sh
    # passes itself, so the mutation harness refuses it
    # by the digest pinned there.
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    with open(os.path.join(
            tree, "scripts/check-versions.sh"), "a",
            encoding="utf-8") as handle:
        handle.write("# weakened guard\n")
    result = run_in(
        tree, ["python3", "-I", "scripts/mutation-test.py",
               "--only", "bogus"])
    record("versions",
           "tampered check-versions refused by the "
           "mutation harness digest",
           result.returncode != 0
           and "differs from the digest pinned here"
           in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    # A UTF-8 byte-order mark in a prose document does
    # not refuse, as the documents state; a password
    # policy and a public signing certificate named in
    # one pass too. (Code and configuration refuse a
    # BOM above.)
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    readme = os.path.join(tree, "README.md")
    readme_bytes = open(readme, "rb").read()
    open(readme, "wb").write(b"\xef\xbb\xbf" + readme_bytes)
    with open(readme, "a", encoding="utf-8") as handle:
        handle.write(
            "\nChoose a long passphrase. The public "
            "signing certificate is printed above.\n")
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions",
           "UTF-8 BOM in prose, password policy and "
           "public signing certificate wording pass",
           result.returncode == 0,
           result.stdout.strip() + result.stderr.strip())
    # Abbreviated review markers, in each shape they
    # take: a comment tag, a string tag of the kind
    # test-case names carry, an identifier prefix and
    # the joined spelling in a string and a document.
    # Assembled at runtime so this file carries none
    # of the literals itself.
    tag = "r" + "31"
    for name, content in (
            ("abbreviated review marker in a comment",
             "// " + tag + " fix\nclass Evil {}\n"),
            ("abbreviated review marker in a string",
             "class Evil { string Name = \"" + tag
             + " pending case\"; }\n"),
            ("abbreviated review marker as an identifier",
             "class Evil { void " + tag
             + "Tests() {} }\n"),
            ("joined review marker in a string",
             "class Evil { string Name = \"round"
             + "31 pending case\"; }\n")):
        added(name, "src/windows/DjnProctor.Core/Evil.cs",
              content, needle="internal review marker")
    added("abbreviated review marker in a document",
          "docs/EXTRA.md",
          "# Extra\n\nThe " + tag + " pass changed this.\n",
          needle="internal review marker")
    # The spelled-out, spaced, Arabic and bare-tag forms
    # in a document, and the capital and four-digit
    # identifier forms in source. Assembled at runtime
    # so this file carries none of the literals itself.
    word = "round"
    for name, sentence in (
            ("spelled-out zero review marker in a document",
             "The " + word + " zero pass changed this."),
            ("spelled-out forty review marker in a document",
             "The " + word + " forty pass changed this."),
            ("spaced review marker in a document",
             "The " + word + " 32 pass changed this."),
            ("Arabic zero review marker in a document",
             "\u062c\u0648\u0644\u0629 "
             "\u0635\u0641\u0631."),
            ("bare shrinker tag in a document",
             "The r" + "8 pass changed this.")):
        mutated(name, "README.md",
                lambda text, s=sentence:
                text + "\n" + s + "\n",
                needle="internal review marker")
    for name, ident in (
            ("capital review marker as an identifier",
             "R" + "32Fix"),
            ("four-digit review marker as an identifier",
             "r" + "1000Fix")):
        added(name, "src/windows/DjnProctor.Core/Evil.cs",
              "class Evil { void " + ident + "() {} }\n",
              needle="internal review marker")
    # The shrinker shares the tag shape: naming it in
    # a comment, with its context, must keep passing.
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    with open(os.path.join(
            tree, "src/windows/DjnProctor.Core/Guards.cs"),
            "a", encoding="utf-8") as handle:
        handle.write(
            "// The R8 shrinker writes the dex; the R8 "
            "rules and the R8 jar are pinned.\n")
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions",
           "shrinker named in a comment passes",
           result.returncode == 0,
           result.stdout.strip() + result.stderr.strip())
    # Reached through a symlink, the guard would judge
    # whatever tree the link points at: the tree, the
    # script file, the working directory and the
    # scripts directory are each refused by name,
    # before any verdict is produced.
    tree_link = os.path.join(tmp, "tree-link")
    if os.path.lexists(tree_link):
        os.remove(tree_link)
    os.symlink(base, tree_link)
    result = run_in(tmp, ["bash", os.path.join(
        tree_link, "scripts/check-versions.sh")])
    record("versions",
           "check-versions through a symlinked tree",
           result.returncode != 0
           and "refusing to run through the symlink"
           in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    result = run_in(tree_link,
                    ["bash", "scripts/check-versions.sh"])
    record("versions",
           "check-versions with a symlinked working tree",
           result.returncode != 0
           and "refusing to run through the symlink"
           in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    script_link = os.path.join(tmp, "check-link.sh")
    if os.path.lexists(script_link):
        os.remove(script_link)
    os.symlink(os.path.join(
        base, "scripts/check-versions.sh"), script_link)
    result = run_in(base, ["bash", script_link])
    record("versions",
           "check-versions through a symlinked script file",
           result.returncode != 0
           and "refusing to run through the symlink"
           in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    tree = os.path.join(tmp, "mut")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    shutil.copytree(base, tree)
    shutil.rmtree(os.path.join(tree, "scripts"))
    os.symlink(os.path.join(base, "scripts"),
               os.path.join(tree, "scripts"))
    result = run_in(tree, ["bash", "scripts/check-versions.sh"])
    record("versions",
           "check-versions through a symlinked scripts "
           "directory",
           result.returncode != 0
           and "refusing to run through the symlink"
           in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    # Serialising the versions group, or dropping the
    # PWD assignment, under a pin update: only the
    # semantic shape guard can refuse either.
    semantic_pin(
        "mutation versions group serialised, pin updated",
        "scripts/mutation-test.py",
        lambda t: t.replace("max_workers=workers",
                            "max_workers=1"),
        "parallel versions mutations")
    semantic_pin(
        "mutation worker count fixed at one, pin updated",
        "scripts/mutation-test.py",
        lambda t: t.replace(
            "workers = max(1, min(8, os.cpu_count() or 1))",
            "workers = 1"),
        "parallel versions mutations")
    semantic_pin(
        "mutation subprocess PWD dropped, pin updated",
        "scripts/mutation-test.py",
        lambda t: t.replace('full_env["PWD"] = tree',
                            'full_env.pop("PWD", None)'),
        "PWD assignment")
    flush_queue()


# ------------------------------------------------------- update-notices
def notices_mutations(tmp):
    tree = copy_tree(os.path.join(tmp, "notices"))
    result = run_in(tree, ["bash", "scripts/update-notices.sh",
                           "--bogus"])
    record("notices", "unknown argument refused, nothing written",
           result.returncode != 0)
    result = run_in(tree, ["bash", "scripts/update-notices.sh",
                           "--check", "extra"])
    record("notices", "extra argument refused", result.returncode != 0)

    cache = os.path.join(tmp, "nuget")
    real = os.environ.get("NUGET_PACKAGES") or os.path.join(
        os.path.expanduser("~"), ".nuget", "packages")
    os.makedirs(cache)
    for name in os.listdir(real):
        os.symlink(os.path.join(real, name), os.path.join(cache, name))

    def fresh_cache(package):
        """Replace one symlinked package with a mutable copy."""
        link = os.path.join(cache, package)
        if os.path.islink(link):
            os.unlink(link)
            shutil.copytree(os.path.join(real, package), link)
        return link

    def check(name):
        result = run_in(tree, ["bash", "scripts/update-notices.sh",
                               "--check"],
                        env={"NUGET_PACKAGES": cache})
        record("notices", name,
               refusal_counts(result, notices_baseline),
               result.stdout.strip() + result.stderr.strip())

    # Baseline first, as in the versions group: a check
    # that already refuses unmutated would count every
    # mutation below as caught for the wrong reason.
    notices_baseline = run_in(
        tree, ["bash", "scripts/update-notices.sh", "--check"],
        env={"NUGET_PACKAGES": cache})
    record("notices", "baseline copy passes",
           notices_baseline.returncode == 0,
           notices_baseline.stderr.strip())
    if notices_baseline.returncode != 0:
        record("notices",
               "baseline failed; group stopped, no mutation "
               "counted", False, notices_baseline.stderr.strip())
        return

    di = fresh_cache(
        "microsoft.extensions.dependencyinjection.abstractions")
    # The cache may hold other versions of the package too; the
    # mutation must land in the locked version's directory, the
    # one update-notices.sh actually reads.
    lock_data = json.load(open(os.path.join(
        tree, "src/windows/DjnProctor.App/packages.lock.json")))
    di_version = next(
        info["resolved"]
        for deps in lock_data["dependencies"].values()
        for name, info in deps.items()
        if name == "Microsoft.Extensions.DependencyInjection."
                   "Abstractions")
    version_dir = os.path.join(di, di_version)
    notice = os.path.join(version_dir, "THIRD-PARTY-NOTICES.TXT")
    original = open(notice, "rb").read()
    open(notice, "wb").write(original + b"tampered\n")
    check("extracted notice tampered")
    open(notice, "wb").write(original)

    nupkg = next(os.path.join(version_dir, f)
                 for f in os.listdir(version_dir)
                 if f.endswith(".nupkg"))
    sidecar = nupkg + ".sha512"
    original_sidecar = open(sidecar).read()
    open(sidecar, "w").write("A" * 88 + "\n")
    check("sidecar tampered")
    open(sidecar, "w").write(" " + original_sidecar)
    check("sidecar padded with a leading space")
    open(sidecar, "w").write(
        original_sidecar.rstrip("\n") + " \n")
    check("sidecar padded with a trailing space")
    open(sidecar, "w").write(original_sidecar)

    # An extra package in the lock file refuses here too,
    # not only in check-versions.sh: the notices must not
    # silently ignore a shipped package.
    lock_path = os.path.join(
        tree, "src/windows/DjnProctor.App/packages.lock.json")
    lock_original = open(lock_path).read()
    open(lock_path, "w").write(lock_original.replace(
        '"djnproctor.core"',
        '"Evil": {"type": "Direct", '
        '"requested": "[1.0.0, )", "resolved": "1.0.0", '
        '"contentHash": "AAAA"}, "djnproctor.core"', 1))
    result = run_in(tree, ["bash", "scripts/update-notices.sh",
                           "--check"],
                    env={"NUGET_PACKAGES": cache})
    record("notices", "extra lock package refused",
           refusal_counts(result, notices_baseline,
                          needle="lock file package set"),
           result.stdout.strip() + result.stderr.strip())
    open(lock_path, "w").write(lock_original)

    # Duplicate contentHash key in .nupkg.metadata, bogus value
    # first and the locked one second: a plain JSON load keeps
    # the second and passes, so only the duplicate-key refusal
    # catches this.
    meta = os.path.join(version_dir, ".nupkg.metadata")
    original_meta = open(meta).read()
    meta_obj = json.loads(original_meta)
    open(meta, "w").write(
        '{"version": 2, "contentHash": "AAAA", "contentHash": '
        + json.dumps(meta_obj["contentHash"])
        + ', "source": ' + json.dumps(meta_obj["source"]) + "}")
    check("metadata duplicate contentHash key, bogus first")
    open(meta, "w").write(original_meta)
    # The same metadata in UTF-16: encoding
    # auto-detection must not accept it.
    open(meta, "wb").write(original_meta.encode("utf-16"))
    check("metadata in UTF-16")
    open(meta, "w").write(original_meta)

    # Consistent tamper: rebuild the .nupkg with a changed notice,
    # rewrite the sidecar and the extracted copy to match. Only
    # the pinned SHA-512 can catch this.
    with zipfile.ZipFile(nupkg) as z:
        members = [(i.filename, z.read(i.filename))
                   for i in z.infolist()]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for member, body in members:
            if member == "THIRD-PARTY-NOTICES.TXT":
                body = body + b"tampered\n"
            z.writestr(member, body)
    open(nupkg, "wb").write(buf.getvalue())
    digest = base64.b64encode(
        hashlib.sha512(buf.getvalue()).digest()).decode()
    open(sidecar, "w").write(digest + "\n")
    open(notice, "wb").write(original + b"tampered\n")
    check("nupkg+sidecar+extracted consistent tamper")

    # Duplicate member inside the .nupkg, sidecar consistent.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for member, body in members:
            z.writestr(member, body)
        z.writestr("THIRD-PARTY-NOTICES.TXT", b"second copy\n")
    open(nupkg, "wb").write(buf.getvalue())
    digest = base64.b64encode(
        hashlib.sha512(buf.getvalue()).digest()).decode()
    open(sidecar, "w").write(digest + "\n")
    check("duplicate .nupkg member")

    # Restore the DI cache copy the mutations above
    # tampered, so the MIT mutation below is judged on
    # its own refusal, not an earlier tamper's.
    for entry in os.listdir(os.path.join(
            real,
            "microsoft.extensions.dependencyinjection."
            "abstractions", di_version)):
        source = os.path.join(
            real,
            "microsoft.extensions.dependencyinjection."
            "abstractions", di_version, entry)
        if os.path.isfile(source):
            shutil.copy(source,
                        os.path.join(version_dir, entry))

    # MIT judged by meaning: the PDFsharp nuspec licence
    # expression becomes MIT joined to another licence,
    # with the .nupkg, its sidecar, the extracted nuspec
    # and the pinned SHA-512 in the copied script all
    # updated to match -- only the semantic MIT check can
    # refuse it.
    pdf_dir = fresh_cache("pdfsharp")
    pdf_version = next(
        info["resolved"]
        for deps in lock_data["dependencies"].values()
        for name, info in deps.items() if name == "PDFsharp")
    pdf_vdir = os.path.join(pdf_dir, pdf_version)
    pdf_nupkg = os.path.join(
        pdf_vdir, f"pdfsharp.{pdf_version}.nupkg")
    with zipfile.ZipFile(pdf_nupkg) as z:
        pdf_members = [(i.filename, z.read(i.filename))
                       for i in z.infolist()]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for member, body in pdf_members:
            if member.lower().endswith(".nuspec"):
                body = body.replace(
                    b">MIT</license>",
                    b">MIT OR Apache-2.0</license>")
                open(os.path.join(pdf_vdir, "pdfsharp.nuspec"),
                     "wb").write(body)
            z.writestr(member, body)
    open(pdf_nupkg, "wb").write(buf.getvalue())
    pdf_digest = base64.b64encode(
        hashlib.sha512(buf.getvalue()).digest()).decode()
    open(pdf_nupkg + ".sha512", "w").write(pdf_digest + "\n")
    script_path = os.path.join(tree, "scripts/update-notices.sh")
    script_text = open(script_path).read()
    old_pin = next(
        line for line in script_text.splitlines()
        if '"pdfsharp":' in line)
    open(script_path, "w").write(script_text.replace(
        old_pin, f'    "pdfsharp": "{pdf_digest}",'))
    result = run_in(tree, ["bash", "scripts/update-notices.sh",
                           "--check"],
                    env={"NUGET_PACKAGES": cache})
    record("notices",
           "nuspec MIT expression joined to another licence, "
           "pins updated",
           refusal_counts(result, notices_baseline,
                          needle="MIT licence expression"),
           result.stdout.strip() + result.stderr.strip())


# ----------------------------------------------------------------- SBOM
def sbom_mutations(tmp):
    stage = os.path.join(tmp, "stage")
    os.makedirs(stage)
    release = os.path.join(ROOT, "publish/release")
    for name in os.listdir(release):
        shutil.copy(os.path.join(release, name),
                    os.path.join(stage, name))
    sbom_path = os.path.join(stage, "sbom.spdx.json")
    original = open(sbom_path).read()

    def validate():
        return run_in(ROOT, ["python3", "-I", "scripts/validate-sbom.py",
                             stage])

    sbom_baseline = validate()
    record("sbom", "baseline staged SBOM passes",
           sbom_baseline.returncode == 0,
           sbom_baseline.stderr.strip())
    if sbom_baseline.returncode != 0:
        # As in the versions group: a staged SBOM that
        # already fails would count every mutation below
        # as caught for the baseline's reason alone.
        record("sbom",
               "baseline failed; group stopped, no mutation "
               "counted", False, sbom_baseline.stderr.strip())
        return

    def mutated(name, transform, needle=None):
        sbom = json.loads(original)
        transform(sbom)
        open(sbom_path, "w").write(json.dumps(sbom, indent=2))
        result = validate()
        record("sbom", name,
               refusal_counts(result, sbom_baseline, needle),
               result.stdout.strip() + result.stderr.strip())
        open(sbom_path, "w").write(original)

    def package(sbom, name):
        return next(p for p in sbom["packages"] if p["name"] == name)

    mutated("package version changed",
            lambda s: package(s, "PDFsharp").update(
                versionInfo="6.2.5"))
    mutated("package supplier changed",
            lambda s: package(s, "PDFsharp").update(
                supplier="Organization: Someone Else"))
    mutated("package licence changed",
            lambda s: package(s, "PDFsharp").update(
                licenseConcluded="Apache-2.0"))
    mutated("package checksum changed",
            lambda s: package(s, "PDFsharp")["checksums"][0].update(
                checksumValue="0" * 128))
    mutated("package download location changed",
            lambda s: package(s, "PDFsharp").update(
                downloadLocation="https://evil.example/PDFsharp"))
    mutated("package purl changed",
            lambda s: package(s, "PDFsharp")["externalRefs"][0].update(
                referenceLocator="pkg:nuget/PDFsharp@6.2.5"))
    mutated("ICC package removed",
            lambda s: s.update(packages=[
                p for p in s["packages"]
                if p["name"] != "sRGB2014.icc"]))
    mutated("extra package added",
            lambda s: s["packages"].append(
                dict(package(s, "PDFsharp"), name="Evil")))
    mutated("duplicate package",
            lambda s: s["packages"].append(package(s, "PDFsharp")))
    mutated("relationship removed",
            lambda s: s["relationships"].pop())
    mutated("relationship added",
            lambda s: s["relationships"].append({
                "spdxElementId": "SPDXRef-Package-PDFsharp",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "SPDXRef-Package-DjnProctor"}))
    mutated("file hash changed",
            lambda s: s["files"][0]["checksums"][0].update(
                checksumValue="0" * 64))
    mutated("extracted licence text changed",
            lambda s: s["hasExtractedLicensingInfos"][0].update(
                extractedText="MIT"))
    mutated("namespace changed",
            lambda s: s.update(documentNamespace=(
                "https://github.com/Ziad-Dev187/djn-proctor/sbom/x")))
    mutated("documentDescribes shrunk",
            lambda s: s["documentDescribes"].pop())
    mutated("creator changed",
            lambda s: s["creationInfo"].update(
                creators=["Tool: something else"]))
    mutated("filesAnalyzed 0 instead of false",
            lambda s: package(s, "PDFsharp").update(filesAnalyzed=0))
    now = datetime.datetime.now(datetime.timezone.utc)
    mutated("creation date impossible (30 February)",
            lambda s: s["creationInfo"].update(
                created=f"{now.year}-02-30T00:00:00Z"))
    mutated("creation date in the future",
            lambda s: s["creationInfo"].update(created=(
                now + datetime.timedelta(days=30)).strftime(
                    "%Y-%m-%dT%H:%M:%SZ")))
    mutated("creation date before 2020",
            lambda s: s["creationInfo"].update(
                created="2019-12-31T23:59:59Z"))

    # Stage-level mutations: the whole staged set is tampered
    # consistently (SBOM file hashes, namespace digest and
    # SHA256SUMS recomputed over the mutated files, as a
    # regeneration would), so each one is refused by the check
    # that names it, not by a stale hash.
    original_files = {
        name: open(os.path.join(stage, name), "rb").read()
        for name in os.listdir(stage)}

    def restore_stage():
        for name in os.listdir(stage):
            if name not in original_files:
                os.remove(os.path.join(stage, name))
        for name, body in original_files.items():
            path = os.path.join(stage, name)
            if os.path.islink(path) or not os.path.isfile(path) or \
                    open(path, "rb").read() != body:
                if os.path.lexists(path):
                    os.remove(path)
                open(path, "wb").write(body)
            # An executable-bit mutation must not leak into
            # the next stage mutation through restore: the
            # EXE goes back executable, everything else
            # plain, exactly as make-release.sh stages it.
            os.chmod(path, 0o755 if name == "DjnProctor.exe"
                     else 0o644)

    def restage(sbom=None):
        hashes = {
            name: hashlib.sha256(open(
                os.path.join(stage, name), "rb").read()).hexdigest()
            for name in ("DjnProctor.exe", "djn-proctor.apk")}
        if sbom is not None:
            for entry in sbom["files"]:
                entry["checksums"][0]["checksumValue"] = \
                    hashes[entry["fileName"][2:]]
            digest = hashlib.sha256(
                (hashes["DjnProctor.exe"]
                 + hashes["djn-proctor.apk"]).encode()
            ).hexdigest()[:16]
            sbom["documentNamespace"] = \
                sbom["documentNamespace"].rsplit("-", 1)[0] \
                + "-" + digest
            open(sbom_path, "w").write(json.dumps(sbom, indent=2))
        lines = []
        for name in ("DjnProctor.exe", "LICENSE", "NOTICE",
                     "THIRD-PARTY-NOTICES.txt", "djn-proctor.apk",
                     "sbom.spdx.json"):
            lines.append(hashlib.sha256(open(
                os.path.join(stage, name), "rb").read()).hexdigest()
                + "  " + name)
        open(os.path.join(stage, "SHA256SUMS"), "w").write(
            "\n".join(lines) + "\n")

    def stage_mutated(name, fn, needle=None):
        try:
            env = fn()
            if not isinstance(env, dict):
                env = None
            result = run_in(
                ROOT, ["python3", "-I", "scripts/validate-sbom.py", stage],
                env=env)
            record("sbom", name,
                   refusal_counts(result, sbom_baseline, needle),
                   result.stdout.strip() + result.stderr.strip())
        finally:
            restore_stage()

    # The restage helper itself must produce a passing stage,
    # or every mutation below could be caught by its sloppiness.
    restage(json.loads(original))
    result = validate()
    record("sbom", "baseline restaged consistently passes",
           result.returncode == 0, result.stderr.strip())
    restore_stage()

    def raw_sbom(text):
        assert text != original
        open(sbom_path, "w").write(text)
        restage()

    stage_mutated("duplicate top-level JSON key, bogus first",
                  lambda: raw_sbom(original.replace(
                      "{\n", '{\n  "spdxVersion": "SPDX-2.2",\n', 1)))
    stage_mutated("duplicate nested JSON key, bogus first",
                  lambda: raw_sbom(original.replace(
                      '"filesAnalyzed": false',
                      '"filesAnalyzed": true, '
                      '"filesAnalyzed": false', 1)))
    stage_mutated("extra file in the stage", lambda: open(
        os.path.join(stage, "evil.txt"), "w").write("x"))
    stage_mutated("missing file in the stage", lambda: os.remove(
        os.path.join(stage, "NOTICE")))

    def garbage_apk():
        open(os.path.join(stage, "djn-proctor.apk"), "wb").write(
            b"not an apk" * 1024)
        restage(json.loads(original))

    stage_mutated("garbage APK, hashes updated everywhere",
                  garbage_apk)

    sums = original_files["SHA256SUMS"].decode()
    for name, text in (
            ("SHA256SUMS single-space separator",
             sums.replace("  ", " ", 1)),
            ("SHA256SUMS uppercase digest", sums.upper().replace(
                "DJNPROCTOR.EXE", "DjnProctor.exe").replace(
                "THIRD-PARTY-NOTICES.TXT",
                "THIRD-PARTY-NOTICES.txt").replace(
                "SBOM.SPDX.JSON", "sbom.spdx.json").replace(
                "DJN-PROCTOR.APK", "djn-proctor.apk")),
            ("SHA256SUMS no trailing newline", sums.rstrip("\n")),
            ("SHA256SUMS extra blank line", sums + "\n"),
            ("SHA256SUMS lines reordered",
             "\n".join(reversed(sums.strip().split("\n"))) + "\n")):
        stage_mutated(name, lambda text=text: open(
            os.path.join(stage, "SHA256SUMS"), "w").write(text))

    def exe_with_deps(transform):
        data = original_files["DjnProctor.exe"]
        entries = vb.bundle_info(data)["entries"]
        bodies, raw = {}, {}
        for entry, (offset, size, compressed, _t) in \
                entries.items():
            raw[entry] = data[offset:offset + (compressed or size)]
            bodies[entry] = vb.entry_bytes(data, entries, entry)
        deps = json.loads(bodies["DjnProctor.deps.json"])
        transform(deps)
        bodies["DjnProctor.deps.json"] = json.dumps(
            deps, indent=2).encode()
        return rebuild_exe(data, entries, bodies, raw,
                           changed={"DjnProctor.deps.json"})

    def runtimepack_drift():
        sbom = json.loads(original)
        pack = package(
            sbom, "Microsoft.NETCore.App.Runtime.win-x64")
        drifted = pack["versionInfo"].rsplit(".", 1)[0] + ".99"

        def transform(deps):
            for section in (deps["libraries"], *(
                    deps["targets"][t] for t in deps["targets"])):
                for key in list(section):
                    if key.startswith(
                            "runtimepack.Microsoft.NETCore.App."
                            "Runtime.win-x64/"):
                        section[key.rsplit("/", 1)[0]
                                + "/" + drifted] = section.pop(key)
        open(os.path.join(stage, "DjnProctor.exe"), "wb").write(
            exe_with_deps(transform))
        pack["versionInfo"] = drifted
        pack["downloadLocation"] = pack["downloadLocation"].rsplit(
            "/", 1)[0] + "/" + drifted
        pack["externalRefs"][0]["referenceLocator"] = \
            pack["externalRefs"][0]["referenceLocator"].rsplit(
                "@", 1)[0] + "@" + drifted
        restage(sbom)

    stage_mutated("runtimepack version drifted, SBOM regenerated",
                  runtimepack_drift)

    def extra_library():
        def transform(deps):
            deps["libraries"]["Evil/1.0.0"] = {
                "type": "package", "serviceable": True,
                "sha512": "sha512-AAAA"}
            target = next(t for t in deps["targets"]
                          if deps["targets"][t])
            deps["targets"][target]["Evil/1.0.0"] = {
                "runtime": {"lib/net10.0/Evil.dll": {}}}
        open(os.path.join(stage, "DjnProctor.exe"), "wb").write(
            exe_with_deps(transform))
        sbom = json.loads(original)
        sbom["packages"].append(dict(
            package(sbom, "PDFsharp"), name="Evil",
            versionInfo="1.0.0", SPDXID="SPDXRef-Package-Evil"))
        restage(sbom)

    stage_mutated("extra library in deps.json and SBOM",
                  extra_library)

    # A .nupkg rebuilt with tampered content, its sidecar
    # rewritten to match and the SBOM checksum updated to match:
    # only the pinned SHA-512 table can refuse it. The fake
    # cache symlinks the real one except for the one package
    # version under mutation, so every other check still runs
    # against the genuine cache.
    def fake_cache(mode):
        cache = os.path.join(tmp, "sbom-nuget-" + mode)
        real = os.environ.get("NUGET_PACKAGES") or os.path.join(
            os.path.expanduser("~"), ".nuget", "packages")
        target = ("microsoft.extensions.dependencyinjection."
                  "abstractions")
        sbom = json.loads(original)
        pkg = package(
            sbom, "Microsoft.Extensions.DependencyInjection."
                  "Abstractions")
        version = pkg["versionInfo"]
        os.makedirs(cache)
        for name in os.listdir(real):
            if name != target:
                os.symlink(os.path.join(real, name),
                           os.path.join(cache, name))
        package_dir = os.path.join(cache, target)
        os.makedirs(package_dir)
        for other in os.listdir(os.path.join(real, target)):
            if other != version:
                os.symlink(os.path.join(real, target, other),
                           os.path.join(package_dir, other))
        version_dir = os.path.join(package_dir, version)
        os.makedirs(version_dir)
        nupkg_name = f"{target}.{version}.nupkg"
        real_dir = os.path.join(real, target, version)
        for entry in os.listdir(real_dir):
            if entry not in (nupkg_name, nupkg_name + ".sha512"):
                os.symlink(os.path.join(real_dir, entry),
                           os.path.join(version_dir, entry))
        real_nupkg = os.path.join(real_dir, nupkg_name)
        sidecar = os.path.join(version_dir, nupkg_name + ".sha512")
        if mode == "padded-sidecar":
            os.symlink(real_nupkg,
                       os.path.join(version_dir, nupkg_name))
            open(sidecar, "w").write(
                " " + open(real_nupkg + ".sha512").read())
            restage(sbom)
        else:
            with zipfile.ZipFile(real_nupkg) as z:
                members = [(i.filename, z.read(i.filename))
                           for i in z.infolist()]
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w",
                                 zipfile.ZIP_DEFLATED) as z:
                for member, body in members:
                    if member == "THIRD-PARTY-NOTICES.TXT":
                        body = body + b"tampered\n"
                    z.writestr(member, body)
            open(os.path.join(version_dir, nupkg_name),
                 "wb").write(buf.getvalue())
            digest = hashlib.sha512(buf.getvalue())
            open(sidecar, "w").write(
                base64.b64encode(digest.digest()).decode() + "\n")
            pkg["checksums"][0]["checksumValue"] = digest.hexdigest()
            restage(sbom)
        return {"NUGET_PACKAGES": cache}

    stage_mutated("nupkg+sidecar+SBOM consistent tamper",
                  lambda: fake_cache("consistent"))
    stage_mutated("padded sidecar in the cache validate-sbom reads",
                  lambda: fake_cache("padded-sidecar"))

    # A symlinked SBOM with identical bytes, and a symlinked
    # stage directory: names and hashes all agree, so only the
    # regular-file rule can refuse them.
    def symlinked_sbom():
        outside = os.path.join(tmp, "outside-sbom.json")
        open(outside, "w").write(original)
        os.remove(sbom_path)
        os.symlink(outside, sbom_path)
    stage_mutated("sbom.spdx.json is a symlink", symlinked_sbom)
    stage_link = os.path.join(tmp, "stage-link")
    os.symlink(stage, stage_link)
    result = run_in(ROOT, ["python3", "-I",
                           "scripts/validate-sbom.py", stage_link])
    record("sbom", "stage directory is a symlink",
           result.returncode != 0 and "symlink" in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    # The same link one level up, and privilege or
    # world-writable bits on the stage and its files.
    parent_link = os.path.join(tmp, "stage-parent-link")
    os.symlink(tmp, parent_link)
    result = run_in(
        ROOT, ["python3", "-I", "scripts/validate-sbom.py",
               os.path.join(parent_link, "stage")])
    record("sbom", "stage through a symlinked parent refused",
           result.returncode != 0
           and "passes through the symlink" in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    for label, mode in (("setuid", 0o4755),
                        ("setgid", 0o2755),
                        ("world-writable", 0o0666)):
        stage_mutated(
            f"staged LICENSE {label} bit",
            lambda m=mode: os.chmod(
                os.path.join(stage, "LICENSE"), m),
            needle="setuid/setgid or world-writable")
    os.chmod(stage, 0o777)
    result = validate()
    record("sbom", "world-writable stage directory refused",
           result.returncode != 0
           and "world-writable" in result.stderr,
           result.stdout.strip() + result.stderr.strip())
    os.chmod(stage, 0o755)
    stage_mutated("sbom deep JSON nesting", lambda: raw_sbom(
        '{"x":' + "[" * 5000 + "]" * 5000 + "}"))

    # SBOM probes: BigGustave as a shipped
    # component, copyright texts, purl spelling, creation
    # date forms, and licence files that are executable.
    # Each record names the refusal it must produce, and
    # restage() keeps SHA256SUMS and the namespace digest
    # consistent, so the semantic check named is the one
    # that refuses, not a stale hash.
    def sbom_mutated(name, transform, needle):
        def apply():
            sbom = json.loads(original)
            transform(sbom)
            restage(sbom)
        stage_mutated(name, apply, needle=needle)

    sbom_mutated(
        "BigGustave package removed, hashes updated",
        lambda s: s.update(packages=[
            p for p in s["packages"]
            if p["name"] != "BigGustave"]),
        "SBOM packages")
    sbom_mutated(
        "BigGustave supplier changed, hashes updated",
        lambda s: package(s, "BigGustave").update(
            supplier="Organization: Someone Else"),
        "SBOM package BigGustave")
    sbom_mutated(
        "BigGustave licence asserted MIT, hashes updated",
        lambda s: package(s, "BigGustave").update(
            licenseConcluded="MIT", licenseDeclared="MIT"),
        "SBOM package BigGustave")
    sbom_mutated(
        "BigGustave version asserted, hashes updated",
        lambda s: package(s, "BigGustave").update(
            versionInfo="1.0.0"),
        "SBOM package BigGustave")
    sbom_mutated(
        "BigGustave public-domain comment dropped, hashes updated",
        lambda s: package(s, "BigGustave").update(
            comment="PNG reader."),
        "SBOM package BigGustave")
    sbom_mutated(
        "BigGustave download location asserted, hashes updated",
        lambda s: package(s, "BigGustave").update(
            downloadLocation="https://example.com/BigGustave"),
        "SBOM package BigGustave")
    sbom_mutated(
        "BigGustave purl added, hashes updated",
        lambda s: package(s, "BigGustave").update(
            externalRefs=[{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": "pkg:nuget/biggustave@1.0.0"}]),
        "SBOM package BigGustave")
    sbom_mutated(
        "PDFsharp CONTAINS BigGustave removed, hashes updated",
        lambda s: s.update(relationships=[
            r for r in s["relationships"]
            if r["relatedSpdxElement"]
            != "SPDXRef-Package-BigGustave"]),
        "SBOM relationships differ")
    for pkg_name, copyright_text in (
            ("PDFsharp", "Copyright (c) 2025 empira Software GmbH"),
            ("PDFsharp", "NOASSERTION"),
            ("DjnProctor", "Copyright (c) Someone Else"),
            ("DjnProctor-Android", "NOASSERTION"),
            ("sRGB2014.icc", "Copyright Someone Else, 2015"),
            ("Microsoft.NETCore.App.Host.win-x64", "NOASSERTION")):
        sbom_mutated(
            f"{pkg_name} copyright {copyright_text!r}, "
            "hashes updated",
            lambda s, n=pkg_name, c=copyright_text:
                package(s, n).update(copyrightText=c),
            f"SBOM package {pkg_name}")
    sbom_mutated(
        "PDFsharp purl name uppercased, hashes updated",
        lambda s: package(s, "PDFsharp")["externalRefs"][0].update(
            referenceLocator="pkg:nuget/PDFsharp@6.2.4"),
        "SBOM package PDFsharp")
    sbom_mutated(
        "PDFsharp purl type changed, hashes updated",
        lambda s: package(s, "PDFsharp")["externalRefs"][0].update(
            referenceType="maven-central"),
        "SBOM package PDFsharp")
    sbom_mutated(
        "runtime purl version drifted, hashes updated",
        lambda s: package(
            s, "Microsoft.NETCore.App.Runtime.win-x64"
        )["externalRefs"][0].update(
            referenceLocator=package(
                s, "Microsoft.NETCore.App.Runtime.win-x64"
            )["externalRefs"][0]["referenceLocator"].rsplit(
                "@", 1)[0] + "@0.0.1"),
        "SBOM package Microsoft.NETCore.App.Runtime.win-x64")
    sbom_mutated(
        "app purl added, hashes updated",
        lambda s: package(s, "DjnProctor").update(
            externalRefs=[{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": "pkg:nuget/djnproctor@1.0.0"}]),
        "SBOM package DjnProctor")
    for date_name, created in (
            ("offset instead of Z", "2026-12-25T00:00:00+00:00"),
            ("fractional seconds", "2026-12-25T00:00:00.000Z"),
            ("date only", "2026-12-25"),
            ("space instead of T", "2026-12-25 00:00:00Z"),
            ("impossible hour", "2026-12-25T25:00:00Z"),
            ("leap second", "2026-12-25T23:59:60Z")):
        sbom_mutated(
            f"creation date {date_name}, hashes updated",
            lambda s, c=created: s["creationInfo"].update(
                created=c),
            "SBOM creation")
    sbom_mutated(
        "SBOM comment ILLink/runtime precision dropped, "
        "hashes updated",
        lambda s: s.update(
            comment="Shipped components only."),
        "SBOM comment differs")
    sbom_mutated(
        "creationInfo extra key, hashes updated",
        lambda s: s["creationInfo"].update(comment="extra"),
        "SBOM creationInfo")
    sbom_mutated(
        "creators organisation dropped, hashes updated",
        lambda s: s["creationInfo"].update(
            creators=["Tool: scripts/make-release.sh"]),
        "SBOM creationInfo")
    sbom_mutated(
        "extracted licence id changed, hashes updated",
        lambda s: s["hasExtractedLicensingInfos"][0].update(
            licenseId="LicenseRef-MIT"),
        "SBOM hasExtractedLicensingInfos differs")
    sbom_mutated(
        "extracted licence commercial comment freed, "
        "hashes updated",
        lambda s: s["hasExtractedLicensingInfos"][0].update(
            comment="Commercial use is free."),
        "SBOM hasExtractedLicensingInfos differs")
    for licence_name in ("LICENSE", "NOTICE",
                         "THIRD-PARTY-NOTICES.txt"):
        stage_mutated(
            f"staged {licence_name} executable",
            lambda n=licence_name: os.chmod(
                os.path.join(stage, n), 0o755),
            needle=f"staged {licence_name} is executable")
    # Only the EXE is a program: the APK, the SBOM and
    # SHA256SUMS refuse an executable bit the same way.
    for plain_name in ("djn-proctor.apk", "sbom.spdx.json",
                       "SHA256SUMS"):
        stage_mutated(
            f"staged {plain_name} executable",
            lambda n=plain_name: os.chmod(
                os.path.join(stage, n), 0o755),
            needle=f"staged {plain_name} is executable")
    # A UTF-16 SBOM with sums restaged to match: the
    # parser's encoding auto-detection must not accept
    # what every other text check refuses.
    def utf16_sbom():
        open(sbom_path, "wb").write(original.encode("utf-16"))
        restage()
    stage_mutated("SBOM in UTF-16, hashes updated", utf16_sbom,
                  needle="UTF-8")
    # Creation dates outside the honest window refuse by
    # name, not only malformed date shapes.
    sbom_mutated(
        "creation date in the future, hashes updated",
        lambda s: s["creationInfo"].update(
            created="2099-01-01T00:00:00Z"),
        "is in the future")
    sbom_mutated(
        "creation date predating the project, hashes updated",
        lambda s: s["creationInfo"].update(
            created="2019-12-31T23:59:59Z"),
        "predates")
    stage_mutated(
        "staged EXE not executable",
        lambda: os.chmod(os.path.join(stage, "DjnProctor.exe"),
                         0o644),
        needle="is not executable")
    sbom_mutated(
        "creation date backdated past the fresh window, "
        "hashes updated",
        lambda s: s["creationInfo"].update(created=(
            datetime.datetime.now(datetime.timezone.utc)
            - datetime.timedelta(days=91)).strftime(
                "%Y-%m-%dT%H:%M:%SZ")),
        "predates")
    # BigGustave's public-domain statement is concluded,
    # not left unasserted; the ICC profile asserts no
    # version, so inventing one refuses.
    sbom_mutated(
        "BigGustave licence left unasserted, hashes updated",
        lambda s: package(s, "BigGustave").update(
            licenseConcluded="NOASSERTION",
            licenseDeclared="NOASSERTION"),
        "SBOM package BigGustave")
    sbom_mutated(
        "ICC version asserted, hashes updated",
        lambda s: package(s, "sRGB2014.icc").update(
            versionInfo="2014"),
        "SBOM package sRGB2014.icc")


def main():
    groups = [("exe", exe_mutations), ("apk", apk_mutations),
              ("versions", versions_mutations),
              ("notices", notices_mutations),
              ("sbom", sbom_mutations)]
    only = None
    if len(sys.argv) > 1:
        if len(sys.argv) != 3 or sys.argv[1] != "--only":
            sys.exit("usage: mutation-test.py [--only "
                     "exe,apk,versions,notices,sbom]")
        # Strict: only the known group names, each at most once,
        # no empty entry and no whitespace or case drift. A
        # mistyped selection must refuse, never run zero groups
        # and report 0/0 as success.
        names = sys.argv[2].split(",")
        known = [name for name, _fn in groups]
        if (any(name not in known for name in names)
                or len(set(names)) != len(names)):
            sys.exit("usage: mutation-test.py [--only "
                     "exe,apk,versions,notices,sbom]")
        only = set(names)
    with tempfile.TemporaryDirectory(prefix="djn-mutations-") as tmp:
        for name, fn in groups:
            if only and name not in only:
                continue
            fn(os.path.join(tmp, name) if os.makedirs(
                os.path.join(tmp, name), exist_ok=True) is None
               else tmp)
    if not RESULTS:
        sys.exit("mutation-test: no mutations ran; refusing "
                 "to report 0/0 as success")
    caught = sum(1 for _g, _n, ok in RESULTS if ok)
    print(f"mutations: {caught}/{len(RESULTS)} caught or baseline-ok")
    if caught != len(RESULTS):
        for group, name, ok in RESULTS:
            if not ok:
                print(f"  PASSED: {group}: {name}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
