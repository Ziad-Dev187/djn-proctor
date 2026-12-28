#!/usr/bin/env -S python3 -I
"""Validate a staged release SBOM against what actually shipped.

scripts/make-release.sh generates sbom.spdx.json from the staged
EXE's deps.json and the lock file, then calls this to re-derive the
expected document independently and compare: exact package set,
versions, suppliers, licences, download locations, purls and
.nupkg checksums (recomputed from the NuGet cache and bound to
the pinned .nupkg SHA-512 table, so a package, its sidecar and
the SBOM tampered consistently still fail), exact file hashes,
exact relationships, the extracted licence text, and the
document namespace digest. The comparison is type-strict
(filesAnalyzed: 0 is not false), duplicate JSON keys are refused
in the SBOM and the lock file, the creation date must be a real
date no earlier than 90 days before validation and never in
the future (this validates a freshly assembled stage; a
backdated SBOM is as much a lie as a future-dated one, and an
old stage is reassembled, not revalidated as fresh), the
staged EXE must carry its executable bit, the stage directory must contain
exactly
the release file set, SHA256SUMS must be exact and match, and
both staged binaries must pass scripts/verify-binaries.py in
full -- so a garbage APK with its hash updated everywhere still
fails. A hand-edited or drifted SBOM fails here instead of
shipping as a plausible-looking list.

Usage: validate-sbom.py <stage-dir>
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
    sys.exit("validate-sbom: refusing to run without Python "
             "isolation; rerun with the -I flag so "
             "PYTHONPATH and the script directory cannot "
             "shadow the standard library")
import base64
import datetime
import hashlib
import json
import os
import re
import stat
import types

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
        sys.exit(f"validate-sbom: {_loader_var} is set; "
                 "refusing to run with a loader variable "
                 "in the environment")
for _startup_var in ("PYTHONPATH", "PYTHONHOME",
                     "PYTHONSTARTUP", "PYTHONBREAKPOINT",
                     "PYTHONINSPECT", "BASH_ENV", "ENV",
                     "SHELLOPTS", "BASHOPTS"):
    os.environ.pop(_startup_var, None)
del _loader_var, _startup_var

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def fail(msg):
    sys.exit(f"validate-sbom: {msg}")


def read(rel):
    return open(os.path.join(ROOT, rel), encoding="utf-8").read()


# SHA-512 of each .nupkg, pinned: the sidecar beside a cache copy
# is self-referential, so this table binds the SBOM checksums to
# the reviewed packages. scripts/verify-binaries.py,
# scripts/update-notices.sh and scripts/make-release.sh carry the
# same table; scripts/check-versions.sh keeps every copy equal.
PINNED_NUPKG_SHA512 = {
    "microsoft.netcore.app.runtime.win-x64": "gnVIqE78xDQTDYvgtPmXeD34YvMTOsNE31MFmnYTA3C+WtfW89ZOdaNaSsA44q5dKJwxEtxy1WKgVhJQmFxW9A==",
    "microsoft.windowsdesktop.app.runtime.win-x64":
        "ypeUolAcxuzC9byZ7Aq3u5/PkYAfKZmcF3s/6awb+D7n3mfPvsY5IZOonfGu83vSWNVHLrO1FbjwBOuST2cTHQ==",
    "microsoft.netcore.app.host.win-x64": "FA8DSWVEJ9Skq8/aHvJjddf8/yeOthgNK0EO82vMq+y9vr7hlLAD8ZA3Nw6IQU0kyWF2aLfo2yt9eZL/U3IvZA==",
    "microsoft.extensions.logging.abstractions": "5onsHiy50vr6n9n2q4YaCJWqmhy8n7N+ndhWyNFwkATrFFXmRXC1EBO+iLYOmuDET4+FOTLZzeqzPdtC/OwZmw==",
    "microsoft.extensions.dependencyinjection.abstractions":
        "uhlg7xEKxzh6Kgbu/ALFnOV7D+WLPgzMt5scjyFQEFxdH0tl4O2V/1DXDygUKRfGpzW4P05UBrsdj53R+WNdfQ==",
    "pdfsharp": "K1/qaAyYQxf4g57OGAS21RxDbi5nAX4TrWjt8RBwdTC2NAwO8vPFeGC0sfc1LvQsFitepCXFs6CGhanA1NRfDg==",
    "microsoft.net.illink.tasks": "sgI8rcPxXLAOOISqIU+dkepnoIcblXM8JztjDEeXauzBYU5Ca3oKxPOezZqad/QmGrjFhS5DC42rNiasjOB8qg==",
}

RELEASE_FILES = {"DjnProctor.exe", "LICENSE", "NOTICE",
                 "THIRD-PARTY-NOTICES.txt", "djn-proctor.apk",
                 "sbom.spdx.json", "SHA256SUMS"}
SUMS_ORDER = ["DjnProctor.exe", "LICENSE", "NOTICE",
              "THIRD-PARTY-NOTICES.txt", "djn-proctor.apk",
              "sbom.spdx.json"]


def strict_json(raw, what):
    def no_dupes(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                fail(f"{what} contains the key {key!r} twice")
            obj[key] = value
        return obj
    # UTF-8 only, judged on the bytes: json.loads on
    # bytes auto-detects UTF-16/32, so a UTF-16 SBOM or
    # lock file would parse here while every other text
    # check in the tree refuses that encoding. A BOM or
    # a NUL byte is refused by name, not decoded around.
    if isinstance(raw, bytes):
        if b"\x00" in raw or raw.startswith(
                (b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
            fail(f"{what} carries a NUL byte or a UTF-16/32 "
                 "or UTF-8 byte-order mark; JSON here is "
                 "UTF-8 without a mark")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            fail(f"{what} is not valid UTF-8")
    else:
        text = raw
    # Depth guard before the parser: a document nested
    # thousands deep is refused cleanly here, not by a
    # RecursionError or a type error further down.
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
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
                fail(f"{what} is nested too deeply to be a "
                     "real document")
        elif ch in "]}":
            depth -= 1
    def no_constants(name):
        fail(f"{what} contains {name}; strict JSON has no "
             "NaN or Infinity")
    try:
        return json.loads(text, object_pairs_hook=no_dupes,
                          parse_constant=no_constants)
    except RecursionError:
        fail(f"{what} is nested too deeply to be a real document")
    except (ValueError, UnicodeDecodeError) as exc:
        fail(f"{what} is not valid JSON: {exc}")


def symlink_component(path):
    """The first symlink among a path's own components,
    parents included: a linked parent points the checks
    at bytes outside the named stage while every final
    name looks right."""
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


def script_route():
    """The path this script was reached by, route intact.

    A relative invocation is resolved against the logical
    working directory PWD names, not the physical one:
    resolving against the physical directory would erase
    a symlinked route into the tree, and the guard would
    judge whatever tree the link points at under the
    reviewed name. With no logical PWD naming the working
    directory the route cannot be known, so a relative
    invocation is refused rather than guessed. Windows
    has no PWD convention in PowerShell, so there the
    physical resolution stands.
    """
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
            fail("PWD does not name the working directory; "
                 "refusing to guess the route to the tree "
                 "-- cd into the repository copy and rerun")
    return os.path.abspath(script)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: validate-sbom.py <stage-dir>")
    # Reached through a symlink, this script would derive
    # a fake repository root from the link's location and
    # compare the stage against whatever tree sits there.
    linked = symlink_component(script_route())
    if linked is not None:
        fail(f"the validator was reached through the "
             f"symlink {linked}; run "
             "scripts/validate-sbom.py from the repository "
             "copy itself")
    stage = sys.argv[1]
    # A symlinked stage, a symlinked parent above it, or a
    # symlink (or FIFO/device) staged in place of a release
    # file, points the checks at bytes outside the release
    # set while every name looks right; a FIFO would also
    # block the read forever. Regular files only, and no
    # setuid/setgid or world-writable bit on the stage or
    # its files: staged bytes must not be swappable by
    # another user between validation and publication.
    linked = symlink_component(stage)
    if linked is not None:
        fail(f"stage directory {stage} passes through the "
             f"symlink {linked}; a release stage is a real "
             "directory, named directly")
    if not os.path.isdir(stage):
        fail(f"stage directory {stage} does not exist; a "
             "release stage is a real directory")
    # A setgid stage directory alone is not refused: it
    # is inherited from a setgid parent and only chooses
    # the group of new files. Setuid, and world-writable
    # in either form, are refused.
    if os.lstat(stage).st_mode & 0o4000 or \
            os.lstat(stage).st_mode & 0o002:
        fail(f"stage directory {stage} carries a setuid "
             "or world-writable bit; a release stage "
             "carries no privilege bit and is not "
             "writable by other users")
    for name in sorted(RELEASE_FILES):
        path = os.path.join(stage, name)
        if os.path.islink(path):
            fail(f"staged {name} is a symlink; release files are "
                 "regular files, not links to unreviewed bytes")
        if os.path.lexists(path) and not os.path.isfile(path):
            fail(f"staged {name} is not a regular file")
        if os.path.lexists(path) and (
                os.lstat(path).st_mode & 0o6000 or
                os.lstat(path).st_mode & 0o002):
            fail(f"staged {name} carries setuid/setgid or "
                 "world-writable bits; release files carry "
                 "no privilege bit and are not writable by "
                 "other users")
    nuget = os.environ.get("NUGET_PACKAGES") or os.path.join(
        os.path.expanduser("~"), ".nuget", "packages")
    # The stage set is exact: an extra file riding along, or a
    # missing one, is a different release from the one described.
    found = set(os.listdir(stage))
    if found != RELEASE_FILES:
        fail(f"stage files {sorted(found)} != release set "
             f"{sorted(RELEASE_FILES)}")
    # SHA256SUMS exact shape and digests, like make-release.sh
    # writes it: six lines, this order, two-space separators,
    # lowercase digests, one trailing newline.
    raw_sums = open(os.path.join(stage, "SHA256SUMS"), "rb").read()
    try:
        sums_text = raw_sums.decode("ascii")
    except UnicodeDecodeError:
        fail("SHA256SUMS is not ASCII")
    lines = sums_text.split("\n")
    if lines[-1] != "" or len(lines) != len(SUMS_ORDER) + 1:
        fail("SHA256SUMS does not end with exactly one newline "
             "after six lines")
    for line, name in zip(lines, SUMS_ORDER):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not match or match.group(2) != name:
            fail(f"SHA256SUMS line {line!r} is not "
                 f"'<sha256>  {name}'")
        actual = hashlib.sha256(open(
            os.path.join(stage, name), "rb").read()).hexdigest()
        if match.group(1) != actual:
            fail(f"SHA256SUMS digest for {name} does not match "
                 "the staged file")
    # Only the EXE is a program. Every other staged file --
    # licence texts, the APK, the SBOM and SHA256SUMS -- is
    # a plain document or package, and an executable bit
    # on one is not part of a release.
    for name in sorted(RELEASE_FILES - {"DjnProctor.exe"}):
        if os.stat(os.path.join(stage, name)).st_mode & 0o111:
            fail(f"staged {name} is executable; only "
                 "DjnProctor.exe in a release is a program")
    if not os.stat(os.path.join(
            stage, "DjnProctor.exe")).st_mode & 0o111:
        fail("staged DjnProctor.exe is not executable; the "
             "one program in a release carries its "
             "executable bit")
    # Licence texts in the stage are the repository copies.
    for name in ("LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.txt"):
        if open(os.path.join(stage, name), "rb").read() != \
                open(os.path.join(ROOT, name), "rb").read():
            fail(f"staged {name} differs from the repository copy")
    sbom_path = os.path.join(stage, "sbom.spdx.json")
    sbom = strict_json(open(sbom_path, "rb").read(), "sbom.spdx.json")
    if not isinstance(sbom, dict):
        fail("sbom.spdx.json is not a JSON object")

    version = re.search(r"<Version>([^<]+)</Version>",
                        read("src/windows/DjnProctor.App/"
                             "DjnProctor.App.csproj")).group(1)
    lock = strict_json(open(os.path.join(
        ROOT, "src/windows/DjnProctor.App/packages.lock.json"),
        "rb").read(), "packages.lock.json")
    pinned = {}
    for deps in lock["dependencies"].values():
        for name, info in deps.items():
            if "resolved" in info:
                pinned[name] = info["resolved"]
    runtime = pinned["Microsoft.NET.ILLink.Tasks"]

    # Load the verifier from its source bytes explicitly:
    # the import machinery would honour a cached bytecode
    # file whose header matches the source size and mtime,
    # executing unreviewed bytecode instead of the pinned
    # source. Compiling the bytes read here never consults
    # or writes bytecode.
    vb_path = os.path.join(ROOT, "scripts/verify-binaries.py")
    vb = types.ModuleType("verify_binaries")
    vb.__file__ = vb_path
    exec(compile(open(vb_path, "rb").read(), vb_path, "exec",
                 dont_inherit=True), vb.__dict__)
    exe_data = open(os.path.join(stage, "DjnProctor.exe"), "rb").read()
    entries, (deps_off, deps_size) = vb.bundle_entries(exe_data)
    deps = vb.strict_json(exe_data[deps_off:deps_off + deps_size],
                          "staged deps.json")
    # The ICC profile must be in the staged bundle under its exact
    # resource name; the SBOM lists it because it ships.
    pdfsharp = vb.entry_bytes(exe_data, entries, "PdfSharp.dll")
    resources = vb.manifest_resources(pdfsharp, "PdfSharp.dll")
    if set(resources) != {vb.ICC_RESOURCE}:
        fail(f"staged PdfSharp.dll resources {sorted(resources)} != "
             f"[{vb.ICC_RESOURCE!r}]; the SBOM cannot describe it")

    libraries = {}
    for lib, info in deps["libraries"].items():
        name, _, ver = lib.rpartition("/")
        libraries[name] = (ver, info.get("type"))
    graph = {}
    for libs in deps["targets"].values():
        for lib, info in libs.items():
            name = lib.rpartition("/")[0]
            edges = sorted(info.get("dependencies", {}))
            if name in graph and graph[name] != edges:
                fail(f"deps.json lists {name} with two "
                     "dependency sets")
            graph[name] = edges
    # Every resolved lock entry except the ILLink build tool
    # ships (PDFsharp and the two abstractions packages; the
    # Core project entry is not a NuGet package), and the
    # runtime packs -- shipped, but not lock-file entries --
    # carry the runtime patch: a drifted
    # runtimepack version in deps.json (and an SBOM regenerated
    # to match) fails here, not just in make-release.
    for name, ver in pinned.items():
        if name == "Microsoft.NET.ILLink.Tasks":
            continue
        if libraries.get(name, (None,))[0] != ver:
            fail(f"locked package {name} {ver} is not in "
                 "deps.json; the SBOM would omit or misstate a "
                 "shipped component")
    for pack in ("runtimepack.Microsoft.NETCore.App.Runtime.win-x64",
                 "runtimepack.Microsoft.WindowsDesktop.App."
                 "Runtime.win-x64"):
        if libraries.get(pack, (None,))[0] != runtime:
            fail(f"deps.json {pack} version "
                 f"{libraries.get(pack, (None,))[0]} != runtime "
                 f"patch {runtime}")

    def nupkg_checksum(name, ver):
        path = os.path.join(nuget, name.lower(), ver,
                            f"{name.lower()}.{ver}.nupkg")
        if not os.path.isfile(path):
            fail(f"{name} {ver} not in the NuGet cache at {path}")
        digest = hashlib.sha512(open(path, "rb").read()).digest()
        recorded = base64.b64encode(digest).decode()
        sidecar = path + ".sha512"
        if not os.path.isfile(sidecar):
            fail(f"cache copy of {name} {ver} has no recorded "
                 "SHA-512 sidecar")
        sidecar_raw = open(sidecar, "rb").read()
        try:
            sidecar_text = sidecar_raw.decode("ascii")
        except UnicodeDecodeError:
            fail(f"cache copy of {name} {ver} sidecar is not ASCII")
        if not re.fullmatch(r"[A-Za-z0-9+/]{86}==\n?", sidecar_text):
            fail(f"cache copy of {name} {ver} sidecar is padded "
                 "or malformed; refusing it")
        if recorded != sidecar_text.rstrip("\n"):
            fail(f"cache copy of {name} {ver} fails its recorded "
                 "SHA-512")
        pinned_digest = PINNED_NUPKG_SHA512.get(name.lower())
        if pinned_digest is None or recorded != pinned_digest:
            fail(f"cache copy of {name} {ver} SHA-512 {recorded} "
                 f"!= pinned {pinned_digest}; a package, sidecar "
                 "and SBOM tampered consistently still fail here")
        return [{"algorithm": "SHA512", "checksumValue": digest.hex()}]

    def package(name, ver, supplier, licence, comment=None,
                download=True, copyright_text="NOASSERTION"):
        # No version is asserted where none is known:
        # versionInfo is omitted, never filled with a
        # placeholder that reads as a version.
        entry = {
            "name": name,
            **({"versionInfo": ver} if ver is not None
               else {}),
            "SPDXID": "SPDXRef-Package-" + re.sub(
                r"[^A-Za-z0-9.-]", "-", name),
            "supplier": supplier,
            "downloadLocation": (
                f"https://www.nuget.org/packages/{name}/{ver}"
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
    DOTNET_COPYRIGHT = \
        "Copyright (c) .NET Foundation and Contributors"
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
    suppliers = {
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
            continue
        bare = name[len("runtimepack."):] if name.startswith(
            "runtimepack.") else name
        if bare not in suppliers:
            fail(f"deps.json ships {name} {ver} with no SBOM metadata")
        if kind == "package" and pinned.get(name) != ver:
            fail(f"deps.json package {name} {ver} is not the locked "
                 f"{pinned.get(name)}")
        packages.append(package(
            bare, ver, suppliers[bare], MIT,
            copyright_text="Copyright (c) 2026 empira Software GmbH"
            if bare == "PDFsharp" else DOTNET_COPYRIGHT))
    packages.append(package(
        "Microsoft.NETCore.App.Host.win-x64", runtime, DOTNET, MIT,
        copyright_text=DOTNET_COPYRIGHT,
        comment="The apphost inside DjnProctor.exe; "
                "deps.json does not name it, so it "
                "is listed at the runtime patch "
                "deps.json does name."))
    # The ICC profile's licence is not asserted: no
    # licence text for it ships in the PDFsharp package,
    # so NOASSERTION is the honest conclusion there, and
    # no version is known, so versionInfo is omitted.
    packages.append(package(
        "sRGB2014.icc", None,
        "Organization: International Color Consortium", "NOASSERTION",
        download=False,
        copyright_text="Copyright International Color Consortium, 2015",
        comment="ICC colour profile embedded as the resource "
                "PdfSharp.Resources.sRGB2014.icc inside "
                "PdfSharp.dll; see NOTICE."))
    # BigGustave, the PNG reader PdfSharp contains, is a shipped
    # component like the ICC profile: NOTICE names it, so the
    # SBOM must list it too. Its public-domain statement is
    # known, so it is concluded as that statement (extracted
    # below), not left unasserted and not renamed to a
    # listed licence it was never released under.
    packages.append(package(
        "BigGustave", None, "Person: Eliot Jones",
        biggustave_licence, download=False,
        comment="PNG reader contained in PdfSharp, released into "
                "the public domain by its author "
                "(https://github.com/EliotJones/BigGustave), as "
                "stated in NOTICE; no version is asserted because "
                "the PDFsharp package does not state one."))

    files = []
    file_hashes = {}
    for name in ("djn-proctor.apk", "DjnProctor.exe"):
        digest = hashlib.sha256(
            open(os.path.join(stage, name), "rb").read()).hexdigest()
        file_hashes[name] = digest
        files.append({"fileName": "./" + name,
                      "SPDXID": "SPDXRef-File-" + name,
                      "fileTypes": ["BINARY"],
                      "checksums": [{"algorithm": "SHA256",
                                     "checksumValue": digest}],
                      "licenseConcluded": "NOASSERTION",
                      "copyrightText": "NOASSERTION"})

    def pid(name):
        return "SPDXRef-Package-" + re.sub(r"[^A-Za-z0-9.-]", "-", name)

    def bare(name):
        return (name[len("runtimepack."):]
                if name.startswith("runtimepack.") else name)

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
    for name, deps_of in sorted(graph.items()):
        for dep in deps_of:
            rel(pid(bare(name)), "DEPENDS_ON", pid(bare(dep)))
    rel(pid("DjnProctor"), "DEPENDS_ON",
        pid("Microsoft.NETCore.App.Host.win-x64"))
    rel(pid("PDFsharp"), "CONTAINS", pid("sRGB2014.icc"))
    rel(pid("PDFsharp"), "CONTAINS", pid("BigGustave"))

    namespace_digest = hashlib.sha256(
        (file_hashes["DjnProctor.exe"] + file_hashes["djn-proctor.apk"]
         ).encode()).hexdigest()[:16]
    want = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"djn-proctor-{version}",
        "documentNamespace":
            "https://github.com/Ziad-Dev187/djn-proctor/sbom/"
            f"{version}-{namespace_digest}",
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
    if set(sbom) != set(want) | {"creationInfo"}:
        fail(f"SBOM top-level keys {sorted(sbom)} != "
             f"{sorted(set(want) | {'creationInfo'})}")
    creation = sbom.get("creationInfo")
    if not isinstance(creation, dict) or \
            set(creation) != {"created", "creators"} or \
            not vb.strict_equal(creation.get("creators"), [
                "Tool: scripts/make-release.sh",
                "Organization: Ziad Elbadrashini"]) or \
            not isinstance(creation.get("created"), str) or \
            not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",
                             creation["created"]):
        fail(f"SBOM creationInfo {creation} wrong")
    try:
        created_at = datetime.datetime.strptime(
            creation["created"], "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=datetime.timezone.utc)
    except ValueError:
        fail(f"SBOM creation date {creation['created']} is not "
             "a real date")
    now = datetime.datetime.now(datetime.timezone.utc)
    if created_at > now:
        fail(f"SBOM creation date {creation['created']} is in "
             "the future")
    earliest = now - datetime.timedelta(days=90)
    if created_at < earliest:
        fail(f"SBOM creation date {creation['created']} predates "
             f"{earliest.strftime('%Y-%m-%dT%H:%M:%SZ')}, 90 days "
             "before validation; a freshly assembled stage "
             "carries a fresh SBOM, so a backdated one "
             "refuses -- reassemble the release instead of "
             "revalidating an old stage as fresh")
    for key, expected in want.items():
        if not vb.strict_equal(sbom.get(key), expected):
            if key == "packages":
                if not isinstance(sbom.get(key), list) or not all(
                        isinstance(p, dict)
                        for p in sbom.get(key, [])):
                    fail("SBOM packages is not a list of objects")
                got = {p.get("name"): p for p in sbom.get(key, [])}
                exp = {p["name"]: p for p in expected}
                if set(got) != set(exp):
                    fail(f"SBOM packages {sorted(got)} != {sorted(exp)}")
                for name in exp:
                    if not vb.strict_equal(got[name], exp[name]):
                        fail(f"SBOM package {name} {got[name]} != "
                             f"expected {exp[name]}")
            if key == "relationships":
                got = [json.dumps(r, sort_keys=True)
                       for r in sbom.get(key, [])]
                exp = [json.dumps(r, sort_keys=True) for r in expected]
                if sorted(got) != sorted(exp) or len(got) != len(set(got)):
                    fail("SBOM relationships differ from the deps.json "
                         f"graph: got {sorted(got)}, expected {sorted(exp)}")
            fail(f"SBOM {key} differs from the expected value")
    # Both staged binaries in full, not just their hashes: a
    # garbage APK or EXE with every hash updated to match fails
    # the same allowlists make-release.sh enforces.
    src_version, src_code, src_pinned, src_hashes, src_major = \
        vb.source_expectations(ROOT)
    if src_version != version:
        fail("internal: version disagreement")
    vb.check_exe(os.path.join(stage, "DjnProctor.exe"), ROOT, ROOT,
                 version, runtime, src_pinned, src_hashes, src_major)
    vb.check_apk(os.path.join(stage, "djn-proctor.apk"), ROOT, ROOT,
                 version, src_code)
    print(f"SBOM ok: {len(packages)} packages, {len(files)} files, "
          f"{len(relationships)} relationships (unsigned)")


if __name__ == "__main__":
    main()
