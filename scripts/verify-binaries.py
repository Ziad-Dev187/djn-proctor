#!/usr/bin/env -S python3 -I
"""Check the built APK/EXE contents against exact allowlists.

The Windows EXE is a compressed single-file bundle, so searching the
file for a name proves nothing either way. This reads the bundle
manifest, decompresses entries, and checks:

- the bundle header exactly: version 6.0, flags 0, the deterministic
  bundle id recomputed from the entry contents (Base64Url of the
  SHA-256 of the concatenated per-entry SHA-256 hashes, as
  Microsoft.NET.HostModel computes it), the header deps.json and
  runtimeconfig offsets pointing at their own entries, entries
  contiguous between the apphost and the header with the exact
  entry type per name (assembly / native / deps / runtimeconfig);
- the bundle entry set is exactly the allowlist below (no extra,
  missing, duplicated, or renamed entry; a runtime or SDK update
  that changes the set must update the list in the same change);
- every third-party DLL byte for byte: a pinned combined digest,
  and each DLL compared with the extracted package file and with
  the member inside the .nupkg, whose SHA-512 must match both its
  sidecar and the pin below. The NuGet cache is required, not
  optional: an absent cache fails instead of checking zero files.
  The apphost is checked the same way against the host pack
  (sections and host resources; the icon, version and manifest
  resources against the source tree, the manifest parsed as XML
  so needles hidden in a comment cannot mask a real elevation
  request);
- the first-party assemblies (DjnProctor.dll, DjnProctor.Core.dll)
  and classes.dex by pinned whole-file digest. The builds are
  deterministic -- a rebuild of the same source with the pinned
  toolchain reproduces these bytes exactly (verified for the EXE:
  a clean rebuild in a different directory produced a
  byte-identical file) -- so the pin does not break a legitimate
  rebuild; a deliberate source change updates the pin in the same
  change, like every other pin here, and the failure message
  prints the actual digest for that review;
- no compression slack: every deflate stream (bundle entries and
  APK entries alike) must be consumed exactly, with no unused
  tail bytes for a payload to hide in; bundle entries are also
  pinned as stored (compressed size and digest per entry), so
  recompressing an entry to a different deflate stream with the
  same body fails; the apphost manifest is pinned byte for byte
  (version normalised out) and every .rsrc directory node header
  must carry its expected fields, not unchecked bytes; and the
  APK zip structure
  is parsed raw (local headers contiguous from offset 0, central
  directory agreeing field for field, signing block and EOCD
  exactly placed, no gaps, no trailing bytes);
- the six unused PDFsharp assemblies are absent from the bundle and
  from the embedded deps.json; deps.json and runtimeconfig.json are
  exact documents (no duplicate JSON keys, exact library types,
  dependency edges, file paths, assembly/file versions, targets,
  runtimeTarget, tfm, frameworks and config properties), pinned by
  a canonical digest so a structural edit cannot hide;
- no excluded font payloads (SegoeWP, Oblivious, xfiles) ride along
  in either encoding, and the shipped PdfSharp assemblies carry
  exactly one manifest resource between them, the sRGB2014 ICC
  profile under its exact name with its exact bytes;
- LICENSE, NOTICE and THIRD-PARTY-NOTICES.txt are embedded in the
  app assembly as named manifest resources (read through the CLI
  metadata ManifestResource table, not a substring that happens to
  occur somewhere) whose bytes match the repository files exactly,
  and the assembly carries the project LegalCopyright.

For the APK it checks the exact zip entry set and order (one dex,
no native libraries, no extra or duplicated entries), the compiled
manifest element for element (package, versions, SDK levels, the
exact permission set, every component, exported flags and
meta-data, debuggable/testOnly off) and by a pinned semantic
digest over everything Android reads from the binary XML --
namespace declarations, the resource-map ids, each attribute's
namespace, raw value and typed value (kind and data), element
order and nesting -- so a change that is invisible to a
name-and-value reading still fails. It also checks the compiled
resource XML and resources.arsc and launcher icons by pinned
digest, the dex by pinned digest plus its header checksum and
signature, the JAR manifest and signature-file digests against
every entry, the APK signing block shape, and the res/raw licence
texts in their exact order matching the repository byte for byte.
What remains apksigner's, by design: the v2/v3 signature bytes
inside the signing block, the PKCS#7 block, and the signer
certificate itself (make-release.sh's check; CI builds with an
ephemeral key on purpose). This script pins the block's shape and
pair ids and every content byte the signatures cover, so a
tampered APK cannot pass here and then be waved through there.

Used by scripts/make-release.sh and by CI. Prints key=value lines
(exe_version, exe_runtime, apk_version, apk_version_code) for the
caller; exits non-zero with the reason on any mismatch.

Pinned digests below move only with a deliberate SDK/runtime or
package change, reviewed like the entry allowlist; each failure
message prints the actual digest so the update is one copy after
that review, never a blind one.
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
    sys.exit("verify-binaries: refusing to run without Python "
             "isolation; rerun with the -I flag so "
             "PYTHONPATH and the script directory cannot "
             "shadow the standard library")
import argparse
import stat
import base64
import hashlib
import json
import os
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from collections import Counter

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
        sys.exit(f"verify-binaries: {_loader_var} is set; "
                 "refusing to run with a loader variable "
                 "in the environment")
for _startup_var in ("PYTHONPATH", "PYTHONHOME",
                     "PYTHONSTARTUP", "PYTHONBREAKPOINT",
                     "PYTHONINSPECT", "BASH_ENV", "ENV",
                     "SHELLOPTS", "BASHOPTS"):
    os.environ.pop(_startup_var, None)
del _loader_var, _startup_var

EXCLUDED = [
    "PdfSharp.BarCodes.dll",
    "PdfSharp.Charting.dll",
    "PdfSharp.Cryptography.dll",
    "PdfSharp.Quality.dll",
    "PdfSharp.Snippets.dll",
    "PdfSharp.WPFonts.dll",
]
SHIPPED = ["PdfSharp.dll", "PdfSharp.Shared.dll", "PdfSharp.System.dll"]
NOTICES = ["LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.txt"]
APK_NOTICES = {
    "LICENSE": "res/raw/license.txt",
    "NOTICE": "res/raw/notice.txt",
    "THIRD-PARTY-NOTICES.txt": "res/raw/third_party_notices.txt",
}
# res/raw order is part of the contract: aapt2 assigns resource ids
# in this order, and the app opens the texts by id through R.raw.
APK_RAW_ORDER = ["res/raw/license.txt", "res/raw/notice.txt",
                 "res/raw/third_party_notices.txt"]
APK_PACKAGE = "com.ziad.djnproctor"
APK_PERMISSIONS = {
    "android.permission.INTERNET",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.ACCESS_NOTIFICATION_POLICY",
    "android.permission.SCHEDULE_EXACT_ALARM",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.VIBRATE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
}
# Non-signing APK entries, in exact zip order. Signing entries are
# checked by shape below because their stem comes from the key alias.
APK_ENTRIES = [
    "AndroidManifest.xml",
    "res/drawable/ic_launcher_foreground.xml",
    "res/drawable/ic_stat_seal.xml",
    "res/drawable/widget_bg.xml",
    "res/layout/widget_proctor.xml",
    "res/mipmap-mdpi-v4/ic_launcher.png",
    "res/mipmap-hdpi-v4/ic_launcher.png",
    "res/mipmap-xhdpi-v4/ic_launcher.png",
    "res/mipmap-xxhdpi-v4/ic_launcher.png",
    "res/mipmap-xxxhdpi-v4/ic_launcher.png",
    "res/mipmap-anydpi-v26/ic_launcher.xml",
    "res/raw/license.txt",
    "res/raw/notice.txt",
    "res/raw/third_party_notices.txt",
    "res/xml/accessibility_config.xml",
    "res/xml/data_extraction_rules.xml",
    "res/xml/device_admin_policies.xml",
    "res/xml/network_security_config.xml",
    "res/xml/widget_info.xml",
    "resources.arsc",
    "classes.dex",
]
# Exact single-file bundle contents for the pinned SDK/runtime.
# Regenerate only together with a deliberate SDK/runtime change,
# after reviewing every added or removed name.
EXE_ENTRIES = {
    "Accessibility.dll",
    "D3DCompiler_47_cor3.dll",
    "DirectWriteForwarder.dll",
    "DjnProctor.Core.dll",
    "DjnProctor.deps.json",
    "DjnProctor.dll",
    "DjnProctor.runtimeconfig.json",
    "Microsoft.CSharp.dll",
    "Microsoft.Extensions.DependencyInjection.Abstractions.dll",
    "Microsoft.Extensions.Logging.Abstractions.dll",
    "Microsoft.VisualBasic.Core.dll",
    "Microsoft.VisualBasic.Forms.dll",
    "Microsoft.VisualBasic.dll",
    "Microsoft.Win32.Primitives.dll",
    "Microsoft.Win32.Registry.AccessControl.dll",
    "Microsoft.Win32.Registry.dll",
    "Microsoft.Win32.SystemEvents.dll",
    "PdfSharp.Shared.dll",
    "PdfSharp.System.dll",
    "PdfSharp.dll",
    "PenImc_cor3.dll",
    "PresentationCore.dll",
    "PresentationFramework-SystemCore.dll",
    "PresentationFramework-SystemData.dll",
    "PresentationFramework-SystemDrawing.dll",
    "PresentationFramework-SystemXml.dll",
    "PresentationFramework-SystemXmlLinq.dll",
    "PresentationFramework.Aero.dll",
    "PresentationFramework.Aero2.dll",
    "PresentationFramework.AeroLite.dll",
    "PresentationFramework.Classic.dll",
    "PresentationFramework.Fluent.dll",
    "PresentationFramework.Luna.dll",
    "PresentationFramework.Royale.dll",
    "PresentationFramework.dll",
    "PresentationNative_cor3.dll",
    "PresentationUI.dll",
    "ReachFramework.dll",
    "System.AppContext.dll",
    "System.Buffers.dll",
    "System.CodeDom.dll",
    "System.Collections.Concurrent.dll",
    "System.Collections.Immutable.dll",
    "System.Collections.NonGeneric.dll",
    "System.Collections.Specialized.dll",
    "System.Collections.dll",
    "System.ComponentModel.Annotations.dll",
    "System.ComponentModel.DataAnnotations.dll",
    "System.ComponentModel.EventBasedAsync.dll",
    "System.ComponentModel.Primitives.dll",
    "System.ComponentModel.TypeConverter.dll",
    "System.ComponentModel.dll",
    "System.Configuration.ConfigurationManager.dll",
    "System.Configuration.dll",
    "System.Console.dll",
    "System.Core.dll",
    "System.Data.Common.dll",
    "System.Data.DataSetExtensions.dll",
    "System.Data.dll",
    "System.Design.dll",
    "System.Diagnostics.Contracts.dll",
    "System.Diagnostics.Debug.dll",
    "System.Diagnostics.DiagnosticSource.dll",
    "System.Diagnostics.EventLog.Messages.dll",
    "System.Diagnostics.EventLog.dll",
    "System.Diagnostics.FileVersionInfo.dll",
    "System.Diagnostics.PerformanceCounter.dll",
    "System.Diagnostics.Process.dll",
    "System.Diagnostics.StackTrace.dll",
    "System.Diagnostics.TextWriterTraceListener.dll",
    "System.Diagnostics.Tools.dll",
    "System.Diagnostics.TraceSource.dll",
    "System.Diagnostics.Tracing.dll",
    "System.DirectoryServices.dll",
    "System.Drawing.Common.dll",
    "System.Drawing.Design.dll",
    "System.Drawing.Primitives.dll",
    "System.Drawing.dll",
    "System.Dynamic.Runtime.dll",
    "System.Formats.Asn1.dll",
    "System.Formats.Nrbf.dll",
    "System.Formats.Tar.dll",
    "System.Globalization.Calendars.dll",
    "System.Globalization.Extensions.dll",
    "System.Globalization.dll",
    "System.IO.Compression.Brotli.dll",
    "System.IO.Compression.FileSystem.dll",
    "System.IO.Compression.ZipFile.dll",
    "System.IO.Compression.dll",
    "System.IO.FileSystem.AccessControl.dll",
    "System.IO.FileSystem.DriveInfo.dll",
    "System.IO.FileSystem.Primitives.dll",
    "System.IO.FileSystem.Watcher.dll",
    "System.IO.FileSystem.dll",
    "System.IO.IsolatedStorage.dll",
    "System.IO.MemoryMappedFiles.dll",
    "System.IO.Packaging.dll",
    "System.IO.Pipelines.dll",
    "System.IO.Pipes.AccessControl.dll",
    "System.IO.Pipes.dll",
    "System.IO.UnmanagedMemoryStream.dll",
    "System.IO.dll",
    "System.Linq.AsyncEnumerable.dll",
    "System.Linq.Expressions.dll",
    "System.Linq.Parallel.dll",
    "System.Linq.Queryable.dll",
    "System.Linq.dll",
    "System.Memory.dll",
    "System.Net.Http.Json.dll",
    "System.Net.Http.dll",
    "System.Net.HttpListener.dll",
    "System.Net.Mail.dll",
    "System.Net.NameResolution.dll",
    "System.Net.NetworkInformation.dll",
    "System.Net.Ping.dll",
    "System.Net.Primitives.dll",
    "System.Net.Quic.dll",
    "System.Net.Requests.dll",
    "System.Net.Security.dll",
    "System.Net.ServerSentEvents.dll",
    "System.Net.ServicePoint.dll",
    "System.Net.Sockets.dll",
    "System.Net.WebClient.dll",
    "System.Net.WebHeaderCollection.dll",
    "System.Net.WebProxy.dll",
    "System.Net.WebSockets.Client.dll",
    "System.Net.WebSockets.dll",
    "System.Net.dll",
    "System.Numerics.Vectors.dll",
    "System.Numerics.dll",
    "System.ObjectModel.dll",
    "System.Printing.dll",
    "System.Private.CoreLib.dll",
    "System.Private.DataContractSerialization.dll",
    "System.Private.Uri.dll",
    "System.Private.Windows.Core.dll",
    "System.Private.Windows.GdiPlus.dll",
    "System.Private.Xml.Linq.dll",
    "System.Private.Xml.dll",
    "System.Reflection.DispatchProxy.dll",
    "System.Reflection.Emit.ILGeneration.dll",
    "System.Reflection.Emit.Lightweight.dll",
    "System.Reflection.Emit.dll",
    "System.Reflection.Extensions.dll",
    "System.Reflection.Metadata.dll",
    "System.Reflection.Primitives.dll",
    "System.Reflection.TypeExtensions.dll",
    "System.Reflection.dll",
    "System.Resources.Extensions.dll",
    "System.Resources.Reader.dll",
    "System.Resources.ResourceManager.dll",
    "System.Resources.Writer.dll",
    "System.Runtime.CompilerServices.Unsafe.dll",
    "System.Runtime.CompilerServices.VisualC.dll",
    "System.Runtime.Extensions.dll",
    "System.Runtime.Handles.dll",
    "System.Runtime.InteropServices.JavaScript.dll",
    "System.Runtime.InteropServices.RuntimeInformation.dll",
    "System.Runtime.InteropServices.dll",
    "System.Runtime.Intrinsics.dll",
    "System.Runtime.Loader.dll",
    "System.Runtime.Numerics.dll",
    "System.Runtime.Serialization.Formatters.dll",
    "System.Runtime.Serialization.Json.dll",
    "System.Runtime.Serialization.Primitives.dll",
    "System.Runtime.Serialization.Xml.dll",
    "System.Runtime.Serialization.dll",
    "System.Runtime.dll",
    "System.Security.AccessControl.dll",
    "System.Security.Claims.dll",
    "System.Security.Cryptography.Algorithms.dll",
    "System.Security.Cryptography.Cng.dll",
    "System.Security.Cryptography.Csp.dll",
    "System.Security.Cryptography.Encoding.dll",
    "System.Security.Cryptography.OpenSsl.dll",
    "System.Security.Cryptography.Pkcs.dll",
    "System.Security.Cryptography.Primitives.dll",
    "System.Security.Cryptography.ProtectedData.dll",
    "System.Security.Cryptography.X509Certificates.dll",
    "System.Security.Cryptography.Xml.dll",
    "System.Security.Cryptography.dll",
    "System.Security.Permissions.dll",
    "System.Security.Principal.Windows.dll",
    "System.Security.Principal.dll",
    "System.Security.SecureString.dll",
    "System.Security.dll",
    "System.ServiceModel.Web.dll",
    "System.ServiceProcess.dll",
    "System.Text.Encoding.CodePages.dll",
    "System.Text.Encoding.Extensions.dll",
    "System.Text.Encoding.dll",
    "System.Text.Encodings.Web.dll",
    "System.Text.Json.dll",
    "System.Text.RegularExpressions.dll",
    "System.Threading.AccessControl.dll",
    "System.Threading.Channels.dll",
    "System.Threading.Overlapped.dll",
    "System.Threading.Tasks.Dataflow.dll",
    "System.Threading.Tasks.Extensions.dll",
    "System.Threading.Tasks.Parallel.dll",
    "System.Threading.Tasks.dll",
    "System.Threading.Thread.dll",
    "System.Threading.ThreadPool.dll",
    "System.Threading.Timer.dll",
    "System.Threading.dll",
    "System.Transactions.Local.dll",
    "System.Transactions.dll",
    "System.ValueTuple.dll",
    "System.Web.HttpUtility.dll",
    "System.Web.dll",
    "System.Windows.Controls.Ribbon.dll",
    "System.Windows.Extensions.dll",
    "System.Windows.Forms.Design.Editors.dll",
    "System.Windows.Forms.Design.dll",
    "System.Windows.Forms.Primitives.dll",
    "System.Windows.Forms.dll",
    "System.Windows.Input.Manipulations.dll",
    "System.Windows.Presentation.dll",
    "System.Windows.Primitives.dll",
    "System.Windows.dll",
    "System.Xaml.dll",
    "System.Xml.Linq.dll",
    "System.Xml.ReaderWriter.dll",
    "System.Xml.Serialization.dll",
    "System.Xml.XDocument.dll",
    "System.Xml.XPath.XDocument.dll",
    "System.Xml.XPath.dll",
    "System.Xml.XmlDocument.dll",
    "System.Xml.XmlSerializer.dll",
    "System.Xml.dll",
    "System.dll",
    "UIAutomationClient.dll",
    "UIAutomationClientSideProviders.dll",
    "UIAutomationProvider.dll",
    "UIAutomationTypes.dll",
    "WindowsBase.dll",
    "WindowsFormsIntegration.dll",
    "mscorlib.dll",
    "netstandard.dll",
    "vcruntime140_cor3.dll",
    "wpfgfx_cor3.dll",
}
# Bundle entry types (Microsoft.NET.HostModel FileType): the five
# native WPF libraries, deps.json and runtimeconfig.json have their
# own types; everything else is a managed assembly. An inverted or
# swapped type changes how the host loads the entry, so it is exact.
NATIVE_ENTRIES = {
    "D3DCompiler_47_cor3.dll", "PenImc_cor3.dll",
    "PresentationNative_cor3.dll", "vcruntime140_cor3.dll",
    "wpfgfx_cor3.dll",
}
ENTRY_TYPES = {name: 2 for name in NATIVE_ENTRIES}
ENTRY_TYPES["DjnProctor.deps.json"] = 3
ENTRY_TYPES["DjnProctor.runtimeconfig.json"] = 4
# Font payloads from the excluded PDFsharp assemblies, by their
# embedded resource names, in UTF-8 and UTF-16LE alike. A bare
# ".ttf" search would false-positive on WPF's own font handling
# strings, so the names are exact; the shipped PdfSharp assemblies
# additionally may not name any font file resource at all, and
# their manifest resources are enumerated exactly below.
FONT_MARKERS = [b"SegoeWP", b"Oblivious.ttf", b"xfiles.ttf",
                b"PdfSharp.WPFonts.Fonts.", b"PdfSharp.Snippets.assets."]
ICC_RESOURCE = "PdfSharp.Resources.sRGB2014.icc"
# Marker the .NET single-file host embeds; the 8 bytes before it are
# the offset of the bundle header, and the 64-byte field after it
# (plus 8 zero bytes) holds the entry assembly name.
BUNDLE_MARKER = bytes.fromhex(
    "8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")

# --- pinned digests (deliberate-change only, see module docstring) --
# Canonical deps.json (sorted keys, app version substituted out).
DEPS_CANONICAL_SHA256 = "ed4a4ef87ace2966f22cb01523815f19764480ca724e76f281bc0928c0b4e715"
# Combined digest of every third-party DLL in the bundle.
THIRD_PARTY_SHA256 = "6495c459a2403e1de5de680f68ba4f6b4c36a4b0681bd3024b842af5c223e1c8"
# Apphost PE header with the fields the bundler legitimately
# rewrites (sizes, subsystem, resource/reloc directories and the
# two section-table entries that move) zeroed and checked
# semantically instead.
APPHOST_HEADER_SHA256 = "3444f76ddfd800795393174b817001efdc7ac97d6aaf450b4b72d41cdecbb17b"
# Apphost sections except .rsrc, .data with the bundle offset and
# entry-name fields zeroed and checked semantically instead.
APPHOST_SECTIONS_SHA256 = "ee8c567ef73f5feec988d895abee4bdba408b244b88b94c718dc7d1a101868ef"
# The three host-pack resources inside .rsrc (CLR debug info and
# the minidump auxiliary provider).
HOST_RESOURCES_SHA256 = "7fe316df058bc7cdf661c0fc816d4597d427b062c54d56fdd214b3b2896b5a42"
# The ICC profile blob inside PdfSharp.dll.
ICC_SHA256 = "384b832de3412066743b52a75ee906b6fb9fb8d9e09e936fc2c43223815c6e0a"
# resources.arsc, every compiled resource XML and every
# (aapt2-crunched) launcher icon PNG in the APK.
APK_RESOURCES_SHA256 = "512ba8365f6003ff88dd47a913ce0b49c4aaa50d587fb5230e5a9aee63790488"
# Bundle entry order (manifest table order, which is also offset
# order): a reordered bundle is a different bundle from the one
# reviewed, even with the same bodies and a recomputed id.
EXE_ORDER_SHA256 = "22b6d6a001fd70f8002234bfec5b582c9d1cfdebf0292c2b17d53943fc658718"
# Compiled-manifest string pool (app version substituted out), so
# an unused string cannot ride in the pool past the element table.
APK_MANIFEST_STRINGS_SHA256 = "f5fa282406d03c583386dca64fe929f2aee036ff5ba53dcdb6f125abcf12bdb0"
# Compiled-manifest semantic digest: namespaces, resource-map ids,
# and every attribute's namespace/raw/typed value, with the app
# version and versionCode normalised out. The element table above
# is the human-readable half; this pin is the half that sees a
# namespace URI, resource id or typed-value change.
APK_MANIFEST_SEMANTIC_SHA256 = "d2ee4b3775fffaa46a41732889c325ddb3e43f9926a199ad0828b2842cc36302"
# First-party assemblies and the dex, whole-file. Deterministic
# builds reproduce these bytes from the same source and pinned
# toolchain; a source change updates the pin in the same change.
FIRST_PARTY_SHA256 = {
    "DjnProctor.dll":
        "e50fea752224cc199b01d50b591131a465e1aed9d34cf44bd0e9b266b02bdf3f",
    "DjnProctor.Core.dll":
        "af6de0f0e6ce85a2724a3ee8701819278f8f2da08d9d86472c46183767e05393",
}
DEX_SHA256 = "4a13c505773f6bf047e5335a6cf3c76a5319e821d0a9aa9fe28d84b74ed3d46f"
# Apphost section table, exact: name, virtual size/address, raw
# size/pointer, characteristics. The header digest zeroes some of
# these and checks them semantically; this table leaves no size,
# address or flag unpinned (a version bump changes none of them).
APPHOST_SECTIONS = [
    (".text", 6716636, 4096, 6716928, 1024, 1610612768),
    (".CLR_UEF", 215, 6721536, 512, 6717952, 1610612768),
    (".rdata", 1628608, 6725632, 1628672, 6718464, 1073741888),
    (".data", 98040, 8355840, 20992, 8347136, 3221225536),
    (".pdata", 234528, 8454144, 235008, 8368128, 1073741888),
    (".didat", 56, 8691712, 512, 8603136, 3221225536),
    ("Section", 8, 8695808, 512, 8603648, 3221225536),
    (".rsrc", 1367564, 8699904, 1368064, 8604160, 1073741888),
    (".reloc", 30992, 10067968, 31232, 9972224, 1107296320),
]
# Version resource blob with the app version normalised out: pins
# the VarFileInfo translation, the string-table language, padding
# and every field the string reader does not surface.
VERSION_RESOURCE_SHA256 = "d768373ddafcdc1223fe3caa9702b3cf8a758b4c3d4fac9505975fca2f5cab6c"
# Apphost manifest blob byte for byte, app version normalised
# out. The semantic shape check alone lets a same-length comment
# or whitespace edit ride in; the bytes are the reviewed source
# manifest, so they are pinned like the version resource.
APPHOST_MANIFEST_SHA256 = "253f33018fbf00d36bd7d500e0702b1e0d82441402b44ba0951e4a81992392cd"
# Every bundle entry as stored: name, compressed size and the
# SHA-256 of the stored (compressed) bytes, in bundle order.
# Decompressed bodies are pinned elsewhere, but a recompressed
# entry -- same body, different deflate stream -- is a different
# file from the one the bundler wrote, and deflate encoding
# choices are a place bits can hide. This pin moves with
# FIRST_PARTY_SHA256 when our own assemblies change.
# Two reviewed values: a Linux and a Windows build of the same
# source store different deps.json bytes (runtime-pack
# fileVersions), so their compressed streams differ.
BUNDLE_COMPRESSED_SHA256 = {
    "9fa8ffa718dde1c9beb6a55ae42ce964269e8e435ec23b2d3914fa750b265979",
    "76263584ce0275b1e5b16f07e17af1f1d91fed4391d5bec36832b59fe23cebc2",
}
# SHA-512 (base64, as NuGet records it) of each .nupkg the shipped
# binaries come from. The sidecar beside a cache copy is
# self-referential; this pin is what binds the cache to the
# packages the release was reviewed with. scripts/update-notices.sh,
# scripts/make-release.sh and scripts/validate-sbom.py carry
# the same table and scripts/check-versions.sh keeps the
# four copies equal.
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


def fail(msg):
    sys.exit(f"verify-binaries: {msg}")


def symlink_component(path):
    """The first symlink among a path's own components.

    Only the components as named are judged: a relative
    path is checked from the working directory down, an
    absolute path from the filesystem root down. A link
    in any parent directory points the check at bytes
    outside the named tree while the final name looks
    right, exactly as a link in the final component
    does.
    """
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


def require_regular_input(path, what):
    # A symlinked input -- or a symlinked parent directory
    # above it -- points the check at bytes outside the
    # named file while every name looks right, and a FIFO
    # would block the read forever. The binaries under
    # review are regular files, named directly. A setuid,
    # setgid or world-writable binary is refused the same
    # way: the bytes under review must not be swappable
    # by another user, and a release binary carries no
    # privilege bit.
    linked = symlink_component(path)
    if linked is not None:
        fail(f"{what} {path} passes through the symlink "
             f"{linked}; symlinked inputs and symlinked "
             "parent directories are refused")
    try:
        info = os.lstat(path)
    except OSError:
        fail(f"{what} {path} does not exist")
    if stat.S_ISLNK(info.st_mode) or \
            not stat.S_ISREG(info.st_mode):
        fail(f"{what} {path} is not a regular file; "
             "symlinked or special-file inputs are refused")
    # Windows reports a synthetic 0o777 for every file; the
    # mode bits only mean something on POSIX.
    if os.name != "nt" and \
            (info.st_mode & 0o6000 or info.st_mode & 0o002):
        fail(f"{what} {path} carries setuid/setgid or "
             "world-writable bits "
             f"({oct(info.st_mode & 0o7777)}); a binary "
             "under review carries no privilege bit and "
             "is not writable by other users")


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def pinned_digest(what, actual, pinned, hint):
    if actual != pinned:
        fail(f"{what} digest {actual} != pinned {pinned}; {hint}")


def strict_equal(a, b):
    """Deep equality with exact types: Python's == calls False and
    0, and True and 1, equal, so a JSON document that swaps a
    boolean for a number (filesAnalyzed: 0, version: true) would
    pass a plain comparison. Types must match at every level."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return set(a) == set(b) and all(
            strict_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(
            strict_equal(x, y) for x, y in zip(a, b))
    return a == b


def read_sidecar(path, what):
    """A .nupkg.sha512 sidecar is one base64 SHA-512 and at most
    one trailing newline. Whitespace padding around the value is
    refused, not stripped: a padded sidecar is not the file NuGet
    wrote."""
    raw = open(path, "rb").read()
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        fail(f"{what} sidecar {path} is not ASCII")
    if not re.fullmatch(r"[A-Za-z0-9+/]{86}==\n?", text):
        fail(f"{what} sidecar {path} is not exactly one base64 "
             "SHA-512; refusing a padded or malformed sidecar")
    return text.rstrip("\n")


class Reader:
    def __init__(self, data, pos):
        self.data, self.pos = data, pos

    def i32(self):
        v = struct.unpack_from("<i", self.data, self.pos)[0]
        self.pos += 4
        return v

    def i64(self):
        v = struct.unpack_from("<q", self.data, self.pos)[0]
        self.pos += 8
        return v

    def string(self):
        # 7-bit encoded length, canonical form only: a padded
        # encoding (extra leading 0x80 groups) is not what the
        # bundler writes and leaves slack bytes unaccounted for.
        n, shift, groups = 0, 0, 0
        while True:
            if self.pos >= len(self.data):
                fail("EXE bundle manifest is truncated")
            b = self.data[self.pos]
            self.pos += 1
            groups += 1
            n |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                if groups > 1 and (b & 0x7F) == 0:
                    fail("EXE bundle manifest string length uses a "
                         "non-canonical padded encoding")
                break
            if shift > 28:
                fail("EXE bundle manifest string length is absurd")
        if n > len(self.data) - self.pos:
            fail("EXE bundle manifest string overruns the file")
        try:
            v = self.data[self.pos:self.pos + n].decode("utf-8")
        except UnicodeDecodeError:
            fail("EXE bundle manifest string is not valid UTF-8")
        self.pos += n
        return v


def bundle_info(data):
    """Full bundle header: version, id, flags, header offsets and
    entries as {name: (offset, size, compressed, type)} in order."""
    if data.count(BUNDLE_MARKER) != 1:
        fail("EXE must contain exactly one single-file bundle marker; "
             "not a bundled build, or a second bundle rides along")
    at = data.find(BUNDLE_MARKER)
    if at < 8:
        fail("EXE bundle marker has no header offset before it")
    header = struct.unpack_from("<q", data, at - 8)[0]
    if not 0 < header < len(data):
        fail("EXE bundle header offset is out of range")
    if data[at + 32:at + 40] != b"\x00" * 8 or data[at + 40:at + 104] != (
            b"DjnProctor.dll" + b"\x00" * 50):
        fail("EXE apphost entry-assembly field is not exactly "
             "DjnProctor.dll; the host would start another assembly")
    r = Reader(data, header)
    major, minor, count = r.i32(), r.i32(), r.i32()
    if (major, minor) != (6, 0):
        fail(f"EXE bundle version {major}.{minor} != 6.0 for the "
             "pinned SDK; a deliberate SDK change updates this check")
    if not 0 < count < 10000:
        fail(f"EXE bundle file count {count} looks wrong")
    bundle_id = r.string()
    if not re.fullmatch(r"[A-Za-z0-9_-]{12}", bundle_id):
        fail(f"EXE bundle id {bundle_id!r} is not the 12-character "
             "Base64Url form the bundler writes")
    deps_off, deps_size = r.i64(), r.i64()
    rc_off, rc_size = r.i64(), r.i64()
    flags = r.i64()
    if flags != 0:
        fail(f"EXE bundle flags {flags} != 0; no bundle flag is "
             "enabled for this app")
    entries = {}
    order = []
    for _ in range(count):
        offset, size, compressed = r.i64(), r.i64(), r.i64()
        if r.pos >= len(data):
            fail("EXE bundle manifest is truncated")
        etype = data[r.pos]
        r.pos += 1
        name = r.string()
        if "\\" in name or name.startswith("/") or ".." in name.split("/"):
            fail(f"EXE bundle entry name {name!r} is not a plain "
                 "relative path")
        if name in entries:
            fail(f"EXE bundle contains {name} twice")
        if size < 0 or compressed < 0 or offset < 0:
            fail(f"EXE bundle entry {name} has a negative offset/size")
        if compressed and compressed >= size:
            fail(f"EXE bundle entry {name} compressed size is not "
                 "smaller than its size")
        entries[name] = (offset, size, compressed, etype)
        order.append(name)
    if r.pos != len(data):
        fail("EXE bundle manifest does not end at end of file")
    # Header offsets must point at their own entries, uncompressed:
    # a header redirected at the other JSON file (or anywhere else)
    # changes what the host reads before any entry check runs.
    for label, name, off, size in (
            ("deps.json", "DjnProctor.deps.json", deps_off, deps_size),
            ("runtimeconfig.json", "DjnProctor.runtimeconfig.json",
             rc_off, rc_size)):
        entry = entries.get(name)
        if entry is None:
            fail(f"EXE bundle has no {name}")
        if (off, size) != (entry[0], entry[1]) or entry[2] != 0:
            fail(f"EXE bundle header {label} offset/size "
                 f"({off}, {size}) does not match its entry "
                 f"({entry[0]}, {entry[1]}, compressed {entry[2]})")
    return {
        "header": header, "id": bundle_id, "flags": flags,
        "entries": entries, "order": order,
        "deps": (deps_off, deps_size), "runtimeconfig": (rc_off, rc_size),
    }


def bundle_entries(data):
    """Compatibility view for scripts/make-release.sh."""
    info = bundle_info(data)
    entries = {name: entry[:3] for name, entry in info["entries"].items()}
    return entries, info["deps"]


def entry_bytes(data, entries, name):
    if name not in entries:
        fail(f"EXE bundle has no {name}")
    offset, size, compressed = entries[name][:3]
    raw = data[offset:offset + (compressed or size)]
    if len(raw) != (compressed or size):
        fail(f"EXE bundle entry {name} is truncated")
    if not compressed:
        return raw
    return inflate_exact(raw, size, f"EXE bundle entry {name}")


def inflate_exact(raw, size, what):
    """Raw-deflate decompression that must consume every byte:
    trailing slack after the deflate stream is a hiding place for
    a payload no content check would ever see."""
    decomp = zlib.decompressobj(-15)
    try:
        out = decomp.decompress(raw)
        out += decomp.flush()
    except zlib.error as exc:
        fail(f"{what} does not decompress: {exc}")
    if not decomp.eof:
        fail(f"{what} deflate stream is truncated")
    if decomp.unused_data:
        fail(f"{what} has {len(decomp.unused_data)} slack byte(s) "
             "after its deflate stream; refusing hidden payload")
    if decomp.unconsumed_tail:
        fail(f"{what} deflate stream has unconsumed input")
    if len(out) != size:
        fail(f"{what} decompresses to {len(out)} bytes, "
             f"expected {size}")
    return out


def strict_json(raw, what):
    """JSON with duplicate keys refused at every level: a second
    copy of a key is how a tampered document hides its real value
    from a checker that reads only one of them."""
    def no_dupes(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                fail(f"{what} contains the key {key!r} twice")
            obj[key] = value
        return obj
    # UTF-8 only, judged on the bytes: json.loads on
    # bytes auto-detects UTF-16/32, so a UTF-16
    # deps.json inside the bundle would parse here
    # while every other text check refuses that
    # encoding. A BOM or a NUL byte is refused by
    # name, not decoded around.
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


# --- PE / CLI metadata ----------------------------------------------
def pe_sections(data, what):
    """(pe_offset, data_directory_offset, [(name, vsize, va,
    raw_size, raw_ptr, characteristics)]) for a PE32/PE32+ image."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        fail(f"{what} is not a PE image")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\x00\x00":
        fail(f"{what} has no PE signature")
    count = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    magic = struct.unpack_from("<H", data, pe + 24)[0]
    if magic not in (0x10B, 0x20B):
        fail(f"{what} optional-header magic {magic:#x} is unknown")
    dd = pe + 24 + (112 if magic == 0x20B else 96)
    sections = []
    for i in range(count):
        off = pe + 24 + opt_size + i * 40
        name = data[off:off + 8].rstrip(b"\x00").decode("ascii", "replace")
        vsize, va, raw_size, raw_ptr = struct.unpack_from(
            "<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        sections.append((name, vsize, va, raw_size, raw_ptr, chars))
    return pe, dd, sections


def rva_to_offset(sections, rva, what):
    for _name, vsize, va, raw_size, raw_ptr, _chars in sections:
        if va <= rva < va + max(vsize, raw_size):
            return raw_ptr + (rva - va)
    fail(f"{what} RVA {rva:#x} is outside every section")


# ECMA-335 metadata table schemas, only as far as row sizes need:
# column kinds are u<n>, string/guid/blob heap index, simple table
# index, and coded index (tag bits + target tables).
_CODED = {
    "ResolutionScope": (2, [0, 26, 35, 1]),
    "TypeDefOrRef": (2, [2, 1, 27]),
    "MemberRefParent": (3, [2, 1, 26, 6, 27]),
    "HasConstant": (2, [4, 8, 23]),
    "HasCustomAttribute": (5, [6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20,
                               17, 26, 27, 32, 35, 38, 39, 40, 42,
                               44, 43]),
    "CustomAttributeType": (3, [None, None, 6, 10, None]),
    "HasFieldMarshal": (1, [4, 8]),
    "HasDeclSecurity": (2, [2, 6, 32]),
    "HasSemantics": (1, [20, 23]),
    "MethodDefOrRef": (1, [6, 10]),
    "MemberForwarded": (1, [4, 6]),
    "Implementation": (2, [38, 35, 39]),
    "TypeOrMethodDef": (1, [2, 6]),
}
_U = lambda n: ("u", n)          # noqa: E731
_S, _G, _B = ("s",), ("g",), ("b",)
_I = lambda t: ("i", t)          # noqa: E731
_C = lambda n: ("c", n)          # noqa: E731
_TABLE_SCHEMA = [
    [_U(2), _S, _G, _G, _G], [_C("ResolutionScope"), _S, _S],
    [_U(4), _S, _S, _C("TypeDefOrRef"), _I(4), _I(6)], [_I(4)],
    [_U(2), _S, _B], [_I(6)], [_U(4), _U(2), _U(2), _S, _B, _I(8)],
    [_I(8)], [_U(2), _U(2), _S], [_I(2), _C("TypeDefOrRef")],
    [_C("MemberRefParent"), _S, _B], [_U(1), _U(1), _C("HasConstant"), _B],
    [_C("HasCustomAttribute"), _C("CustomAttributeType"), _B],
    [_C("HasFieldMarshal"), _B], [_U(2), _C("HasDeclSecurity"), _B],
    [_U(2), _U(4), _I(2)], [_U(4), _I(4)], [_B], [_I(2), _I(20)],
    [_I(20)], [_U(2), _S, _C("TypeDefOrRef")], [_I(2), _I(23)],
    [_I(23)], [_U(2), _S, _B], [_U(2), _I(6), _C("HasSemantics")],
    [_I(2), _C("MethodDefOrRef"), _C("MethodDefOrRef")], [_S], [_B],
    [_U(2), _C("MemberForwarded"), _S, _I(26)], [_U(4), _I(4)],
    [_U(4), _U(4)], [_U(4)],
    [_U(4), _U(2), _U(2), _U(2), _U(2), _U(4), _B, _S, _S], [_U(4)],
    [_U(4), _U(4), _U(4)],
    [_U(2), _U(2), _U(2), _U(2), _U(4), _B, _S, _S, _B],
    [_U(4), _I(35)], [_U(4), _U(4), _U(4), _I(35)], [_U(4), _S, _B],
    [_U(4), _U(4), _S, _S, _C("Implementation")],
    [_U(4), _U(4), _S, _C("Implementation")], [_I(2), _I(2)],
    [_U(2), _U(2), _C("TypeOrMethodDef"), _S],
    [_C("MethodDefOrRef"), _B], [_I(42), _C("TypeDefOrRef")],
]


def manifest_resources(data, what):
    """{name: blob} from the CLI ManifestResource table, exactly as
    the runtime resolves them. A dead copy of a blob elsewhere in
    the file does not satisfy this, and a corrupted live blob is
    seen as corrupted."""
    _pe, dd, sections = pe_sections(data, what)
    cli_rva, _cli_size = struct.unpack_from("<II", data, dd + 14 * 8)
    if not cli_rva:
        fail(f"{what} has no CLI header; not a managed assembly")
    cli = rva_to_offset(sections, cli_rva, what)
    md_rva, _md_size = struct.unpack_from("<II", data, cli + 8)
    res_rva, res_size = struct.unpack_from("<II", data, cli + 24)
    md = rva_to_offset(sections, md_rva, what)
    if data[md:md + 4] != b"BSJB":
        fail(f"{what} metadata root signature is wrong")
    vlen = struct.unpack_from("<I", data, md + 12)[0]
    pos = md + 16 + vlen
    _flags, nstreams = struct.unpack_from("<HH", data, pos)
    pos += 4
    streams = {}
    for _ in range(nstreams):
        off, size = struct.unpack_from("<II", data, pos)
        pos += 8
        end = data.index(b"\x00", pos)
        name = data[pos:end].decode("ascii")
        pos += ((end - pos) // 4 + 1) * 4
        if name in streams:
            fail(f"{what} metadata has stream {name} twice")
        streams[name] = (md + off, size)
    if "#~" not in streams or "#Strings" not in streams:
        fail(f"{what} metadata lacks the tables or strings stream")
    t_off, _t_size = streams["#~"]
    heap_sizes = data[t_off + 6]
    valid = struct.unpack_from("<Q", data, t_off + 8)[0]
    rows = {}
    pos = t_off + 24
    for table in range(64):
        if valid >> table & 1:
            rows[table] = struct.unpack_from("<I", data, pos)[0]
            pos += 4

    def col_size(col):
        kind = col[0]
        if kind == "u":
            return col[1]
        if kind == "s":
            return 4 if heap_sizes & 1 else 2
        if kind == "g":
            return 4 if heap_sizes & 2 else 2
        if kind == "b":
            return 4 if heap_sizes & 4 else 2
        if kind == "i":
            return 4 if rows.get(col[1], 0) >= 65536 else 2
        bits, tables = _CODED[col[1]]
        biggest = max([rows.get(t, 0) for t in tables if t is not None]
                      + [0])
        return 4 if biggest >= (1 << (16 - bits)) else 2

    resources = {}
    for table in sorted(rows):
        if table >= len(_TABLE_SCHEMA):
            fail(f"{what} metadata table {table} is unknown")
        row_size = sum(col_size(c) for c in _TABLE_SCHEMA[table])
        if table == 40:  # ManifestResource
            str_off, str_size = streams["#Strings"]
            for row in range(rows[table]):
                q = pos + row * row_size
                offset, flags = struct.unpack_from("<II", data, q)
                q += 8
                nsize = col_size(_S)
                nidx = int.from_bytes(data[q:q + nsize], "little")
                q += nsize
                impl = int.from_bytes(
                    data[q:q + col_size(_C("Implementation"))], "little")
                if impl != 0:
                    fail(f"{what} manifest resource row {row} is not "
                         "embedded in this assembly")
                if flags != 1:
                    fail(f"{what} manifest resource row {row} flags "
                         f"{flags} != public (1)")
                if nidx >= str_size:
                    fail(f"{what} manifest resource name is outside "
                         "the strings heap")
                end = data.index(b"\x00", str_off + nidx)
                name = data[str_off + nidx:end].decode("utf-8")
                if name in resources:
                    fail(f"{what} embeds manifest resource {name} twice")
                if offset + 4 > res_size:
                    fail(f"{what} manifest resource {name} offset is "
                         "outside the resources directory")
                blob_off = rva_to_offset(sections, res_rva + offset, what)
                length = struct.unpack_from("<I", data, blob_off)[0]
                if offset + 4 + length > res_size:
                    fail(f"{what} manifest resource {name} overruns "
                         "the resources directory")
                resources[name] = data[blob_off + 4:blob_off + 4 + length]
            return resources
        pos += row_size * rows[table]
    return resources


def pe_resources(data, what, node_header=(0, 0, 4, 0)):
    """{(type, name, language): (codepage, blob)} from .rsrc, with
    every byte of the section accounted for: directory records,
    name strings, data entries, blobs, and zero padding only.
    Each directory node's header fields (characteristics,
    timestamp, major/minor version) must be exactly node_header:
    they are bytes no reader surfaces, so an unchecked field is a
    place a payload can hide. The bundler's resource editor
    writes major 4; the host pack as shipped writes 0."""
    _pe, dd, sections = pe_sections(data, what)
    rsrc = [s for s in sections if s[0] == ".rsrc"]
    if len(rsrc) != 1:
        fail(f"{what} must have exactly one .rsrc section")
    _name, vsize, va, raw_size, raw_ptr, _chars = rsrc[0]
    dir_rva, dir_size = struct.unpack_from("<II", data, dd + 2 * 8)
    if dir_rva != va or dir_size != vsize:
        fail(f"{what} resource directory does not cover .rsrc exactly")
    base = raw_ptr
    covered = []

    def cover(start, end):
        covered.append((start, end))

    out = {}

    def walk(off, path):
        if off + 16 > vsize:
            fail(f"{what} resource directory overruns .rsrc")
        cover(base + off, base + off + 16)
        chars, stamp, major, minor, named, ids = struct.unpack_from(
            "<IIHHHH", data, base + off)
        if (chars, stamp, major, minor) != node_header:
            fail(f"{what} resource directory node at {path} header "
                 f"{(chars, stamp, major, minor)} != expected "
                 f"{node_header}; node header fields are exact")
        entries = []
        for i in range(named + ids):
            e = off + 16 + i * 8
            cover(base + e, base + e + 8)
            nm, val = struct.unpack_from("<II", data, base + e)
            if nm & 0x80000000:
                noff = nm & 0x7FFFFFFF
                length = struct.unpack_from("<H", data, base + noff)[0]
                cover(base + noff, base + noff + 2 + 2 * length)
                nm = data[base + noff + 2:
                          base + noff + 2 + 2 * length].decode("utf-16le")
            entries.append((nm, val))
        # Directory order is part of the format: named entries
        # sorted, then id entries ascending.
        keys = [nm for nm, _v in entries]
        named_keys = [k for k in keys if isinstance(k, str)]
        id_keys = [k for k in keys if isinstance(k, int)]
        if keys != named_keys + id_keys or named_keys != sorted(named_keys) \
                or id_keys != sorted(id_keys) \
                or len(set(keys)) != len(keys):
            fail(f"{what} resource directory at {path} is not in "
                 "canonical order")
        for nm, val in entries:
            if val & 0x80000000:
                walk(val & 0x7FFFFFFF, path + (nm,))
            else:
                cover(base + val, base + val + 16)
                data_rva, size, codepage, reserved = struct.unpack_from(
                    "<IIII", data, base + val)
                if reserved != 0:
                    fail(f"{what} resource {path + (nm,)} data entry "
                         "reserved field is not zero")
                blob_off = rva_to_offset(sections, data_rva, what)
                if not (base <= blob_off
                        and blob_off + size <= base + vsize):
                    fail(f"{what} resource {path + (nm,)} blob is "
                         "outside .rsrc")
                cover(blob_off, blob_off + size)
                key = path + (nm,)
                if key in out:
                    fail(f"{what} resource {key} appears twice")
                out[key] = (codepage, data[blob_off:blob_off + size])

    walk(0, ())
    covered.sort()
    pos = base
    for start, end in covered:
        if start < pos:
            fail(f"{what} .rsrc records overlap")
        if any(data[pos:start]):
            fail(f"{what} .rsrc has unexplained non-zero bytes "
                 f"at offset {pos}")
        pos = max(pos, end)
    if any(data[pos:base + raw_size]):
        fail(f"{what} .rsrc tail padding is not zero")
    return out


def version_resource_strings(blob):
    """StringFileInfo pairs and fixed file/product versions from a
    VS_VERSIONINFO blob."""
    if len(blob) < 6:
        fail("EXE version resource is truncated")
    length, value_len, _type = struct.unpack_from("<HHH", blob, 0)
    if length != len(blob):
        fail("EXE version resource length does not match its blob")

    def align(pos):
        return (pos + 3) & ~3

    def read_key(pos):
        end = blob.index(b"\x00\x00", pos)
        # Keys are UTF-16LE, NUL-terminated; find the terminator on
        # a 2-byte boundary from pos.
        scan = pos
        while blob[scan:scan + 2] != b"\x00\x00":
            scan += 2
        return blob[pos:scan].decode("utf-16le"), scan + 2

    key, pos = read_key(6)
    if key != "VS_VERSION_INFO":
        fail("EXE version resource key is not VS_VERSION_INFO")
    pos = align(pos)
    fixed = blob[pos:pos + value_len]
    if len(fixed) != 52 or struct.unpack_from("<I", fixed, 0)[0] \
            != 0xFEEF04BD:
        fail("EXE version resource fixed info signature is wrong")
    file_ver = struct.unpack_from("<II", fixed, 8)
    prod_ver = struct.unpack_from("<II", fixed, 16)
    pos = align(pos + value_len)
    strings = {}
    while pos + 6 <= len(blob):
        child_len, child_vlen, _t = struct.unpack_from("<HHH", blob, pos)
        if child_len <= 0 or pos + child_len > len(blob):
            fail("EXE version resource child overruns the blob")
        child_key, q = read_key(pos + 6)
        q = align(q + child_vlen * 2) if child_key == "VarFileInfo" \
            else align(q)
        if child_key == "StringFileInfo":
            table_end = pos + child_len
            while q + 6 <= table_end:
                tlen, _tv, _tt = struct.unpack_from("<HHH", blob, q)
                if tlen <= 0 or q + tlen > table_end:
                    fail("EXE version string table overruns the blob")
                _lang, r = read_key(q + 6)
                r = align(r)
                while r + 6 <= q + tlen:
                    slen, svlen, _st = struct.unpack_from("<HHH", blob, r)
                    if slen <= 0 or r + slen > q + tlen:
                        fail("EXE version string overruns its table")
                    skey, s = read_key(r + 6)
                    s = align(s)
                    value = blob[s:s + svlen * 2].decode(
                        "utf-16le").rstrip("\x00")
                    if skey in strings:
                        fail(f"EXE version resource repeats {skey}")
                    strings[skey] = value
                    r += align(slen) if slen % 4 else slen
                    r = align(r)
                q += align(tlen) if tlen % 4 else tlen
                q = align(q)
        pos += align(child_len) if child_len % 4 else child_len
        pos = align(pos)
    return strings, file_ver, prod_ver


# --- NuGet cache -----------------------------------------------------
def nuget_root():
    return os.environ.get("NUGET_PACKAGES") or os.path.join(
        os.path.expanduser("~"), ".nuget", "packages")


def cache_package(name, version):
    """Package directory. The cache is required: without it the
    byte-for-byte comparison would silently check zero files and
    still print success, so an absent cache is a clear failure.
    Restore the Windows project first (locked mode)."""
    root = nuget_root()
    if not os.path.isdir(root):
        fail(f"NuGet cache not found at {root}; the EXE check "
             "compares every shipped DLL with its package and "
             "refuses to pass with zero files checked -- restore "
             "the Windows project first, or set NUGET_PACKAGES")
    path = os.path.join(root, name.lower(), version)
    if not os.path.isdir(path):
        fail(f"NuGet cache at {root} has no {name} {version}; "
             "restore the Windows project first")
    return path


def verify_nupkg(name, version, members):
    """Bind a cache package to its .nupkg: the file must hash to
    its sidecar and to the pin, contain no duplicated member, and
    every extracted member taken from it must equal the member
    inside the .nupkg. Returns the package directory."""
    path = cache_package(name, version)
    nupkg = os.path.join(path, f"{name.lower()}.{version}.nupkg")
    sidecar = nupkg + ".sha512"
    if not os.path.isfile(nupkg) or not os.path.isfile(sidecar):
        fail(f"{name} {version} cache copy is incomplete (missing "
             ".nupkg or its .sha512 sidecar); restore first")
    digest = base64.b64encode(
        hashlib.sha512(open(nupkg, "rb").read()).digest()).decode()
    if digest != read_sidecar(sidecar, f"{name} {version}"):
        fail(f"cache copy of {name} {version} fails its recorded "
             "SHA-512; refusing to trust it")
    pinned = PINNED_NUPKG_SHA512.get(name.lower())
    if pinned is None or digest != pinned:
        fail(f"cache copy of {name} {version} SHA-512 {digest} != "
             f"pinned {pinned}; a deliberate package change "
             "updates PINNED_NUPKG_SHA512 after review")
    with zipfile.ZipFile(nupkg) as z:
        names = z.namelist()
        dupes = [n for n, c in Counter(names).items() if c > 1]
        if dupes:
            fail(f"{name} {version} .nupkg contains duplicated "
                 f"members: {dupes}")
        for member in members:
            if member not in names:
                fail(f"{name} {version} .nupkg has no {member}; the "
                     "package layout changed, update this script")
            extracted = os.path.join(path, member)
            if not os.path.isfile(extracted):
                fail(f"extracted {member} missing for {name} "
                     f"{version}; restore again")
            if z.read(member) != open(extracted, "rb").read():
                fail(f"extracted {member} of {name} {version} "
                     "differs from the .nupkg member; refusing to "
                     "trust a tampered extraction")
    return path


def source_expectations(root):
    """Versions the binaries must declare, from the source tree."""
    def read(rel):
        try:
            return open(os.path.join(root, rel),
                        encoding="utf-8").read()
        except (OSError, UnicodeDecodeError):
            fail(f"source file {rel} is missing or unreadable "
                 f"under {root}; run the verifier from the "
                 "repository copy it belongs to, not through "
                 "a link into another tree")
    app_csproj = read("src/windows/DjnProctor.App/DjnProctor.App.csproj")
    versions = re.findall(r"<Version>([^<]+)</Version>", app_csproj)
    if len(versions) != 1:
        fail("App csproj must declare exactly one <Version>")
    version = versions[0]
    tfms = re.findall(r"<TargetFramework>([^<]+)</TargetFramework>",
                      app_csproj)
    if len(tfms) != 1 or not re.fullmatch(r"net(\d+)\.0-windows", tfms[0]):
        fail(f"App csproj TargetFramework {tfms} is not one "
             "net<major>.0-windows")
    major = int(re.fullmatch(r"net(\d+)\.0-windows", tfms[0]).group(1))
    codes = re.findall(r'android:versionCode="(\d+)"',
                       read("src/android/AndroidManifest.xml"))
    if len(codes) != 1:
        fail("AndroidManifest.xml must declare one versionCode")
    code = int(codes[0])
    try:
        lock_raw = open(os.path.join(
            root, "src/windows/DjnProctor.App/packages.lock.json"),
            "rb").read()
    except OSError:
        fail("source file packages.lock.json is missing or "
             f"unreadable under {root}; run the verifier "
             "from the repository copy it belongs to")
    lock = strict_json(lock_raw, "packages.lock.json")
    pinned = {}
    hashes = {}
    for deps in lock["dependencies"].values():
        for name, info in deps.items():
            if "resolved" in info:
                if name in pinned and pinned[name] != info["resolved"]:
                    fail(f"packages.lock.json lists {name} at two "
                         "versions")
                pinned[name] = info["resolved"]
                hashes[name] = info.get("contentHash")
    return version, code, pinned, hashes, major


def check_apphost_manifest(xml_bytes, expect_version):
    """The embedded Windows manifest, parsed as XML and compared
    element for element, attribute for attribute. A text search
    for the good needles is not a check: the needles can sit in a
    comment while the real requestedExecutionLevel asks for
    requireAdministrator with uiAccess=true, and Windows reads
    the elements, not the comment."""
    try:
        root_el = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        fail(f"EXE apphost manifest is not well-formed XML: {exc}")
    asm1 = "urn:schemas-microsoft-com:asm.v1"
    asm2 = "urn:schemas-microsoft-com:asm.v2"
    asm3 = "urn:schemas-microsoft-com:asm.v3"
    compat = "urn:schemas-microsoft-com:compatibility.v1"

    def shape(el):
        return [el.tag, dict(el.attrib),
                (el.text or "").strip(),
                [shape(child) for child in el]]

    want = [f"{{{asm1}}}assembly", {"manifestVersion": "1.0"}, "", [
        [f"{{{asm1}}}assemblyIdentity",
         {"version": f"{expect_version}.0", "name": "DjnProctor.app"},
         "", []],
        [f"{{{asm2}}}trustInfo", {}, "", [
            [f"{{{asm2}}}security", {}, "", [
                [f"{{{asm3}}}requestedPrivileges", {}, "", [
                    [f"{{{asm3}}}requestedExecutionLevel",
                     {"level": "asInvoker", "uiAccess": "false"},
                     "", []]]]]]]],
        [f"{{{compat}}}compatibility", {}, "", [
            [f"{{{compat}}}application", {}, "", [
                [f"{{{compat}}}supportedOS",
                 {"Id": "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"},
                 "", []]]]]],
    ]]
    if shape(root_el) != want:
        fail("EXE apphost manifest elements/attributes differ from "
             "the reviewed asInvoker manifest; elevation, "
             "uiAccess, identity and supportedOS are exact here")


def check_apphost(data, info, root, expect_version, runtime, major):
    """The apphost prefix: PE header and sections against the pins
    (and the host pack in the NuGet cache when present), resources
    against the source tree and the host-resource pin. Returns the
    offset where bundle entries must start."""
    pe, dd, sections = pe_sections(data, "EXE apphost")
    if [s[0] for s in sections] != [
            ".text", ".CLR_UEF", ".rdata", ".data", ".pdata",
            ".didat", "Section", ".rsrc", ".reloc"]:
        fail(f"EXE apphost sections {[s[0] for s in sections]} are "
             "not the singlefilehost layout")
    if [tuple(s) for s in sections] != APPHOST_SECTIONS:
        fail(f"EXE apphost section table {sections} != pinned "
             f"{APPHOST_SECTIONS}; a deliberate runtime change "
             "updates APPHOST_SECTIONS after review")
    first_raw = sections[0][4]
    # Sections are contiguous in the file, in order, and the bundle
    # entries start exactly where the apphost ends.
    pos = first_raw
    for name, _vsize, _va, raw_size, raw_ptr, _chars in sections:
        if raw_ptr != pos:
            fail(f"EXE apphost section {name} starts at {raw_ptr}, "
                 f"expected {pos}; sections must be contiguous")
        pos += raw_size
    apphost_end = pos
    opt = pe + 24
    subsystem = struct.unpack_from("<H", data, opt + 68)[0]
    if subsystem != 2:
        fail(f"EXE apphost subsystem {subsystem} != 2 (Windows GUI)")
    sect_align = struct.unpack_from("<I", data, opt + 32)[0]
    size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
    want_image = max(
        (va + ((vsize + sect_align - 1) // sect_align) * sect_align)
        for _n, vsize, va, _r, _p, _c in sections)
    if size_of_image != want_image:
        fail(f"EXE apphost SizeOfImage {size_of_image} != {want_image}")
    size_init = struct.unpack_from("<I", data, opt + 8)[0]
    file_align = struct.unpack_from("<I", data, opt + 36)[0]
    want_init = sum(
        ((vsize + file_align - 1) // file_align) * file_align
        for _n, vsize, _va, _raw, _p, chars in sections if chars & 0x40)
    if size_init != want_init:
        fail(f"EXE apphost SizeOfInitializedData {size_init} != "
             f"{want_init}")
    by_name = {s[0]: s for s in sections}
    reloc_dir = struct.unpack_from("<II", data, dd + 5 * 8)
    if reloc_dir != (by_name[".reloc"][2], by_name[".reloc"][1]):
        fail("EXE apphost reloc directory does not match .reloc")
    # Normalized header digest.
    header = bytearray(data[:first_raw])
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]

    def zero(buf, start, length):
        buf[start:start + length] = b"\x00" * length

    zero(header, opt + 8, 4)        # SizeOfInitializedData
    zero(header, opt + 56, 4)       # SizeOfImage
    zero(header, opt + 68, 2)       # Subsystem
    zero(header, dd + 2 * 8, 8)     # resource directory
    zero(header, dd + 5 * 8, 8)     # reloc directory
    for i, (name, _v, _va, _r, _p, _c) in enumerate(sections):
        entry = pe + 24 + opt_size + i * 40
        if name == ".rsrc":
            zero(header, entry + 8, 4)    # virtual size
            zero(header, entry + 16, 4)   # raw size
        if name == ".reloc":
            zero(header, entry + 12, 4)   # virtual address
            zero(header, entry + 20, 4)   # raw pointer
    pinned_digest(
        "EXE apphost header", sha256_hex(bytes(header)),
        APPHOST_HEADER_SHA256,
        "the apphost header differs from the pinned host pack; a "
        "deliberate runtime change updates the pin after review")
    # Normalized sections digest (.rsrc checked resource by resource).
    marker_at = data.find(BUNDLE_MARKER)
    digest = hashlib.sha256()
    for name, _vsize, _va, raw_size, raw_ptr, _chars in sections:
        if name == ".rsrc":
            continue
        body = bytearray(data[raw_ptr:raw_ptr + raw_size])
        if name == ".data":
            for start, length in ((marker_at - 8, 8),
                                  (marker_at + 40, 64)):
                rel = start - raw_ptr
                if not 0 <= rel < len(body):
                    fail("EXE bundle marker is not inside .data")
                zero(body, rel, length)
        digest.update(name.encode() + b"\x00" + bytes(body))
    pinned_digest(
        "EXE apphost sections", digest.hexdigest(),
        APPHOST_SECTIONS_SHA256,
        "an apphost section differs from the pinned host pack; a "
        "deliberate runtime change updates the pin after review")
    # Resources: exact set, host resources pinned, the rest against
    # the source tree.
    resources = pe_resources(data[:apphost_end], "EXE apphost")
    host_keys = {(10, "CLRDEBUGINFO", 0),
                 (10, "CLRDEBUGINFOWINDOWSAMD64", 0),
                 (10, "MINIDUMP_EMBEDDED_AUXILIARY_PROVIDER", 0)}
    want_keys = host_keys | {(3, i, 0) for i in range(1, 8)} | {
        (14, 32512, 0), (16, 1, 0), (24, 1, 0)}
    if set(resources) != want_keys:
        fail(f"EXE apphost resources {sorted(resources, key=str)} "
             f"!= expected {sorted(want_keys, key=str)}")
    if any(codepage != 1252 for codepage, _b in resources.values()):
        fail("EXE apphost resource codepage is not 1252 throughout")
    host_digest = hashlib.sha256()
    for key in sorted(host_keys, key=str):
        host_digest.update(repr(key).encode() + b"\x00"
                           + resources[key][1])
    pinned_digest(
        "EXE apphost host resources", host_digest.hexdigest(),
        HOST_RESOURCES_SHA256,
        "a host-pack resource differs from the pin; a deliberate "
        "runtime change updates the pin after review")
    ico = open(os.path.join(
        root, "src/windows/DjnProctor.App/app.ico"), "rb").read()
    if struct.unpack_from("<HHH", ico, 0) != (0, 1, 7):
        fail("app.ico is not a 7-image icon")
    group = bytearray(ico[:6])
    for i in range(7):
        entry = ico[6 + i * 16:6 + (i + 1) * 16]
        _w, _h, _cc, _r, _planes, _bpp, size, off = struct.unpack_from(
            "<BBBBHHII", entry, 0)
        if resources[(3, i + 1, 0)][1] != ico[off:off + size]:
            fail(f"EXE apphost icon image {i + 1} differs from app.ico")
        group += entry[:12] + struct.pack("<H", i + 1)
    if resources[(14, 32512, 0)][1] != bytes(group):
        fail("EXE apphost group icon differs from app.ico")
    check_apphost_manifest(resources[(24, 1, 0)][1], expect_version)
    # Byte pin as well as the semantic shape: a same-length
    # comment edit changes no element or attribute, so only the
    # exact bytes (app version normalised out, nothing else)
    # refuse it.
    pinned_digest(
        "EXE apphost manifest",
        sha256_hex(resources[(24, 1, 0)][1].replace(
            f"{expect_version}.0".encode(), b"{version}.0")),
        APPHOST_MANIFEST_SHA256,
        "the embedded manifest bytes differ from the reviewed "
        "source manifest; a deliberate manifest change updates "
        "the pin in the same change")
    version_blob = resources[(16, 1, 0)][1]
    normalized = bytearray(version_blob.replace(
        f"{expect_version}.0".encode("utf-16le"),
        "{version}.0".encode("utf-16le")).replace(
        expect_version.encode("utf-16le"),
        "{version}".encode("utf-16le")))
    fixed_at = normalized.find(struct.pack("<I", 0xFEEF04BD))
    if fixed_at < 0:
        fail("EXE version resource has no fixed info signature")
    normalized[fixed_at + 8:fixed_at + 24] = b"\x00" * 16
    pinned_digest(
        "EXE version resource", sha256_hex(bytes(normalized)),
        VERSION_RESOURCE_SHA256,
        "the version resource (translation, language, padding or "
        "a string) changed; review and update the pin")
    strings, file_ver, prod_ver = version_resource_strings(
        version_blob)
    want_strings = {
        "Comments": "Djn Proctor: a strict deep-focus tool you "
                    "install for yourself. Local only, no account.",
        "CompanyName": "Ziad Elbadrashini",
        "FileDescription": "DjnProctor",
        "FileVersion": f"{expect_version}.0",
        "InternalName": "DjnProctor.dll",
        "LegalCopyright": "Copyright (c) Ziad Elbadrashini",
        "OriginalFilename": "DjnProctor.dll",
        "ProductName": "Djn Proctor",
        "ProductVersion": expect_version,
        "Assembly Version": f"{expect_version}.0",
    }
    if strings != want_strings:
        fail(f"EXE version resource strings {strings} != {want_strings}")
    parts = [int(p) for p in expect_version.split(".")] + [0]
    want_fixed = ((parts[0] << 16) | parts[1], (parts[2] << 16) | parts[3])
    if file_ver != want_fixed or prod_ver != want_fixed:
        fail(f"EXE version resource fixed versions {file_ver} / "
             f"{prod_ver} != {want_fixed}")
    # Cache comparison (the cache is required): the apphost must
    # be the host pack's singlefilehost with only the bundler's
    # documented rewrites (already normalized above).
    host_dir = verify_nupkg(
        "Microsoft.NETCore.App.Host.win-x64", runtime,
        ["runtimes/win-x64/native/singlefilehost.exe"])
    host = open(os.path.join(
        host_dir, "runtimes/win-x64/native/singlefilehost.exe"),
        "rb").read()
    _hpe, _hdd, host_sections = pe_sections(host, "singlefilehost")
    if [s[0] for s in host_sections] != [s[0] for s in sections]:
        fail("singlefilehost sections differ from the apphost")
    for (name, _v, _va, raw, ptr, _c), (_hn, _hv, _hva, hraw,
                                        hptr, _hc) in zip(
            sections, host_sections):
        if name == ".rsrc":
            continue
        mine = bytearray(data[ptr:ptr + raw])
        theirs = bytearray(host[hptr:hptr + hraw])
        if name == ".data":
            for start, length in ((marker_at - 8, 8),
                                  (marker_at + 40, 64)):
                zero(mine, start - ptr, length)
                zero(theirs, start - ptr, length)
        if mine != theirs:
            fail(f"EXE apphost section {name} differs from the "
                 "host pack singlefilehost.exe in the NuGet cache")
    host_resources = pe_resources(host, "singlefilehost",
                                  node_header=(0, 0, 0, 0))
    for key in host_keys:
        if resources[key][1] != host_resources[key][1]:
            fail(f"EXE apphost host resource {key} differs from "
                 "the host pack in the NuGet cache")
    return apphost_end


def check_deps(deps_raw, entries, bundle_files, expect_version,
               runtime, pinned, hashes, major):
    deps = strict_json(deps_raw, "embedded deps.json")
    # Semantic checks first, canonical digest last (like the
    # stored-bytes pin): a changed edge, path or version must be
    # refused by the check that names it, not incidentally by the
    # digest, so the mutation harness proves each rule itself.
    if set(deps) != {"runtimeTarget", "compilationOptions", "targets",
                     "libraries", "runtimes"}:
        fail(f"embedded deps.json top-level keys {sorted(deps)} wrong")
    if not strict_equal(deps["compilationOptions"], {}):
        fail("embedded deps.json compilationOptions is not empty")
    if not strict_equal(deps["runtimes"],
                         {"win-x64": ["win", "any", "base"]}):
        fail(f"embedded deps.json runtimes {deps['runtimes']} wrong")
    want_target = f".NETCoreApp,Version=v{major}.0"
    if not strict_equal(deps["runtimeTarget"],
                         {"name": want_target + "/win-x64",
                          "signature": ""}):
        fail(f"embedded deps.json runtimeTarget "
             f"{deps['runtimeTarget']} wrong")
    for name in EXCLUDED:
        if name.encode() in deps_raw:
            fail(f"embedded deps.json still declares excluded {name}; "
                 "the deps stripping target did not run before "
                 "bundling")
    # Libraries: exact set, type, serviceable flag, hash and path.
    def package_lib(name):
        version = pinned[name]
        return (f"{name}/{version}", {
            "type": "package", "serviceable": True,
            "sha512": "sha512-" + (hashes.get(name) or ""),
            "path": f"{name.lower()}/{version}",
            "hashPath": f"{name.lower()}.{version}.nupkg.sha512",
        })

    want_libraries = dict([
        (f"DjnProctor/{expect_version}",
         {"type": "project", "serviceable": False, "sha512": ""}),
        (f"DjnProctor.Core/{expect_version}",
         {"type": "project", "serviceable": False, "sha512": ""}),
        (f"runtimepack.Microsoft.NETCore.App.Runtime.win-x64/{runtime}",
         {"type": "runtimepack", "serviceable": False, "sha512": ""}),
        ("runtimepack.Microsoft.WindowsDesktop.App.Runtime.win-x64/"
         f"{runtime}",
         {"type": "runtimepack", "serviceable": False, "sha512": ""}),
        package_lib("PDFsharp"),
        package_lib("Microsoft.Extensions.Logging.Abstractions"),
        package_lib("Microsoft.Extensions.DependencyInjection.Abstractions"),
    ])
    if not strict_equal(deps["libraries"], want_libraries):
        fail("embedded deps.json libraries differ from the pinned "
             f"set: got {deps['libraries']}, expected {want_libraries}")
    if pinned.get("Microsoft.NET.ILLink.Tasks") != runtime:
        fail(f"EXE runtime {runtime} != lock file runtime "
             f"{pinned.get('Microsoft.NET.ILLink.Tasks')}")
    # Targets: the bare target is empty, the RID target carries
    # exactly the seven libraries with exact dependency edges.
    if set(deps["targets"]) != {want_target, want_target + "/win-x64"}:
        fail(f"embedded deps.json targets {sorted(deps['targets'])} wrong")
    if deps["targets"][want_target] != {}:
        fail("embedded deps.json bare target is not empty")
    rid = deps["targets"][want_target + "/win-x64"]
    if set(rid) != set(want_libraries):
        fail("embedded deps.json RID target libraries differ from "
             "the library set")
    want_edges = {
        f"DjnProctor/{expect_version}": {
            "DjnProctor.Core": expect_version,
            "PDFsharp": pinned["PDFsharp"],
            "runtimepack.Microsoft.NETCore.App.Runtime.win-x64": runtime,
            "runtimepack.Microsoft.WindowsDesktop.App.Runtime.win-x64":
                runtime,
        },
        f"PDFsharp/{pinned['PDFsharp']}": {
            "Microsoft.Extensions.Logging.Abstractions":
                pinned["Microsoft.Extensions.Logging.Abstractions"],
        },
        "Microsoft.Extensions.Logging.Abstractions/"
        f"{pinned['Microsoft.Extensions.Logging.Abstractions']}": {
            "Microsoft.Extensions.DependencyInjection.Abstractions":
                pinned["Microsoft.Extensions.DependencyInjection.Abstractions"],
        },
    }
    dep_files = {}
    for lib, info in rid.items():
        if set(info) - {"dependencies", "runtime", "native"}:
            fail(f"deps.json {lib} has unexpected sections "
                 f"{sorted(set(info) - {'dependencies', 'runtime', 'native'})}; "
                 "resourceAssemblies and runtimeTargets are not "
                 "part of this bundle")
        if info.get("dependencies", {}) != want_edges.get(lib, {}):
            fail(f"deps.json {lib} dependencies "
                 f"{info.get('dependencies')} != {want_edges.get(lib, {})}")
        for section in ("runtime", "native"):
            for fname, meta in info.get(section, {}).items():
                if fname.startswith("/") or "\\" in fname \
                        or ".." in fname.split("/"):
                    fail(f"deps.json {lib} file path {fname!r} is not "
                         "a plain relative path")
                base = os.path.basename(fname)
                if base in dep_files:
                    fail(f"deps.json declares {base} twice "
                         f"({dep_files[base]} and {lib})")
                dep_files[base] = lib
                if section == "native" and set(meta) != {"fileVersion"}:
                    fail(f"deps.json native {fname} metadata {meta} wrong")
                if section == "runtime" and lib != (
                        f"DjnProctor/{expect_version}") and set(meta) != {
                        "assemblyVersion", "fileVersion"}:
                    fail(f"deps.json runtime {fname} metadata {meta} wrong")
                # Paths and version values by meaning, not only by
                # the canonical digest: a lib/net9.0 path or a
                # 6.2.5 fileVersion is a different component than
                # the lock file resolved, whatever the digest says.
                lib_name = lib.rpartition("/")[0]
                if lib_name == "PDFsharp":
                    want_meta = (
                        fname == f"lib/net{major}.0/{base}"
                        and meta.get("assemblyVersion")
                        == pinned["PDFsharp"] + ".0"
                        and str(meta.get("fileVersion", "")).startswith(
                            pinned["PDFsharp"] + "."))
                elif lib_name in (
                        "Microsoft.Extensions.Logging.Abstractions",
                        "Microsoft.Extensions.DependencyInjection."
                        "Abstractions"):
                    want_meta = (
                        fname == f"lib/net8.0/{base}"
                        and meta.get("assemblyVersion") == "8.0.0.0"
                        and str(meta.get("fileVersion", "")).startswith(
                            "8.0."))
                elif lib_name == "DjnProctor.Core":
                    want_meta = (
                        fname == base
                        and meta.get("assemblyVersion")
                        == expect_version + ".0"
                        and meta.get("fileVersion")
                        == expect_version + ".0")
                elif lib_name == "DjnProctor":
                    want_meta = fname == base and meta == {}
                elif section == "native":
                    want_meta = (fname == base
                                 and re.fullmatch(
                                     r"\d+\.\d+\.\d+\.\d+",
                                     str(meta.get(
                                         "fileVersion", ""))))
                else:  # runtime packs: bare names, runtime patch
                    file_version = str(meta.get("fileVersion", ""))
                    want_meta = (
                        fname == base
                        and re.fullmatch(
                            r"\d+\.\d+\.0\.0",
                            str(meta.get("assemblyVersion", "")))
                        and re.fullmatch(
                            r"\d+\.0\.\d+\.\d+", file_version)
                        and (file_version == "0.0.0.0"
                             or file_version.startswith(f"{major}.0.")
                             or file_version.split(".")[0]
                             == str(meta.get(
                                 "assemblyVersion", "")).split(".")[0]))
                if not want_meta:
                    fail(f"deps.json {lib} file {fname!r} metadata "
                         f"{meta} does not match the resolved "
                         "component")
    if set(dep_files) != bundle_files:
        fail("deps.json file set differs from the bundle: "
             f"declared-not-shipped={sorted(set(dep_files) - bundle_files)} "
             f"shipped-not-declared={sorted(bundle_files - set(dep_files))}")
    # File-to-library assignment for the named packages and the
    # native libraries; the runtime-pack split is pinned by the
    # canonical digest and by the cache comparison.
    want_assignment = {
        "DjnProctor.dll": f"DjnProctor/{expect_version}",
        "DjnProctor.Core.dll": f"DjnProctor.Core/{expect_version}",
        "PdfSharp.dll": f"PDFsharp/{pinned['PDFsharp']}",
        "PdfSharp.Shared.dll": f"PDFsharp/{pinned['PDFsharp']}",
        "PdfSharp.System.dll": f"PDFsharp/{pinned['PDFsharp']}",
        "Microsoft.Extensions.Logging.Abstractions.dll":
            "Microsoft.Extensions.Logging.Abstractions/"
            f"{pinned['Microsoft.Extensions.Logging.Abstractions']}",
        "Microsoft.Extensions.DependencyInjection.Abstractions.dll":
            "Microsoft.Extensions.DependencyInjection.Abstractions/"
            f"{pinned['Microsoft.Extensions.DependencyInjection.Abstractions']}",
    }
    for fname in NATIVE_ENTRIES:
        want_assignment[fname] = (
            "runtimepack.Microsoft.WindowsDesktop.App.Runtime.win-x64/"
            f"{runtime}")
    for fname, lib in want_assignment.items():
        if dep_files.get(fname) != lib:
            fail(f"deps.json assigns {fname} to {dep_files.get(fname)}, "
                 f"expected {lib}")
    # Canonical digest last: it pins every structural detail the
    # semantic checks above might not name, in one reviewed value.
    # Runtime-pack fileVersions differ between a Linux and a
    # Windows build of the same source (the Windows build reads
    # real file versions, the Linux build records 0.0.0.0 for
    # some), so the canonical form normalises those; the
    # semantic checks above still judge their shape, and every
    # other fileVersion stays pinned byte for byte.
    import copy
    canon_deps = copy.deepcopy(deps)
    for target in canon_deps.get("targets", {}).values():
        for lib, info in target.items():
            if lib.startswith("runtimepack."):
                for section in ("runtime", "native"):
                    for meta in info.get(section, {}).values():
                        if "fileVersion" in meta:
                            meta["fileVersion"] = "{fileVersion}"
    canonical = json.dumps(canon_deps, sort_keys=True,
                           separators=(",", ":")).replace(
                               expect_version, "{version}")
    pinned_digest(
        "embedded deps.json canonical", sha256_hex(canonical.encode()),
        DEPS_CANONICAL_SHA256,
        "deps.json structure changed; review the diff against the "
        "lock file and update the pin in the same change")
    return dep_files


def check_runtimeconfig(raw, runtime, major):
    config = strict_json(raw, "embedded runtimeconfig.json")
    want = {
        "runtimeOptions": {
            "tfm": f"net{major}.0",
            "includedFrameworks": [
                {"name": "Microsoft.NETCore.App", "version": runtime},
                {"name": "Microsoft.WindowsDesktop.App",
                 "version": runtime},
            ],
            "configProperties": {
                "System.Globalization.Invariant": False,
                "System.Reflection.Metadata.MetadataUpdater.IsSupported":
                    False,
                "System.Runtime.Serialization."
                "EnableUnsafeBinaryFormatterSerialization": False,
                "CSWINRT_USE_WINDOWS_UI_XAML_PROJECTIONS": False,
            },
        },
    }
    if not strict_equal(config, want):
        fail(f"embedded runtimeconfig.json {config} != expected "
             f"{want}; tfm, rollForward, probing paths, duplicated "
             "frameworks and BinaryFormatter are all exact here")


def cache_dll_map(dep_files, pinned, runtime, major):
    """{bundle name: (package, version, member)} for every
    third-party DLL, from the deps.json library assignment."""
    packages = {
        f"runtimepack.Microsoft.NETCore.App.Runtime.win-x64/{runtime}":
            ("Microsoft.NETCore.App.Runtime.win-x64", runtime,
             f"runtimes/win-x64/lib/net{major}.0/"),
        "runtimepack.Microsoft.WindowsDesktop.App.Runtime.win-x64/"
        f"{runtime}":
            ("Microsoft.WindowsDesktop.App.Runtime.win-x64", runtime,
             None),  # lib or native, by entry type
        f"PDFsharp/{pinned['PDFsharp']}":
            ("PDFsharp", pinned["PDFsharp"], f"lib/net{major}.0/"),
        "Microsoft.Extensions.Logging.Abstractions/"
        f"{pinned['Microsoft.Extensions.Logging.Abstractions']}":
            ("Microsoft.Extensions.Logging.Abstractions",
             pinned["Microsoft.Extensions.Logging.Abstractions"],
             "lib/net8.0/"),
        "Microsoft.Extensions.DependencyInjection.Abstractions/"
        f"{pinned['Microsoft.Extensions.DependencyInjection.Abstractions']}":
            ("Microsoft.Extensions.DependencyInjection.Abstractions",
             pinned["Microsoft.Extensions.DependencyInjection.Abstractions"],
             "lib/net8.0/"),
    }
    out = {}
    for fname, lib in dep_files.items():
        if lib not in packages:
            continue
        package, version, prefix = packages[lib]
        if prefix is None:
            prefix = ("runtimes/win-x64/native/" if fname in NATIVE_ENTRIES
                      else f"runtimes/win-x64/lib/net{major}.0/")
        out[fname] = (package, version, prefix + fname)
    return out


def check_exe(path, notices_dir, root, expect_version, expect_runtime,
              pinned, hashes, major):
    require_regular_input(path, "--exe")
    data = open(path, "rb").read()
    info = bundle_info(data)
    entries = info["entries"]
    names = set(entries)
    if names != EXE_ENTRIES:
        fail("EXE bundle contents differ from the allowlist; "
             f"extra={sorted(names - EXE_ENTRIES)} "
             f"missing={sorted(EXE_ENTRIES - names)}; if this is a "
             "deliberate SDK/runtime change, review every name and "
             "update EXE_ENTRIES in scripts/verify-binaries.py")
    for name in EXCLUDED:
        if name in names:
            fail(f"EXE still contains excluded {name}; the publish "
                 "exclusion target did not run before bundling")
    pinned_digest(
        "EXE bundle entry order",
        sha256_hex("\n".join(info["order"]).encode()),
        EXE_ORDER_SHA256,
        "bundle entries were reordered; a deliberate publish "
        "change updates the pin after review")
    if info["order"] != sorted(entries, key=lambda n: entries[n][0]):
        fail("EXE bundle manifest order is not offset order")
    # Exact entry types and compression shape.
    for name, (_off, _size, compressed, etype) in entries.items():
        want_type = ENTRY_TYPES.get(name, 1)
        if etype != want_type:
            fail(f"EXE bundle entry {name} type {etype} != {want_type}")
        if name in ("DjnProctor.deps.json",
                    "DjnProctor.runtimeconfig.json"):
            if compressed:
                fail(f"EXE bundle entry {name} must be uncompressed")
        elif not compressed:
            fail(f"EXE bundle entry {name} must be compressed")
    # Runtime from runtimeconfig, exact document.
    rc_raw = entry_bytes(data, entries, "DjnProctor.runtimeconfig.json")
    runtime = expect_runtime
    check_runtimeconfig(rc_raw, runtime, major)
    deps_raw = data[info["deps"][0]:info["deps"][0] + info["deps"][1]]
    if deps_raw != entry_bytes(data, entries, "DjnProctor.deps.json"):
        fail("EXE bundle header deps.json bytes differ from the "
             "deps.json entry bytes")
    bundle_files = names - {"DjnProctor.deps.json",
                            "DjnProctor.runtimeconfig.json"}
    dep_files = check_deps(deps_raw, entries, bundle_files,
                           expect_version, runtime, pinned, hashes, major)
    # Decompress everything once; bundle id, font markers, digests
    # and the cache comparison all read the same bodies.
    bodies = {name: entry_bytes(data, entries, name) for name in names}
    bundle_hash = hashlib.sha256()
    for name in info["order"]:
        bundle_hash.update(hashlib.sha256(bodies[name]).digest())
    want_id = base64.urlsafe_b64encode(
        bundle_hash.digest()).decode()[:12]
    if info["id"] != want_id:
        fail(f"EXE bundle id {info['id']!r} != deterministic id "
             f"{want_id!r} recomputed from the entry contents; an "
             "entry was altered after bundling")
    # Entries contiguous between apphost and bundle header, in
    # offset order, with no gap or overlap for a payload to hide in.
    apphost_end = check_apphost(data, info, root, expect_version,
                                runtime, major)
    pos = apphost_end
    for name in sorted(entries, key=lambda n: entries[n][0]):
        offset, size, compressed, _t = entries[name]
        if offset != pos:
            fail(f"EXE bundle entry {name} starts at {offset}, "
                 f"expected {pos}; entries must be contiguous "
                 "after the apphost")
        pos += compressed or size
    if pos != info["header"]:
        fail(f"EXE bundle entries end at {pos}, header starts at "
             f"{info['header']}")
    for name, body in bodies.items():
        for marker in FONT_MARKERS:
            if (marker in body
                    or marker.decode().encode("utf-16le") in body):
                fail(f"EXE entry {name} contains excluded font "
                     f"payload {marker.decode()}")
        if name in SHIPPED:
            # Font file names in either encoding. The one UTF-16
            # ".ttf" string PdfSharp itself carries (its font
            # resolver extension check) is not a resource name; a
            # resource would be named PdfSharp.<something>.ttf in
            # the manifest resources, enumerated exactly below, and
            # any added payload changes the pinned DLL digest.
            if re.search(rb"\.(?:ttf|otf|woff2?|ttc)\b", body, re.I):
                fail(f"shipped {name} names an embedded font file; "
                     "only the ICC profile may ride inside PdfSharp")
            for ext in (".ttf", ".otf", ".woff", ".woff2", ".ttc"):
                count = body.count(ext.encode("utf-16le"))
                # PdfSharp.dll itself carries one UTF-16 ".ttf"
                # string in its font-resolver extension check.
                allowed = 1 if (name, ext) == ("PdfSharp.dll", ".ttf") else 0
                if count != allowed:
                    fail(f"shipped {name} contains {count} UTF-16 "
                         f"{ext} names, expected {allowed}; a font "
                         "payload may not ride inside PdfSharp")
    # PdfSharp manifest resources: exactly the ICC profile.
    icc_seen = []
    for name in SHIPPED:
        resources = manifest_resources(bodies[name], name)
        if name == "PdfSharp.dll":
            if set(resources) != {ICC_RESOURCE}:
                fail(f"PdfSharp.dll manifest resources "
                     f"{sorted(resources)} != [{ICC_RESOURCE!r}]")
            icc_seen.append(resources[ICC_RESOURCE])
        elif resources:
            fail(f"{name} embeds manifest resources "
                 f"{sorted(resources)}; none may ride along")
    pinned_digest("ICC profile", sha256_hex(icc_seen[0]), ICC_SHA256,
                  "the embedded sRGB2014 profile changed; a "
                  "deliberate PDFsharp change updates the pin")
    if icc_seen[0][36:40] != b"acsp":
        fail("embedded ICC profile has no acsp signature")
    # Third-party DLLs: pinned combined digest always.
    third_party = sorted(
        n for n in bundle_files
        if n not in ("DjnProctor.dll", "DjnProctor.Core.dll"))
    digest = hashlib.sha256()
    for name in third_party:
        digest.update(name.encode() + b"\x00"
                      + sha256_hex(bodies[name]).encode() + b"\n")
    pinned_digest(
        "third-party DLLs", digest.hexdigest(), THIRD_PARTY_SHA256,
        "a shipped runtime/package DLL differs from the reviewed "
        "bytes; a deliberate runtime/package change updates the pin")
    # And byte for byte against the NuGet cache when it is present.
    dll_map = cache_dll_map(dep_files, pinned, runtime, major)
    if set(dll_map) != set(third_party):
        fail("internal: cache map does not cover every third-party DLL")
    by_package = {}
    for fname, (package, version, member) in dll_map.items():
        by_package.setdefault((package, version), []).append(
            (fname, member))
    cache_checked = 0
    for (package, version), files in sorted(by_package.items()):
        package_dir = verify_nupkg(
            package, version, [member for _f, member in files])
        for fname, member in files:
            cached = open(os.path.join(package_dir, member), "rb").read()
            if cached != bodies[fname]:
                fail(f"EXE entry {fname} differs byte for byte from "
                     f"{package} {version} {member} in the NuGet cache")
            cache_checked += 1
    if cache_checked != len(third_party):
        fail(f"only {cache_checked} of {len(third_party)} "
             "third-party DLLs were compared with the NuGet cache")
    # First-party assemblies by pinned digest: a flipped byte in
    # our own code is exactly what the third-party checks cannot
    # see. Deterministic builds reproduce these bytes; a source
    # change updates FIRST_PARTY_SHA256 in the same change.
    for name, pinned in FIRST_PARTY_SHA256.items():
        pinned_digest(
            f"first-party {name}", sha256_hex(bodies[name]), pinned,
            "our own assembly differs from the reviewed bytes; a "
            "deliberate source change updates FIRST_PARTY_SHA256 "
            "in scripts/verify-binaries.py in the same change")
    # App assembly: exact manifest resources, licence bytes, copyright.
    app_resources = manifest_resources(bodies["DjnProctor.dll"],
                                       "DjnProctor.dll")
    if set(app_resources) != set(NOTICES) | {"DjnProctor.g.resources"}:
        fail(f"EXE app assembly manifest resources "
             f"{sorted(app_resources)} != the licence texts plus "
             "DjnProctor.g.resources")
    for notice in NOTICES:
        want = open(os.path.join(notices_dir, notice), "rb").read()
        if app_resources[notice] != want:
            fail(f"EXE embeds a stale {notice} resource; rebuild "
                 "Windows so the embedded notices match the "
                 "repository")
    core_resources = manifest_resources(bodies["DjnProctor.Core.dll"],
                                        "DjnProctor.Core.dll")
    if core_resources:
        fail(f"DjnProctor.Core.dll embeds manifest resources "
             f"{sorted(core_resources)}; none may ride along")
    if ("Copyright (c) Ziad Elbadrashini".encode("utf-16le")
            not in bodies["DjnProctor.dll"]):
        fail("EXE app assembly carries no project LegalCopyright; "
             "the <Copyright> property is missing from the project")
    # Stored bytes pinned per entry (name, compressed size,
    # digest of the compressed stream), checked last so a
    # content mutation is refused by the check that names it:
    # recompressing an entry to a different deflate stream with
    # the same body is refused here, not just a changed body.
    stored_digest = hashlib.sha256()
    for name in info["order"]:
        offset, size, compressed, _t = entries[name]
        stored = data[offset:offset + (compressed or size)]
        if len(stored) != (compressed or size):
            fail(f"EXE bundle entry {name} is truncated")
        stored_digest.update(
            name.encode() + b"\x00" + str(compressed).encode()
            + b"\x00" + sha256_hex(stored).encode() + b"\n")
    if stored_digest.hexdigest() not in BUNDLE_COMPRESSED_SHA256:
        fail("EXE bundle compressed entries digest "
             f"{stored_digest.hexdigest()} is not a reviewed "
             "value; an entry was recompressed or its stored "
             "bytes changed; a deliberate rebuild updates the "
             "pin together with FIRST_PARTY_SHA256 after review")
    print(f"exe_version={expect_version}")
    print(f"exe_runtime={runtime}")
    print(f"exe_files={len(entries)}")
    print(f"exe_third_party_dlls={len(third_party)}")
    print(f"exe_cache_checked={cache_checked}")


# --- APK -------------------------------------------------------------
def _axml_string_pool(data, pos, size, header_size):
    """Strict string pool: exact header, no styles, offsets in
    order, every string NUL-terminated inside the chunk, zero
    padding only. Returns the strings."""
    if header_size != 28 or size < 28:
        fail("APK compiled XML string pool header is wrong")
    count, styles, flags, strings_start, styles_start = \
        struct.unpack_from("<IIIII", data, pos + 8)
    if styles != 0 or styles_start != 0:
        fail("APK compiled XML string pool carries styles; "
             "aapt2 writes none here")
    if flags not in (0, 0x100):
        fail(f"APK compiled XML string pool flags {flags:#x} "
             "are not the plain UTF-16/UTF-8 form")
    if strings_start != 28 + 4 * count:
        fail("APK compiled XML string pool data does not start "
             "right after its offset table")
    offsets = struct.unpack_from(f"<{count}I", data, pos + 28) \
        if count else ()
    if list(offsets) != sorted(offsets) or \
            (offsets and offsets[0] != 0):
        fail("APK compiled XML string pool offsets are not in "
             "canonical order")
    strings = []
    ends = []
    for off in offsets:
        p = pos + strings_start + off
        if p >= pos + size:
            fail("APK compiled XML string pool offset overruns "
                 "the chunk")
        # Strings are adjacent: each starts exactly where the
        # previous one ended. A gap between strings is bytes no
        # reader surfaces, which is where a payload hides.
        want = (ends[-1] if ends else pos + strings_start)
        if p != want:
            fail("APK compiled XML string pool strings are not "
                 f"adjacent: string at {p}, expected {want}")
        if flags & 0x100:  # UTF-8: char count, then byte count
            q = p
            counts = []
            for _ in range(2):
                if q >= pos + size:
                    fail("APK compiled XML UTF-8 string length "
                         "overruns the pool")
                n = data[q]
                q += 1
                if n & 0x80:
                    if q >= pos + size:
                        fail("APK compiled XML UTF-8 string "
                             "length overruns the pool")
                    n = ((n & 0x7F) << 8) | data[q]
                    q += 1
                    # Canonical form only: the two-byte length
                    # is for counts of 0x80 and up; a padded
                    # encoding of a short count is not what
                    # aapt2 writes.
                    if n < 0x80:
                        fail("APK compiled XML UTF-8 string "
                             "length uses a non-canonical "
                             "padded encoding")
                counts.append(n)
            raw = data[q:q + counts[1]]
            if len(raw) != counts[1] or q + counts[1] >= pos + size \
                    or data[q + counts[1]] != 0:
                fail("APK compiled XML UTF-8 string is not "
                     "terminated inside the pool")
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                fail("APK compiled XML string is not valid UTF-8")
            if len(text) != counts[0]:
                fail("APK compiled XML UTF-8 string char count "
                     "disagrees with its bytes")
            ends.append(q + counts[1] + 1)
        else:  # UTF-16
            if p + 2 > pos + size:
                fail("APK compiled XML UTF-16 string length "
                     "overruns the pool")
            n = struct.unpack_from("<H", data, p)[0]
            q = p + 2
            if n & 0x8000:
                if q + 2 > pos + size:
                    fail("APK compiled XML UTF-16 string "
                         "length overruns the pool")
                n = ((n & 0x7FFF) << 16) | struct.unpack_from(
                    "<H", data, q)[0]
                q += 2
                # Canonical form only: the two-word length is
                # for strings of 0x8000 code units and up.
                if n < 0x8000:
                    fail("APK compiled XML UTF-16 string "
                         "length uses a non-canonical padded "
                         "encoding")
            raw = data[q:q + 2 * n]
            if len(raw) != 2 * n or q + 2 * n + 2 > pos + size or \
                    data[q + 2 * n:q + 2 * n + 2] != b"\x00\x00":
                fail("APK compiled XML UTF-16 string is not "
                     "terminated inside the pool")
            try:
                text = raw.decode("utf-16le")
            except UnicodeDecodeError:
                fail("APK compiled XML string is not valid UTF-16")
            ends.append(q + 2 * n + 2)
        strings.append(text)
    # Nothing after the last string but zero alignment padding.
    tail = data[max(ends) if ends else pos + strings_start:pos + size]
    if any(tail) or len(tail) >= 4:
        fail("APK compiled XML string pool has unexplained "
             "trailing bytes")
    return strings


def axml_parse(data):
    """Parse binary Android XML strictly, returning (strings,
    elements, semantic) where elements is [(depth, name, attrs)]
    as before and semantic is a JSON-able record of everything
    Android reads: chunk sequence, namespace declarations,
    resource-map ids, and each attribute's namespace, raw value
    and typed value (kind and data). A namespace URI, resource id
    or typed-value change that leaves names and displayed values
    untouched still changes the semantic record."""
    if len(data) < 8 or struct.unpack_from("<HHI", data, 0) != \
            (0x0003, 8, len(data)):
        fail("APK compiled XML file header is not exactly "
             "RES_XML_TYPE covering the whole file")
    strings = None
    resource_ids = None
    elements = []
    semantic = []
    stack = []       # (name, namespace)
    ns_stack = []    # (prefix, uri)
    pos = 8
    while pos < len(data):
        if pos + 8 > len(data):
            fail("APK compiled XML chunk header overruns the file")
        ctype, header_size, size = struct.unpack_from(
            "<HHI", data, pos)
        if size < 8 or size % 4 or pos + size > len(data):
            fail("APK compiled XML chunk size is wrong")
        if ctype == 0x0001:  # string pool, exactly one, first
            if strings is not None or pos != 8:
                fail("APK compiled XML has a second or misplaced "
                     "string pool")
            strings = _axml_string_pool(data, pos, size, header_size)
            semantic.append(["string-pool", len(strings)])
        elif strings is None:
            fail("APK compiled XML chunk before the string pool")
        elif ctype == 0x0180:  # resource map
            if resource_ids is not None or elements or ns_stack:
                fail("APK compiled XML resource map is duplicated "
                     "or misplaced")
            if header_size != 8 or (size - 8) % 4:
                fail("APK compiled XML resource map header is wrong")
            resource_ids = list(struct.unpack_from(
                f"<{(size - 8) // 4}I", data, pos + 8))
            if len(resource_ids) > len(strings):
                fail("APK compiled XML resource map is longer "
                     "than the string pool")
            semantic.append(["resource-map", resource_ids])
        elif ctype in (0x0100, 0x0101):  # namespace start/end
            if header_size != 16 or size != 24:
                fail("APK compiled XML namespace chunk size wrong")
            line, comment, prefix, uri = struct.unpack_from(
                "<IIII", data, pos + 8)
            if comment != 0xFFFFFFFF or \
                    prefix >= len(strings) or uri >= len(strings):
                fail("APK compiled XML namespace chunk fields wrong")
            pair = (strings[prefix], strings[uri])
            if ctype == 0x0100:
                ns_stack.append(pair)
                semantic.append(["ns-start", line, pair[0], pair[1]])
            else:
                if not ns_stack or ns_stack[-1] != pair:
                    fail("APK compiled XML namespace end does not "
                         "match its start")
                ns_stack.pop()
                semantic.append(["ns-end", line, pair[0], pair[1]])
        elif ctype in (0x0102, 0x0103):  # element start/end
            if header_size != 16:
                fail("APK compiled XML element header size wrong")
            line, comment, ns, name = struct.unpack_from(
                "<IIII", data, pos + 8)
            if comment != 0xFFFFFFFF or name >= len(strings) or \
                    (ns != 0xFFFFFFFF and ns >= len(strings)):
                fail("APK compiled XML element fields wrong")
            el_ns = None if ns == 0xFFFFFFFF else strings[ns]
            el_name = strings[name]
            if ctype == 0x0103:
                if size != 24:
                    fail("APK compiled XML end element size wrong")
                if not stack or stack[-1] != (el_name, el_ns):
                    fail("APK compiled XML end element does not "
                         "match its start element")
                stack.pop()
                semantic.append(["end", line, el_ns, el_name])
            else:
                attr_start, attr_size, attr_count, id_index, \
                    class_index, style_index = struct.unpack_from(
                        "<HHHHHH", data, pos + 24)
                if attr_start != 20 or attr_size != 20 or \
                        id_index or class_index or style_index or \
                        size != 36 + 20 * attr_count:
                    fail("APK compiled XML start element attribute "
                         "layout is not the aapt2 shape")
                attrs = {}
                sem_attrs = []
                seen = set()
                for i in range(attr_count):
                    a = pos + 16 + attr_start + i * attr_size
                    a_ns, a_name, raw = struct.unpack_from(
                        "<III", data, a)
                    value_size, res0, dtype = struct.unpack_from(
                        "<HBB", data, a + 12)
                    value = struct.unpack_from("<I", data, a + 16)[0]
                    if a_name >= len(strings) or \
                            (a_ns != 0xFFFFFFFF
                             and a_ns >= len(strings)) or \
                            (raw != 0xFFFFFFFF
                             and raw >= len(strings)):
                        fail("APK compiled XML attribute index "
                             "outside the string pool")
                    if value_size != 8 or res0 != 0:
                        fail("APK compiled XML attribute typed "
                             "value header is wrong")
                    attr_ns = None if a_ns == 0xFFFFFFFF \
                        else strings[a_ns]
                    key_name = strings[a_name]
                    if (attr_ns, key_name) in seen:
                        fail(f"APK compiled XML element {el_name} "
                             f"repeats attribute {key_name}")
                    seen.add((attr_ns, key_name))
                    raw_text = None if raw == 0xFFFFFFFF \
                        else strings[raw]
                    # The typed value is what Android acts on;
                    # the raw value must agree with it, never
                    # mask a different typed value behind a
                    # plausible string.
                    if dtype == 0x03:  # string
                        if value >= len(strings):
                            fail("APK compiled XML string "
                                 "attribute value outside the pool")
                        typed = strings[value]
                        if raw_text is not None and raw_text != typed:
                            fail(f"APK compiled XML attribute "
                                 f"{key_name} raw value {raw_text!r} "
                                 f"masks typed value {typed!r}")
                        shown = typed
                    elif dtype == 0x12:  # boolean
                        if value not in (0, 0xFFFFFFFF):
                            fail(f"APK compiled XML boolean "
                                 f"attribute {key_name} has "
                                 f"non-canonical value {value:#x}")
                        if raw_text is not None:
                            fail(f"APK compiled XML boolean "
                                 f"attribute {key_name} carries a "
                                 "raw value")
                        shown = value != 0
                    elif dtype in (0x01, 0x10, 0x11):
                        # reference / int / flags
                        if raw_text is not None:
                            fail(f"APK compiled XML attribute "
                                 f"{key_name} carries a raw value "
                                 "over a non-string typed value")
                        shown = value
                    else:
                        fail(f"APK compiled XML attribute "
                             f"{key_name} typed value kind "
                             f"{dtype:#x} is not one this manifest "
                             "uses")
                    sem_attrs.append([attr_ns, key_name, raw_text,
                                      dtype, value])
                    if key_name in attrs:
                        fail(f"APK compiled XML element {el_name} "
                             f"repeats attribute name {key_name}")
                    attrs[key_name] = shown
                    if dtype not in (0x03, 0x12):
                        attrs[(key_name, "type")] = dtype
                elements.append((len(stack), el_name, attrs))
                semantic.append(["start", line, el_ns, el_name,
                                 sem_attrs])
                stack.append((el_name, el_ns))
        else:
            fail(f"APK compiled XML chunk type {ctype:#x} is not "
                 "one aapt2 writes here")
        pos += size
    if pos != len(data) or stack or ns_stack or not elements:
        fail("APK compiled XML does not end cleanly")
    return strings, elements, semantic


def axml_strings(data):
    """String pool of a compiled AndroidManifest.xml."""
    strings, _elements, _semantic = axml_parse(data)
    return strings, 0


def apk_manifest(data):
    """[(depth, element, attrs)] for every start element, parsed
    strictly (see axml_parse)."""
    _strings, elements, _semantic = axml_parse(data)
    return elements


def apk_manifest_semantic_digest(data, expect_version, expect_code):
    """Digest of the manifest's semantic record with the app
    version and versionCode normalised out, so a version bump
    alone does not move the pin but any namespace, resource-map,
    typed-value or structural change does."""
    _strings, _elements, semantic = axml_parse(data)
    for record in semantic:
        if record[0] == "start" and record[3] == "manifest":
            for attr in record[4]:
                if attr[1] == "versionName":
                    attr[2] = "{version}"
                    attr[4] = "{version}"
                if attr[1] == "versionCode":
                    attr[4] = "{versionCode}"
    return sha256_hex(json.dumps(
        semantic, sort_keys=True).encode())


def expected_apk_manifest(expect_version, expect_code):
    """The compiled manifest, element for element, from
    src/android/AndroidManifest.xml. Resource ids follow the
    resource table; a resource change that renumbers them is a
    deliberate change to this table, reviewed like the allowlist.
    Attribute typed-value kinds ride along where the value is not
    a plain string/int/bool (0x01 reference, 0x10 int, 0x11 flags,
    0x12 bool is returned as bool)."""
    ref = lambda v: v  # noqa: E731
    elements = [
        (0, "manifest", {
            "versionCode": expect_code, ("versionCode", "type"): 0x10,
            "versionName": expect_version,
            "compileSdkVersion": 34, ("compileSdkVersion", "type"): 0x10,
            "compileSdkVersionCodename": "14",
            "package": APK_PACKAGE, "platformBuildVersionCode": 34,
            ("platformBuildVersionCode", "type"): 0x10,
            "platformBuildVersionName": 14,
            ("platformBuildVersionName", "type"): 0x10}),
        (1, "uses-sdk", {"minSdkVersion": 26,
                         ("minSdkVersion", "type"): 0x10,
                         "targetSdkVersion": 34,
                         ("targetSdkVersion", "type"): 0x10}),
    ]
    for permission in [
            "INTERNET", "POST_NOTIFICATIONS",
            "ACCESS_NOTIFICATION_POLICY", "SCHEDULE_EXACT_ALARM",
            "RECEIVE_BOOT_COMPLETED", "VIBRATE",
            "REQUEST_INSTALL_PACKAGES",
            "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"]:
        elements.append((1, "uses-permission",
                         {"name": f"android.permission.{permission}"}))
    elements += [
        (1, "queries", {}),
        (2, "intent", {}),
        (3, "action", {"name": "android.intent.action.MAIN"}),
        (3, "category", {"name": "android.intent.category.LAUNCHER"}),
        (2, "intent", {}),
        (3, "action", {"name": "android.intent.action.DIAL"}),
        (1, "application", {
            "theme": ref(2131230720), ("theme", "type"): 0x01,
            "label": ref(2131165187), ("label", "type"): 0x01,
            "icon": ref(2131034112), ("icon", "type"): 0x01,
            "allowBackup": False, "supportsRtl": True,
            "fullBackupContent": False, "usesCleartextTraffic": False,
            "networkSecurityConfig": ref(2131296259),
            ("networkSecurityConfig", "type"): 0x01,
            "roundIcon": ref(2131034112), ("roundIcon", "type"): 0x01,
            "dataExtractionRules": ref(2131296257),
            ("dataExtractionRules", "type"): 0x01}),
        (2, "activity", {
            "name": ".MainActivity", "exported": True, "launchMode": 1,
            ("launchMode", "type"): 0x10,
            "configChanges": 1073758196, ("configChanges", "type"): 0x11,
            "windowSoftInputMode": 16,
            ("windowSoftInputMode", "type"): 0x11}),
        (3, "intent-filter", {}),
        (4, "action", {"name": "android.intent.action.MAIN"}),
        (4, "category", {"name": "android.intent.category.LAUNCHER"}),
        (2, "service", {
            "label": ref(2131165185), ("label", "type"): 0x01,
            "name": ".ProctorAccessibilityService",
            "permission":
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "exported": True}),
        (3, "intent-filter", {}),
        (4, "action", {
            "name": "android.accessibilityservice.AccessibilityService"}),
        (3, "meta-data", {
            "name": "android.accessibilityservice",
            "resource": ref(2131296256), ("resource", "type"): 0x01}),
        (2, "receiver", {"name": ".AlarmReceiver", "exported": False}),
        (2, "receiver", {"name": ".BootReceiver", "exported": True}),
        (3, "intent-filter", {}),
        (4, "action", {"name": "android.intent.action.BOOT_COMPLETED"}),
        (4, "action", {"name": "android.intent.action.MY_PACKAGE_REPLACED"}),
        (2, "receiver", {"name": ".ClockReceiver", "exported": True}),
        (3, "intent-filter", {}),
        (4, "action", {"name": "android.intent.action.TIME_SET"}),
        (4, "action", {"name": "android.intent.action.TIMEZONE_CHANGED"}),
        (4, "action", {
            "name":
                "android.app.action."
                "SCHEDULE_EXACT_ALARM_PERMISSION_STATE_CHANGED"}),
        (2, "receiver", {
            "label": ref(2131165186), ("label", "type"): 0x01,
            "name": ".ProctorAdminReceiver",
            "permission": "android.permission.BIND_DEVICE_ADMIN",
            "exported": True}),
        (3, "meta-data", {
            "name": "android.app.device_admin",
            "resource": ref(2131296258), ("resource", "type"): 0x01}),
        (3, "intent-filter", {}),
        (4, "action", {
            "name": "android.app.action.DEVICE_ADMIN_ENABLED"}),
        (2, "receiver", {
            "label": ref(2131165188), ("label", "type"): 0x01,
            "name": ".ProctorWidget", "exported": True}),
        (3, "intent-filter", {}),
        (4, "action", {
            "name": "android.appwidget.action.APPWIDGET_UPDATE"}),
        (3, "meta-data", {
            "name": "android.appwidget.provider",
            "resource": ref(2131296260), ("resource", "type"): 0x01}),
        (2, "provider", {
            "name": ".ShareProvider", "exported": False,
            "authorities": "com.ziad.djnproctor.files",
            "grantUriPermissions": True}),
    ]
    return elements


def jar_sections(raw, what):
    """Parse a JAR manifest/signature file into (main_attrs,
    {name: (attrs, raw_section_bytes)}). Continuation lines and
    duplicate attributes are refused: digests are computed over
    exact section bytes, so the shape must be the plain one
    apksigner writes."""
    text = raw.decode("utf-8")
    if "\n" in text.replace("\r\n", ""):
        fail(f"APK {what} does not use plain CRLF line endings")
    chunks = text.split("\r\n\r\n")
    if chunks[-1] != "":
        fail(f"APK {what} does not end with a blank line")
    sections = []
    for chunk in chunks[:-1]:
        attrs = {}
        for line in chunk.split("\r\n"):
            if line.startswith(" "):
                fail(f"APK {what} uses a continuation line")
            key, sep, value = line.partition(": ")
            if not sep or key in attrs:
                fail(f"APK {what} line {line!r} is not one plain "
                     "attribute")
            attrs[key] = value
        sections.append((attrs, (chunk + "\r\n\r\n").encode()))
    if not sections:
        fail(f"APK {what} is empty")
    main = sections[0][0]
    by_name = {}
    for attrs, section_raw in sections[1:]:
        name = attrs.get("Name")
        if name is None or name in by_name:
            fail(f"APK {what} section name {name!r} is missing or "
                 "duplicated")
        by_name[name] = (attrs, section_raw)
    return main, by_name


def parse_apk_zip(data):
    """Raw zip structure of the APK: local headers contiguous
    from offset 0 with no gap before the signing block, central
    directory agreeing with the locals field for field, EOCD
    exactly at end of file, every deflate stream consumed
    exactly. zipfile alone tolerates slack, gaps, local/central
    disagreement and trailing bytes; Android's installer and a
    payload-hider both read the raw structure, so this does too.
    Returns (order, bodies, signing_block_start, cd_offset)."""
    locals_ = []
    pos = 0
    while data[pos:pos + 4] == b"PK\x03\x04":
        if pos + 30 > len(data):
            fail("APK local header overruns the file")
        version, flags, method, mtime, mdate, crc, csize, usize, \
            nlen, elen = struct.unpack_from("<HHHHHIIIHH", data,
                                            pos + 4)
        name_raw = data[pos + 30:pos + 30 + nlen]
        try:
            name = name_raw.decode("utf-8")
        except UnicodeDecodeError:
            fail("APK entry name is not valid UTF-8")
        extra = data[pos + 30 + nlen:pos + 30 + nlen + elen]
        if len(name_raw) != nlen or len(extra) != elen:
            fail("APK local header name/extra overruns the file")
        blob_at = pos + 30 + nlen + elen
        blob = data[blob_at:blob_at + csize]
        if len(blob) != csize:
            fail(f"APK entry {name} data overruns the file")
        if method == zipfile.ZIP_STORED:
            if csize != usize:
                fail(f"APK stored entry {name} sizes disagree")
            body = blob
            # zipalign padding: zero bytes only, data 4-aligned.
            if any(extra) or elen >= 4 or blob_at % 4:
                fail(f"APK stored entry {name} alignment padding "
                     "is not the zipalign zero form")
        elif method == zipfile.ZIP_DEFLATED:
            body = inflate_exact(blob, usize, f"APK entry {name}")
            if name == "classes.dex":
                # R8 writes a UT (0x5455, 9 bytes: flags=3, mtime,
                # atime) and ux (0x7875, 11 bytes: version 1, uid
                # size 4 uid, gid size 4 gid; the ids are the
                # build user's and vary by machine) extra;
                # else is foreign.
                if len(extra) != 28 or \
                        extra[:2] != b"UT" or \
                        struct.unpack_from("<H", extra, 2)[0] != 9 or \
                        extra[4] != 3 or \
                        extra[5:9] != extra[9:13] or \
                        extra[13:15] != b"ux" or \
                        struct.unpack_from("<H", extra, 15)[0] != 11 or \
                        extra[17] != 1 or extra[18] != 4 or \
                        extra[23] != 4:
                    fail("APK classes.dex local extra field is "
                         "not the R8 UT/ux form")
            elif extra:
                fail(f"APK entry {name} local extra field is not "
                     "empty; aapt2/apksigner write none here")
        else:
            fail(f"APK entry {name} compression method {method} "
                 "is not stored/deflated")
        if zlib.crc32(body) & 0xFFFFFFFF != crc:
            fail(f"APK entry {name} CRC does not match its body")
        locals_.append({
            "name": name, "version": version, "flags": flags,
            "method": method, "mtime": mtime, "mdate": mdate,
            "crc": crc, "csize": csize, "usize": usize,
            "extra": extra, "offset": pos, "body": body})
        pos = blob_at + csize
    if not locals_:
        fail("APK has no local zip entries")
    # Signing block sits immediately after the last local entry;
    # its own shape is checked by the caller.
    eocd = len(data) - 22
    if eocd < 0 or data[eocd:eocd + 4] != b"PK\x05\x06":
        fail("APK does not end exactly with the EOCD record; "
             "trailing bytes or a zip comment are not allowed")
    disk, cd_disk, count_disk, count, cd_size, cd_off, \
        comment_len = struct.unpack_from("<HHHHIIH", data, eocd + 4)
    if disk or cd_disk or comment_len or \
            count_disk != count or count != len(locals_) or \
            cd_off + cd_size != eocd:
        fail("APK EOCD fields disagree with the archive")
    centrals = []
    p = cd_off
    for _ in range(count):
        if data[p:p + 4] != b"PK\x01\x02" or p + 46 > eocd:
            fail("APK central directory record is malformed")
        made_by, version, flags, method, mtime, mdate, crc, \
            csize, usize, nlen, elen, clen, disk_start, \
            internal, external, offset = struct.unpack_from(
                "<HHHHHHIIIHHHHHII", data, p + 4)
        name_raw = data[p + 46:p + 46 + nlen]
        extra = data[p + 46 + nlen:p + 46 + nlen + elen]
        comment = data[p + 46 + nlen + elen:
                       p + 46 + nlen + elen + clen]
        if len(name_raw) != nlen or len(extra) != elen or \
                len(comment) != clen or comment or disk_start or \
                internal:
            fail("APK central directory record fields are wrong")
        try:
            central_name = name_raw.decode("utf-8")
        except UnicodeDecodeError:
            fail("APK central directory entry name is not "
                 "valid UTF-8")
        centrals.append({
            "name": central_name, "made_by": made_by,
            "version": version, "flags": flags, "method": method,
            "mtime": mtime, "mdate": mdate, "crc": crc,
            "csize": csize, "usize": usize, "extra": extra,
            "external": external, "offset": offset})
        p += 46 + nlen + elen + clen
    if p != eocd:
        fail("APK central directory does not end at the EOCD")
    for local, central in zip(locals_, centrals):
        for field in ("name", "version", "flags", "method",
                      "mtime", "mdate", "crc", "csize", "usize",
                      "offset"):
            if local[field] != central[field]:
                fail(f"APK entry {local['name']} local/central "
                     f"{field} disagree: {local[field]} != "
                     f"{central[field]}")
        if local["name"] == "classes.dex":
            # Central extra is the short UT form (mtime only) of
            # the local one, ux unchanged.
            want = b"UT" + struct.pack("<H", 5) + local["extra"][4:9] \
                + local["extra"][13:]
            if central["extra"] != want:
                fail("APK classes.dex central extra field is not "
                     "the short form of its local extra")
        elif central["extra"]:
            fail(f"APK entry {local['name']} central extra field "
                 "is not empty")
    order = [entry["name"] for entry in locals_]
    bodies = {entry["name"]: entry["body"] for entry in locals_}
    return order, bodies, pos, cd_off, locals_, centrals


def check_apk(path, notices_dir, root, expect_version, expect_code):
    require_regular_input(path, "--apk")
    data = open(path, "rb").read()
    names, bodies, locals_end, cd_off, locals_, centrals = \
        parse_apk_zip(data)
    dupes = [n for n, c in Counter(names).items() if c > 1]
    if dupes:
        fail(f"APK contains duplicated entries: {dupes}")
    signing = [n for n in names if n.startswith("META-INF/")]
    rest = [n for n in names if n not in signing]
    if rest != APK_ENTRIES:
        fail("APK contents differ from the allowlist; "
             f"extra={sorted(set(rest) - set(APK_ENTRIES))} "
             f"missing={sorted(set(APK_ENTRIES) - set(rest))} "
             f"order={rest}; a second dex, a native library, or "
             "any new entry must be reviewed and added to "
             "APK_ENTRIES deliberately")
    # Exactly MANIFEST.MF plus one signature file pair sharing a
    # stem (the stem comes from the signing key alias), after
    # every content entry.
    sf = [n for n in signing if n.endswith(".SF")]
    rsa = [n for n in signing
           if n.rsplit(".", 1)[-1] in ("RSA", "DSA", "EC")]
    if (set(signing) - set(sf) - set(rsa) != {"META-INF/MANIFEST.MF"}
            or len(sf) != 1 or len(rsa) != 1
            or sf[0][:-3] != rsa[0].rsplit(".", 1)[0]
            or names[-3:] != [sf[0], rsa[0], "META-INF/MANIFEST.MF"]):
        fail(f"APK signing entries look wrong: {sorted(signing)}")
    # Compression and zip metadata shape: stored icons and
    # resources.arsc (the platform memory-maps them), deflated
    # everything else; aapt2 writes content entries (dex
    # excepted) with the epoch date and zeroed versions/attrs,
    # apksigner writes the signing entries with the UTF-8 flag.
    # Anything else is a hand-built or post-processed archive.
    for local, central in zip(locals_, centrals):
        name = local["name"]
        want = zipfile.ZIP_STORED if (
            name.endswith(".png") or name == "resources.arsc") \
            else zipfile.ZIP_DEFLATED
        if local["method"] != want:
            fail(f"APK entry {name} compression "
                 f"{local['method']} != {want}")
        if local["flags"] & 0x1:
            fail(f"APK entry {name} is encrypted")
        if name in APK_ENTRIES and name != "classes.dex":
            if (local["mtime"], local["mdate"]) != (0, 0x21) or \
                    local["flags"] or local["version"] or \
                    central["made_by"] or central["external"]:
                fail(f"APK entry {name} zip metadata differs "
                     "from the aapt2 shape")
        elif name == "classes.dex":
            if local["flags"] or local["version"] != 20 or \
                    central["made_by"] != (3 << 8) | 30 or \
                    (central["external"] >> 16) & 0o170000 \
                    != 0o100000 or \
                    central["external"] & 0xFFFF:
                fail("APK classes.dex zip metadata differs "
                     "from the R8 shape")
        elif local["flags"] != 0x800 or local["version"] != 20 or \
                central["made_by"] != 20 or central["external"]:
            fail(f"APK signing entry {name} zip metadata "
                 "differs from the apksigner shape")
    raw_order = [n for n in names if n.startswith("res/raw/")]
    if raw_order != APK_RAW_ORDER:
        fail(f"APK res/raw order is {raw_order}, expected "
             f"{APK_RAW_ORDER}; R.raw ids follow this order")
    for notice, member in APK_NOTICES.items():
        want = open(os.path.join(notices_dir, notice), "rb").read()
        if bodies[member] != want:
            fail(f"APK embeds a stale {notice}; rebuild Android "
                 "so the embedded notices match the repository")
    # Compiled resources pinned as one digest.
    digest = hashlib.sha256()
    for name in sorted(n for n in APK_ENTRIES
                       if n == "resources.arsc"
                       or n.endswith((".xml", ".png"))):
        if name == "AndroidManifest.xml":
            continue
        digest.update(name.encode() + b"\x00"
                      + sha256_hex(bodies[name]).encode() + b"\n")
    pinned_digest(
        "APK compiled resources", digest.hexdigest(),
        APK_RESOURCES_SHA256,
        "a compiled resource XML or resources.arsc changed; review "
        "the resource diff and update the pin in the same change")
    # The accessibility config, read semantically as well as by
    # digest, because canRetrieveWindowContent is a privacy claim.
    a11y = apk_manifest(bodies["res/xml/accessibility_config.xml"])
    if len(a11y) != 1 or a11y[0][1] != "accessibility-service":
        fail("APK accessibility_config.xml is not one "
             "accessibility-service element")
    a11y_attrs = a11y[0][2]
    if a11y_attrs.get("canRetrieveWindowContent") is not True \
            or a11y_attrs.get("accessibilityEventTypes") != 0x400020 \
            or a11y_attrs.get("accessibilityFlags") != 0x41 \
            or a11y_attrs.get("accessibilityFeedbackType") != 16 \
            or a11y_attrs.get("notificationTimeout") != 100:
        fail(f"APK accessibility config {a11y_attrs} differs from "
             "the reviewed window-state-only configuration")
    # Dex header: magic, size, Adler-32 checksum, SHA-1 signature.
    dex = bodies["classes.dex"]
    if len(dex) < 112 or dex[:8] != b"dex\n038\x00":
        fail("APK classes.dex header magic/version is not dex 038")
    if struct.unpack_from("<I", dex, 32)[0] != len(dex) \
            or struct.unpack_from("<I", dex, 36)[0] != 112 \
            or struct.unpack_from("<I", dex, 40)[0] != 0x12345678:
        fail("APK classes.dex header size/endian fields are wrong")
    if struct.unpack_from("<I", dex, 8)[0] != zlib.adler32(dex[12:]) \
            & 0xFFFFFFFF:
        fail("APK classes.dex Adler-32 checksum does not match")
    if dex[12:32] != hashlib.sha1(dex[32:]).digest():
        fail("APK classes.dex SHA-1 signature does not match")
    pinned_digest(
        "APK classes.dex", sha256_hex(dex), DEX_SHA256,
        "our own dex differs from the reviewed bytes (header "
        "checksum/signature recomputed or not); a deliberate "
        "Android source change updates DEX_SHA256 in "
        "scripts/verify-binaries.py in the same change")
    # JAR signing digests: MANIFEST.MF over every content entry,
    # the .SF over the manifest and each of its sections. A byte
    # flipped anywhere in the content breaks this chain even
    # before apksigner checks the signature over the .SF.
    mf_main, mf_sections = jar_sections(bodies["META-INF/MANIFEST.MF"],
                                        "MANIFEST.MF")
    if mf_main != {"Manifest-Version": "1.0"}:
        fail(f"APK MANIFEST.MF main attributes {mf_main} wrong")
    if set(mf_sections) != set(APK_ENTRIES):
        fail("APK MANIFEST.MF sections do not cover exactly the "
             "content entries")
    for name, (attrs, _raw) in mf_sections.items():
        want = base64.b64encode(
            hashlib.sha256(bodies[name]).digest()).decode()
        if attrs != {"Name": name, "SHA-256-Digest": want}:
            fail(f"APK MANIFEST.MF digest for {name} does not match "
                 "the entry bytes")
    sf_main, sf_sections = jar_sections(bodies[sf[0]], sf[0])
    want_sf_main = {
        "Signature-Version": "1.0",
        "Created-By": "1.0 (Android)",
        "SHA-256-Digest-Manifest": base64.b64encode(hashlib.sha256(
            bodies["META-INF/MANIFEST.MF"]).digest()).decode(),
        "X-Android-APK-Signed": "2, 3",
    }
    if sf_main != want_sf_main:
        fail(f"APK {sf[0]} main attributes {sf_main} != {want_sf_main}")
    if set(sf_sections) != set(APK_ENTRIES):
        fail(f"APK {sf[0]} sections do not cover exactly the "
             "content entries")
    for name, (attrs, _raw) in sf_sections.items():
        want = base64.b64encode(hashlib.sha256(
            mf_sections[name][1]).digest()).decode()
        if attrs != {"Name": name, "SHA-256-Digest": want}:
            fail(f"APK {sf[0]} digest for {name} does not match "
                 "its MANIFEST.MF section")
    # APK signing block: present, size-consistent, exactly the
    # v2, v3 and verity-padding pairs apksigner writes. The
    # signatures inside are apksigner's check in make-release.sh
    # (and CI); the shape is checked here so a stripped or
    # extended block cannot pass unnoticed.
    magic = b"APK Sig Block 42"
    if data[cd_off - 16:cd_off] != magic:
        fail("APK has no APK signing block before the central "
             "directory; v2/v3 signing is required")
    size2 = struct.unpack_from("<Q", data, cd_off - 24)[0]
    block_start = cd_off - (size2 + 8)
    if block_start < 0 or struct.unpack_from("<Q", data, block_start)[0] \
            != size2:
        fail("APK signing block size fields disagree")
    # apksigner aligns the block to 4096 with zero padding after
    # the last local entry; that padding, and only that, may sit
    # between the locals and the block.
    if block_start < locals_end or block_start % 4096 or \
            any(data[locals_end:block_start]):
        fail(f"APK signing block starts at {block_start}, local "
             f"entries end at {locals_end}; only zero alignment "
             "padding to a 4096 boundary may sit between them")
    pairs = []
    pos = block_start + 8
    while pos < cd_off - 24:
        length = struct.unpack_from("<Q", data, pos)[0]
        if length < 4 or pos + 8 + length > cd_off - 24:
            fail("APK signing block pair overruns the block")
        pair_id = struct.unpack_from("<I", data, pos + 8)[0]
        pairs.append(pair_id)
        if pair_id == 0x42726577:  # verity padding must be zeros
            if any(data[pos + 12:pos + 8 + length]):
                fail("APK signing block verity padding is not zero")
        pos += 8 + length
    if pos != cd_off - 24 or pairs != [0x7109871A, 0xF05368C0,
                                       0x42726577]:
        fail(f"APK signing block pairs {[hex(p) for p in pairs]} != "
             "v2, v3, verity padding")
    # Compiled manifest, element for element, string pool pinned.
    strings, _pool_end = axml_strings(bodies["AndroidManifest.xml"])
    pinned_digest(
        "APK manifest string pool",
        sha256_hex(json.dumps(
            [text.replace(expect_version, "{version}")
             for text in strings]).encode()),
        APK_MANIFEST_STRINGS_SHA256,
        "the compiled manifest string pool changed; review it "
        "and update the pin in the same change")
    pinned_digest(
        "APK manifest semantics",
        apk_manifest_semantic_digest(
            bodies["AndroidManifest.xml"], expect_version,
            expect_code),
        APK_MANIFEST_SEMANTIC_SHA256,
        "a namespace, resource-map id, typed value or manifest "
        "structure change; review it and update the pin in the "
        "same change")
    elements = apk_manifest(bodies["AndroidManifest.xml"])
    want_elements = expected_apk_manifest(expect_version, expect_code)
    if elements != want_elements:
        for got, want in zip(elements, want_elements):
            if got != want:
                fail(f"APK manifest element {got} != expected {want}")
        fail(f"APK manifest has {len(elements)} elements, expected "
             f"{len(want_elements)}")
    print(f"apk_version={expect_version}")
    print(f"apk_version_code={expect_code}")
    print(f"apk_files={len(names)}")


class _Once(argparse.Action):
    """A flag given twice is refused, not last-one-wins: a
    wrapper that appends its own --exe must not silently replace
    the caller's."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error(f"{option_string} given twice")
        setattr(namespace, self.dest, values)


def main():
    # Reached through a symlink, this script would derive
    # a fake repository root from the link's location and
    # judge the binaries against whatever tree, if any,
    # sits there. Refuse cleanly instead of failing deep
    # inside the source reads.
    linked = symlink_component(script_route())
    if linked is not None:
        fail(f"the verifier was reached through the symlink "
             f"{linked}; run scripts/verify-binaries.py "
             "from the repository copy itself, so the "
             "source tree it judges against is the real one")
    root = os.path.dirname(os.path.dirname(script_route()))
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--exe", action=_Once,
                    help="path to DjnProctor.exe")
    ap.add_argument("--apk", action=_Once,
                    help="path to djn-proctor.apk")
    ap.add_argument("--notices-dir", action=_Once, default=None,
                    help="must be the repository root (the default); "
                         "an alternative notices directory would let "
                         "a tampered NOTICE match a tampered binary")
    ap.add_argument("--expect-version", action=_Once)
    ap.add_argument("--expect-version-code", action=_Once, type=int)
    ap.add_argument("--expect-runtime", action=_Once)
    ap.add_argument("--expect-from-source", action="store_true",
                    help="derive expectations from the source tree "
                         "(now the default; kept for callers)")
    args = ap.parse_args()
    if args.notices_dir is not None and (
            symlink_component(args.notices_dir) is not None or
            os.path.realpath(args.notices_dir) != os.path.realpath(root)):
        fail(f"--notices-dir {args.notices_dir} is not the "
             "repository root; embedded licence texts are checked "
             "against the repository copies only")
    # Expectations always come from the source tree, flag or not: a
    # caller that forgets the flag must not get a weaker check. An
    # explicit expectation that disagrees with the source is an
    # error, never an override -- including a falsy one: an empty
    # --expect-version or a --expect-version-code 0 is a wrong
    # expectation, not an absent one.
    version, code, pinned, hashes, major = source_expectations(root)
    if args.expect_version is not None and \
            args.expect_version != version:
        fail(f"--expect-version {args.expect_version!r} != source "
             f"version {version}")
    if args.expect_version_code is not None and \
            args.expect_version_code != code:
        fail(f"--expect-version-code {args.expect_version_code} != "
             f"source versionCode {code}")
    runtime = pinned["Microsoft.NET.ILLink.Tasks"]
    if args.expect_runtime is not None and \
            args.expect_runtime != runtime:
        fail(f"--expect-runtime {args.expect_runtime!r} != lock file "
             f"runtime {runtime}")
    if args.exe is None and args.apk is None:
        ap.error("give --exe and/or --apk")
    if args.exe is not None:
        if not args.exe:
            fail("--exe given an empty path")
        check_exe(args.exe, root, root, version, runtime,
                  pinned, hashes, major)
    if args.apk is not None:
        if not args.apk:
            fail("--apk given an empty path")
        check_apk(args.apk, root, root, version, code)


if __name__ == "__main__":
    main()
