# Djn Proctor — Android

Strict deep-focus tool a person installs for themselves. Arabic and
English, full RTL. Behaviour follows `../../docs/SPEC.md`.

## Build

No Gradle. Needs JDK 17 and Android SDK platform 34 / build-tools
34.0.0, plus R8. Defaults point at `~/workspace/android-toolchain`;
override with `JAVA_HOME`, `ANDROID_BUILD_TOOLS`, `ANDROID_JAR`,
`DJN_ANDROID_TOOLCHAIN`.

    ./build.sh

Output: `../../publish/android/djn-proctor.apk` unless
`DJN_OUT_DIR` is set, signed with this
project's own key in `~/workspace/djn-proctor-signing` (mode
700/600, never printed). The build refuses to invent a key: if the
keystore or `signing.env` is missing it stops, and if only one of
the two is present it stops too, because generating the other half
would orphan the signing identity. `DJN_ALLOW_GENERATE_KEY=1`
creates a throwaway key only when both are absent (CI build check);
such an APK cannot update over the official one. The official
certificate SHA-256 fingerprint is
`b1b5f1bd6b73fd1d2e5ca878bc77efc251068ba65e4d1a741382626e8a3f6131`.
Back the keystore and `signing.env` up together, offline and
encrypted; losing either ends update continuity. Signing is APK
Signature Schemes v2+v3 inside the APK; v4 is disabled
(`--v4-signing-enabled false`), so no `.idsig` file is produced
or needed. Passwords are
passed only to `keytool`/`apksigner`, not exported to the rest of
the build. The R8 jar is verified against a pinned SHA-256 before
it runs, and R8 obfuscation is fail-closed: a failed R8 run stops
the build instead of silently falling back to d8
(`DJN_ALLOW_D8=1` forces a debug fallback).

## Tests

Deterministic core (exit evaluator, scoring, integrity chain,
encrypted backup, scheduling, reports) runs on the JVM:

    tests/run.sh

## Notes

- Data document: AES-256-GCM, data key wrapped by Android Keystore,
  atomic writes with one backup copy. Integrity log chained with
  SHA-256 and verified on open.
- Backup export: `*.djnproctor` (at most 64 MiB, passphrase
  12–256 characters), PBKDF2-HMAC-SHA256 (600,000 iterations) +
  AES-256-GCM, header as AAD. AI keys never travel. Record
  ceilings match Windows: 30,000 sessions, 30,000 exit requests,
  100,000 integrity events.
- Blocking uses an accessibility service during a session. Its
  configuration enables `canRetrieveWindowContent="true"`,
  because identifying windows needs it, but the service reads
  only the package name, class name and window type, its
  on-screen bounds, and whether it is focused or active, of each
  visible interactive window (to tell picture-in-picture,
  split-screen and system doors from the foreground app): never
  screen text, content descriptions, or child nodes, and it
  uses no gestures and recycles the window objects it is handed.
  Android blocks apps, not websites directly.
- The APK embeds LICENSE, NOTICE, and THIRD-PARTY-NOTICES.txt under
  Settings as reference copies; the third-party components they
  list are Windows-only and are not in the APK.
- Icon: `tools/make_icon.py` draws the seal and regenerates the
  launcher PNG sizes; the adaptive icon is a matching vector.
