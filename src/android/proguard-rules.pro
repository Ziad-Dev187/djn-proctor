# Djn Proctor R8 rules: keep manifest entry-point class names +
# constructors (framework instantiates them by name). Everything else
# shrinks/obfuscates. No reflection on own members anywhere.
-keep class com.ziad.djnproctor.MainActivity { public <init>(); }
-keep class com.ziad.djnproctor.ProctorAccessibilityService { public <init>(); }
-keep class com.ziad.djnproctor.AlarmReceiver { public <init>(); }
-keep class com.ziad.djnproctor.BootReceiver { public <init>(); }
-keep class com.ziad.djnproctor.ClockReceiver { public <init>(); }
-keep class com.ziad.djnproctor.ProctorAdminReceiver { public <init>(); }
-keep class com.ziad.djnproctor.ProctorWidget { public <init>(); }
-keep class com.ziad.djnproctor.ShareProvider { public <init>(); }
-keep class com.ziad.djnproctor.R { public <init>(); }
-keep class com.ziad.djnproctor.R$* { public <init>(); }
-renamesourcefileattribute SourceFile

# No log output in release builds, ever (session records and AI keys
# must not reach logcat through a future debug line).
-assumenosideeffects class android.util.Log {
    public static *** v(...);
    public static *** d(...);
    public static *** i(...);
    public static *** w(...);
    public static *** e(...);
    public static *** wtf(...);
}
