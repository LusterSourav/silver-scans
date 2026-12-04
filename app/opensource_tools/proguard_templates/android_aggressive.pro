
# Aggressive ProGuard configuration for maximum obfuscation
-injars      input.apk
-outjars     output.apk
-libraryjars <java.home>/lib/rt.jar
-libraryjars <android.sdk>/platforms/android-30/android.jar

# Aggressive optimizations
-optimizationpasses 7
-allowaccessmodification
-overloadaggressively
-repackageclasses ''
-flattenpackagehierarchy ''

# Remove all logging
-assumenosideeffects class android.util.Log {
    public static *** d(...);
    public static *** v(...);
    public static *** i(...);
    public static *** w(...);
    public static *** e(...);
    public static *** wtf(...);
}

# Remove assertions
-assumenosideeffects class java.lang.System {
    public static void arraycopy(...);
}

# Keep only essential Android components
-keep public class * extends android.app.Activity {
    public protected *;
}
-keep public class * extends android.app.Application
-keep public class * extends android.app.Service
-keep public class * extends android.content.BroadcastReceiver
-keep public class * extends android.content.ContentProvider

# Keep native methods
-keepclasseswithmembernames class * {
    native <methods>;
}

# Remove unused
-dontskipnonpubliclibraryclasses
-dontskipnonpubliclibraryclassmembers
