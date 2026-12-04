# PrivacyMesh — keep crypto, JNA, Room, Hilt. Never keep logs of identifiers.

-keep class com.sun.jna.** { *; }
-keep class com.privacymesh.core.crypto.NaclBridge { *; }
-keep class com.privacymesh.core.network.ReticulumBridge { *; }
-keep class com.privacymesh.core.network.ReticulumNative { *; }

-keep class net.sqlcipher.** { *; }
-keep class net.sqlcipher.database.** { *; }

-keep class dagger.hilt.** { *; }
-keep class javax.inject.** { *; }

-keepclassmembers class * extends androidx.room.RoomDatabase { *; }

-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}

-dontwarn org.bouncycastle.**
