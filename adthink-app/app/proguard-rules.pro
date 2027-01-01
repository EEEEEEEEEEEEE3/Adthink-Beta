# Keep the gomobile Java bridge: JNI looks these names up at runtime.
-keep class com.adthink.engine.** { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}
