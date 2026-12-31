# Build the normal Android sender

These instructions build the connected Android sender, not the offline
diagnostic or the instrumentation-test app. Android is a current product
target; Linux is not. The verified build route below uses a fresh x86-64
Linux-hosted CI checkout as tooling, not as a product platform. Native Windows
host build instructions remain pending actual verification. Use
JDK 17, Gradle 8.11.1, Android SDK platform 35 and build-tools 35.0.0,
NDK 28.2.13676358, and Rust with Cargo (CI uses Rust 1.100.0).
Set `ANDROID_HOME` to the SDK and put `gradle` and `cargo` on your path.

```sh
rustup target add aarch64-linux-android x86_64-linux-android
bash apps/android/build-normal-jni.sh
gradle --no-daemon --dependency-verification strict -p apps/android assembleNormalDebug
```

The APK is at `apps/android/build/outputs/apk/normal/debug/OpenDropAndroid-normal-debug.apk`.
It contains native code for ARM64 and x86-64 and requires Android 8.0 (API 26)
or newer. It is a developer build, signed with a debug key, not a signed release.
For an unsigned release build, use `assembleNormalRelease` instead.

The install test uses a fresh Android 15 x86-64 emulator. It checks the package,
launcher, permissions and both native ABIs. The test APK exercises Downloads
and the read-only Files view with generated data. It also opens the normal
sender and checks **Search again** programmatically and with the sender window
focused, using test discovery that opens no sockets. Both APKs are removed
afterward. These checks do not establish physical touch, guest pairing or
end-to-end file transfers. The normal Android build does not receive new files.
