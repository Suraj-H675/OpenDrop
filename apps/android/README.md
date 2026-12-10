# Build the normal Android sender

These instructions build the connected sender, not the offline diagnostic or
the instrumentation-test app. Start in a fresh checkout on x86-64 Linux. Use
JDK 17, Gradle 8.11.1, Android SDK platform 35 and build-tools 35.0.0,
NDK 28.2.13676358, and Rust with Cargo (CI uses Rust 1.100.0).
Set `ANDROID_HOME` to the SDK and put `gradle` and `cargo` on your path.

```sh
rustup target add aarch64-linux-android x86_64-linux-android
bash apps/android/build-normal-jni.sh
gradle -p apps/android assembleNormalDebug
```

The APK is at `apps/android/build/outputs/apk/normal/debug/OpenDropAndroid-normal-debug.apk`.
It contains native code for ARM64 and x86-64 and requires Android 8.0 (API 26)
or newer. It is a developer build, signed with a debug key, not a signed release.
For an unsigned release build, use `assembleNormalRelease` instead.

The install smoke test uses a fresh Android 15 x86-64 emulator. It verifies the
package, launcher, permissions and both native libraries, installs the APK and
uninstalls it without opening the app. That is not a transfer test, verification
of a physical ARM64 handset, or proof that guest pairing works.
