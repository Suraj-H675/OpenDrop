#!/usr/bin/env bash
# Linux x86-64 development build of the two native libraries in the normal APK.
set -euo pipefail
cd "$(dirname "$0")/../.."

ndk="${ANDROID_NDK_HOME:-${ANDROID_HOME:?Set ANDROID_HOME to the Android SDK}/ndk/28.2.13676358}"
tools="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
target="${CARGO_TARGET_DIR:-$PWD/target}"
out=apps/android/build/generated/opendrop-jni
for triple in aarch64-linux-android x86_64-linux-android; do
  clang="$tools/${triple}26-clang"
  [[ -x "$clang" && -x "$tools/llvm-ar" ]] || { echo "Missing Android NDK toolchain: $tools" >&2; exit 1; }
  key="${triple//-/_}"
  env "CC_$key=$clang" "AR_$key=$tools/llvm-ar" "CARGO_TARGET_${key^^}_LINKER=$clang" \
    cargo build --locked --release --target "$triple" --target-dir "$target" -p opendrop-android-sender
done

# Do not advertise a second ABI until both real engines compiled.
for pair in aarch64-linux-android:arm64-v8a x86_64-linux-android:x86_64; do
  install -Dm644 "$target/${pair%:*}/release/libopendrop_android_sender.so" \
    "$out/${pair#*:}/libopendrop_android_guest.so"
done
