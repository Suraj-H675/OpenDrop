#!/usr/bin/env bash
# Build the test-only library for the disposable hosted x86_64 emulator.
set -euo pipefail
cd "$(dirname "$0")/../.."

ndk="${ANDROID_NDK_HOME:-${ANDROID_HOME:?Set ANDROID_HOME to the Android SDK}/ndk/28.2.13676358}"
tools="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
target="${CARGO_TARGET_DIR:-$PWD/target}"
clang="$tools/x86_64-linux-android26-clang"
[[ -x "$clang" && -x "$tools/llvm-ar" ]] || { echo "Missing Android NDK toolchain" >&2; exit 1; }
env CC_x86_64_linux_android="$clang" AR_x86_64_linux_android="$tools/llvm-ar" \
    CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$clang" \
    cargo build --locked --release --target x86_64-linux-android --target-dir "$target" \
        -p opendrop-android-sender --example android-inbox-storage-fixture

# This directory is referenced by androidTestNormal, not the normal APK build.
install -Dm644 "$target/x86_64-linux-android/release/examples/libandroid_inbox_storage_fixture.so" \
    apps/android/build/generated/opendrop-storage-test-jni/x86_64/libandroid_inbox_storage_fixture.so
