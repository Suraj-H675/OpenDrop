#!/usr/bin/env bash
# Hosted disposable emulator only. Do not launch the app, grant permissions or
# replace something already installed. Scope every device operation by serial.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ -z "${ADB_SERVER_SOCKET:-}${ANDROID_ADB_SERVER_ADDRESS:-}${ANDROID_ADB_SERVER_PORT:-}${ADB_SERVER_PORT:-}" ]]
apk=apps/android/build/outputs/apk/normal/debug/OpenDropAndroid-normal-debug.apk
pkg=org.opendrop.app
test -s "$apk"
local_hash="$(sha256sum "$apk" | cut -d' ' -f1)"
[[ "$local_hash" == "${INSPECTED_APK_SHA256:?Missing inspected APK hash}" ]]
inventory="$(adb devices | sed '1d; /^$/d')"
[[ "$inventory" == $'emulator-5554\tdevice' ]]
device=(adb -s emulator-5554)
[[ "$("${device[@]}" shell getprop ro.kernel.qemu | tr -d '\r')" == 1 ]]
[[ "$("${device[@]}" shell getprop ro.build.version.sdk | tr -d '\r')" == 35 ]]
[[ "$("${device[@]}" shell getprop ro.product.cpu.abi | tr -d '\r')" == x86_64 ]]
packages() { "${device[@]}" shell pm list packages "$pkg" | tr -d '\r'; }
before="$(packages)"
! grep -Fxq "package:$pkg" <<< "$before" || { echo 'Package already installed' >&2; exit 1; }
"${device[@]}" install -R "$apk"
installed="$(packages)"
grep -Fxq "package:$pkg" <<< "$installed"
path="$("${device[@]}" shell pm path "$pkg" | tr -d '\r')"
[[ "$path" == package:/data/app/*/base.apk && "$path" != *$'\n'* ]]
installed_hash="$("${device[@]}" exec-out cat "${path#package:}" | sha256sum | cut -d' ' -f1)"
[[ "$local_hash" == "$installed_hash" ]]
"${device[@]}" uninstall "$pkg"
after="$(packages)"
! grep -Fxq "package:$pkg" <<< "$after" || { echo 'Package not removed' >&2; exit 1; }
printf 'Normal APK %s: installed byte-for-byte and removed on a fresh API 35 x86-64 emulator. App not launched.\n' "$local_hash"
