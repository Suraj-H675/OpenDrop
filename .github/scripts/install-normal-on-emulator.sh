#!/usr/bin/env bash
# Hosted disposable emulator only. Do not open the app UI, grant permissions or
# replace something already installed. Scope every device operation by serial.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ -z "${ADB_SERVER_SOCKET:-}${ANDROID_ADB_SERVER_ADDRESS:-}${ANDROID_ADB_SERVER_PORT:-}${ADB_SERVER_PORT:-}" ]]
apk=apps/android/build/outputs/apk/normal/debug/OpenDropAndroid-normal-debug.apk
testapk=apps/android/build/outputs/apk/androidTest/normal/debug/OpenDropAndroid-normal-debug-androidTest.apk
pkg=org.opendrop.app
test -s "$apk" && test -s "$testapk"
[[ "$(sha256sum "$testapk" | cut -d' ' -f1)" == "${INSPECTED_TEST_APK_SHA256:?Missing test APK hash}" ]]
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
! grep -Fxq "package:$pkg.test" <<< "$before" || { echo 'Test app already installed' >&2; exit 1; }
"${device[@]}" install -R "$apk"
installed="$(packages)"
grep -Fxq "package:$pkg" <<< "$installed"
verify_installed_apk() {
  local package="$1" expected="$2" path digest
  path="$("${device[@]}" shell pm path "$package" | tr -d '\r')"
  [[ "$path" == package:/data/app/*/base.apk && "$path" != *$'\n'* ]]
  digest="$("${device[@]}" exec-out cat "${path#package:}" | sha256sum | cut -d' ' -f1)"
  [[ "$digest" == "$expected" ]]
}
verify_installed_apk "$pkg" "$local_hash"
"${device[@]}" install -R -t "$testapk"
verify_installed_apk "$pkg.test" "$INSPECTED_TEST_APK_SHA256"
run_storage_phase() {
  local phase="$1" result capability
  result="$(timeout --kill-after=5s 120s "${device[@]}" shell am instrument -w -e phase "$phase" \
    org.opendrop.app.test/org.opendrop.app.GuestRuntimeInstrumentation | tr -d '\r')"
  printf '%s\n' "$result"
  grep -Eq "^(INSTRUMENTATION_RESULT: stream=)?S1E_ANDROID_ART_PASS:${phase}[[:space:]]*$" <<< "$result" || { echo "Storage provider check did not pass: $phase" >&2; return 1; }
  ! grep -Eq 'S1E_ANDROID_ART_FAIL:|INSTRUMENTATION_RESULT: shortMsg=|INSTRUMENTATION_CODE: (0|[1-9][0-9]*)' <<< "$result" || return 1
  if [[ "$phase" == private-inbox-move ]]; then
    capability="$(grep -E '^(INSTRUMENTATION_RESULT: stream=)?S1E_ANDROID_PRIVATE_INBOX_MOVE:(SUPPORTED|UNAVAILABLE)[[:space:]]*$' <<< "$result")" ||
      { echo 'Missing Android private move capability verdict' >&2; return 1; }
    [[ "$capability" != *$'\n'* ]] || { echo 'Ambiguous Android private move capability verdict' >&2; return 1; }
  fi
}
# Stop only this fresh verified package on the disposable hosted emulator.
# Fail closed if its exact process is present before the restart witness.
stop_fixture_process() {
  local stopped
  "${device[@]}" shell am force-stop "$pkg"
  stopped="$( "${device[@]}" shell ps -A -o NAME | tr -d '\r' )"
  grep -Eq '^NAME[[:space:]]*$' <<< "$stopped"
  ! grep -Fxq "$pkg" <<< "$stopped" || { echo 'Target process survived force-stop' >&2; return 1; }
}
run_storage_phase downloads-provider
stop_fixture_process
run_storage_phase downloads-restart
run_storage_phase received-files-provider
stop_fixture_process
run_storage_phase received-files-restart
run_storage_phase private-inbox-move
"${device[@]}" uninstall "$pkg.test"
"${device[@]}" uninstall "$pkg"
after="$(packages)"
! grep -Fxq "package:$pkg" <<< "$after" || { echo 'Package not removed' >&2; exit 1; }
! grep -Fxq "package:$pkg.test" <<< "$after" || exit 1
printf 'Normal APK %s: installed byte-for-byte, exercised scoped Downloads and read-only Android Files, and removed on a fresh API 35 x86-64 emulator. No app UI or peer transfer.\n' "$local_hash"
