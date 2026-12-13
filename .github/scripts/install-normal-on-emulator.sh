#!/usr/bin/env bash
# Hosted disposable emulator only. The sole Activity phase injects inert discovery
# before onStart. Do not grant permissions, replace an app or start peer traffic.
# Scope every emulator operation by serial.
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
report_apk_verification_failure() {
  # Report which guard failed, not the device's path, inventory or digest.
  printf 'S1E_ANDROID_HOSTED_APK_FAIL:%s:%s\n' "$1" "$2" >&2
}
if ! installed="$(packages 2>/dev/null)"; then
  report_apk_verification_failure normal package-list-command
  exit 1
fi
if ! grep -Fxq "package:$pkg" <<< "$installed"; then
  report_apk_verification_failure normal package-not-listed
  exit 1
fi
verify_installed_apk() {
  local kind="$1" package="$2" expected="$3" path digest
  if ! path="$("${device[@]}" shell pm path "$package" 2>/dev/null | tr -d '\r')"; then
    report_apk_verification_failure "$kind" base-path-command
    return 1
  fi
  if [[ -z "$path" ]]; then
    report_apk_verification_failure "$kind" base-path-empty
    return 1
  fi
  if [[ "$path" == *$'\n'* || "$path" != package:/data/app/*/base.apk ]]; then
    report_apk_verification_failure "$kind" base-path-shape
    return 1
  fi
  if ! digest="$("${device[@]}" exec-out cat "${path#package:}" 2>/dev/null | sha256sum | cut -d' ' -f1)"; then
    report_apk_verification_failure "$kind" base-readback-command
    return 1
  fi
  if [[ "$digest" != "$expected" ]]; then
    report_apk_verification_failure "$kind" base-readback-mismatch
    return 1
  fi
  printf 'S1E_ANDROID_HOSTED_APK_VERIFIED:%s\n' "$kind"
}
verify_installed_apk normal "$pkg" "$local_hash"
"${device[@]}" install -R -t "$testapk"
verify_installed_apk instrumentation "$pkg.test" "$INSPECTED_TEST_APK_SHA256"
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
  "${device[@]}" shell am force-stop "$pkg" || return 1
  stopped="$( "${device[@]}" shell ps -A -o NAME | tr -d '\r' )" || return 1
  grep -Eq '^NAME[[:space:]]*$' <<< "$stopped" || return 1
  ! grep -Fxq "$pkg" <<< "$stopped" || { echo 'Target process survived force-stop' >&2; return 1; }
}
require_nearby_retry_receipt() {
  # Android's pretty printer omits the final code when a stream is present.
  # This phase returns exactly one stream in raw mode. Reject extra lines,
  # including duplicate markers, extra codes and raw terminal onError output.
  local expected=$'INSTRUMENTATION_RESULT: stream=S1E_ANDROID_ART_PASS:nearby-retry-ui\nS1E_ANDROID_NEARBY_RETRY_UI:PASS_NO_SOCKET\nINSTRUMENTATION_CODE: -1'
  [[ "$1" == "$expected" ]]
}
run_nearby_retry_ui() {
  local result
  if ! result="$(timeout --kill-after=5s 120s "${device[@]}" shell am instrument -w -r -e phase nearby-retry-ui \
    org.opendrop.app.test/org.opendrop.app.GuestRuntimeInstrumentation | tr -d '\r')"; then
    printf '%s\n' "$result"
    echo 'Hosted nearby retry instrumentation did not complete' >&2
    return 1
  fi
  printf '%s\n' "$result"
  require_nearby_retry_receipt "$result" || { echo 'Missing or invalid no-socket Activity receipt' >&2; return 1; }
}
run_storage_phase downloads-provider
stop_fixture_process
run_storage_phase downloads-restart
run_storage_phase received-files-provider
stop_fixture_process
run_storage_phase received-files-restart
run_storage_phase private-inbox-move
nearby_status=0
if stop_fixture_process; then
  run_nearby_retry_ui || nearby_status=$?
else
  echo 'Refused nearby retry phase: previous target process not confirmed stopped' >&2
  nearby_status=1
fi
# Preserve any phase failure, but attempt each exact uninstall and final
# presence check even if the nearby test threw, crashed or timed out.
cleanup_status=0
"${device[@]}" uninstall "$pkg.test" || cleanup_status=1
"${device[@]}" uninstall "$pkg" || cleanup_status=1
after="$(packages)" || cleanup_status=1
if grep -Fxq "package:$pkg" <<< "$after" || grep -Fxq "package:$pkg.test" <<< "$after"; then
  cleanup_status=1
fi
if [[ "$cleanup_status" != 0 ]]; then
  echo 'Exact hosted APK cleanup not verified' >&2
fi
[[ "$nearby_status" == 0 && "$cleanup_status" == 0 ]] || exit 1
printf 'Normal APK %s: verified install, scoped storage, and inert Search again UI on a fresh API 35 x86-64 emulator; both packages removed. No peer transfer.\n' "$local_hash"
