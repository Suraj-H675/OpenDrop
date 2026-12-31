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
device=(adb -s emulator-5554)
verify_fixture_device() {
  local inventory qemu api abi
  inventory="$(timeout --kill-after=2s 10s adb devices | sed '1d; /^$/d')" || return 1
  [[ "$inventory" == $'emulator-5554\tdevice' ]] || return 1
  qemu="$(timeout --kill-after=2s 10s "${device[@]}" shell getprop ro.kernel.qemu | tr -d '\r')" || return 1
  api="$(timeout --kill-after=2s 10s "${device[@]}" shell getprop ro.build.version.sdk | tr -d '\r')" || return 1
  abi="$(timeout --kill-after=2s 10s "${device[@]}" shell getprop ro.product.cpu.abi | tr -d '\r')" || return 1
  [[ "$qemu" == 1 && "$api" == 35 && "$abi" == x86_64 ]]
}
verify_fixture_device
packages() { "${device[@]}" shell pm list packages "$pkg" | tr -d '\r'; }
before="$(packages)"
! grep -Fxq "package:$pkg" <<< "$before" || { echo 'Package already installed' >&2; exit 1; }
! grep -Fxq "package:$pkg.test" <<< "$before" || { echo 'Test app already installed' >&2; exit 1; }
"${device[@]}" install -R "$apk"
report_apk_verification_failure() {
  # Report which guard failed, not the device's path, inventory or digest.
  printf 'S1E_ANDROID_HOSTED_APK_FAIL:%s:%s\n' "$1" "$2" >&2
}
report_apk_readback_status() {
  local kind="$1" status="$2" expected_path="$3" stderr_file="$4" stdout_file="$5"
  local reason=stderr-empty stream=stdout-empty
  [[ ! -s "$stdout_file" ]] || stream=stdout-present
  if [[ -s "$stderr_file" ]]; then
    reason=stderr-unclassified
    # Single complete literal diagnostic for this validated path only. Never
    # print the path, stderr text or any bytes read from the package.
    if printf 'cat: %s: Permission denied\n' "$expected_path" | cmp -s - "$stderr_file"; then
      reason=cat-reported-permission-denied
    elif printf 'cat: %s: No such file or directory\n' "$expected_path" | cmp -s - "$stderr_file"; then
      reason=cat-reported-missing
    fi
  fi
  printf 'S1E_ANDROID_HOSTED_APK_READBACK_STATUS:%s:exit-%u:%s:%s\n' \
    "$kind" "$status" "$reason" "$stream" >&2
}
if ! installed="$(packages 2>/dev/null)"; then
  report_apk_verification_failure normal package-list-command
  exit 1
fi
if ! grep -Fxq "package:$pkg" <<< "$installed"; then
  report_apk_verification_failure normal package-not-listed
  exit 1
fi
verify_installed_apk() (
  local kind="$1" package="$2" expected="$3" input="$4"
  local scratch features path initial_path digest expected_size actual_size readback_status partial_size
  local -a paths=()
  # API 35 AOSP uses /data/app/~~<token>/<package>-<token>/base.apk.
  # Only URL-safe path characters and the exactly expected package can reach cat.
  local path_pattern='^package:/data/app/~~[A-Za-z0-9_-]+={0,2}/([A-Za-z0-9_.]+)-[A-Za-z0-9_-]+={0,2}/base\.apk$'
  if ! scratch="$(mktemp -d -- "${RUNNER_TEMP:?Missing runner temp}/opendrop-apk.XXXXXXXX" 2>/dev/null)"; then
    report_apk_verification_failure "$kind" base-verifier-scratch
    return 1
  fi
  cleanup_readback() {
    rm -f -- "$scratch/metadata" "$scratch/stderr" "$scratch/bytes" &&
      rmdir -- "$scratch"
  }
  trap 'cleanup_readback >/dev/null 2>&1' EXIT

  verify_base_path() {
    # exec-out can return a stream without a remote exit code. Require the
    # negotiated shell_v2 feature and do not allow the legacy raw fallback.
    if ! features="$(timeout --kill-after=2s 10s "${device[@]}" features 2>"$scratch/stderr")" ||
       [[ -s "$scratch/stderr" ]] || ! grep -Fxq shell_v2 <<< "$features"; then
      report_apk_verification_failure "$kind" base-shell-v2-unavailable
      return 1
    fi
    if ! timeout --kill-after=2s 10s "${device[@]}" shell -n -T pm path "$package" >"$scratch/metadata" 2>"$scratch/stderr" ||
       [[ -s "$scratch/stderr" ]]; then
      report_apk_verification_failure "$kind" base-path-command
      return 1
    fi
    mapfile -t paths < "$scratch/metadata"
    if [[ ${#paths[@]} == 0 ]]; then
      report_apk_verification_failure "$kind" base-path-empty
      return 1
    fi
    path="${paths[0]}"
    if [[ ${#paths[@]} != 1 || ! "$path" =~ $path_pattern || "${BASH_REMATCH[1]}" != "$package" ]] ||
       ! printf '%s\n' "$path" | cmp -s - "$scratch/metadata"; then
      report_apk_verification_failure "$kind" base-path-shape
      return 1
    fi
  }
  verify_base_path || return 1
  initial_path="$path"
  if ! expected_size="$(stat -c %s -- "$input" 2>/dev/null)" || [[ ! "$expected_size" =~ ^[1-9][0-9]*$ ]]; then
    report_apk_verification_failure "$kind" base-input-size
    return 1
  fi
  readback() {
    # The validated path excludes shell metacharacters. Map every remote cat
    # failure to 1; shell_v2 default 255 then indicates a missing exit packet.
    timeout --kill-after=5s 90s "${device[@]}" shell -n -T "cat '${path#package:}' || exit 1; exit 0" \
      >"$scratch/bytes" 2>"$scratch/stderr"
  }
  if readback; then
    :
  else
    readback_status=$?
    report_apk_readback_status "$kind" "$readback_status" "${path#package:}" "$scratch/stderr" "$scratch/bytes"
    # One bounded repeat of this read-only command is permitted for a
    # suspected transport interruption, never after mismatched bytes or a
    # reported command failure. Recheck exact device, feature and package path.
    if [[ "$readback_status" == 255 && ! -s "$scratch/stderr" && -s "$scratch/bytes" ]] &&
       partial_size="$(stat -c %s -- "$scratch/bytes" 2>/dev/null)" &&
       [[ "$partial_size" =~ ^[1-9][0-9]*$ && "$partial_size" -le "$expected_size" ]] &&
       cmp -s -n "$partial_size" -- "$input" "$scratch/bytes"; then
      printf 'S1E_ANDROID_HOSTED_APK_READBACK_RETRY:%s:matching-prefix\n' "$kind"
      if ! timeout --kill-after=2s 10s "${device[@]}" wait-for-device ||
         ! verify_fixture_device || ! verify_base_path || [[ "$path" != "$initial_path" ]]; then
        report_apk_verification_failure "$kind" base-readback-retry-identity
        return 1
      fi
      # Shell redirections truncate the failed attempt; no partial-byte reuse.
      if readback; then
        :
      else
        readback_status=$?
        report_apk_verification_failure "$kind" base-readback-command
        report_apk_readback_status "$kind" "$readback_status" "${path#package:}" "$scratch/stderr" "$scratch/bytes"
        return 1
      fi
    else
      report_apk_verification_failure "$kind" base-readback-command
      return 1
    fi
  fi
  if [[ -s "$scratch/stderr" ]]; then
    report_apk_verification_failure "$kind" base-readback-stderr
    return 1
  fi
  if ! actual_size="$(stat -c %s -- "$scratch/bytes" 2>/dev/null)" || [[ "$actual_size" != "$expected_size" ]]; then
    report_apk_verification_failure "$kind" base-readback-size
    return 1
  fi
  if ! digest="$(sha256sum < "$scratch/bytes" | cut -d' ' -f1)" || [[ "$digest" != "$expected" ]]; then
    report_apk_verification_failure "$kind" base-readback-mismatch
    return 1
  fi
  if ! cleanup_readback >/dev/null 2>&1; then
    report_apk_verification_failure "$kind" base-verifier-cleanup
    return 1
  fi
  trap - EXIT
  printf 'S1E_ANDROID_HOSTED_APK_VERIFIED:%s\n' "$kind"
)
verify_installed_apk normal "$pkg" "$local_hash" "$apk"
"${device[@]}" install -R -t "$testapk"
verify_installed_apk instrumentation "$pkg.test" "$INSPECTED_TEST_APK_SHA256" "$testapk"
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
expected_nearby_retry_receipt() {
  # Match one complete raw stream and exactly one success code for the
  # requested phase. Programmatic evidence never satisfies the focus gate.
  case "$1" in
    nearby-retry-programmatic)
      printf '%s\n' $'INSTRUMENTATION_RESULT: stream=S1E_ANDROID_ART_PASS:nearby-retry-programmatic\nS1E_ANDROID_NEARBY_RETRY_PROGRAMMATIC:PASS_NO_SOCKET\nINSTRUMENTATION_CODE: -1'
      ;;
    nearby-retry-ui)
      printf '%s\n' $'INSTRUMENTATION_RESULT: stream=S1E_ANDROID_ART_PASS:nearby-retry-ui\nS1E_ANDROID_NEARBY_RETRY_UI:PASS_NO_SOCKET\nINSTRUMENTATION_CODE: -1'
      ;;
    *) return 1 ;;
  esac
}
report_nearby_retry_failure() {
  local phase="$1" result="$2" line
  # A failing instrument can print any text. Preserve useful diagnostics
  # without allowing any line or control byte to masquerade as a host receipt.
  while IFS= read -r line; do
    printf 'Hosted nearby diagnostic (%s): %q\n' "$phase" "$line"
  done <<< "$result"
}
run_nearby_retry_phase() {
  local phase="$1" expected result
  expected="$(expected_nearby_retry_receipt "$phase")" || return 1
  if ! result="$(timeout --kill-after=5s 120s "${device[@]}" shell am instrument -w -r -e phase "$phase" \
    org.opendrop.app.test/org.opendrop.app.GuestRuntimeInstrumentation 2>&1 | tr -d '\r')"; then
    report_nearby_retry_failure "$phase" "$result"
    printf 'Hosted nearby retry phase did not complete: %s\n' "$phase" >&2
    return 1
  fi
  if [[ "$result" != "$expected" ]]; then
    report_nearby_retry_failure "$phase" "$result"
    printf 'Missing or invalid no-socket Activity receipt: %s\n' "$phase" >&2
    return 1
  fi
  printf '%s\n' "$expected"
  printf 'S1E_ANDROID_HOSTED_NEARBY_VERIFIED:%s\n' "$phase"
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
  run_nearby_retry_phase nearby-retry-programmatic || nearby_status=1
  # These are disjoint assertions, not retries. Require a new witnessed stop
  # before starting the original, still-required window-focused phase.
  if stop_fixture_process; then
    run_nearby_retry_phase nearby-retry-ui || nearby_status=1
  else
    echo 'Refused nearby-retry-ui: previous target process not confirmed stopped' >&2
    nearby_status=1
  fi
else
  echo 'Refused both nearby phases: previous target process not confirmed stopped' >&2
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
printf 'Normal APK %s: verified install, scoped storage, programmatic and window-focused Search again assertions on a fresh API 35 x86-64 emulator; both packages removed. No physical input or peer transfer.\n' "$local_hash"
