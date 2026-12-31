#!/usr/bin/env bash
# Exercise the actual hosted APK verifier with an isolated fake adb executable.
# Never connect to an emulator or phone. Synthetic bytes are not real APKs.
set -euo pipefail
script="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/install-normal-on-emulator.sh"
parent="$(cd -- "${RUNNER_TEMP:-${TMPDIR:-/tmp}}" && pwd -P)"
base="$(mktemp -d -- "$parent/opendrop-apk-fake.XXXXXXXX")"
[[ -d "$base" && ! -L "$base" && "$(realpath "$base")" == "$parent"/opendrop-apk-fake.* ]]
cleanup() {
  [[ -d "$base" && ! -L "$base" && "$(realpath "$base")" == "$parent"/opendrop-apk-fake.* ]] &&
    rm -rf -- "$base"
}
trap cleanup EXIT
mkdir -- "$base/bin"
cat > "$base/bin/adb" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
normal=apps/android/build/outputs/apk/normal/debug/OpenDropAndroid-normal-debug.apk
instrument=apps/android/build/outputs/apk/androidTest/normal/debug/OpenDropAndroid-normal-debug-androidTest.apk
root="$OD_FAKE_ROOT"
mode="$OD_FAKE_MODE"
reads=0
[[ ! -f "$root/reads" ]] || read -r reads < "$root/reads"
if [[ "$*" == devices ]]; then
  printf 'List of devices attached\nemulator-5554\tdevice\n'
  if [[ "$mode" == changed-device && "$reads" -gt 0 ]]; then printf 'unexpected\tdevice\n'; fi
  exit 0
fi
[[ "${1:-}" == -s && "${2:-}" == emulator-5554 ]]
shift 2
case "$*" in
  'wait-for-device') exit 0 ;;
  'shell getprop ro.kernel.qemu') echo 1 ;;
  'shell getprop ro.build.version.sdk') echo 35 ;;
  'shell getprop ro.product.cpu.abi') echo x86_64 ;;
  'shell pm list packages org.opendrop.app')
    if [[ -f "$root/normal" ]]; then echo package:org.opendrop.app; fi
    if [[ -f "$root/instrument" ]]; then echo package:org.opendrop.app.test; fi
    ;;
  "install -R $normal") : > "$root/normal" ;;
  "install -R -t $instrument") : > "$root/instrument" ;;
  features) echo shell_v2 ;;
  'shell -n -T pm path org.opendrop.app')
    if [[ "$mode" == changed-path && "$reads" -gt 0 ]]; then
      echo 'package:/data/app/~~Other/org.opendrop.app-token/base.apk'
    else
      echo 'package:/data/app/~~Fixture/org.opendrop.app-token/base.apk'
    fi
    ;;
  'shell -n -T pm path org.opendrop.app.test') echo 'package:/data/app/~~Fixture/org.opendrop.app.test-token/base.apk' ;;
  "shell -n -T cat '/data/app/~~Fixture/org.opendrop.app-token/base.apk' || exit 1; exit 0")
    reads=$((reads + 1)); echo "$reads" > "$root/reads"
    if [[ "$reads" == 1 ]]; then
      case "$mode" in
        partial|second-failure|changed-device|changed-path) head -c 3 -- "$normal"; exit 255 ;;
        complete-prefix) cat -- "$normal"; exit 255 ;;
        wrong-prefix) printf 'wrong'; exit 255 ;;
        full-mismatch) printf 'XXXXXXXXX'; exit 255 ;;
        hash-mismatch) printf 'XXXXXXXXX'; exit 0 ;;
        excess) cat -- "$normal"; echo extra; exit 255 ;;
        stderr) head -c 3 -- "$normal"; echo 'denied' >&2; exit 255 ;;
        remote-failure) head -c 3 -- "$normal"; exit 1 ;;
        timeout) head -c 3 -- "$normal"; exit 124 ;;
        empty) exit 255 ;;
        verified) ;;
        *) exit 97 ;;
      esac
    elif [[ "$mode" == second-failure ]]; then
      head -c 3 -- "$normal"; exit 255
    fi
    cat -- "$normal"
    ;;
  "shell -n -T cat '/data/app/~~Fixture/org.opendrop.app.test-token/base.apk' || exit 1; exit 0") cat -- "$instrument" ;;
  'shell am force-stop org.opendrop.app') : ;;
  'shell ps -A -o NAME') echo NAME ;;
  'uninstall org.opendrop.app.test') rm -f -- "$root/instrument" ;;
  'uninstall org.opendrop.app') rm -f -- "$root/normal" ;;
  'shell am instrument -w -e phase '*)
    phase="$7"
    printf 'S1E_ANDROID_ART_PASS:%s\n' "$phase"
    [[ "$phase" != private-inbox-move ]] || echo S1E_ANDROID_PRIVATE_INBOX_MOVE:SUPPORTED
    ;;
  'shell am instrument -w -r -e phase '*)
    phase="$8"
    case "$phase" in
      nearby-retry-programmatic) receipt=S1E_ANDROID_NEARBY_RETRY_PROGRAMMATIC:PASS_NO_SOCKET ;;
      nearby-retry-ui) receipt=S1E_ANDROID_NEARBY_RETRY_UI:PASS_NO_SOCKET ;;
      *) exit 98 ;;
    esac
    printf 'INSTRUMENTATION_RESULT: stream=S1E_ANDROID_ART_PASS:%s\n%s\nINSTRUMENTATION_CODE: -1\n' "$phase" "$receipt"
    ;;
  *) printf 'Unexpected synthetic adb invocation: %q\n' "$*" >&2; exit 99 ;;
esac
FAKE
chmod +x -- "$base/bin/adb"
run_case() (
  local mode="$1" expected_reads="$2" expected_outcome="$3" verdict="$4"
  local work="$base/$mode" status=0
  mkdir -p -- "$work/apps/android/build/outputs/apk/normal/debug" "$work/apps/android/build/outputs/apk/androidTest/normal/debug"
  cd -- "$work"
  local normal=apps/android/build/outputs/apk/normal/debug/OpenDropAndroid-normal-debug.apk
  local instrument=apps/android/build/outputs/apk/androidTest/normal/debug/OpenDropAndroid-normal-debug-androidTest.apk
  printf '123456789' > "$normal"
  printf 'test-data' > "$instrument"
  export PATH="$base/bin:$PATH" OD_FAKE_ROOT="$work" OD_FAKE_MODE="$mode"
  [[ "$(command -v adb)" == "$base/bin/adb" ]]
  export GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted RUNNER_TEMP="$work"
  unset ADB_SERVER_SOCKET ANDROID_ADB_SERVER_ADDRESS ANDROID_ADB_SERVER_PORT ADB_SERVER_PORT
  export INSPECTED_APK_SHA256="$(sha256sum "$normal" | cut -d' ' -f1)"
  export INSPECTED_TEST_APK_SHA256="$(sha256sum "$instrument" | cut -d' ' -f1)"
  bash "$script" > "$work/log" 2>&1 || status=$?
  [[ "$(cat "$work/reads")" == "$expected_reads" ]] || { cat "$work/log"; return 1; }
  grep -Fq "$verdict" "$work/log" || { cat "$work/log"; return 1; }
  if [[ "$expected_outcome" == pass ]]; then
    [[ "$status" == 0 ]] && grep -Fxq S1E_ANDROID_HOSTED_APK_VERIFIED:normal "$work/log" &&
      grep -Fxq S1E_ANDROID_HOSTED_APK_VERIFIED:instrumentation "$work/log" &&
      grep -Fxq S1E_ANDROID_HOSTED_NEARBY_VERIFIED:nearby-retry-ui "$work/log" &&
      [[ ! -e "$work/normal" && ! -e "$work/instrument" ]] || { cat "$work/log"; return 1; }
  else
    [[ "$status" != 0 ]] && ! grep -Fxq S1E_ANDROID_HOSTED_APK_VERIFIED:normal "$work/log" || { cat "$work/log"; return 1; }
  fi
  printf 'Synthetic APK readback %s PASSED\n' "$mode"
)
run_case verified 1 pass S1E_ANDROID_HOSTED_APK_VERIFIED:normal
run_case partial 2 pass S1E_ANDROID_HOSTED_APK_READBACK_RETRY:normal:matching-prefix
run_case complete-prefix 2 pass S1E_ANDROID_HOSTED_APK_READBACK_RETRY:normal:matching-prefix
run_case wrong-prefix 1 fail S1E_ANDROID_HOSTED_APK_FAIL:normal:base-readback-command
run_case full-mismatch 1 fail S1E_ANDROID_HOSTED_APK_FAIL:normal:base-readback-command
run_case hash-mismatch 1 fail S1E_ANDROID_HOSTED_APK_FAIL:normal:base-readback-mismatch
run_case excess 1 fail S1E_ANDROID_HOSTED_APK_FAIL:normal:base-readback-command
run_case stderr 1 fail S1E_ANDROID_HOSTED_APK_FAIL:normal:base-readback-command
run_case remote-failure 1 fail S1E_ANDROID_HOSTED_APK_FAIL:normal:base-readback-command
run_case timeout 1 fail S1E_ANDROID_HOSTED_APK_FAIL:normal:base-readback-command
run_case empty 1 fail S1E_ANDROID_HOSTED_APK_FAIL:normal:base-readback-command
run_case second-failure 2 fail S1E_ANDROID_HOSTED_APK_FAIL:normal:base-readback-command
run_case changed-device 1 fail S1E_ANDROID_HOSTED_APK_FAIL:normal:base-readback-retry-identity
run_case changed-path 1 fail S1E_ANDROID_HOSTED_APK_FAIL:normal:base-readback-retry-identity
