#!/usr/bin/env bash
# Synthetic hosted-shell regression only: the fake adb cannot reach a device.
set -euo pipefail
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
source "$script_dir/hosted-home-focus.sh"
home='com.android.launcher3/.Launcher'
canonical='com.android.launcher3/com.android.launcher3.Launcher'
reject() {
  if "$@"; then echo 'Unexpected synthetic focus acceptance' >&2; return 1; fi
}
[[ "$(canonical_home_component "$home")" == "$canonical" ]]
[[ "$(canonical_home_component "$canonical")" == "$canonical" ]]
reject canonical_home_component 'com.android.launcher3/.Launcher;unexpected'
reject canonical_home_component 'android/com.android.internal.app.ResolverActivity'
settled=$' mCurrentFocus=Window{abcd u0 com.android.launcher3/com.android.launcher3.Launcher}\n mFocusedApp=ActivityRecord{ef01 u0 com.android.launcher3/.Launcher t7}'
home_focus_matches "$settled" "$canonical"
home_focus_matches "${settled//com.android.launcher3\/com.android.launcher3.Launcher/com.android.launcher3\/.Launcher}" "$canonical"
reject home_focus_matches $' mCurrentFocus=Window{abcd u0 org.opendrop.app/.ShareIngressActivity}\n mFocusedApp=ActivityRecord{ef01 u0 com.android.launcher3/.Launcher t7}' "$canonical"
reject home_focus_matches $' mCurrentFocus=Window{abcd u0 NotificationShade}\n mFocusedApp=ActivityRecord{ef01 u0 com.android.launcher3/.Launcher t7}' "$canonical"
reject home_focus_matches $' mCurrentFocus=null\n mFocusedApp=ActivityRecord{ef01 u0 com.android.launcher3/.Launcher t7}' "$canonical"
reject home_focus_matches "$settled"$'\n mCurrentFocus=null' "$canonical"
reject home_focus_matches "${settled//u0/u10}" "$canonical"
[[ "$(home_focus_category "$settled" "$canonical")" == matched ]]
[[ "$(home_focus_category '' "$canonical")" == missing-focus-record ]]
[[ "$(home_focus_category "$settled"$'\n mCurrentFocus=null' "$canonical")" == ambiguous-focus-record ]]
[[ "$(home_focus_category $' mCurrentFocus=null\n mFocusedApp=ActivityRecord{ef01 u0 com.android.launcher3/.Launcher t7}' "$canonical")" == null-focus ]]
[[ "$(home_focus_category "${settled//u0/u10}" "$canonical")" == unrecognized-window ]]
[[ "$(home_focus_category $' mCurrentFocus=Window{abcd u0 org.opendrop.app/.ShareIngressActivity}\n mFocusedApp=ActivityRecord{ef01 u0 com.android.launcher3/.Launcher t7}' "$canonical")" == window-component-mismatch ]]
echo 'Synthetic HOME component/focus predicates PASS (settled, short/full, stale, overlay, null, ambiguous, wrong user, invalid resolution).'

parent="$(cd -- "${RUNNER_TEMP:-${TMPDIR:-/tmp}}" && pwd -P)"
base="$(mktemp -d -- "$parent/opendrop-focus-fake.XXXXXXXX")"
[[ -d "$base" && ! -L "$base" && "$(realpath "$base")" == "$parent"/opendrop-focus-fake.* ]]
cleanup() {
  [[ -d "$base" && ! -L "$base" && "$(realpath "$base")" == "$parent"/opendrop-focus-fake.* ]] &&
    rm -rf -- "$base"
}
trap cleanup EXIT
mkdir -- "$base/bin" "$base/work"
cat > "$base/bin/adb" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
root="$OD_FAKE_ROOT"
normal=apps/android/build/outputs/apk/normal/debug/OpenDropAndroid-normal-debug.apk
instrument=apps/android/build/outputs/apk/androidTest/normal/debug/OpenDropAndroid-normal-debug-androidTest.apk
if [[ "$*" == devices ]]; then
  printf 'List of devices attached\nemulator-5554\tdevice\n'; exit 0
fi
[[ "${1:-}" == -s && "${2:-}" == emulator-5554 ]]; shift 2
case "$*" in
  'shell getprop ro.kernel.qemu') echo 1 ;;
  'shell getprop ro.build.version.sdk') echo 35 ;;
  'shell getprop ro.product.cpu.abi') echo x86_64 ;;
  'shell pm list packages org.opendrop.app')
    if [[ -f "$root/normal" ]]; then echo package:org.opendrop.app; fi
    if [[ -f "$root/instrument" ]]; then echo package:org.opendrop.app.test; fi ;;
  "install -R $normal") : > "$root/normal" ;;
  "install -R -t $instrument") : > "$root/instrument" ;;
  features) echo shell_v2 ;;
  'shell -n -T pm path org.opendrop.app') echo 'package:/data/app/~~Fixture/org.opendrop.app-token/base.apk' ;;
  'shell -n -T pm path org.opendrop.app.test') echo 'package:/data/app/~~Fixture/org.opendrop.app.test-token/base.apk' ;;
  "shell -n -T cat '/data/app/~~Fixture/org.opendrop.app-token/base.apk'") cat -- "$normal" ;;
  "shell -n -T cat '/data/app/~~Fixture/org.opendrop.app.test-token/base.apk'") cat -- "$instrument" ;;
  'shell am force-stop org.opendrop.app') : ;;
  'shell ps -A -o NAME') echo NAME ;;
  'shell cmd package resolve-activity --components --user 0 -a android.intent.action.MAIN -c android.intent.category.HOME')
    echo com.android.launcher3/.Launcher ;;
  'shell pm list packages -s --user 0 com.android.launcher3') echo package:com.android.launcher3 ;;
  'shell am start -W --user 0 -a android.intent.action.MAIN -c android.intent.category.HOME -n com.android.launcher3/com.android.launcher3.Launcher')
    [[ ! -e "$root/home-started" ]]
    : > "$root/home-started"
    echo 'Status: ok' ;;
  'shell dumpsys window displays')
    [[ -e "$root/home-started" ]]
    reads=0
    [[ ! -f "$root/focus-reads" ]] || read -r reads < "$root/focus-reads"
    reads=$((reads+1)); echo "$reads" > "$root/focus-reads"
    # Model a slow already-started launcher (>10 seconds across successful,
    # individually bounded queries), then an interrupted settled streak.
    if ((reads <= 5)); then sleep 2.1; fi
    case "$reads" in
      1|5|7) echo ' mCurrentFocus=Window{abcd u0 org.opendrop.app/.ShareIngressActivity}' ;;
      2) echo ' mCurrentFocus=null' ;;
      3) printf '%s\n' ' mCurrentFocus=null' ' mCurrentFocus=Window{abcd u0 com.android.launcher3/.Launcher}' ;;
      4) echo ' mCurrentFocus=Window{abcd u10 com.android.launcher3/.Launcher}' ;;
      *) echo ' mCurrentFocus=Window{abcd u0 com.android.launcher3/com.android.launcher3.Launcher}' ;;
    esac
    echo ' mFocusedApp=ActivityRecord{ef01 u0 com.android.launcher3/.Launcher t7}' ;;
  'uninstall org.opendrop.app.test') rm -f -- "$root/instrument" ;;
  'uninstall org.opendrop.app') rm -f -- "$root/normal" ;;
  'shell am instrument -w -e phase '*)
    phase="$7"
    printf 'S1E_ANDROID_ART_PASS:%s\n' "$phase"
    [[ "$phase" != private-inbox-move ]] || echo S1E_ANDROID_PRIVATE_INBOX_MOVE:SUPPORTED ;;
  'shell am instrument -w -r -e phase '*)
    phase="$8"
    printf '%s\n' "$phase" >> "$root/nearby-order"
    case "$phase" in
      nearby-retry-ui)
        # Model stale/unsettled initial focus, not a real Android repro.
        # The original host launches programmatic first with no HOME witness.
        if [[ ! -f "$root/home-started" || ! -f "$root/focus-reads" ]] ||
           [[ "$(cat "$root/focus-reads")" -lt 9 ]] ||
           grep -Fxq nearby-retry-programmatic "$root/nearby-order"; then
          printf 'INSTRUMENTATION_RESULT: stream=S1E_ANDROID_ART_FAIL:nearby-retry-ui:AssertionError:stage=nearby-retry-no-socket:nearby-ui:foreground-focus\nINSTRUMENTATION_CODE: 0\n'
          exit 0
        fi
        receipt=S1E_ANDROID_NEARBY_RETRY_UI:PASS_NO_SOCKET ;;
      nearby-retry-programmatic) receipt=S1E_ANDROID_NEARBY_RETRY_PROGRAMMATIC:PASS_NO_SOCKET ;;
      *) exit 98 ;;
    esac
    printf 'INSTRUMENTATION_RESULT: stream=S1E_ANDROID_ART_PASS:%s\n%s\nINSTRUMENTATION_CODE: -1\n' "$phase" "$receipt" ;;
  *) printf 'Unexpected synthetic adb invocation: %q\n' "$*" >&2; exit 99 ;;
esac
FAKE
chmod +x -- "$base/bin/adb"
cd -- "$base/work"
mkdir -p apps/android/build/outputs/apk/normal/debug apps/android/build/outputs/apk/androidTest/normal/debug
normal=apps/android/build/outputs/apk/normal/debug/OpenDropAndroid-normal-debug.apk
instrument=apps/android/build/outputs/apk/androidTest/normal/debug/OpenDropAndroid-normal-debug-androidTest.apk
printf '123456789' > "$normal"
printf 'test-data' > "$instrument"
export PATH="$base/bin:$PATH" OD_FAKE_ROOT="$base/work"
[[ "$(command -v adb)" == "$base/bin/adb" ]]
export GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted RUNNER_TEMP="$base/work"
unset ADB_SERVER_SOCKET ANDROID_ADB_SERVER_ADDRESS ANDROID_ADB_SERVER_PORT ADB_SERVER_PORT
export INSPECTED_APK_SHA256="$(sha256sum "$normal" | cut -d' ' -f1)"
export INSPECTED_TEST_APK_SHA256="$(sha256sum "$instrument" | cut -d' ' -f1)"
# Host fixture resolves its helper from its own script path, not fake app cwd.
if ! bash "$script_dir/install-normal-on-emulator.sh" > "$base/work/log" 2>&1; then
  cat "$base/work/log"; exit 1
fi
grep -Fxq S1E_ANDROID_HOSTED_NEARBY_HOME_READY "$base/work/log"
grep -Fxq S1E_ANDROID_HOSTED_NEARBY_VERIFIED:nearby-retry-ui "$base/work/log"
grep -Fxq S1E_ANDROID_HOSTED_NEARBY_VERIFIED:nearby-retry-programmatic "$base/work/log"
[[ "$(cat "$base/work/nearby-order")" == $'nearby-retry-ui\nnearby-retry-programmatic' ]]
[[ "$(cat "$base/work/focus-reads")" -ge 9 ]]
[[ ! -e "$base/work/normal" && ! -e "$base/work/instrument" ]]
echo 'Synthetic actual hosted shell HOME handoff and focused-before-programmatic regression PASS.'
