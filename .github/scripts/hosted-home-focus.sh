#!/usr/bin/env bash
# API 35 hosted-only focus witness. No ADB command or input is issued here.
canonical_home_component() {
  local value="$1" package class
  local component_re='^([A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+)/(\.?[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*)$'
  [[ "$value" =~ $component_re ]] || return 1
  package="${BASH_REMATCH[1]}"
  class="${BASH_REMATCH[3]}"
  [[ "$class" == .* || "$class" == *.* ]] || return 1
  [[ "$class" != .* ]] || class="$package$class"
  printf '%s/%s\n' "$package" "$class"
}

home_focus_category() {
  local snapshot="$1" expected="$2" line window app
  local -a windows=() apps=()
  local window_re='^Window\{[[:xdigit:]]+[[:blank:]]+u0[[:blank:]]+([^[:blank:]\}]+)\}$'
  local app_re='^ActivityRecord\{[[:xdigit:]]+[[:blank:]]+u0[[:blank:]]+([^[:blank:]\}]+)[[:blank:]]+t[[:digit:]]+\}$'
  while IFS= read -r line; do
    if [[ "$line" =~ ^[[:blank:]]*mCurrentFocus=(.*)$ ]]; then
      windows+=("${BASH_REMATCH[1]}")
    elif [[ "$line" =~ ^[[:blank:]]*mFocusedApp=(.*)$ ]]; then
      apps+=("${BASH_REMATCH[1]}")
    fi
  done <<< "$snapshot"
  # No default-to-current display or substring match: ambiguous or null
  # focus is not evidence that the resolved HOME owns input focus.
  if [[ "${#windows[@]}" == 0 || "${#apps[@]}" == 0 ]]; then
    echo missing-focus-record; return
  fi
  if [[ "${#windows[@]}" != 1 || "${#apps[@]}" != 1 ]]; then
    echo ambiguous-focus-record; return
  fi
  if [[ "${windows[0]}" == null || "${apps[0]}" == null ]]; then
    echo null-focus; return
  fi
  [[ "${windows[0]}" =~ $window_re ]] || { echo unrecognized-window; return; }
  window="$(canonical_home_component "${BASH_REMATCH[1]}")" || { echo unrecognized-window; return; }
  [[ "${apps[0]}" =~ $app_re ]] || { echo unrecognized-app; return; }
  app="$(canonical_home_component "${BASH_REMATCH[1]}")" || { echo unrecognized-app; return; }
  if [[ "$window" != "$expected" && "$app" != "$expected" ]]; then
    echo both-components-mismatch
  elif [[ "$window" != "$expected" ]]; then
    echo window-component-mismatch
  elif [[ "$app" != "$expected" ]]; then
    echo app-component-mismatch
  else
    echo matched
  fi
}

home_focus_matches() {
  [[ "$(home_focus_category "$1" "$2")" == matched ]]
}
