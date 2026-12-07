#!/bin/bash
set -euo pipefail

export LC_ALL=C
umask 077

fail() {
  printf 'BuildRelay: %s\n' "$2" >&2
  exit "$1"
}

run_file=${BUILDRELAY_COLLECT_RUN_FILE:-}
report_config=${BUILDRELAY_COLLECT_REPORT_CONFIG:-}
version=${BUILDRELAY_COLLECT_VERSION:-}
expected_digest=${BUILDRELAY_COLLECT_SHA256:-}
base_url=${BUILDRELAY_COLLECT_MIRROR:-https://github.com/unitkeeper/buildrelay-distribution/releases/download}
prepared_binary=${BUILDRELAY_COLLECT_PREPARED_BINARY:-}
diagnostics=${BUILDRELAY_COLLECT_DIAGNOSTICS:-false}
advisory_timeout=${BUILDRELAY_COLLECT_ADVISORY_TIMEOUT:-}
runner_temp=${RUNNER_TEMP:-}
workflow_output=${GITHUB_OUTPUT:-}

number='(0|[1-9][0-9]*)'
prerelease_id="($number|[0-9]*[A-Za-z-][A-Za-z0-9-]*)"
build_id='[A-Za-z0-9-]+'
semver="^v$number\.$number\.$number(-$prerelease_id(\.$prerelease_id)*)?(\+$build_id(\.$build_id)*)?$"
if [[ ${#version} -gt 128 || ! $version =~ $semver ]]; then
  fail 2 'An exact collector version tag is required.'
fi
if [[ ! $expected_digest =~ ^[a-f0-9]{64}$ ]]; then
  fail 2 'A lowercase SHA-256 pin is required.'
fi
mirror_url='^https://([A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?|\[[A-Fa-f0-9:]+\])(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$'
if [[ ${#base_url} -gt 2048 || ! $base_url =~ $mirror_url ]]; then
  fail 2 'The collector mirror must be an HTTPS base URL.'
fi
if [[ -z $run_file || $run_file =~ [[:cntrl:]] || ! -f $run_file || -L $run_file ]]; then
  fail 2 'A regular collector run file is required.'
fi
if [[ -n $report_config ]] && [[ $report_config =~ [[:cntrl:]] || ! -f $report_config || -L $report_config ]]; then
  fail 2 'A regular runner report configuration file is required.'
fi
if [[ $diagnostics != false && $diagnostics != true ]]; then
  fail 2 'Collector diagnostics must be true or false.'
fi
if [[ $(uname -s) != Darwin || $(uname -m) != arm64 ]]; then
  fail 3 'Collection requires Apple silicon macOS.'
fi
if [[ $runner_temp != /* || $runner_temp =~ [[:cntrl:]] || ! -d $runner_temp ||
      -z $workflow_output || ! -f $workflow_output || -L $workflow_output ]]; then
  fail 4 'The GitHub Actions runner directories are unavailable.'
fi

if ! workdir=$(mktemp -d "$runner_temp/buildrelay.XXXXXXXX"); then
  fail 4 'Could not create a collector directory.'
fi
collector=$workdir/buildrelay-darwin-arm64
bundle=$workdir/evidence
keep_results=false
cleanup() {
  if [[ $keep_results == true ]]; then
    rm -f -- "$collector"
  else
    rm -rf -- "$workdir"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

max_bytes=$((32 * 1024 * 1024))
timed() {
  local stage=$1
  shift
  if [[ $diagnostics == true ]]; then
    local TIMEFORMAT="BUILDRELAY_WRAPPER $stage %3R"
    time "$@"
  else
    "$@"
  fi
}

copy_prepared_binary() {
  local temp_root parent resolved
  if [[ $prepared_binary != /* || $prepared_binary =~ [[:cntrl:]] ||
        ! -f $prepared_binary || -L $prepared_binary ]]; then
    return 1
  fi
  temp_root=$(cd -P -- "$runner_temp" 2>/dev/null && pwd -P) || return 1
  parent=$(cd -P -- "${prepared_binary%/*}" 2>/dev/null && pwd -P) || return 1
  if [[ $parent/ != "$temp_root/"* ]]; then
    return 1
  fi
  resolved=$parent/${prepared_binary##*/}
  # Verify and execute our private copy. The prepared file stays with its caller.
  head -c "$((max_bytes + 1))" 2>/dev/null < "$resolved" > "$collector"
}

download_collector() {
  local url=${base_url%/}/$version/buildrelay-darwin-arm64
  # The byte cap also protects older curl versions on responses of unknown size.
  curl --disable --fail --silent --location --globoff \
    --proto '=https' --proto-redir '=https' --disallow-username-in-url \
    --max-redirs 4 --connect-timeout 10 --max-time 60 --max-filesize "$max_bytes" \
    --url "$url" 2>/dev/null | head -c "$((max_bytes + 1))" > "$collector"
}

checksum_collector() {
  shasum -a 256 < "$collector" 2>/dev/null
}

if [[ -n $prepared_binary ]]; then
  if ! timed copy copy_prepared_binary; then
    fail 4 'Could not copy a prepared collector from runner temp.'
  fi
elif ! timed download download_collector; then
  fail 4 'Could not download the collector.'
fi
bytes=$(wc -c < "$collector")
if ((bytes < 1 || bytes > max_bytes)); then
  fail 4 'The collector has an invalid size.'
fi
if ! checksum=$(timed sha256 checksum_collector); then
  fail 4 'Could not verify the collector checksum.'
fi
if [[ ${checksum%% *} != "$expected_digest" ]]; then
  fail 4 'The collector checksum did not match.'
fi
if ! chmod 700 "$collector"; then
  fail 4 'Could not prepare the verified collector for execution.'
fi

arguments=(collect --run "$run_file" --out "$bundle")
if [[ -n $report_config ]]; then
  arguments+=(--runner-report-config "$report_config")
fi
if [[ -n $advisory_timeout ]]; then
  arguments+=(--advisory-build-log-timeout "$advisory_timeout")
fi
run_collector() {
  if [[ $diagnostics == true ]]; then
    "$collector" "${arguments[@]}" --timings-json >/dev/null
  else
    "$collector" "${arguments[@]}" >/dev/null 2>&1
  fi
}

if timed collect run_collector; then
  manifest=$bundle/manifest.json
  events=$bundle/events.jsonl
  if [[ ! -d $bundle || -L $bundle || ! -s $manifest || ! -f $manifest || -L $manifest ||
        ! -f $events || -L $events ]]; then
    fail 4 'The collector did not write a complete evidence bundle.'
  fi
  paths=("manifest-path=$manifest" "events-path=$events")
  if [[ -n $report_config ]]; then
    runner_report=$bundle/runner-report.json
    if [[ ! -s $runner_report || ! -f $runner_report || -L $runner_report ]]; then
      fail 4 'The collector did not write a redacted runner report.'
    fi
    paths+=("runner-report-path=$runner_report")
  fi
  if ! printf '%s\n' "${paths[@]}" >> "$workflow_output"; then
    fail 4 'Could not publish local evidence paths.'
  fi
  keep_results=true
else
  fail "$?" 'The collector did not complete.'
fi
