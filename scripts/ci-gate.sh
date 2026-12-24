#!/usr/bin/env bash
# scripts/ci-gate.sh
#
# Read-only CI wrapper for sysdhardener. It writes reports/SARIF/drift output
# into a private output directory, never applies hardening, and never reloads
# systemd. Exit codes are preserved after all diagnostics are written.
#
# Usage:
#   scripts/ci-gate.sh --binary PATH --fixture FILE --output-dir DIR \
#     [--unit-file FILE --baseline FILE [--exceptions FILE] [--now-unix-ms MS]] \
#     [--target-systemd-version MAJOR] [--emit-config] [--require-actionable] \
#     [--service NAME]
set -euo pipefail

usage() {
  printf '%s\n' "Usage: $0 --binary PATH --fixture FILE --output-dir DIR [--unit-file FILE --baseline FILE [--exceptions FILE] [--now-unix-ms MS]] [--target-systemd-version MAJOR] [--emit-config] [--require-actionable] [--service NAME]" >&2
}

binary=""
fixture=""
output_dir=""
unit_file=""
baseline=""
exceptions=""
now_unix_ms=""
target_version=""
emit_config=0
require_actionable=0
service="service"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary) [[ $# -ge 2 ]] || { usage; exit 2; }; binary=$2; shift 2 ;;
    --fixture) [[ $# -ge 2 ]] || { usage; exit 2; }; fixture=$2; shift 2 ;;
    --output-dir) [[ $# -ge 2 ]] || { usage; exit 2; }; output_dir=$2; shift 2 ;;
    --unit-file) [[ $# -ge 2 ]] || { usage; exit 2; }; unit_file=$2; shift 2 ;;
    --baseline) [[ $# -ge 2 ]] || { usage; exit 2; }; baseline=$2; shift 2 ;;
    --exceptions) [[ $# -ge 2 ]] || { usage; exit 2; }; exceptions=$2; shift 2 ;;
    --now-unix-ms) [[ $# -ge 2 ]] || { usage; exit 2; }; now_unix_ms=$2; shift 2 ;;
    --target-systemd-version) [[ $# -ge 2 ]] || { usage; exit 2; }; target_version=$2; shift 2 ;;
    --service) [[ $# -ge 2 ]] || { usage; exit 2; }; service=$2; shift 2 ;;
    --emit-config) emit_config=1; shift ;;
    --require-actionable) require_actionable=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; usage; exit 2 ;;
  esac
done

[[ -n $binary && -n $fixture && -n $output_dir ]] || { usage; exit 2; }
[[ -x $binary ]] || { printf 'Binary is not executable: %s\n' "$binary" >&2; exit 2; }
[[ -r $fixture ]] || { printf 'Fixture is not readable: %s\n' "$fixture" >&2; exit 2; }
if [[ -n $baseline || -n $unit_file || -n $exceptions || -n $now_unix_ms ]]; then
  [[ -n $baseline && -n $unit_file ]] || {
    printf '%s\n' '--baseline and --unit-file must be supplied together' >&2
    exit 2
  }
fi
if [[ -n $unit_file && ! -r $unit_file ]]; then
  printf 'Unit file is not readable: %s\n' "$unit_file" >&2
  exit 2
fi
if [[ -n $baseline && ! -r $baseline ]]; then
  printf 'Baseline is not readable: %s\n' "$baseline" >&2
  exit 2
fi
if [[ -n $exceptions && ! -r $exceptions ]]; then
  printf 'Exceptions file is not readable: %s\n' "$exceptions" >&2
  exit 2
fi
if [[ -n $target_version && ! $target_version =~ ^[1-9][0-9]*$ ]]; then
  printf 'Invalid --target-systemd-version: %s\n' "$target_version" >&2
  exit 2
fi
if [[ -n $now_unix_ms && ! $now_unix_ms =~ ^-?[0-9]+$ ]]; then
  printf 'Invalid --now-unix-ms: %s\n' "$now_unix_ms" >&2
  exit 2
fi
if [[ $emit_config -eq 1 ]]; then
  require_actionable=1
fi

umask 077
install -d -m 0700 "$output_dir"
analyze_dir="$output_dir/analysis"
mkdir -p "$analyze_dir"
chmod 0700 "$analyze_dir"

analyze_args=(analyze-fixture --output-dir "$analyze_dir" --json "$output_dir/report.json")
if [[ -n $target_version ]]; then
  analyze_args+=(--target-systemd-version "$target_version")
fi
if [[ $emit_config -eq 1 ]]; then
  analyze_args+=(--emit-config)
fi
if [[ $require_actionable -eq 1 ]]; then
  analyze_args+=(--require-actionable)
fi
analyze_args+=(-- "$fixture")

set +e
"$binary" "${analyze_args[@]}" >"$output_dir/analyze.stdout" 2>"$output_dir/analyze.stderr"
analyze_rc=$?

report_args=(report --format sarif)
if [[ -n $target_version ]]; then
  report_args+=(--target-systemd-version "$target_version")
fi
report_args+=(-- "$fixture")
"$binary" "${report_args[@]}" >"$output_dir/report.sarif" 2>"$output_dir/sarif.stderr"
sarif_rc=$?

report_args=(report --format markdown --service "$service")
if [[ -n $target_version ]]; then
  report_args+=(--target-systemd-version "$target_version")
fi
report_args+=(-- "$fixture")
"$binary" "${report_args[@]}" >"$output_dir/report.md" 2>"$output_dir/markdown.stderr"
markdown_rc=$?

drift_rc=0
if [[ -n $baseline ]]; then
  drift_args=(policy drift --baseline "$baseline" --unit-file "$unit_file" --json)
  if [[ -n $exceptions ]]; then
    drift_args+=(--exceptions "$exceptions")
  fi
  if [[ -n $now_unix_ms ]]; then
    drift_args+=(--now-unix-ms "$now_unix_ms")
  fi
  "$binary" "${drift_args[@]}" >"$output_dir/drift.json" 2>"$output_dir/drift.stderr"
  drift_rc=$?
fi
set -e

{
  printf 'analyze_fixture=%s\n' "$analyze_rc"
  printf 'report_sarif=%s\n' "$sarif_rc"
  printf 'report_markdown=%s\n' "$markdown_rc"
  printf 'policy_drift=%s\n' "$drift_rc"
} >"$output_dir/exit_codes.txt"

exit_code=0
for code in "$analyze_rc" "$sarif_rc" "$markdown_rc" "$drift_rc"; do
  if [[ $code -ne 0 && $exit_code -eq 0 ]]; then
    exit_code=$code
  fi
done
printf 'Output directory: %s\n' "$output_dir"
printf 'Exit codes: analyze=%s sarif=%s markdown=%s drift=%s\n' \
  "$analyze_rc" "$sarif_rc" "$markdown_rc" "$drift_rc"
exit "$exit_code"
