#!/usr/bin/env bash
# scripts/check-mutants.sh
#
# Run mutation testing on critical parser/evidence-gate modules.
# Optional arguments override the default file list.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"
command -v cargo-mutants >/dev/null 2>&1 || { echo "FAIL: cargo-mutants is required" >&2; exit 1; }
if [[ $# -gt 0 ]]; then
  files=("$@")
else
  files=(
    crates/sysdhardener-core/src/evidence_gate.rs
    crates/sysdhardener-core/src/fixture_parse.rs
  )
fi
args=(--package sysdhardener-core --all-features --timeout "${MUTANTS_TIMEOUT:-60}" --jobs "${MUTANTS_JOBS:-2}")
if [[ -n ${MUTANTS_FILTER:-} ]]; then
  args+=(--re "$MUTANTS_FILTER")
fi
for file in "${files[@]}"; do
  args+=(--file "$file")
done
cargo mutants "${args[@]}"
