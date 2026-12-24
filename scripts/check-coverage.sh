#!/usr/bin/env bash
# scripts/check-coverage.sh
#
# Measure core coverage with cargo-llvm-cov and enforce a line-coverage gate.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"
command -v cargo-llvm-cov >/dev/null 2>&1 || { echo "FAIL: cargo-llvm-cov is required" >&2; exit 1; }
threshold="${COVERAGE_MIN_LINES:-85}"
cargo llvm-cov --package sysdhardener-core --all-features --summary-only \
  --fail-under-lines "$threshold"
