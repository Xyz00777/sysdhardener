#!/usr/bin/env bash
# Bounded libFuzzer smoke for the fixture parser and ring-buffer decoder.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT/fuzz"
SECONDS_TO_RUN="${FUZZ_SECONDS:-30}"
FUZZ_TOOLCHAIN="${FUZZ_TOOLCHAIN:-nightly}"
if command -v rustup >/dev/null 2>&1; then
  NIGHTLY_BIN="$(dirname "$(rustup which --toolchain "${FUZZ_TOOLCHAIN}" cargo)")"
  export PATH="${NIGHTLY_BIN}:${PATH}"
fi

command -v cargo-fuzz >/dev/null 2>&1 || {
  echo "FAIL: cargo-fuzz is not installed" >&2
  echo "  install with: cargo install cargo-fuzz --locked" >&2
  exit 1
}

targets=(fixture_parser wire_decoder baseline_json policy_compare report_render)
for target in "${targets[@]}"; do
  echo "==> ${target} (${SECONDS_TO_RUN}s)"
  cargo fuzz run "${target}" -- -max_total_time="${SECONDS_TO_RUN}" -rss_limit_mb=2048
done

echo "OK fuzz smoke: bounded parser, decoder, policy, baseline, and report runs completed without crash"
