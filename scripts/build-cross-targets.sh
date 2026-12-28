#!/usr/bin/env bash
# scripts/build-cross-targets.sh
#
# Cross-build the musl and aarch64 release executables with zigbuild.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"
command -v cargo-zigbuild >/dev/null 2>&1 || { echo "FAIL: cargo-zigbuild is required" >&2; exit 1; }
command -v zig >/dev/null 2>&1 || { echo "FAIL: zig is required" >&2; exit 1; }
cargo zigbuild --locked --release --target x86_64-unknown-linux-musl \
  --features bpf-observe -p sysdhardener-cli --bin sysdhardener
cargo zigbuild --locked --release --target aarch64-unknown-linux-gnu.2.35 \
  --features bpf-observe -p sysdhardener-cli --bin sysdhardener
