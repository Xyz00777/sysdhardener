#!/usr/bin/env bash
# scripts/run-with-rustup-1.87.sh
#
# Prepend the installed rustup 1.87 toolchain to PATH and exec the command.
set -euo pipefail
toolchain_bin="${RUSTUP_TOOLCHAIN_BIN:-$HOME/.rustup/toolchains/1.87.0-x86_64-unknown-linux-gnu/bin}"
[[ -x $toolchain_bin/cargo ]] || { printf 'rustup 1.87 toolchain not found: %s\n' "$toolchain_bin" >&2; exit 1; }
export PATH="$toolchain_bin:$PATH"
exec "$@"
