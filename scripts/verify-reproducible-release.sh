#!/usr/bin/env bash
# Compare actual release assets to an independent build in clean target dirs.
# Run on the same host as the first build, outside Nix (GNU uses system glibc).
set -euo pipefail
[[ $# == 1 && -d $1 ]] || { echo "usage: $0 RELEASE_DIR" >&2; exit 2; }
first=$(realpath "$1")
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"
work="$(mktemp -d "${TMPDIR:-/tmp}/sysd-repro.XXXXXXXX")"
cleanup() {
  trap - EXIT
  rm -rf "$work"
}
trap cleanup EXIT

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-315532800}"
export CARGO_TARGET_DIR="$work/target"
export RUSTFLAGS="--remap-path-prefix=${repo_root}=/build/source --remap-path-prefix=${HOME}/.cargo=/build/cargo"
# Local NixOS rehearsal can use Zig's glibc baseline instead of the host's.
if [[ ${SYSDHARDENER_ZIG_GNU:-0} == 1 ]]; then
  cargo zigbuild --locked --release --target x86_64-unknown-linux-gnu.2.35 \
    --features bpf-observe -p sysdhardener-cli --bin sysdhardener
else
  cargo build --locked --release --target x86_64-unknown-linux-gnu \
    --features bpf-observe -p sysdhardener-cli --bin sysdhardener
fi
dev=(nix develop --command)
if [[ ${SYSDHARDENER_DEV_ENV:-} == flake ]]; then dev=(); fi
# RUSTFLAGS would override the BTF flags in the eBPF crate's Cargo config.
"${dev[@]}" env -u RUSTFLAGS CARGO_TARGET_DIR="$work/bpf" bash scripts/build-ebpf.sh
"${dev[@]}" env CARGO_TARGET_DIR="$CARGO_TARGET_DIR" RUSTFLAGS="$RUSTFLAGS" \
  bash scripts/run-with-rustup-1.87.sh bash scripts/build-cross-targets.sh
for target in x86_64-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-gnu; do
  bash scripts/package-release-artifact.sh --target "$target" \
    --binary "$CARGO_TARGET_DIR/$target/release/sysdhardener" \
    --asset-binary "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/sysdhardener" \
    --ebpf "$work/bpf/bpfel-unknown-none/release/sysdhardener-ebpf" \
    --output-dir "$work/assets"
done
for asset in "$work/assets/"*.{tar.gz,cdx.json}; do
  cmp "$first/${asset##*/}" "$asset"
  echo "identical: $(sha256sum "$asset")"
done
echo "REPRODUCIBLE RELEASE: PASS (same environment; includes CLI and eBPF bytes)"
