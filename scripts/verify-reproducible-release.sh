#!/usr/bin/env bash
# Verify same-environment release reproducibility with remapped paths and a
# deterministic archive. Run inside the pinned development shell.
set -euo pipefail
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"
source_date_epoch="${SOURCE_DATE_EPOCH:-315532800}"
ebpf_object="${SYSDHARDENER_EBPF_OBJECT:-${repo_root}/crates/sysdhardener-ebpf/target/bpfel-unknown-none/release/sysdhardener-ebpf}"
if [[ ! -f "$ebpf_object" ]]; then
  echo "REPRODUCIBILITY FAIL: eBPF object not found at $ebpf_object (run scripts/build-ebpf.sh)" >&2
  exit 1
fi
work="$(mktemp -d "${TMPDIR:-/tmp}/sysd-repro.XXXXXXXX")"
cleanup() {
  trap - EXIT
  rm -rf "$work"
}
trap cleanup EXIT

build_once() {
  local out="$1"
  mkdir -p "$out/assets"
  export CARGO_TARGET_DIR="$out/target"
  export SOURCE_DATE_EPOCH="$source_date_epoch"
  export RUSTFLAGS="--remap-path-prefix=${repo_root}=/build/source --remap-path-prefix=${HOME}/.cargo=/build/cargo"
  cargo build --locked --release --target x86_64-unknown-linux-gnu \
    --features bpf-observe -p sysdhardener-cli --bin sysdhardener >/dev/null
  cp "$out/target/x86_64-unknown-linux-gnu/release/sysdhardener" "$out/assets/sysdhardener"
  cp "$ebpf_object" "$out/assets/sysdhardener-ebpf"
  cp README.md LICENSE "$out/assets/"
  tar --sort=name --mtime="@${source_date_epoch}" --owner=0 --group=0 \
    --numeric-owner -C "$out/assets" -cf - sysdhardener sysdhardener-ebpf README.md LICENSE \
    | gzip -n > "$out/sysdhardener-linux-x86_64.tar.gz"
  python3 scripts/generate-sbom.py > "$out/sysdhardener-linux-x86_64.cdx.json"
}

build_once "$work/a"
build_once "$work/b"

for file in sysdhardener-linux-x86_64.tar.gz sysdhardener-linux-x86_64.cdx.json; do
  if ! cmp -s "$work/a/$file" "$work/b/$file"; then
    echo "REPRODUCIBILITY FAIL: $file differs between builds" >&2
    exit 1
  fi
  echo "identical: $file $(sha256sum "$work/a/$file" | cut -d' ' -f1)"
done
if ! cmp -s "$work/a/assets/sysdhardener" "$work/b/assets/sysdhardener"; then
  echo "REPRODUCIBILITY FAIL: sysdhardener binary differs between builds" >&2
  exit 1
fi
echo "identical: sysdhardener binary $(sha256sum "$work/a/assets/sysdhardener" | cut -d' ' -f1)"
echo "REPRODUCIBLE RELEASE: PASS (same-environment, remapped paths, deterministic archive)"
