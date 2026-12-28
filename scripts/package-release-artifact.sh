#!/usr/bin/env bash
# scripts/package-release-artifact.sh
#
# Build a deterministic release archive + checksum + SBOM for one target.
set -euo pipefail
export LC_ALL=C
umask 022
binary=""; ebpf=""; target=""; out_arg=""; asset_binary=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary) [[ $# -ge 2 ]] || { printf 'missing --binary value\n' >&2; exit 2; }; binary=$2; shift 2 ;;
    --ebpf) [[ $# -ge 2 ]] || { printf 'missing --ebpf value\n' >&2; exit 2; }; ebpf=$2; shift 2 ;;
    --target) [[ $# -ge 2 ]] || { printf 'missing --target value\n' >&2; exit 2; }; target=$2; shift 2 ;;
    --output-dir) [[ $# -ge 2 ]] || { printf 'missing --output-dir value\n' >&2; exit 2; }; out_arg=$2; shift 2 ;;
    --asset-binary) [[ $# -ge 2 ]] || { printf 'missing --asset-binary value\n' >&2; exit 2; }; asset_binary=$2; shift 2 ;;
    *) printf 'Unknown argument: %s\nUsage: %s --binary PATH --ebpf PATH --target TRIPLE --output-dir DIR [--asset-binary PATH]\n' "$1" "$0" >&2; exit 2 ;;
  esac
done
[[ -n $binary && -n $ebpf && -n $target && -n $out_arg ]] || {
  printf 'Usage: %s --binary PATH --ebpf PATH --target TRIPLE --output-dir DIR [--asset-binary PATH]\n' "$0" >&2
  exit 2
}
binary=$(realpath -- "$binary")
ebpf=$(realpath -- "$ebpf")
asset_binary=$(realpath -- "${asset_binary:-$binary}")
out=$(realpath -- "$out_arg" 2>/dev/null || { mkdir -p "$out_arg"; realpath -- "$out_arg"; })
[[ -x $binary && -x $asset_binary && -r $ebpf ]]
case "$target" in
  x86_64-unknown-linux-gnu) stem=sysdhardener-linux-x86_64 ;;
  x86_64-unknown-linux-musl) stem=sysdhardener-linux-x86_64-musl ;;
  aarch64-unknown-linux-gnu) stem=sysdhardener-linux-aarch64 ;;
  *) printf 'Unsupported release target: %s\n' "$target" >&2; exit 2 ;;
esac
repo_root=$(cd "$(dirname "$0")/.." && pwd)
source_date_epoch="${SOURCE_DATE_EPOCH:-315532800}"
stage=$(mktemp -d "${TMPDIR:-/tmp}/sysd-stage.XXXXXXXX")
cleanup() {
  trap - EXIT
  rm -rf "$stage"
}
trap cleanup EXIT
mkdir -p "$out"
install -m 0755 "$binary" "$stage/sysdhardener"
install -m 0644 "$ebpf" "$stage/sysdhardener-ebpf"
install -m 0644 "$repo_root/README.md" "$repo_root/LICENSE" "$stage/"
bash "$repo_root/scripts/generate-cli-assets.sh" --binary "$asset_binary" --output-dir "$stage" >/dev/null
tar --format=ustar --sort=name --mtime="@${source_date_epoch}" --owner=0 --group=0 --numeric-owner \
  -C "$stage" -cf - sysdhardener sysdhardener-ebpf README.md LICENSE completions man \
  | gzip -n > "$out/$stem.tar.gz"
( cd "$out" && sha256sum "$stem.tar.gz" > "$stem.tar.gz.sha256" )
python3 "$repo_root/scripts/generate-sbom.py" --target "$target" \
  --ebpf "$stage/sysdhardener-ebpf" > "$out/$stem.cdx.json"
( cd "$out" && sha256sum "$stem.cdx.json" > "$stem.cdx.json.sha256" )
chmod 0644 "$out/$stem.tar.gz" "$out/$stem.tar.gz.sha256" "$out/$stem.cdx.json" "$out/$stem.cdx.json.sha256"
printf 'packaged %s\n' "$out/$stem.tar.gz"
