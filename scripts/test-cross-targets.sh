#!/usr/bin/env bash
# scripts/test-cross-targets.sh
#
# Build and runtime-smoke the aarch64-unknown-linux-gnu and
# x86_64-unknown-linux-musl release targets. Requires rustup targets,
# zig, cargo-zigbuild, qemu-aarch64 (or qemu-aarch64-static), curl, tar.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

for tool in cargo cargo-zigbuild zig qemu-aarch64 curl tar sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || {
    if [[ $tool == qemu-aarch64 ]] && command -v qemu-aarch64-static >/dev/null 2>&1; then
      continue
    fi
    echo "FAIL: $tool is required" >&2
    exit 1
  }
done
QEMU_AARCH64="${QEMU_AARCH64:-$(command -v qemu-aarch64 || command -v qemu-aarch64-static)}"
ROOTFS="${ARM64_ROOTFS_DIR:-/tmp/sysdhardener-arm64-rootfs}"
BASE_URL="https://cdimage.ubuntu.com/ubuntu-base/releases/26.04/release"
BASE_IMG="ubuntu-base-26.04-base-arm64.tar.gz"
BASE_SHA256="b2b46a37324ea1954e93f293fe6d7c2241daf2fc298c4022e6e4caceeed74cab"

ensure_rootfs() {
  if [[ -x $ROOTFS/lib/ld-linux-aarch64.so.1 ]]; then
    return
  fi
  local tmp
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/sysdhardener-arm64-rootfs.XXXXXXXX")
  curl -fsSL -o "$tmp/$BASE_IMG" "$BASE_URL/$BASE_IMG"
  echo "$BASE_SHA256  $tmp/$BASE_IMG" | sha256sum -c - >/dev/null
  rm -rf "$ROOTFS"
  mkdir -p "$ROOTFS"
  tar -xzf "$tmp/$BASE_IMG" -C "$ROOTFS"
  rm -rf "$tmp"
}

smoke_binary() {
  local label=$1 prefix=$2 binary=$3
  local work
  work=$(mktemp -d "${TMPDIR:-/tmp}/sysdhardener-cross-$label.XXXXXXXX")
  run() {
    # shellcheck disable=SC2086
    $prefix "$binary" "$@"
  }
  run --version > "$work/version.txt" 2>/dev/null
  grep -q '^sysdhardener [0-9]' "$work/version.txt"
  run --help > "$work/help.txt" 2>/dev/null
  grep -q 'audit' "$work/help.txt"
  run bpf-observe --help > "$work/bpf-help.txt" 2>/dev/null
  run completions bash > "$work/completion.bash" 2>/dev/null
  grep -q 'sysdhardener' "$work/completion.bash"
  run man > "$work/sysdhardener.1" 2>/dev/null
  grep -q '\.TH sysdhardener' "$work/sysdhardener.1"
  local fixture="$REPO_ROOT/crates/sysdhardener-core/tests/fixtures/happy.json"
  run analyze-fixture --target-systemd-version 262 \
    --output-dir "$work/out" --json "$work/report.json" -- "$fixture" >/dev/null 2>&1
  grep -q 'RestrictAddressFamilies' "$work/out/findings.txt"
  run explain --target-systemd-version 262 --json "$fixture" > "$work/explain.json" 2>/dev/null
  run report --target-systemd-version 262 --format sarif "$fixture" > "$work/report.sarif" 2>/dev/null
  grep -q '"version": "2.1.0"' "$work/report.sarif"
  cat > "$work/demo.service" <<'EOF'
[Service]
ExecStart=/bin/true
NoNewPrivileges=yes
ProtectSystem=strict
EOF
  run audit --unit-file "$work/demo.service" --offline --json > "$work/audit.json" 2>/dev/null
  run policy approve --unit demo.service --unit-file "$work/demo.service" \
    --approved-by cross-smoke --baseline "$work/baseline.json" >/dev/null 2>&1
  run policy drift --baseline "$work/baseline.json" --unit-file "$work/demo.service" \
    --json > "$work/drift.json" 2>/dev/null
  python3 - "$work" <<'PY'
import json, sys
from pathlib import Path
work = Path(sys.argv[1])
report = json.loads((work / "report.json").read_text())
assert report["schema_version"] == 2
explain = json.loads((work / "explain.json").read_text())
assert explain["workload_coverage"]["domains"], explain
audit = json.loads((work / "audit.json").read_text())
assert len(audit["assessments"]) == 8, audit
drift = json.loads((work / "drift.json").read_text())
assert drift["unchanged"] is True, drift
PY
  rm -rf "$work"
  echo "CROSS_TARGET_${label}=PASS"
}

bash scripts/build-cross-targets.sh
musl="target/x86_64-unknown-linux-musl/release/sysdhardener"
[[ -x $musl ]]
if command -v file >/dev/null 2>&1; then
  file "$musl" > "$REPO_ROOT/target/musl-file.txt"
  grep -q 'statically linked' "$REPO_ROOT/target/musl-file.txt"
fi
smoke_binary MUSL "" "$musl"

aarch64="target/aarch64-unknown-linux-gnu/release/sysdhardener"
[[ -x $aarch64 ]]
if command -v file >/dev/null 2>&1; then
  file "$aarch64" > "$REPO_ROOT/target/aarch64-file.txt"
  grep -q 'ARM aarch64' "$REPO_ROOT/target/aarch64-file.txt"
fi
ensure_rootfs
smoke_binary AARCH64 "$QEMU_AARCH64 -L $ROOTFS" "$REPO_ROOT/$aarch64"
echo "CROSS_TARGETS=PASS"
