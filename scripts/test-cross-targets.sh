#!/usr/bin/env bash
# scripts/test-cross-targets.sh
#
# Build and runtime-smoke the aarch64-unknown-linux-gnu and
# x86_64-unknown-linux-musl release targets. Requires rustup targets,
# zig, cargo-zigbuild, qemu-aarch64 (or qemu-aarch64-static), curl, tar.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

for tool in qemu-aarch64 curl tar sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || {
    if [[ $tool == qemu-aarch64 ]] && command -v qemu-aarch64-static >/dev/null 2>&1; then
      continue
    fi
    echo "FAIL: $tool is required" >&2
    exit 1
  }
done
QEMU_AARCH64="${QEMU_AARCH64:-$(command -v qemu-aarch64 || command -v qemu-aarch64-static)}"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/sysdhardener-smoke.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
ROOTFS="$scratch/rootfs"
BASE_URL="https://cdimage.ubuntu.com/ubuntu-base/releases/26.04/release"
BASE_IMG="ubuntu-base-26.04-base-arm64.tar.gz"
BASE_SHA256="b2b46a37324ea1954e93f293fe6d7c2241daf2fc298c4022e6e4caceeed74cab"

ensure_rootfs() {
  local image="$scratch/$BASE_IMG"
  if [[ -n ${ARM64_BASE_ARCHIVE:-} ]]; then
    cp -- "$ARM64_BASE_ARCHIVE" "$image"
  else
    curl --retry 3 -fsSL -o "$image" "$BASE_URL/$BASE_IMG"
  fi
  echo "$BASE_SHA256  $image" | sha256sum -c - >/dev/null
  mkdir -p "$ROOTFS"
  tar -xzf "$image" -C "$ROOTFS"
}

version=$(sed -n 's/^version = "\(.*\)"/\1/p' crates/sysdhardener-cli/Cargo.toml)
smoke_binary() {
  local label=$1 binary=$2 work="$scratch/$1"
  shift 2
  local -a runner=("$@")
  mkdir "$work"
  run() {
    "${runner[@]}" "$binary" "$@"
  }
  run --version > "$work/version.txt" 2>/dev/null
  grep -Fxq "sysdhardener $version" "$work/version.txt"
  run --help > "$work/help.txt" 2>/dev/null
  grep -q 'audit' "$work/help.txt"
  run bpf-observe --help > "$work/bpf-help.txt" 2>/dev/null
  run completions bash > "$work/completion.bash" 2>/dev/null
  grep -q 'sysdhardener' "$work/completion.bash"
  run man > "$work/sysdhardener.1" 2>/dev/null
  grep -q '\.TH sysdhardener' "$work/sysdhardener.1"
  local fixture="$REPO_ROOT/crates/sysdhardener-core/tests/fixtures/happy.json"
  run features --json > "$work/features.json" 2>/dev/null
  run coverage --fixture "$fixture" --json > "$work/coverage.json" 2>/dev/null
  # A packaged CLI must recognize a real conflict, not just parse the options.
  printf '[Service]\nSocketBindDeny=any\n' > "$work/deny.conf"
  local validation_rc=0
  run validate --candidate "$work/deny.conf" --fixture "$fixture" --json \
    > "$work/validation.json" 2>/dev/null || validation_rc=$?
  [[ $validation_rc == 4 ]]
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
  python3 - "$work" "$label" <<'PY'
import json, sys
from pathlib import Path
work = Path(sys.argv[1])
features = json.loads((work / "features.json").read_text())
assert features["architecture"] == ("aarch64" if sys.argv[2] == "AARCH64" else "x86_64")
assert features["bpf_compiled"] and "monitor" in features["commands"]
assert "StateDirectory" in features["hardening_review"]
assert json.loads((work / "coverage.json").read_text())["next_captures"]
validation = json.loads((work / "validation.json").read_text())
assert validation["status"] == "conflict", validation
assert validation["fixtures"][0]["checks"]["SocketBindDeny"]["conflicts"] == 2
report = json.loads((work / "report.json").read_text())
assert report["schema_version"] == 2
explain = json.loads((work / "explain.json").read_text())
assert explain["workload_coverage"]["domains"], explain
audit = json.loads((work / "audit.json").read_text())
assert len(audit["assessments"]) == 8, audit
drift = json.loads((work / "drift.json").read_text())
assert drift["unchanged"] is True, drift

# Replay the same five-window workload under both ABI declarations. Only
# the one matching this binary can authorize an automatic native filter.
identity = {"executable": "/bin/probe", "executable_version": "test-v1"}
windows, events = [], []
for t, phase in enumerate(["startup", "normal", "maintenance", "recovery", "shutdown"]):
    windows.append(dict(identity, fixture_id=phase, scenario=phase,
                        first_timestamp_unix_ms=t, last_timestamp_unix_ms=t))
    events.append(dict(source_id="SRC-12", event_id=phase, timestamp_unix_ms=t,
                       address_family="syscall", outcome="success", syscall="read",
                       args="read family=syscall ret=0", args_unknown=False))
for arch in ("aarch64", "x86_64"):
    data = dict(identity, schema_version=2, fixture_id="cross", windows=windows,
                first_timestamp_unix_ms=0, last_timestamp_unix_ms=4,
                coverage="complete", capture_architecture=arch, capture_systemd_version=259,
                seen_events=len(events), events=events, dropped_events=0, truncated=False)
    (work / ("native.json" if arch == features["architecture"] else "foreign.json")).write_text(json.dumps(data))
PY
  local abi
  for abi in native foreign; do
    run analyze-fixture --output-dir "$work/$abi" --json "$work/$abi-report.json" \
      --emit-config "$work/$abi.json" >/dev/null 2>&1
  done
  grep -q '^SystemCallFilter=~' "$work/native/hardening.conf"
  grep -q '^SystemCallArchitectures=native$' "$work/native/hardening.conf"
  if grep -q 'SystemCallFilter' "$work/foreign-report.json"; then
    echo "FAIL: $label recommended a native filter for foreign ABI evidence" >&2
    return 1
  fi
  rm -rf "$work"
  echo "CROSS_TARGET_${label}=PASS"
}

if [[ $# == 2 && $1 == --archives ]]; then
  for pair in x86_64:unknown-linux-gnu x86_64-musl:unknown-linux-musl aarch64:unknown-linux-gnu; do
    arch=${pair%%:*}
    stem="$2/sysdhardener-linux-$arch"
    python3 scripts/check-release-qualification.py --target "${arch%-musl}-${pair#*:}" \
      --artifact "$stem.tar.gz" --sbom "$stem.cdx.json"
    mkdir "$scratch/$arch"
    tar -xzf "$stem.tar.gz" -C "$scratch/$arch" sysdhardener
  done
  smoke_binary GNU "$scratch/x86_64/sysdhardener"
  musl="$scratch/x86_64-musl/sysdhardener"
  aarch64="$scratch/aarch64/sysdhardener"
elif [[ $# == 0 ]]; then
  bash scripts/build-cross-targets.sh
  musl="target/x86_64-unknown-linux-musl/release/sysdhardener"
  aarch64="target/aarch64-unknown-linux-gnu/release/sysdhardener"
else
  echo "usage: $0 [--archives DIR]" >&2
  exit 2
fi
[[ -x $musl ]]
if command -v file >/dev/null 2>&1; then
  file "$musl" | grep -E 'statically linked|static-pie linked'
fi
smoke_binary MUSL "$musl"

[[ -x $aarch64 ]]
if command -v file >/dev/null 2>&1; then
  file "$aarch64" | grep 'ARM aarch64'
fi
ensure_rootfs
smoke_binary AARCH64 "$aarch64" "$QEMU_AARCH64" -L "$ROOTFS"
echo "CROSS_TARGETS=PASS"
