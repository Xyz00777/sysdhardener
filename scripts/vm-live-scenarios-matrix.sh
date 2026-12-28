#!/usr/bin/env bash
# Qualify automatic seccomp from five live ptrace windows in a disposable VM.
# sudo bash scripts/vm-live-scenarios-matrix.sh --disposable-vm /absolute/path/to/sysdhardener
set -euo pipefail
if [[ $# -ne 2 || ${1:-} != --disposable-vm ]]; then
  printf 'Usage: %s --disposable-vm /absolute/path/to/sysdhardener\n' "$0" >&2
  exit 2
fi
if [[ ${EUID:-$(id -u)} -ne 0 ]] || ! systemd-detect-virt --vm --quiet; then
  printf 'Run as root inside a disposable systemd VM.\n' >&2
  exit 2
fi
binary=$(realpath -- "$2")
[[ -f $binary && -x $binary ]]
for tool in python3 systemctl systemd-analyze; do
  command -v "$tool" >/dev/null
done
python=$(realpath -- "$(command -v python3)")
host_major=$(systemctl --version | awk 'NR == 1 {print $2}')
case "$host_major" in
  255|259|262) ;;
  *) echo "Unsupported systemd major: $host_major" >&2; exit 2 ;;
esac
work=$(mktemp -d /run/sysd-live-scenarios.XXXXXXXX)
unit="${work##*/}.service"
probe_unit="/run/systemd/system/$unit"
staged=no
cleanup() {
  local status=$?
  trap - EXIT
  if [[ $staged == yes ]]; then
    systemctl stop "$unit" 2>/dev/null || true
    systemctl reset-failed "$unit" 2>/dev/null || true
    rm -f "$probe_unit" "$probe_unit.d/50-seccomp.conf" || true
    rmdir "$probe_unit.d" 2>/dev/null || true
    systemctl daemon-reload 2>/dev/null || true
  fi
  rm -rf "$work" || true
  exit "$status"
}
trap cleanup EXIT
cd "$work"

# Separate invocations share a journal. Rotation leaves the active file
# missing so recovery must actually take the fallback path.
cat > workload.py <<'PY'
import os
import sys

def exercise(phase):
    if phase == "startup":
        with open("active", "x") as f:
            f.write("ready\n")
    elif phase == "normal":
        with open("active", "r+") as f:
            assert f.read() == "ready\n"
            f.write("request\n")
    elif phase == "maintenance":
        os.rename("active", "backup")
    elif phase == "recovery":
        try:
            with open("active"):
                raise RuntimeError("expected missing journal")
        except FileNotFoundError:
            with open("backup") as src, open("active", "x") as dst:
                dst.write(src.read() + "restored\n")
    elif phase == "shutdown":
        with open("active", "r+") as f:
            assert f.read() == "ready\nrequest\nrestored\n"
            f.write("stopped\n")
            f.flush()
            os.fsync(f.fileno())
        os.unlink("backup")
        os.unlink("active")
    else:
        raise ValueError(phase)

if sys.argv[1] == "probe":
    import ctypes
    for phase in sys.argv[2:]:
        exercise(phase)
    # Only the staging probe attempts CLONE_NEWNET, after normal work succeeds.
    libc = ctypes.CDLL(None, use_errno=True)
    ctypes.set_errno(0)
    rc = libc.unshare(0x40000000)
    error = ctypes.get_errno()
    with open("result", "x") as f:
        f.write(f"{rc} {error}\n")
else:
    exercise(sys.argv[1])
PY

scenarios=(startup normal maintenance recovery shutdown)
windows=()
for phase in "${scenarios[@]}"; do
  fixture="$work/$phase.json"
  "$binary" observe --target-systemd-version "$host_major" --scenario "$phase" \
    --target-uid 0 --target-gid 0 \
    --no-detailed --no-concise --output-dir "$work/$phase-out" --capture-fixture "$fixture" \
    -- "$python" -ISB "$work/workload.py" "$phase"
  windows+=("$fixture")
done
"$binary" merge-fixtures --output "$work/merged.json" "${windows[@]}"
"$binary" coverage --fixture "$work/merged.json" --json > coverage.json
"$python" -ISB - "${scenarios[@]}" <<'PY'
import json, sys
report = json.load(open("coverage.json"))
w = report["workload"]
assert w["windows_evaluated"] == 5 and not w["missing_scenarios"], w
assert w["coverage"] == "complete" and not w["truncated"] and not w["dropped_events"], w
assert not report["known_gaps"] and not report["unknown_arguments"] and not report["missing_syscall_names"], report
for phase in sys.argv[1:]:
    window = json.load(open(phase + ".json"))
    assert window["scenario"] == phase and window["events"] and window["executable_version"], phase
    print(f"capture_{phase}=PASS events={len(window['events'])}")
PY

# No mode or group overrides. Require agreement between findings and the
# emitted config, and stage only the three checked lines.
"$binary" analyze-fixture --target-systemd-version "$host_major" --emit-config \
  --output-dir "$work/out" --json "$work/report.json" "$work/merged.json"

# On systemd 255, require a successful replay with other settings so missing
# output or incomplete evidence cannot pass as a seccomp version refusal.
if [[ $host_major == 255 ]]; then
  "$python" -ISB - <<'PY'
import json
merged = json.load(open("merged.json"))
assert merged["capture_systemd_version"] == merged["target_systemd_version"] == 255
assert merged["schema_version"] == 2 and len(merged["windows"]) == 5
assert merged["executable"] and merged["executable_version"]
assert merged["capture_architecture"] in ("x86_64", "aarch64")
keys = {"SystemCallFilter", "SystemCallArchitectures", "SystemCallErrorNumber"}
findings = {f["directive"] for f in json.load(open("report.json"))["findings"]}
assert findings and keys.isdisjoint(findings), findings
settings = {line.split("=", 1)[0].strip() for line in open("out/hardening.conf")
            if "=" in line and not line.lstrip().startswith(("#", ";"))}
assert settings and keys.isdisjoint(settings), settings
PY
  echo "VM_LIVE_SCENARIOS_VERSION_REFUSAL=PASS systemd=255"
  exit 0
fi

"$python" -ISB - <<'PY'
import json, re
keys = ("SystemCallFilter", "SystemCallArchitectures", "SystemCallErrorNumber")
findings = json.load(open("report.json"))["findings"]
lines = [line.rstrip("\n") for line in open("out/hardening.conf") if line.partition("=")[0] in keys]
assert len(lines) == 3, lines
values = dict(line.split("=", 1) for line in lines)
assert values["SystemCallArchitectures"] == "native" and values["SystemCallErrorNumber"] == "EPERM", lines
policy = values["SystemCallFilter"]
assert re.fullmatch(r"~[a-z0-9_]+( [a-z0-9_]+)*", policy), policy
denied = set(policy[1:].split())
observed = {e["syscall"] for e in json.load(open("merged.json"))["events"]}
assert "unshare" in denied and denied.isdisjoint(observed), (policy, denied & observed)
for key in keys:
    assert [f["recommended_value"] for f in findings if f["directive"] == key] == [values[key]], key
with open("seccomp.conf", "x") as out:
    print("[Service]", *lines, sep="\n", file=out)
print("automatic_seccomp=PASS", policy)
PY

# Offline validation omits failed calls and cannot assess the companion
# directives. A real conflict must still take precedence over those gaps.
validate_candidate() {
  local name=$1 expected=$2 rc=0
  "$binary" validate --candidate "$work/$name.conf" --fixture "$work/merged.json" \
    --json > "$name-validation.json" || rc=$?
  if [[ $rc -ne $expected ]]; then
    echo "validate $name.conf: expected exit $expected, got $rc" >&2
    cat "$name-validation.json" >&2
    exit 1
  fi
}
validate_candidate seccomp 6
printf '[Service]\nSystemCallFilter=~read\n' > deny-read.conf
validate_candidate deny-read 4
"$python" -ISB - <<'PY'
import json

report = json.load(open("seccomp-validation.json"))
assert report["status"] == "unknown", report
assert set(report["unsupported"]) == {"SystemCallArchitectures", "SystemCallErrorNumber"}, report
window, = report["fixtures"]
assert "unsuccessful or unresolved events omitted" in window["gaps"], window
check = window["checks"]["SystemCallFilter"]
assert check["checked"] > 0 and check["conflicts"] == 0, check
print(f"validate_seccomp=PASS status=unknown checked={check['checked']} conflicts=0")

events = json.load(open("merged.json"))["events"]
reads = [n for n, event in enumerate(events, 1)
         if event["syscall"] == "read" and event["outcome"] == "success"]
assert reads, "no successful reads in merged capture"
report = json.load(open("deny-read-validation.json"))
assert report["status"] == "conflict", report
window, = report["fixtures"]
check = window["checks"]["SystemCallFilter"]
assert check["conflicts"] == len(reads) and check["first_conflict_event"] == reads[0], check
print(f"validate_deny_read=PASS status=conflict conflicts={len(reads)}")
PY

[[ ! -e $probe_unit && ! -L $probe_unit ]]
mkdir "$probe_unit.d"
staged=yes
cat > "$probe_unit" <<EOF
[Unit]
Description=sysdhardener live scenario staging probe
[Service]
Type=oneshot
WorkingDirectory=$work
ExecStart=$python -ISB $work/workload.py probe ${scenarios[*]}
EOF
run_probe() {
  local label=$1 expected=$2 result
  rm -f result
  systemctl daemon-reload
  systemctl start "$unit"
  result=$(<result)
  if [[ $result != "$expected" ]]; then
    echo "$label unshare rc/errno: expected '$expected', got '$result'" >&2
    exit 1
  fi
  echo "$label=PASS unshare_rc_errno=$result"
}
run_probe baseline "0 0"
install -m 0644 seccomp.conf "$probe_unit.d/50-seccomp.conf"
systemd-analyze verify --man=no "$probe_unit"
run_probe automatic_runtime_enforcement "-1 1"
echo "VM_LIVE_SCENARIOS=PASS"
