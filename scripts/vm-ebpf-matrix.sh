#!/usr/bin/env bash
# scripts/vm-ebpf-matrix.sh
#
# Disposable-VM qualification matrix for the exact-cgroup eBPF
# observer. Run as root inside a disposable systemd VM:
#
#   sudo bash scripts/vm-ebpf-matrix.sh --disposable-vm /run/sysdhardener \
#       --object /run/sysdhardener-ebpf
#
# Verifies startup preflight refusals, real systemd service cgroup capture,
# empty-capture/event-loss inconclusive behavior, capture-fixture replay, and
# cleanup. Cleans up its units and probe assets on exit.
set -euo pipefail
if [[ $# -ne 4 || ${1:-} != --disposable-vm || ${3:-} != --object ]]; then
  printf 'Usage: %s --disposable-vm /absolute/path/to/sysdhardener --object /absolute/path/to/sysdhardener-ebpf\n' "$0" >&2
  exit 2
fi
if [[ ${EUID:-$(id -u)} -ne 0 ]] || ! systemd-detect-virt --vm --quiet; then
  printf 'Run as root inside a disposable systemd VM.\n' >&2
  exit 2
fi
binary=$(realpath -- "$2")
host_major=$(systemctl --version | head -n1 | awk '{print $2}')
object=$(realpath -- "$4")
[[ -x $binary ]]
[[ -r $object ]]
for tool in python3 systemctl systemd-analyze grep su awk; do
  command -v "$tool" >/dev/null
done
work=/run/sysd-ebpf-probes
unit_root=/run/systemd/system
unit="$unit_root/sysd-ebpf-probe.service"
empty_unit="$unit_root/sysd-ebpf-empty.service"
cleanup() {
  local status=$?
  trap - EXIT
  for name in sysd-ebpf-probe.service sysd-ebpf-empty.service; do
    systemctl stop "$name" 2>/dev/null || true
    systemctl reset-failed "$name" 2>/dev/null || true
    rm -f "$unit_root/$name" "$unit_root/$name.d/50-ebpf.conf" || true
    rmdir "$unit_root/$name.d" 2>/dev/null || true
  done
  systemctl daemon-reload 2>/dev/null || true
  rm -f /run/sysd-ebpf-probe.py /run/sysd-ebpf-empty.py /run/sysd-ebpf-marker || true
  rm -rf "$work" 2>/dev/null || true
  exit "$status"
}
trap cleanup EXIT
install -d -m 0755 "$work"

"$binary" bpf-observe --help >/dev/null
echo "help=PASS"

# 1. Startup preflight refusals (root + non-root).
printf 'not a valid bpf object\n' > "$work/garbage.o"
set +e
"$binary" bpf-observe --object /nonexistent/object.o --cgroup /sys/fs/cgroup \
  --output-dir "$work/missing" >"$work/missing.log" 2>&1
missing_rc=$?
"$binary" bpf-observe --object "$work/garbage.o" --cgroup /sys/fs/cgroup \
  --output-dir "$work/garbage" >"$work/garbage.log" 2>&1
garbage_rc=$?
"$binary" bpf-observe --object "$object" --cgroup /tmp \
  --output-dir "$work/notv2" >"$work/notv2.log" 2>&1
notv2_rc=$?
su -s /bin/sh ubuntu -c "\"$binary\" bpf-observe --object \"$object\" --cgroup /sys/fs/cgroup --output-dir \"$work/nonroot\"" \
  >"$work/nonroot.log" 2>&1
nonroot_rc=$?
set -e
for pair in "missing:$missing_rc:object_missing_or_unreadable" \
            "garbage:$garbage_rc:object_invalid_or_missing_symbols" \
            "notv2:$notv2_rc:cgroup_not_v2" \
            "nonroot:$nonroot_rc:privilege_missing"; do
  IFS=: read -r label rc code <<< "$pair"
  [[ $rc -eq 4 ]] || { echo "PREFLIGHT_FAIL $label rc=$rc" >&2; cat "$work/$label.log" >&2; exit 1; }
  grep -q "bpf unavailable: $code" "$work/$label.log" ||
    { echo "PREFLIGHT_CODE_FAIL $label expected $code" >&2; cat "$work/$label.log" >&2; exit 1; }
  echo "preflight_$label=PASS (rc=$rc code=$code)"
done

# 2. Real systemd service cgroup capture.
cat > /run/sysd-ebpf-probe.py <<'PY'
import ctypes, os, socket, time
libc = ctypes.CDLL(None)
for i in range(60):
    # faccessat2(AT_FDCWD, ..., R_OK | X_OK, 0), x86-64/arm64.
    assert libc.syscall(439, -100, b"/usr/bin/true", 5, 0) == 0
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.close()
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.settimeout(0.05)
    try:
        tcp.connect(("127.0.0.1", 9))
    except OSError:
        pass
    tcp.close()
    child = os.fork()
    if child == 0:
        os.execl("/usr/bin/true", "true")
    assert os.waitpid(child, 0)[1] == 0
    with open("/run/sysd-ebpf-marker", "a") as fh:
        print(child, file=fh)
    time.sleep(0.15)
PY
chmod 0644 /run/sysd-ebpf-probe.py
cat > "$unit" <<EOF
[Unit]
Description=sysdhardener eBPF capture probe
[Service]
Type=simple
ExecStart=/usr/bin/python3 -u /run/sysd-ebpf-probe.py
EOF
systemctl daemon-reload
systemctl reset-failed sysd-ebpf-probe.service 2>/dev/null || true
rm -f /run/sysd-ebpf-marker
systemctl start sysd-ebpf-probe.service
sleep 0.5
pid=$(systemctl show -p MainPID --value sysd-ebpf-probe.service)
cgroup="/sys/fs/cgroup$(awk -F: '$1==0 {print $3}' "/proc/$pid/cgroup")"
[[ -d $cgroup ]] || { echo "missing cgroup directory $cgroup" >&2; exit 1; }
set +e
"$binary" bpf-observe --object "$object" --cgroup "$cgroup" --duration-ms 1500 \
  --output-dir "$work/out" --json "$work/report.json" --capture-fixture "$work/fixture.json" \
  --emit-config >"$work/capture.log" 2>&1
capture_rc=$?
set -e
echo "capture_rc=$capture_rc"
cat "$work/capture.log"
[[ $capture_rc -eq 0 ]] || { echo "CAPTURE_FAIL rc=$capture_rc" >&2; exit 1; }
[[ -f "$work/report.json" && -f "$work/fixture.json" ]] || { echo "missing report/fixture" >&2; exit 1; }
[[ ! -e "$work/out/hardening.conf" ]] || { echo "hardening.conf must be withheld" >&2; exit 1; }
python3 - "$work/report.json" "$work/fixture.json" "$pid" "$binary" <<'PY'
import json, subprocess, sys
report=json.load(open(sys.argv[1]))
fixture=json.load(open(sys.argv[2]))
pid=int(sys.argv[3])
assert report["execution_context"]=="cgroup_observed", report.get("execution_context")
assert report["evidence_sufficient"] is False, report.get("evidence_sufficient")
assert report["observed_cgroups"], report.get("observed_cgroups")
assert fixture["seen_events"] > 0 and len(fixture["events"]) == fixture["seen_events"]
cgroups={e.get("cgroup") for e in fixture["events"] if e.get("cgroup")}
pids={e.get("pid") for e in fixture["events"] if e.get("pid") is not None}
assert any("sysd-ebpf-probe.service" in c for c in cgroups), cgroups
children = {int(line) for line in open("/run/sysd-ebpf-marker")}
assert pid in pids and pids & children and pids <= children | {pid}, (pid, pids)
assert any(e["pid"] == pid and e["args"].startswith("sched_process_fork ")
           for e in fixture["events"])
def lifecycle(tag):
    return {e["pid"] for e in fixture["events"] if e["args"].startswith(tag + " ")}
assert children & lifecycle("sched_process_exec") & lifecycle("sched_process_exit")
print("lifecycle_and_scope=PASS")
assert fixture["coverage"] == "degraded"
assert "syscall_abi_unverified" in fixture["known_gaps"]
assert "argument_coverage_incomplete" in fixture["known_gaps"]
assert any(e.get("syscall") == "faccessat2" and e["outcome"] == "success"
           and e["args_unknown"] and "partial_access=0x5" in e["args"].split()
           for e in fixture["events"])
features = subprocess.check_output(["systemctl", "show", "-p", "Features", "--value"], text=True).split()
assert ("+BPF_FRAMEWORK" in features) != ("-BPF_FRAMEWORK" in features)
enabled = "+BPF_FRAMEWORK" in features
assert fixture["manager_bpf_framework"] is enabled
label = "build_present_enforcement_unverified" if enabled else "disabled"
doctor = json.loads(subprocess.check_output([sys.argv[4], "doctor", "--json"]))
assert doctor["host_manager_bpf_framework"] == label
explain = json.loads(subprocess.check_output([sys.argv[4], "explain", "--json", sys.argv[2]]))
assert explain["capture_manager_bpf_framework"] == label
network = [row for row in explain["hardening_review"] if "manager_bpf_framework" in row]
assert len(network) == 3 and all(row["manager_bpf_framework"] == label for row in network)
assert all(row["status"] == ("coverage_insufficient" if enabled else "bpf_framework_disabled")
           for row in network), network
print("scalar_and_manager_provenance=PASS", label)
assert fixture["first_timestamp_unix_ms"] > 1_600_000_000_000
assert any(e.get("syscall") == "openat" and e["outcome"] == "success"
           and e["args_unknown"] for e in fixture["events"])
assert any(e["address_family"] == "inet" and e["outcome"] == "unknown"
           for e in fixture["events"])
assert any("sysd-ebpf-probe.service" in c for c in report["observed_cgroups"])
print("capture_evidence=PASS events=%d pids=%s" % (fixture["seen_events"], sorted(pids)))
PY
systemctl stop sysd-ebpf-probe.service 2>/dev/null || true
systemctl reset-failed sysd-ebpf-probe.service 2>/dev/null || true

# 3. Capture-fixture replay.
set +e
"$binary" analyze-fixture --target-systemd-version "$host_major" --output-dir "$work/replay" --json "$work/replay.json" \
  --emit-config "$work/fixture.json" >"$work/replay.log" 2>&1
replay_rc=$?
set -e
[[ $replay_rc -eq 0 ]] || { echo "REPLAY_FAIL rc=$replay_rc" >&2; cat "$work/replay.log" >&2; exit 1; }
[[ -f "$work/replay.json" ]] || { echo "missing replay report" >&2; exit 1; }
[[ ! -e "$work/replay/hardening.conf" ]] || { echo "replay promoted incomplete evidence" >&2; exit 1; }
echo "fixture_replay=PASS"

# 4. Empty capture is inconclusive.
cat > /run/sysd-ebpf-empty.py <<'PY'
import time
time.sleep(10)
PY
chmod 0644 /run/sysd-ebpf-empty.py
cat > "$empty_unit" <<EOF
[Unit]
Description=sysdhardener eBPF empty-capture probe
[Service]
Type=simple
ExecStart=/usr/bin/python3 -u /run/sysd-ebpf-empty.py
EOF
systemctl daemon-reload
systemctl reset-failed sysd-ebpf-empty.service 2>/dev/null || true
systemctl start sysd-ebpf-empty.service
sleep 0.4
epid=$(systemctl show -p MainPID --value sysd-ebpf-empty.service)
ecgroup="/sys/fs/cgroup$(awk -F: '$1==0 {print $3}' "/proc/$epid/cgroup")"
set +e
"$binary" bpf-observe --object "$object" --cgroup "$ecgroup" --duration-ms 500 \
  --output-dir "$work/empty" --json "$work/empty.json" --emit-config >"$work/empty.log" 2>&1
empty_rc=$?
set -e
[[ $empty_rc -eq 6 ]] || { echo "EMPTY_FAIL rc=$empty_rc" >&2; cat "$work/empty.log" >&2; exit 1; }
[[ -f "$work/empty.json" && ! -e "$work/empty/hardening.conf" ]] || { echo "empty capture artifacts wrong" >&2; exit 1; }
echo "empty_capture=PASS (rc=6)"
systemctl stop sysd-ebpf-empty.service 2>/dev/null || true
systemctl reset-failed sysd-ebpf-empty.service 2>/dev/null || true

# 5. Event-loss/truncation is inconclusive.
systemctl start sysd-ebpf-probe.service
sleep 0.4
pid=$(systemctl show -p MainPID --value sysd-ebpf-probe.service)
cgroup="/sys/fs/cgroup$(awk -F: '$1==0 {print $3}' "/proc/$pid/cgroup")"
set +e
"$binary" bpf-observe --object "$object" --cgroup "$cgroup" --duration-ms 1500 \
  --max-events 1 --output-dir "$work/truncated" --json "$work/truncated.json" \
  --emit-config >"$work/truncated.log" 2>&1
truncated_rc=$?
set -e
[[ $truncated_rc -eq 6 ]] || { echo "TRUNCATION_FAIL rc=$truncated_rc" >&2; cat "$work/truncated.log" >&2; exit 1; }
[[ -f "$work/truncated.json" && ! -e "$work/truncated/hardening.conf" ]] || { echo "truncation artifacts wrong" >&2; exit 1; }
python3 - "$work/truncated.json" <<'PY'
import json, sys
r=json.load(open(sys.argv[1]))
assert r["event_loss"]["truncated"] is True, r["event_loss"]
assert r["event_loss"]["dropped_events"] > 0, r["event_loss"]
print("truncation_evidence=PASS")
PY
echo "event_loss_truncation=PASS (rc=6)"
echo "VM_EBPF=PASS"
