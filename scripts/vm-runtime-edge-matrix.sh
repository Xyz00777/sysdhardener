#!/usr/bin/env bash
# scripts/vm-runtime-edge-matrix.sh
#
# Cross-mode disposable-VM matrix for zero-capture, event-loss/truncation,
# clean detach, seccomp refusal preservation, and restrictive artifact modes.
set -euo pipefail
if [[ $# -ne 4 || ${1:-} != --disposable-vm || ${3:-} != --object ]]; then
  printf 'Usage: %s --disposable-vm /path/to/sysdhardener --object /path/to/sysdhardener-ebpf\n' "$0" >&2
  exit 2
fi
if [[ ${EUID:-$(id -u)} -ne 0 ]] || ! systemd-detect-virt --vm --quiet; then
  printf 'Run as root inside a disposable systemd VM.\n' >&2
  exit 2
fi
binary=$(realpath -- "$2")
host_major=$(systemctl --version | head -n1 | awk '{print $2}')
object=$(realpath -- "$4")
[[ -x $binary && -r $object ]]
work=/run/sysd-edge-probes
unit_root=/run/systemd/system
empty_unit="$unit_root/sysd-edge-empty.service"
sleep_pid=""
cleanup() {
  local status=$?
  trap - EXIT
  [[ -n $sleep_pid ]] && kill "$sleep_pid" 2>/dev/null || true
  systemctl stop sysd-edge-empty.service 2>/dev/null || true
  systemctl reset-failed sysd-edge-empty.service 2>/dev/null || true
  rm -f "$empty_unit" /run/sysd-edge-empty.py || true
  systemctl daemon-reload 2>/dev/null || true
  rm -rf "$work" 2>/dev/null || true
  exit "$status"
}
trap cleanup EXIT
install -d -m 0755 "$work"

# 1. Observe event-loss/truncation.
set +e
"$binary" observe --max-events 0 --duration-ms 2000 --output-dir "$work/observe-loss" \
  --json "$work/observe-loss.json" --emit-config -- /usr/bin/true >"$work/observe-loss.log" 2>&1
observe_rc=$?
set -e
[[ $observe_rc -eq 6 ]] || { echo "OBSERVE_LOSS_FAIL rc=$observe_rc" >&2; cat "$work/observe-loss.log" >&2; exit 1; }
[[ -f "$work/observe-loss.json" && ! -e "$work/observe-loss/hardening.conf" ]] || { echo "observe loss artifacts wrong" >&2; exit 1; }
python3 - "$work/observe-loss.json" <<'PY'
import json, sys
r=json.load(open(sys.argv[1]))
assert r["event_loss"]["truncated"] is True and r["event_loss"]["dropped_events"] > 0, r["event_loss"]
PY
echo "observe_event_loss=PASS (rc=6)"

# 2. Attach to idle target: zero-capture inconclusive + target survives detach.
/usr/bin/sleep 5 &
sleep_pid=$!
sleep 0.2
set +e
"$binary" attach "$sleep_pid" --duration-ms 300 --output-dir "$work/attach-empty" \
  --json "$work/attach-empty.json" --emit-config >"$work/attach-empty.log" 2>&1
attach_rc=$?
set -e
[[ $attach_rc -eq 6 ]] || { echo "ATTACH_EMPTY_FAIL rc=$attach_rc" >&2; cat "$work/attach-empty.log" >&2; exit 1; }
[[ -f "$work/attach-empty.json" && ! -e "$work/attach-empty/hardening.conf" ]] || { echo "attach empty artifacts wrong" >&2; exit 1; }
kill -0 "$sleep_pid"
echo "attach_zero_capture_detach=PASS (rc=6)"

# 3. eBPF empty capture is inconclusive.
cat > /run/sysd-edge-empty.py <<'PY'
import time
time.sleep(10)
PY
chmod 0644 /run/sysd-edge-empty.py
cat > "$empty_unit" <<EOF
[Unit]
Description=sysdhardener edge empty-capture probe
[Service]
Type=simple
ExecStart=/usr/bin/python3 -u /run/sysd-edge-empty.py
EOF
systemctl daemon-reload
systemctl reset-failed sysd-edge-empty.service 2>/dev/null || true
systemctl start sysd-edge-empty.service
sleep 0.3
epid=$(systemctl show -p MainPID --value sysd-edge-empty.service)
ecgroup="/sys/fs/cgroup$(awk -F: '$1==0 {print $3}' "/proc/$epid/cgroup")"
set +e
"$binary" bpf-observe --object "$object" --cgroup "$ecgroup" --duration-ms 300 \
  --output-dir "$work/bpf-empty" --json "$work/bpf-empty.json" --emit-config >"$work/bpf-empty.log" 2>&1
bpf_rc=$?
set -e
[[ $bpf_rc -eq 6 ]] || { echo "BPF_EMPTY_FAIL rc=$bpf_rc" >&2; cat "$work/bpf-empty.log" >&2; exit 1; }
[[ -f "$work/bpf-empty.json" && ! -e "$work/bpf-empty/hardening.conf" ]] || { echo "bpf empty artifacts wrong" >&2; exit 1; }
systemctl stop sysd-edge-empty.service 2>/dev/null || true
systemctl reset-failed sysd-edge-empty.service 2>/dev/null || true
echo "bpf_zero_capture=PASS (rc=6)"

# 4. Seccomp request refusal preserves report and withholds config.
cat > "$work/seccomp-single.json" <<'JSON'
{"schema_version":2,"fixture_id":"edge-seccomp","first_timestamp_unix_ms":0,"last_timestamp_unix_ms":1,"coverage":"complete","seen_events":1,"dropped_events":0,"truncated":false,"events":[{"source_id":"SRC-12","event_id":"e1","timestamp_unix_ms":0,"address_family":"syscall","outcome":"success","args":"read family=syscall ret=0","syscall":"read"}]}
JSON
set +e
"$binary" analyze-fixture --target-systemd-version "$host_major" --seccomp-mode allow-list --seccomp-groups @basic-io --emit-config \
  --output-dir "$work/seccomp-out" --json "$work/seccomp.json" "$work/seccomp-single.json" \
  >"$work/seccomp.log" 2>&1
seccomp_rc=$?
set -e
[[ $seccomp_rc -eq 0 ]] || { echo "SECCOMP_REFUSAL_FAIL rc=$seccomp_rc" >&2; cat "$work/seccomp.log" >&2; exit 1; }
[[ -f "$work/seccomp.json" && ! -e "$work/seccomp-out/hardening.conf" ]] || { echo "seccomp refusal artifacts wrong" >&2; exit 1; }
case "$host_major" in
  259|262) refusal=single_window ;;
  *) refusal="unsupported_systemd_version:$host_major" ;;
esac
grep -Fq "$refusal" "$work/seccomp.log" || { cat "$work/seccomp.log" >&2; exit 1; }
python3 - "$work/seccomp.json" <<'PY'
import json, sys
r=json.load(open(sys.argv[1]))
assert r["evidence_sufficient"] is False, r["evidence_sufficient"]
assert any(d["domain"]=="syscalls" and d["state"]=="partial" for d in r["coverage"]), r["coverage"]
PY
echo "seccomp_refusal_preservation=PASS (rc=0 reason=$refusal)"

# 5. Artifact permissions are restrictive (0600).
for file in "$work/observe-loss/findings.txt" "$work/observe-loss.json" "$work/attach-empty/findings.txt" "$work/attach-empty.json" "$work/bpf-empty/findings.txt" "$work/bpf-empty.json" "$work/seccomp-out/findings.txt" "$work/seccomp.json"; do
  [[ -f $file ]] || { echo "MISSING_ARTIFACT $file" >&2; exit 1; }
  mode=$(stat -c '%a' "$file")
  [[ $mode == 600 ]] || { echo "PERM_FAIL $file mode=$mode" >&2; exit 1; }
done
echo "artifact_permissions=PASS"
echo "VM_RUNTIME_EDGE=PASS"
