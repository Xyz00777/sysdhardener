#!/usr/bin/env bash
# scripts/vm-seccomp-production-matrix.sh
#
# Disposable-VM qualification matrix for the opt-in production seccomp path.
# Run as root inside a disposable systemd VM:
#
#   sudo bash scripts/vm-seccomp-production-matrix.sh --disposable-vm /absolute/path/to/sysdhardener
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
host_major=$(systemctl --version | head -n1 | awk '{print $2}')
[[ -x $binary ]]
for tool in python3 systemctl systemd-analyze grep; do
  command -v "$tool" >/dev/null
done
work=/run/sysd-seccomp-probes
unit_root=/run/systemd/system
probe_unit="$unit_root/sysd-seccomp-probe.service"
cleanup() {
  local status=$?
  trap - EXIT
  systemctl stop sysd-seccomp-probe.service 2>/dev/null || true
  systemctl reset-failed sysd-seccomp-probe.service 2>/dev/null || true
  rm -f "$probe_unit" "$probe_unit.d/50-hardening.conf" || true
  rmdir "$probe_unit.d" 2>/dev/null || true
  systemctl daemon-reload 2>/dev/null || true
  rm -f /run/sysd-seccomp-probe.py /run/sysd-seccomp-probe-result.json /run/sysd-seccomp-probe-out || true
  rm -rf "$work" 2>/dev/null || true
  exit "$status"
}
trap cleanup EXIT
install -d -m 0755 "$work"

write_fixture() {
  local path=$1 syscall=$2 merged=$3 dropped=${4:-0} gaps=${5:-}
  local merged_field='' gaps_field=''
  [[ $merged == yes ]] && merged_field=',"merged_from":["a","b"]'
  [[ -n $gaps ]] && gaps_field=",\"known_gaps\":[\"$gaps\"]"
  cat > "$path" <<JSON
{"schema_version":2,"fixture_id":"vm-seccomp","first_timestamp_unix_ms":0,"last_timestamp_unix_ms":1,"coverage":"complete","seen_events":1,"dropped_events":$dropped,"truncated":false$merged_field$gaps_field,"events":[{"source_id":"SRC-12","event_id":"e1","timestamp_unix_ms":0,"address_family":"syscall","outcome":"success","args":"$syscall family=syscall ret=0","syscall":"$syscall"}]}
JSON
}

# Deny-list policy from complete two-window fixture.
write_fixture "$work/deny.json" read yes
"$binary" analyze-fixture --target-systemd-version "$host_major" --seccomp-mode deny-list --seccomp-groups @privileged \
  --emit-config --output-dir "$work/deny-out" --json "$work/deny-report.json" "$work/deny.json" \
  >"$work/deny.log" 2>&1
[[ -f "$work/deny-out/hardening.conf" ]] || { cat "$work/deny.log" >&2; exit 1; }
grep -q '^SystemCallFilter=~@privileged ' "$work/deny-out/hardening.conf"
grep -q '^SystemCallArchitectures=native$' "$work/deny-out/hardening.conf"
grep -q '^SystemCallErrorNumber=EPERM$' "$work/deny-out/hardening.conf"
grep -q ' unshare' "$work/deny-out/hardening.conf"
echo "deny_config=PASS"

# Allow-list policy from safe two-window fixture.
write_fixture "$work/allow.json" read yes
"$binary" analyze-fixture --target-systemd-version "$host_major" --seccomp-mode allow-list --seccomp-groups @basic-io \
  --emit-config --output-dir "$work/allow-out" --json "$work/allow-report.json" "$work/allow.json" \
  >"$work/allow.log" 2>&1
[[ -f "$work/allow-out/hardening.conf" ]] || { cat "$work/allow.log" >&2; exit 1; }
grep -q '^SystemCallFilter=@basic-io read$' "$work/allow-out/hardening.conf"
grep -q '^SystemCallArchitectures=native$' "$work/allow-out/hardening.conf"
grep -q '^SystemCallErrorNumber=EPERM$' "$work/allow-out/hardening.conf"
echo "allow_config=PASS"

# systemd-analyze verify both generated policies.
for phase in deny allow; do
  minimal="$work/minimal-$phase.service"
  cat > "$minimal" <<EOF
[Unit]
Description=sysdhardener seccomp verification
[Service]
ExecStart=$(command -v true)
EOF
  mkdir -p "$minimal.d"
  cp "$work/$phase-out/hardening.conf" "$minimal.d/override.conf"
  systemd-analyze verify --man=no "$minimal"
  echo "verify_$phase=PASS"
done

# Fail-closed refusal cases produce no hardening.conf.
for pair in "sensitive:mmap:yes:@basic-io:argument_predicate_not_emittable:mmap" \
            "single:read:no:@basic-io:single_window" \
            "dropped:read:yes:@basic-io:dropped_events" \
            "gaps:read:yes:@basic-io:known_observation_gaps" \
            "badgroup:read:yes:@bogus:unknown_syscall_group:@bogus"; do
  IFS=: read -r label syscall merged group reason <<< "$pair"
  write_fixture "$work/$label.json" "$syscall" "$merged" 0
  if [[ $label == dropped ]]; then
    write_fixture "$work/$label.json" "$syscall" yes 1
  fi
  if [[ $label == gaps ]]; then
    write_fixture "$work/$label.json" "$syscall" yes 0 getpeername
  fi
  set +e
  "$binary" analyze-fixture --target-systemd-version "$host_major" --seccomp-mode allow-list --seccomp-groups "$group" \
    --emit-config --output-dir "$work/$label-out" "$work/$label.json" \
    >"$work/$label.log" 2>&1
  rc=$?
  set -e
  [[ ! -e "$work/$label-out/hardening.conf" ]] || { echo "REFUSAL_CONFIG_FAIL $label" >&2; exit 1; }
  grep -q "$reason" "$work/$label.log" || { echo "REFUSAL_REASON_FAIL $label expected $reason rc=$rc" >&2; cat "$work/$label.log" >&2; exit 1; }
  echo "refusal_$label=PASS (rc=$rc)"
done

# bpf-observe rejects seccomp before preflight/attach.
set +e
"$binary" bpf-observe --object /nonexistent/object.o --cgroup /tmp \
  --seccomp-mode allow-list --seccomp-groups @basic-io --output-dir "$work/bpf-out" \
  >"$work/bpf.log" 2>&1
bpf_rc=$?
set -e
[[ $bpf_rc -eq 4 ]] || { echo "BPF_SECCOMP_REFUSAL_FAIL rc=$bpf_rc" >&2; cat "$work/bpf.log" >&2; exit 1; }
grep -q 'seccomp requires ptrace/fixture syscall evidence' "$work/bpf.log"
echo "bpf_seccomp_refusal=PASS (rc=4)"

# Real systemd service under deny-list policy: write succeeds, unshare blocked EPERM.
cat > /run/sysd-seccomp-probe.py <<'PY'
import ctypes, json
libc = ctypes.CDLL("libc.so.6", use_errno=True)
try:
    with open("/run/sysd-seccomp-probe-out", "w") as fh:
        fh.write("ok")
    write_ok = True
except OSError:
    write_ok = False
ctypes.set_errno(0)
rc = libc.unshare(0x40000000)
errno = ctypes.get_errno()
with open("/run/sysd-seccomp-probe-result.json", "w") as fh:
    json.dump({"write_ok": write_ok, "unshare_rc": rc, "unshare_errno": errno}, fh, sort_keys=True)
PY
chmod 0644 /run/sysd-seccomp-probe.py
cat > "$probe_unit" <<EOF
[Unit]
Description=sysdhardener seccomp runtime probe
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -B /run/sysd-seccomp-probe.py
EOF
systemctl daemon-reload
run_probe() {
  rm -f /run/sysd-seccomp-probe-result.json /run/sysd-seccomp-probe-out
  systemctl reset-failed sysd-seccomp-probe.service 2>/dev/null || true
  systemctl start sysd-seccomp-probe.service
  python3 -c 'import json; print(json.dumps(json.load(open("/run/sysd-seccomp-probe-result.json")), sort_keys=True))'
  systemctl stop sysd-seccomp-probe.service >/dev/null 2>&1 || true
  systemctl reset-failed sysd-seccomp-probe.service >/dev/null 2>&1 || true
}
echo "=== baseline seccomp probe ==="
baseline=$(run_probe)
echo "$baseline"
python3 - "$baseline" <<'PY'
import json, sys
r=json.loads(sys.argv[1])
assert r["write_ok"] is True, r
assert r["unshare_rc"] == 0, r
PY
mkdir -p "${probe_unit}.d"
cp "$work/deny-out/hardening.conf" "${probe_unit}.d/50-hardening.conf"
systemctl daemon-reload
echo "=== deny-list seccomp probe ==="
hardened=$(run_probe)
echo "$hardened"
python3 - "$hardened" <<'PY'
import json, sys
r=json.loads(sys.argv[1])
assert r["write_ok"] is True, r
assert r["unshare_rc"] == -1 and r["unshare_errno"] == 1, r
print("deny_runtime_enforcement=PASS")
PY
echo "VM_SECCOMP_PRODUCTION=PASS"
