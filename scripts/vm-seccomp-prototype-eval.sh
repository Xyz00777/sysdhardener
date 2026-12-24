#!/usr/bin/env bash
# scripts/vm-seccomp-prototype-eval.sh
#
# Disposable-VM evaluation of the experimental seccomp prototype. Run as root
# inside a disposable systemd VM:
#
#   sudo bash scripts/vm-seccomp-prototype-eval.sh --disposable-vm /absolute/path/to/seccomp_prototype
#
# The prototype binary is built with the feature-gated example:
#   cargo build --release -p sysdhardener-core #     --features seccomp-experimental --example seccomp_prototype
#
# Generates allow-list and deny-list experimental policies, checks refusal
# cases, verifies both policies with systemd-analyze verify, and runs a
# controlled service under baseline vs experimental deny-list policy.
set -euo pipefail
if [[ $# -ne 2 || ${1:-} != --disposable-vm ]]; then
  printf 'Usage: %s --disposable-vm /absolute/path/to/seccomp_prototype\n' "$0" >&2
  exit 2
fi
if [[ ${EUID:-$(id -u)} -ne 0 ]] || ! systemd-detect-virt --vm --quiet; then
  printf 'Run as root inside a disposable systemd VM.\n' >&2
  exit 2
fi
proto=$(realpath -- "$2")
[[ -x $proto ]]
for tool in python3 systemd-analyze journalctl systemctl grep sed; do
  command -v "$tool" >/dev/null
done
work=/run/sysd-v090-probes
unit_root=/run/systemd/system
unit="$unit_root/sysd-v090-probe.service"
cleanup() {
  local status=$?
  trap - EXIT
  systemctl stop sysd-v090-probe.service 2>/dev/null || true
  systemctl reset-failed sysd-v090-probe.service 2>/dev/null || true
  rm -f "$unit" "${unit}.d/50-experimental.conf" /etc/sysd-v090-probe.py /tmp/sysd-v090-probe || true
  rmdir "${unit}.d" 2>/dev/null || true
  systemctl daemon-reload 2>/dev/null || true
  rm -rf "$work" || true
  exit "$status"
}
trap cleanup EXIT
install -d -m 0755 "$work"

echo "=== prototype deny policy ==="
deny_out=$("$proto" --architecture x86_64 --mode denylist \
  --syscalls read,write,exit_group,openat --groups @privileged --windows 2 \
  --complete-window --syscall-set-complete --argument-decoding-complete --failure-policy EPERM)
echo "$deny_out"
echo "$deny_out" | grep -qx 'label=experimental'
echo "$deny_out" | grep -qx 'production_emittable=false'
deny_filter=$(echo "$deny_out" | sed -n 's/^system_call_filter=//p')

echo "=== prototype allow policy (verify only) ==="
allow_out=$("$proto" --architecture x86_64 --mode allowlist \
  --syscalls read,write,exit_group,openat --groups @basic-io --windows 2 \
  --complete-window --syscall-set-complete --argument-decoding-complete --failure-policy EPERM)
echo "$allow_out"
allow_filter=$(echo "$allow_out" | sed -n 's/^system_call_filter=//p')

echo "=== prototype refusal cases ==="
for name in partial single unsupported_arch unsupported_arm; do
  set +e
  case $name in
    partial) out=$("$proto" --architecture x86_64 --mode allowlist --syscalls read,write --groups @basic-io --windows 2 --complete-window --argument-decoding-complete 2>&1); rc=$?; expected=partial_syscall_set ;;
    single) out=$("$proto" --architecture x86_64 --mode allowlist --syscalls read,write --groups @basic-io --windows 1 --complete-window --syscall-set-complete --argument-decoding-complete 2>&1); rc=$?; expected=single_window ;;
    unsupported_arch) out=$("$proto" --architecture riscv64 --mode allowlist --syscalls read --groups @basic-io --windows 2 --complete-window --syscall-set-complete --argument-decoding-complete 2>&1); rc=$?; expected=unsupported_architecture:riscv64 ;;
    unsupported_arm) out=$("$proto" --architecture aarch64 --mode allowlist --syscalls open --groups @basic-io --windows 2 --complete-window --syscall-set-complete --argument-decoding-complete 2>&1); rc=$?; expected=unknown_syscall:open ;;
  esac
  set -e
  echo "$name rc=$rc out=$out"
  [[ $rc -eq 1 ]]
  echo "$out" | grep -q "refused=$expected"
  if echo "$out" | grep -q 'system_call_filter='; then
    echo "refusal_$name emitted a filter unexpectedly" >&2
    exit 1
  fi
  echo "refusal_$name=PASS"
done

cat > /etc/sysd-v090-probe.py <<'PY'
import ctypes, json, os
libc = ctypes.CDLL("libc.so.6", use_errno=True)
def read_hostname():
    try:
        with open("/etc/hostname", "rb") as fh:
            fh.read(32)
        return [True, 0]
    except OSError as exc:
        return [False, exc.errno]
def write_tmp():
    try:
        with open("/tmp/sysd-v090-probe", "w") as fh:
            fh.write("x")
        os.unlink("/tmp/sysd-v090-probe")
        return [True, 0]
    except OSError as exc:
        return [False, exc.errno]
def unshare_probe():
    rc = libc.unshare(0x40000000)
    if rc != 0:
        return [False, ctypes.get_errno()]
    return [True, 0]
print("PROBE_JSON=" + json.dumps({
    "read": read_hostname(),
    "write": write_tmp(),
    "unshare": unshare_probe(),
}, sort_keys=True))
PY
chmod 0644 /etc/sysd-v090-probe.py

cat > "$unit" <<EOF
[Unit]
Description=sysdhardener v090 seccomp prototype probe
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -B /etc/sysd-v090-probe.py
StandardOutput=journal
EOF
run_probe() {
  local filter=$1
  mkdir -p "${unit}.d"
  rm -f "${unit}.d/50-experimental.conf"
  if [[ -n $filter ]]; then
    cat > "${unit}.d/50-experimental.conf" <<EOF
[Service]
SystemCallFilter=$filter
SystemCallErrorNumber=EPERM
EOF
  fi
  systemctl daemon-reload
  systemctl start sysd-v090-probe.service
  journalctl -u sysd-v090-probe.service -o cat --no-pager | grep '^PROBE_JSON=' | tail -1
  systemctl stop sysd-v090-probe.service >/dev/null 2>&1 || true
  systemctl reset-failed sysd-v090-probe.service >/dev/null 2>&1 || true
}
echo "=== baseline controlled service ==="
base=$(run_probe "")
echo "$base"
echo "=== experimental deny-filter controlled service ==="
prot=$(run_probe "$deny_filter")
echo "$prot"

echo "=== systemd-analyze verify ==="
minimal="$work/minimal.service"
cat > "$minimal" <<EOF
[Unit]
Description=seccomp experimental verify
[Service]
ExecStart=/run/current-system/sw/bin/true
EOF
if [[ ! -x /run/current-system/sw/bin/true ]]; then sed -i "s#ExecStart=.*#ExecStart=$(command -v true)#" "$minimal"; fi
mkdir -p "$minimal.service.d"
for label in allow deny; do
  if [[ $label == allow ]]; then f=$allow_filter; else f=$deny_filter; fi
  cat > "$minimal.service.d/override.conf" <<EOF
[Service]
SystemCallFilter=$f
SystemCallErrorNumber=EPERM
EOF
  systemd-analyze verify --man=no "$minimal" >/dev/null
  echo "verify_$label=PASS"
done

python3 - "$base" "$prot" <<'PY'
import json, sys
base = json.loads(sys.argv[1].split("PROBE_JSON=", 1)[1])
prot = json.loads(sys.argv[2].split("PROBE_JSON=", 1)[1])
checks = []
def check(name, cond):
    checks.append((name, bool(cond)))
    print(f"{name}={'PASS' if cond else 'FAIL'}")
check("baseline_read_works", base["read"][0])
check("baseline_write_works", base["write"][0])
check("baseline_unshare_works", base["unshare"][0])
check("protected_read_works", prot["read"][0])
check("protected_write_works", prot["write"][0])
check("protected_unshare_blocked", not prot["unshare"][0] and prot["unshare"][1] == 1)
if not all(ok for _, ok in checks):
    raise SystemExit(1)
print("VM_SECCOMP_PROTOTYPE=PASS")
PY
