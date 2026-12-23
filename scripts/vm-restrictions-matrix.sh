#!/usr/bin/env bash
# scripts/vm-restrictions-matrix.sh
#
# Disposable-VM behavioral matrix for the kernel/clock/hostname and
# path/device restriction directives. Run as root inside a disposable
# systemd VM:
#
#   sudo bash scripts/vm-restrictions-matrix.sh --disposable-vm /absolute/path/to/sysdhardener
#
# Verifies baseline workload operations succeed, then applies the generated
# hardening.conf as a drop-in and verifies the restrictions block/isolate the
# same operations. Cleans up its units and probe assets on exit.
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
for tool in python3 systemd-analyze journalctl systemctl grep; do
  command -v "$tool" >/dev/null
done
work=/run/sysd-new-probes
unit_root=/run/systemd/system
unit_root_probe="$unit_root/sysd-probe-root.service"
unit_nonroot_probe="$unit_root/sysd-probe-nonroot.service"

cleanup() {
  local status=$?
  trap - EXIT
  for unit in sysd-probe-root.service sysd-probe-nonroot.service; do
    systemctl stop "$unit" 2>/dev/null || true
    systemctl reset-failed "$unit" 2>/dev/null || true
    rm -f "$unit_root/$unit" "$unit_root/$unit.d/50-hardening.conf" || true
    rmdir "$unit_root/$unit.d" 2>/dev/null || true
  done
  systemctl daemon-reload 2>/dev/null || true
  rm -f /tmp/sysd-probe-root-marker /var/tmp/sysd-probe-root-marker /etc/app/root-write \
        /run/sysd-probe-root-result.json /etc/sysd-probe-root.py /etc/sysd-probe-nonroot.py \
        /etc/app/config /run/sysd-probe-umask-file || true
  rmdir /etc/app 2>/dev/null || true
  rm -rf "$work" 2>/dev/null || true
  exit "$status"
}
trap cleanup EXIT

install -d -m 0755 "$work" /etc/app
printf 'config\n' > /etc/app/config
chmod 0644 /etc/app/config

cat > "$work/fixture.json" <<'JSON'
{
  "schema_version": 2,
  "fixture_id": "vm-new-directives",
  "first_timestamp_unix_ms": 1700000000000,
  "last_timestamp_unix_ms": 1700000002000,
  "coverage": "complete",
  "seen_events": 3,
  "dropped_events": 0,
  "truncated": false,
  "events": [
    {"source_id":"SRC-12","event_id":"e1","timestamp_unix_ms":1700000000000,"address_family":"unix","outcome":"success","args":"socket family=unix ret=3"},
    {"source_id":"SRC-12","event_id":"e2","timestamp_unix_ms":1700000001000,"address_family":"fs","outcome":"success","args":"openat family=fs ret=3 path=/etc/app/config write=false umask=0022"},
    {"source_id":"SRC-12","event_id":"e3","timestamp_unix_ms":1700000002000,"address_family":"fs","outcome":"success","args":"openat family=fs ret=3 path=/etc/app/config write=false umask=0022"}
  ]
}
JSON

"$binary" analyze-fixture --target-systemd-version "$host_major" --emit-config --output-dir "$work/out" --json "$work/out/report.json" "$work/fixture.json"
echo "=== generated drop-in (selected directives) ==="
grep -E '^(ProtectKernelModules|ProtectKernelLogs|ProtectClock|ProtectHostname|PrivateTmp|PrivateDevices|ProtectKernelTunables|ProtectProc|ProcSubset|ReadOnlyPaths|UMask|RestrictAddressFamilies)=' "$work/out/hardening.conf"
for expected in ProtectKernelModules=yes ProtectKernelLogs=yes ProtectClock=yes ProtectHostname=yes \
  PrivateTmp=yes PrivateDevices=yes ProtectKernelTunables=yes ProtectProc=invisible ProcSubset=pid \
  ReadOnlyPaths=/etc/app UMask=0022 RestrictAddressFamilies=AF_UNIX; do
  grep -qx "$expected" "$work/out/hardening.conf" || { echo "MISSING $expected" >&2; exit 1; }
done

echo "=== systemd-analyze verify ==="
minimal="$work/minimal.service"
cat > "$minimal" <<EOF
[Unit]
Description=sysdhardener new directive verification
[Service]
ExecStart=/run/current-system/sw/bin/true
EOF
# choose host executable
if [[ ! -x /run/current-system/sw/bin/true ]]; then
  sed -i "s#ExecStart=.*#ExecStart=$(command -v true)#" "$minimal"
fi
mkdir -p "$work/minimal.service.d"
cp "$work/out/hardening.conf" "$work/minimal.service.d/override.conf"
systemd-analyze verify --man=no "$minimal"
echo "verify=PASS"

cat > /etc/sysd-probe-root.py <<'PY'
import ctypes, errno, json, os, socket, stat, sys
libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.syscall.restype = ctypes.c_long
class TS(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_nsec", ctypes.c_long)]
def capture(name, fn):
    ctypes.set_errno(0)
    try:
        value = fn()
        return [name, True, 0, value]
    except OSError as e:
        return [name, False, e.errno, None]
    except Exception as e:
        return [name, False, -1, str(e)]
def hostname_probe():
    name = socket.gethostname().encode()
    rc = libc.sethostname(name, len(name))
    if rc != 0: raise OSError(ctypes.get_errno(), "sethostname")
    return "ok"
def clock_probe():
    ts = TS()
    if libc.clock_gettime(0, ctypes.byref(ts)) != 0: raise OSError(ctypes.get_errno(), "clock_gettime")
    if libc.clock_settime(0, ctypes.byref(ts)) != 0: raise OSError(ctypes.get_errno(), "clock_settime")
    return "ok"
def syslog_probe():
    buf = ctypes.create_string_buffer(4096)
    rc = libc.syscall(103, 3, buf, 4096)
    if rc < 0: raise OSError(ctypes.get_errno(), "syslog")
    return int(rc)
def init_module_probe():
    rc = libc.syscall(175, ctypes.c_void_p(0), ctypes.c_ulong(0), ctypes.c_char_p(b""))
    if rc < 0: raise OSError(ctypes.get_errno(), "init_module")
    return 0
def proc_sys_write_probe():
    data = open("/proc/sys/kernel/printk").read()
    with open("/proc/sys/kernel/printk", "w") as fh:
        fh.write(data)
    return "ok"
def write_path_probe():
    with open("/etc/app/root-write", "w") as fh:
        fh.write("x")
    return "ok"
def umask_probe():
    fd = os.open("/run/sysd-probe-umask-file", os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o666)
    os.close(fd)
    mode = stat.S_IMODE(os.stat("/run/sysd-probe-umask-file").st_mode)
    os.unlink("/run/sysd-probe-umask-file")
    return oct(mode)
def tmp_probe():
    for path in ["/tmp/sysd-probe-root-marker", "/var/tmp/sysd-probe-root-marker"]:
        with open(path, "w") as fh:
            fh.write("x")
    return "ok"
res = {
    "hostname": capture("hostname", hostname_probe),
    "clock": capture("clock", clock_probe),
    "syslog": capture("syslog", syslog_probe),
    "init_module": capture("init_module", init_module_probe),
    "proc_sys_write": capture("proc_sys_write", proc_sys_write_probe),
    "etc_app_write": capture("etc_app_write", write_path_probe),
    "umask": capture("umask", umask_probe),
    "tmp_write": capture("tmp_write", tmp_probe),
    "kmsg_exists": os.path.exists("/dev/kmsg"),
}
with open("/run/sysd-probe-root-result.json", "w") as fh:
    json.dump(res, fh)
PY
chmod 0644 /etc/sysd-probe-root.py

cat > /etc/sysd-probe-nonroot.py <<'PY'
import errno, json, os
def read_probe(path):
    try:
        with open(path, "rb") as fh:
            fh.read(16)
        return [True, 0]
    except OSError as e:
        return [False, e.errno]
res = {
    "proc_cpuinfo": read_probe("/proc/cpuinfo"),
    "proc_pid1_status": read_probe("/proc/1/status"),
    "proc_self_status": read_probe("/proc/self/status"),
}
print("PROBE_JSON=" + json.dumps(res, sort_keys=True))
PY
chmod 0644 /etc/sysd-probe-nonroot.py

run_root_unit() {
  local hardened=$1
  rm -f /run/sysd-probe-root-result.json /tmp/sysd-probe-root-marker /var/tmp/sysd-probe-root-marker /etc/app/root-write
  mkdir -p "$unit_root_probe.d"
  if [[ $hardened == 1 ]]; then
    cp "$work/out/hardening.conf" "$unit_root_probe.d/50-hardening.conf"
  else
    rm -f "$unit_root_probe.d/50-hardening.conf"
  fi
  systemctl daemon-reload
  systemctl start sysd-probe-root.service
  python3 -c 'import json,sys; print(json.dumps(json.load(open("/run/sysd-probe-root-result.json")), sort_keys=True))'
  echo "tmp_host_visible=$([[ -e /tmp/sysd-probe-root-marker || -e /var/tmp/sysd-probe-root-marker ]] && echo yes || echo no)"
  systemctl stop sysd-probe-root.service >/dev/null 2>&1 || true
  systemctl reset-failed sysd-probe-root.service >/dev/null 2>&1 || true
}
cat > "$unit_root_probe" <<EOF
[Unit]
Description=sysdhardener root probe
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -B /etc/sysd-probe-root.py
UMask=0000
StandardOutput=journal
EOF

run_nonroot_unit() {
  local hardened=$1
  mkdir -p "${unit_nonroot_probe}.d"
  if [[ $hardened == 1 ]]; then
    cp "$work/out/hardening.conf" "${unit_nonroot_probe}.d/50-hardening.conf"
  else
    rm -f "${unit_nonroot_probe}.d/50-hardening.conf"
  fi
  systemctl daemon-reload
  : > /dev/null
  systemctl start sysd-probe-nonroot.service
  journalctl -u sysd-probe-nonroot.service -o cat --no-pager | grep '^PROBE_JSON=' | tail -1
  systemctl stop sysd-probe-nonroot.service >/dev/null 2>&1 || true
  systemctl reset-failed sysd-probe-nonroot.service >/dev/null 2>&1 || true
}
cat > "$unit_nonroot_probe" <<EOF
[Unit]
Description=sysdhardener nonroot probe
[Service]
Type=oneshot
User=nobody
ExecStart=/usr/bin/python3 -B /etc/sysd-probe-nonroot.py
StandardOutput=journal
EOF

echo "=== baseline root probe ==="
baseline_root=$(run_root_unit 0)
echo "$baseline_root"
echo "=== protected root probe ==="
protected_root=$(run_root_unit 1)
echo "$protected_root"
echo "=== baseline nonroot probe ==="
baseline_nr=$(run_nonroot_unit 0)
echo "$baseline_nr"
echo "=== protected nonroot probe ==="
protected_nr=$(run_nonroot_unit 1)
echo "$protected_nr"

python3 - "$baseline_root" "$protected_root" "$baseline_nr" "$protected_nr" <<'PY'
import json, sys
base = json.loads(sys.argv[1].splitlines()[0])
prot = json.loads(sys.argv[2].splitlines()[0])
base_tmp_visible = sys.argv[1].splitlines()[1].endswith("yes")
prot_tmp_visible = sys.argv[2].splitlines()[1].endswith("yes")
base_nr = json.loads(sys.argv[3].split("PROBE_JSON=",1)[1])
prot_nr = json.loads(sys.argv[4].split("PROBE_JSON=",1)[1])
checks = []
def check(name, cond):
    checks.append((name, bool(cond)))
    print(f"{name}={'PASS' if cond else 'FAIL'}")
check("baseline_hostname_succeeds", base["hostname"][1])
check("protected_hostname_blocked", not prot["hostname"][1])
check("baseline_clock_succeeds", base["clock"][1])
check("protected_clock_blocked", not prot["clock"][1])
check("baseline_syslog_succeeds", base["syslog"][1])
check("protected_syslog_blocked", not prot["syslog"][1])
check("baseline_init_module_not_eperm", not base["init_module"][1] and base["init_module"][2] != 1)
check("protected_init_module_blocked", not prot["init_module"][1])
check("baseline_proc_sys_write_succeeds", base["proc_sys_write"][1])
check("protected_proc_sys_write_blocked", not prot["proc_sys_write"][1])
check("baseline_kmsg_exists", base["kmsg_exists"])
check("protected_kmsg_hidden", not prot["kmsg_exists"])
check("baseline_etc_app_write_succeeds", base["etc_app_write"][1])
check("protected_readonly_path_write_blocked", not prot["etc_app_write"][1])
check("baseline_umask_mode_0666", base["umask"][1] and base["umask"][3] == "0o666")
check("protected_umask_mode_0644", prot["umask"][1] and prot["umask"][3] == "0o644")
check("baseline_tmp_visible_on_host", base["tmp_write"][1] and base_tmp_visible)
check("protected_tmp_private", prot["tmp_write"][1] and not prot_tmp_visible)
check("baseline_proc_cpuinfo_readable", base_nr["proc_cpuinfo"][0])
check("protected_proc_cpuinfo_hidden", not prot_nr["proc_cpuinfo"][0])
check("baseline_proc_pid1_readable", base_nr["proc_pid1_status"][0])
check("protected_proc_pid1_hidden", not prot_nr["proc_pid1_status"][0])
check("protected_proc_self_readable", prot_nr["proc_self_status"][0])
if not all(ok for _, ok in checks):
    raise SystemExit(1)
print("VM_NEW_DIRECTIVES=PASS")
PY
