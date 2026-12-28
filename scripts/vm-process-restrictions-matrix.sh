#!/usr/bin/env bash
# scripts/vm-process-restrictions-matrix.sh
#
# Disposable-VM behavioral matrix for process, namespace, memory, and IPC
# restrictions. Run as root inside a disposable systemd VM:
#
#   sudo bash scripts/vm-process-restrictions-matrix.sh --disposable-vm /absolute/path/to/sysdhardener
#
# Generates a drop-in from safe-argument evidence, checks it with
# systemd-analyze verify, then compares baseline and protected transient units
# for each new directive. Cleans up its units and probe assets on exit.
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
work=/run/sysd-proc-probes
unit_root=/run/systemd/system
unit_root_probe="$unit_root/sysd-proc-root.service"
unit_ipc_probe="$unit_root/sysd-proc-ipc.service"

cleanup() {
  local status=$?
  trap - EXIT
  for unit in sysd-proc-root.service sysd-proc-ipc.service; do
    systemctl stop "$unit" 2>/dev/null || true
    systemctl reset-failed "$unit" 2>/dev/null || true
    rm -f "$unit_root/$unit" "$unit_root/$unit.d/50-hardening.conf" /run/sysd-proc-mode || true
    rmdir "$unit_root/$unit.d" 2>/dev/null || true
  done
  systemctl daemon-reload 2>/dev/null || true
  rm -f /run/sysd-proc-root-result.json /etc/sysd-proc-root.py /etc/sysd-proc-ipc.py || true
  rm -rf "$work" 2>/dev/null || true
  exit "$status"
}
trap cleanup EXIT
install -d -m 0755 "$work"

cat > "$work/fixture.json" <<'JSON'
{
  "schema_version": 2,
  "fixture_id": "vm-process-restrictions",
  "first_timestamp_unix_ms": 1700000000000,
  "last_timestamp_unix_ms": 1700000004000,
  "coverage": "complete",
  "seen_events": 5,
  "dropped_events": 0,
  "truncated": false,
  "events": [
    {"source_id":"SRC-12","event_id":"e1","timestamp_unix_ms":1700000000000,"address_family":"capability","outcome":"success","args":"unshare family=capability ret=0 flags=0x0"},
    {"source_id":"SRC-12","event_id":"e2","timestamp_unix_ms":1700000001000,"address_family":"capability","outcome":"success","args":"sched_setscheduler family=capability ret=0 policy=0"},
    {"source_id":"SRC-12","event_id":"e3","timestamp_unix_ms":1700000002000,"address_family":"capability","outcome":"success","args":"chmod family=capability ret=0 mode=644"},
    {"source_id":"SRC-12","event_id":"e4","timestamp_unix_ms":1700000003000,"address_family":"capability","outcome":"success","args":"personality family=capability ret=0 persona=0x0"},
    {"source_id":"SRC-12","event_id":"e5","timestamp_unix_ms":1700000004000,"address_family":"capability","outcome":"success","args":"mmap family=capability ret=0 prot=0x5"}
  ]
}
JSON

"$binary" analyze-fixture --target-systemd-version "$host_major" --emit-config --output-dir "$work/out" --json "$work/out/report.json" "$work/fixture.json"
echo "=== generated drop-in (process directives) ==="
grep -E '^(RestrictNamespaces|RestrictRealtime|RestrictSUIDSGID|LockPersonality|MemoryDenyWriteExecute|PrivateIPC|RemoveIPC|PrivateUsers|ProtectKernelModules|ProtectKernelLogs|ProtectClock|ProtectHostname)=' "$work/out/hardening.conf"
for expected in RestrictNamespaces=yes RestrictRealtime=yes RestrictSUIDSGID=yes LockPersonality=yes MemoryDenyWriteExecute=yes PrivateIPC=yes RemoveIPC=yes PrivateUsers=yes ProtectKernelModules=yes ProtectKernelLogs=yes ProtectClock=yes ProtectHostname=yes; do
  grep -qx "$expected" "$work/out/hardening.conf" || { echo "MISSING $expected" >&2; exit 1; }
done

echo "=== systemd-analyze verify ==="
minimal="$work/minimal.service"
cat > "$minimal" <<EOF
[Unit]
Description=sysdhardener process restriction verification
[Service]
ExecStart=/run/current-system/sw/bin/true
EOF
if [[ ! -x /run/current-system/sw/bin/true ]]; then
  sed -i "s#ExecStart=.*#ExecStart=$(command -v true)#" "$minimal"
fi
mkdir -p "$minimal.service.d"
cp "$work/out/hardening.conf" "$minimal.service.d/override.conf"
systemd-analyze verify --man=no "$minimal"
echo "verify=PASS"

cat > /etc/sysd-proc-root.py <<'PY'
import ctypes, errno, json, os, stat
libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.personality.restype = ctypes.c_int
libc.mmap.restype = ctypes.c_void_p
class SchedParam(ctypes.Structure):
    _fields_ = [("sched_priority", ctypes.c_int)]
def cap(name, fn):
    ctypes.set_errno(0)
    try:
        value = fn()
        return [name, True, 0, value]
    except OSError as e:
        return [name, False, e.errno, None]
def unshare_probe():
    rc = libc.unshare(0x40000000)
    if rc != 0: raise OSError(ctypes.get_errno(), "unshare")
    return "ok"
def realtime_probe():
    param = SchedParam(1)
    rc = libc.sched_setscheduler(0, 1, ctypes.byref(param))
    if rc != 0: raise OSError(ctypes.get_errno(), "sched_setscheduler")
    param0 = SchedParam(0)
    libc.sched_setscheduler(0, 0, ctypes.byref(param0))
    return "ok"
def suid_probe():
    path = b"/run/sysd-proc-mode"
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    os.close(fd)
    rc = libc.chmod(path, 0o4755)
    if rc != 0: raise OSError(ctypes.get_errno(), "chmod setuid")
    mode = stat.S_IMODE(os.stat(path).st_mode)
    os.unlink(path)
    return oct(mode)
def safe_mode_probe():
    path = b"/run/sysd-proc-mode"
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    os.close(fd)
    rc = libc.chmod(path, 0o644)
    if rc != 0: raise OSError(ctypes.get_errno(), "chmod safe")
    mode = stat.S_IMODE(os.stat(path).st_mode)
    os.unlink(path)
    return oct(mode)
def personality_query_probe():
    rc = libc.personality(ctypes.c_ulong(0xffffffff))
    if rc < 0: raise OSError(ctypes.get_errno(), "personality query")
    return int(rc)
def personality_set_probe():
    rc = libc.personality(ctypes.c_ulong(0x8))
    if rc < 0: raise OSError(ctypes.get_errno(), "personality set")
    libc.personality(ctypes.c_ulong(0))
    return "ok"
def rwx_probe():
    ptr = libc.mmap(None, 4096, 0x7, 0x22, -1, 0)
    if ptr == ctypes.c_void_p(-1).value:
        raise OSError(ctypes.get_errno(), "mmap rwx")
    libc.munmap(ctypes.c_void_p(ptr), 4096)
    return "ok"
def rw_probe():
    ptr = libc.mmap(None, 4096, 0x3, 0x22, -1, 0)
    if ptr == ctypes.c_void_p(-1).value:
        raise OSError(ctypes.get_errno(), "mmap rw")
    libc.munmap(ctypes.c_void_p(ptr), 4096)
    return "ok"
res = {
    "namespace": cap("namespace", unshare_probe),
    "realtime": cap("realtime", realtime_probe),
    "suid": cap("suid", suid_probe),
    "safe_mode": cap("safe_mode", safe_mode_probe),
    "personality_query": cap("personality_query", personality_query_probe),
    "personality_set": cap("personality_set", personality_set_probe),
    "mmap_rwx": cap("mmap_rwx", rwx_probe),
    "mmap_rw": cap("mmap_rw", rw_probe),
    "ipc_ns": os.readlink("/proc/self/ns/ipc"),
    "user_ns": os.readlink("/proc/self/ns/user"),
}
with open("/run/sysd-proc-root-result.json", "w") as fh:
    json.dump(res, fh)
PY
chmod 0644 /etc/sysd-proc-root.py

cat > /etc/sysd-proc-ipc.py <<'PY'
import ctypes, json
libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.shmget.restype = ctypes.c_int
libc.shmget.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.c_int]
shmid = libc.shmget(0, 4096, 0o600)
print("IPC_SHmid=" + json.dumps({"shmid": int(shmid)}))
PY
chmod 0644 /etc/sysd-proc-ipc.py

host_ipc_ns=$(readlink /proc/self/ns/ipc)
host_user_ns=$(readlink /proc/self/ns/user)

cat > "$unit_root_probe" <<EOF
[Unit]
Description=sysdhardener process root probe
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -B /etc/sysd-proc-root.py
StandardOutput=journal
EOF
run_root() {
  local hardened=$1
  rm -f /run/sysd-proc-root-result.json /run/sysd-proc-mode
  mkdir -p "$unit_root_probe.d"
  if [[ $hardened == 1 ]]; then cp "$work/out/hardening.conf" "$unit_root_probe.d/50-hardening.conf"; else rm -f "$unit_root_probe.d/50-hardening.conf"; fi
  systemctl daemon-reload
  systemctl start sysd-proc-root.service
  python3 -c 'import json; print(json.dumps(json.load(open("/run/sysd-proc-root-result.json")), sort_keys=True))'
  systemctl stop sysd-proc-root.service >/dev/null 2>&1 || true
  systemctl reset-failed sysd-proc-root.service >/dev/null 2>&1 || true
}
echo "=== baseline root probe ==="
base_root=$(run_root 0)
echo "$base_root"
echo "=== protected root probe ==="
prot_root=$(run_root 1)
echo "$prot_root"

# RemoveIPC nonroot check: generated drop-in with PrivateIPC disabled to isolate RemoveIPC
work_dropin="$work/out/hardening-removeipc.conf"
{ cat "$work/out/hardening.conf"; printf '\nPrivateIPC=no\n'; } > "$work_dropin"
cat > "$unit_ipc_probe" <<EOF
[Unit]
Description=sysdhardener ipc probe
[Service]
Type=oneshot
User=nobody
ExecStart=/usr/bin/python3 -B /etc/sysd-proc-ipc.py
StandardOutput=journal
EOF
run_ipc() {
  local hardened=$1
  rm -f /run/sysd-proc-ipc-result
  mkdir -p "${unit_ipc_probe}.d"
  if [[ $hardened == 1 ]]; then cp "$work_dropin" "${unit_ipc_probe}.d/50-hardening.conf"; else rm -f "${unit_ipc_probe}.d/50-hardening.conf"; fi
  systemctl daemon-reload
  journalctl --rotate >/dev/null 2>&1 || true
  systemctl start sysd-proc-ipc.service
  local line
  line=$(journalctl -u sysd-proc-ipc.service -o cat --no-pager | grep '^IPC_SHmid=' | tail -1)
  systemctl stop sysd-proc-ipc.service >/dev/null 2>&1 || true
  systemctl reset-failed sysd-proc-ipc.service >/dev/null 2>&1 || true
  echo "$line"
}
python_ipc_exists() {
  python3 - "$1" <<'PY'
import ctypes, sys
libc = ctypes.CDLL("libc.so.6", use_errno=True)
buf = ctypes.create_string_buffer(256)
rc = libc.shmctl(int(sys.argv[1]), 2, buf)
print("yes" if rc == 0 else "no")
PY
}
python_ipc_remove() {
  python3 - "$1" <<'PY'
import ctypes, sys
libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.shmctl(int(sys.argv[1]), 0, None)
PY
}
get_shmid() { python3 -c 'import json,sys; print(json.loads(sys.argv[1].split("=",1)[1])["shmid"])' "$1"; }
echo "=== baseline RemoveIPC probe (no RemoveIPC) ==="
base_ipc_line=$(run_ipc 0)
echo "$base_ipc_line"
base_shmid=$(get_shmid "$base_ipc_line")
base_exists=$(python_ipc_exists "$base_shmid")
echo "baseline_shm_exists=$base_exists"
python_ipc_remove "$base_shmid"
echo "=== protected RemoveIPC probe ==="
prot_ipc_line=$(run_ipc 1)
echo "$prot_ipc_line"
prot_shmid=$(get_shmid "$prot_ipc_line")
prot_exists=$(python_ipc_exists "$prot_shmid")
echo "protected_shm_exists=$prot_exists"
if [[ $prot_exists == yes ]]; then python_ipc_remove "$prot_shmid"; fi

python3 - "$base_root" "$prot_root" "$host_ipc_ns" "$host_user_ns" "$base_exists" "$prot_exists" <<'PY'
import json, sys
base = json.loads(sys.argv[1])
prot = json.loads(sys.argv[2])
host_ipc_ns = sys.argv[3]
host_user_ns = sys.argv[4]
base_exists = sys.argv[5]
prot_exists = sys.argv[6]
checks = []
def check(name, cond):
    checks.append((name, bool(cond)))
    print(f"{name}={'PASS' if cond else 'FAIL'}")
check("baseline_namespace_succeeds", base["namespace"][1])
check("protected_namespace_blocked", not prot["namespace"][1])
check("baseline_realtime_succeeds", base["realtime"][1])
check("protected_realtime_blocked", not prot["realtime"][1])
check("baseline_setuid_mode_set", base["suid"][1] and base["suid"][3] == "0o4755")
check("protected_setuid_blocked", not prot["suid"][1])
check("baseline_safe_chmod_works", base["safe_mode"][1] and base["safe_mode"][3] == "0o644")
check("protected_safe_chmod_works", prot["safe_mode"][1] and prot["safe_mode"][3] == "0o644")
check("baseline_personality_query_works", base["personality_query"][1])
check("protected_personality_query_blocked", not prot["personality_query"][1])
check("baseline_personality_set_works", base["personality_set"][1])
check("protected_personality_set_blocked", not prot["personality_set"][1])
check("baseline_rwx_mapping_works", base["mmap_rwx"][1])
check("protected_rwx_mapping_blocked", not prot["mmap_rwx"][1])
check("baseline_rw_mapping_works", base["mmap_rw"][1])
check("protected_rw_mapping_works", prot["mmap_rw"][1])
check("baseline_ipc_ns_is_host", base["ipc_ns"] == host_ipc_ns)
check("protected_ipc_ns_is_private", prot["ipc_ns"] != host_ipc_ns)
check("baseline_user_ns_is_host", base["user_ns"] == host_user_ns)
check("protected_user_ns_is_private", prot["user_ns"] != host_user_ns)
check("baseline_shm_persists_after_unit", base_exists == "yes")
check("protected_removeipc_cleans_shm", prot_exists == "no")
if not all(ok for _, ok in checks):
    raise SystemExit(1)
print("VM_PROCESS_RESTRICTIONS=PASS")
PY
