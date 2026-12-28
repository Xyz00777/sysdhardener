#!/usr/bin/env bash
# scripts/vm-endpoint-fstype-matrix.sh
#
# Disposable-VM behavioral matrix for IP endpoint, private-network, and
# filesystem-type restrictions. Run as root inside a disposable systemd VM:
#
#   sudo bash scripts/vm-endpoint-fstype-matrix.sh --disposable-vm /absolute/path/to/sysdhardener
#
# Generates drop-ins from endpoint/filesystem-type fixtures, verifies them
# with systemd-analyze verify, and compares baseline vs protected transient
# units for IPAddressAllow/Deny, PrivateNetwork, and RestrictFileSystems.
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
work=/run/sysd-v080-probes
unit_root=/run/systemd/system
unit="$unit_root/sysd-v080-probe.service"
server_pid=""
cleanup() {
  local status=$?
  trap - EXIT
  [[ -n $server_pid ]] && kill "$server_pid" 2>/dev/null || true
  systemctl stop sysd-v080-probe.service 2>/dev/null || true
  systemctl reset-failed sysd-v080-probe.service 2>/dev/null || true
  rm -f "$unit" "${unit}.d/50-hardening.conf" /etc/sysd-v080-probe.py /tmp/vm-v080-net-server.py /tmp/vm-v080-net-server.pid || true
  rmdir "${unit}.d" 2>/dev/null || true
  systemctl daemon-reload 2>/dev/null || true
  rm -rf "$work" /var/lib/sysd-probe /tmp/sysd-probe || true
  exit "$status"
}
trap cleanup EXIT
install -d -m 0755 "$work" /var/lib/sysd-probe
printf 'input-data\n' > /var/lib/sysd-probe/input
chmod 0644 /var/lib/sysd-probe/input

cat > /tmp/vm-v080-net-server.py <<'PY'
import socket, threading, time
addrs = [("127.0.0.1", 18080), ("127.0.0.2", 18080), ("::1", 18081)]
socks = []
for host, port in addrs:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(8)
    socks.append(sock)
def serve(sock):
    while True:
        try:
            conn, _ = sock.accept()
            conn.close()
        except OSError:
            break
for sock in socks:
    threading.Thread(target=serve, args=(sock,), daemon=True).start()
while True:
    time.sleep(1)
PY
python3 /tmp/vm-v080-net-server.py >/tmp/vm-v080-net-server.log 2>&1 &
server_pid=$!
sleep 0.5

cat > "$work/net.json" <<'JSON'
{"schema_version":2,"fixture_id":"net-endpoint","first_timestamp_unix_ms":1700000000000,"last_timestamp_unix_ms":1700000002000,"coverage":"complete","seen_events":3,"dropped_events":0,"truncated":false,"events":[
 {"source_id":"SRC-12","event_id":"e1","timestamp_unix_ms":1700000000000,"address_family":"inet","outcome":"success","args":"socket family=inet ret=3 type=stream"},
 {"source_id":"SRC-12","event_id":"e2","timestamp_unix_ms":1700000001000,"address_family":"inet6","outcome":"success","args":"socket family=inet6 ret=4 type=stream"},
 {"source_id":"SRC-12","event_id":"e3","timestamp_unix_ms":1700000002000,"address_family":"inet","outcome":"success","args":"connect family=inet ret=0 endpoint=127.0.0.1:18080"}]}
JSON
cat > "$work/privnet.json" <<'JSON'
{"schema_version":2,"fixture_id":"privnet","first_timestamp_unix_ms":1700000000000,"last_timestamp_unix_ms":1700000001000,"coverage":"complete","seen_events":1,"dropped_events":0,"truncated":false,"events":[
 {"source_id":"SRC-12","event_id":"e1","timestamp_unix_ms":1700000000000,"address_family":"capability","outcome":"success","args":"chmod family=capability ret=0 mode=644"}]}
JSON
cat > "$work/fstype.json" <<'JSON'
{"schema_version":2,"fixture_id":"fstype","first_timestamp_unix_ms":1700000000000,"last_timestamp_unix_ms":1700000004000,"coverage":"complete","seen_events":4,"dropped_events":0,"truncated":false,"events":[
 {"source_id":"SRC-12","event_id":"e1","timestamp_unix_ms":1700000000000,"address_family":"fs","outcome":"success","args":"openat family=fs ret=3 path=/var/lib/sysd-probe/input write=false fstype=ext4 umask=0022"},
 {"source_id":"SRC-12","event_id":"e2","timestamp_unix_ms":1700000001000,"address_family":"fs","outcome":"success","args":"openat family=fs ret=3 path=/proc/self/status write=false fstype=proc umask=0022"},
 {"source_id":"SRC-12","event_id":"e3","timestamp_unix_ms":1700000002000,"address_family":"fs","outcome":"success","args":"openat family=fs ret=3 path=/tmp/sysd-probe write=true fstype=tmpfs umask=0022"},
 {"source_id":"SRC-12","event_id":"e4","timestamp_unix_ms":1700000003000,"address_family":"fs","outcome":"success","args":"openat family=fs ret=3 path=/dev/null write=false fstype=devtmpfs umask=0022"}]}
JSON

for name in net privnet fstype; do
  "$binary" analyze-fixture --target-systemd-version "$host_major" --emit-config --output-dir "$work/out-$name" --json "$work/out-$name/report.json" "$work/$name.json"
  echo "=== $name drop-in selected directives ==="
  grep -E '^(IPAddressAllow|IPAddressDeny|PrivateNetwork|RestrictFileSystems)=' "$work/out-$name/hardening.conf" || true
done
grep -qx 'IPAddressAllow=127.0.0.1' "$work/out-net/hardening.conf"
grep -qx 'IPAddressDeny=any' "$work/out-net/hardening.conf"
grep -qx 'PrivateNetwork=yes' "$work/out-privnet/hardening.conf"
grep -qx 'RestrictFileSystems=devtmpfs ext4 proc tmpfs' "$work/out-fstype/hardening.conf"

echo "=== systemd-analyze verify ==="
minimal="$work/minimal.service"
cat > "$minimal" <<EOF
[Unit]
Description=sysdhardener v080 verify
[Service]
ExecStart=/run/current-system/sw/bin/true
EOF
if [[ ! -x /run/current-system/sw/bin/true ]]; then sed -i "s#ExecStart=.*#ExecStart=$(command -v true)#" "$minimal"; fi
mkdir -p "$minimal.service.d"
for name in net privnet fstype; do
  cp "$work/out-$name/hardening.conf" "$minimal.service.d/override.conf"
  systemd-analyze verify --man=no "$minimal" >/dev/null
  echo "verify_$name=PASS"
done

cat > /etc/sysd-v080-probe.py <<'PY'
import errno, json, os, socket, sys
def connect(host, port):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(2)
        sock.connect((host, port))
        return [True, 0]
    except OSError as exc:
        return [False, exc.errno]
    finally:
        try:
            sock.close()
        except Exception:
            pass
def read_file(path):
    try:
        with open(path, "rb") as fh:
            fh.read(32)
        return [True, 0]
    except OSError as exc:
        return [False, exc.errno]
mode = sys.argv[1]
if mode == "net":
    res = {
        "loopback_allowed": connect("127.0.0.1", 18080),
        "other_loopback": connect("127.0.0.2", 18080),
        "ipv6_loopback": connect("::1", 18081),
    }
elif mode == "privnet":
    res = {
        "net_ns": os.readlink("/proc/self/ns/net"),
        "host_connect": connect("127.0.0.1", 18080),
    }
else:
    res = {
        "ext4_read": read_file("/var/lib/sysd-probe/input"),
        "proc_self_read": read_file("/proc/self/status"),
        "dev_null_read": read_file("/dev/null"),
        "sysfs_read": read_file("/sys/kernel/uevent_seqnum"),
    }
print("PROBE_JSON=" + json.dumps(res, sort_keys=True))
PY
chmod 0644 /etc/sysd-v080-probe.py
host_net_ns=$(readlink /proc/self/ns/net)

run_probe() {
  local mode=$1
  local dropin=$2
  mkdir -p "${unit}.d"
  cat > "$unit" <<EOF
[Unit]
Description=sysdhardener v080 probe
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -B /etc/sysd-v080-probe.py $mode
StandardOutput=journal
EOF
  if [[ -n $dropin ]]; then cp "$dropin" "${unit}.d/50-hardening.conf"; else rm -f "${unit}.d/50-hardening.conf"; fi
  systemctl daemon-reload
  systemctl start sysd-v080-probe.service
  journalctl -u sysd-v080-probe.service -o cat --no-pager | grep '^PROBE_JSON=' | tail -1
  systemctl stop sysd-v080-probe.service >/dev/null 2>&1 || true
  systemctl reset-failed sysd-v080-probe.service >/dev/null 2>&1 || true
}
get_json() { python3 -c 'import sys; print(sys.argv[1].split("PROBE_JSON=",1)[1])' "$1"; }

echo "=== net baseline ==="; base_net=$(run_probe net ""); echo "$base_net"
echo "=== net protected ==="; prot_net=$(run_probe net "$work/out-net/hardening.conf"); echo "$prot_net"
echo "=== privnet baseline ==="; base_priv=$(run_probe privnet ""); echo "$base_priv"
echo "=== privnet protected ==="; prot_priv=$(run_probe privnet "$work/out-privnet/hardening.conf"); echo "$prot_priv"
echo "=== fstype baseline ==="; base_fs=$(run_probe fstype ""); echo "$base_fs"
echo "=== fstype protected ==="; prot_fs=$(run_probe fstype "$work/out-fstype/hardening.conf"); echo "$prot_fs"

python3 - "$base_net" "$prot_net" "$base_priv" "$prot_priv" "$host_net_ns" "$base_fs" "$prot_fs" <<'PY'
import json, sys
bnet = json.loads(sys.argv[1].split("PROBE_JSON=",1)[1])
pnet = json.loads(sys.argv[2].split("PROBE_JSON=",1)[1])
bpriv = json.loads(sys.argv[3].split("PROBE_JSON=",1)[1])
ppriv = json.loads(sys.argv[4].split("PROBE_JSON=",1)[1])
host_ns = sys.argv[5]
bfs = json.loads(sys.argv[6].split("PROBE_JSON=",1)[1])
pfs = json.loads(sys.argv[7].split("PROBE_JSON=",1)[1])
checks = []
def check(name, cond):
    checks.append((name, bool(cond)))
    print(f"{name}={'PASS' if cond else 'FAIL'}")
check("baseline_loopback_allowed", bnet["loopback_allowed"][0])
check("baseline_other_loopback_allowed", bnet["other_loopback"][0])
check("baseline_ipv6_loopback_allowed", bnet["ipv6_loopback"][0])
check("protected_allowed_loopback_works", pnet["loopback_allowed"][0])
check("protected_other_loopback_denied", not pnet["other_loopback"][0])
check("protected_ipv6_loopback_denied", not pnet["ipv6_loopback"][0])
check("baseline_net_ns_is_host", bpriv["net_ns"] == host_ns)
check("baseline_host_connect_works", bpriv["host_connect"][0])
check("protected_net_ns_is_private", ppriv["net_ns"] != host_ns)
check("protected_host_connect_blocked", not ppriv["host_connect"][0])
check("baseline_ext4_readable", bfs["ext4_read"][0])
check("baseline_proc_self_readable", bfs["proc_self_read"][0])
check("baseline_dev_null_readable", bfs["dev_null_read"[0]] if False else bfs["dev_null_read"][0])
check("baseline_sysfs_readable", bfs["sysfs_read"][0])
check("protected_ext4_readable", pfs["ext4_read"][0])
check("protected_proc_self_readable", pfs["proc_self_read"][0])
check("protected_dev_null_readable", pfs["dev_null_read"][0])
check("protected_sysfs_denied", not pfs["sysfs_read"][0])
if not all(ok for _, ok in checks):
    raise SystemExit(1)
print("VM_ENDPOINT_FSTYPE=PASS")
PY
