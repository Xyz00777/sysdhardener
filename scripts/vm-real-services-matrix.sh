#!/usr/bin/env bash
# scripts/vm-real-services-matrix.sh
#
# Disposable-VM qualification matrix using real service binaries:
# nginx (requests, reload, log rotation, shutdown), redis (systemd
# unit + attach), sshd (real SSH handshake), and systemd socket/timer
# activation with audit trigger discovery. Multi-window captures are
# merged and replayed through the normal analysis/report commands.
#
# Run as root inside a disposable systemd VM with nginx, redis-server,
# redis-tools, openssh-server, python3, curl, iproute2, and systemd tools:
#
#   sudo bash scripts/vm-real-services-matrix.sh --disposable-vm /abs/path/sysdhardener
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
for tool in nginx redis-server redis-cli sshd ssh ssh-keygen python3 curl ss systemctl systemd-analyze timeout; do
  command -v "$tool" >/dev/null
done

umask 077
work=$(mktemp -d /run/sysd-real-services.XXXXXXXX)
chmod 0755 "$work"
fixtures="$work/fixtures"
results="$work/results.tsv"
prefix="sysdreal$$"
testuser=""
unit_root=/run/systemd/system
mkdir -p "$fixtures" "$work/assets"
chmod 0755 "$work/assets"

suite=""
phase=""
printf 'suite\tphase\tcheck\tresult\n' > "$results"
check() {
  local name=$1
  shift
  if "$@"; then
    printf '%s\t%s\t%s\tPASS\n' "$suite" "$phase" "$name" | tee -a "$results"
  else
    printf '%s\t%s\t%s\tFAIL\n' "$suite" "$phase" "$name" | tee -a "$results"
    return 1
  fi
}

cleanup() {
  local status=$? unit
  trap - EXIT
  for unit in "$prefix-nginx.service" "$prefix-redis.service" \
      "$prefix-activate.service" "$prefix-activate.socket" \
      "$prefix-timer.service" "$prefix-timer.timer"; do
    systemctl stop "$unit" 2>/dev/null || true
    systemctl reset-failed "$unit" 2>/dev/null || true
    rm -f "$unit_root/$unit" "$unit_root/$unit.d/50-matrix.conf" 2>/dev/null || true
    rmdir "$unit_root/$unit.d" 2>/dev/null || true
  done
  systemctl daemon-reload 2>/dev/null || true
  rm -rf "$work/sshd" "$work/assets" 2>/dev/null || true
  rm -f "$work/activated.sock" 2>/dev/null || true
  if [[ -n $testuser ]]; then
    userdel -r "$testuser" 2>/dev/null || true
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

{
  uname -r
  systemctl --version | head -n1
  nginx -v 2>&1
  redis-server --version
  sshd -V 2>&1 || true
  python3 --version
  sha256sum "$binary"
} > "$work/environment.txt"
printf 'Evidence: %s\n' "$work"

write_nginx_conf() {
  local dir=$1 port=$2
  mkdir -p "$dir/html" "$dir/tmp"
  chmod 0755 "$dir" "$dir/html"
  printf 'nginx-ok\n' > "$dir/html/index.html"
  chmod 0644 "$dir/html/index.html"
  for sub in body proxy fastcgi uwsgi scgi; do
    mkdir -p "$dir/tmp/$sub"
    chmod 0777 "$dir/tmp" "$dir/tmp/$sub"
  done
  cat > "$dir/nginx.conf" <<EOF
user www-data;
worker_processes 1;
pid $dir/nginx.pid;
error_log $dir/error.log info;
events { worker_connections 64; }
http {
  access_log $dir/access.log;
  client_body_temp_path $dir/tmp/body;
  proxy_temp_path $dir/tmp/proxy;
  fastcgi_temp_path $dir/tmp/fastcgi;
  uwsgi_temp_path $dir/tmp/uwsgi;
  scgi_temp_path $dir/tmp/scgi;
  server {
    listen 127.0.0.1:$port;
    root $dir/html;
    index index.html;
  }
}
EOF
}

drive_nginx() {
  local dir=$1 port=$2 scenario=$3 attempt pid
  local log="$work/driver-nginx-$scenario.log"
  echo "wait ready" >>"$log"
  for ((attempt = 0; attempt < 50; attempt++)); do
    if curl -fsS --noproxy '*' --max-time 1 "http://127.0.0.1:$port/" >/dev/null 2>&1; then
      break
    fi
    sleep 0.1
  done
  echo "normal requests" >>"$log"
  for _ in 1 2 3; do
    [[ $(curl -fsS --noproxy '*' --max-time 1 "http://127.0.0.1:$port/") == nginx-ok ]]
  done
  pid=$(cat "$dir/nginx.pid")
  echo "pid=$pid" >>"$log"
  if [[ $scenario == maintenance ]]; then
    echo "reload" >>"$log"
    kill -HUP "$pid"
    sleep 0.5
    for _ in 1 2 3; do
      [[ $(curl -fsS --noproxy '*' --max-time 1 "http://127.0.0.1:$port/") == nginx-ok ]]
    done
  fi
  echo "rotate" >>"$log"
  mv "$dir/access.log" "$dir/access.log.1"
  kill -USR1 "$pid"
  sleep 0.2
  echo "post-rotate request" >>"$log"
  [[ $(curl -fsS --noproxy '*' --max-time 1 "http://127.0.0.1:$port/") == nginx-ok ]]
  [[ -s $dir/access.log.1 && -s $dir/access.log ]]
  echo "term" >>"$log"
  kill -TERM "$pid"
  for ((attempt = 0; attempt < 50; attempt++)); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  echo "done" >>"$log"
}

capture_nginx() {
  local scenario=$1 port=$2 dir="$work/nginx-$1" out="$work/observe-nginx-$1"
  local fixture="$fixtures/nginx-$scenario.json" rc
  mkdir -p "$dir" "$out"
  write_nginx_conf "$dir" "$port"
  ( drive_nginx "$dir" "$port" "$scenario" ) >"$work/driver-nginx-$scenario.log" 2>&1 &
  local driver_pid=$!
  set +e
  "$binary" observe --target-systemd-version "$host_major" --scenario "$scenario" \
    --target-uid 0 --target-gid 0 --duration-ms 15000 --capture-fixture "$fixture" --no-detailed --no-concise \
    --output-dir "$out" -- /usr/sbin/nginx -c "$dir/nginx.conf" -g 'daemon off;' \
    >"$out/observe.log" 2>&1
  rc=$?
  set +e
  wait "$driver_pid"
  local driver_rc=$?
  set -e
  if [[ $driver_rc -ne 0 ]]; then
    cat "$work/driver-nginx-$scenario.log" >&2
    return 1
  fi
  if [[ $rc -ne 0 ]]; then
    cat "$work/driver-nginx-$scenario.log" "$out/observe.log" >&2
    return 1
  fi
  python3 - "$fixture" "$scenario" <<'PY'
import json, sys
fixture = json.load(open(sys.argv[1]))
assert fixture["scenario"] == sys.argv[2], fixture.get("scenario")
assert "nginx" in (fixture.get("executable") or ""), fixture.get("executable")
events = fixture["events"]
assert events, "empty nginx fixture"
assert any(e["address_family"] == "inet" for e in events), "no inet events"
assert any(e["address_family"] == "fs" or "path=" in e["args"] for e in events), "no fs evidence"
assert any(e.get("pid") for e in events), "no pid attribution"
assert any(e.get("cgroup") for e in events), "no cgroup attribution"
PY
}

suite=nginx; phase=normal
capture_nginx normal 18181
check capture_fixture test -s "$fixtures/nginx-normal.json"
check request_reload_rotate_ok test -s "$work/nginx-normal/access.log.1"
"$binary" explain --target-systemd-version "$host_major" --json "$fixtures/nginx-normal.json" \
  > "$work/explain-nginx-normal.json"
python3 - "$work/explain-nginx-normal.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
domains = {d["domain"]: d for d in report["workload_coverage"]["domains"]}
assert domains["address_families"]["activity"] == "exercised", domains
assert domains["filesystem"]["activity"] == "exercised", domains
assert domains["process_tree"]["activity"] == "exercised", domains
PY
check explain_workload_coverage test -s "$work/explain-nginx-normal.json"

suite=nginx; phase=maintenance
capture_nginx maintenance 18182
check capture_fixture test -s "$fixtures/nginx-maintenance.json"
"$binary" merge-fixtures --output "$fixtures/nginx-merged.json" \
  "$fixtures/nginx-normal.json" "$fixtures/nginx-maintenance.json"
check merge_two_windows test -s "$fixtures/nginx-merged.json"
"$binary" explain --target-systemd-version "$host_major" --json "$fixtures/nginx-merged.json" \
  > "$work/explain-nginx-merged.json"
python3 - "$work/explain-nginx-merged.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
workload = report["workload_coverage"]
assert workload["windows_evaluated"] >= 2, workload
assert {"normal", "maintenance"} <= set(workload["scenarios"]), workload["scenarios"]
PY
check merged_provenance_and_scenarios test -s "$work/explain-nginx-merged.json"
"$binary" analyze-fixture --target-systemd-version "$host_major" \
  --output-dir "$work/replay-nginx-merged" --json "$work/replay-nginx-merged.json" \
  "$fixtures/nginx-merged.json" > "$work/replay-nginx-merged.log" 2>&1
check replay_merged test -s "$work/replay-nginx-merged.json"
"$binary" report "$fixtures/nginx-merged.json" --format markdown \
  > "$work/report-nginx-merged.md"
grep -q '^## Workload coverage$' "$work/report-nginx-merged.md"
check report_workload_section grep -q 'nginx' "$work/report-nginx-merged.md"

suite=redis; phase=normal
unit_root_redis="$unit_root/$prefix-redis.service"
rdir="$work/redis"
mkdir -p "$rdir"
cat > "$unit_root_redis" <<EOF
[Unit]
Description=sysdhardener real redis service
[Service]
Type=simple
ExecStart=/usr/bin/redis-server --bind 127.0.0.1 --port 18183 --dir $rdir --save '' --appendonly no --supervised no --logfile $rdir/redis.log
RuntimeMaxSec=30s
TimeoutStartSec=5s
TimeoutStopSec=5s
EOF
systemctl daemon-reload
systemctl start "$prefix-redis.service"
for _ in $(seq 1 50); do
  [[ $(timeout 1 redis-cli -h 127.0.0.1 -p 18183 --raw PING 2>/dev/null) == PONG ]] && break
  sleep 0.1
done
pid=$(systemctl show -p MainPID --value "$prefix-redis.service")
[[ -n $pid && $pid != 0 ]]
(
  sleep 0.3
  for i in 1 2 3 4 5 6; do
    [[ $(timeout 1 redis-cli -h 127.0.0.1 -p 18183 --raw SET "k$i" "v$i") == OK ]]
    [[ $(timeout 1 redis-cli -h 127.0.0.1 -p 18183 --raw GET "k$i") == "v$i" ]]
  done
  timeout 2 redis-cli -h 127.0.0.1 -p 18183 SAVE >/dev/null
) > "$work/driver-redis.log" 2>&1 &
driver_pid=$!
set +e
"$binary" attach "$pid" --target-systemd-version "$host_major" --scenario normal \
  --duration-ms 4000 --capture-fixture "$fixtures/redis-normal.json" \
  --target-uid 0 --target-gid 0 --no-detailed --no-concise \
  --output-dir "$work/attach-redis" --json "$work/attach-redis.json" \
  > "$work/attach-redis.log" 2>&1
rc=$?
set -e
wait "$driver_pid"
[[ $rc -eq 0 ]] || { cat "$work/attach-redis.log" >&2; exit 1; }
systemctl stop "$prefix-redis.service"
python3 - "$fixtures/redis-normal.json" "$work/attach-redis.json" <<'PY'
import json, sys
fixture = json.load(open(sys.argv[1]))
assert fixture["scenario"] == "normal", fixture.get("scenario")
assert "redis" in (fixture.get("executable") or ""), fixture.get("executable")
events = fixture["events"]
assert events, "empty redis fixture"
assert any(e["address_family"] == "inet" for e in events), "no redis inet events"
report = json.load(open(sys.argv[2]))
assert report["execution_context"] == "attach_observed", report["execution_context"]
PY
check attach_systemd_redis test -s "$fixtures/redis-normal.json"
check attach_report_context test -s "$work/attach-redis.json"
"$binary" audit --unit "$prefix-redis.service" --unit-dir /run/systemd/system --offline --json \
  > "$work/audit-redis.json"
python3 - "$work/audit-redis.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
assert report["unit"].endswith("-redis.service"), report["unit"]
assert len(report["assessments"]) == 8, len(report["assessments"])
PY
check audit_real_unit test -s "$work/audit-redis.json"

suite=sshd; phase=normal
ssh_dir="$work/sshd"
testuser="sysdtest$$"
useradd -m -s /bin/bash -p '*' "$testuser"
mkdir -p "$ssh_dir" /run/sshd
ssh-keygen -q -t ed25519 -N '' -f "$ssh_dir/host_key"
ssh-keygen -q -t ed25519 -N '' -f "$ssh_dir/client_key"
cp "$ssh_dir/client_key.pub" "$ssh_dir/authorized_keys"
chmod 0755 "$ssh_dir"
chmod 0600 "$ssh_dir/host_key" "$ssh_dir/client_key"
chmod 0644 "$ssh_dir/authorized_keys"
cat > "$ssh_dir/sshd_config" <<EOF
Port 18184
ListenAddress 127.0.0.1
HostKey $ssh_dir/host_key
PidFile $ssh_dir/sshd.pid
AuthorizedKeysFile $ssh_dir/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PermitRootLogin no
StrictModes no
LogLevel VERBOSE
EOF
cat > "$work/driver-sshd.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
for ((attempt = 0; attempt < 50; attempt++)); do
  if ss -H -ltn "sport = :18184" | grep -q .; then break; fi
  sleep 0.1
done
ssh -i "$ssh_dir/client_key" -p 18184 -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=2 \
  $testuser@127.0.0.1 true
kill -TERM "\$(cat "$ssh_dir/sshd.pid")"
EOF
chmod 0700 "$work/driver-sshd.sh"
"$work/driver-sshd.sh" > "$work/driver-sshd.log" 2>&1 &
driver_pid=$!
set +e
"$binary" observe --target-systemd-version "$host_major" --scenario normal \
  --duration-ms 15000 --capture-fixture "$fixtures/sshd-normal.json" \
  --no-detailed --no-concise --output-dir "$work/observe-sshd" \
  -- /usr/sbin/sshd -D -f "$ssh_dir/sshd_config" -E "$ssh_dir/sshd.log" \
  > "$work/observe-sshd.log" 2>&1
rc=$?
set -e
wait "$driver_pid" || { cat "$work/driver-sshd.log" >&2; exit 1; }
[[ $rc -eq 0 ]] || { cat "$work/observe-sshd.log" >&2; exit 1; }
python3 - "$fixtures/sshd-normal.json" <<'PY'
import json, sys
fixture = json.load(open(sys.argv[1]))
assert "sshd" in (fixture.get("executable") or ""), fixture.get("executable")
events = fixture["events"]
assert events, "empty sshd fixture"
assert any(e["address_family"] == "inet" for e in events), "no sshd inet events"
assert any(e["address_family"] == "fs" or "path=" in e["args"] for e in events), "no sshd fs evidence"
PY
check sshd_handshake_capture test -s "$fixtures/sshd-normal.json"

suite=activation; phase=socket
cat > "$work/assets/socket-activated.py" <<'PY'
import socket
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM, fileno=3)
conn, _ = sock.accept()
data = conn.recv(64)
response = b"ok:" + data
conn.sendall(response)
print(response.decode(), flush=True)
conn.close()
sock.close()
PY
chmod 0644 "$work/assets/socket-activated.py"
service="$prefix-activate.service"
socket_unit="$prefix-activate.socket"
cat > "$unit_root/$service" <<EOF
[Service]
Type=simple
ExecStart=/usr/bin/python3 $work/assets/socket-activated.py
StandardOutput=append:$work/socket-service.log
EOF
cat > "$unit_root/$socket_unit" <<EOF
[Unit]
Description=sysdhardener real socket activation probe
[Socket]
ListenStream=$work/activated.sock
SocketMode=0660
Accept=no
EOF
systemctl daemon-reload
systemctl start "$socket_unit"
python3 - "$work/activated.sock" <<'PY'
import socket, sys, time
for _ in range(50):
    try:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(2)
        s.connect(sys.argv[1])
        break
    except OSError:
        time.sleep(0.1)
else:
    raise SystemExit("socket did not become connectable")
s.sendall(b"ping")
assert s.recv(64) == b"ok:ping"
s.close()
PY
sleep 0.3
"$binary" audit --unit "$service" --unit-dir /run/systemd/system --offline --json \
  > "$work/audit-socket-service.json"
"$binary" audit --unit "$socket_unit" --unit-dir /run/systemd/system --offline --json \
  > "$work/audit-socket-unit.json"
python3 - "$work/audit-socket-service.json" "$work/audit-socket-unit.json" "$socket_unit" "$work/activated.sock" <<'PY'
import json, sys
for path in [sys.argv[1], sys.argv[2]]:
    report = json.load(open(path))
    matches = [t for t in report["triggers"] if t["unit"] == sys.argv[3]]
    assert matches, report["triggers"]
    values = [s["value"] for s in matches[0]["settings"] if s["directive"] == "ListenStream"]
    assert sys.argv[4] in values, values
report = json.load(open(sys.argv[2]))
assert report["requested_unit"] == sys.argv[3], report["requested_unit"]
assert report["unit"].endswith("-activate.service"), report["unit"]
PY
check socket_activation_served grep -q '^ok:ping$' "$work/socket-service.log"
check socket_trigger_audit test -s "$work/audit-socket-unit.json"
systemctl stop "$socket_unit" "$service" || true

suite=activation; phase=timer
timer_service="$prefix-timer.service"
timer_unit="$prefix-timer.timer"
cat > "$unit_root/$timer_service" <<EOF
[Service]
Type=oneshot
ExecStart=/usr/bin/touch $work/timer-fired
EOF
cat > "$unit_root/$timer_unit" <<EOF
[Unit]
Description=sysdhardener real timer activation probe
[Timer]
OnActiveSec=1s
AccuracySec=100ms
Unit=$timer_service
EOF
systemctl daemon-reload
systemctl start "$timer_unit"
for _ in $(seq 1 60); do
  [[ -e $work/timer-fired ]] && break
  sleep 0.1
done
"$binary" audit --unit "$timer_service" --unit-dir /run/systemd/system --offline --json \
  > "$work/audit-timer-service.json"
"$binary" audit --unit "$timer_unit" --unit-dir /run/systemd/system --offline --json \
  > "$work/audit-timer-unit.json"
python3 - "$work/audit-timer-service.json" "$work/audit-timer-unit.json" "$timer_unit" <<'PY'
import json, sys
for path in [sys.argv[1], sys.argv[2]]:
    report = json.load(open(path))
    matches = [t for t in report["triggers"] if t["unit"] == sys.argv[3]]
    assert matches, report["triggers"]
    assert any(s["directive"] == "OnActiveSec" for s in matches[0]["settings"]), matches[0]["settings"]
report = json.load(open(sys.argv[2]))
assert report["requested_unit"] == sys.argv[3], report["requested_unit"]
assert report["unit"].endswith("-timer.service"), report["unit"]
PY
check timer_fired test -e "$work/timer-fired"
check timer_trigger_audit test -s "$work/audit-timer-unit.json"

echo "VM_REAL_SERVICES=PASS"
printf 'Matrix passed: %s\n' "$results"
