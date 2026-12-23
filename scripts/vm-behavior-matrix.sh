#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 || ${1:-} != --disposable-vm ]]; then
  printf 'Usage: %s --disposable-vm /absolute/path/to/sysdhardener\n' "$0" >&2
  exit 2
fi
if [[ $EUID -ne 0 ]] || ! systemd-detect-virt --vm --quiet; then
  printf 'Run as root inside a disposable systemd VM.\n' >&2
  exit 2
fi
binary=$(realpath -- "$2")
host_major=$(systemctl --version | head -n1 | awk '{print $2}')
[[ -x $binary ]]
for tool in systemd-analyze systemctl redis-server redis-cli python3 curl ss timeout; do
  command -v "$tool" >/dev/null
done

umask 077
work=$(mktemp -d /var/tmp/sysdhardener-matrix.XXXXXXXX)
prefix=${work##*/}
assets=/run/$prefix
RESULTS="$work/results.tsv"
printf 'Evidence: %s\n' "$work"
unit_root=/run/systemd/system
cleanup() {
  local status=$? service unit
  trap - EXIT
  for service in redis http; do
    unit="$prefix-$service.service"
    [[ -f $unit_root/$unit ]] || continue
    systemctl stop "$unit" || status=1
    systemctl reset-failed "$unit" 2>/dev/null || true
    rm -f -- "$unit_root/$unit.d/50-matrix.conf" "$unit_root/$unit" || status=1
    rmdir --ignore-fail-on-non-empty "$unit_root/$unit.d" 2>/dev/null || true
  done
  systemctl daemon-reload || status=1
  if [[ -d $assets ]]; then
    rm -f -- "$assets/socket-probe.py" "$assets/static/index.html" || status=1
    rmdir -- "$assets/static" "$assets" || status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
install -d -m 0755 "$assets" "$assets/static"
cat > "$assets/socket-probe.py" <<'PY'
import errno
import socket

try:
    with socket.socket(socket.AF_UNIX):
        print("probe=allowed")
except OSError as error:
    if error.errno != errno.EAFNOSUPPORT:
        raise
    print("probe=blocked")
PY
chmod 0644 "$assets/socket-probe.py"
printf 'matrix-ok\n' > "$assets/static/index.html"
chmod 0644 "$assets/static/index.html"
{
  uname -r
  systemctl --version
  redis-server --version
  python3 --version
  sha256sum "$binary"
} > "$work/environment.txt"

printf 'service\tphase\tcheck\tresult\n' > "$work/results.tsv"
check() {
  local name=$1
  shift
  if "$@"; then
    printf '%s\t%s\t%s\tPASS\n' "$service" "$phase" "$name" | tee -a "$RESULTS"
  else
    printf '%s\t%s\t%s\tFAIL\n' "$service" "$phase" "$name" | tee -a "$RESULTS"
    return 1
  fi
}

workload() {
  if [[ $service == redis ]]; then
    [[ $(timeout 1 redis-cli -h 127.0.0.1 -p "$port" --raw SET matrix ok) == OK ]] &&
      [[ $(timeout 1 redis-cli -h 127.0.0.1 -p "$port" --raw GET matrix) == ok ]]
  else
    [[ $(curl -fsS --noproxy '*' --max-time 1 "http://127.0.0.1:$port/" 2>/dev/null) == matrix-ok ]]
  fi
}

ready() {
  local attempt
  for ((attempt=0; attempt<30; attempt++)); do
    workload 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

failed_workload() {
  local attempt
  for ((attempt=0; attempt<30; attempt++)); do
    if systemctl is-failed --quiet "$unit"; then
      if workload 2>/dev/null; then
        return 1
      fi
      return 0
    fi
    sleep 0.1
  done
  return 1
}

run_case() {
  local service=$1 port=$2 command=$3 phase=generate expected
  local unit="$prefix-$service.service" out="$work/$service" dropin
  dropin="$unit_root/$unit.d/50-matrix.conf"
  [[ -z $(ss -H -ltn "sport = :$port") ]]
  mkdir -- "$out"
  printf '{"schema_version":1,"fixture_id":"%s","first_timestamp_unix_ms":0,"last_timestamp_unix_ms":0,"coverage":"complete","seen_events":1,"dropped_events":0,"events":[{"source_id":"SRC-12","event_id":"socket","timestamp_unix_ms":0,"address_family":"inet","outcome":"success","args":"IPv4 loopback workload"}]}\n' \
    "$service" > "$out/fixture.json"
  "$binary" analyze-fixture --target-systemd-version "$host_major" --emit-config --output-dir "$out" --json "$out/report.json" "$out/fixture.json" > "$out/analysis.log" 2>&1
  check generated_ipv4_candidate grep -Fxq 'RestrictAddressFamilies=AF_INET' "$out/hardening.conf"
  install -d -- "${dropin%/*}"
  cat > "$unit_root/$unit" <<UNIT
[Service]
Type=exec
DynamicUser=yes
PrivateTmp=yes
RuntimeMaxSec=20s
TimeoutStartSec=5s
TimeoutStopSec=5s
ExecStartPre=/usr/bin/python3 $assets/socket-probe.py
ExecStart=$command
StandardOutput=append:$out/service.log
StandardError=inherit
UNIT
  for phase in baseline hardened fault rollback; do
    expected=allowed
    case $phase in
      hardened)
        expected=blocked
        { printf '[Service]\n'; cat "$out/hardening.conf"; } > "$dropin"
        cp -- "$dropin" "$out/generated.conf"
        ;;
      fault) printf '[Service]\nRestrictAddressFamilies=AF_UNIX\n' > "$dropin" ;;
      rollback) rm -- "$dropin" ;;
    esac
    systemctl daemon-reload
    systemd-analyze verify "$unit_root/$unit" > "$out/$phase.verify.log" 2>&1
    : > "$out/service.log"
    if [[ $phase == fault ]]; then
      systemctl start "$unit" || true
      check workload_failure_detected failed_workload
    else
      systemctl start "$unit"
      check workload ready
    fi
    check "unix_socket_$expected" grep -Fxq "probe=$expected" "$out/service.log"
    systemctl stop "$unit"
    mv -- "$out/service.log" "$out/$phase.service.log"
  done
}

redis=$(command -v redis-server)
python=$(command -v python3)
run_case redis 16379 "$redis --bind 127.0.0.1 --port 16379 --dir /tmp --save '' --appendonly no --supervised no"
run_case http 18080 "$python -m http.server 18080 --bind 127.0.0.1 --directory $assets/static"
printf 'Matrix passed: %s\n' "$work/results.tsv"
