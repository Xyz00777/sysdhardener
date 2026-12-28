#!/usr/bin/env bash
# Qualify service snapshots against a socket-activated service that restarts once.
set -euo pipefail
if [[ $# != 2 || $1 != --disposable-vm || $EUID != 0 ]] || ! systemd-detect-virt --vm --quiet; then
  echo "Run as root in a disposable VM: $0 --disposable-vm /path/to/sysdhardener" >&2
  exit 2
fi
binary=$(realpath -- "$2")
work=$(mktemp -d /run/sysd-monitor-XXXXXX)
name=${work##*/}
unit=/run/systemd/system/$name
cleanup() {
  systemctl stop "$name.socket" "$name.service" 2>/dev/null || true
  rm -f "$unit.service" "$unit.socket"
  systemctl daemon-reload
  rm -rf "$work"
}
trap cleanup EXIT
cat >"$unit.socket" <<EOF
[Socket]
ListenStream=$work/listener
RemoveOnStop=yes
EOF
cat >"$unit.service" <<EOF
[Service]
ExecStart=/usr/bin/python3 $work/workload.py
WorkingDirectory=$work
IOAccounting=yes
Restart=on-failure
RestartSec=200ms
EOF
cat >"$work/workload.py" <<'PY'
import os, pathlib, socket, subprocess, tempfile, time
with subprocess.Popen(["sleep", "30"]) as child:
    with open("members", "a") as out:
        print(os.getpid(), child.pid, file=out)
    if not pathlib.Path("started").exists():
        socket.socket(fileno=3).accept()[0].close()
        pathlib.Path("started").touch()
        time.sleep(3)
        child.terminate()
        raise SystemExit(1)
    # Exercise disk accounting, not just the tmpfs used for the test socket.
    with tempfile.TemporaryFile(dir="/var/tmp") as disk:
        disk.write(b"x" * 1048576)
        disk.flush()
        os.fsync(disk.fileno())
        time.sleep(30)
PY
systemctl daemon-reload
systemctl start "$name.socket"
python3 - "$work/listener" <<'PY'
import socket, sys
with socket.socket(socket.AF_UNIX) as client:
    client.connect(sys.argv[1])
PY
"$binary" monitor --unit "$name.service" --duration 10s --json >"$work/samples.json"
"$binary" monitor --unit "$name.service" --duration 10s --json >"$work/stable.json"
python3 - "$work" <<'PY'
import json, pathlib, sys
work = pathlib.Path(sys.argv[1])
report = json.loads((work / "samples.json").read_text())
samples = report["samples"]
pairs = [line.split() for line in (work / "members").read_text().splitlines()]
assert len(pairs) == 2, pairs
for main, child in pairs:
    assert any({main, child} <= s["members"].keys()
               and s["state"]["main_pid"] == int(main)
               and work.name + ".socket" in s["state"]["triggered_by"].split()
               and s["metrics"]["memory_bytes"] > 0
               and s["metrics"]["tasks"] >= 2 for s in samples), samples
changes = {item for s in samples for item in s["transitions"]}
assert {"invocation", "main_pid", "restart_count"} <= changes, changes
assert any("Numeric limits withheld" in n for n in report["recommendations"])
print("VM_MONITOR=PASS", len(samples), "samples", sorted(changes))
stable = json.loads((work / "stable.json").read_text())
samples = stable["samples"]
assert len(samples) == 10 and all(not s["transitions"] for s in samples)
assert {str(s["state"]["main_pid"]) for s in samples} == {pairs[-1][0]}
gaps = {gap for s in samples for gap in s["gaps"]}
notes = " ".join(stable["recommendations"])
assert all(key in notes for key in ("LimitNOFILE", "CPUQuota", "CPUWeight", "IOWeight", "MemoryHigh"))
if gaps:
    assert "Numeric limits withheld" in notes, notes
else:
    assert max(s["metrics"]["io_write_bytes"] for s in samples) > 0
    peak = max(s["metrics"]["tasks"] for s in samples)
    assert f"TasksMax={max(32, peak * 2)}" in notes, notes
print("VM_STABLE_RESOURCES=PASS", "gaps:", sorted(gaps))
PY
