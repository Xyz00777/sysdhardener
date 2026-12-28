#!/usr/bin/env bash
# Ubuntu 24.04/26.04 x86-64, disposable systemd VM (2 vCPU, 3 GiB RAM).
# sudo bash scripts/vm-stress-matrix.sh --disposable-vm /opt/qual/sysdhardener \
#     --object /opt/qual/sysdhardener-ebpf
set -euo pipefail
if [[ $# -ne 4 || ${1:-} != --disposable-vm || ${3:-} != --object ]]; then
  printf 'Usage: %s --disposable-vm /opt/qual/sysdhardener --object /opt/qual/sysdhardener-ebpf\n' "$0" >&2
  exit 2
fi
if [[ $EUID -ne 0 ]] || ! systemd-detect-virt --vm --quiet; then
  echo 'Run as root inside a disposable systemd VM.' >&2
  exit 2
fi
binary=$(realpath -- "$2")
object=$(realpath -- "$4")
[[ -f $binary && -x $binary && -f $object && -r $object ]]
host_major=$(systemctl --version | awk 'NR==1 {print $2}')
work=$(mktemp -d /run/sysd-stress-XXXXXX)
unit=${work##*/}.service
file=/run/systemd/system/$unit
cleanup() {
  local status=$?
  trap - EXIT
  systemctl stop "$unit" 2>/dev/null || true
  systemctl reset-failed "$unit" 2>/dev/null || true
  rm -f "$file"
  systemctl daemon-reload
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

cat >"$file" <<EOF
[Service]
ExecStart=/usr/bin/python3 -I $work/load.py
WorkingDirectory=$work
RuntimeMaxSec=180
TimeoutStopSec=3
MemoryAccounting=yes
CPUAccounting=yes
TasksAccounting=yes
IOAccounting=yes
MemoryHigh=128M
MemoryMax=256M
MemorySwapMax=0
TasksMax=40
CPUQuota=100%
EOF
cat >"$work/load.py" <<'PY'
import os, tempfile, threading, time
from pathlib import Path

def await_flag(name):
    while not Path(name).exists():
        time.sleep(0.01)

# Pace batches so the consumer can drain continuously on a small VM.
Path("ready").touch()
await_flag("steady.start")
for _ in range(400):
    for _ in range(100):
        os.getpid()
    time.sleep(0.01)
Path("steady.done").touch()

await_flag("burst.start")
for _ in range(100_000):
    os.getpid()
Path("burst.done").touch()

await_flag("overflow.start")
for _ in range(500_000):
    os.getpid()
Path("overflow.done").touch()

await_flag("resources")
for _ in range(20):
    threading.Thread(target=time.sleep, args=(90,), daemon=True).start()
MiB = 1024 * 1024
resident = bytearray(96 * MiB)
# Stop allocating at the first high event to bound reclaim stalls.
group = Path("/proc/self/cgroup").read_text().split("0::", 1)[1].strip()
events = Path("/sys/fs/cgroup" + group) / "memory.events"
extra = []
for _ in range(48):
    extra.append(bytearray(MiB))
    if int(dict(line.split() for line in events.read_text().splitlines())["high"]):
        break
del extra
with tempfile.TemporaryFile(dir="/var/tmp") as disk:
    block = b"x" * MiB
    for i in range(160):
        disk.seek((i % 8) * MiB)
        disk.write(block)
        disk.flush()
        os.fsync(disk.fileno())
        if i == 0:
            Path("resources.ready").touch()
        until = time.monotonic() + 0.1
        while time.monotonic() < until:
            pass
        time.sleep(0.1)
PY
systemctl daemon-reload
systemctl start "$unit"
pid=$(systemctl show -p MainPID --value "$unit")
cgroup=/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$unit")
[[ $pid -gt 1 && $cgroup == */"$unit" && -d $cgroup ]]
cd "$work"

# Own the observer directly: no timeout wrapper, process group or unit is
# stopped. Bound every synchronization point and reap even on interruption.
python3 -I - "$binary" "$object" "$cgroup" "$pid" "$host_major" <<'PY'
import json, signal, subprocess, sys, time
from pathlib import Path

binary, obj, group, pid, version = sys.argv[1:]
work = Path.cwd()

def interrupt(*_):
    raise SystemExit(143)

for sig in (signal.SIGTERM, signal.SIGHUP):
    signal.signal(sig, interrupt)

def wait_for(check, label, seconds=5):
    deadline = time.monotonic() + seconds
    while not check():
        if time.monotonic() >= deadline:
            raise TimeoutError(label)
        time.sleep(0.01)

def wait_for_observer(child, proc):
    # Loading can also sleep. Match attach_all's eight socket hooks and
    # five tracepoints before checking for an idle ring poll.
    deadline = time.monotonic() + 5
    while True:
        if child.poll() is not None:
            raise RuntimeError(f"observer exited before capture: rc={child.returncode}")
        links = {"cgroup": set(), "perf": set()}
        for fd in (proc / "fdinfo").iterdir():
            try:
                lines = fd.read_text().splitlines()
            except (FileNotFoundError, ProcessLookupError):
                continue  # Loader closed a temporary descriptor during the scan.
            info = {k: v.strip() for k, _, v in (line.partition(":") for line in lines)}
            kind = info.get("link_type")
            if kind in links and int(info.get("prog_id", 0)) > 0 and int(info.get("link_id", 0)) > 0:
                links[kind].add(info["link_id"])
        wchan = (proc / "wchan").read_text().strip()
        sockets, traces = len(links["cgroup"]), len(links["perf"])
        if sockets == 8 and traces == 5 and "poll" in wchan:
            return
        if time.monotonic() >= deadline:
            raise TimeoutError(f"observer readiness: cgroup={sockets}/8 perf={traces}/5 wchan={wchan}")
        time.sleep(0.01)

def capture(name, duration, expected):
    cmd = [binary, "bpf-observe", "--object", obj, "--cgroup", group,
           "--duration-ms", str(duration), "--max-events", "300000",
           "--max-bytes", "268435456", "--output-dir", work / name, "--emit-config",
           "--json", work / (name + ".json"), "--capture-fixture", work / (name + ".fixture.json")]
    with subprocess.Popen(cmd) as child:
        proc = Path("/proc") / str(child.pid)
        try:
            wait_for_observer(child, proc)
            if name != "steady":
                child.send_signal(signal.SIGSTOP)
                wait_for(lambda: (proc / "stat").read_text().rsplit(")", 1)[1].split()[0] == "T",
                         "observer stopped", 2)
            # The observer creates its output directory before enabling hooks.
            # Never use that directory's existence to trigger the workload.
            Path(name + ".start").touch(exist_ok=False)
            wait_for(Path(name + ".done").exists, name, 8)
            if name != "steady":
                child.send_signal(signal.SIGCONT)
            rc = child.wait(timeout=35)
            assert rc == expected, (name, rc)
        finally:
            if child.poll() is None:
                child.send_signal(signal.SIGCONT)
                child.kill()
                child.wait()

def verify(name, fixture):
    report = json.loads(Path(name + ".json").read_text())
    assert report["evidence_sufficient"] is False, name
    assert report["bpf_collection"] == fixture["bpf_collection"]
    assert not Path(name, "hardening.conf").exists(), name
    for key in ("truncated", "dropped_events"):
        assert report["event_loss"][key] == fixture[key], (name, report["event_loss"])

wait_for(Path("ready").exists, "service ready")
for name, duration, expected in (("steady", 6500, 0), ("burst", 5000, 0), ("overflow", 10000, 6)):
    capture(name, duration, expected)
    path = name + ".fixture.json"
    fixture = json.loads(Path(path).read_text())
    events = fixture["events"]
    assert len(events) == fixture["seen_events"] and events
    assert all(e["pid"] == int(pid) and e["cgroup"] == group for e in events)
    verify(name, fixture)
    lost = fixture["dropped_events"]
    health = fixture["bpf_collection"]
    print(name, health, flush=True)
    assert health["received_records"] >= len(events)
    if name != "overflow":
        assert not fixture["truncated"] and lost == health["kernel_dropped_records"] == 0
    if name == "steady":
        assert len(events) >= 40000 and sum(e["outcome"] == "success" for e in events) >= 39000
        assert fixture["last_timestamp_unix_ms"] - fixture["first_timestamp_unix_ms"] >= 3900
    elif name == "burst":
        # A 3 GiB VM should absorb the entire original paused-reader workload.
        assert health["received_records"] >= 200000
        assert sum(e["outcome"] == "success" for e in events) >= 100000
    else:
        # One million syscall frames exceed this VM's adaptive ring. Loss
        # invalidates even the apparently paired outcomes retained before it.
        # A single task crossing this single gap can also lose one pairing.
        kernel_loss = health["kernel_dropped_records"]
        assert fixture["truncated"] and kernel_loss > 100000, health
        assert lost in (kernel_loss, kernel_loss + 1), lost
        assert 1000 < len(events) < 300000, len(events)
        assert all(e["outcome"] == "unknown" for e in events)
        coverage = json.loads(subprocess.check_output(
            [binary, "coverage", "--json", "--fixture", path], timeout=35))
        assert coverage["bpf_collection"] == health
        assert "Kernel records were lost" in coverage["recapture_advice"]
        rc = subprocess.run([binary, "analyze-fixture", "--target-systemd-version", version,
                             "--output-dir", work / "replay", "--json", work / "replay.json", "--emit-config",
                             "--require-actionable", path], timeout=35).returncode
        assert rc == 6, rc
        verify("replay", fixture)
        print("loss_replay_refusal=PASS")
    print(f"{name}=PASS retained={len(events)} dropped={lost}", flush=True)

Path("resources").touch()
wait_for(Path("resources.ready").exists, "resource load", 10)
PY

for duration in 3 10; do
  timeout -k 3s 25s "$binary" monitor --unit "$unit" --duration "${duration}s" --json >"$duration.json"
done
python3 -I - "$pid" <<'PY'
import json, re, sys
from pathlib import Path

for count in (3, 10):
    report = json.loads(Path(f"{count}.json").read_text())
    samples = report["samples"]
    assert len(samples) == count
    assert all(s["state"]["main_pid"] == int(sys.argv[1]) and not s["transitions"]
               for s in samples)
    metrics = [s["metrics"] for s in samples]
    tasks = max(m["tasks"] for m in metrics)
    assert tasks >= 21 and min(m["memory_bytes"] for m in metrics) >= 80 * 1024**2
    cpu = metrics[-1]["cpu_usage_us"] - metrics[0]["cpu_usage_us"]
    written = metrics[-1]["io_write_bytes"] - metrics[0]["io_write_bytes"]
    assert cpu > 100000 and written > 0, (cpu, written)
    assert all(m["high"] > 0 and not m["oom"] and not m["oom_kill"] for m in metrics)
    notes = " ".join(report["recommendations"])
    assert all(k in notes for k in ("CPUQuota", "CPUWeight", "IOWeight", "MemoryHigh"))
    assert not re.search(r"(MemoryHigh|MemoryMax|CPUQuota|CPUWeight|IOWeight|LimitNOFILE)\s*=", notes), notes
    gaps = {gap for s in samples for gap in s["gaps"]}
    if count < 10 or gaps:
        assert "Numeric limits withheld" in notes and "TasksMax=" not in notes, notes
    else:
        assert f"TasksMax={tasks * 2} " in notes and "MemoryHigh and MemoryMax withheld" in notes, notes
    print(f"monitor_{count}=PASS tasks={tasks} cpu_us={cpu} written={written} gaps={sorted(gaps)}")
PY
echo "VM_STRESS=PASS"
