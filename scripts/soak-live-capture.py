#!/usr/bin/env python3
"""Live capture soak: high-rate observe, budget-loss accounting, and attach detach."""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

WORKLOAD = r'''
import os
import socket
import sys
import time

mode = sys.argv[1]
seconds = float(sys.argv[2])
marker = sys.argv[3]
deadline = time.monotonic() + seconds
count = 0
while time.monotonic() < deadline:
    if mode == "long" and count % 50 == 0:
        time.sleep(0.2)
    fd = os.open(marker, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
    os.write(fd, b"x")
    os.close(fd)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.close()
    count += 1
'''


def run_capture(command: list[str]) -> tuple[int, float, float, bytes, bytes]:
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        started = time.monotonic()
        process = subprocess.Popen(command, stdout=stdout, stderr=stderr)
        _, status, usage = os.wait4(process.pid, 0)
        elapsed = time.monotonic() - started
        process.returncode = os.waitstatus_to_exitcode(status)
        stdout.seek(0)
        stderr.seek(0)
        return (
            process.returncode,
            elapsed,
            usage.ru_maxrss / 1024.0,
            stdout.read(),
            stderr.read(),
        )


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"LIVE SOAK FAIL: {message}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--seconds", type=float, default=5.0, help="High-rate workload seconds")
    parser.add_argument("--max-rss-mb", type=float, default=768.0)
    parser.add_argument("--min-events", type=int, default=500)
    return parser.parse_args()


def identity_flags() -> list[str]:
    if os.geteuid() == 0:
        return ["--target-uid", "0", "--target-gid", "0"]
    return []


def observe_command(
    binary: Path,
    workload: Path,
    workload_args: list[str],
    output: Path,
    fixture: Path,
    report: Path,
    extra: list[str],
) -> list[str]:
    return [
        str(binary),
        "observe",
        *identity_flags(),
        "--target-systemd-version",
        "262",
        "--scenario",
        "normal",
        "--duration-ms",
        "0",
        "--capture-fixture",
        str(fixture),
        "--json",
        str(report),
        "--output-dir",
        str(output),
        *extra,
        "--",
        sys.executable,
        str(workload),
        *workload_args,
    ]


def main() -> int:
    args = parse_args()
    require(os.access(args.binary, os.X_OK), "binary is not executable")
    with tempfile.TemporaryDirectory(prefix="sysd-live-soak-") as temp:
        root = Path(temp)
        workload = root / "workload.py"
        workload.write_text(WORKLOAD, encoding="utf-8")
        marker = root / "marker"
        high_fixture = root / "high.json"
        high_report = root / "high-report.json"
        command = observe_command(
            args.binary,
            workload,
            ["rate", str(args.seconds), str(marker)],
            root / "high-out",
            high_fixture,
            high_report,
            ["--max-events", "2000000", "--max-bytes", "536870912", "--no-detailed", "--no-concise"],
        )
        rc, elapsed, rss, _, stderr = run_capture(command)
        require(rc == 0, f"high-rate observe exit={rc}: {stderr.decode('utf-8', 'replace')}")
        require(rss <= args.max_rss_mb, f"high-rate RSS {rss:.1f}MiB > {args.max_rss_mb}MiB")
        report = json.loads(high_report.read_text(encoding="utf-8"))
        fixture = json.loads(high_fixture.read_text(encoding="utf-8"))
        require(
            report["event_loss"]["dropped_events"] == 0
            and report["event_loss"]["truncated"] is False,
            f"high-rate loss unexpected: {report['event_loss']}",
        )
        require(
            fixture["seen_events"] >= args.min_events,
            f"high-rate events {fixture['seen_events']} < {args.min_events}",
        )
        print(
            f"high_rate=PASS seconds={elapsed:.3f} rss_mb={rss:.1f} "
            f"events={fixture['seen_events']}"
        )

        budget_fixture = root / "budget.json"
        budget_report = root / "budget-report.json"
        budget_out = root / "budget-out"
        command = observe_command(
            args.binary,
            workload,
            ["rate", "2", str(marker)],
            budget_out,
            budget_fixture,
            budget_report,
            ["--max-events", "1000", "--max-bytes", "1048576", "--emit-config"],
        )
        rc, elapsed, rss, _, stderr = run_capture(command)
        require(rc == 6, f"budget-loss observe exit={rc}: {stderr.decode('utf-8', 'replace')}")
        require(rss <= args.max_rss_mb, f"budget-loss RSS {rss:.1f}MiB > {args.max_rss_mb}MiB")
        report = json.loads(budget_report.read_text(encoding="utf-8"))
        require(
            report["event_loss"]["truncated"] is True
            and report["event_loss"]["dropped_events"] > 0,
            f"budget-loss accounting wrong: {report['event_loss']}",
        )
        require(report["evidence_sufficient"] is False, "budget loss must withhold configuration")
        require(not (budget_out / "hardening.conf").exists(), "budget loss wrote hardening.conf")
        require(budget_fixture.is_file(), "budget-loss fixture missing")
        print(
            f"budget_loss=PASS seconds={elapsed:.3f} rss_mb={rss:.1f} "
            f"dropped={report['event_loss']['dropped_events']}"
        )

        target = subprocess.Popen(
            [sys.executable, str(workload), "long", "30", str(marker)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        attach_fixture = root / "attach.json"
        attach_report = root / "attach-report.json"
        try:
            time.sleep(0.5)
            command = [
                str(args.binary),
                "attach",
                str(target.pid),
                *identity_flags(),
                "--target-systemd-version",
                "262",
                "--scenario",
                "normal",
                "--duration-ms",
                "3000",
                "--capture-fixture",
                str(attach_fixture),
                "--json",
                str(attach_report),
                "--output-dir",
                str(root / "attach-out"),
                "--no-detailed",
                "--no-concise",
            ]
            rc, elapsed, rss, _, stderr = run_capture(command)
            require(rc == 0, f"attach exit={rc}: {stderr.decode('utf-8', 'replace')}")
            require(rss <= args.max_rss_mb, f"attach RSS {rss:.1f}MiB > {args.max_rss_mb}MiB")
            os.kill(target.pid, 0)
            report = json.loads(attach_report.read_text(encoding="utf-8"))
            fixture = json.loads(attach_fixture.read_text(encoding="utf-8"))
            require(
                report["execution_context"] == "attach_observed",
                f"attach context wrong: {report['execution_context']}",
            )
            require(fixture["seen_events"] > 0, "attach captured no events")
            print(
                f"attach_detach=PASS seconds={elapsed:.3f} rss_mb={rss:.1f} "
                f"events={fixture['seen_events']}"
            )
        finally:
            target.send_signal(signal.SIGTERM)
            try:
                target.wait(timeout=5)
            except subprocess.TimeoutExpired:
                target.kill()
                target.wait(timeout=5)
    print("LIVE_SOAK=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
