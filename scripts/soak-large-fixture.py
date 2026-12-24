#!/usr/bin/env python3
"""Generate large deterministic fixtures and run repeated analysis soak checks.

This is a budgeted replay soak test: it writes a synthetic v2 fixture with
mixed address-family, capability, filesystem, and syscall events, runs the
analyzer repeatedly, asserts deterministic report bytes, and enforces wall-time
and peak-RSS budgets.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

FAMILIES = (
    ("unix", "socket family=unix ret=3", None),
    ("inet", "socket family=inet endpoint=127.0.0.1:80", None),
    ("inet6", "socket family=inet6 endpoint=[::1]:80", None),
    ("capability", "capget family=capability ret=0", "capget"),
    (
        "fs",
        "openat family=fs ret=3 path=/tmp/soak/file write=false umask=0022",
        None,
    ),
    ("syscall", "read family=syscall ret=1", "read"),
)


def write_fixture(path: Path, events: int) -> None:
    first = 1_700_000_000_000
    last = first + max(events - 1, 0)
    header = {
        "schema_version": 2,
        "fixture_id": f"soak-{events}",
        "first_timestamp_unix_ms": first,
        "last_timestamp_unix_ms": last,
        "coverage": "complete",
        "seen_events": events,
        "dropped_events": 0,
        "truncated": False,
        "capture_systemd_version": 262,
        "target_systemd_version": 262,
        "executable": "/usr/bin/soak",
        "scenario": "normal",
        "duration_ms": events,
    }
    with path.open("w", encoding="utf-8") as handle:
        encoded = json.dumps(header, separators=(",", ":"))
        handle.write(encoded[:-1])
        handle.write(',"events":[')
        for index in range(events):
            family, args, syscall = FAMILIES[index % len(FAMILIES)]
            timestamp = first + index
            syscall_part = f',"syscall":"{syscall}"' if syscall else ""
            if index:
                handle.write(",")
            handle.write(
                f'{{"source_id":"SRC-12","event_id":"e{index}","timestamp_unix_ms":{timestamp},'
                f'"address_family":"{family}","outcome":"success","args":"{args}"{syscall_part}}}'
            )
        handle.write("]}")


def run_once(binary: Path, fixture: Path, out_dir: Path, target: str) -> tuple[float, float, str]:
    report = out_dir / "report.json"
    command = [
        str(binary),
        "analyze-fixture",
        "--target-systemd-version",
        target,
        "--output-dir",
        str(out_dir),
        "--json",
        str(report),
        "--",
        str(fixture),
    ]
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        started = time.monotonic()
        process = subprocess.Popen(command, stdout=stdout, stderr=stderr)
        _, status, usage = os.wait4(process.pid, 0)
        elapsed = time.monotonic() - started
        process.returncode = os.waitstatus_to_exitcode(status)
        if process.returncode != 0:
            stderr.seek(0)
            sys.stderr.write(stderr.read().decode("utf-8", "replace"))
            raise SystemExit(f"soak analysis failed with exit {process.returncode}")
    payload = report.read_bytes()
    parsed = json.loads(payload)
    if parsed.get("schema_version") != 2:
        raise SystemExit("soak report has unexpected schema_version")
    if not parsed.get("findings"):
        raise SystemExit("soak report unexpectedly has no findings")
    rss_mb = usage.ru_maxrss / 1024.0
    return elapsed, rss_mb, hashlib.sha256(payload).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="Path to sysdhardener")
    parser.add_argument("--events", type=int, default=250_000, help="Number of events to generate")
    parser.add_argument("--iterations", type=int, default=2, help="Repeated analysis runs")
    parser.add_argument(
        "--max-seconds", type=float, default=30.0, help="Per-run wall-time budget"
    )
    parser.add_argument(
        "--max-rss-mb", type=float, default=1024.0, help="Per-run peak-RSS budget in MiB"
    )
    parser.add_argument("--target-systemd-version", default="262")
    args = parser.parse_args()
    if args.binary is None or not os.access(args.binary, os.X_OK):
        raise SystemExit(f"binary is not executable: {args.binary}")
    if args.events <= 0 or args.iterations <= 0:
        raise SystemExit("--events and --iterations must be positive")
    with tempfile.TemporaryDirectory(prefix="sysdhardener-soak-") as temp:
        root = Path(temp)
        fixture = root / "soak.json"
        generate_started = time.monotonic()
        write_fixture(fixture, args.events)
        generate_seconds = time.monotonic() - generate_started
        print(
            f"fixture: events={args.events} bytes={fixture.stat().st_size} "
            f"generate_seconds={generate_seconds:.3f}"
        )
        digests: set[str] = set()
        for iteration in range(args.iterations):
            out_dir = root / f"run-{iteration}"
            elapsed, rss_mb, digest = run_once(
                args.binary, fixture, out_dir, args.target_systemd_version
            )
            print(
                f"run={iteration} seconds={elapsed:.3f} rss_mb={rss_mb:.1f} "
                f"report_sha256={digest}"
            )
            if elapsed > args.max_seconds:
                raise SystemExit(
                    f"soak time budget exceeded: {elapsed:.3f}s > {args.max_seconds}s"
                )
            if rss_mb > args.max_rss_mb:
                raise SystemExit(
                    f"soak RSS budget exceeded: {rss_mb:.1f}MiB > {args.max_rss_mb}MiB"
                )
            digests.add(digest)
        if len(digests) != 1:
            raise SystemExit("soak reports were not byte-identical across iterations")
        print(
            "SOAK PASS: "
            f"events={args.events} iterations={args.iterations} "
            f"max_seconds={args.max_seconds} max_rss_mb={args.max_rss_mb}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
