#!/usr/bin/env python3
"""Check release inputs from a trusted build. Native smoke tests execute the CLI.

Checksums establish consistency only. Verify published signatures separately
with scripts/verify-release-signature.sh before executing downloaded artifacts.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    "x86_64-unknown-linux-gnu": (62, "/lib64/ld-linux-x86-64.so.2"),
    "aarch64-unknown-linux-gnu": (183, "/lib/ld-linux-aarch64.so.1"),
    "x86_64-unknown-linux-musl": (62, None),
}
DIRECTORIES = {"completions", "man"}
FILES = {
    "sysdhardener", "sysdhardener-ebpf", "README.md", "LICENSE",
    "completions/sysdhardener.bash", "completions/_sysdhardener",
    "completions/sysdhardener.fish", "completions/sysdhardener.ps1",
    "completions/sysdhardener.elv", "man/sysdhardener.1",
}
FILES.update(
    f"man/sysdhardener-{command}.1"
    for command in (
        "analyze-fixture", "attach", "audit", "bpf-observe", "completions",
        "doctor", "explain", "fleet", "history", "man", "merge-fixtures",
        "features", "coverage", "validate", "monitor",
        "observe", "policy", "policy-apply", "policy-approve", "policy-drift", "report",
    )
)


def checksum(path: Path) -> None:
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    if Path(f"{path}.sha256").read_bytes() != f"{digest}  {path.name}\n".encode():
        raise ValueError(f"invalid checksum or filename for {path.name}")


def unpack(path: Path, dest: Path) -> None:
    remaining = FILES | DIRECTORIES
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            name = member.name
            if name not in remaining:
                raise ValueError(f"unexpected or duplicate archive member: {name!r}")
            remaining.remove(name)
            directory = name in DIRECTORIES
            mode = 0o755 if directory or name == "sysdhardener" else 0o644
            if member.mode != mode or member.uid or member.gid:
                raise ValueError(f"invalid permissions or owner: {name}")
            if directory:
                if not member.isdir() or member.size:
                    raise ValueError(f"invalid archive directory: {name}")
                continue
            if member.type != tarfile.REGTYPE or member.sparse or not 0 < member.size <= 128 << 20:
                raise ValueError(f"invalid archive file: {name}")
            # Never restore archive paths, links, ownership, or mode bits.
            output = dest / name
            output.parent.mkdir(exist_ok=True)
            with archive.extractfile(member) as source, output.open("xb") as handle:
                shutil.copyfileobj(source, handle)
    if remaining:
        raise ValueError(f"missing archive members: {sorted(remaining)}")


def check_linkage(info: str, target: str) -> None:
    expected = TARGETS[target][1]
    interpreters = re.findall(r"Requesting program interpreter: ([^\]]+)\]", info)
    versions = re.findall(r"Name:\s+GLIBC_(\S+)", info)
    if expected is None:
        if "INTERP" in info or interpreters or "(NEEDED)" in info or versions:
            raise ValueError("musl release requires a static executable")
        return
    if interpreters != [expected] or not re.search(r"\(NEEDED\).*\[libc\.so\.6\]", info):
        raise ValueError(f"expected GNU interpreter {expected} and libc.so.6")
    if not versions:
        raise ValueError("missing GLIBC version requirements")
    for version in versions:
        if not re.fullmatch(r"\d+\.\d+(?:\.\d+)?", version) or tuple(
            map(int, version.split("."))
        ) > (2, 35, 0):
            raise ValueError(f"unsupported GLIBC_{version}; maximum is 2.35")


def check_elf(path: Path, machine: int, types: tuple[int, ...], flags: str) -> str:
    with path.open("rb") as handle:
        header = handle.read(64)
    if (
        len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01"
        or int.from_bytes(header[16:18], "little") not in types
        or int.from_bytes(header[18:20], "little") != machine
    ):
        raise ValueError(f"invalid ELF type or machine for {path.name}; expected machine {machine}")
    result = subprocess.run(
        ["readelf", "-W", flags, str(path)], env={**os.environ, "LC_ALL": "C"},
        capture_output=True, text=True, check=True,
    )
    if result.stderr:
        raise ValueError(result.stderr)
    return result.stdout


def verify_artifact(path: Path, target: str, dest: Path, version: str) -> str:
    checksum(path)
    unpack(path, dest)
    if b"sysdhardener" not in (dest / "completions/sysdhardener.bash").read_bytes():
        raise ValueError("invalid bash completion")
    man = (dest / "man/sysdhardener.1").read_text(encoding="utf-8")
    if ".TH sysdhardener" not in man or not man.rstrip().endswith(f".SH VERSION\nv{version}"):
        raise ValueError(f"expected sysdhardener {version} man page")
    obj = dest / "sysdhardener-ebpf"
    if not re.search(r"\]\s+\.BTF\s+PROGBITS\b", check_elf(obj, 247, (1,), "-S")):
        raise ValueError("missing eBPF BTF section")
    info = check_elf(dest / "sysdhardener", TARGETS[target][0], (2, 3), "-ldV")
    if not re.search(r"^\s*LOAD\s+.*\sR E\s", info, re.MULTILINE):
        raise ValueError("missing executable ELF segment")
    check_linkage(info, target)
    return hashlib.sha256(obj.read_bytes()).hexdigest()


def smoke(binary: Path, version: str) -> None:
    binary.chmod(0o700)
    for args in (["--help"], ["bpf-observe", "--help"], ["--version"]):
        output = subprocess.check_output([str(binary), *args], text=True, timeout=30)
        if args == ["--version"] and output.strip() != f"sysdhardener {version}":
            raise ValueError(f"expected sysdhardener {version}, got {output.strip()!r}")


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def verify_sbom(path: Path, target: str, digest: str | None) -> None:
    checksum(path)
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
    generator = runpy.run_path(str(ROOT / "scripts/generate-sbom.py"))
    if digest is None:
        digest = hashlib.sha256(generator["DEFAULT_OBJECT"].read_bytes()).hexdigest()
    expected = generator["generate"](target, digest)
    if not isinstance(data, dict) or data.keys() != expected.keys():
        raise ValueError("unexpected SBOM structure")
    for key, value in expected.items():
        if type(data[key]) is not type(value) or data[key] != value:
            raise ValueError(f"SBOM {key} mismatch for {target} and supplied release inputs")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--artifact", type=Path)
    parser.add_argument("--sbom", type=Path, help="Compare against archive or local eBPF build")
    parser.add_argument("--bundle", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.bundle:
        parser.error("verify bundles separately with scripts/verify-release-signature.sh")
    if args.target not in TARGETS:
        print(f"REFUSED: unsupported target {args.target}; see docs/release-support.md", file=sys.stderr)
        return 2
    try:
        manifest = ROOT / "crates/sysdhardener-cli/Cargo.toml"
        version = tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]["version"]
        with tempfile.TemporaryDirectory(prefix="sysdhardener-artifact-") as temp:
            digest = None
            if args.artifact:
                digest = verify_artifact(args.artifact, args.target, Path(temp), version)
            if args.sbom:
                verify_sbom(args.sbom, args.target, digest)
                print("SBOM OK")
            if args.artifact:
                if args.target.startswith("aarch64-"):
                    print("aarch64 archive OK; runtime smoke required separately")
                else:
                    smoke(Path(temp) / "sysdhardener", version)
                    print("native archive and runtime smoke OK")
    except (OSError, EOFError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(f"QUALIFIED: {args.target} (target support matrix)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
