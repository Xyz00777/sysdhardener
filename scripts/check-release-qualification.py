#!/usr/bin/env python3
"""Evaluate whether a release target is qualified.

Supported targets are limited to the explicit support matrix in
docs/release-support.md. Unsupported targets are refused (exit 2), never
best-effort advertised.
"""
from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

QUALIFIED_TARGETS = {
    "x86_64-unknown-linux-gnu": "Linux x86_64, glibc >= 2.35 (release workflow)",
    "aarch64-unknown-linux-gnu": "Linux aarch64, glibc >= 2.35 (cross-built, qemu-aarch64 runtime smoke)",
    "x86_64-unknown-linux-musl": "Linux x86_64 static musl (cross-built, host runtime smoke)",
}
ELF_MACHINE = {
    "x86_64-unknown-linux-gnu": 62,
    "x86_64-unknown-linux-musl": 62,
    "aarch64-unknown-linux-gnu": 183,
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_artifact(path: Path, target: str) -> None:
    if not path.is_file():
        raise SystemExit(f"ERROR: artifact not found: {path}")
    checksum_path = Path(str(path) + ".sha256")
    if not checksum_path.is_file():
        raise SystemExit(f"ERROR: checksum file not found: {checksum_path}")
    expected = checksum_path.read_text(encoding="utf-8").split()[0]
    actual = sha256_file(path)
    if actual != expected:
        raise SystemExit(f"ERROR: checksum mismatch for {path}: {actual} != {expected}")
    print(f"checksum OK: {path.name} {actual}")
    with tempfile.TemporaryDirectory(prefix="sysdhardener-artifact-") as temp:
        with tarfile.open(path, "r:gz") as archive:
            archive.extractall(temp, filter="data")
        extracted = Path(temp)
        required_files = (
            "sysdhardener",
            "sysdhardener-ebpf",
            "README.md",
            "LICENSE",
            "completions/sysdhardener.bash",
            "completions/_sysdhardener",
            "completions/sysdhardener.fish",
            "completions/sysdhardener.ps1",
            "completions/sysdhardener.elv",
            "man/sysdhardener.1",
            "man/sysdhardener-audit.1",
            "man/sysdhardener-policy.1",
        )
        for required in required_files:
            if not (extracted / required).is_file():
                raise SystemExit(f"ERROR: archive missing {required}")
        if "sysdhardener" not in (extracted / "completions/sysdhardener.bash").read_text(
            encoding="utf-8"
        ):
            raise SystemExit("ERROR: bash completion does not reference sysdhardener")
        if ".TH sysdhardener" not in (extracted / "man/sysdhardener.1").read_text(
            encoding="utf-8"
        ):
            raise SystemExit("ERROR: man page missing sysdhardener title")
        obj_bytes = (extracted / "sysdhardener-ebpf").read_bytes()
        if len(obj_bytes) < 20 or obj_bytes[:4] != b"\x7fELF" or int.from_bytes(obj_bytes[18:20], "little") != 247:
            raise SystemExit("ERROR: archive sysdhardener-ebpf is not a valid eBPF ELF (EM_BPF=247)")
        binary = extracted / "sysdhardener"
        binary_bytes = binary.read_bytes()
        if len(binary_bytes) < 20 or binary_bytes[:4] != b"\x7fELF":
            raise SystemExit("ERROR: archive sysdhardener is not an ELF executable")
        machine = int.from_bytes(binary_bytes[18:20], "little")
        if machine != ELF_MACHINE[target]:
            raise SystemExit(
                f"ERROR: binary ELF machine {machine} does not match target {target} "
                f"({ELF_MACHINE[target]})"
            )
        if target == "aarch64-unknown-linux-gnu":
            print("artifact header OK: aarch64 ELF; runtime smoke covered by cross-target test job")
        else:
            help_result = subprocess.run(
                [str(binary), "--help"], check=False, capture_output=True, text=True
            )
            if help_result.returncode != 0:
                raise SystemExit(f"ERROR: artifact --help failed: {help_result.stderr}")
            bpf_help_result = subprocess.run(
                [str(binary), "bpf-observe", "--help"], check=False, capture_output=True, text=True
            )
            if bpf_help_result.returncode != 0:
                raise SystemExit(f"ERROR: artifact bpf-observe --help failed: {bpf_help_result.stderr}")
            version_result = subprocess.run(
                [str(binary), "--version"], check=False, capture_output=True, text=True
            )
            if version_result.returncode != 0 or not version_result.stdout.startswith("sysdhardener "):
                raise SystemExit(f"ERROR: artifact --version failed: {version_result.stderr}")
            print("artifact smoke OK: sysdhardener --help, bpf-observe --help, and --version")


def verify_sbom(path: Path) -> None:
    if not path.is_file():
        raise SystemExit(f"ERROR: SBOM not found: {path}")
    import json

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise SystemExit(f"ERROR: SBOM is not readable JSON: {error}") from error
    if data.get("bomFormat") != "CycloneDX" or data.get("specVersion") != "1.5":
        raise SystemExit("ERROR: SBOM is not CycloneDX 1.5")
    components = data.get("components")
    if not isinstance(components, list) or not components:
        raise SystemExit("ERROR: SBOM has no components")
    component = data.get("metadata", {}).get("component", {})
    if component.get("name") != "sysdhardener" or not component.get("version"):
        raise SystemExit("ERROR: SBOM metadata component missing")
    if not any(item.get("name") == "sysdhardener-ebpf" for item in components):
        raise SystemExit("ERROR: SBOM missing sysdhardener-ebpf component")
    print(f"SBOM OK: {path.name} ({len(components)} components, version {component['version']})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="Rust target triple to evaluate")
    parser.add_argument(
        "--artifact",
        type=Path,
        help="Optional release tarball to verify (checksum, contents, --help/--version)",
    )
    parser.add_argument("--sbom", type=Path, help="Optional SBOM JSON to validate")
    parser.add_argument("--bundle", type=Path, help="Optional Sigstore bundle file to check for presence")
    args = parser.parse_args()
    target = args.target
    if target not in QUALIFIED_TARGETS:
        print(
            f"REFUSED: target {target} is not qualified; see docs/release-support.md. "
            "No best-effort build or compatibility claim is provided.",
            file=sys.stderr,
        )
        return 2
    print(f"QUALIFIED: {target} — {QUALIFIED_TARGETS[target]}")
    if args.artifact is not None:
        verify_artifact(args.artifact, target)
    if args.sbom is not None:
        verify_sbom(args.sbom)
    if args.bundle is not None:
        if not args.bundle.is_file() or args.bundle.stat().st_size == 0:
            raise SystemExit(f"ERROR: signature bundle missing or empty: {args.bundle}")
        print(f"signature bundle present: {args.bundle.name} (verify with scripts/verify-release-signature.sh)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
