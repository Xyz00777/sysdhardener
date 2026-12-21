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
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_artifact(path: Path) -> None:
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
        for required in ("sysdhardener", "README.md", "LICENSE"):
            if not (extracted / required).is_file():
                raise SystemExit(f"ERROR: archive missing {required}")
        binary = extracted / "sysdhardener"
        help_result = subprocess.run(
            [str(binary), "--help"], check=False, capture_output=True, text=True
        )
        if help_result.returncode != 0:
            raise SystemExit(f"ERROR: artifact --help failed: {help_result.stderr}")
        version_result = subprocess.run(
            [str(binary), "--version"], check=False, capture_output=True, text=True
        )
        if version_result.returncode != 0 or not version_result.stdout.startswith("sysdhardener "):
            raise SystemExit(f"ERROR: artifact --version failed: {version_result.stderr}")
        print("artifact smoke OK: sysdhardener --help and --version")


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
        verify_artifact(args.artifact)
    if args.sbom is not None:
        verify_sbom(args.sbom)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
