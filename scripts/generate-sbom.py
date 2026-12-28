#!/usr/bin/env python3
"""Generate a deterministic CycloneDX 1.5 SBOM for the release build."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BPF_TARGET = "bpfel-unknown-none"
DEFAULT_OBJECT = ROOT / f"crates/sysdhardener-ebpf/target/{BPF_TARGET}/release/sysdhardener-ebpf"


def add_tree(components, edges, crate, target, *options):
    manifest = ROOT / "crates" / crate / "Cargo.toml"
    version = tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]["version"]
    # Cargo tree resolves features for the selected package and edge kinds.
    # Depth preserves direct edges, including edges to already visited nodes (*).
    output = subprocess.check_output(
        [
            "cargo", "tree", "--locked", "--color", "never",
            "--manifest-path", str(manifest), "--package", crate,
            "--target", target, "--edges", "normal,build", *options,
            "--prefix", "depth", "--format", "|{l}|{p}",
        ],
        cwd=ROOT, text=True,
    )
    stack = []
    for line in output.splitlines():
        match = re.fullmatch(r"(\d+)\|([^|]*)\|([\w-]+) v(\S+)(?: .*)?", line)
        if not match:
            raise ValueError(f"unexpected Cargo tree entry: {line}")
        level, license_name, name, package_version = match.groups()
        depth = int(level)
        ref = f"{name}@{package_version}"
        if depth > len(stack) or (depth == 0 and stack):
            raise ValueError(f"invalid Cargo tree depth: {line}")
        del stack[depth:]
        if stack:
            edges[stack[-1]].add(ref)
        stack.append(ref)
        edges.setdefault(ref, set())
        components[ref] = {
            "type": "library", "name": name, "version": package_version,
            "purl": f"pkg:cargo/{ref}", "bom-ref": ref,
        }
        if license_name:
            components[ref]["licenses"] = [{"expression": license_name}]
    if not stack or stack[0] != f"{crate}@{version}":
        raise ValueError(f"Cargo tree does not match {crate} manifest")
    return stack[0]


def generate(target: str, object_digest: str) -> dict:
    components, edges = {}, {}
    cli = add_tree(components, edges, "sysdhardener-cli", target, "--features", "bpf-observe")
    ebpf = add_tree(components, edges, "sysdhardener-ebpf", BPF_TARGET)
    components[ebpf]["properties"] = [{"name": "sysext:component:kind", "value": "ebpf-program"}]
    components[ebpf]["hashes"] = [{"alg": "SHA-256", "content": object_digest}]
    version = components[cli]["version"]
    application = f"sysdhardener@{version}"
    edges[application] = {cli, ebpf}
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application", "name": "sysdhardener",
                "version": version, "bom-ref": application,
                "properties": [
                    {"name": "sysext:component:target", "value": target},
                    {"name": "sysext:component:features", "value": "bpf-observe"},
                ],
            }
        },
        "components": [components[ref] for ref in sorted(components)],
        "dependencies": [
            {"ref": ref, "dependsOn": sorted(edges[ref])} for ref in sorted(edges)
        ],
    }
    digest = hashlib.sha256(json.dumps(bom, sort_keys=True).encode()).digest()
    bom["serialNumber"] = uuid.UUID(bytes=digest[:16], version=4).urn
    return bom


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--ebpf", type=Path, default=DEFAULT_OBJECT)
    args = parser.parse_args()
    try:
        obj = args.ebpf.read_bytes()
        if len(obj) < 64 or obj[:7] != b"\x7fELF\x02\x01\x01" or obj[16:20] != b"\x01\x00\xf7\x00":
            raise ValueError(f"expected a relocatable eBPF ELF: {args.ebpf}")
        bom = generate(args.target, hashlib.sha256(obj).hexdigest())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"ERROR: {error}")
    json.dump(bom, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
