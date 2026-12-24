#!/usr/bin/env python3
"""Generate a deterministic CycloneDX-style SBOM from Cargo metadata."""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tomllib
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", help="Optional target triple property for the SBOM")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    metadata = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--locked", "--format-version", "1"],
            cwd=root,
            text=True,
        )
    )
    manifest = tomllib.loads((root / "crates/sysdhardener-cli/Cargo.toml").read_text())
    root_name = "sysdhardener"
    root_version = manifest["package"]["version"]

    components = []
    seen: set[tuple[str, str, str]] = set()
    for package in metadata.get("packages", []):
        name = str(package.get("name", ""))
        version = str(package.get("version", ""))
        source = str(package.get("source") or "workspace")
        key = (name, version, source)
        if not name or not version or key in seen:
            continue
        seen.add(key)
        component = {
            "type": "library",
            "name": name,
            "version": version,
            "purl": f"pkg:cargo/{name}@{version}",
            "bom-ref": f"{name}@{version}",
        }
        license_name = package.get("license")
        if isinstance(license_name, str) and license_name.strip():
            component["licenses"] = [{"expression": license_name.strip()}]
        components.append(component)
    ebpf_manifest = tomllib.loads((root / "crates/sysdhardener-ebpf/Cargo.toml").read_text())
    ebpf_version = str(ebpf_manifest["package"]["version"])
    ebpf_component = {
        "type": "library",
        "name": "sysdhardener-ebpf",
        "version": ebpf_version,
        "purl": f"pkg:cargo/sysdhardener-ebpf@{ebpf_version}",
        "bom-ref": f"sysdhardener-ebpf@{ebpf_version}",
        "licenses": [{"expression": "MIT"}],
        "properties": [{"name": "sysext:component:kind", "value": "ebpf-program"}],
    }
    object_path = root / "crates/sysdhardener-ebpf/target/bpfel-unknown-none/release/sysdhardener-ebpf"
    if object_path.is_file():
        digest = hashlib.sha256(object_path.read_bytes()).hexdigest()
        ebpf_component["hashes"] = [{"alg": "SHA-256", "content": digest}]
    components.append(ebpf_component)
    components.sort(key=lambda item: (item["name"], item["version"], item["bom-ref"]))
    digest = hashlib.sha256(
        json.dumps(components, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    serial = f"urn:uuid:{digest[0:8]}-{digest[8:12]}-{digest[12:16]}-{digest[16:20]}-{digest[20:32]}"
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": root_name,
                "version": root_version,
                **(
                    {
                        "properties": [
                            {"name": "sysext:component:target", "value": args.target}
                        ]
                    }
                    if args.target
                    else {}
                ),
            }
        },
        "components": components,
    }
    json.dump(bom, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
