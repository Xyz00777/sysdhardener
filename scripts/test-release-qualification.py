#!/usr/bin/env python3
"""Offline release checks. No compiled release artifacts or cross tools required."""

import hashlib
import io
import json
import runpy
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
CHECK = runpy.run_path(str(HERE / "check-release-qualification.py"))
GENERATE = runpy.run_path(str(HERE / "generate-sbom.py"))
GNU = "x86_64-unknown-linux-gnu"
ARM = "aarch64-unknown-linux-gnu"
MUSL = "x86_64-unknown-linux-musl"
LINKAGE = """  INTERP
      [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]
 0x0001 (NEEDED) Shared library: [libc.so.6]
 0x0010: Name: GLIBC_2.9 Flags: none
 0x0020: Name: GLIBC_2.35 Flags: none
"""


def version(crate):
    manifest = HERE.parent / "crates" / crate / "Cargo.toml"
    return tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]["version"]


def write_checksum(path):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    Path(f"{path}.sha256").write_text(f"{digest}  {path.name}\n")


class Qualification(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)

    def test_refusal(self):
        bundle = self.base / "unsigned.bundle"
        bundle.write_text("present")
        for args in [["--target", "unsupported"], ["--target", GNU, "--bundle", str(bundle)]]:
            result = subprocess.run(
                [sys.executable, HERE / "check-release-qualification.py", *args],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("QUALIFIED", result.stdout)

    def test_linkage(self):
        check = CHECK["check_linkage"]
        check(LINKAGE, GNU)
        check(LINKAGE.replace("/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-aarch64.so.1"), ARM)
        check("There is no dynamic section", MUSL)
        for info, target in [
            (LINKAGE, ARM), (LINKAGE, MUSL), ("", GNU),
            ("(NEEDED) Shared library: [libc.so]", MUSL),
            ("INTERP", MUSL), (LINKAGE.replace("/lib64", "/nix/store"), GNU),
            (LINKAGE.replace("libc.so.6", "libc.so"), GNU),
            (LINKAGE.replace("GLIBC_", "OTHER_"), GNU),
            (LINKAGE.replace("2.9", "2.36"), GNU),
            (LINKAGE.replace("2.35", "2.35.1"), GNU),
            (LINKAGE.replace("2.9", "PRIVATE"), GNU),
        ]:
            with self.subTest(info=info, target=target), self.assertRaises(ValueError):
                check(info, target)

    def test_wrong_machine_or_type(self):
        binary = self.base / "sysdhardener"
        for machine, kind in [(183, 3), (62, 1), (247, 1)]:
            binary.write_bytes(b"\x7fELF\x02\x01\x01".ljust(16, b"\0") + bytes([kind, 0, machine, 0]) + bytes(44))
            with self.assertRaisesRegex(ValueError, "ELF"):
                CHECK["check_elf"](binary, 62, (2, 3), "-ldV")

    def test_native_version(self):
        binary = self.base / "sysdhardener"
        binary.touch()
        expected = version("sysdhardener-cli")
        for suffix in ["-stale", " extra"]:
            with (
                patch.object(subprocess, "check_output", return_value=f"sysdhardener {expected}{suffix}\n"),
                self.assertRaisesRegex(ValueError, "expected sysdhardener"),
            ):
                CHECK["smoke"](binary, expected)

    def test_checksum(self):
        for filename in ["a.tar.gz", "a.cdx.json"]:
            path = self.base / filename
            path.write_bytes(b"fixture")
            write_checksum(path)
            CHECK["checksum"](path)
            sidecar = Path(f"{path}.sha256")
            good = sidecar.read_bytes()
            for bad in (b"", good + good, good.replace(b"a.", b"b."), b"0"*64 + good[64:]):
                sidecar.write_bytes(bad)
                with self.assertRaisesRegex(ValueError, "checksum"):
                    CHECK["checksum"](path)
            sidecar.unlink()
            with self.assertRaises(FileNotFoundError):
                CHECK["checksum"](path)

    def test_archive(self):
        path = self.base / "test.tar.gz"
        names = sorted(CHECK["FILES"] | CHECK["DIRECTORIES"])
        cases = [
            {}, {"extra": "../escape"}, {"extra": "/absolute"}, {"extra": "README.md"},
            {"extra": "man/sysdhardener-extra.1"}, {"skip": "LICENSE"},
            {"skip": "man/sysdhardener-bpf-observe.1"},
            {"mode": 0o4755}, {"mode": 0o777}, {"mode": 0o644},
            {"type": tarfile.SYMTYPE}, {"type": tarfile.LNKTYPE},
            {"type": tarfile.FIFOTYPE}, {"uid": 1000}, {"size": 0},
        ]
        for index, case in enumerate(cases):
            with self.subTest(case=case):
                with tarfile.open(path, "w:gz") as archive:
                    for name in names + ([case["extra"]] if "extra" in case else []):
                        if name == case.get("skip"):
                            continue
                        member = tarfile.TarInfo(name)
                        directory = name in CHECK["DIRECTORIES"]
                        member.type = tarfile.DIRTYPE if directory else tarfile.REGTYPE
                        member.size = 0 if directory else 1
                        member.mode = 0o755 if directory or name == "sysdhardener" else 0o644
                        if name == "sysdhardener":
                            for key in ("mode", "type", "uid", "size"):
                                if key in case:
                                    setattr(member, key, case[key])
                        archive.addfile(member, io.BytesIO(b"x"))
                dest = self.base / str(index)
                dest.mkdir()
                if case:
                    with self.assertRaises(ValueError):
                        CHECK["unpack"](path, dest)
                else:
                    CHECK["unpack"](path, dest)

    def cargo(self, args, **kwargs):
        crate = args[args.index("--package") + 1]
        self.assertIn("--locked", args)
        self.assertEqual(args[args.index("--edges") + 1], "normal,build")
        target = args[args.index("--target") + 1]
        if crate == "sysdhardener-cli":
            self.assertEqual(target, MUSL)
            self.assertEqual(args[args.index("--features") + 1], "bpf-observe")
            dep = "sysdhardener-bpf-loader"
        else:
            self.assertEqual(target, "bpfel-unknown-none")
            dep = "aya-ebpf"
        return f"0|MIT|{crate} v{version(crate)} (/build)\n1|MIT|{dep} v1.0.0\n"

    def test_sbom(self):
        path = self.base / "release.cdx.json"
        digest = hashlib.sha256(b"staged").hexdigest()
        with patch.object(subprocess, "check_output", side_effect=self.cargo):
            generate = GENERATE["generate"]
            bom = generate(MUSL, digest)
            self.assertEqual(bom, generate(MUSL, digest))
            self.assertIn("sysdhardener-bpf-loader@1.0.0", str(bom["dependencies"]))
            self.assertIn("aya-ebpf@1.0.0", str(bom["dependencies"]))
            path.write_text(json.dumps(bom))
            write_checksum(path)
            CHECK["verify_sbom"](path, MUSL, digest)
            with self.assertRaisesRegex(ValueError, "components"):
                CHECK["verify_sbom"](path, MUSL, "0" * 64)
            for field in ("version", "target", "ebpf", "hash", "dependencies", "components"):
                with self.subTest(field=field):
                    bad = generate(MUSL, digest)
                    app = bad["metadata"]["component"]
                    obj = next(c for c in bad["components"] if c["name"] == "sysdhardener-ebpf")
                    if field == "version":
                        app["version"] = "0.0.0"
                    elif field == "target":
                        app["properties"][0]["value"] = GNU
                    elif field == "ebpf":
                        obj["version"] = "0.0.0"
                    elif field == "hash":
                        del obj["hashes"]
                    else:
                        bad[field].pop()
                    path.write_text(json.dumps(bad))
                    write_checksum(path)
                    with self.assertRaisesRegex(ValueError, "SBOM"):
                        CHECK["verify_sbom"](path, MUSL, digest)


if __name__ == "__main__":
    unittest.main()
