# Release support and qualification

This is not a `1.0` commitment. **Qualified release target** means the
platform has a defined build and test path, not that every tag was
published or that an individual build passed. Check the release's assets,
source commit, verification report and [provenance](../RELEASING.md).

| Target | Archive suffix | Runtime scope |
| --- | --- | --- |
| `x86_64-unknown-linux-gnu` | `linux-x86_64.tar.gz` | glibc >= 2.35; native CLI and reference VM |
| `x86_64-unknown-linux-musl` | `linux-x86_64-musl.tar.gz` | Static; native CLI, selected live VM probes as documented in validation |
| `aarch64-unknown-linux-gnu` | `linux-aarch64.tar.gz` | glibc >= 2.35; CLI under QEMU with a checksum-pinned Ubuntu ARM64 base |
| Other targets | — | Not qualified; refused |

`scripts/test-release-distros.sh` checks offline fixture analysis on Ubuntu
22.04, 24.04 and 26.04, Debian stable and Fedora using the GNU binary, and
Alpine and the `nixos/nix` container using musl. Image IDs are logged.
These are userspace probes, not a NixOS host, SELinux or kernel support
claim. Local Nix builds may require newer glibc than the release binaries.

Live evidence is limited to the environments in [validation](validation.md),
including x86-64 Ubuntu 24.04 (kernel 6.8, systemd 255) and 26.04 (kernel 7.0,
systemd 259). Syntax checks with systemd 259/262 do not imply
behavior on other hosts. Directive output is gated on resolved systemd
compatibility and adequate evidence. The development version assesses a conservative syscall deny-list automatically
only for [qualified evidence](seccomp-evaluation.md). Nothing automatically
applies policy, installs a daemon or starts a service.

## Packaging evidence

- Release builds use locked Cargo inputs, Rust 1.87.0 and `bpf-observe`.
  The eBPF program uses the separately pinned nightly, rust-src and linker.
  Archives contain `sysdhardener`, `sysdhardener-ebpf`, README, license,
  shell completions and man pages with normalized modes, owners and times.
- `scripts/generate-sbom.py --target TRIPLE --ebpf OBJECT` records the
  selected CLI and kernel crate graphs from locked `cargo tree`, including
  build dependencies, and hashes the staged object. This is a Cargo SBOM,
  not an inventory of the host, compiler or every linked system library.
- **Reproducible builds — Partially qualified.** The pipeline compares all
  three unsigned archives and CycloneDX SBOMs with an independent clean
  rebuild, including eBPF, on the same runner. That does not establish
  cross-host reproducibility. No remote pass is assumed without a run.
- Cosign signs archive checksum files and SBOMs. Provenance covers the
  archives and SBOMs. A checksum, a bundle's presence or a dry-run report
  alone is insufficient. Verify the identity and source commit as described
  in the [runbook](../RELEASING.md).

## Release-qualification checklist

- [ ] Version increased, release notes reviewed, all nine local gates and
      reusable CI including cross-target, coverage and dependency checks pass.
- [ ] `bash scripts/verify-reproducible-release.sh DIR` matches the original
      twelve unsigned files' archives and SBOMs on the release build host.
- [ ] `bash scripts/qualify-release.sh DIR` passes checksum, archive member,
      ELF, ABI, version, SBOM, eBPF and packaged runtime checks. Only run
      this against trusted outputs: it executes the binaries. Set
      `ARM64_BASE_ARCHIVE` to reuse a local, checksum-verified base tarball.
- [ ] Distro smoke tests pass. Review the [qualification matrix](qualification-matrix.md)
      and rerun affected disposable-VM tests for observation, service,
      restriction, eBPF and seccomp changes. Confirm [directive coverage](directive-coverage.md).
- [ ] Review the report for the exact release SHA, verify signatures and
      provenance, then authenticate downloaded assets independently.

## Explicit refusal policy

`python3 scripts/check-release-qualification.py --target riscv64gc-unknown-linux-gnu`
must print `REFUSED` and exit 2. A supported target alone checks the matrix
only. Supply `--artifact FILE.tar.gz --sbom FILE.cdx.json` with adjacent
checksums for artifact checks. New targets require a build, archive and
runtime evidence; live support requires separate disposable-VM evidence.
