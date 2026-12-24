# Release Support Matrix and Packaging Evaluation

**Status: evaluation output only. This is not a `1.0` commitment.** Platform
support is asserted only when the release artifact and the behavioral evidence
listed below exist. Unsupported targets must be explicitly refused rather than
built or described as best-effort supported.

## Release artifact support matrix

| Target | Platform / libc | Status | Evidence / notes |
| --- | --- | --- | --- |
| `x86_64-unknown-linux-gnu` | Linux x86_64, glibc >= 2.35 | **Qualified release target** | Built by `.github/workflows/release.yml` on `ubuntu-22.04` with Rust `1.87.0`, `--locked --release`, `--help` smoke test, tar.gz plus SHA-256 publication. Runtime behavior is qualified only for the behavioral matrix environments listed below. |
| `aarch64-unknown-linux-gnu` | Linux aarch64, glibc >= 2.35 | **Qualified release target** | Cross-built with Rust `1.87.0` and `zig`/`cargo-zigbuild` targeting glibc 2.35; runtime CLI smoke (`--help`, `bpf-observe --help`, completions/man, fixture analysis, explain, audit, policy approve/drift) passes under `qemu-aarch64` with the verified Ubuntu 26.04 arm64 base rootfs; packaged as `sysdhardener-linux-aarch64.tar.gz` by the release workflow. Live ptrace/eBPF kernel behavior remains qualified on the x86_64 reference VM only. |
| `x86_64-unknown-linux-musl` | Linux x86_64, static musl | **Qualified release target** | Cross-built with Rust `1.87.0` and `zig`/`cargo-zigbuild`, verified statically linked with `file`, and runtime CLI smoke passes on x86_64; packaged as `sysdhardener-linux-x86_64-musl.tar.gz` by the release workflow. Runtime behavior is qualified only for the CLI surface covered by `scripts/test-cross-targets.sh`. |
| Other targets (macOS, Windows, riscv64, armv7, BSD) | — | **Not qualified — refused** | No build, CI, release, or runtime evidence. |

### Runtime and systemd compatibility scope

- Release artifacts are **Linux-only**. The x86_64-gnu and aarch64-gnu archives
  are dynamically linked against glibc >= 2.35; the x86_64-musl archive is
  statically linked. Local Nix binaries may link a newer glibc and must not be
  presented as the release artifact's compatibility baseline.
- Individual hardening directives are runtime-gated by the resolved systemd
  compatibility target; unresolved, conflicting, or unsupported compatibility
  withholds directive output.
- Behavioral validation evidence exists for the disposable Ubuntu 26.04
  reference VM (kernel `7.0.0-44-generic`, systemd `259.9-0ubuntu0.1`) and for
  `systemd-analyze verify` syntax checks with systemd 259/262. This is not a
  claim of support for every kernel or systemd release pair.
- The tool remains recommendation-only: no automatic apply, no permanent
  daemon, and no web UI are distributed.

## Packaging evaluation

| Area | Current state | Gap / evaluation result |
| --- | --- | --- |
| Release build | `release.yml` builds `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, and `aarch64-unknown-linux-gnu` with pinned Rust `1.87.0`, `--locked`, and `Cargo.lock`, builds the eBPF object with Nix/`scripts/build-ebpf.sh`, enables `--features bpf-observe`, smoke-tests `--help` plus `bpf-observe --help`, and packages completions/man pages with `scripts/package-release-artifact.sh` | Pinned toolchain/lockfile plus path remapping and deterministic archive controls; each archive includes `sysdhardener-ebpf`, `completions/`, and `man/`; each target SBOM records the component/hash and target property. Local Cargo builds keep `bpf-observe` opt-in. |
| Reproducible builds | Release build sets `SOURCE_DATE_EPOCH`, remaps source/Cargo paths with `--remap-path-prefix`, creates a deterministic gzip/tar archive, and `scripts/verify-reproducible-release.sh` verifies two independent builds in the pinned Nix environment | **Partially qualified:** local same-environment double-build produced byte-identical binary, archive, and SBOM. **Remaining gap:** the same double-build comparison is not yet run remotely. The GitHub-hosted runner image is intentionally not digest-pinned because Dependabot cannot update runner-image digests; Actions are pinned to full commit SHAs and updated through Dependabot. |
| Checksums | `sha256sum` files are published for the archive and SBOM; release workflow installs Sigstore cosign and publishes keyless-signed `.bundle` files for both checksum files | unsigned checksum files remain plain text, but their Sigstore bundles are verified with `scripts/verify-release-signature.sh` (local ephemeral-key self-test passed); keyless signing and remote attestation execution are recorded as `UNVERIFIED_REMOTE` until an actual GitHub workflow run is captured. Release workflow actions are pinned to full commit SHAs and kept current by `.github/dependabot.yml`; the hosted runner image is not digest-pinned because Dependabot cannot update it. |
| SBOM | `scripts/generate-sbom.py [--target]` emits deterministic CycloneDX 1.5 JSON from `cargo metadata --locked`; release workflow publishes per-target `.cdx.json` and checksums | Local SBOM generation and validation pass for all three targets (`check-release-qualification.py --sbom`); remote release workflow publication is not yet exercised. |
| aarch64 | Cross build + qemu-aarch64 runtime smoke (`scripts/test-cross-targets.sh`), release archive + SBOM | **Qualified release target:** glibc 2.35 cross-build and CLI runtime smoke; systemd VM observation matrices remain x86_64 reference-VM evidence. |
| musl/static binary | Static cross build + x86_64 runtime smoke (`scripts/test-cross-targets.sh`), release archive + SBOM | **Qualified release target:** static musl CLI runtime smoke; live kernel observation matrices remain glibc reference-VM evidence. |
| Release metadata | `scripts/check-release-metadata.py` and pre-push guard enforce version bump and non-empty changelog entry | Working; must stay green for every release. |

## Release-qualification checklist

A release is qualified only when every applicable item has evidence:

- [ ] `scripts/check-release-metadata.py` passes against the base branch/release commit (version strictly greater, matching non-empty `CHANGELOG.md` section).
- [ ] `bash scripts/ci.sh` passes all 9 gates (fmt, clippy `-D warnings`, workspace/all-feature tests, source-size ceiling, Nix single-source, cargo-deny, secret scan, CI single-source, script/workflow lint).
- [ ] `.github/workflows/release.yml` builds `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, and `aarch64-unknown-linux-gnu` with `--locked --release` and the pinned Rust toolchain.
- [ ] Release archives for `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, and `aarch64-unknown-linux-gnu` contain `sysdhardener`, `sysdhardener-ebpf`, `README.md`, `LICENSE`, `completions/`, and `man/`; executable smoke tests pass on x86_64 and under qemu-aarch64, and the object is a BPF ELF (`EM_BPF`).
- [ ] `sha256sum --check` passes for the archive and SBOM; `scripts/verify-release-signature.sh --self-test` passes; keyless bundle/attestation remote execution is recorded as unverified unless captured.
- [ ] `scripts/verify-reproducible-release.sh` passes (same-environment binary, archive, and SBOM byte equality); remote double-build comparison is recorded when captured, while hosted runner images are intentionally not digest-pinned because Dependabot cannot update them.
- [ ] `python3 scripts/check-release-qualification.py --target <qualified-triple> --artifact <tarball> --sbom <cdx.json>` passes for each archive.
- [ ] Behavioral VM matrices pass for the release scope: socket families (`vm-behavior-matrix.sh`), kernel/path/device restrictions (`vm-restrictions-matrix.sh`), process/memory/IPC restrictions (`vm-process-restrictions-matrix.sh`), endpoint/filesystem-type restrictions (`vm-endpoint-fstype-matrix.sh`), and the gated seccomp prototype evaluation (`vm-seccomp-prototype-eval.sh`).
- [ ] `docs/directive-coverage.md` matches the emitted directives and keeps `SystemCallFilter=` deferred/experimental-only.
- [ ] No new target is advertised without target installation, CI build, release artifact, and VM evidence.
- [ ] `scripts/check-release-qualification.py --target <triple>` returns `QUALIFIED` for the shipped target and `REFUSED` for unsupported targets.
- [ ] Scope audit confirms no automatic apply, permanent daemon, large UI, or `1.0` commitment is introduced.

## Explicit refusal policy

Requests for unqualified platforms must fail closed:

```sh
python3 scripts/check-release-qualification.py --target riscv64gc-unknown-linux-gnu
# REFUSED: ... (exit 2)
```

The project does not fall back to best-effort builds or compatibility claims
for unqualified targets. Adding a new qualified target requires CI build/test
coverage, release artifact packaging, and disposable-VM behavioral evidence in
the same change.
