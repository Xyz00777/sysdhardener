# Release Support Matrix and Packaging Evaluation

**Status: evaluation output only. This is not a `1.0` commitment.** Platform
support is asserted only when the release artifact and the behavioral evidence
listed below exist. Unsupported targets must be explicitly refused rather than
built or described as best-effort supported.

## Release artifact support matrix

| Target | Platform / libc | Status | Evidence / notes |
| --- | --- | --- | --- |
| `x86_64-unknown-linux-gnu` | Linux x86_64, glibc >= 2.35 | **Qualified release target** | Built by `.github/workflows/release.yml` on `ubuntu-22.04` with Rust `1.87.0`, `--locked --release`, `--help` smoke test, tar.gz plus SHA-256 publication. Runtime behavior is qualified only for the behavioral matrix environments listed below. |
| `aarch64-unknown-linux-gnu` | Linux aarch64, glibc | **Not qualified — refused** | The flake exposes an `aarch64-linux` dev shell and the observer has architecture tables, but there is no installed target, CI build, release workflow job, or VM behavioral evidence. Refused by `scripts/check-release-qualification.py`. |
| `x86_64-unknown-linux-musl` | Linux x86_64, static musl | **Not qualified — refused** | No static build/release artifact, no musl toolchain in CI/Nix shell, and no VM evidence. README states no musl build is provided. Refused by the qualification script. |
| Other targets (macOS, Windows, other architectures, BSD) | — | **Unsupported — refused** | No build, CI, release, or runtime evidence. |

### Runtime and systemd compatibility scope

- The release artifact is a **Linux-only** dynamically linked executable. The
  README's glibc >= 2.35 statement reflects the Ubuntu 22.04 GitHub Actions
  runner; a locally built Nix binary may link a newer glibc and must not be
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
| Release build | `release.yml` builds `x86_64-unknown-linux-gnu` with pinned Rust `1.87.0`, `--locked`, and `Cargo.lock`, builds the eBPF object with Nix/`scripts/build-ebpf.sh`, enables `--features bpf-observe`, and smoke-tests `--help` plus `bpf-observe --help` | Pinned toolchain/lockfile plus path remapping and deterministic archive controls; the archive includes `sysdhardener-ebpf` and the SBOM records its component/hash. Local Cargo builds keep `bpf-observe` opt-in. |
| Reproducible builds | Release build sets `SOURCE_DATE_EPOCH`, remaps source/Cargo paths with `--remap-path-prefix`, creates a deterministic gzip/tar archive, and `scripts/verify-reproducible-release.sh` verifies two independent builds in the pinned Nix environment | **Partially qualified:** local same-environment double-build produced byte-identical binary, archive, and SBOM. **Remaining gap:** the same double-build comparison is not yet run remotely. The GitHub-hosted runner image is intentionally not digest-pinned because Dependabot cannot update runner-image digests; Actions are pinned to full commit SHAs and updated through Dependabot. |
| Checksums | `sha256sum` files are published for the archive and SBOM; release workflow installs Sigstore cosign and publishes keyless-signed `.bundle` files for both checksum files | unsigned checksum files remain plain text, but their Sigstore bundles are verified with `scripts/verify-release-signature.sh` (local ephemeral-key self-test passed); keyless signing and remote attestation execution are recorded as `UNVERIFIED_REMOTE` until an actual GitHub workflow run is captured. Release workflow actions are pinned to full commit SHAs and kept current by `.github/dependabot.yml`; the hosted runner image is not digest-pinned because Dependabot cannot update it. |
| SBOM | `scripts/generate-sbom.py` emits deterministic CycloneDX 1.5 JSON from `cargo metadata --locked`; release workflow publishes `.cdx.json` and its checksum | Local SBOM generation and validation pass (`check-release-qualification.py --sbom`); remote release workflow publication is not yet exercised. |
| aarch64 | Dev shell definition and observer architecture tables exist | **Refused / not qualified:** missing target installation, CI matrix job, release artifact, and VM evidence. |
| musl/static binary | None | **Refused / not qualified:** no toolchain, artifact, or VM evidence; dynamic glibc release stays the only shipped binary. |
| Release metadata | `scripts/check-release-metadata.py` and pre-push guard enforce version bump and non-empty changelog entry | Working; must stay green for every release. |

## Release-qualification checklist

A release is qualified only when every applicable item has evidence:

- [ ] `scripts/check-release-metadata.py` passes against the base branch/release commit (version strictly greater, matching non-empty `CHANGELOG.md` section).
- [ ] `bash scripts/ci.sh` passes all 8 gates (fmt, clippy `-D warnings`, workspace/all-feature tests, source-size ceiling, Nix single-source, cargo-deny, secret scan, CI single-source).
- [ ] `.github/workflows/release.yml` builds `x86_64-unknown-linux-gnu` with `--locked --release` and the pinned Rust toolchain.
- [ ] Release archive contains `sysdhardener`, `sysdhardener-ebpf`, `README.md`, and `LICENSE`; `sysdhardener --help` and `sysdhardener bpf-observe --help` succeed from the extracted archive, and the object is a BPF ELF (`EM_BPF`).
- [ ] `sha256sum --check` passes for the archive and SBOM; `scripts/verify-release-signature.sh --self-test` passes; keyless bundle/attestation remote execution is recorded as unverified unless captured.
- [ ] `scripts/verify-reproducible-release.sh` passes (same-environment binary, archive, and SBOM byte equality); remote double-build comparison is recorded when captured, while hosted runner images are intentionally not digest-pinned because Dependabot cannot update them.
- [ ] `python3 scripts/check-release-qualification.py --target x86_64-unknown-linux-gnu --artifact <tarball> --sbom <cdx.json>` passes.
- [ ] Behavioral VM matrices pass for the release scope: socket families (`vm-behavior-matrix.sh`), kernel/path/device restrictions (`vm-restrictions-matrix.sh`), process/memory/IPC restrictions (`vm-process-restrictions-matrix.sh`), endpoint/filesystem-type restrictions (`vm-endpoint-fstype-matrix.sh`), and the gated seccomp prototype evaluation (`vm-seccomp-prototype-eval.sh`).
- [ ] `docs/directive-coverage.md` matches the emitted directives and keeps `SystemCallFilter=` deferred/experimental-only.
- [ ] No new target is advertised without target installation, CI build, release artifact, and VM evidence.
- [ ] `scripts/check-release-qualification.py --target <triple>` returns `QUALIFIED` for the shipped target and `REFUSED` for unsupported targets.
- [ ] Scope audit confirms no automatic apply, permanent daemon, large UI, or `1.0` commitment is introduced.

## Explicit refusal policy

Requests for unqualified platforms must fail closed:

```sh
python3 scripts/check-release-qualification.py --target aarch64-unknown-linux-gnu
# REFUSED: ... (exit 2)
```

The project does not fall back to best-effort builds or compatibility claims
for unqualified targets. Adding a new qualified target requires CI build/test
coverage, release artifact packaging, and disposable-VM behavioral evidence in
the same change.
