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
- Individual hardening directives are runtime-gated by the host systemd version
  (v211 through v250 for implemented directives); unsupported directives are
  omitted rather than emitted.
- Behavioral validation evidence exists for the disposable Ubuntu 26.04
  reference VM (kernel `7.0.0-44-generic`, systemd `259.9-0ubuntu0.1`) and for
  `systemd-analyze verify` syntax checks with systemd 259/262. This is not a
  claim of support for every kernel or systemd release pair.
- The tool remains recommendation-only: no automatic apply, no permanent
  daemon, and no web UI are distributed.

## Packaging evaluation

| Area | Current state | Gap / evaluation result |
| --- | --- | --- |
| Release build | `release.yml` builds `x86_64-unknown-linux-gnu` with pinned Rust `1.87.0`, `--locked`, and `Cargo.lock`; smoke-tests `--help` | Build is reproducible only in the loose sense of a pinned toolchain/lockfile; full reproducible-build qualification is not met. |
| Reproducible builds | `flake.lock`/`Cargo.lock` pin inputs and the release job pins Rust `1.87.0` | **Not qualified:** the GitHub runner image is not digest-pinned, no `SOURCE_DATE_EPOCH` or `--remap-path-prefix` is set, and local inspection shows build/registry paths embedded in the binary. No CI job compares two independent builds byte-for-byte. |
| Checksums | `sha256sum` is published alongside the archive | Checksums are **unsigned**; no GPG or Sigstore/cosign signature/attestation exists yet. |
| SBOM | No SBOM artifact is produced | **Gap:** add `cargo metadata`/CycloneDX or equivalent SBOM generation and publication during release qualification. |
| aarch64 | Dev shell definition and observer architecture tables exist | **Refused / not qualified:** missing target installation, CI matrix job, release artifact, and VM evidence. |
| musl/static binary | None | **Refused / not qualified:** no toolchain, artifact, or VM evidence; dynamic glibc release stays the only shipped binary. |
| Release metadata | `scripts/check-release-metadata.py` and pre-push guard enforce version bump and non-empty changelog entry | Working; must stay green for every release. |

## Release-qualification checklist

A release is qualified only when every applicable item has evidence:

- [ ] `scripts/check-release-metadata.py` passes against the base branch/release commit (version strictly greater, matching non-empty `CHANGELOG.md` section).
- [ ] `bash scripts/ci.sh` passes all 8 gates (fmt, clippy `-D warnings`, workspace/all-feature tests, source-size ceiling, Nix single-source, cargo-deny, secret scan, CI single-source).
- [ ] `.github/workflows/release.yml` builds `x86_64-unknown-linux-gnu` with `--locked --release` and the pinned Rust toolchain.
- [ ] Release archive contains `sysdhardener`, `README.md`, and `LICENSE`; `sysdhardener --help` succeeds from the extracted archive.
- [ ] `sha256sum --check` passes; checksum/signature/SBOM gaps are explicitly recorded until signed attestations and SBOMs are implemented.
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
