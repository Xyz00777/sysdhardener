# Changelog

## [0.13.2]

- Refresh dependencies and pinned GitHub Actions: clap 4.6.10, clap_mangen 0.3.4, insta 1.49.0, libc 0.2.192, thiserror 2.0.27, tracing 0.1.45; actions/upload-artifact v7.0.2, actions/download-artifact v8.0.2, actions/attest-build-provenance v4.2.2, cachix/install-nix-action v32.1.1, sigstore/cosign-installer v4.1.4.

## [0.13.1]

- Fix release qualification to tolerate harmless `readelf` warnings emitted on Ubuntu 22.04 build runners.

## [0.13.0]

- Add `features`, `monitor`, `coverage` and `validate`, runtime observer diagnostics and workload-specific hardening reviews. Collect service resource samples without a separate switch.
- Enable the eBPF CLI by default. Retire the separate seccomp prototype, its example and its Cargo feature; use the production evidence checks.
- Size the eBPF ring against available memory, poll for activity, and preserve transport loss counters on replay. Capture selected masked syscall flags without copying arbitrary argument data.
- Record the running system manager's BPF framework flag. Distinguish missing build support from unverified enforcement in network hardening reviews.
- Keep policy application outside the tool. `--emit-config` requests a file only; it never changes the running unit.

## [0.12.1]

- Gate publication on CI and checks of the packaged binaries, SBOMs, signatures and provenance. Add a dry run and recovery for incomplete releases without moving existing tags.
- Check target ABI, static linking, version and eBPF integrity; exercise packaged CLIs on GNU, musl and emulated ARM64.
- Replace the SIGTERM test's fixed startup delay with fixture readiness. Add Nix and distribution packaging and document verification and rollback.

## [0.12.0]

- Complete hardening-states roadmap phases 0-5: output-run manifest/invalidation, strict `--require-actionable` exit 6, capture provenance/window merging, directive registry/inventory, offline unit audit and candidate guard, `doctor`/`explain`, extended SD/EXT/NET/PRIV/RES assessments, policy profiles/baselines/exceptions/drift, report formats (Markdown/HTML/SARIF/NixOS/JSON), history/fleet commands, and VM qualification matrices.
- Add live observer metadata for fd/inheritance, errno/denied, socket-unit correlation, mount target/remount, mmap path/protection, and endpoint rotation/DNS uncertainty.
- Add real-service VM qualification (`vm-real-services-matrix.sh`): nginx normal/maintenance captures with reload and log rotation, Redis attach/audit, OpenSSH handshake capture, and socket/timer activation with trigger audit discovery.
- Bump release metadata to 0.12.0 and prepare release qualification for `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, and `aarch64-unknown-linux-gnu`: package completions/man pages and per-target SBOMs, verify artifacts with `scripts/check-release-qualification.py`, and add cross-target build/runtime smoke coverage (`scripts/test-cross-targets.sh`, qemu-aarch64 arm64 base rootfs, static musl host smoke).
- Add `scripts/ci-gate.sh` CI wrapper and integration threat guidance; add `completions`/`man` CLI commands; support per-user unit audit (`audit --user`), template/instance and explicit `TriggeredBy=` trigger discovery with mismatch reporting, `audit --diff`, and workload-coverage reporting.
- Harden file inputs and outputs (symlink/non-regular refusal, bounded single-handle reads, atomic private baseline/man writes, `O_NOFOLLOW` trace output) and add URL/environment/path credential redaction tests.
- Expand fuzzing to 5 targets (parser, decoder, baseline JSON, policy comparison, report rendering) with 60-second local runs; add 1M-event deterministic soak and live capture soak scripts/workflows; add core coverage gate (`cargo-llvm-cov`, 85% lines; measured 88.98%), property tests for policy comparison and fixture merging, and mutation-testing script/workflow.
- Extend real-service VM qualification to 26 checks (nginx, Redis, PostgreSQL 18.7, memcached 1.6.40, sshd, live socket/timer activation attach captures, and `audit --user` against a real systemd user manager); add disposable-VM seccomp prototype evaluation evidence and refresh architecture/operator runbook documentation.

## [0.11.0]

- Package `bpf-observe` in release builds with the compiled eBPF object, add startup availability preflight (`architecture`, object symbols, cgroup v2, effective capabilities), and document the observation-mode comparison table. Add `scripts/vm-ebpf-matrix.sh` with fresh reference-VM evidence.
- Add the opt-in production seccomp path (`--seccomp-mode allow-list|deny-list --seccomp-groups`), complete x86_64/aarch64 syscall catalogs, structured v2 syscall/argument evidence, systemd group validation, `SystemCallArchitectures=native`, `SystemCallErrorNumber=EPERM`, and typed fail-closed refusals. Add production VM and cross-mode runtime edge matrices; the experimental prototype remains separate.
- Add release signing/provenance controls: pinned GitHub action SHAs, Sigstore cosign bundle generation for checksum/SBOM assets, local signature self-test, and reproducible-release verification step. Remote keyless/attestation execution remains unverified until a captured workflow run; aarch64 and musl remain explicitly refused because target toolchains/VM evidence are unavailable.
- Update directive/documentation matrices and schema contracts; keep non-derivable directives and automatic host application out of scope.

## [0.10.0]

- Prepare 0.10.0 release metadata and packaging: deterministic/reproducible archive controls with path remapping, CycloneDX SBOM generation and publication, GitHub build-provenance attestation workflow step, and release qualification artifact/SBOM checks.
- Add release support matrix, release-qualification checklist, and explicit refusal policy (`docs/release-support.md`, `scripts/check-release-qualification.py`); document reproducible-build, signed-checksum, SBOM, aarch64, and musl gaps without making a `1.0` or unqualified platform claim.
- Add a gated experimental seccomp evaluation prototype (`seccomp-experimental` feature): architecture-validated allow-list/deny-list comparison, systemd syscall-group validation, argument-sensitive filter requirements, explicit failure policy, and fail-closed refusals for partial/single-window/incomplete evidence; never wired into production output.
- Add `docs/seccomp-evaluation.md` comparative design and a disposable-VM controlled-service evaluation script; `SystemCallFilter=` remains unimplemented/deferred research.
- Add argument-sensitive `RestrictNamespaces=`, `RestrictRealtime=`, `RestrictSUIDSGID=`, `LockPersonality=`, and `MemoryDenyWriteExecute=` candidates with safe/used/unknown argument classification; missing or truncated argument metadata fails closed.
- Add IPC and user-namespace restrictions (`PrivateIPC=`, `RemoveIPC=`, `PrivateUsers=`) plus observer syscall-argument capture for namespace, scheduler, mode, personality, memory-protection, shared-memory, and IPC calls.
- Extend directive coverage docs, README, and version gates for the process/memory/IPC restriction group.
- Add a disposable-VM process restriction behavior matrix covering baseline and protected workload checks for namespace, scheduling, SUID/SGID, personality, memory-mapping, IPC, and user-namespace directives.
- Add endpoint- and filesystem-metadata-gated `IPAddressAllow=`, `IPAddressDeny=`, `PrivateNetwork=`, and `RestrictFileSystems=` candidates, with sockaddr endpoint and statfs filesystem-type capture in the observer; unknown endpoints or path-only filesystem evidence fail closed.
- Withhold `PrivateUsers=` when `RestrictFileSystems=` is emitted to avoid the systemd 259 BPF-map/user-namespace startup conflict, and add a disposable-VM endpoint/filesystem-type behavior matrix.
- Add `ProtectKernelModules=`, `ProtectKernelLogs=`, `ProtectClock=`, and `ProtectHostname=` candidates derived from their corresponding capability syscalls, with per-directive systemd version gates and complete-coverage absence gating.
- Add path/device restrictions: `PrivateTmp=`, `PrivateDevices=`, `ProtectKernelTunables=`, `ProtectProc=`, `ProcSubset=`, `ReadOnlyPaths=`, `UMask=`, and identity-gated `DeviceAllow=`/`DevicePolicy=` candidates; observer captures device major/minor/kind and process umask metadata.
- Add a disposable-VM restriction behavior matrix covering baseline and protected workload checks for the new directives.
- Add fail-closed address-family evidence handling: unknown families are preserved in observed evidence but withhold actionable output, and the cgroup/eBPF mode cannot emit an incomplete allowlist; undecodable eBPF frames count as dropped events.
- Add existing process-tree attach discovery (dedicated service cgroup membership with `/proc` fallback), partial-coverage reporting, and full `PTRACE_INTERRUPT`/seize failure cleanup with bounded waits.
- Add exit code `6` and inconclusive classification for nonzero/signaled/unknown targets, empty captures, event loss, and interrupted attach; detailed and JSON reports are preserved.
- Make output report-only by default: `hardening.conf` requires `--emit-config` and is only written for actionable, conclusive runs; insufficient evidence refuses the file with diagnostics.
- Record target execution identity (effective UID/GID and supplementary groups) in reports, add `--target-uid`/`--target-gid`/`--target-groups` context selection, and warn on identity mismatches or unspecified root observation.
- Separate capability evidence into possible, observed, and substantiated classes; exclude unobservable audit capabilities and ambiguous observations from recommendations; limit raw/packet socket ambient grants to `CAP_NET_RAW`.
- Emit a valid systemd drop-in with a single `[Service]` section header and validate generated output with `systemd-analyze verify`.
- Publish the directive-coverage matrix in `README.md` and `docs/directive-coverage.md`, with documentation consistency tests.

## [0.5.0]

- Add fixture v2 live capture, deterministic replay, and multi-window merging with event provenance and loss accounting.
- Add a disposable-VM behavioral matrix for Redis and Python HTTP workloads, including generated drop-ins, fault detection, and rollback.
- Add a separate nightly eBPF build/loader workflow and bounded libFuzzer smoke targets for fixture and wire decoders.
- Correct fixture v2 filesystem evidence handling so filesystem events do not invalidate address-family coverage.

## [0.4.0]

- Add report schema v2 with execution context, tri-state systemd compatibility, per-domain coverage, target status, and event-loss metadata.
- Write artifacts atomically with explicit `0600` permissions, same-directory temporary files, and symlink refusal.
- Bound live capture by event count, estimated bytes, and observation duration; record dropped events and capture truncation, and keep truncated live runs inconclusive.
- Document least-privilege operation by mode and return typed ptrace/eBPF privilege refusals without changing target identity.
- Replace unsafe demo credentials with key-only disposable-VM instructions and add a CI secret scan.
- Add partial-attach, target-crash, privilege-refusal, and fixed-seed parser/decoder fuzz regressions.

## [0.3.1]

- Gate actionable hardening output on evidence sufficiency. Incomplete or degraded observations now preserve detailed findings and JSON reports while withholding actionable settings.
- Record the evidence domain and sufficiency state on every finding, detailed entry, and JSON report.
- Refresh locked dependencies to clear yanked releases and reported security advisories.
- Add a pre-push release metadata guard for version bumps and changelog entries.

## [0.3.0]

- Add automated demo and evaluation harness with web frontend simulation for university portal scenarios.
- Add comprehensive Redis client tests for fragmented socket responses, timeouts, and error handling.
- Expand filesystem sandboxing directives and regression tests for `ProtectHome=read-only` and `ReadWritePaths=`.
- Harden demo execution scripts (`demo/setup_demo.sh`, `demo/run_test.sh`) with startup connection retries and verified drop-in evaluation.

## [0.2.0]

- Add automated release metadata checks for pull requests.
- Publish a tested Linux x86-64 command-line binary and checksum with GitHub Releases.
