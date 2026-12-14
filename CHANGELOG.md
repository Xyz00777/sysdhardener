# Changelog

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
