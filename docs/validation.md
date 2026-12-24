# Validation and Reference Environment

## Validation strategy

The project uses deterministic-first validation: typed parsing and mapping tests, adversarial fixtures, golden output, live ptrace/attach tests, eBPF loader tests, and CLI end-to-end tests. CI runs these through `scripts/ci.sh` alongside formatting, Clippy, dependency, source-size, and consistency checks.

## Reference host boundary

Nix supplies user-space tools only. The host must supply hardware virtualization, `/dev/kvm`, libvirt or virtqemud, networking, and appropriate permissions. Checks are read-only:

```sh
grep -m1 -o -E 'vmx|svm' /proc/cpuinfo
ls -l /dev/kvm
lsmod | grep -E '^kvm'
command -v virsh
systemctl is-active virtqemud.socket
ip route show default
id
```

The reference VM was verified on 2026-08-22 as Ubuntu 26.04 LTS (resolute), x86_64, kernel `7.0.0-28-generic`, systemd `259.5-0ubuntu3`, and cgroup v2. The image checksum was verified against the Ubuntu `SHA256SUMS`; SSH uses a cloud-init-seeded key, disabled password/root login, and loopback-only host forwarding.

## Performance findings

The release fixture pipeline scales linearly with event count. The 1M-event case took about 2.38 seconds and peaked at about 558 MiB RSS on 2026-12-13 (release build) for the original address-family fixture. A heavier 2026-12-24 soak fixture mixing filesystem, capability, syscall, and address-family events (1,000,000 events, 176,055,886 bytes) passed repeated deterministic replay with release binary SHA-256 `4af15acd61c2ce4a16a7b006ced5d554bae68017d0242275148a467128ea749d`: first cold run 22.232 s, warm run 8.458 s, peak RSS 695.6 MiB, identical report SHA-256 `c1136dda2ea7a4f7363fe9aa5c3c3bb32a8645a24148840c625f46495a89f6a3`, within the 30 s / 768 MiB soak budget. Parsing and filesystem evidence aggregation dominate runtime; aggregation, recommendation, projection, and serialization operate on small per-family aggregates. The nightly soak job relaxes the 1M stress budget to 60 s / 1024 MiB to absorb cold-cache and runner variance.

TRACE logging is bounded by `--max-trace-events` (alias `--max-raw-events`) and routed to a dedicated debug file; at 100K events, the measured full-cap trace run was about 2.5 times the default INFO run. The current scope does not require optimization, but streaming/one-pass parsing is the main future performance opportunity.

Live capture is bounded independently of logging. The default retention budget is 1,000,000 events and 256 MiB of estimated event data. `observe` also defaults to a 300,000 ms window; `attach` accepts `--duration-ms`; `bpf-observe` defaults to a 10,000 ms window. `--max-events`, `--max-bytes`, and `--duration-ms` (where applicable) override these limits. Once a budget is reached, later events are counted as dropped and the run is marked inconclusive: report `event_loss.truncated` is `true`, live coverage is `degraded`, and actionable settings are withheld. A duration-truncated spawn additionally reports `process_tree=partial` and `target_status=unknown`. The duration timer is one-shot and pending alarms are discarded before the previous signal handler is restored. `0` disables the corresponding count or duration limit.

## eBPF VM qualification (v0.11.0 branch)

On 2026-12-22, the feature-built CLI (`--features bpf-observe`, debug build
SHA-256 `04f80968f90cf751fd98088ed4f14e9bf3aa1dad50c527e3e68b4885b239130f`) and the compiled eBPF object (SHA-256 `be61257c0d793bb60141e073f22374a42bc6c02b56dfcb342951b73c2c314421`) were
exercised on the disposable Ubuntu 26.04 reference VM (kernel
`7.0.0-44-generic`, systemd `259.9-0ubuntu0.1`) with
`scripts/vm-ebpf-matrix.sh`.

Result: `VM_EBPF=PASS`. The matrix verified `bpf-observe --help`, startup
preflight refusals (`object_missing_or_unreadable`, `object_invalid_or_missing_symbols`,
`cgroup_not_v2`, and non-root `privilege_missing`, all exit 4 with no config),
real systemd service-cgroup capture (20 events, service PID and cgroup present,
`execution_context=cgroup_observed`, `evidence_sufficient=false`, config
withheld), capture-fixture replay, empty-capture inconclusive exit 6, and
`--max-events 1` event-loss/truncation exit 6. Cleanup removed probe units and
files. This qualifies the current branch's preflight and cgroup capture path on
one VM; it does not expand the IPv4/IPv6 cgroup sockaddr scope.

## Seccomp production VM qualification (v0.11.0 branch)

On 2026-12-22, the feature-built CLI (`--features bpf-observe`, debug build
SHA-256 `bdcd44d8089f27eb516bf5baab85aa5624f7afaa23bb1eb493a683e5f9f1ced9`) was exercised on the disposable Ubuntu 26.04 reference VM
(kernel `7.0.0-44-generic`, systemd `259.9-0ubuntu0.1`) with
`scripts/vm-seccomp-production-matrix.sh`.

Result: `VM_SECCOMP_PRODUCTION=PASS`. The matrix verified deny-list and
allow-list config derivation from complete merged syscall fixtures,
`SystemCallFilter=~@privileged ...` / `SystemCallFilter=@basic-io read` plus
`SystemCallArchitectures=native` and `SystemCallErrorNumber=EPERM`,
`systemd-analyze verify` for both policies, fail-closed refusals with no
config (`argument_predicate_not_emittable:mmap`, `single_window`, `dropped_events`,
`known_observation_gaps`, `unknown_syscall_group:@bogus`), `bpf-observe`
seccomp refusal exit 4, and real systemd service enforcement: baseline
`unshare(CLONE_NEWNET)` succeeded while under deny-list it returned `EPERM`
(errno 1) and file write still succeeded. Cleanup removed probe units/files.

## Cross-mode runtime edge-case VM qualification (v0.11.0 branch)

On 2026-12-22, `scripts/vm-runtime-edge-matrix.sh` was run on the disposable
Ubuntu 26.04 reference VM with the feature-built CLI (SHA-256 `bdcd44d8089f27eb516bf5baab85aa5624f7afaa23bb1eb493a683e5f9f1ced9`) and
eBPF object (SHA-256 `be61257c0d793bb60141e073f22374a42bc6c02b56dfcb342951b73c2c314421`). Result: `VM_RUNTIME_EDGE=PASS`.

Verified: observe event-loss/truncation (`--max-events 0`, exit 6,
`event_loss.truncated=true`, config withheld); attach zero-capture to an idle
target (exit 6, report preserved, target still alive after detach); eBPF
zero-capture service (exit 6, report preserved, config withheld); seccomp
single-window refusal (exit 0, no config, report coverage `syscalls=partial`,
`evidence_sufficient=false`); all generated report/findings artifacts had mode
`0600`; probe units/files cleaned up.

## Phase 3-5 reference-VM qualification (2026-12-23)

On 2026-12-23, the feature-built CLI (`--features bpf-observe`, debug build
SHA-256 `a5244a4bed94b55d3205457372a7066691fcd34d65ca54b5e238a4c529120dae`) and
compiled eBPF object (SHA-256
`be61257c0d793bb60141e073f22374a42bc6c02b56dfcb342951b73c2c314421`) were
exercised on the disposable Ubuntu 26.04 reference VM (kernel
`7.0.0-44-generic`, systemd `259.9-0ubuntu0.1`).

Results:
- `VM_RUNTIME_EDGE=PASS`
- `VM_SECCOMP_PRODUCTION=PASS`
- `VM_EBPF=PASS`
- `VM_NEW_DIRECTIVES=PASS`
- `VM_ENDPOINT_FSTYPE=PASS`
- `VM_PROCESS_RESTRICTIONS=PASS`
- Behavior matrix: 18/18 checks passed (Redis + HTTP baseline/hardened/fault/rollback)
- Live `observe --scenario startup --capture-fixture` recorded `scenario`,
  `executable`, `duration_ms`, `target_systemd_version`, `capture_kernel_version`,
  fd tokens, errno tokens, and endpoint tokens; audit reported 8 SD + 41
  extended assessments with no secret leakage; `policy approve` redacted a
  synthetic secret from the baseline file and `policy drift` reported unchanged.

VM matrix scripts were corrected to pass `--target-systemd-version` for
replayed fixtures (matching explicit target resolution) and
`vm-behavior-matrix.sh` now passes `--emit-config` for generated drop-ins.
Probe units/files were cleaned up and the reference VM was returned to shut
off state.

## Real-service workload qualification (2026-12-24)

On 2026-12-24, a feature-built CLI (`--features bpf-observe`, debug build
SHA-256 `8bbb7dc7726879bd540c8e11ed37cee22671a5c1794653aedb41462714da3c8d`)
was exercised on the disposable Ubuntu 26.04 reference VM (kernel
`7.0.0-44-generic`, systemd `259.9-0ubuntu0.1`) with
`scripts/vm-real-services-matrix.sh`. Result: `VM_REAL_SERVICES=PASS`,
16/16 checks passed.

Real service binaries on the VM were nginx `1.28.3`, Redis `8.0.5`,
OpenSSH `10.2p1` (OpenSSL `3.5.5`), and Python `3.14.4`. Verified behavior:

- **nginx (real service, two windows):** `observe` captured a `normal` window
  (217 events) and a `maintenance` window (332 events) covering startup,
  loopback HTTP requests, `SIGHUP` reload, access-log rotation with `SIGUSR1`,
  post-rotation requests, and clean shutdown. Both captures recorded
  executable, scenario, pid/cgroup attribution, inet/unix events, and
  filesystem evidence. `merge-fixtures` merged them into independent windows;
  replay, `explain`, and Markdown report recognized `normal` +
  `maintenance`, `windows_evaluated >= 2`, and exercised address-family,
  filesystem, and process-tree domains.
- **Redis (systemd unit + `attach`):** a temporary systemd unit ran
  `redis-server` on loopback; `attach` captured 173 events while a client
  performed `SET`/`GET` and `SAVE`, recorded `attach_observed` execution
  context and a valid fixture, and offline `audit` of the unit produced all 8
  SD assessments.
- **OpenSSH `sshd`:** an isolated `sshd -D` instance accepted a real public-key
  SSH handshake using temporary host/client keys, producing a 631-event capture
  with inet/inet6/netlink/unix and filesystem evidence; temporary test user and
  keys were removed on exit.
- **systemd socket/timer activation:** a real socket-activated Python service
  served a request over `ListenStream=`, and a real `.timer` triggered a
  oneshot service. `audit` discovered both trigger units for the service and
  mapped `.socket`/`.timer` requests to the activated service, reporting
  `ListenStream` and `OnActiveSec` metadata.
- All live captures carried degraded coverage because known observer gaps are
  recorded; actionable configuration was correctly withheld while replay,
  report, explain, and audit outputs remained valid. Temporary units, SSH keys,
  socket assets, and the test user were cleaned up by the script; reports and
  fixtures remain under the private `/run/sysd-real-services.*` evidence
  directory for inspection.

## Kernel-side and fuzz verification

Stable CI stays separate from privileged/nightly work. `.github/workflows/kernel.yml`
runs on a nightly schedule and manual dispatch:

- `nightly-ebpf-build` enters the pinned Nix dev shell, builds the eBPF object,
  builds the `bpf-observe` loader, runs the loader/object compatibility test,
  and uploads the object artifact.
- `bounded-fuzz-smoke` installs `cargo-fuzz` on nightly and runs the standalone
  `fuzz/` targets for 30 seconds each. The targets are `fixture_parser`,
  `wire_decoder`, `baseline_json`, `policy_compare`, and `report_render`.

The stable `scripts/ci.sh` gate does not depend on either job. Local bounded
smoke on 2026-12-13 completed 29,739 fixture-parser runs and 109,831 decoder
runs with no crash. On 2026-12-24 a longer 60-second-per-target run completed
without crash: `fixture_parser` 512,156 runs, `wire_decoder` 3,672,095 runs,
`baseline_json` 136,663 runs, `policy_compare` 471,736 runs, and
`report_render` 898,475 runs. Deterministic fixed-seed parser/decoder fuzz
tests and the new security/redaction tests remain part of stable CI.

The scheduled `large-fixture-soak` job builds the release CLI and runs
`scripts/soak-large-fixture.py` with 1,000,000 mixed events for two
iterations, checking byte-identical reports, wall time, and peak RSS.

## Disposable VM behavior matrix

On a disposable systemd VM with Redis, Python 3, curl, and iproute2 installed,
run the matrix as root with a trusted build of the CLI:

```sh
sudo bash scripts/vm-behavior-matrix.sh --disposable-vm /absolute/path/to/sysdhardener
```

The harness uses temporary units with dynamic users, loopback-only Redis and
HTTP listeners, and a synthetic IPv4 fixture for each workload. It runs
`systemd-analyze verify` before each phase and preserves reports, unit logs,
effective drop-ins, and `results.tsv` under a private `/var/tmp` directory.
It removes the temporary units and probe assets on exit.

| Phase | Redis SET/GET and HTTP file read | Fixed AF_UNIX socket probe |
| --- | --- | --- |
| Baseline | Succeed | Allowed |
| Generated `AF_INET` allowlist | Succeed | Blocked with `EAFNOSUPPORT` |
| Deliberately restrictive `AF_UNIX` control | Both service failures detected | Allowed |
| Rollback | Succeed again | Allowed again |

All 18 recorded checks passed on Ubuntu 26.04.1, kernel `7.0.0-44-generic`,
systemd `259.9-0ubuntu0.1`, Redis `8.0.5`, and Python `3.14.4`. This qualifies
socket-family behavior on one kernel/systemd pair, not filesystem or capability
enforcement, other host versions, or completeness of a captured workload.

## Kernel/path/device restriction behavioral matrix

`scripts/vm-restrictions-matrix.sh --disposable-vm <binary>` validates the
kernel, clock, hostname, path, device, proc, umask, and read-only candidates on
a disposable systemd VM. It generates a drop-in from a complete fixture,
checks it with `systemd-analyze verify`, runs baseline and protected transient
units, and asserts both that baseline operations succeed and that the
protected unit blocks or isolates them.

On 2026-12-21 in the Ubuntu 26.04 reference VM (kernel `7.0.0-44-generic`,
systemd `259.9-0ubuntu0.1`) all 22 checks passed: sethostname, clock_settime,
syslog(2), init_module, `/proc/sys` writes, `/dev/kmsg` visibility, `/etc/app`
write protection, UMask mode `0666` -> `0644`, private `/tmp`/`/var/tmp`,
`/proc/cpuinfo` hiding (`ProcSubset=pid`), `/proc/1/status` hiding
(`ProtectProc=invisible`), and `/proc/self/status` remaining readable. This
validates one kernel/systemd pair; candidates remain provisional.

## Process/namespace/memory/IPC restriction behavioral matrix

`scripts/vm-process-restrictions-matrix.sh --disposable-vm <binary>` validates
the argument-sensitive process restriction group on a disposable systemd VM.
It generates a drop-in from safe-argument evidence, checks it with
`systemd-analyze verify`, runs baseline and protected transient units, and
asserts both that baseline operations succeed and that the protected unit
blocks or isolates the matching operations.

On 2026-12-21 in the Ubuntu 26.04 reference VM (kernel `7.0.0-44-generic`,
systemd `259.9-0ubuntu0.1`) all 22 checks passed: namespace creation,
realtime scheduling, SUID chmod, personality changes, RWX mappings, and host
IPC/user namespaces were blocked or isolated only under the generated drop-in;
safe chmod and RW mappings still worked; baseline SysV shared memory persisted
after the unit stopped while `RemoveIPC=yes` removed it. `LockPersonality=yes`
on this systemd build also blocks the personality query syscall, so the
derivation treats query arguments as used/suppressed. This validates one
kernel/systemd pair; candidates remain provisional.

## Endpoint and filesystem-type restriction behavioral matrix

`scripts/vm-endpoint-fstype-matrix.sh --disposable-vm <binary>` validates
endpoint-based IP filtering, private network isolation, and filesystem-type
restriction on a disposable systemd VM. It generates drop-ins from endpoint
and filesystem-type fixtures, verifies them with `systemd-analyze verify`, and
compares baseline and protected transient units.

On 2026-12-21 in the Ubuntu 26.04 reference VM (kernel `7.0.0-44-generic`,
systemd `259.9-0ubuntu0.1`) all 18 checks passed: `IPAddressAllow=127.0.0.1`
allowed loopback 127.0.0.1 while `IPAddressDeny=any` blocked 127.0.0.2 and
::1; `PrivateNetwork=yes` changed the network namespace and blocked the host
service connection; `RestrictFileSystems=devtmpfs ext4 proc tmpfs` kept ext4,
proc-self, and /dev/null readable while denying sysfs. The matrix also
confirms the systemd 259 incompatibility between `PrivateUsers=yes` and
`RestrictFileSystems=` (`bpf-restrict-fs` inner BPF map creation fails), so
PrivateUsers is withheld when RestrictFileSystems is emitted. This validates
one kernel/systemd pair; candidates remain provisional.

## Experimental seccomp prototype evaluation

`scripts/vm-seccomp-prototype-eval.sh --disposable-vm <prototype-binary>` runs
the gated experimental prototype on the reference VM. On 2026-12-21 (Ubuntu
26.04, kernel `7.0.0-44-generic`, systemd `259.9-0ubuntu0.1`) the allow-list and
deny-list experimental policies passed `systemd-analyze verify`, partial/single
window/unsupported-architecture/unsupported-syscall inputs were refused without
emitting policy, and a controlled service under the experimental deny-list
policy preserved file read/write while `unshare(CLONE_NEWNET)` was blocked with
`EPERM` (`VM_SECCOMP_PROTOTYPE=PASS`). The same evaluation was repeated on
2026-12-24 with prototype binary SHA-256
`7f380411e97f351425cbe14c9618068051544047a78268ac53dcb6e91e2e9a89` on the same
reference VM and passed all four refusal cases, both `systemd-analyze verify`
checks, baseline controlled-service checks, and experimental deny-filter
enforcement. This is prototype evidence only: `SystemCallFilter=` remains
unemitted by the production pipeline and is not qualified for production use.

## Release packaging evaluation

`docs/release-support.md` publishes the explicit support matrix,
release-qualification checklist, packaging gaps, and refusal policy. The only
qualified release target is `x86_64-unknown-linux-gnu` (Linux x86_64, glibc
>= 2.35) built by `.github/workflows/release.yml`; `aarch64`, `musl`, and other
targets are explicitly refused. Packaging evaluation records deterministic
reproducible packaging controls and SBOM generation (local same-environment
double-build verified byte-identical), while remote runner digest pinning and
externally signed checksums/attestations remain explicit gaps; no `1.0`
commitment is made.

On 2026-12-21 a locked release build was packaged as
`sysdhardener-linux-x86_64.tar.gz` with a SHA-256 checksum, verified by
`scripts/check-release-qualification.py --target x86_64-unknown-linux-gnu
--artifact ...` (checksum, archive contents, `--help`, `--version`), while
`aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-musl` requests were
refused with exit code `2`.

## Limitations

The implementation is recommendation-only. It does not apply systemd settings, provide service deployment packaging, or claim complete syscall, path, LSM, or capability coverage.
