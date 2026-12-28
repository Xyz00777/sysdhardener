# Validation and Reference Environment

## Validation strategy

The project uses deterministic-first validation: typed parsing and mapping tests, adversarial fixtures, golden output, live ptrace/attach tests, eBPF loader tests, and CLI end-to-end tests. CI runs these through `scripts/ci.sh` alongside formatting, Clippy, dependency, source-size, and consistency checks.

## Interpreting eBPF collection health

The loader polls the kernel ring for activity and defers conversion into
report events until capture stops. It chooses a power-of-two capacity from
64 KiB to 16 MiB, budgeting at most 1/64 of available memory, including
visible ancestor `memory.max` and `memory.high` headroom for the **observer**.
Unknown memory data caps the ring at 1 MiB. An insufficient budget refuses
capture. Retention limits for decoded events are separate.

Single-window JSON reports and fixtures include `bpf_collection`:

- `ring_bytes` is the capacity reported by the loaded kernel map.
- `received_records` counts raw records before decoding and pairing.
- `kernel_dropped_records` counts kernel-side losses including failed writes.

Entry and exit records can become one event. Do not subtract these counts
from the event total or add kernel losses to `dropped_events` a second time.
Multi-window merges retain aggregate loss, not a fictional shared ring.
Any detected kernel loss invalidates paired outcomes for that window.

The observer records selected bits from `open_tree`, `fsmount`, `fspick`,
`close_range`, `faccessat2`, `mount_setattr` and `fchmodat2`. These
`partial_*` fields are diagnostic; the observer does not dereference user
pointers. The argument and ABI gaps remain even with zero transport loss.
Only the selected cgroup is observed, starting after attachment.

## 0.13.0 optimized archive qualification — 2026-12-27

These are local, unsigned development builds. `scripts/qualify-release.sh`
checked the three packaged CLIs, SBOMs and ELF targets. All six archive and
SBOM checksums matched. The smoke tests include a deliberate bind conflict
and five-window replay: a native capture can produce an automatic deny-list,
but the same evidence labeled with the other ABI cannot. ARM64 ran under
QEMU user-mode with a checksum-pinned Ubuntu base, **not** a native ARM kernel.

| Archive target | SHA-256 of extracted `sysdhardener` |
| --- | --- |
| x86-64 GNU | `cd62312a911f196f4578f87d7a3f4fb2e35f7eebce6d50fc3966b4c0d32a3671` |
| x86-64 musl | `471d7d1bf6988be3dafad448424cdf8f253f96e7e54f3330c231dad555849357` |
| ARM64 GNU | `21a6062bb7389b411caeda6144420a9d02e0dbba07e2f6f877ca0f235d59d9d5` |

Each archive included the same eBPF object as the debug run below. The
unmodified x86-64 binaries were extracted into disposable KVM guests with
two vCPUs and 3 GiB RAM. Both guests used cgroup v2.

| Guest | Kernel / systemd | Review behavior | Automatic seccomp |
| --- | --- | --- | --- |
| Ubuntu 26.04.1 | `7.0.0-44-generic` / `259.9-0ubuntu0.1` | 26 passed | Workload succeeded, `unshare` returned `EPERM` only under enforcement |
| Ubuntu 24.04.5 | `6.8.0-155-generic` / `255.4-1ubuntu8.19` | 17 passed, 9 unavailable | Complete five-window replay produced other settings but no seccomp directives |

Both GNU and musl passed the eleven matrices listed in the debug section
plus `review` and `stress` on Ubuntu 26.04.1, including 26 real-service
checks per binary. On 24.04.5 each passed the six selected matrices:
`monitor`, `ebpf`, `runtime-edge`, `live-scenarios`, `review` and `stress`.
That is 38 successful matrix runs. A successful review run distinguishes
unavailable settings from tested behavior; it does not count them as passes.

`vm-review-matrix.sh` checks the CLI inventory and version boundaries, then
tests independently authored units against baselines. It does **not** promote
the 26 review items to generated settings. On systemd 255, six modern values
required newer versions; the manager also reported `-BPF_FRAMEWORK`, so
`SocketBindAllow`, `SocketBindDeny` and `RestrictNetworkInterfaces` were
unavailable. The kernel still supported the separate eBPF observer.

The original fixed-ring `vm-stress-matrix.sh` waited for eight cgroup and
five tracepoint links. In the GNU runs, steady traffic retained 40,489 events
on kernel 7.0 and 40,809 on 6.8 with no reported loss. Pausing only the reader
while the service issued 100,000 calls forced a ring overflow. Both runs
reported 173,799 lost records, marked retained outcomes unknown and withheld
configuration on capture and replay. Lost ring records are **not** a count of
distinct syscalls. Under CPU, memory and disk load with 21 tasks, the monitor
withheld numeric limits for three samples and suggested `TasksMax=42` after
ten complete samples. It withheld memory ceilings after pressure events.
These measurements do not establish safe limits for another workload.

Run the two additional matrices as root **inside a disposable VM only**.
Choose an executable directory rather than `/run` on systems mounting it
`noexec`:

```sh
bash scripts/vm-review-matrix.sh --disposable-vm /opt/qual/sysdhardener
bash scripts/vm-stress-matrix.sh --disposable-vm /opt/qual/sysdhardener \
  --object /opt/qual/sysdhardener-ebpf
```

## 0.13.0 development VM run — 2026-12-26

All eleven matrices below passed in a disposable KVM overlay on x86-64 Ubuntu
26.04.1 LTS, kernel `7.0.0-44-generic`, systemd `259.9-0ubuntu0.1`, cgroup v2.
This was a locked **debug** build, stripped of debug info and adjusted to use
the guest's ELF interpreter and libraries. It was not a release archive.

| Tested artifact | SHA-256 |
| --- | --- |
| Guest CLI | `d44d17c8d2cd6ccae5a6fe744b7097c5fc1b2db9407b6ea36b2622be73e0b2a0` |
| eBPF object | `33e289b010c6a450474291dce692c4bce28b1bd32809599203cfe22e96bb95a6` |

`doctor` detected all four probe calls. The following scripts run as root
**only inside a disposable VM**: `bash scripts/vm-NAME-matrix.sh --disposable-vm /absolute/path/to/sysdhardener`.
Append `--object /absolute/path/to/sysdhardener-ebpf` for `ebpf` and `runtime-edge`.
Keep `soak-live-capture.py` alongside the `live-soak` script.

| NAME | Observed result |
| --- | --- |
| `monitor` | Ten samples tracked socket activation metadata, the main PID, child, changed invocation and automatic restart. Numeric limits were withheld across the restart. Ten subsequent stable samples had no metric gaps, recorded disk writes and produced the expected `TasksMax` suggestion. |
| `ebpf` | 671 events, zero drops in the normal window. Observed the selected service and ten children, scheduler fork/exec/exit, successful `openat` and unknown socket-hook outcomes. Replay withheld configuration. Empty and deliberately budget-limited runs returned 6. |
| `live-scenarios` | Five independent ptrace windows exercised startup, writes, rotation, missing-file recovery and shutdown. Merging retained 1,490 events without drops. Automatic deny-list assessment used no mode or group overrides. |
| `seccomp-production` | Explicit allow/deny syntax checks, refusal cases and controlled deny-list enforcement passed. |
| `runtime-edge` | Loss, empty attach and detach, empty eBPF, seccomp refusal and artifact permissions passed. |
| `real-services` | 26 checks across nginx, Redis, PostgreSQL, memcached, OpenSSH, socket/timer activation and the user manager. |
| `behavior` | Redis and HTTP workload, intended denial, fault detection and rollback passed. |
| `restrictions` | Filesystem, device and `/proc` isolation probes passed. |
| `process-restrictions` | Process, memory and IPC restriction probes passed. |
| `endpoint-fstype` | Endpoint, network isolation and filesystem-type probes passed. |
| `live-soak` | High-rate capture retained 118,899 events (155 MiB peak RSS); the constrained run reported 18,194 drops. Attach/detach recorded 3,263 events. |

The live scenario test staged **only the three seccomp settings**. The workload
succeeded before and after enforcement. `unshare(CLONE_NEWNET)` succeeded at
baseline and failed with `EPERM` under the filter. Offline `validate` compared
1,354 successful calls with zero filter conflicts but returned `unknown` (6):
it omitted unsuccessful calls and could not evaluate the two companion settings.
A deliberate `~read` filter produced 121 conflicts and exit 4.

The guest exposed an invalid `BPF_F_ALLOW_MULTI` flag on `BPF_LINK_CREATE`.
The corrected loader requests zero explicit flags. This run does not establish
complete argument decoding, descendant-cgroup coverage, kernel ring overflow
handling under sustained pressure, or compatibility with other kernels and
architectures. The service tests do not qualify every review-only directive,
resource ceiling or deployment. Earlier dated results below apply to their
original builds.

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

Live capture is bounded independently of logging. The default retention budget is 1,000,000 events and 256 MiB of estimated event data. `observe` also defaults to a 300,000 ms window; `attach` accepts `--duration-ms`; `bpf-observe` defaults to a 10,000 ms window. `--max-events`, `--max-bytes`, and `--duration-ms` (where applicable) override these limits. Once a budget is reached, later events are counted as dropped and the run is marked inconclusive: report `event_loss.truncated` is `true`, live coverage is `degraded`, and actionable settings are withheld. A duration-truncated spawn additionally reports `process_tree=partial` and `target_status=unknown`. The duration timer is one-shot and pending alarms are discarded before the previous signal handler is restored. Zero event or byte budgets retain nothing. A zero ptrace duration disables its timer; use a positive window for eBPF.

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
SHA-256 `8db892feb738fa72ae81b6b4d1c7e0826e02a8b3b6a4c93809b608091e58a6cb`)
was exercised on the disposable Ubuntu 26.04 reference VM (kernel
`7.0.0-44-generic`, systemd `259.9-0ubuntu0.1`) with
`scripts/vm-real-services-matrix.sh`. Result: `VM_REAL_SERVICES=PASS`,
26/26 checks passed.

Real service binaries on the VM were nginx `1.28.3`, Redis `8.0.5`,
memcached `1.6.40`, PostgreSQL `18.7`, OpenSSH `10.2p1` (OpenSSL `3.5.5`), and
Python `3.14.4`. Verified behavior:

- **nginx (real service, two windows):** `observe` captured a `normal` window
  (217 events) and a `maintenance` window (333 events) covering startup,
  loopback HTTP requests, `SIGHUP` reload, access-log rotation with `SIGUSR1`,
  post-rotation requests, and clean shutdown. Both captures recorded
  executable, scenario, pid/cgroup attribution, inet/unix events, and
  filesystem evidence. `merge-fixtures` merged them into independent windows;
  replay, `explain`, and Markdown report recognized `normal` +
  `maintenance`, `windows_evaluated >= 2`, and exercised address-family,
  filesystem, and process-tree domains.
- **Redis (systemd unit + `attach`):** a temporary systemd unit ran
  `redis-server` on loopback; `attach` captured 171 events while a client
  performed `SET`/`GET` and `SAVE`, recorded `attach_observed` execution
  context and a valid fixture, and offline `audit` of the unit produced all 8
  SD assessments.
- **PostgreSQL (systemd unit + `attach`):** an isolated `initdb --auth=trust`
  instance ran under a temporary systemd unit; `attach` captured 307 events
  while `psql` created/inserted/selected rows, recorded `attach_observed`, and
  unit audit produced all 8 SD assessments.
- **memcached (systemd unit + `attach`):** a temporary memcached unit captured
  25 events during set/get client traffic and passed attach-context and audit
  checks.
- **OpenSSH `sshd`:** an isolated `sshd -D` instance accepted a real public-key
  SSH handshake using temporary host/client keys, producing a 631-event capture
  with inet/inet6/netlink/unix and filesystem evidence; temporary test user and
  keys were removed on exit.
- **systemd socket/timer activation:** a real socket-activated Python service
  served requests over `ListenStream=`, and an attached window captured live
  activation events (15 events); a real `.timer` triggered a long-running
  oneshot-style service whose live attach captured 25 events. `audit`
  discovered both trigger units and mapped `.socket`/`.timer` requests to the
  activated service, reporting `ListenStream` and `OnActiveSec` metadata.
- **`audit --user` real user manager:** `loginctl enable-linger` plus
  `user@1000.service` loaded a real per-user service and socket unit;
  `audit --user --json` reported `loaded.available=true`,
  `loaded.scope=user`, the real `fragment_path`, and discovered the user socket
  trigger.
- All live captures carried degraded coverage because known observer gaps are
  recorded; actionable configuration was correctly withheld while replay,
  report, explain, and audit outputs remained valid. Temporary units, SSH keys,
  socket assets, and the test user were cleaned up by the script; reports and
  fixtures remain under the private `/run/sysd-real-services.*` evidence
  directory for inspection.

## Live capture soak qualification (2026-12-24)

`scripts/vm-live-soak-matrix.sh --disposable-vm` ran `scripts/soak-live-capture.py`
as root on the same reference VM with CLI SHA-256
`8db892feb738fa72ae81b6b4d1c7e0826e02a8b3b6a4c93809b608091e58a6cb`.
Result: **`VM_LIVE_SOAK=PASS`**:

- High-rate `observe`: 10.228s wall, 41.7 MiB peak RSS, 23,263 events, no
  drops/truncation, exit 0.
- Event-budget loss (`--max-events 1000`, `--emit-config`): exit 6, 2.241s,
  44.0 MiB peak RSS, 9,819 dropped events recorded, truncated=true,
  `evidence_sufficient=false`, and `hardening.conf` withheld.
- Long-target `attach` detach: 3.000s window, 3.137s wall, 44.0 MiB peak RSS,
  1,300 events, target verified alive after detach, `attach_observed` report.
- Temporary workload assets were cleaned up automatically.

## Cross-target qualification (2026-12-24)

`scripts/test-cross-targets.sh` built and runtime-smoked both cross release
targets with Rust `1.87.0` and `zig`/`cargo-zigbuild`:

- `x86_64-unknown-linux-musl`: static release binary (SHA-256
  `4205e51722c802972a1449aad19c94ed2e15fea21ab15f6e46a20272a33052b5`),
  verified `statically linked`; runtime smoke covered `--version`, `--help`,
  `bpf-observe --help`, bash completion, man page, fixture analysis, SARIF
  report, `explain`, audit with 8 assessments, policy approve/drift.
- `aarch64-unknown-linux-gnu` (glibc 2.35 target): release binary (SHA-256
  `e20991c62cf9f349ec4a1648b0027d3120f20ead9bff24e7f02e4260bd56c540`),
  verified ARM aarch64 ELF; the same smoke suite passed under `qemu-aarch64`
  with Ubuntu 26.04 arm64 base rootfs (tarball SHA-256
  `b2b46a37324ea1954e93f293fe6d7c2241daf2fc298c4022e6e4caceeed74cab`,
  checksum-verified in script via `sha256sum`).
- Result: `CROSS_TARGET_MUSL=PASS`, `CROSS_TARGET_AARCH64=PASS`,
  `CROSS_TARGETS=PASS`. This qualifies the CLI fixture/audit/policy/report
  surface and artifact build for those targets; systemd VM observation matrices
  remain x86_64 reference-VM evidence.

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

## Coverage, property, and mutation testing

- `scripts/check-coverage.sh` runs `cargo llvm-cov --package sysdhardener-core
  --all-features --summary-only --fail-under-lines 85`. On 2026-12-24 the core
  package measured **88.98% line coverage** (8,230 lines, 907 missed), passing
  the 85% gate.
- `crates/sysdhardener-core/tests/property_invariants.rs` adds property tests
  for policy comparison symmetry/class inversion, scalar ordering monotonicity,
  list subset/superset classification, and fixture-merge accounting, worst
  coverage, scenario union, reverse-order invariants, and serialization
  roundtrip.
- `scripts/check-mutants.sh` runs `cargo-mutants` for
  `evidence_gate.rs` and `fixture_parse.rs`; the scheduled `mutation-testing`
  job runs it nightly. A local evidence-gate run found a missed
  `coverage_detail` string mutant, which led to added exact-detail tests in
  `evidence_gate_unit.rs`.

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

## Historical seccomp prototype evaluation (removed in 0.13.0)

The former `vm-seccomp-prototype-eval.sh` ran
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
enforcement. These results do not qualify the current automatic filter or any new observer path.

## Release packaging evaluation

`docs/release-support.md` publishes the explicit support matrix,
release-qualification checklist, packaging gaps, and refusal policy. Qualified
release targets are `x86_64-unknown-linux-gnu` (Linux x86_64, glibc >= 2.35),
`x86_64-unknown-linux-musl` (static x86_64), and `aarch64-unknown-linux-gnu`
(glibc >= 2.35); other targets are explicitly refused. Packaging evaluation
records deterministic reproducible packaging controls, per-target SBOM
generation with target properties (local same-environment double-build
verified byte-identical for x86_64-gnu), and `scripts/package-release-artifact.sh`.
Remote runner digest pinning is intentionally not used because Dependabot
cannot update runner-image digests; Actions are pinned to full SHAs and updated
via Dependabot. Remote keyless signing/attestation execution and the remote
double-build comparison remain explicit gaps until captured from a release
workflow run; no `1.0` commitment is made.

On 2026-12-24, version `0.12.0` release artifacts were packaged and verified
locally for all three qualified targets with `scripts/package-release-artifact.sh`
and `scripts/check-release-qualification.py` (checksum verification, archive
contents including completions/man, binary ELF target check, `--help`/
`bpf-observe --help`/`--version`, and SBOM validation):

- `sysdhardener-linux-x86_64.tar.gz` SHA-256
  `6f3c5f8048257eddb9fe354a1f0035b212db3752bd42f4821ddffe683f53063b`
- `sysdhardener-linux-x86_64-musl.tar.gz` SHA-256
  `f659f622fa842ee06fe75f33abd44af63ad288ac53f5bf315991daa03522f1c9`
- `sysdhardener-linux-aarch64.tar.gz` SHA-256
  `1531744d9cc669a281e4a49b141b93379d089df516939da3fdd4a2f44a101067`

The version `0.12.0` metadata bump and changelog entry pass
`scripts/check-release-metadata.py` against `origin/main` (`0.3.1 -> 0.12.0`).
No push or merge to `main` was performed.

## Limitations

The implementation is recommendation-only. It does not apply systemd settings, provide service deployment packaging, or claim complete syscall, path, LSM, or capability coverage.
