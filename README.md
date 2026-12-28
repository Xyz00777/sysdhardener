# sysdhardener

**Usable Systemcall-Driven Hardening for systemd Services**

`sysdhardener` is a profiling CLI that observes the syscall behavior of Linux applications and automatically derives tailored systemd security directives—such as `RestrictAddressFamilies=`, `CapabilityBoundingSet=`, and filesystem isolation settings (`ProtectSystem=`, `ProtectHome=`, `ReadWritePaths=`).

It acts as a **recommendation engine only**: it derives candidate configurations from observed evidence; it **never applies** changes to host units or system configurations.

---

## Overview & Workflow

```
+------------------+         +------------------+         +-------------------+
|  Target Process  |  ===>   |   sysdhardener   |  ===>   | Output Artifacts  |
| (exec / daemon)  | ptrace  |  Version Gate &  |         | - hardening.conf  |
|                  |         |  Analysis Engine |         | - findings.txt    |
+------------------+         +------------------+         | - report.json     |
                                                          +-------------------+
```

1. **Observe:** The target service runs under `sysdhardener observe` (spawn) or `sysdhardener attach` (attach to existing PID). The tool watches address families (`AF_INET`, `AF_UNIX`, etc.), capability usage, and file path accesses across all child threads and forks.
2. **Analyze & Gate:** The engine aggregates event evidence and resolves the systemd compatibility target from `--target-systemd-version`, fixture target metadata, captured systemd metadata, or the live host probe. Directives are emitted only when compatibility is `supported` and evidence is sufficient; unknown, conflicting, or unsupported targets withhold configuration output.
3. **Generate:** Outputs drop-in configuration fragments and detailed human-readable audit findings without modifying any system state.

---

## Key Capabilities

- **Live Process Tracing (`observe`):** Spawns your application under a `ptrace` observer, tracking all forks, threads, and child processes to capture network socket creation, Linux capabilities, and filesystem write paths.
- **Process Attachment (`attach`):** Uses `PTRACE_SEIZE` on an existing process tree. Tracing can change timing. For read-only service snapshots, use `monitor` instead.
- **Dynamic Target Version Gating:** Resolves the compatibility target from an explicit `--target-systemd-version`, fixture `target_systemd_version`, captured `capture_systemd_version`, or the live `systemd --version` probe. Unresolved, conflicting, or unsupported compatibility is never treated as supported and cannot authorize `hardening.conf`.
- **Report-Only Default and Optional Drop-In:** Writes a transparent human-readable audit log (`findings.txt`) by default; `--emit-config` writes an actionable `[Service]` drop-in (`hardening.conf`) only when evidence is sufficient.
- **Structured Uncertainty & Provenance:** Outputs an optional machine-readable JSON report (`report.json`) detailing basis evidence, observation gaps, captured kernel/systemd provenance, resolved target version, execution identity, and unverified edge cases.
- **Execution Identity Context:** Records actual target UID/GID/supplementary groups and warns on identity mismatch or unspecified root observation (`--target-uid`, `--target-gid`, `--target-groups`).
- **Deterministic Fixture Replay (`analyze-fixture`):** Allows analyzing pre-captured trace envelopes for reproducible testing and CI pipelines.
- **Alternate Reports and Fleet Operations (`report`, `history`, `fleet`):** Converts findings to Markdown/HTML/SARIF/NixOS output, compares fixture report snapshots for regressions, and aggregates report JSON files into a partial-failure-preserving fleet inventory.
- **Offline Unit Audit and Diagnostics (`audit`, `doctor`, `explain`):** Resolves vendor units, ordered overrides, drop-ins, resets, and masks; compares loaded/offline views; assesses non-syscall unit policy groups; guards candidate drop-ins against weakening or invalid changes with temporary `systemd-analyze` checks; and reports environment readiness and per-finding suppression reasons. It never reloads or modifies the host manager.

---

## Quick Start & Usage

### Inspect a service without changing it

```sh
sysdhardener features --json
sysdhardener doctor --json
sysdhardener monitor --unit nginx.service --duration 10m --json
```

`features` describes this build, not what the kernel permits. `doctor` checks
local prerequisites and exercises syscall delivery on a disposable child.
`monitor` samples systemd state, activation relationships, service restarts,
cgroup v2 resource counters and member processes. It follows the unit name,
not just the initial PID. The default window is 30 seconds; use `s`, `m`, `h`
or `d` for 1 second to 7 days. Longer windows sample less often. Short peaks,
workers and restarts can be missed. Resource recommendations are for review,
not limits to install. No tracing, restart or reload is requested by `monitor`.

### 1. Observe a Real Service or Command

Profile an executable and its entire child process tree:

```sh
sysdhardener observe --output-dir ./hardening-out -- /usr/bin/<service-binary> <options-of-the-service>
```

- When you stop the service (via `SIGINT` / Ctrl+C, or `SIGTERM` from `systemctl stop`), `sysdhardener` forwards the signal for clean service shutdown, finalizes analysis, and writes the recommendation artifacts.
- Pass `--emit-config` to write `hardening.conf` when evidence is sufficient; report-only is the default.
- Pass `--show-pids` to include per-process (PID) attribution in the detailed findings report.
- Use `--target-uid`, `--target-gid`, and `--target-groups` (root required to change credentials) to run the target under the service identity and record it in reports.

### 2. Attach to a Running Process

Attach to an existing process PID via `ptrace` (existing descendants are
discovered by cgroup membership or a `/proc` fallback; partial attachment is
reported and withholds actionable output):

```sh
sysdhardener attach --output-dir ./hardening-out <process-id>
```

Pass `--target-uid`/`--target-gid` to compare the observed target identity
against the expected service context; mismatches are recorded in the detailed
and JSON reports and warned on stderr.

### Observation mode comparison

| Mode | Detection mechanism | Target scope | Evidence/capability coverage | Privileges/capabilities | Kernel/cgroup/systemd requirements | Availability/failure signal | Outcome semantics | Actionable output / limits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `observe` | Spawns the command as a child under ptrace (`PTRACE_TRACEME`) and follows fork, vfork, and clone children. | The spawned child and its process tree from startup. | Decodes observed syscall evidence for address families, capability use, and filesystem activity; coverage depends on the traced run and supported decoding. | No extra capability for a child it spawns. Root is required only when changing the child identity with `--target-uid`/`--target-gid`/groups. | Linux with supported observer architecture and ptrace; no cgroup or systemd requirement. | Spawn/ptrace errors are processing failures; empty capture, target failure/unknown status, event loss, or truncation is inconclusive (exit 6). | Syscall return values are observed; live outcome also depends on the spawned target's exit status and capture completeness. | Can produce candidates only when the evidence gate allows them; unexercised behavior is not covered. |
| `attach` | Uses `PTRACE_SEIZE` on the existing process and discovered process-tree threads/children. Discovery uses a dedicated systemd service cgroup when available, otherwise a `/proc` descendant scan. | Existing process plus discovered tree. Dedicated service-cgroup discovery can be complete; `/proc` fallback is partial because reparented descendants cannot be proven present. | Ptrace syscall evidence (address families, capability use, and filesystem activity) within the discovered and attached scope. | Same-UID ptrace permission for traceable targets, or `CAP_SYS_PTRACE` when required. | Linux with supported observer architecture and ptrace. A systemd service cgroup improves scope discovery but is not mandatory; `/proc` is the fallback. | Attach/ptrace errors are processing failures; partial discovery, empty capture, event loss, truncation, or interrupted attach is surfaced as degraded/inconclusive evidence (inconclusive outcome exit 6). | Syscall return values are observed; attach does not have a spawned target exit status, and interrupted/empty/incomplete capture is inconclusive. | Actionable output is withheld when process-tree coverage or other evidence is incomplete. |
| `bpf-observe` | Combines socket hooks with syscall and process tracepoints. | Selected cgroup during attachment; not proof of startup or descendant coverage. | Raw activity is not a complete decoded argument or filesystem trace. | Requires `CAP_BPF`, `CAP_NET_ADMIN` and `CAP_PERFMON`, or `CAP_SYS_ADMIN`. | Requires cgroup v2, compatible kernel hooks and matching object. | Startup availability preflight checks object symbols, cgroup, permissions and tracepoints. No silent fallback to ptrace. | Socket hook outcomes are unknown; missing or dropped records limit interpretation. | Address-family actionable output is withheld because address-family coverage is incomplete. The default loader needs a separate kernel object. |
| `monitor` | Read-only snapshots from systemd, cgroup v2 and procfs. | Named service across sampled invocations. | Activity, triggers, membership and resource metrics, not syscalls. | Read permissions for each metric. | System manager, systemctl and cgroup v2. | Missing fields are reported as gaps. | Counters may predate the window; short bursts can be missed. | Advisory only; no policy generation. |

### 3. Capture, Replay, and Merge Windows

Write a replayable v2 fixture from `observe`, `attach` or `bpf-observe`.
`monitor` produces snapshots, not a syscall fixture. Label each run with the
work it actually exercised:

```sh
sysdhardener observe --scenario startup --capture-fixture ./windows/startup.json \
  --output-dir ./hardening-out -- ./service
```

Replay it deterministically, or merge multiple scenario windows:

```sh
sysdhardener analyze-fixture --output-dir ./replay ./windows/startup.json
sysdhardener merge-fixtures --output ./all.json ./windows/*.json
sysdhardener coverage --fixture ./all.json
sysdhardener explain ./all.json --json
```

See [`docs/capture-replay.md`](docs/capture-replay.md) for the startup,
normal, maintenance, recovery, and shutdown checklist. Compare a proposed
drop-in against an independent capture with
`sysdhardener validate --candidate hardening.conf --fixture other.json`.
Even a conflict-free comparison is not proof the service will run.

### 4. Analyze a Recorded Fixture Envelope

Analyze deterministic, pre-captured JSON fixtures (useful for CI and regression testing):

```sh
sysdhardener analyze-fixture --output-dir ./hardening-out crates/sysdhardener-core/tests/fixtures/happy.json
```

Pass `--target-systemd-version <MAJOR>` to `analyze-fixture`, `observe`, `attach`, or `bpf-observe` to override the compatibility target explicitly. Captured kernel/systemd metadata and the resolved target are recorded as separate fields in fixture and report envelopes; conflicting merged metadata resolves to `unknown`.

### 5. Audit a Unit and Inspect Diagnostics

Resolve an installed or explicit unit offline, compare loaded/offline views, audit non-syscall policy groups, or guard a candidate drop-in:

```sh
sysdhardener audit --unit my-service.service --offline --json
sysdhardener audit --unit my-service.service --user --offline --json
sysdhardener audit --unit my-service.service --candidate ./candidate.conf --diff
sysdhardener doctor --json
sysdhardener explain crates/sysdhardener-core/tests/fixtures/happy.json --json
sysdhardener report crates/sysdhardener-core/tests/fixtures/happy.json --format sarif
sysdhardener history old.json new.json --json
sysdhardener fleet ./reports --json
sysdhardener policy apply --profile strict --unit-file ./demo.service --fixture ./fixture.json --json
sysdhardener policy approve --unit demo.service --unit-file ./demo.service --approved-by ops --baseline ./baseline.json
sysdhardener policy drift --baseline ./baseline.json --unit-file ./demo.service --json
sysdhardener completions bash
sysdhardener man --output-dir ./man
```

`audit` supports system and per-user units (`--user`), discovers associated
`.socket`/`.timer` trigger units (and maps trigger-unit inputs to the service
they activate), and can print a redacted unified `--diff` for candidate
drop-ins. `explain` and Markdown/HTML reports include workload coverage that
separates domains actually exercised from domains only inferred absent.

See [`docs/unit-audit.md`](docs/unit-audit.md) for override/reset/mask rules, assessment semantics, candidate weakening guards, and temporary offline verification. For read-only CI/SARIF/drift patterns and their failure modes, see [`docs/ci-integration.md`](docs/ci-integration.md).

---

## Output Artifacts

Running `sysdhardener` is **report-only by default**: it writes diagnostic
findings and leaves configuration generation as an explicit opt-in.

### 1. `hardening.conf` (Optional systemd Drop-In, `--emit-config`)
Pass `--emit-config` to write an actionable systemd drop-in. The file is only
created when the central evidence gate marks the run actionable. A known
socket-delivery gap can suppress network settings while leaving independently
supported filesystem settings available. Event loss, incomplete process scope,
identity failures and unclassified gaps block the whole file. Detailed and JSON
reports retain the reasons. The output contains a warning line, one `[Service]`
header, and the derived settings:
```ini
# WARNING: settings below are provisional and unverified; validate before use.
[Service]
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=~CAP_SYS_ADMIN
ProtectSystem=strict
ProtectHome=yes
ProtectControlGroups=yes
ReadWritePaths=/var/log/my-service /var/lib/my-service
```
*(This illustrative fragment assumes no observed home-path access; home accesses change the `ProtectHome=` candidate as described below. Validate every generated drop-in with `systemd-analyze verify` before use.)*

### 2. `findings.txt` (Detailed Audit Report)
A human-readable record listing every proposed directive alongside observed syscall counts, risk levels, and justifications:
- Identifies whether capabilities were actively exercised or absent.
- Explains filesystem path clustering used to form `ReadWritePaths=` and `ReadOnlyPaths=`, plus observed proc/sys/device/umask evidence.
- Notes compatibility support based on the resolved systemd target version.

### 3. `report.json` (Optional Machine Envelope)
When `--json <PATH>` is specified, writes the versioned report envelope (see [`docs/schemas.md`](docs/schemas.md)) containing full provenance, timestamps, uncertainty classifications, `capture_kernel_version`, `capture_systemd_version`, `target_systemd_version`, and known observation gaps.

---

## Scope & Technical Limitations

Understanding what `sysdhardener` is-and is not-capable of is essential for proper evaluation and use:

### Capabilities (In Scope)
- **Derived Directives:** Derives `RestrictAddressFamilies=`, `CapabilityBoundingSet=`, `AmbientCapabilities=`, `ProtectSystem=`, `ProtectHome=`, `ProtectControlGroups=`, `ReadWritePaths=`, `ReadOnlyPaths=`, `UMask=`, `PrivateTmp=`, `PrivateDevices=`, `ProtectKernelModules=`, `ProtectKernelLogs=`, `ProtectClock=`, `ProtectHostname=`, `ProtectKernelTunables=`, `ProtectProc=`, `ProcSubset=`, `DeviceAllow=`, and `DevicePolicy=` (device directives require captured device identity), plus argument-sensitive `RestrictNamespaces=`, `RestrictRealtime=`, `RestrictSUIDSGID=`, `LockPersonality=`, `MemoryDenyWriteExecute=`, `PrivateIPC=`, `RemoveIPC=`, and `PrivateUsers=` (incomplete arguments fail closed), plus `IPAddressAllow=`, `IPAddressDeny=`, `PrivateNetwork=`, and `RestrictFileSystems=` (endpoint/filesystem-type metadata gated).
- **Dynamic Target Version Gating:** Resolves captured provenance and an explicit target to gate directives conservatively; unresolved or conflicting compatibility never authorizes output.
- **Dual Transparency:** Emits both concise drop-in candidates (`hardening.conf`) and evidence audit records (`findings.txt`), plus optional machine envelopes (`report.json`).

### Directive Coverage Summary

| Directive | Status |
| --- | --- |
| `RestrictAddressFamilies=` | Implemented; actionable output gated |
| `CapabilityBoundingSet=` | Implemented; evidence-classified restriction candidate |
| `AmbientCapabilities=` | Advisory finding only; never emitted in generated config |
| `ProtectSystem=` | Implemented; actionable output gated |
| `ProtectHome=` | Implemented; actionable output gated |
| `ProtectControlGroups=` | Implemented; actionable output gated |
| `ReadWritePaths=` | Implemented; actionable output gated |
| `ProtectKernelModules=` | Implemented; absence-gated |
| `ProtectKernelLogs=` | Implemented; absence-gated |
| `ProtectClock=` | Implemented; absence-gated |
| `ProtectHostname=` | Implemented; absence-gated |
| `PrivateTmp=` | Implemented; path-gated |
| `PrivateDevices=` | Implemented; device/path-gated |
| `ProtectKernelTunables=` | Implemented; path-gated |
| `ProtectProc=` | Implemented; proc-gated |
| `ProcSubset=` | Implemented; proc-gated |
| `ReadOnlyPaths=` | Implemented; path-gated |
| `UMask=` | Implemented; metadata-gated |
| `DeviceAllow=` | Implemented; identity-gated |
| `DevicePolicy=` | Implemented; identity-gated |
| `RestrictNamespaces=` | Implemented; argument-gated |
| `RestrictRealtime=` | Implemented; argument-gated |
| `RestrictSUIDSGID=` | Implemented; argument-gated |
| `LockPersonality=` | Implemented; argument-gated |
| `MemoryDenyWriteExecute=` | Implemented; argument-gated |
| `PrivateIPC=` | Implemented; usage-gated |
| `RemoveIPC=` | Implemented; usage-gated |
| `PrivateUsers=` | Implemented; argument/credential-gated |
| `IPAddressAllow=` | Implemented; endpoint-gated |
| `IPAddressDeny=` | Implemented; endpoint-gated |
| `PrivateNetwork=` | Implemented; usage-gated |
| `RestrictFileSystems=` | Implemented; metadata-gated |
| `SystemCallFilter=` | Automatic deny-list assessment for qualified scenarios; explicit mode/group overrides |
| `SystemCallArchitectures=` | With a qualified filter, always `native` |
| `SystemCallErrorNumber=` | With a qualified filter, always `EPERM` |

See [`docs/directive-coverage.md`](docs/directive-coverage.md) for evidence
requirements, systemd version constraints, deferred directives, and directives
that are not safely derivable from syscall observation.

### Boundaries & Limitations (Out of Scope)
- **Recommendation Engine Only:** The tool **never applies** hardening directly to running services or unit files. All settings are provisional and unverified candidates that require validation in staging before use.
- **Dynamic Profiling Window:** Observation is strictly dynamic. Syscalls and file paths not exercised during profiling (e.g. error handlers, log rotations, failover routines, periodic maintenance) will not generate events. Absence of evidence is *provisional*, never mathematical proof of non-use.
- **Unit Policy Audit Boundaries:** `audit` reports `NoNewPrivileges=`, `User=`/`DynamicUser=`, `SupplementaryGroups=`, `PrivateMounts=`, `Delegate=`, `NotifyAccess=`, `KeyringMode=`, and `RootDirectory=`/`RootImage=` as policy assessments and manual-review items only; it never selects service accounts or generates MAC policies. Candidate drop-ins that weaken protection, introduce ambiguous semantics, or fail offline verification are blocked without reloading the host.
- **Directive Coverage:** See the [directive matrix](docs/directive-coverage.md), [generated registry](docs/directive-inventory.md) and [seccomp gates](docs/seccomp-evaluation.md). `explain` separates deployment-dependent review items from settings eligible for output. SELinux and AppArmor are outside the observation scope.
- **Filesystem Context & Path Placement:** With observed accepted accesses under `/home`, `/root`, or `/run/user`, the candidate is `ProtectHome=read-only` from systemd v214, not `yes`. A candidate write exception is the observed path's parent cluster, not its siblings. On known v214-v230 hosts, a home write has no supported `ReadWritePaths=` exception (available since v231), so `ProtectHome` is omitted rather than blocking that observed write; protection is consequently not provided for that home access. From v231, the read-only candidate is paired with the derived exception when it is safely scoped. In one fresh Ubuntu 26.04/systemd 259.5/Redis 8.0.5 disposable-QEMU run (2026-10-11), `/root/data` writes succeeded and `/root/.ssh` writes failed read-only under a transient unit using the generated candidate. This validates only that case; candidates remain provisional and require validation on the target system.
- **Least-Privilege Observation:** `observe` needs no extra capability because it traces its own child, unless `--target-uid`/`--target-gid` explicitly changes the child identity (requires root). `attach` uses same-uid descendant permissions; `CAP_SYS_PTRACE` is only required for a process the caller cannot already trace. `bpf-observe` requires `CAP_BPF`, `CAP_NET_ADMIN` and `CAP_PERFMON`, or `CAP_SYS_ADMIN` as the backward-compatible fallback. Missing capabilities produce a typed refusal naming the requirement. Attach never changes the target's credentials; observe changes them only for an explicit target identity request. Non-root observation remains permitted but reports degraded visibility.
- **Kernel & Architecture Scope:** Runtime observation derives purely from syscalls. Complex arbitrary mount namespace re-binds and non-syscall LSM audits (e.g. SELinux/AppArmor) are **deferred** research areas.
- **Non-Invasive Execution:** On exit, observers cleanly detach, restoring process execution and signal state without residue.

---

## CLI Exit Codes

The CLI uses distinct, machine-parsable exit codes:

| Code | Meaning | Description |
| :--- | :--- | :--- |
| `0` | Success | Analysis succeeded, the live observation was conclusive (or this was an explicit fixture analysis), and all selected output sinks were written. |
| `2` | Usage Error | Invalid CLI arguments (e.g., missing mandatory flags or selecting no sinks). |
| `3` | Invalid Input | Malformed fixture data or unsupported schema version. |
| `4` | Processing Failed | Internal processing failure (e.g. uncreatable output directory). |
| `5` | Partial Sink Failure | One or more file sinks failed to write, but remaining valid outputs were preserved. |
| `6` | Inconclusive | Live observation was not conclusive: nonzero/signaled/unknown target status, empty capture, event loss/truncation, or interrupted attach. Reports are still written; configuration is withheld. |

---

## Building and Development

### Download a release

Choose an archive from [GitHub Releases](https://github.com/Xyz00777/sysdhardener/releases). A Git tag is not a published release. Older releases may have only an x86-64 archive and an unsigned checksum. For signed builds, [verify the workflow identity and provenance](RELEASING.md#verify-a-download) before extracting or executing anything. A checksum alone detects corruption, not substitution.

After authentication, for x86-64 GNU/Linux in a fresh directory:

```sh
sha256sum --check sysdhardener-linux-x86_64.tar.gz.sha256
tar -xzf sysdhardener-linux-x86_64.tar.gz
./sysdhardener --help
```

The current pipeline targets `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl` (static), and `aarch64-unknown-linux-gnu`; the glibc-linked binaries require glibc 2.35 or newer. It packages the CLI with `bpf-observe`, the compiled `sysdhardener-ebpf` object, completions, man pages, README and license. Local Cargo builds include the loader by default. Check the actual release assets and [support matrix](docs/release-support.md) for scope and limitations.

### Local packages

From a checkout containing the packaging files, `nix build .` builds the CLI and `nix run . -- --help` runs it. The default Nix package does not include the separate kernel object. See [packaging instructions](packaging/README.md) for the object override and Debian, RPM and Arch recipes. These packages do not start a service or apply recommendations.

See [support and compatibility](SUPPORT.md) and [private security reporting](SECURITY.md).

### Development Environment (Nix & direnv)

The repository provides a reproducible development environment with Nix flakes:

```sh
direnv allow   # Activates the pinned Nix development shell
```

Both `flake.nix` (pinned by `flake.lock`) and `default.nix` share canonical packages defined in [`nix/dependencies.nix`](nix/dependencies.nix).

### Building with Cargo

You can build and test directly with standard Rust tooling:

```sh
cargo build --release
cargo test
./scripts/ci.sh   # Runs the full 9-gate CI verification suite
```

For downstream pipeline integration, use the read-only wrapper in
[`scripts/ci-gate.sh`](scripts/ci-gate.sh) and the workflow guidance in
[`docs/ci-integration.md`](docs/ci-integration.md).

For coding standards, architectural invariants (including the 250 pure-LOC ceiling), and development guidelines, see [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## Documentation Index

| Topic | Documentation |
| :--- | :--- |
| **System Architecture** | [`docs/architecture.md`](docs/architecture.md) (arc42 architectural narrative) |
| **C4 Context Diagram** | [`docs/architecture/c4-context.mmd`](docs/architecture/c4-context.mmd) |
| **C4 Container Diagram** | [`docs/architecture/c4-container.mmd`](docs/architecture/c4-container.mmd) |
| **Architectural Decisions** | [`docs/decisions.md`](docs/decisions.md) |
| **Wire & Report Schemas** | [`docs/schemas.md`](docs/schemas.md) |
| **Capture, Replay, and Merge** | [`docs/capture-replay.md`](docs/capture-replay.md) |
| **Unit Audit and Diagnostics** | [`docs/unit-audit.md`](docs/unit-audit.md) |
| **Policy Profiles and Drift** | [`docs/policy-profiles.md`](docs/policy-profiles.md) |
| **CI Integration** | [`docs/ci-integration.md`](docs/ci-integration.md) |
| **Operator Runbook** | [`docs/operator-runbook.md`](docs/operator-runbook.md) |
| **Directive Coverage Matrix** | [`docs/directive-coverage.md`](docs/directive-coverage.md) |
| **Directive Regression Matrix** | [`docs/regression-matrix.md`](docs/regression-matrix.md) |
| **Runtime Qualification Matrix** | [`docs/qualification-matrix.md`](docs/qualification-matrix.md) |
| **Seccomp Evaluation** | [`docs/seccomp-evaluation.md`](docs/seccomp-evaluation.md) |
| **Release Support Matrix** | [`docs/release-support.md`](docs/release-support.md) |
| **Research Baseline** | [`docs/research.md`](docs/research.md) |
| **Reference Validation** | [`docs/validation.md`](docs/validation.md) |
| **Contribution Guide** | [`CONTRIBUTING.md`](CONTRIBUTING.md) |
