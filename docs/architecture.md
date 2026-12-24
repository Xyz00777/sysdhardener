# sysdhardener: Canonical Architecture Narrative

This document is the canonical architecture and design specification for **sysdhardener**, a profiling tool for systemcall-driven hardening of systemd services. It is organized according to the arc42 architectural template, consolidating the core design decisions, runtime models, and component boundaries.

> **Scope and Status:** The repository provides an executable, test-backed Rust implementation: a CLI tool with live process-tree observation (`observe` and `attach`), deterministic fixture analysis (`analyze-fixture`), eBPF cgroup tracing, and automated recommendation generation gated by the resolved systemd compatibility target. The tool is a **recommendation engine only**: it discovers provisional hardening configurations, but never automatically modifies host service units.

## Document Map

| Document | Path | Purpose |
| :--- | :--- | :--- |
| **Canonical Architecture** | [`docs/architecture.md`](architecture.md) | Central arc42 architecture narrative (this document) |
| **C4 Context View** | [`docs/architecture/c4-context.mmd`](architecture/c4-context.mmd) | System context and external actors (Mermaid) |
| **C4 Container View** | [`docs/architecture/c4-container.mmd`](architecture/c4-container.mmd) | Internal pipeline and component boundaries (Mermaid) |
| **Design Decisions** | [`docs/decisions.md`](decisions.md) | Condensed records of key design choices |
| **Wire Schemas** | [`docs/schemas.md`](schemas.md) | Input fixture and output JSON envelope specifications |
| **Research & Registry** | [`docs/research.md`](research.md) | Authoritative source registry and syscall mapping |
| **Validation & Host Baseline** | [`docs/validation.md`](validation.md) | Reference VM specification, benchmarks, and host checks |
| **Operator Runbook** | [`docs/operator-runbook.md`](operator-runbook.md) | End-to-end capture, audit, baseline, CI, and release workflow |
| **CI Integration** | [`docs/ci-integration.md`](ci-integration.md) | Read-only CI wrapper, threat model, and GitHub Actions example |
| **Project Entry Point** | [`README.md`](../README.md) | CLI overview, installation, and usage instructions |

---

## 1. Introduction and Goals

### 1.1 Goals

sysdhardener addresses the problem of under-hardened systemd services. While modern systemd provides extensive sandboxing directives (`RestrictAddressFamilies=`, `CapabilityBoundingSet=`, `AmbientCapabilities=`, etc.), software maintainer and system administrators rarely configure them due to the fear of breaking production services.

sysdhardener profiles service execution at the systemcall boundary to produce sound, provisional hardening recommendations:

- **Syscall-driven observation:** Collect low-level syscall events as the primary evidence backbone for service behavior.
- **Recommendation-only:** Emits configurations for human review and validation; never automatically applies modifications.
- **Absence semantics:** Treats unobserved operations as validation candidates rather than absolute proof of non-use, annotating findings with explicit confidence, coverage, and contradiction conditions.
- **Runtime systemd compatibility:** Resolves the compatibility target from an explicit override, fixture metadata, or the host systemd probe and withholds directives without `supported` compatibility.
- **Deterministic and reproducible:** Validated via deterministic fixtures and tested against a pinned reference environment.

### 1.2 Non-Goals

- **Automatic enforcement:** sysdhardener is a recommendation engine only; it never modifies unit files, writes to `/etc/systemd/system/`, or applies hardening to running units.
- **Arbitrary filesystem namespace remounting:** While sysdhardener observes filesystem operations to derive `ProtectSystem=`, `ProtectHome=`, `ProtectControlGroups=`, and `ReadWritePaths=`, tracing syscall arguments alone cannot resolve complex arbitrary mount namespaces, dynamic symlink traversal race conditions, or arbitrary private submounts (such as dynamic `InaccessiblePaths=`).
- **No LSM policy auditing or generation:** The tool observes syscall requests and return codes; it does not inspect internal Linux Security Module (LSM) rule engines (such as SELinux, AppArmor, or BPF LSM) and does not generate mandatory access control policies.
- **No permanent background service:** sysdhardener is strictly an on-demand profiling CLI. It is not designed or planned to run as a continuous background daemon; observation occurs exclusively via `ExecStart=` execution (`observe`) or direct side-channel attachment (`attach` / eBPF cgroup) while profiling.

---

## 2. Constraints and Guarantees

### 2.1 Privilege and Visibility Model

- **Least privilege by mode:** `observe` traces its own child and needs no extra capability. `attach` needs only same-uid descendant permission for an already-traceable process; `CAP_SYS_PTRACE` is the narrow requirement for cross-uid or arbitrary-pid attachment. `bpf-observe` requires `CAP_BPF` plus `CAP_NET_ADMIN`, or `CAP_SYS_ADMIN` as the backward-compatible fallback.
- **Typed refusals:** A denied ptrace operation returns `ObserveError::Privilege` with the operation, pid, and errno. A denied eBPF load/attach returns `LoaderError::Privilege` naming the required capabilities. Neither path silently falls back to a less capable observer.
- **Target identity is untouched:** Privilege reduction applies only to the observer. The target's uid, gid, supplementary groups, and credentials are never changed.
- **Degraded non-root visibility:** When run without root, sysdhardener detects its effective user ID via `/proc/self/status`, prints an explicit warning, and marks observation coverage as `degraded` in report envelopes.
- **Root does not guarantee completeness:** Even under root, some kernel events may be lost or undelivered (e.g. ptrace stop limitations on certain kernels). Evidence is therefore accompanied by explicit coverage metrics.

### 2.2 Reference Environment

The primary reference environment is pinned and verified under headless QEMU/KVM with cloud-init:
- **Distribution:** Ubuntu 26.04 LTS (`resolute`), x86_64
- **Kernel:** `7.0.0-28-generic`
- **systemd:** Version 259 (`259.5-0ubuntu3`)
- **cgroups:** Unified cgroup v2 hierarchy

### 2.3 Reproducible Development Environment

- User-space tools and build dependencies are managed via **Nix** and **direnv**.
- Both the locked flake entry point (`flake.nix`) and the legacy entry point (`default.nix`) share the single source of truth in `nix/dependencies.nix`.
- Host virtualization prerequisites (KVM, libvirt) are validated read-only as described in [`docs/validation.md`](validation.md).

---

## 3. System Context

sysdhardener sits between the administrator or developer, the target service process tree, the Linux kernel tracing infrastructure, and the host systemd daemon.

```mermaid
flowchart TD
    subgraph Users
        Admin["System Administrator / Operator"]
        Dev["Service Developer / Maintainer"]
    end

    subgraph Host["Host System (Linux)"]
        Target["Target Service Process Tree"]
        Kernel["Linux Kernel<br/>(ptrace / cgroups / eBPF)"]
        Systemd["Host systemd<br/>(systemd --version)"]
        
        Tool["sysdhardener CLI<br/>(Recommendation Engine)"]
        
        subgraph Outputs["Generated Artifacts"]
            Concise["hardening.conf<br/>(Concise Settings)"]
            Detailed["findings.txt<br/>(Detailed Evidence)"]
            JSON["report.json<br/>(Machine Envelope)"]
        end
    end

    Admin -->|"Runs observe / attach"| Tool
    Dev -->|"Runs analyze-fixture"| Tool
    
    Tool -->|"Spawns or attaches to"| Target
    Tool -->|"Captures syscalls & cgroups"| Kernel
    Tool -->|"Queries supported directives"| Systemd
    
    Tool -->|"Writes"| Concise
    Tool -->|"Writes"| Detailed
    Tool -->|"Writes (optional)"| JSON
```

### External Entities

- **System Administrators:** Profile existing services and inspect provisional recommendations for local hardening.
- **Software Maintainers:** Analyze test fixtures or staging runs to upstream hardening configurations into package units.
- **Target Process Tree:** The process and all descendants (threads, forks, execs) monitored during the profiling run.
- **Linux Kernel:** Supplies `ptrace` stop delivery, `/proc` accounting, cgroup v2 hierarchies, and optional BPF tracepoints.
- **Systemd compatibility source:** Resolved from an explicit target override, fixture target metadata, captured systemd metadata, or a runtime probe; captured provenance remains separate from the resolved target.

---

## 4. Solution Strategy

### 4.1 Syscall-First Evidence Hierarchy

Syscall observation is the primary source of truth for runtime behavior. Supplementary low-level sources are permitted only when resolving an ambiguity that raw syscall numbers alone cannot settle (e.g. cgroup hierarchy attribution).

1. **Primary evidence:** Syscall enter and exit events (name, arguments, return codes).
2. **Outcome semantics:** Events distinguish between `Success`, `Error`, `Interrupted` (EINTR/restart errnos), and `Unknown` (e.g. eBPF entry probes where return values are deferred).
3. **No fabricated certainty:** Gaps in tracer delivery or ambiguous outcomes are marked explicitly as observation gaps.

### 4.2 Recommendation-Local Aggregates

sysdhardener avoids global, persistent state or shared indexes across recommendations:
- Each candidate recommendation carries its own **local evidence aggregate**.
- Aggregates maintain event counts, earliest and latest timestamps, observed arguments, originating source IDs (`SRC-NN`), and coverage/loss metadata.
- Data structures are kept in-memory for the duration of the CLI run and serialized directly into output projections.

### 4.3 Absence-Based Candidate Analysis

Hardening often involves disabling capabilities or address families that a service *did not use*. sysdhardener formalizes this analysis:
- **Observed use vs. Non-use:** Observed successful use implies a required permission. Non-observation yields a *provisional candidate for removal*, not proof that the service will never need the capability under rare conditions.
- **Mandatory annotations:** Every absence-derived candidate includes:
  - Observation coverage state (`complete` or `degraded`)
  - Contradiction conditions (events that would invalidate the recommendation)
  - Compatibility risk description
  - Concrete validation procedure for the operator

### 4.4 Two-View Output Contract

Output presentation separates operational drop-ins from detailed reasoning:
1. **Concise settings (`hardening.conf`):** A drop-in configuration fragment containing only recommended directives. It begins with **exactly one warning header** stating that settings are provisional and require validation.
2. **Detailed findings (`findings.txt`):** A human-readable record listing every positive finding and absence candidate, alongside observed syscall counts and risk justifications.
3. **JSON report (`report.json`, optional):** A versioned machine envelope containing all finding objects, captured kernel/systemd provenance, the resolved target version, and known observation gaps.

---

## 5. Building Blocks and Component Flow

```mermaid
flowchart LR
    subgraph sysdhardener["sysdhardener Binary"]
        CLI["CLI & Preflight<br/>(Check Root/Flags)"]
        Observer["Tracing Observer<br/>(ptrace / eBPF)"]
        Aggregator["Evidence Aggregator<br/>(Dedup & Metrics)"]
        Gate["systemd Version Gate<br/>(Probe Host)"]
        Engine["Recommendation Engine<br/>(Candidate Derivation)"]
        Projection["Output Sinks<br/>(File Writers)"]
    end

    CLI -->|"Start Trace"| Observer
    Observer -->|"Decoded Events"| Aggregator
    CLI -->|"Check Version"| Gate
    Gate -->|"Directive Allowlist"| Engine
    Aggregator -->|"Local Aggregates"| Engine
    Engine -->|"Recommendations"| Projection
```

### Core Components

- **Preflight & CLI:** Parses CLI arguments and inspects `/proc/self/status` to assess tracer privilege.
- **Tracing Observers:**
  - `observe`: Spawns the target process under `PTRACE_TRACEME`, sets `PTRACE_O_TRACEFORK | TRACEVFORK | TRACECLONE`, and forwards termination signals.
  - `attach`: Attaches to an existing running process tree via `PTRACE_SEIZE`.
  - `bpf-observe`: Optional eBPF cgroup `sock_addr` program for zero-overhead socket tracing.
- **Evidence Aggregator:** Consumes raw events, deduplicates them by address family or capability, and records event-loss counters.
- **Version Gate:** Resolves the target from an explicit override, fixture metadata, or the `systemd --version` probe and withholds directives whose compatibility is unsupported or unknown.
- **Recommendation Engine:** Evaluates observed aggregates against the directive compatibility database (`docs/research.md`) to generate provisional findings.
- **Output Projection & Sinks:** Writes selected files (`hardening.conf`, `findings.txt`, `report.json`) with independent partial-failure isolation.

### 5.1 Module Map (Implementation)

| Area | Modules / scripts | Responsibility |
| --- | --- | --- |
| Deterministic evidence | `fixture_parse`, `fixture_provenance`, `fixture_merge`, `aggregate`, `analysis*`, `outcome_class` | Fixture validation, window provenance, evidence aggregation, outcome separation, and deterministic analysis phases. |
| Directive policy | `directive_registry*`, `systemd_version`, `policy_baseline`, `policy_compare*`, `policy_diff`, `unit_policy`, `unit_redaction` | Directive metadata/version gates, profile/baseline/drift logic, weakening classification, unified diffs, and credential redaction. |
| Unit audit | `unit_selection`, `unit_triggers`, `unit_trigger_parse`, `unit_assessment*` | System/user search paths, drop-ins/masks, socket/timer/template trigger discovery, explicit `TriggeredBy=` mismatch reporting, and SD/EXT/NET/PRIV/RES assessments. |
| Diagnostics and reporting | `workload_coverage`, `report_formats`, `history_diff`, `fleet_inventory`, `run_explain`, `run_report` | Scenario/window coverage, exercised vs inferred-absent domains, SARIF/Markdown/HTML/NixOS/JSON rendering, history and fleet inventory. |
| I/O safety | `safe_io`, `atomic_write`, `sinks*`, `finalize` | Single-handle regular-file reads, symlink/non-regular refusal, size limits, private atomic writes, and output-run manifest invalidation. |
| CLI surface | `cli`, `cli_ops`, `cli_policy`, `cli_generate`, `dispatch`, `run_*` | Analyze/observe/attach/bpf-observe, audit/doctor/explain, policy, report/history/fleet, completions/man, and read-only CI wrapper integration. |
| Qualification | `scripts/vm-*`, `scripts/soak-*`, `scripts/test-cross-targets.sh`, `scripts/package-release-artifact.sh`, `scripts/check-release-qualification.py` | Disposable-VM behavioral matrices, live capture soak, large-fixture soak, cross-target runtime smoke, and release artifact qualification. |

---

## 6. Runtime Observation Modes

sysdhardener operates strictly as an on-demand profiling CLI, not a permanent background service. Observation is performed via two operational models:

### 6.1 ExecStart= Launch / Transient Spawn (`observe`)

The service is spawned under `sysdhardener observe <COMMAND>` (used directly or as an `ExecStart=` drop-in command during profiling):
- Spawns the target executable under `PTRACE_TRACEME` and follows the entire process tree (`PTRACE_O_TRACEFORK | TRACEVFORK | TRACECLONE`).
- Syscall exit stops inspect arguments (such as socket domain constants) and return codes.
- **Signal forwarding:** Upon receiving `SIGINT` or `SIGTERM`, the observer forwards the signal to the child tree to trigger clean service shutdown (matching the systemd `systemctl stop` flow) before analyzing results and writing output artifacts.

### 6.2 Direct Side-Channel Attachment (`attach` & eBPF cgroup)

The tool attaches externally to an already-running service without altering the unit's command line:
- **ptrace attach (`attach`):** Attaches to an existing running process PID via `PTRACE_SEIZE`, monitoring active worker threads and newly spawned children until detached or until the process exits.
- **eBPF cgroup observer (`bpf-observe` feature):** For environments with `CAP_BPF` plus `CAP_NET_ADMIN` (or `CAP_SYS_ADMIN`) on unified cgroups, runs a startup availability preflight (architecture, readable/valid object symbols, cgroup v2 path, effective capabilities) and then attaches an in-kernel BPF program to the target unit's cgroup v2 hierarchy. It captures IPv4/IPv6 cgroup `sock_addr` hooks directly in kernel space and streams events to user space over an eBPF ring buffer, eliminating ptrace stop overhead for high-throughput network services. The release binary and archive include this feature/object; local default Cargo builds keep the feature opt-in. Because the family scope is incomplete, actionable `RestrictAddressFamilies=` output is withheld.

---

## 7. Key Architectural Decisions

The following foundational decisions guide the implementation:

1. **Recommendation Engine Only:** The tool never writes to `/etc/systemd/system/` or modifies running units.
2. **Dynamic Target Version Gating:** Compatibility is resolved from an explicit target, fixture metadata, captured provenance, or the host probe. Directives are filtered against the resolved target only when compatibility is `supported`; unknown, conflicting, or unsupported targets never authorize output (e.g. `CapabilityBoundingSet=` since v1, `AmbientCapabilities=` since v229, `RestrictAddressFamilies=` since v211, `ProtectSystem=` / `ProtectHome=` since v214, `ProtectControlGroups=` since v232, and `ReadWritePaths=` since v231).
3. **No Fabrication of Facts:** Systemd directive support and kernel syscall mappings are grounded in authoritative sources (`SRC-01` through `SRC-14`) recorded in [`docs/research.md`](research.md).
4. **Single Warning Header on Concise Output:** The concise `hardening.conf` begins with a single warning line, followed strictly by directives for ease of consumption.
5. **Partial Sink Failure Isolation:** If multiple output sinks are requested and one fails (e.g. read-only filesystem for JSON output), remaining files are preserved and the CLI exits with code `5`.

---

## 8. Status of Research Boundaries and Open Questions

During initial discovery, several technical questions and boundaries were cataloged. Their current status is summarized below:

| Topic | Discovery Question | Current Status in Implementation |
| :--- | :--- | :--- |
| **Reference Baseline** | Pinned distribution and versions | **Resolved & Verified.** Validated on Ubuntu 26.04 LTS, kernel 7.0, systemd 259, cgroup v2. |
| **systemd Versioning** | Target compatibility validation | **Resolved & Implemented.** Resolves explicit target overrides, fixture provenance, and the runtime `systemd --version` probe; only supported compatibility authorizes output. |
| **Observer Modes** | Transient spawn vs. attach | **Resolved & Implemented.** Both `observe` (spawn/`ExecStart=`) and `attach` (side-channel `PTRACE_SEIZE`) are supported. |
| **eBPF Integration** | BPF feasibility and data sharing | **Resolved & Implemented.** eBPF cgroup program and loader communicate via shared `sysdhardener-wire-format`. |
| **Aggregator State** | In-memory vs. persistent database | **Resolved & Implemented.** Per-run in-memory aggregation with no background daemon cache. |
| **Nix Dev Shells** | Flake and non-flake consistency | **Resolved & Implemented.** Both entry points consume `nix/dependencies.nix` (verified by CI). |
| **Operational Model** | Permanent service vs. on-demand CLI | **Resolved & Scoped.** Strictly scoped to on-demand CLI profiling via `ExecStart=` launch (`observe`) or direct side-channel attachment (`attach` / eBPF cgroup). Permanent background daemonization is explicitly out of scope. |
| **Privilege Model** | Privilege handling and dropping | **Resolved.** Least privilege by mode: `observe` needs no extra capability, `attach` needs same-uid permission or `CAP_SYS_PTRACE`, and `bpf-observe` needs `CAP_BPF`+`CAP_NET_ADMIN` or `CAP_SYS_ADMIN`. Missing privileges produce typed refusals; target identity is never changed. Non-root visibility is degraded and reported. |
| **Non-Syscall Hooks** | Supplementary hooks (LSM/VFS) | **Resolved for CLI.** Current recommendations derive purely from syscalls; non-syscall hooks are deferred. |

---

## 9. Glossary

- **sysdhardener:** The profiling and hardening recommendation engine.
- **provisional recommendation:** A candidate configuration derived from observation, requiring human validation before deployment.
- **absence candidate:** A directive recommending the removal or restriction of a facility because no successful use was observed.
- **event outcome:** The classification of a syscall attempt (`Success`, `Error`, `Interrupted`, or `Unknown`).
- **version gate:** The logic that resolves captured provenance and explicit target metadata, classifies directive compatibility, and withholds settings unless compatibility is `supported`.
- **source identifier (`SRC-NN`):** A stable identifier linking a compatibility rule or syscall mapping to its authoritative documentation source.
