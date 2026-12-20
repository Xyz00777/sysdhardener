# systemd Directive Coverage Matrix

This document is the authoritative implementation-status matrix for the
systemd hardening directives `sysdhardener` considers. `README.md` carries a
short summary and links here. Every directive emitted by the engine is listed
below with its evidence requirement and systemd version constraint.

The tool remains a **recommendation engine**: it never applies settings to
host units. A directive is only emitted as an actionable setting when the
central evidence gate marks the run actionable and the host systemd version
supports the directive.

## Implemented directives (emitted by the engine)

| Directive | Status | Evidence requirement | Systemd version | Notes |
| --- | --- | --- | --- | --- |
| `RestrictAddressFamilies=` | Implemented; actionable output gated | Observed socket address-family events with complete coverage, no unknown/other families, and no event loss. | v211+ | Unknown families are preserved in observed evidence but withhold actionable output. The current cgroup/eBPF mode fails closed for address-family output until its family scope is complete. |
| `CapabilityBoundingSet=` | Implemented; evidence-classified | Only capabilities with a complete observation mapping that were never observed become drop candidates. Unobservable capabilities (for example audit capabilities) are never drop candidates; observed-but-ambiguous capabilities stay out of the drop list. | v1+ | Requires capability evidence; emitted only when at least one capability-relevant event was observed. |
| `AmbientCapabilities=` | Implemented; evidence-classified | Only capabilities substantiated by a successful inherently privileged syscall, or `CAP_NET_RAW` from a successful raw/packet socket, become ambient grants. | v229+ | Raw sockets never imply `CAP_NET_ADMIN`; ambiguous observations are never granted. |
| `ProtectSystem=` | Implemented; actionable output gated | Observed filesystem write paths; complete filesystem evidence. | v214+ (host gate) | `strict` or `full`/`yes` candidates depend on observed system-path writes. |
| `ProtectHome=` | Implemented; actionable output gated | Observed reads/writes under `/home`, `/root`, or `/run/user`; complete filesystem evidence. | v214+ (read-only), v231+ for `ReadWritePaths=` exceptions | Home writes on older hosts omit protection rather than blocking observed writes. |
| `ProtectControlGroups=` | Implemented; actionable output gated | Observed cgroup filesystem writes; complete filesystem evidence. | v232+ | Omitted when writable cgroup files are observed. |
| `ReadWritePaths=` | Implemented; actionable output gated | Prefix-clustered observed write paths; complete filesystem evidence. | v231+ | Emitted as an exception paired with filesystem isolation when safely scoped. |

## Planned directives (not yet implemented)

These directives are **not** emitted. They require an observation mapping,
compatibility gate, output tests, and runtime validation before they can move
into the implemented table.

| Directive group | Status | Required additional evidence | Version constraint |
| --- | --- | --- | --- |
| `ProtectKernelModules=`, `ProtectKernelLogs=`, `ProtectClock=`, `ProtectHostname=` | Not implemented | Module, kernel-log, clock, and hostname syscall evidence. | Gate to be added with implementation; no emitted directive today. |
| `PrivateTmp=`, `PrivateDevices=`, `ProtectKernelTunables=`, `ProtectProc=`, `ProcSubset=`, `ReadOnlyPaths=`, `UMask=` | Not implemented | Path, device-node, `/proc`, `/sys`, and file-creation evidence. | Gate to be added with implementation; no emitted directive today. |
| `DeviceAllow=`, `DevicePolicy=` | Not implemented | Device-node identity, major/minor access, and ioctl evidence. | Gate to be added with implementation; no emitted directive today. |
| `RestrictNamespaces=`, `RestrictRealtime=`, `RestrictSUIDSGID=`, `LockPersonality=`, `MemoryDenyWriteExecute=`, `PrivateIPC=`, `RemoveIPC=`, `PrivateUsers=` | Not implemented | Namespace, scheduling, privilege-bit, personality, memory-mapping, and IPC syscall-argument evidence. | Gate to be added with implementation; no emitted directive today. |
| `IPAddressAllow=`, `IPAddressDeny=`, `PrivateNetwork=`, `RestrictFileSystems=` | Not implemented | Reliable sockaddr endpoint and filesystem-type metadata. | Gate to be added with implementation; no emitted directive today. |
| `SystemCallFilter=`, `SystemCallArchitectures=`, `SystemCallErrorNumber=` | Not implemented; deferred research | Complete syscall map, architecture handling, argument-sensitive filtering, and safe seccomp derivation. | Deferred; no production output until VM compatibility is proven. |

## Not safely derivable from syscall observation alone

| Directive group | Status | Reason |
| --- | --- | --- |
| `NoNewPrivileges=` | Not derivable | Setuid-helper compatibility cannot be proven from syscall activity alone. |
| `User=`, `Group=`, `DynamicUser=` | Not derivable | Deployment and identity policy, not runtime evidence. |
| `RootDirectory=`, `RootImage=` | Not derivable | Deployment topology, not runtime evidence. |
| MAC/LSM policies | Out of scope | SELinux/AppArmor policy is not derived from syscall observation. |

## Output policy and verification

- `hardening.conf` is report-only until the caller passes `--emit-config`.
- The concise projection starts with the single warning line followed by
  exactly one `[Service]` section header, then one setting per emitted
  finding; it is validated with a minimal unit and `systemd-analyze verify`.
- Inconclusive live runs (nonzero/signaled/unknown target, empty capture,
  event loss, or interrupted attach) exit with code `6` and preserve the
  detailed and JSON reports.
- Live execution identity is recorded in `report.json` and the detailed
  report; use `--target-uid`, `--target-gid`, and `--target-groups` for
  `observe` (or as expected context for `attach`) to surface identity
  mismatches.
