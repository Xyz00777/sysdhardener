# systemd Directive Coverage Matrix

This document is the authoritative implementation-status matrix for the
systemd hardening directives `sysdhardener` considers. `README.md` carries a
short summary and links here. Every directive emitted by the engine is listed
below with its evidence requirement and systemd version constraint.

The tool remains a **recommendation engine**: it never applies settings to
host units. A directive is only emitted as an actionable setting when the
central evidence gate marks the run actionable and the resolved target systemd
version supports the directive; unresolved or conflicting compatibility never
authorizes output.

## Implemented directives (emitted by the engine)

| Directive | Status | Evidence requirement | Systemd version | Notes |
| --- | --- | --- | --- | --- |
| `RestrictAddressFamilies=` | Implemented; actionable output gated | Observed socket address-family events with complete coverage, no unknown/other families, and no event loss. | v211+ | Unknown families are preserved in observed evidence but withhold actionable output. The current cgroup/eBPF mode fails closed for address-family output until its family scope is complete. |
| `CapabilityBoundingSet=` | Implemented; evidence-classified | Only capabilities with a complete observation mapping that were never observed become drop candidates. Unobservable capabilities (for example audit capabilities) are never drop candidates; observed-but-ambiguous capabilities stay out of the drop list. | v1+ | Requires capability evidence; emitted only when at least one capability-relevant event was observed. |
| `AmbientCapabilities=` | Advisory finding only; not emitted in generated configuration | A successful operation cannot establish whether the capability was already held or whether effective deployment policy permits a new grant. | v229+ | Raw sockets never imply `CAP_NET_ADMIN`; successful-operation evidence is not an authorization to grant. |
| `ProtectSystem=` | Implemented; actionable output gated | Observed filesystem write paths; complete filesystem evidence. | v214+ (target gate) | `strict` or `full`/`yes` candidates depend on observed system-path writes. |
| `ProtectHome=` | Implemented; actionable output gated | Observed reads/writes under `/home`, `/root`, or `/run/user`; complete filesystem evidence. | v214+ (read-only), v231+ for `ReadWritePaths=` exceptions | Home writes on older hosts omit protection rather than blocking observed writes. |
| `ProtectControlGroups=` | Implemented; actionable output gated | Observed cgroup filesystem writes; complete filesystem evidence. | v232+ | Omitted when writable cgroup files are observed. |
| `ReadWritePaths=` | Implemented; actionable output gated | Prefix-clustered observed write paths; complete filesystem evidence. | v231+ | Emitted as an exception paired with filesystem isolation when safely scoped. |
| `ProtectKernelModules=` | Implemented; absence-gated | No active `init_module`/`finit_module`/`delete_module` event and complete coverage with no loss. | v232+ | Failed attempts do not suppress the candidate; unrelated network/filesystem activity is never used. |
| `ProtectKernelLogs=` | Implemented; absence-gated | No active `syslog`/`klogctl` event and complete coverage with no loss. | v244+ | |
| `ProtectClock=` | Implemented; absence-gated | No active `settimeofday`/`clock_settime`/`adjtimex`/`clock_adjtime` event and complete coverage with no loss. | v245+ | |
| `ProtectHostname=` | Implemented; absence-gated | No active `sethostname`/`setdomainname` event and complete coverage with no loss. | v242+ | |
| `PrivateTmp=` | Implemented; path-gated | No `/tmp` or `/var/tmp` access in the observed filesystem window. | v1+ | Suppressed when the workload accesses shared temporary paths. |
| `PrivateDevices=` | Implemented; device/path-gated | No `/dev` path or captured device-node access. | v209+ | Suppressed when a device node is observed. |
| `ProtectKernelTunables=` | Implemented; path-gated | No write under `/sys` or `/proc/sys` (and related proc tunables), and no access to `/proc/kallsyms` or `/proc/kcore`. | v232+ | |
| `ProtectProc=` | Implemented; proc-gated | No observed access to another process's `/proc/<pid>` entry. | v247+ | Values: `invisible`. |
| `ProcSubset=` | Implemented; proc-gated | No observed access to non-PID `/proc` entries (for example `/proc/cpuinfo`). | v247+ | Values: `pid`. |
| `ReadOnlyPaths=` | Implemented; path-gated | Read-only path clusters observed without overlapping write paths, excluding `/proc`, `/sys`, `/dev`, `/tmp`, `/var/tmp`, and home/root/user paths. | v231+ | |
| `UMask=` | Implemented; metadata-gated | A single consistent observed process umask from filesystem events. | v231+ | Conflicting or absent umask metadata suppresses the candidate. |
| `DeviceAllow=` | Implemented; identity-gated | Observed device-node path with captured character/block kind, major, and minor identity. | v208+ | Never inferred from a path string alone; emits `<path> r` or `<path> rw`. |
| `DevicePolicy=` | Implemented; identity-gated | At least one observed device node with captured identity and no path-only `/dev` evidence missing identity. | v208+ | Emits `closed` alongside the observed `DeviceAllow=` entries. |
| `RestrictNamespaces=` | Implemented; argument-gated | Parsed `unshare`/`clone`/`clone3` namespace flags and `setns` nstype show no namespace use; complete coverage with no loss. | v233+ | Missing/invalid flags, `args_unknown=true`, `setns` zero/unknown types, and `open_tree`/`move_mount` fail closed with no candidate. |
| `RestrictRealtime=` | Implemented; argument-gated | Parsed `sched_setscheduler` policy is non-realtime and `sched_setparam` priority is zero; `sched_setattr` suppresses. | v231+ | Unknown policy/priority fails closed. |
| `RestrictSUIDSGID=` | Implemented; argument-gated | Parsed `chmod`/`fchmod`/`fchmodat`/`fchmodat2`/`mknod`/`mknodat` and creating-open modes have no SUID/SGID bits. | v242+ | `openat2` indirect mode is treated as used; missing mode metadata fails closed. |
| `LockPersonality=` | Implemented; argument-gated | Parsed `personality` persona is `0` (`PER_LINUX`). | v235+ | Any other persona (including query) or missing metadata suppresses; systemd 259 blocks query under `LockPersonality=yes`. |
| `MemoryDenyWriteExecute=` | Implemented; argument-gated | Parsed `mmap` is not W+X, `mprotect`/`pkey_mprotect` has no `PROT_EXEC`, and `shmat` has no `SHM_EXEC`. | v231+ | Missing/invalid `prot`/`shmflg` fails closed. |
| `PrivateIPC=` | Implemented; usage-gated | No observed SysV/POSIX IPC syscall in the active window. | v248+ | |
| `RemoveIPC=` | Implemented; usage-gated | No observed SysV/POSIX IPC syscall in the active window. | v232+ | |
| `PrivateUsers=` | Implemented; argument/credential-gated | No credential-changing syscall or user-namespace flag/nstype observed; namespace arguments are parseable. | v232+ | Unknown namespace arguments fail closed. |
| `IPAddressAllow=` | Implemented; endpoint-gated | Parsed IP endpoint tokens on every active `AF_INET`/`AF_INET6` socket operation; no wildcard/unknown endpoints. | v235+ | Value is the sorted observed IP allow-list; address-family evidence alone never produces endpoint policy. |
| `IPAddressDeny=` | Implemented; endpoint-gated | Emitted as `any` alongside `IPAddressAllow=` when endpoint evidence is complete and non-wildcard. | v235+ | Unknown, missing, wildcard, or mismatched endpoints suppress both IP directives. |
| `PrivateNetwork=` | Implemented; usage-gated | No active `AF_INET`/`AF_INET6`/`AF_NETLINK`/`AF_PACKET` event; unknown families suppress. | v1+ | `AF_UNIX`-only and capability/filesystem events retain the candidate. |
| `RestrictFileSystems=` | Implemented; metadata-gated | Every active filesystem event carries captured `fstype` metadata mapped to a known filesystem type. | v250+ | Path-only or unknown filesystem-type metadata suppresses the candidate. When emitted, PrivateUsers= is withheld because systemd 259 fails BPF map creation when both are combined. |
| `SystemCallFilter=` | Evidence-gated | Automatic individual deny-list for [qualified scenarios](seccomp-evaluation.md); explicit mode and group overrides require complete structured evidence. | v187+ (target gate) | Only assessed for systemd 259/262. |
| `SystemCallArchitectures=` | Evidence-gated | Emitted as `native` alongside a produced `SystemCallFilter=` candidate. | v209+ (target gate) | Never emitted alone. |
| `SystemCallErrorNumber=` | Evidence-gated | Emitted as `EPERM` alongside a produced `SystemCallFilter=` candidate. | v209+ (target gate) | Never emitted alone. |

No other directives are currently planned. Deferred and non-derivable groups
remain listed below; moving any into the implemented table requires an
observation mapping, compatibility gate, output tests, and runtime validation.

## Review-only settings and values

`features --json` lists the `hardening_review` entries separately from the
directive registry. `explain` relates them to the fixture and target version.
An observed bind, for example, does not establish that the service rather
than a socket unit should own the listener.

**Check the manager build as well as its version.** On Ubuntu 24.04.5,
`systemctl --version` reported `-BPF_FRAMEWORK`. `systemd-analyze verify`
accepted `SocketBindDeny=any` and `RestrictNetworkInterfaces=~lo`, but a
service could still bind and send loopback traffic. The separate `bpf-observe`
loader worked on the same kernel. Successful observation and unit parsing
therefore do not demonstrate enforcement. Test the actual service's permitted
and denied operations before relying on these settings.

`doctor` reads `Features` from the running system manager, not the installed
`systemctl` client. Live captures store `manager_bpf_framework` when the
manager reports one unambiguous signed flag. `explain` uses that flag only
for a matching capture and target systemd major; it never probes the replay
host for a replacement. A missing, conflicting or mismatched flag leaves
these three reviews blocked as `bpf_framework_unknown`. An explicit negative
flag gives `bpf_framework_disabled`. A positive flag means
`build_present_enforcement_unverified`, not that the kernel or unit enforces
the restriction. Version requirements still apply independently.

| Review area | Settings | Check before proposing a change |
| --- | --- | --- |
| Network | `SocketBindAllow`, `SocketBindDeny`, `RestrictNetworkInterfaces`, `RestrictAddressFamilies=~` | Socket activation, ephemeral ports, inherited FDs and failover routes |
| Paths | `NoExecPaths`, `ExecPaths`, `InaccessiblePaths` | Interpreters, loaders, mappings and path aliases |
| Process security | `SystemCallLog`, `NoNewPrivileges`, `PrivatePIDs`, `ProtectProc=noaccess`, `PrivateUsers=identity` | Privileged helpers, process discovery, namespace support and audit volume |
| Isolation | `PrivateTmp=disconnected`, `ProtectControlGroups=strict` or `private`, `ProtectHostname=private`, `PrivateMounts`, `MountAPIVFS` | Shared state, delegation, mount propagation and API filesystems |
| Managed directories | `StateDirectory`, `CacheDirectory`, `RuntimeDirectory`, `LogsDirectory` and their `Mode` settings | Ownership, ACLs, migration, retention and cleanup on stop |

`monitor` reports resource guidance separately: `MemoryHigh`, `MemoryMax`,
`MemorySwapMax`, `TasksMax`, `CPUQuota`, `CPUWeight`, `IOWeight`, `LimitNOFILE`,
`LimitCORE`, `LimitMEMLOCK`, `OOMPolicy` and `IPAccounting`. A sampled peak is
not a safe ceiling. A cgroup peak can include activity before monitoring began.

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
