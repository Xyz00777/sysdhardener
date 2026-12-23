# Seccomp Recommendation Safety Evaluation

**Status: production opt-in path implemented; experimental prototype remains
separate.** Production `SystemCallFilter=`, `SystemCallArchitectures=`, and
`SystemCallErrorNumber=` output requires explicit CLI opt-in
(`--seccomp-mode allow-list|deny-list --seccomp-groups ...`) and complete
structured syscall evidence. The evaluation prototype remains gated behind
`seccomp-experimental` and always labels its output `ExperimentalOnly` with
`production_emittable=false`.

Production requires >=2 merged complete windows, zero dropped/truncated events,
empty known gaps, structured canonical `syscall` metadata on every event, no
unknown arguments, known architecture syscalls, a closed systemd group table for
supported systemd majors 259/262, and valid group/deny-overlap checks. Allow-list
refuses observed argument-sensitive syscalls because systemd `SystemCallFilter=`
cannot encode argument predicates; deny-list emits `~groups unobserved dangerous
syscalls`. Both always emit `SystemCallArchitectures=native` and
`SystemCallErrorNumber=EPERM`, and `bpf-observe` rejects seccomp mode because
cgroup sockaddr capture does not cover syscalls.

## Why seccomp is deferred

`SystemCallFilter=` is the highest-risk directive in the hardening roadmap.
Every earlier evidence family (address families, capabilities, filesystem,
process tree, target status, event loss, kernel/path/device, process/memory/IPC,
network endpoints, and filesystem types) must already be reliable before a
seccomp allow-list can be considered. A single trace window only shows the
syscalls exercised during that window; it does not prove the full lifetime
syscall set of a service.

The current observer also decodes a focused syscall subset rather than a
complete per-architecture syscall stream. Shipping `SystemCallFilter=` from a
partial stream could silently block a rare code path (error handler, log
rotation, shutdown, failover) and break the service.

## Allow-list vs deny-list approach comparison

| Criterion | Allow-list (`SystemCallFilter=@group syscall...`) | Deny-list (`SystemCallFilter=~@group syscall...`) |
| --- | --- | --- |
| Security default | Strong: unobserved syscalls are blocked | Weak: only listed syscalls are blocked |
| Workload compatibility | Low tolerance: any missed syscall breaks the service | High tolerance: unobserved syscalls still work |
| Evidence requirement | Complete syscall inventory across all workload windows, architectures, and argument branches | Complete high-risk/deny set and argument-sensitive predicates |
| Syscall groups | Useful as a baseline, but systemd group contents vary by systemd version (SRC-04) | Useful for high-risk categories such as `@privileged` |
| Argument-sensitive filtering | Required for `clone`/`clone3`/`socket`/`mmap`/`mprotect`/`prctl`/`ioctl`/`fcntl`/`unshare`/`setns`/`seccomp` | Required for predicates that separate safe and unsafe variants of denied syscalls |
| Failure policy | Must be explicit (`SystemCallErrorNumber=EPERM`/`ENOSYS`, or `SystemCallArchitectures=native`) | Must be explicit; default kernel killing (`SIGSYS`) is unsafe for services |
| Architecture handling | Per-architecture syscall names and ABI validation; unsupported architectures fail closed | Same; deny set must be mapped per architecture |
| False-sense of safety | A missing syscall from a trace looks safe but breaks workloads | A missing dangerous syscall leaves it allowed |
| Recommendation | Preferred long-term target after complete evidence and VM qualification | Useful transitional/experimental comparison and controlled-service evaluation |

## Required safety properties for production consideration

1. **Architecture handling:** syscall names must be validated against the
   target architecture (x86_64 and aarch64 differ; for example legacy `open`
   exists on x86_64 but not aarch64). Unsupported architectures fail closed.
   Production candidates must also pin `SystemCallArchitectures=native`.
2. **Syscall groups:** systemd predefined groups (`@basic-io`,
   `@system-service`, `@privileged`, `@mount`, `@module`, ...) are
   version-dependent and must be checked against the pinned systemd version
   (SRC-04). The prototype accepts only known group names and requires at least
   one group.
3. **Argument-sensitive filtering:** syscalls whose semantics depend on
   arguments (`clone`, `clone3`, `socket`, `mmap`, `mprotect`, `prctl`, `ioctl`,
   `fcntl`, `unshare`, `setns`, `seccomp`) require explicit argument predicates.
   Missing predicates cause a typed refusal; plain name-only filters are
   insufficient.
4. **Explicit failure policy:** blocked calls must specify
   `SystemCallErrorNumber=` (`EPERM` or `ENOSYS` are allowed in the prototype).
   Default `SIGSYS` termination is not accepted.
5. **Full-window evidence:** complete observation window, no dropped events,
   complete syscall set, complete argument decoding, and at least two
   independent windows. A partial syscall set, single window, dropped events,
   or incomplete argument decoding produces no filter (fail closed).
6. **VM qualification:** a controlled-service pass/fail matrix across the
   supported systemd/kernel pairs is required for runtime qualification.
   `SystemCallFilter=`, `SystemCallArchitectures=`, and `SystemCallErrorNumber=`
   are implemented behind the explicit opt-in `--seccomp-mode` production
   path; broader runtime qualification remains tracked as deferred work in
   `docs/directive-coverage.md`.

## Experimental prototype

- Crate API: `sysdhardener_core::seccomp_prototype` (feature `seccomp-experimental`).
- Example binary: `cargo build --release -p sysdhardener-core --features seccomp-experimental --example seccomp_prototype`.
- Refusals are typed (`UnsupportedArchitecture`, `IncompleteWindow`,
  `SingleWindow`, `DroppedEvents`, `PartialSyscallSet`,
  `IncompleteArgumentDecoding`, `EmptySyscallSet`, `EmptySyscallGroups`,
  `UnknownSyscall`, `UnknownSyscallGroup`, `MissingArgumentFilter`,
  `InvalidArgumentFilter`, `InvalidFailurePolicy`).
- Successful policies carry `PolicyLabel::ExperimentalOnly`,
  `SystemCallArchitectures=native`, explicit `SystemCallErrorNumber`, validated
  groups, and `is_production_emittable() == false`.
- The production analysis pipeline is not wired to this module; tests assert
  that production `run_analysis_from_fixture` never emits `SystemCallFilter=`.

### Controlled-service evaluation (2026-12-21, Ubuntu 26.04 reference VM, systemd 259.9)

`scripts/vm-seccomp-prototype-eval.sh --disposable-vm <prototype-binary>`:

- Experimental allow-list policy `@basic-io exit_group openat read write` and
  deny-list policy `~@privileged bpf chroot ... unshare userfaultfd` both
  passed `systemd-analyze verify`.
- Refusal cases (`partial_syscall_set`, `single_window`,
  `unsupported_architecture:riscv64`, `unknown_syscall:open` on aarch64) exited
  non-zero and emitted no policy.
- Baseline controlled service: file read/write succeeded and `unshare(CLONE_NEWNET)`
  succeeded.
- Service under the experimental deny-list policy: file read/write still
  succeeded, and `unshare(CLONE_NEWNET)` failed with `EPERM`.
- Result: `VM_SECCOMP_PROTOTYPE=PASS`. This is prototype evaluation evidence,
  not production qualification.

## Promotion criteria (not yet met)

- Complete per-architecture syscall observation coverage (no decodable-syscall
  gaps) with architecture-specific tables.
- Multiple workload windows (startup, steady state, maintenance, failover,
  shutdown) and argument-sensitive predicate decoding for all sensitive
  syscalls.
- Full VM matrix across supported systemd/kernel pairs proving both normal
  workload success and blocked-syscall failure.
- Comparative review of allow-list vs deny-list false-breakage risk before any
  production output.
