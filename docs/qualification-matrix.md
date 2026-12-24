# Runtime Qualification Matrix

Runtime claims remain limited to the recorded evidence; this matrix separates
tested combinations from explicit exclusions and unqualified targets.

## Tested combinations

| Platform | systemd | Kernel | Result / scope |
| --- | --- | --- | --- |
| Ubuntu 26.04 x86_64 (2026-12-23 run, binary SHA-256 `a5244a4bed94b55d3205457372a7066691fcd34d65ca54b5e238a4c529120dae`, eBPF object SHA-256 `be61257c0d793bb60141e073f22374a42bc6c02b56dfcb342951b73c2c314421`) | 259.9-0ubuntu0.1 (`v259.5` baseline evidence also recorded) | 7.0.0-44-generic | Disposable reference-VM matrices all passed: `VM_RUNTIME_EDGE=PASS`, `VM_SECCOMP_PRODUCTION=PASS`, `VM_EBPF=PASS`, `VM_NEW_DIRECTIVES=PASS`, `VM_ENDPOINT_FSTYPE=PASS`, `VM_PROCESS_RESTRICTIONS=PASS`, behavior matrix 18/18 checks. Live `observe` captured scenario/executable/duration/fd/errno/endpoint metadata; `audit` reported 8 SD + 41 extended assessments with secret redaction; `policy approve`/`drift` baseline redaction and unchanged drift passed. |
| Ubuntu 26.04 x86_64 (2026-12-24 extended real-service run, binary SHA-256 `8db892feb738fa72ae81b6b4d1c7e0826e02a8b3b6a4c93809b608091e58a6cb`) | 259.9-0ubuntu0.1 | 7.0.0-44-generic | `scripts/vm-real-services-matrix.sh` passed 26/26 checks: nginx `normal`/`maintenance` captures with reload and log rotation, two-window merge/replay/report, Redis + PostgreSQL 18.7 + memcached 1.6.40 systemd-unit attach captures and unit audits, OpenSSH handshake capture, live socket/timer activation attach captures with trigger audits, and `audit --user` against a real systemd user manager. All captures retained degraded coverage with configuration withheld. `scripts/vm-live-soak-matrix.sh` passed `VM_LIVE_SOAK=PASS` (23,263-event high-rate observe, budget-loss exit 6 with 9,819 drops, attach detach with target alive). |
| Cross-target CLI runtime (2026-12-24, musl binary SHA-256 `4205e51722c802972a1449aad19c94ed2e15fea21ab15f6e46a20272a33052b5`, aarch64 binary SHA-256 `e20991c62cf9f349ec4a1648b0027d3120f20ead9bff24e7f02e4260bd56c540`) | target override 262 | host x86_64 + qemu-aarch64 user-mode | `scripts/test-cross-targets.sh` passed `CROSS_TARGET_MUSL=PASS` and `CROSS_TARGET_AARCH64=PASS`: static x86_64-musl on host and aarch64-gnu (glibc 2.35 target) under `qemu-aarch64` with verified Ubuntu 26.04 arm64 base rootfs; smoke covered completions/man, fixture analysis, explain, SARIF report, audit, and policy approve/drift. Live kernel observation matrices remain x86_64 reference-VM evidence. |
| Ubuntu 26.04 x86_64 (2026-12-24 prototype run, prototype SHA-256 `7f380411e97f351425cbe14c9618068051544047a78268ac53dcb6e91e2e9a89`) | 259.9-0ubuntu0.1 (`v259.5` baseline evidence also recorded) | 7.0.0-44-generic | `scripts/vm-seccomp-prototype-eval.sh` passed: experimental allow/deny policy generation, four refusal cases, `systemd-analyze verify`, and controlled-service enforcement (read/write preserved, `unshare(CLONE_NEWNET)` blocked with EPERM). Prototype remains `production_emittable=false`. |
| Sandbox syntax checks | 259 and 262 | host kernel | `systemd-analyze verify` syntax checks for generated drop-ins and temporary audit verification. |

## Explicit exclusions / unqualified

- `aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-musl` runtime
  qualification covers the cross-built release CLI surface (fixture analysis,
  explain, report, audit, policy, completions/man) under qemu-aarch64 or on
  x86_64; live ptrace/eBPF and systemd-VM behavioral matrices remain x86_64
  reference-VM evidence.
- Other targets (macOS, Windows, riscv64, armv7, BSD) are **unqualified and
  refused**: no build, CI, release, or runtime evidence exists.
- Older systemd versions below the registry minimums are supported only by
  feature gating/withholding, not by runtime qualification.
- No host reload/apply behavior is qualified because the tool is
  recommendation-only and never reloads or modifies host units.

Qualification requires disposable-VM evidence for the exact
version/architecture/package combination; missing evidence must remain labeled
unqualified rather than inferred from syntax checks.
