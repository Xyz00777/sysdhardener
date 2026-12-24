# Runtime Qualification Matrix

Runtime claims remain limited to the recorded evidence; this matrix separates
tested combinations from explicit exclusions and unqualified targets.

## Tested combinations

| Platform | systemd | Kernel | Result / scope |
| --- | --- | --- | --- |
| Ubuntu 26.04 x86_64 (2026-12-23 run, binary SHA-256 `a5244a4bed94b55d3205457372a7066691fcd34d65ca54b5e238a4c529120dae`, eBPF object SHA-256 `be61257c0d793bb60141e073f22374a42bc6c02b56dfcb342951b73c2c314421`) | 259.9-0ubuntu0.1 (`v259.5` baseline evidence also recorded) | 7.0.0-44-generic | Disposable reference-VM matrices all passed: `VM_RUNTIME_EDGE=PASS`, `VM_SECCOMP_PRODUCTION=PASS`, `VM_EBPF=PASS`, `VM_NEW_DIRECTIVES=PASS`, `VM_ENDPOINT_FSTYPE=PASS`, `VM_PROCESS_RESTRICTIONS=PASS`, behavior matrix 18/18 checks. Live `observe` captured scenario/executable/duration/fd/errno/endpoint metadata; `audit` reported 8 SD + 41 extended assessments with secret redaction; `policy approve`/`drift` baseline redaction and unchanged drift passed. |
| Ubuntu 26.04 x86_64 (2026-12-24 real-service run, binary SHA-256 `8bbb7dc7726879bd540c8e11ed37cee22671a5c1794653aedb41462714da3c8d`) | 259.9-0ubuntu0.1 | 7.0.0-44-generic | `scripts/vm-real-services-matrix.sh` passed 16/16 checks: real nginx capture across `normal` and `maintenance` windows (requests, reload, log rotation, shutdown), two-window merge/replay/report with workload coverage, Redis systemd-unit `attach` capture and unit audit, OpenSSH `sshd` handshake capture, and systemd socket/timer activation with `audit` trigger discovery. Captures retained degraded coverage with configuration withheld; replay/report/audit outputs remained deterministic and valid. |
| Ubuntu 26.04 x86_64 (2026-12-24 prototype run, prototype SHA-256 `7f380411e97f351425cbe14c9618068051544047a78268ac53dcb6e91e2e9a89`) | 259.9-0ubuntu0.1 (`v259.5` baseline evidence also recorded) | 7.0.0-44-generic | `scripts/vm-seccomp-prototype-eval.sh` passed: experimental allow/deny policy generation, four refusal cases, `systemd-analyze verify`, and controlled-service enforcement (read/write preserved, `unshare(CLONE_NEWNET)` blocked with EPERM). Prototype remains `production_emittable=false`. |
| Sandbox syntax checks | 259 and 262 | host kernel | `systemd-analyze verify` syntax checks for generated drop-ins and temporary audit verification. |

## Explicit exclusions / unqualified

- `aarch64` runtime qualification is **unqualified**: no captured aarch64 VM
  evidence/artifact exists; release qualification explicitly refuses it.
- `musl` static runtime qualification is **unqualified**: no musl toolchain or
  VM evidence exists.
- Older systemd versions below the registry minimums are supported only by
  feature gating/withholding, not by runtime qualification.
- No host reload/apply behavior is qualified because the tool is
  recommendation-only and never reloads or modifies host units.

Qualification requires disposable-VM evidence for the exact
version/architecture/package combination; missing evidence must remain labeled
unqualified rather than inferred from syntax checks.
