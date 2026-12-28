# Seccomp recommendation safety

## What the default does

The analyzer considers a `SystemCallFilter=~…` deny-list. It selects only
individual, architecture-known calls from a bounded high-risk set that were
not observed. It does not automatically expand systemd groups or restrict the
service to just the calls seen during a trace. If nothing qualifies, it omits
the filter. `SystemCallArchitectures=native` and `SystemCallErrorNumber=EPERM`
accompany a filter, never a partial policy. `--emit-config` is still required
to write a drop-in. The tool does not install or activate it.

Use `observe --scenario NAME --capture-fixture FILE` with distinct runs of
the same executable, then `merge-fixtures` and `coverage --fixture FILE`.
The automatic path requires:

- Independent, nonempty v2 windows covering startup, normal operation,
  maintenance, recovery and shutdown. Recording a longer normal window does
  not supply missing scenarios. A label is an operator assertion, not proof.
- Matching executable identity and version, native capture architecture
  (x86_64 or aarch64), and matching captured and target systemd major (259 or 262).
- Complete coverage, no loss, truncation or known gaps, recognized syscall
  names throughout and no arguments marked unknown. A raw syscall number or
  a successful observer self-test is not proof of complete argument decoding.

A refusal to recommend seccomp need not invalidate unrelated evidence.
Global problems such as event loss still invalidate actionable output.
`monitor` samples resources, not syscall arguments. The eBPF backend does
not supply the complete decoded evidence required here either.

## Explicit policy choices

`--seccomp-mode allow-list|deny-list` and `--seccomp-groups @group,...` are
paired overrides for deliberate group-based assessment. They are not a force
switch. The explicit path checks multiple windows, supported architecture and
systemd version, structured evidence and known groups. A deny group that
contains an observed call is refused. Allow-list assessment refuses observed
argument-sensitive calls where systemd cannot encode the required predicate.

An allow-list can break an unobserved error handler or helper. Changing the
failure errno to `ENOSYS` can select an entirely different application fallback.
Neither choice should follow automatically from an absence of events.

## Before deployment

Compare the candidate with independent captures using `validate`. Verify the
merged unit and exercise normal traffic, upgrades, rotation, failures and clean
shutdown on a disposable system matching the target. Check both that required
operations still succeed and that intended denials actually occur. Historical
[VM results](validation.md) for prior implementations do not qualify a new
candidate. The old evaluation-only Cargo feature and example are retired.
