# Offline Unit Audit, Policy Comparison, and Operational Diagnostics

`sysdhardener` keeps runtime profiling separate from unit-file auditing. The
`audit`, `doctor`, and `explain` commands read files and report diagnostics;
they never modify host units, reload systemd, or apply configuration.

## Offline unit selection (`audit`)

```sh
sysdhardener audit --unit my-service.service --offline --json
sysdhardener audit --unit my-service.service --user --offline --json
sysdhardener audit --unit-file /path/to/my-service.service --candidate ./candidate.conf
```

Resolution reads system unit search paths in precedence order:

1. `/etc/systemd/system`
2. `/run/systemd/system`
3. `/usr/local/lib/systemd/system`
4. `/usr/lib/systemd/system`

With `--user`, resolution reads the per-user search paths (highest precedence
first): `$XDG_CONFIG_HOME/systemd/user` (or `$HOME/.config/systemd/user`),
`/etc/systemd/user`, `/run/systemd/user`, `$XDG_RUNTIME_DIR/systemd/user`,
`$XDG_DATA_HOME/systemd/user` (or `$HOME/.local/share/systemd/user`),
`/usr/local/lib/systemd/user`, and `/usr/lib/systemd/user`. Without
`--offline`, the loaded view is queried through `systemctl --user show`; the
audit still never modifies or reloads user units.

An empty unit file or `/dev/null` symlink in a higher-precedence directory
masks lower-precedence units. Drop-ins are read from `<unit>.d/*.conf`, sorted
by filename; duplicate drop-in names use the highest-precedence directory.
List directives accumulate tokens across fragments, while empty assignments
reset the list or scalar to its default. The audit output records every source
fragment and the source label of the current effective value.

Without `--offline`, `systemctl show` is queried read-only for
`FragmentPath`, `DropInPaths`, `MainPID`, `User`, and `Group`, and the loaded
process cgroup comes from `/proc/<pid>/cgroup`. Differences between the offline
resolution and loaded view are labeled `unresolved`; a missing `systemctl` or
`--offline` produces an explicit unresolved `loaded_view` entry. Explicit
`--unit-file` audits do not query an unrelated installed unit.

## Directive assessments

The audit includes the non-syscall SD-01..SD-08 assessments:

| ID | Directive/group | Behavior |
| --- | --- | --- |
| SD-01 | `NoNewPrivileges=` | Recommends `yes` when absent; notes helper/root validation. |
| SD-02 | `User=`/`DynamicUser=` | Passes dedicated non-root or `DynamicUser=yes`; root/unspecified requires manual review and never selects service accounts automatically. |
| SD-03 | `SupplementaryGroups=` | Non-empty groups are intentional access requiring manual review. |
| SD-04 | `PrivateMounts=` | Recommends `yes` unless mount/root topology requires review. |
| SD-05 | `Delegate=` | `yes` is reported as intentional cgroup delegation, not a defect. |
| SD-06 | `NotifyAccess=` | `all`/`exec` is flagged for notification-helper review. |
| SD-07 | `KeyringMode=` | Recommends `private`; `shared` requires review. |
| SD-08 | `RootDirectory=`/`RootImage=` | Configured values require deployment review; absent is not applicable and not derived from observation. |

Assessment status (`pass`, `fail`, `improvement`, `already_hardened`,
`not_applicable`, `manual_review`) is kept separate from evidence strength
(`supported`, `insufficient`, `conflict`, `manual_review`, `unsupported`) and
from runtime validation.

The audit also emits Phase 4 extended policy assessments for the EXT, NET,
PRIV, and RES groups (41 entries, identifiers `EXT-01..12`, `NET-01..05`,
`PRIV-01..10`, `RES-01..14`). These classify configured values and manual
review/ownership/sharing/resource-measurement needs without generating paths,
migrating data, minting MAC policies, or choosing arbitrary resource caps.
Secret-bearing directive values (`Environment`, `LoadCredential*`,
`SetCredential*`) are always redacted as `<redacted>` in audit reports and
comparisons.

## Socket/timer-triggered units

For a service audit, sibling `<base>.socket` and `<base>.timer` units found in
the selected search paths are reported in `triggers` with their selected
fragments and parsed `[Socket]`/`[Timer]` settings (for example
`ListenStream=`, `Service=`, `OnCalendar=`, and `Unit=`). Template and instance
units are supported (`worker@bar.service` resolves `worker@bar.socket`/`.timer`;
`worker@.service` resolves `worker@.socket`/`.timer`; a non-template
`foo.socket` with `Accept=yes` maps to `foo@.service`). Explicit
`[Unit] TriggeredBy=` declarations are included even when missing; each trigger
reports `declared_by_service`, `found`, and a `mismatch` note when it selects a
different service or a declared unit is absent. Auditing a `.socket` or
`.timer` unit maps the request to the service it activates (using the trigger's
`Service=`/`Unit=` value or the derived default service) and keeps
`requested_unit` in the report. This is metadata only: activation behavior is
never started, stopped, or reloaded by the audit.

## Candidate guard and temporary verification

`--candidate <PATH>` treats the file as a candidate drop-in merged after the
current effective unit. Policy comparison classifies each change as
`stronger`, `weaker`, `ambiguous`, or `invalid`. Weakening changes, ambiguous
semantic changes, invalid values, or failed verification block the candidate
with a non-zero exit and preserve the audit report.

`--diff` prints a unified diff between the current effective service policy and
the candidate policy (the same redacted diff is available as `candidate.diff`
in JSON). Credential-bearing values remain `<redacted>` in the diff, and the
diff is review output only; it is never applied.

When `systemd-analyze` is available, verification writes a disposable combined
unit and candidate drop-in under a fresh temporary directory, runs
`systemd-analyze verify`, runs `systemd-analyze security --offline=yes` before
and after, reports changed security rows, and removes the temporary directory.
It never reloads the host manager. Missing `systemd-analyze` blocks the
candidate rather than reporting success.

## Live capture metadata for Phase 3 correlation

Live ptrace capture now emits the metadata tokens consumed by the Phase 3
analyzers: `errno=`/`denied=true` on failures, `fd=` plus `inherited=true`
when a descriptor was not created by the traced tree, `socket_unit=` when a
corresponding socket unit exists, `target=`/`remount=` for mount syscalls,
`path=` for file-backed `mmap`, `prot=` (hex) for executable/JIT mappings,
and `endpoint_rotated=true`/`dns_unknown=true` when failover or resolver
endpoints change during capture.

## Input safety and redaction

File inputs are opened once and validated through the same file handle:

- Fixture files, policy baselines/exceptions, fleet report JSON files, and
  candidate drop-ins reject symbolic links, non-regular files (FIFOs/devices),
  and files larger than the configured limit.
- Unit-file and drop-in resolution allows symbolic links because systemd unit
  links are normal, but still rejects non-regular targets, avoids blocking on
  FIFOs with `O_NONBLOCK`, and bounds fragment size.
- Temporary audit verification creates its root directory with mode `0700` and
  atomic exclusive creation; baseline and generated man-page writes use the same
  atomic `0600` writer as report sinks, refusing symlink destinations.
- Trace output files are opened with `0600` and `O_NOFOLLOW`.

Credential-bearing directives (`Environment`, `LoadCredential*`,
`SetCredential*`) are reported as `<redacted>`. Other directive values also
have URL userinfo credentials redacted (for example
`https://user:pass@host/path` becomes `https://<redacted>@host/path`) in
policies, assessments, comparisons, and unified diffs.

## Operational diagnostics

```sh
sysdhardener doctor --json
sysdhardener explain ./fixture.json --json --target-systemd-version 262
```

- `doctor` reports kernel version, effective UID, visibility, host and target
  systemd versions, available tools, compiled backends, uncertainty, and
  suppression reasons. Missing required tools or an unresolved compatibility
  target exit non-zero after printing the report.
- `explain` reports each finding's evidence domain sufficiency, compatibility,
  coverage, event loss, contradictions, validation guidance, whether it reached
  `hardening.conf`, and the explicit suppression reason (for example
  `evidence_insufficient`, `advisory_only`, or compatibility unknown/unsupported).
  It also includes `workload_coverage`: scenarios and missing scenarios,
  non-overlapping windows, duration, event counts, and per-domain activity
  (`exercised`, `inferred_absent`, `unknown`, or `not_applicable`) with
  separated outcome counts. `report --format markdown|html` includes the same
  workload-coverage summary as a section; an inferred absence is always
  labeled provisional rather than proof of non-use.
