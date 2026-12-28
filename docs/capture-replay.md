# Capture, Replay, and Multi-Window Evidence

## Capture

Every live mode can write a replayable v2 fixture:

```sh
sysdhardener observe \
  --output-dir ./out --scenario startup --capture-fixture ./windows/startup.json \
  -- /usr/bin/my-service

sysdhardener attach \
  --output-dir ./out --capture-fixture ./windows/steady.json \
  --scenario normal --duration-ms 30000 1234
```

`bpf-observe` accepts the same `--capture-fixture` flag. A capture may be the
only selected sink:

```sh
sysdhardener observe --no-detailed --no-concise \
  --capture-fixture ./windows/startup.json -- /usr/bin/my-service
```

Captured fixtures preserve:

- the declared window timestamps and coverage;
- seen/dropped/truncated capture accounting;
- captured kernel release and systemd major provenance metadata, kept separate from any explicit target version;
- source IDs and event order;
- per-event pid and cgroup attribution;
- the live-only `capability`, `fs`, and `unknown` address-family tags.

Capture files are written atomically with mode `0600`.

Use distinct file stems for separate windows; the stem supplies the capture
ID. The spawned observer fingerprints the stopped executable using file
metadata, not a call to the target's `--version`. This is a local consistency
check, not a content signature. Replacing the binary can invalidate a merge.
Attachments cannot recover startup activity; `partial_attach` remains a
gap on replay. A failed runtime probe, unknown syscall, identity problem or
failed target cannot be repaired by replaying the fixture as root.

## Replay

Replay is the ordinary fixture analyzer:

```sh
sysdhardener analyze-fixture --output-dir ./replay ./windows/startup.json
```

Replay resolves the compatibility target from `--target-systemd-version`, then
the fixture's `target_systemd_version`, then its captured
`capture_systemd_version`; it does not fall back to the replay host's systemd
version for a fixture that records no metadata. Unknown or conflicting
metadata withholds configuration output. Replay uses the fixture's recorded
capture visibility rather than degrading complete evidence based on the
replaying process's UID.

Use `--require-actionable` to make an insufficient or inconclusive replay exit
with code `6` while still preserving its detailed and JSON reports if
requested. The same capture must produce byte-identical report artifacts on
every replay. Replay does not rerun the target.

`explain` and Markdown/HTML `report` output include workload coverage: which
evidence domains were actually exercised by the captured events, which were
only inferred absent in a complete window, and which remain unknown under
degraded coverage. They also report recorded/missing scenarios and the number
of non-overlapping windows, so a single-window capture cannot look complete.

## Merge windows

```sh
sysdhardener merge-fixtures \
  --output ./windows/service.json \
  ./windows/startup.json \
  ./windows/steady.json \
  ./windows/maintenance.json
```

Merge rules:

- all inputs must share the same fixture schema generation;
- merged events are prefixed with `<window-index>:<fixture-id>:<event-id>`;
- captured kernel/systemd and target metadata merge only when all windows agree; missing or conflicting metadata becomes unknown;
- `merged_from` records the contributing fixture IDs;
- `seen_events`, `dropped_events`, and `truncated` are summed/OR-ed;
- coverage is the worst input coverage;
- mixed schema generations are rejected with exit code `3`.

A merged fixture still describes only the windows that were captured. It does
not imply that the union covers the service lifetime.

## Inspect coverage and compare a candidate

```sh
sysdhardener coverage --fixture ./windows/service.json
sysdhardener explain ./windows/service.json --json
sysdhardener validate --candidate ./hardening.conf \
  --fixture ./windows/startup.json --fixture ./windows/steady.json --json
```

Use `--scenario` to describe what actually happened in each run. A filename
or a long duration does not establish a scenario. `coverage` lists evidence
gaps separately from missing labels. `validate` compares supported settings
in a single fragment against captured activity, without starting the target.
Unknown checks and unobserved paths are not passes. This comparison cannot
replace verification of the effective unit and behavior on a disposable host.
See [seccomp qualification](seccomp-evaluation.md) for additional requirements.

## Scenario checklist

A defensible profile should include the windows that exercise materially
different behavior:

| Window | Exercise |
| --- | --- |
| Startup | bind/listen, initial configuration reads, privilege setup, first writes |
| Steady state | normal requests, periodic snapshots, log rotation, worker churn |
| Maintenance | reloads, backup/restore, migration scripts, temporary files |
| Failover | reconnect loops, alternate endpoints, degraded dependency paths |
| Shutdown | final flush, socket close, cleanup and signal handling |

Do not infer completeness from a single window. Capture each scenario as its
own fixture, inspect its coverage/loss, then merge and replay. A degraded or
truncated window keeps the merged result conservative and non-actionable.

## Recommended workflow

```sh
# 1. capture each scenario
sysdhardener observe --no-detailed --no-concise \
  --capture-fixture windows/startup.json -- ./service

# 2. inspect the window
sysdhardener analyze-fixture --output-dir out/startup windows/startup.json

# 3. merge all windows
sysdhardener merge-fixtures --output windows/all.json windows/*.json

# 4. replay the merged evidence
sysdhardener analyze-fixture --output-dir out/all windows/all.json
```
