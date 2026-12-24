# Operator Runbook

This runbook describes the recommendation-only workflow from workload capture
through unit audit, policy approval, CI drift gating, and release qualification.
`sysdhardener` never modifies host units, reloads systemd, or applies hardening.

## 1. Capture representative windows

Run the service or a staging copy under one of the observation modes and write
a replayable v2 fixture per scenario:

```sh
sysdhardener observe --target-systemd-version 259 \
  --scenario startup --capture-fixture windows/startup.json \
  --output-dir out/startup -- ./my-service

sysdhardener attach --target-systemd-version 259 \
  --scenario normal --duration-ms 30000 \
  --capture-fixture windows/normal.json --output-dir out/normal 1234
```

Capture the scenarios that exercise different behavior: startup, steady state,
maintenance (reloads/log rotation), recovery/failover, and shutdown. Check
`explain --json` workload coverage and event-loss fields; degraded coverage or
dropped events stay non-actionable and withhold configuration.

## 2. Merge and inspect evidence

```sh
sysdhardener merge-fixtures --output windows/all.json \
  windows/startup.json windows/normal.json windows/maintenance.json
sysdhardener explain windows/all.json --target-systemd-version 259 --json
sysdhardener report windows/all.json --format markdown > review.md
```

`explain` shows per-finding suppression reasons (`evidence_insufficient`,
`compatibility_unknown`, `advisory_only`, etc.) and `workload_coverage`
(`exercised`, `inferred_absent`, `unknown`, `not_applicable`). Inferred absence
remains provisional.

## 3. Audit the unit and review a candidate

```sh
sysdhardener audit --unit my-service.service --offline --json
sysdhardener audit --unit my-service.service --user --offline --json
sysdhardener audit --unit my-service.service --candidate ./candidate.conf --diff
```

- System and user scopes are both supported; `--user` uses per-user search
  paths and `systemctl --user show`.
- `.socket`/`.timer` siblings, template/instance triggers, and explicit
  `TriggeredBy=` declarations are reported with mismatch notes.
- `--candidate --diff` prints a redacted unified diff; weakening, ambiguous, or
  unverified candidates exit non-zero.
- Validate the candidate with `systemd-analyze verify` in staging before any
  manual rollout. The tool never reloads units.

## 4. Apply a profile and approve a baseline

```sh
sysdhardener policy apply --profile balanced \
  --unit-file ./my-service.service --fixture windows/all.json --json
sysdhardener policy approve --unit my-service.service \
  --unit-file ./my-service.service --approved-by ops \
  --baseline baselines/my-service.json
sysdhardener policy drift --baseline baselines/my-service.json \
  --unit-file ./my-service.service --exceptions exceptions.json --json
```

Profiles never override insufficient evidence. Baselines redact credential
values, refuse symlink destinations, and are written atomically with mode
`0600`. Exceptions are time-bounded; expired exceptions and regressions exit
non-zero.

## 5. Gate CI

Use `scripts/ci-gate.sh` in a trusted job with a protected baseline from the
base branch:

```sh
bash scripts/ci-gate.sh \
  --binary /trusted/bin/sysdhardener \
  --fixture hardening/fixture.json \
  --unit-file hardening/service.service \
  --baseline hardening/baseline.json \
  --output-dir "$RUNNER_TEMP/sysdhardener" \
  --target-systemd-version 259 \
  --emit-config
```

The wrapper produces `report.json`, `report.sarif`, `report.md`,
`analysis/findings.txt`, optional `analysis/hardening.conf`, and `drift.json`
with restrictive permissions. See [`ci-integration.md`](ci-integration.md) for
the GitHub Actions example and threat-model notes.

## 6. Exit codes and troubleshooting

| Code | Meaning | Operator action |
| --- | --- | --- |
| `0` | Success | Review provisional findings before manual rollout. |
| `2` | Usage error | Fix command arguments. |
| `3` | Invalid input | Check fixture/unit/JSON syntax and rejected symlinks/non-regular inputs. |
| `4` | Processing/verification failure | Inspect diagnostics; candidate failed verification or policy refused/regressed. |
| `5` | Partial sink failure | Check file permissions/disk; surviving artifacts are preserved. |
| `6` | Inconclusive evidence | Capture more representative windows, fix event loss/truncation, or resolve compatibility target. |

Common suppression reasons:

- `evidence_insufficient`: missing/degraded coverage, loss, truncated capture,
  unknown address family, or missing required evidence domain.
- `compatibility_unknown` / `compatibility_unsupported`: pass
  `--target-systemd-version <MAJOR>` or improve captured provenance.
- `advisory_only`: finding is informational (`AmbientCapabilities=`) and is not
  emitted into configuration.

## 7. Release and qualification checks

```sh
bash scripts/ci.sh
bash scripts/test-cross-targets.sh
python3 scripts/check-release-qualification.py --target <triple> \
  --artifact <archive.tar.gz> --sbom <sbom.cdx.json>
```

Release targets are limited to `x86_64-unknown-linux-gnu`,
`x86_64-unknown-linux-musl`, and `aarch64-unknown-linux-gnu`; other targets are
explicitly refused. See [`release-support.md`](release-support.md) and
[`qualification-matrix.md`](qualification-matrix.md) for evidence scope.
