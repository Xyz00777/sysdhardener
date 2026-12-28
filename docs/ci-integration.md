# CI Integration

`sysdhardener` is recommendation-only, so CI integration must stay read-only:
analyze a captured fixture, emit reports/SARIF artifacts, and optionally run
`policy drift` against an approved baseline. It must never apply drop-ins,
reload units, or require privileged observation in CI.

## What can go wrong in CI

Design the pipeline around these failure modes before adding it:

1. **Untrusted pull-request code.** Never use `pull_request_target` to check out
   and execute PR-controlled scripts/binaries with a write token. Prefer
   `pull_request` with `permissions: contents: read`, or a self-hosted runner
   with an explicitly trusted binary. Pin third-party Actions to full commit
   SHAs.
2. **Tampered baselines.** A PR can edit both a unit and its baseline to hide a
   regression. Read the baseline and unit file from the protected base branch
   (or a protected artifact), not from the PR working tree. Require review for
   baseline changes and use expiring exceptions.
3. **Report leakage.** Reports contain host paths, pids, cgroups, and captured
   arguments even though credential-bearing unit directives are redacted. Keep
   artifacts private, use short retention, and do not print `report.json` or
   raw fixtures to public logs.
4. **Failed gates losing artifacts.** If the gate exits non-zero, upload
   reports with `if: always()` before failing the job so reviewers can inspect
   the reason.
5. **Injection through shell expressions.** Do not interpolate untrusted
   `github.event.*` values directly into `run:`. Pass values through environment
   variables or `env`, quote paths, and use the checked wrapper script instead
   of string-built commands.
6. **Wrong exit-code handling.** Treat every non-zero exit as failure:
   `3` invalid fixture/input, `4` processing/verification failure, `6`
   inconclusive evidence when `--require-actionable` is used. Do not mask exit
   codes with pipes.
7. **Unexpected configuration output.** `--emit-config` only writes a candidate
   when evidence is actionable. The CI wrapper also adds `--require-actionable`
   so a missing candidate fails the gate instead of passing silently.
8. **Time-dependent exceptions.** `policy drift` uses the wall clock unless
   `--now-unix-ms` is supplied. Use a fixed timestamp for deterministic tests
   and the real clock for scheduled drift checks.
9. **SARIF upload permissions.** Writing SARIF to an artifact only needs
   `contents: read`. Uploading to GitHub code scanning additionally needs
   `security-events: write` and may be unavailable on some private plans; keep
   the artifact fallback.
10. **No host access.** Do not pass `--unit` to resolve live host units in CI
    without auditing the runner image first; prefer an explicit `--unit-file`
    checked out from a trusted ref.

## Read-only wrapper script

[`scripts/ci-gate.sh`](../scripts/ci-gate.sh) runs the fixture analysis, SARIF
and Markdown reports, and optional policy drift in one pass:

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

Outputs are written with restrictive permissions under the output directory:
`report.json`, `report.sarif`, `report.md`, `analysis/findings.txt`,
`analysis/hardening.conf` (only with `--emit-config` and sufficient evidence),
and `drift.json` when a baseline is supplied. `exit_codes.txt` records every
step so failures remain diagnosable. The wrapper continues collecting reports
after a failed step and exits with the first non-zero code.

## GitHub Actions example

Check out trusted code, use a pinned binary/hash from a trusted runner image,
and read the baseline from the protected base branch:

```yaml
name: hardening-gate

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  hardening:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          fetch-depth: 0

      # If the binary is downloaded from a release, verify its SHA-256 (and
      # Sigstore bundle where available) before executing it.
      - name: Fetch trusted baseline and unit from the base branch
        env:
          BASE_REF: ${{ github.base_ref }}
        run: |
          set -euo pipefail
          mkdir -p "$RUNNER_TEMP/hardening-input"
          if [ -n "$BASE_REF" ]; then
            git show "origin/$BASE_REF:packaging/hardening-baseline.json" \
              > "$RUNNER_TEMP/hardening-input/baseline.json"
            git show "origin/$BASE_REF:packaging/service.service" \
              > "$RUNNER_TEMP/hardening-input/service.service"
          else
            cp packaging/hardening-baseline.json "$RUNNER_TEMP/hardening-input/baseline.json"
            cp packaging/service.service "$RUNNER_TEMP/hardening-input/service.service"
          fi

      - name: Run read-only hardening gate
        id: hardening
        env:
          SYSDHARDENER_BIN: /opt/sysdhardener/sysdhardener
        run: |
          set -euo pipefail
          bash scripts/ci-gate.sh \
            --binary "$SYSDHARDENER_BIN" \
            --fixture hardening/fixture.json \
            --unit-file "$RUNNER_TEMP/hardening-input/service.service" \
            --baseline "$RUNNER_TEMP/hardening-input/baseline.json" \
            --output-dir "$RUNNER_TEMP/hardening-output" \
            --target-systemd-version 259 \
            --emit-config
        continue-on-error: true

      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        if: always()
        with:
          name: sysdhardener-${{ github.sha }}
          path: ${{ runner.temp }}/hardening-output
          retention-days: 7
          if-no-files-found: error

      - name: Fail when the hardening gate failed
        if: steps.hardening.outcome == 'failure'
        run: exit 1
```

If you also want GitHub code scanning alerts, add a separate job or step that
uploads `report.sarif` with `github/codeql-action/upload-sarif` pinned to a full
commit SHA, grants `security-events: write` only to that job, and runs only for
trusted branches (not fork pull requests with read-only tokens). The artifact
upload above works without that extra permission.
