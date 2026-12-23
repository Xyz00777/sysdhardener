# Policy Profiles, Approved Baselines, and Drift Checks

`sysdhardener policy` exposes the Phase 5 policy workflow without applying
changes to host units:

```sh
sysdhardener policy apply --profile strict \
  --unit-file /path/to/demo.service --fixture ./evidence.json --json

sysdhardener policy approve --unit demo.service \
  --unit-file /path/to/demo.service --approved-by ops-team \
  --baseline ./baselines/demo.service.json

sysdhardener policy drift --baseline ./baselines/demo.service.json \
  --unit-file /path/to/demo.service --exceptions ./exceptions.json --json
```

## Profiles

- `conservative`: enables `NoNewPrivileges=yes`.
- `balanced`: adds temporary/file/kernel protections (`PrivateTmp=`,
  `ProtectSystem=strict`, `ProtectHome=read-only`, kernel modules, tunables,
  control groups).
- `strict`: adds broader kernel/hostname/namespace/scheduling/personality/
  memory/device/IPC protections.

`policy apply` analyzes the supplied fixture to determine evidence sufficiency
and refuses with `insufficient_evidence` when evidence is incomplete or no
supported actionable settings exist. Profiles never override the evidence gate.
Candidates that weaken or ambiguously change the current unit are refused with
`unsafe_change`; `policy` never applies the resulting policy.

## Approved baseline store

`policy approve` snapshots the resolved offline `[Service]` policy into a JSON
`ApprovedBaseline` record (`unit`, `policy`, `approved_by`,
`approved_at_unix_ms`). Secret-bearing values (`Environment`, `LoadCredential*`,
`SetCredential*`) are stored redacted as `<redacted>`. Writes use a temporary
file in the destination directory followed by rename.

## Expiring exceptions and drift

Exceptions are a JSON array of `PolicyException` records:

```json
[
  {
    "directive": "ProtectSystem",
    "value": "full",
    "expires_unix_ms": 1700000000000,
    "reason": "legacy workload migration"
  }
]
```

Active exceptions override a profile value until `expires_unix_ms`; expired
exceptions are ignored and reported. `policy drift` compares a unit against its
approved baseline; regressions or expired exceptions exit non-zero after
printing the JSON/text report. `--now-unix-ms` makes expiry/drift checks
deterministic in CI.
