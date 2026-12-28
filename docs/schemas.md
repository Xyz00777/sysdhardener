# Input and Output Schemas

This document is Markdown prose, not a machine-readable JSON Schema file. The authoritative definitions are the Rust wire structs, and integration tests compare the field and tag tables below against them.

## Fixture envelopes (v1 and v2)

`analyze-fixture` accepts `schema_version: 1` and `schema_version: 2`. v1 is
the original fixture shape. v2 is produced by live capture and
`merge-fixtures`; it adds live attribution, truncation, merged provenance, and
the live-only `capability`, `fs`, and `unknown` address-family tags. Invalid
JSON, unknown versions or tags, missing fields, reversed timestamps, duplicate
event IDs, invalid source IDs, and inconsistent event counts are rejected at
the input boundary and map to exit code 3.

| Field (wire) | Type | Required | Description |
| --- | --- | --- | --- |
| `schema_version` | integer | yes | `1` for legacy fixtures; `2` for captures and merges. |
| `fixture_id` | string | yes | Opaque fixture identifier. |
| `first_timestamp_unix_ms` | integer | yes | Start of the declared window. |
| `last_timestamp_unix_ms` | integer | yes | End of the declared window. |
| `coverage` | enum string | yes | `complete`, `degraded`, or `unknown`. |
| `seen_events` | integer | yes | Must equal `events.length`. |
| `dropped_events` | integer | yes | v1: must not exceed `seen_events`. v2: may exceed it after a live capture budget drops events. |
| `truncated` | boolean | v2 yes | A capture budget truncated the window. Defaults to `false` when omitted on input. |
| `capture_kernel_version` | string | no | Observed kernel release captured with the fixture, if available. |
| `capture_architecture` | string | no | Capture ABI, e.g. `x86_64` or `aarch64`. Absent or mixed architecture is not evidence for automatic syscall filtering. |
| `manager_bpf_framework` | boolean | no | Signed BPF-framework state reported by the running system manager at capture time, when unambiguous. |
| `bpf_collection` | object | no | v2 single-window eBPF transport counters (`ring_bytes`, `received_records`, `kernel_dropped_records`). Not carried across merges. |
| `capture_systemd_version` | integer | no | Observed systemd major version captured with the fixture, if available. |
| `target_systemd_version` | integer | no | Explicit target systemd major version selected by the operator, if any. |
| `executable` | string | no | Observed target executable path/name, when recorded. |
| `executable_version` | string | no | Observed target executable version, when recorded. |
| `scenario` | string | no | Capture scenario label (for example `startup`, `normal`, `maintenance`, `recovery`, `shutdown`). |
| `duration_ms` | integer | no | Explicit observation duration in milliseconds, when recorded. |
| `windows` | array of objects | no | v2 merged-window provenance entries (`fixture_id`, timestamps, scenario, executable/version, duration). |
| `merged_from` | array of strings | no | v2 only. Fixture IDs that contributed to a merge. |
| `known_gaps` | array of strings | no | v2 only. Known observation gaps carried from capture/merge. |
| `events` | array | yes | Events in wire order. |

### Fixture event

| Field (wire) | Type | Required | Description |
| --- | --- | --- | --- |
| `source_id` | string | yes | Stable `SRC-NN` identifier. |
| `event_id` | string | yes | Non-empty and unique within the fixture. Merged windows prefix the originating window and fixture ID. |
| `timestamp_unix_ms` | integer | yes | Event timestamp. |
| `address_family` | enum string | yes | `unix`, `inet`, `inet6`, `netlink`, or `packet`; v2 also accepts `capability`, `fs`, and `unknown`. |
| `outcome` | enum string | yes | `success`, `error`, `interrupted`, or `unknown`. |
| `args` | string | yes | Opaque event arguments. |
| `pid` | integer or null | no | v2 live capture only. Producing pid. |
| `cgroup` | string or null | no | v2 live capture only. Producing cgroup path. |
| `syscall` | string or null | no | v2 structured canonical syscall name; empty/whitespace rejected. |
| `args_unknown` | boolean | no | v2 argument decoding incomplete flag (default false). |

| Field | Wire tags (JSON string) |
| --- | --- |
| `coverage` | `complete`, `degraded`, `unknown` |
| `address_family` | `unix`, `inet`, `inet6`, `netlink`, `packet` |
| `outcome` | `success`, `error`, `interrupted`, `unknown` |

The v1 address-family tag table is the closed five-family set. Fixture v2 additionally accepts the live-only tags `capability`, `fs`, `syscall`, and `unknown`.

A schema-valid fixture can still fail during projection with exit code 4 when its successful family set cannot be rendered by the closed concise mapping. This is intentionally a processing failure, not an input-schema failure.

## Report envelope v2

The JSON report is output-only and is written with `--json`. This build emits
`schema_version: 2`; consumers must reject versions they do not recognize.

| Field (wire) | Type | Required | Description |
| --- | --- | --- | --- |
| `schema_version` | integer | yes | Always `2`. |
| `execution_context` | enum string | yes | How the evidence was acquired. |
| `evidence_sufficient` | boolean | yes | Whether the run may emit actionable settings. |
| `target_status` | tagged object | yes | Final status of the observed target. |
| `event_loss` | object | yes | Captured and dropped event counts, plus capture truncation. |
| `coverage` | array | yes | Per-domain evidence coverage. |
| `findings` | array | yes | Provisional findings. |
| `bpf_collection` | object | no | Single-window eBPF transport counters (`ring_bytes`, `received_records`, `kernel_dropped_records`), when captured by eBPF. |
| `capture_kernel_version` | string or null | no | Observed kernel release captured with the evidence, if available. |
| `capture_systemd_version` | integer or null | no | Observed systemd major version captured with the evidence, if available. |
| `target_systemd_version` | integer or null | no | Explicit target systemd major version used for compatibility, if any. |
| `privilege_transitions` | array of objects | yes | Recorded identity/capability transition attempts (`syscall`, `kind`, `outcome`); provenance only, never grants. |
| `known_gaps` | array of strings | yes | Undelivered or otherwise known observation gaps. |
| `observed_cgroups` | array of strings | yes | Sorted, deduplicated observed cgroups. |
| `target_identity` | object or null | no | Actual observed effective UID/GID and supplementary groups. |
| `expected_identity` | object or null | no | Requested service identity, when supplied. |
| `identity_mismatch` | boolean | yes | Whether the observed identity differs from the expected context or an unspecified root observation was flagged. |
| `identity_warning` | string or null | no | Stable warning text when the identity is mismatched or risky. |

### Finding

| Field (wire) | Type | Required | Description |
| --- | --- | --- | --- |
| `directive` | string | yes | Canonical systemd directive name. |
| `basis` | tagged object | yes | `absence` or `observation`. |
| `observed_families` | array | yes | Families observed. |
| `recommended_families` | array | yes | Families retained by the candidate. |
| `not_observed_families` | array | yes | Known families not observed. |
| `recommended_capabilities` | array | yes | Capability drop/grant candidate values. |
| `systemd_compatibility` | enum string | yes | `supported`, `unsupported`, or `unknown`. |
| `evidence_domain` | enum string | yes | Evidence domain supporting the directive. |
| `evidence_sufficient` | boolean | yes | Whether the domain is complete enough for actionable output. |
| `recommended_value` | string or null | no | Explicit recommended setting value for value directives. |
| `provisional` | enum string | yes | Always `provisional`. |
| `coverage` | enum string | yes | `complete`, `degraded`, or `unknown`. |
| `event_loss` | object | yes | `seen_events`, `dropped_events`, and `truncated`. |
| `contradiction_conditions` | array | yes | Typed contradiction conditions. |
| `compatibility_risk` | object | yes | Support, verification, and source reference. |
| `validation_procedure` | enum string | yes | `confirm_no_out_of_set_use`. |
| `source_ids` | array of strings | yes | Sorted evidence source IDs. |
| `aggregate_keys` | array of strings | yes | Evidence aggregate keys. |

### Nested report objects

Process identity (when present):

| Field (wire) | Type | Required | Description |
| --- | --- | --- | --- |
| `uid` | integer | yes | Effective user ID. |
| `gid` | integer | yes | Effective group ID. |
| `groups` | array of integers | yes | Sorted, deduplicated supplementary group IDs. |

| Field (wire) | Type | Required | Description |
| --- | --- | --- | --- |
| `seen_events` | integer | yes | Events retained in the observation window. |
| `dropped_events` | integer | yes | Events reported as dropped; a live budget may make this larger than `seen_events`. |
| `truncated` | boolean | yes | A capture budget truncated the observation window. |

| Field (wire) | Type | Required | Description |
| --- | --- | --- | --- |
| `support` | enum string | yes | `supported` or `unknown`. |
| `verification` | enum string | yes | `verified`, `unverified`, or `unknown`. |
| `source_ref` | string | yes | Registry source ID supplying compatibility evidence. |

| Field (wire) | Type | Required | Description |
| --- | --- | --- | --- |
| `domain` | enum string | yes | Evidence domain name. |
| `state` | enum string | yes | `complete`, `partial`, `unknown`, `missing`, or `not_applicable`. |
| `detail` | string | yes | Stable explanation of the state. |

Target status is tagged by `kind`:

| Variant (wire) | Wire fields |
| --- | --- |
| `exited` | `code` |
| `signaled` | `signal` |
| `unknown` | none |
| `not_applicable` | none |

| Field | Wire tags (JSON string) |
| --- | --- |
| `execution_context` | `fixture`, `live_observed`, `attach_observed`, `cgroup_observed` |
| `target_status.kind` | `exited`, `signaled`, `unknown`, `not_applicable` |
| `provisional` | `provisional` |
| `validation_procedure` | `confirm_no_out_of_set_use` |
| `coverage` | `complete`, `degraded`, `unknown` |
| `coverage[].state` | `complete`, `partial`, `unknown`, `missing`, `not_applicable` |
| `evidence_domain` | `address_families`, `capabilities`, `filesystem`, `process_tree`, `target_status`, `event_loss`, `syscalls` |
| `systemd_compatibility` | `supported`, `unsupported`, `unknown` |
| `support` | `supported`, `unknown` |
| `verification` | `verified`, `unverified`, `unknown` |
| `basis.kind` | `absence`, `observation` |
| `contradiction_conditions[].kind` | `observed_without_successful_use`, `absent_family_used_later` |
| `observed_families` / `recommended_families` / `not_observed_families` elements | `unix`, `inet`, `inet6`, `netlink`, `packet` |

### Migrating from report v1

Fixture envelopes remain `schema_version: 1` and are unchanged. Report
consumers must move to `schema_version: 2`:

- the boolean `host_supported` is replaced by the tri-state
  `systemd_compatibility`; an unresolved host is `unknown`, never `supported`;
- `execution_context`, `target_status`, per-domain `coverage`, run-level
  `event_loss`, and `evidence_sufficient` are new envelope fields;
- `findings`, `known_gaps`, and `observed_cgroups` keep their prior meanings;
- `host_systemd_version` is replaced by `capture_kernel_version`,
  `capture_systemd_version`, and `target_systemd_version` so captured
  provenance and the resolved compatibility target remain distinct.

Unsupported report schema versions are rejected with the typed
`SchemaUnknown` error (exit code 3).

### Artifact handling

All file sinks (`findings.txt`, `hardening.conf`, and `report.json`) write a
temporary file in the destination directory with mode `0600`, sync it, and
atomically rename it over the destination. A failed write leaves the previous
artifact intact; a pre-placed symlink is refused rather than followed.

The report can contain sensitive operational data: observed pids, cgroup paths,
filesystem paths, command arguments, service names, and compatibility/provenance
metadata. Treat generated artifacts as host-confidential and review them before
sharing. The `0600` mode limits local disclosure but does not redact the content.

Input artifacts are treated as untrusted paths: fixture, baseline, exception,
fleet-report, and candidate inputs reject symlinks and non-regular files; unit
resolution allows systemd unit symlinks but validates the target is a regular
file and reads from one opened handle. Policy and audit reports redact
credential-bearing directive values and URL userinfo credentials.

## Concise projection

The first line is exactly:

```text
# WARNING: settings below are provisional and unverified; validate before use.
```

The second line is exactly `[Service]`. Each later line is one setting (`RestrictAddressFamilies=`, `CapabilityBoundingSet=`, etc.). There are no per-setting comments, trace IDs, or companion warning files. Unsupported family combinations fail loudly instead of being silently rewritten.

`hardening.conf` is report-only by default: it is written only when the caller passes `--emit-config` and the central evidence gate marks the run actionable. When `--emit-config` is requested with insufficient evidence, the file is refused with a diagnostic and is not created. Live runs that are inconclusive (nonzero/signaled/unknown target, empty capture, event loss, or interrupted attach) exit with code `6` while preserving the detailed and JSON reports.
