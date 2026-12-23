# Existing Directive Regression Matrix

All 35 emitted directives remain implemented; the generated version/value
inventory is in [`directive-inventory.md`](directive-inventory.md). For every
directive, a compatible case, a conflicting/invalid case, and missing-evidence
behavior are tested through the shared registry and policy gate semantics.

| Directive group | Compatible case | Conflicting / invalid case | Missing evidence |
| --- | --- | --- | --- |
| `CapabilityBoundingSet`, `AmbientCapabilities` | Evidence-backed restriction; advisory ambient finding never emitted | Unapproved grant or invalid value blocks config | Unknown compatibility or incomplete capability evidence withholds output |
| `RestrictAddressFamilies`, `IPAddressAllow`, `IPAddressDeny`, `PrivateNetwork` | Observed families/endpoints at supported target version | Unknown family/endpoint, rotating DNS, or unsupported target withholds | Missing endpoint/family evidence emits no actionable setting |
| `ProtectSystem`, `ProtectHome`, `ReadWritePaths`, `ReadOnlyPaths`, `UMask` | Supported value and justified path scope | Weakened/ambiguous path change or invalid enum blocks candidate | Incomplete filesystem or umask evidence suppresses candidate |
| `ProtectControlGroups`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectClock`, `ProtectHostname` | Absence with complete coverage and no loss | Active use suppresses candidate; invalid value blocked | Loss/truncation or incomplete coverage suppresses output |
| `PrivateTmp`, `PrivateDevices`, `DeviceAllow`, `DevicePolicy` | Path/device evidence complete | Device identity change or path-only `/dev` fails closed | Missing device identity suppresses policy |
| `ProtectProc`, `ProcSubset` | No other-process/non-PID `/proc` access | Observed `/proc/<pid>` or non-PID access suppresses | Missing filesystem evidence suppresses |
| `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute` | Parsed safe arguments | Unknown/truncated arguments or JIT executable mappings fail closed | Incomplete argument decoding suppresses |
| `PrivateIPC`, `RemoveIPC`, `PrivateUsers`, `RestrictFileSystems` | No IPC use; complete fstype metadata | Missing metadata, conflicting `PrivateUsers`+`RestrictFileSystems`, or unresolved external dependency blocks | Missing fstype/namespace evidence suppresses |
| `SystemCallFilter`, `SystemCallArchitectures`, `SystemCallErrorNumber` | Complete multi-window independent evidence with explicit opt-in | Sing/overlapping windows, dropped events, sensitive allow-list, deny overlap, or unknown group refuses | Experimental prototype never enters production output |

Regression tests live in `directive_registry_contract`,
`unit_policy_tests`, `phase3_regression_matrix`, `phase4_assessment_tests`,
and the focused directive test suites.
