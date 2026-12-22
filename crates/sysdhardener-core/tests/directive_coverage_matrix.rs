//! Documentation consistency test for the directive-coverage matrix.
//!
//! Every directive emitted by the engine must have a matrix entry in both
//! `README.md` and `docs/directive-coverage.md`; unimplemented and
//! non-derivable directives must carry an explicit status.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the documentation matrix contract"
)]

const README: &str = include_str!("../../../README.md");
const MATRIX_DOC: &str = include_str!("../../../docs/directive-coverage.md");

const EMITTED_DIRECTIVES: &[&str] = &[
    "RestrictAddressFamilies",
    "CapabilityBoundingSet",
    "AmbientCapabilities",
    "ProtectSystem",
    "ProtectHome",
    "ProtectControlGroups",
    "ReadWritePaths",
    "ProtectKernelModules",
    "ProtectKernelLogs",
    "ProtectClock",
    "ProtectHostname",
    "PrivateTmp",
    "PrivateDevices",
    "ProtectKernelTunables",
    "ProtectProc",
    "ProcSubset",
    "ReadOnlyPaths",
    "UMask",
    "DeviceAllow",
    "DevicePolicy",
    "RestrictNamespaces",
    "RestrictRealtime",
    "RestrictSUIDSGID",
    "LockPersonality",
    "MemoryDenyWriteExecute",
    "PrivateIPC",
    "RemoveIPC",
    "PrivateUsers",
    "IPAddressAllow",
    "IPAddressDeny",
    "PrivateNetwork",
    "RestrictFileSystems",
    "SystemCallFilter",
    "SystemCallArchitectures",
    "SystemCallErrorNumber",
];

const UNIMPLEMENTED_GROUPS: &[&str] = &[];

const NON_DERIVABLE: &[&str] = &[
    "NoNewPrivileges",
    "User",
    "Group",
    "DynamicUser",
    "RootDirectory",
    "RootImage",
];

fn matrix_contains(doc: &str, directive: &str) -> bool {
    let needle = format!("`{directive}=`");
    doc.lines()
        .any(|line| line.starts_with('|') && line.contains(&needle))
}

#[test]
fn every_emitted_directive_appears_in_both_matrices() {
    for directive in EMITTED_DIRECTIVES {
        assert!(
            matrix_contains(README, directive),
            "README matrix is missing emitted directive {directive}="
        );
        assert!(
            matrix_contains(MATRIX_DOC, directive),
            "docs/directive-coverage.md is missing emitted directive {directive}="
        );
    }
}

#[test]
fn unimplemented_and_non_derivable_directives_are_explicit() {
    for directive in UNIMPLEMENTED_GROUPS {
        assert!(
            matrix_contains(MATRIX_DOC, directive),
            "unimplemented directive {directive}= must have an explicit matrix row"
        );
    }
    for directive in NON_DERIVABLE {
        assert!(
            matrix_contains(MATRIX_DOC, directive),
            "non-derivable directive {directive}= must have an explicit matrix row"
        );
    }
    if !UNIMPLEMENTED_GROUPS.is_empty() {
        assert!(
            MATRIX_DOC.contains("Not implemented"),
            "planned directives must be labeled Not implemented"
        );
    }
    assert!(
        MATRIX_DOC.contains("Not derivable"),
        "non-derivable directives must be labeled Not derivable"
    );
    assert!(
        MATRIX_DOC.contains("Not safely derivable"),
        "matrix must state the non-derivable boundary"
    );
}

#[test]
fn synthetic_unlisted_directive_is_rejected_by_the_matrix_check() {
    assert!(
        !matrix_contains(MATRIX_DOC, "SyntheticUnlistedDirective"),
        "the consistency check must fail closed for a directive absent from the matrix"
    );
    assert!(!matrix_contains(README, "SyntheticUnlistedDirective"));
}
