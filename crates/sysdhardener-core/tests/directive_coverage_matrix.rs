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
fn every_registry_directive_appears_in_both_matrices() {
    let registry = sysdhardener_core::directive_registry();
    assert!(!registry.is_empty(), "directive registry must not be empty");
    for spec in registry {
        assert!(
            matrix_contains(README, spec.name),
            "README matrix is missing emitted directive {}=",
            spec.name
        );
        assert!(
            matrix_contains(MATRIX_DOC, spec.name),
            "docs/directive-coverage.md is missing emitted directive {}=",
            spec.name
        );
        assert!(
            MATRIX_DOC.contains(&format!("v{}+", spec.introduced_in)),
            "docs/directive-coverage.md is missing v{}+ version for {}",
            spec.introduced_in,
            spec.name
        );
    }
}

#[test]
fn non_derivable_and_deferred_boundaries_are_explicit() {
    for directive in NON_DERIVABLE {
        assert!(
            matrix_contains(MATRIX_DOC, directive),
            "non-derivable directive {directive}= must have an explicit matrix row"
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
    assert!(
        !MATRIX_DOC.contains("Planned directives"),
        "implemented or opt-in directives must not remain under a planned heading"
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
