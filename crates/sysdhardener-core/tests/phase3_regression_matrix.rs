//! Existing 35-directive regression matrix checks through the registry.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on registry-driven regression contracts"
)]

use sysdhardener_core::{
    EffectivePolicy, SystemdCompatibility, UnitFragment, compatibility_for_value,
    directive_registry, validate_policy,
};

fn candidate(directive: &str, value: &str) -> EffectivePolicy {
    EffectivePolicy::parse(&[UnitFragment {
        label: "regression.conf".to_owned(),
        text: format!("[Service]\n{directive}={value}\n"),
    }])
    .expect("policy parses")
}

#[test]
fn every_directive_has_compatible_conflicting_and_missing_evidence_cases() {
    let registry = directive_registry();
    assert_eq!(registry.len(), 35);
    for spec in registry {
        assert!(
            !spec.evidence_requirement.trim().is_empty(),
            "{}",
            spec.name
        );
        let value = spec
            .values
            .first()
            .map(|entry| entry.value)
            .expect("registry value");
        let compatible = candidate(spec.name, value);
        assert!(
            validate_policy(&compatible).is_empty(),
            "compatible value rejected for {}",
            spec.name
        );
        assert_eq!(
            compatibility_for_value(None, spec.name, value),
            SystemdCompatibility::Unknown,
            "missing target must be unknown for {}",
            spec.name
        );
        assert_eq!(
            compatibility_for_value(
                Some(sysdhardener_core::SystemdVersion {
                    major: spec.introduced_in
                }),
                spec.name,
                value
            ),
            SystemdCompatibility::Supported,
            "minimum version must support {}",
            spec.name
        );
        if spec.introduced_in > 1 {
            assert_eq!(
                compatibility_for_value(
                    Some(sysdhardener_core::SystemdVersion {
                        major: spec.introduced_in - 1
                    }),
                    spec.name,
                    value
                ),
                SystemdCompatibility::Unsupported,
                "below-minimum version must be unsupported for {}",
                spec.name
            );
        }
        let invalid = candidate(spec.name, "definitely-invalid-value");
        if matches!(
            spec.name,
            "ProtectSystem" | "ProtectHome" | "ProtectProc" | "ProcSubset" | "NoNewPrivileges"
        ) {
            assert!(
                !validate_policy(&invalid).is_empty(),
                "invalid value must be rejected for {}",
                spec.name
            );
        } else if let Some(conflict) = spec.conflicts.first() {
            assert!(
                directive_registry()
                    .iter()
                    .any(|entry| entry.name == *conflict),
                "{} conflicts with unknown {conflict}",
                spec.name
            );
        }
    }
}

#[test]
fn documentation_matrix_and_qualification_matrix_cover_exclusions() {
    let regression = include_str!("../../../docs/regression-matrix.md");
    let qualification = include_str!("../../../docs/qualification-matrix.md");
    for spec in directive_registry() {
        assert!(
            regression.contains(spec.name),
            "regression matrix missing {}",
            spec.name
        );
    }
    assert!(qualification.contains("aarch64") && qualification.contains("unqualified"));
    assert!(qualification.contains("musl") && qualification.contains("unqualified"));
    assert!(qualification.contains("259") && qualification.contains("262"));
}
