//! Registry integrity, determinism, and generated-inventory drift checks.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the registry and generated documentation contract"
)]

use std::collections::BTreeSet;

use sysdhardener_core::{
    SystemdCompatibility, SystemdVersion, compatibility_for, compatibility_for_value,
    directive_introduced_in, directive_registry, directive_spec, directive_value_introduced_in,
    render_inventory,
};

const INVENTORY: &str = include_str!("../../../docs/directive-inventory.md");

#[test]
fn registry_is_sorted_unique_and_complete() {
    let registry = directive_registry();
    assert_eq!(registry.len(), 35, "expected all 35 emitted directives");
    let mut previous = "";
    let mut names = BTreeSet::new();
    for spec in registry {
        assert!(
            names.insert(spec.name),
            "duplicate registry entry for {}",
            spec.name
        );
        assert!(
            previous < spec.name,
            "registry must be strictly sorted: {previous} before {}",
            spec.name
        );
        previous = spec.name;
        assert!(spec.introduced_in >= 1, "{} needs a version", spec.name);
        assert!(
            !spec.evidence_requirement.trim().is_empty(),
            "{} needs an evidence requirement",
            spec.name
        );
        for value in spec.values {
            assert!(
                value.introduced_in >= spec.introduced_in,
                "{}= value {} predates directive introduction",
                spec.name,
                value.value
            );
        }
    }
    assert_eq!(
        directive_spec("ProtectSystem").map(|s| s.introduced_in),
        Some(214)
    );
    assert!(directive_spec("UnlistedDirective").is_none());
    assert_eq!(
        directive_introduced_in("RestrictAddressFamilies"),
        Some(211)
    );
}

#[test]
fn dependency_and_conflict_references_are_known() {
    for spec in directive_registry() {
        for dependency in spec.dependencies {
            assert!(
                directive_spec(dependency).is_some(),
                "{} depends on unknown directive {dependency}",
                spec.name
            );
        }
        for conflict in spec.conflicts {
            assert!(
                directive_spec(conflict).is_some(),
                "{} conflicts with unknown directive {conflict}",
                spec.name
            );
        }
        if spec.advisory_only {
            assert!(
                !spec.opt_in,
                "advisory directive {} must not be marked opt-in",
                spec.name
            );
        }
    }
    let ambient = directive_spec("AmbientCapabilities").expect("ambient spec");
    assert!(ambient.advisory_only);
    let seccomp = directive_spec("SystemCallFilter").expect("seccomp spec");
    assert!(
        !seccomp.opt_in,
        "qualified default deny-list needs no flags"
    );
}

#[test]
fn value_introduction_versions_match_gating_behavior() {
    assert_eq!(
        directive_value_introduced_in("ProtectSystem", "strict"),
        Some(232)
    );
    assert_eq!(
        directive_value_introduced_in("ProtectSystem", "full"),
        Some(214)
    );
    assert_eq!(
        directive_value_introduced_in("ProtectHome", "read-only"),
        Some(214)
    );
    assert_eq!(
        directive_value_introduced_in("SystemCallArchitectures", "native"),
        Some(209)
    );
    assert_eq!(
        directive_value_introduced_in("SystemCallErrorNumber", "EPERM"),
        Some(209)
    );
    assert_eq!(
        directive_value_introduced_in("ProtectProc", "invisible"),
        Some(247)
    );
    assert_eq!(directive_value_introduced_in("Unlisted", "x"), None);
    let protect_system = directive_spec("ProtectSystem").expect("spec");
    assert!(protect_system.value_supported("strict", Some(232)));
    assert!(!protect_system.value_supported("strict", Some(231)));
    assert!(!protect_system.value_supported("strict", None));

    let version = |major| Some(SystemdVersion { major });
    assert_eq!(
        compatibility_for_value(None, "ProtectSystem", "strict"),
        SystemdCompatibility::Unknown
    );
    assert_eq!(
        compatibility_for_value(version(231), "ProtectSystem", "strict"),
        SystemdCompatibility::Unsupported
    );
    assert_eq!(
        compatibility_for_value(version(232), "ProtectSystem", "strict"),
        SystemdCompatibility::Supported
    );
    assert_eq!(
        compatibility_for_value(version(214), "ProtectSystem", "full"),
        SystemdCompatibility::Supported
    );
    assert_eq!(
        compatibility_for_value(version(209), "SystemCallArchitectures", "native"),
        SystemdCompatibility::Supported
    );
    assert_eq!(
        compatibility_for_value(version(208), "SystemCallArchitectures", "native"),
        SystemdCompatibility::Unsupported
    );
    assert_eq!(
        compatibility_for(version(262), None),
        SystemdCompatibility::Unknown,
        "unregistered directives never become supported"
    );
}

#[test]
fn generated_inventory_is_deterministic_and_current() {
    let first = render_inventory();
    let second = render_inventory();
    assert_eq!(first, second, "inventory rendering must be deterministic");
    if std::env::var_os("UPDATE_DIRECTIVE_INVENTORY").is_some() {
        std::fs::write("../../docs/directive-inventory.md", &first)
            .expect("inventory regeneration writes");
        return;
    }
    assert_eq!(
        INVENTORY, first,
        "docs/directive-inventory.md drifted from the registry; regenerate with UPDATE_DIRECTIVE_INVENTORY=1"
    );
}
