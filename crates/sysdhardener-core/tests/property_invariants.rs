//! Property-based invariants for policy comparison and fixture merging.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "property tests assert directly on invariants"
)]

use std::collections::BTreeSet;

use proptest::prelude::*;
use sysdhardener_core::{
    AddressFamily, ChangeClass, CoverageQuality, EffectivePolicy, EventOutcome, Fixture,
    FixtureTimestamp, ObservedEvent, SourceId, UnitFragment, compare_policies, merge_fixtures,
    parse_fixture, serialize_fixture_v2,
};

fn policy(assignments: &[(&str, Option<&str>)]) -> EffectivePolicy {
    let mut text = String::from("[Service]\n");
    for (directive, value) in assignments {
        text.push_str(directive);
        text.push('=');
        if let Some(value) = value {
            text.push_str(value);
        }
        text.push('\n');
    }
    EffectivePolicy::parse(&[UnitFragment {
        label: "prop.service".to_owned(),
        text,
    }])
    .expect("generated policy parses")
}

fn bool_directive(name: &str, value: u8) -> (&'static str, Option<&'static str>) {
    let directive: &'static str = match name {
        "NoNewPrivileges" => "NoNewPrivileges",
        "PrivateTmp" => "PrivateTmp",
        "ProtectKernelTunables" => "ProtectKernelTunables",
        "RestrictNamespaces" => "RestrictNamespaces",
        _ => "LockPersonality",
    };
    let value = match value {
        0 => None,
        1 => Some("no"),
        _ => Some("yes"),
    };
    (directive, value)
}

fn fixture(
    id: &str,
    timestamp: i64,
    scenario: Option<&str>,
    coverage: CoverageQuality,
    dropped: u32,
    truncated: bool,
) -> Fixture {
    let event = ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        format!("{id}-event"),
        FixtureTimestamp::from_raw_checked(timestamp),
        AddressFamily::Inet,
        EventOutcome::Success,
        "socket family=inet ret=3".to_owned(),
    );
    Fixture::from_observation_with_id(id.to_owned(), vec![event], coverage, dropped, truncated)
        .with_provenance(
            Some("/usr/bin/prop".to_owned()),
            Some("1".to_owned()),
            scenario.map(ToOwned::to_owned),
            Some(100),
        )
}

#[test]
fn policy_comparison_symmetry_and_monotonic_scalar_ordering() {
    proptest!(|(
        left in prop::collection::vec((0usize..5, 0u8..3), 0..5),
        right in prop::collection::vec((0usize..5, 0u8..3), 0..5),
    )| {
        let names = ["NoNewPrivileges", "PrivateTmp", "ProtectKernelTunables", "RestrictNamespaces", "LockPersonality"];
        let left_assignments: Vec<_> = left.iter().map(|(name, value)| bool_directive(names.get(*name).copied().unwrap_or("NoNewPrivileges"), *value)).collect();
        let right_assignments: Vec<_> = right.iter().map(|(name, value)| bool_directive(names.get(*name).copied().unwrap_or("NoNewPrivileges"), *value)).collect();
        let a = policy(&left_assignments);
        let b = policy(&right_assignments);
        let same = compare_policies(&a, &a);
        prop_assert!(same.changes.is_empty());
        prop_assert!(!same.weakened);
        let ab = compare_policies(&a, &b);
        let ba = compare_policies(&b, &a);
        let ab_names: BTreeSet<&str> = ab.changes.iter().map(|c| c.directive.as_str()).collect();
        let ba_names: BTreeSet<&str> = ba.changes.iter().map(|c| c.directive.as_str()).collect();
        prop_assert_eq!(ab_names, ba_names);
        prop_assert_eq!(ab.weakened, ab.changes.iter().any(|c| c.class == ChangeClass::Weaker));
        prop_assert_eq!(ba.weakened, ba.changes.iter().any(|c| c.class == ChangeClass::Weaker));
        for pair in ab.changes.iter().zip(ba.changes.iter()) {
            prop_assert_eq!(pair.0.directive.as_str(), pair.1.directive.as_str());
            prop_assert_eq!(pair.0.class == ChangeClass::Weaker, pair.1.class == ChangeClass::Stronger);
            prop_assert_eq!(pair.0.class == ChangeClass::Stronger, pair.1.class == ChangeClass::Weaker);
        }
        let protected = [("ProtectSystem", Some("strict")), ("ProtectHome", Some("yes"))];
        let weak = [("ProtectSystem", Some("no")), ("ProtectHome", Some("no"))];
        let strong = compare_policies(&policy(&weak), &policy(&protected));
        prop_assert!(strong.changes.iter().all(|change| change.class == ChangeClass::Stronger));
        let reverse = compare_policies(&policy(&protected), &policy(&weak));
        prop_assert!(reverse.changes.iter().all(|change| change.class == ChangeClass::Weaker));
        prop_assert!(reverse.weakened);
    });
}

#[test]
fn policy_list_comparison_subset_superset_invariants() {
    proptest!(|(
        current in prop::collection::vec(prop_oneof![Just("a"), Just("b"), Just("c"), Just("d")], 0..5),
        candidate in prop::collection::vec(prop_oneof![Just("a"), Just("b"), Just("c"), Just("d")], 0..5),
    )| {
        let cur: BTreeSet<&str> = current.iter().copied().collect();
        let cand: BTreeSet<&str> = candidate.iter().copied().collect();
        let cur_value = cur.iter().copied().collect::<Vec<_>>().join(" ");
        let cand_value = cand.iter().copied().collect::<Vec<_>>().join(" ");
        let a = policy(&[("ReadOnlyPaths", (!cur_value.is_empty()).then_some(cur_value.as_str()))]);
        let b = policy(&[("ReadOnlyPaths", (!cand_value.is_empty()).then_some(cand_value.as_str()))]);
        let comparison = compare_policies(&a, &b);
        if cur == cand {
            prop_assert!(comparison.changes.is_empty());
        } else {
            let change = comparison.changes.first().expect("list change");
            if cand.is_superset(&cur) {
                prop_assert_eq!(change.class, ChangeClass::Stronger);
            } else if cand.is_subset(&cur) {
                prop_assert_eq!(change.class, ChangeClass::Weaker);
                prop_assert!(comparison.weakened);
            } else {
                prop_assert_eq!(change.class, ChangeClass::Ambiguous);
            }
        }
    });
}

#[test]
fn fixture_merge_accounting_and_provenance_invariants() {
    proptest!(|(
        windows in prop::collection::vec(
            (
                0u32..3,
                any::<bool>(),
                prop_oneof![
                    Just(CoverageQuality::Complete),
                    Just(CoverageQuality::Degraded),
                    Just(CoverageQuality::Unknown)
                ],
                prop_oneof![
                    Just("startup"),
                    Just("normal"),
                    Just("maintenance"),
                    Just("recovery"),
                    Just("shutdown")
                ],
            ),
            1..5,
        ),
    )| {
        let count = windows.len();
        let mut fixtures = Vec::new();
        let mut total_dropped = 0_u32;
        let mut any_truncated = false;
        let mut expected_scenarios: BTreeSet<String> = BTreeSet::new();
        let mut coverages: Vec<CoverageQuality> = Vec::new();
        for (index, (drop_count, trunc, cover, scenario)) in windows.iter().copied().enumerate() {
            let id = format!("window-{index}");
            let timestamp = 1_000 + i64::try_from(index).unwrap_or(0) * 1_000;
            fixtures.push(fixture(&id, timestamp, Some(scenario), cover, drop_count, trunc));
            total_dropped = total_dropped.saturating_add(drop_count);
            any_truncated |= trunc;
            expected_scenarios.insert(scenario.to_owned());
            coverages.push(cover);
        }
        let merged = merge_fixtures(&fixtures).expect("related windows merge");
        prop_assert_eq!(merged.seen_events(), u32::try_from(count).unwrap_or(u32::MAX));
        prop_assert_eq!(merged.dropped_events(), total_dropped);
        prop_assert_eq!(merged.truncated(), any_truncated);
        prop_assert_eq!(merged.windows_evaluated(), count);
        prop_assert_eq!(merged.events().len(), count);
        let expected_worst = if coverages.contains(&CoverageQuality::Unknown) {
            CoverageQuality::Unknown
        } else if coverages.contains(&CoverageQuality::Degraded) {
            CoverageQuality::Degraded
        } else {
            CoverageQuality::Complete
        };
        prop_assert_eq!(merged.coverage(), expected_worst);
        let actual_scenarios: BTreeSet<String> = merged.scenarios().into_iter().collect();
        prop_assert_eq!(actual_scenarios, expected_scenarios);
        let reverse = merge_fixtures(&fixtures.iter().cloned().rev().collect::<Vec<_>>()).expect("reverse merge");
        prop_assert_eq!(reverse.seen_events(), merged.seen_events());
        prop_assert_eq!(reverse.windows_evaluated(), merged.windows_evaluated());
        let bytes = serialize_fixture_v2(&merged).expect("merged serializes");
        let parsed = parse_fixture(&bytes).expect("merged reparses");
        prop_assert_eq!(parsed.seen_events(), merged.seen_events());
        prop_assert_eq!(parsed.window_provenance().len(), count);
    });
}
