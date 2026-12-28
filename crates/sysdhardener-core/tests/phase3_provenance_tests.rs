//! Phase 3 provenance, scenario coverage, and independent-window rules.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on provenance and independence behavior"
)]

use sysdhardener_core::{
    AddressFamily, CoverageQuality, Error, EventOutcome, Fixture, FixtureTimestamp, ObservedEvent,
    REQUIRED_SCENARIOS, SeccompMode, SeccompRefusal, SourceId, derive_seccomp_from_fixture,
    merge_fixtures, parse_fixture, serialize_fixture_v2,
};

fn event(id: &str, timestamp: i64, family: AddressFamily) -> ObservedEvent {
    ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        id.to_owned(),
        FixtureTimestamp::from_raw_checked(timestamp),
        family,
        EventOutcome::Success,
        "read family=syscall ret=1".to_owned(),
    )
    .with_syscall_metadata(Some("read".to_owned()), false)
}

fn single_window(
    id: &str,
    timestamp: i64,
    scenario: &str,
    executable: Option<&str>,
    version: Option<&str>,
) -> Fixture {
    Fixture::from_observation_with_id(
        id.to_owned(),
        vec![event(&format!("{id}-e"), timestamp, AddressFamily::Inet)],
        CoverageQuality::Complete,
        0,
        false,
    )
    .with_provenance(
        executable.map(ToOwned::to_owned),
        version.map(ToOwned::to_owned),
        Some(scenario.to_owned()),
        Some(42),
    )
}

#[test]
fn provenance_roundtrips_and_duration_is_computed() {
    let fixture = single_window(
        "startup-1",
        100,
        "startup",
        Some("/usr/bin/app"),
        Some("1.2"),
    );
    let bytes = serialize_fixture_v2(&fixture).expect("serialize");
    let parsed = parse_fixture(&bytes).expect("parse");
    assert_eq!(parsed.executable(), Some("/usr/bin/app"));
    assert_eq!(parsed.executable_version(), Some("1.2"));
    assert_eq!(parsed.scenario(), Some("startup"));
    assert_eq!(parsed.duration_ms(), 42);
    assert_eq!(parsed.scenarios(), vec!["startup"]);
    assert_eq!(parsed.windows_evaluated(), 1);

    let duration_derived = fixture.with_provenance(None, None, Some("steady".to_owned()), None);
    assert_eq!(duration_derived.scenario(), Some("normal"));
    assert_eq!(duration_derived.duration_ms(), 0);
    assert_eq!(
        duration_derived.missing_scenarios(),
        REQUIRED_SCENARIOS
            .iter()
            .copied()
            .filter(|scenario| *scenario != "normal")
            .collect::<Vec<_>>()
    );
}

#[test]
fn non_overlapping_windows_count_and_scenarios_merge() {
    let a = single_window(
        "startup-1",
        100,
        "startup",
        Some("/usr/bin/app"),
        Some("1.2"),
    );
    let b = single_window("normal-1", 200, "normal", Some("/usr/bin/app"), Some("1.2"));
    let merged = merge_fixtures(&[a, b]).expect("related windows merge");
    assert_eq!(merged.windows_evaluated(), 2);
    assert_eq!(merged.scenarios(), vec!["normal", "startup"]);
    assert_eq!(
        merged.missing_scenarios(),
        vec!["maintenance", "recovery", "shutdown"]
    );
    let bytes = serialize_fixture_v2(&merged).expect("merged serializes");
    let reparsed = parse_fixture(&bytes).expect("merged parses");
    assert_eq!(reparsed.windows_evaluated(), 2);
    assert_eq!(reparsed.window_provenance().len(), 2);
    let mut all = merged;
    for (index, scenario) in ["maintenance", "recovery", "shutdown"].iter().enumerate() {
        let next = single_window(
            &format!("window-{index}"),
            300 + i64::try_from(index).unwrap() * 100,
            scenario,
            Some("/usr/bin/app"),
            Some("1.2"),
        );
        all = merge_fixtures(&[all, next]).expect("scenario merge");
    }
    assert!(all.missing_scenarios().is_empty());
}

#[test]
fn overlapping_or_duplicate_windows_cannot_satisfy_seccomp_independence() {
    let a = Fixture::from_observation_with_id(
        "a".to_owned(),
        vec![event("a1", 100, AddressFamily::Other("syscall"))],
        CoverageQuality::Complete,
        0,
        false,
    );
    let b = Fixture::from_observation_with_id(
        "b".to_owned(),
        vec![event("b1", 100, AddressFamily::Other("syscall"))],
        CoverageQuality::Complete,
        0,
        false,
    );
    let merged = merge_fixtures(&[a, b]).expect("merge succeeds but not independent");
    assert_eq!(merged.windows_evaluated(), 1);
    let refusal = derive_seccomp_from_fixture(
        &merged,
        "x86_64",
        SeccompMode::DenyList,
        &["@privileged".to_owned()],
        262,
    )
    .expect_err("overlapping windows must not satisfy independence");
    assert_eq!(refusal, SeccompRefusal::SingleWindow);
}

#[test]
fn unrelated_executable_or_version_merges_are_rejected() {
    let executable_a = Fixture::from_events(vec![event("a", 100, AddressFamily::Inet)])
        .with_provenance(
            Some("/usr/bin/a".to_owned()),
            Some("1".to_owned()),
            Some("startup".to_owned()),
            None,
        );
    let executable_b = Fixture::from_events(vec![event("b", 200, AddressFamily::Inet)])
        .with_provenance(
            Some("/usr/bin/b".to_owned()),
            Some("1".to_owned()),
            Some("normal".to_owned()),
            None,
        );
    let error = merge_fixtures(&[executable_a, executable_b]).expect_err("unrelated executable");
    assert!(matches!(
        error,
        Error::MergeUnrelatedProvenance {
            field: "executable",
            ..
        }
    ));
    let version_a = Fixture::from_events(vec![event("a", 100, AddressFamily::Inet)])
        .with_provenance(
            Some("/usr/bin/a".to_owned()),
            Some("1".to_owned()),
            Some("startup".to_owned()),
            None,
        );
    let version_b = Fixture::from_events(vec![event("b", 200, AddressFamily::Inet)])
        .with_provenance(
            Some("/usr/bin/a".to_owned()),
            Some("2".to_owned()),
            Some("normal".to_owned()),
            None,
        );
    let error = merge_fixtures(&[version_a, version_b]).expect_err("unrelated version");
    assert!(matches!(
        error,
        Error::MergeUnrelatedProvenance {
            field: "executable_version",
            ..
        }
    ));
}
