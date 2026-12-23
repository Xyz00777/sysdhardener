//! Phase 3 correlation, lifecycle, endpoint stability, and outcome tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on Phase 3 analysis APIs"
)]

use sysdhardener_core::{
    AddressFamily, Capability, ClassifiedOutcome, CoverageQuality, EventOutcome, FixtureTimestamp,
    ObservedEvent, RestrictAddressFamilies, SourceId, UnixSocketKind, classify_event_outcome,
    correlate_sockets, count_outcomes, executable_mappings, has_jit_executable_mappings,
    has_unresolved_external_dependency,
};

fn event(id: &str, family: AddressFamily, outcome: EventOutcome, args: &str) -> ObservedEvent {
    ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        id.to_owned(),
        FixtureTimestamp::from_raw_checked(100),
        family,
        outcome,
        args.to_owned(),
    )
}

#[test]
fn socket_correlation_distinguishes_abstract_fs_and_inherited_external() {
    let events = vec![
        event(
            "a",
            AddressFamily::Unix,
            EventOutcome::Success,
            "connect @dbus",
        ),
        event(
            "b",
            AddressFamily::Unix,
            EventOutcome::Success,
            "connect /run/demo.sock socket_unit=demo.socket",
        ),
        event(
            "c",
            AddressFamily::Unix,
            EventOutcome::Success,
            "connect fd=7 inherited=true",
        ),
    ];
    let correlation = correlate_sockets(&events);
    assert_eq!(correlation.sockets.len(), 2);
    assert_eq!(
        correlation.sockets.first().map(|s| s.kind),
        Some(UnixSocketKind::Abstract)
    );
    assert_eq!(
        correlation.sockets.get(1).map(|s| s.kind),
        Some(UnixSocketKind::Filesystem)
    );
    assert_eq!(correlation.inherited_descriptors, vec!["fd=7"]);
    assert_eq!(
        correlation.unresolved_external_dependencies,
        vec!["inherited:fd=7"]
    );
    assert!(has_unresolved_external_dependency(&events));

    let resolved_inherited = vec![event(
        "d",
        AddressFamily::Unix,
        EventOutcome::Success,
        "connect fd=7 socket_unit=demo.socket",
    )];
    assert!(!has_unresolved_external_dependency(&resolved_inherited));
}

fn analyze_events_findings(events: Vec<ObservedEvent>) -> Vec<sysdhardener_core::Finding> {
    let fixture = sysdhardener_core::Fixture::from_observation_with_id(
        "phase3-correlation".to_owned(),
        events,
        CoverageQuality::Complete,
        0,
        false,
    );
    let compat = RestrictAddressFamilies::record();
    sysdhardener_core::run_analysis_from_fixture(
        &fixture,
        Capability::ExpectedRoot,
        &compat,
        10,
        Some(sysdhardener_core::SystemdVersion { major: 262 }),
        &[],
    )
    .expect("analysis succeeds")
    .findings
}

#[test]
fn unresolved_external_dependencies_withhold_namespace_changes() {
    let events = vec![event(
        "a",
        AddressFamily::Unix,
        EventOutcome::Success,
        "connect fd=7 inherited=true external=true",
    )];
    let findings = analyze_events_findings(events);
    assert!(
        findings
            .iter()
            .all(|finding| !matches!(finding.directive(), "RestrictNamespaces" | "PrivateUsers")),
        "external unresolved dependencies must withhold namespace changes"
    );
    let safe_events = vec![event(
        "b",
        AddressFamily::Unix,
        EventOutcome::Success,
        "connect /run/demo.sock",
    )];
    let findings = analyze_events_findings(safe_events);
    assert!(
        findings
            .iter()
            .any(|finding| finding.directive() == "RestrictNamespaces")
    );
}

#[test]
fn outcomes_split_denied_failed_unknown_and_jit_mappings_are_explicit() {
    let basic = [
        event("ok", AddressFamily::Inet, EventOutcome::Success, "connect"),
        event(
            "denied",
            AddressFamily::Inet,
            EventOutcome::Error,
            "connect errno=13 denied=true",
        ),
        event(
            "failed",
            AddressFamily::Inet,
            EventOutcome::Error,
            "connect errno=2",
        ),
        event(
            "unknown",
            AddressFamily::Inet,
            EventOutcome::Unknown,
            "connect",
        ),
    ];
    let counts = count_outcomes(&basic);
    assert_eq!(counts.success, 1);
    assert_eq!(counts.denied, 1);
    assert_eq!(counts.failed, 1);
    assert_eq!(counts.unknown, 1);
    assert_eq!(
        basic.get(1).map(classify_event_outcome),
        Some(ClassifiedOutcome::Denied)
    );
    let mappings_input = [
        event(
            "jit",
            AddressFamily::Other("syscall"),
            EventOutcome::Success,
            "mmap prot=PROT_READ|PROT_EXEC path=[anon] jit=true",
        ),
        event(
            "partial",
            AddressFamily::Other("syscall"),
            EventOutcome::Success,
            "mmap family=syscall ret=3",
        ),
    ];
    let mappings = executable_mappings(&mappings_input);
    assert_eq!(mappings.len(), 2);
    assert!(
        mappings
            .first()
            .is_some_and(|mapping| mapping.executable && mapping.jit)
    );
    assert!(
        mappings
            .get(1)
            .is_some_and(|mapping| mapping.incomplete_arguments)
    );
    assert!(has_jit_executable_mappings(&mappings_input));
}
