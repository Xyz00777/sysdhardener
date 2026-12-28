//! Address-family fail-closed contract:
//! - unknown/other families are preserved in observed evidence but prevent
//!   actionable output;
//! - the current cgroup/eBPF observer mode cannot emit an actionable
//!   address-family allowlist;
//! - all supported known families round-trip into the expected allowlist.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the address-family gate contract"
)]

use sysdhardener_core::{
    AddressFamily, Capability, CoverageQuality, EventOutcome, EvidenceContext, Fixture,
    FixtureTimestamp, ObservedEvent, RestrictAddressFamilies, SourceId,
    run_analysis_from_fixture_with_context,
};

fn event(id: &str, family: AddressFamily, outcome: EventOutcome) -> ObservedEvent {
    ObservedEvent::new(
        SourceId::from_static("SRC-01"),
        id.to_owned(),
        FixtureTimestamp::from_raw_checked(100),
        family,
        outcome,
        format!("socket family={family:?} ret=0"),
    )
}

fn analyze_complete(
    events: Vec<ObservedEvent>,
    context: EvidenceContext,
) -> sysdhardener_core::OutputSummary {
    let count = u32::try_from(events.len()).expect("event count fits u32");
    let fixture = Fixture::from_observation(events, CoverageQuality::Complete, 0, false)
        .with_target_systemd_version(Some(262));
    assert_eq!(fixture.seen_events(), count);
    run_analysis_from_fixture_with_context(
        &fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        None,
        &[],
        context,
    )
    .expect("analysis succeeds")
}

#[test]
fn all_supported_families_round_trip_into_expected_allowlist() {
    let events = vec![
        event("e1", AddressFamily::Unix, EventOutcome::Success),
        event("e2", AddressFamily::Inet, EventOutcome::Success),
        event("e3", AddressFamily::Inet6, EventOutcome::Success),
        event("e4", AddressFamily::Netlink, EventOutcome::Success),
        event("e5", AddressFamily::Packet, EventOutcome::Success),
    ];
    let summary = analyze_complete(events, EvidenceContext::fixture());

    assert!(summary.actionability.is_actionable());
    assert_eq!(
        summary.finding.recommended_families(),
        &[
            AddressFamily::Unix,
            AddressFamily::Inet,
            AddressFamily::Inet6,
            AddressFamily::Netlink,
            AddressFamily::Packet,
        ]
    );
    assert!(summary.concise.lines().iter().any(|line| {
        line.contains("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET")
    }));
}

#[test]
fn unknown_other_family_is_preserved_but_prevents_actionable_config() {
    let events = vec![
        event("e1", AddressFamily::Unix, EventOutcome::Success),
        event("e2", AddressFamily::Other("vsock"), EventOutcome::Success),
    ];
    let summary = analyze_complete(events, EvidenceContext::fixture());

    assert!(!summary.actionability.is_actionable());
    assert!(!summary.finding.evidence_sufficient());
    assert!(
        summary
            .actionability
            .withheld_reason()
            .is_some_and(|reason| reason.contains("address_families")),
        "unknown family must be reported as an insufficient address-family domain"
    );
    assert!(
        summary
            .finding
            .observed_families()
            .contains(&AddressFamily::Other("vsock")),
        "observed unknown family must be preserved in evidence, got {:?}",
        summary.finding.observed_families()
    );
    assert!(
        !summary
            .finding
            .recommended_families()
            .contains(&AddressFamily::Other("vsock")),
        "unknown family must never enter the systemd allowlist"
    );
    assert!(
        !summary
            .concise
            .lines()
            .iter()
            .any(|line| line.contains("RestrictAddressFamilies=")),
        "actionable allowlist must be withheld"
    );
}

#[test]
fn unknown_family_only_fixture_is_preserved_without_processing_failure() {
    let events = vec![event(
        "e1",
        AddressFamily::Other("vsock"),
        EventOutcome::Success,
    )];
    let summary = analyze_complete(events, EvidenceContext::fixture());

    assert!(!summary.actionability.is_actionable());
    let address_finding = summary
        .findings
        .iter()
        .find(|finding| finding.directive() == "RestrictAddressFamilies")
        .expect("address-family finding is preserved");
    assert_eq!(
        address_finding.observed_families(),
        &[AddressFamily::Other("vsock")]
    );
    assert!(address_finding.recommended_families().is_empty());
    assert!(
        summary
            .concise
            .lines()
            .iter()
            .all(|line| !line.contains("RestrictAddressFamilies="))
    );
}

#[test]
fn cgroup_ebpf_mode_cannot_emit_actionable_address_family_allowlist() {
    let events = vec![event("e1", AddressFamily::Inet, EventOutcome::Unknown)];
    let summary = analyze_complete(events, EvidenceContext::cgroup_observed());

    assert!(!summary.actionability.is_actionable());
    assert!(!summary.finding.evidence_sufficient());
    assert!(
        summary
            .actionability
            .withheld_reason()
            .is_some_and(|reason| reason.contains("address_families")),
        "eBPF mode must fail closed on address-family scope"
    );
    assert!(
        !summary
            .concise
            .lines()
            .iter()
            .any(|line| line.contains("RestrictAddressFamilies=")),
        "eBPF-only run must not emit an incomplete allowlist"
    );
}
