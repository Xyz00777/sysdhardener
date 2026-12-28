//! Phase 3 filesystem lifecycle and endpoint stability tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on Phase 3 analysis APIs"
)]

use sysdhardener_core::{
    AddressFamily, Capability, CoverageQuality, EndpointStabilityKind, EventLoss, EventOutcome,
    FixtureTimestamp, ObservedEvent, RestrictAddressFamilies, SourceId, analyze_endpoint_stability,
    analyze_filesystem_lifecycle, derive_network_restrictions,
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

fn loss() -> EventLoss {
    let fixture = sysdhardener_core::Fixture::from_events(vec![]);
    let compat = RestrictAddressFamilies::record();
    let summary = sysdhardener_core::run_analysis_from_fixture(
        &fixture,
        Capability::ExpectedRoot,
        &compat,
        10,
        Some(sysdhardener_core::SystemdVersion { major: 262 }),
        &[],
    )
    .expect("empty analysis");
    summary.finding.event_loss()
}

#[test]
fn filesystem_lifecycle_records_remount_device_change_and_broad_scope() {
    let events = vec![
        event(
            "m1",
            AddressFamily::Other("capability"),
            EventOutcome::Success,
            "mount target=/srv/app remount=true",
        ),
        event(
            "d1",
            AddressFamily::Other("fs"),
            EventOutcome::Success,
            "openat path=/dev/sda write=true dev_kind=block dev_major=8 dev_minor=0",
        ),
        event(
            "d2",
            AddressFamily::Other("fs"),
            EventOutcome::Success,
            "openat path=/dev/sda write=true dev_kind=block dev_major=8 dev_minor=1",
        ),
        event(
            "w1",
            AddressFamily::Other("fs"),
            EventOutcome::Success,
            "openat path=/etc/app/state.conf write=true",
        ),
        event(
            "w2",
            AddressFamily::Other("fs"),
            EventOutcome::Success,
            "openat path=/var/lib/app/data write=true",
        ),
    ];
    let lifecycle = analyze_filesystem_lifecycle(&events);
    assert_eq!(lifecycle.mounts.len(), 1);
    assert!(lifecycle.mounts.first().is_some_and(|mount| mount.remount));
    assert_eq!(lifecycle.device_changes.len(), 1);
    assert_eq!(
        lifecycle
            .device_changes
            .first()
            .map(|change| change.path.as_str()),
        Some("/dev/sda")
    );
    assert_eq!(
        lifecycle.writable_scope.clusters,
        vec!["/etc/app", "/var/lib/app"]
    );
    assert!(lifecycle.writable_scope.broad_clusters.is_empty());
    assert!(!lifecycle.writable_scope.notes.is_empty());
}

#[test]
fn rotating_or_dns_unstable_endpoints_do_not_become_fixed_allowlists() {
    let stable_event = event(
        "s",
        AddressFamily::Inet,
        EventOutcome::Success,
        "connect endpoint=10.0.0.1:443",
    );
    let stability = analyze_endpoint_stability(std::slice::from_ref(&stable_event));
    assert_eq!(stability.kind, EndpointStabilityKind::Stable);
    assert!(stability.allowlist_permitted());
    let findings = derive_network_restrictions(
        std::slice::from_ref(&stable_event),
        Capability::ExpectedRoot,
        CoverageQuality::Complete,
        loss(),
        Some(sysdhardener_core::SystemdVersion { major: 262 }),
    );
    assert!(findings.iter().any(|f| f.directive() == "IPAddressAllow"));

    let rotating = event(
        "r",
        AddressFamily::Inet,
        EventOutcome::Success,
        "connect endpoint=10.0.0.1:443 dns_name=api.example dns_stable=false",
    );
    let stability = analyze_endpoint_stability(std::slice::from_ref(&rotating));
    assert_eq!(stability.kind, EndpointStabilityKind::Rotating);
    assert!(!stability.allowlist_permitted());
    let findings = derive_network_restrictions(
        std::slice::from_ref(&rotating),
        Capability::ExpectedRoot,
        CoverageQuality::Complete,
        loss(),
        Some(sysdhardener_core::SystemdVersion { major: 262 }),
    );
    assert!(
        findings
            .iter()
            .all(|f| !matches!(f.directive(), "IPAddressAllow" | "IPAddressDeny"))
    );

    let rotating_dns = event(
        "d",
        AddressFamily::Inet,
        EventOutcome::Success,
        "connect endpoint=10.0.0.2:443 dns_name=api.example",
    );
    let stability = analyze_endpoint_stability(&[rotating, rotating_dns]);
    assert_eq!(stability.kind, EndpointStabilityKind::Rotating);
    let incomplete = event(
        "i",
        AddressFamily::Inet,
        EventOutcome::Success,
        "connect endpoint_unknown=true endpoint=10.0.0.1:443",
    );
    assert_eq!(
        analyze_endpoint_stability(&[incomplete]).kind,
        EndpointStabilityKind::Incomplete
    );
}
