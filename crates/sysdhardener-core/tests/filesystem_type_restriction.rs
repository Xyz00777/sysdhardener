//! Filesystem-type restriction (`RestrictFileSystems=`) tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert filesystem-type metadata behavior"
)]

use sysdhardener_core::filesystem::FsAccessEvent;
use sysdhardener_core::{
    AddressFamily, Capability, CoverageQuality, EventOutcome, FixtureTimestamp, ObservedEvent,
    RestrictAddressFamilies, SourceId, SystemdVersion, parse_fixture, run_analysis_from_fixture,
};

fn findings(events: &[FsAccessEvent], version: Option<u32>) -> Vec<sysdhardener_core::Finding> {
    let fixture = sysdhardener_core::Fixture::from_observation(
        events
            .iter()
            .map(|event| {
                ObservedEvent::new(
                    SourceId::from_static("SRC-12"),
                    format!("evt-{}", event.path()),
                    FixtureTimestamp::from_raw_checked(100),
                    AddressFamily::Other("fs"),
                    event.outcome(),
                    format!(
                        "openat family=fs ret=3 path={} write={} {}",
                        event.path(),
                        event.is_write(),
                        event
                            .filesystem_type()
                            .map_or_else(String::new, |ft| format!("fstype={ft}"))
                    ),
                )
            })
            .collect(),
        CoverageQuality::Complete,
        0,
        false,
    );
    let host = version.map(|major| SystemdVersion { major });
    let summary = run_analysis_from_fixture(
        &fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        host,
        &[],
    )
    .expect("analysis");
    summary
        .findings
        .into_iter()
        .filter(|finding| finding.directive() == "RestrictFileSystems")
        .collect()
}

fn value(events: &[FsAccessEvent], version: Option<u32>) -> Option<String> {
    findings(events, version)
        .into_iter()
        .next()
        .and_then(|finding| finding.recommended_value().map(ToOwned::to_owned))
}

#[test]
fn observed_filesystem_types_produce_allowlist() {
    let events = [
        FsAccessEvent::new("/var/lib/app/data", true, EventOutcome::Success)
            .with_filesystem_type("ext4"),
        FsAccessEvent::new("/tmp/app/cache", true, EventOutcome::Success)
            .with_filesystem_type("tmpfs"),
    ];
    assert_eq!(value(&events, Some(255)).as_deref(), Some("ext4 tmpfs"));
}

#[test]
fn missing_or_unknown_filesystem_type_fails_closed() {
    let path_only = [FsAccessEvent::new(
        "/var/lib/app/data",
        true,
        EventOutcome::Success,
    )];
    assert_eq!(value(&path_only, Some(255)), None);

    let mixed = [
        FsAccessEvent::new("/var/lib/app/data", true, EventOutcome::Success)
            .with_filesystem_type("ext4"),
        FsAccessEvent::new("/var/log/app.log", true, EventOutcome::Success),
    ];
    assert_eq!(value(&mixed, Some(255)), None);

    let failed_path = [FsAccessEvent::new(
        "/var/lib/app/error",
        true,
        EventOutcome::Error,
    )];
    assert_eq!(value(&failed_path, Some(255)), None);
}

#[test]
fn restrict_file_systems_is_version_gated_at_250() {
    let events = [
        FsAccessEvent::new("/var/lib/app/data", true, EventOutcome::Success)
            .with_filesystem_type("ext4"),
    ];
    assert_eq!(value(&events, Some(249)), None);
    assert_eq!(value(&events, Some(250)).as_deref(), Some("ext4"));
    assert_eq!(value(&events, None).as_deref(), Some("ext4"));
}

#[test]
fn canonical_fstype_fixture_round_trips_metadata() {
    let bytes = std::fs::read("tests/fixtures/fs-fstype.json").expect("fixture");
    let fixture = parse_fixture(&bytes).expect("fstype fixture parses");
    let aggregator = sysdhardener_core::filesystem::FsAggregator::from_events(fixture.events());
    let types: Vec<Option<&'static str>> = aggregator
        .events()
        .iter()
        .map(FsAccessEvent::filesystem_type)
        .collect();
    assert_eq!(types, vec![Some("ext4"), Some("tmpfs")]);
    let summary = run_analysis_from_fixture(
        &fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        Some(SystemdVersion { major: 255 }),
        &[],
    )
    .expect("analysis");
    let value = summary
        .findings
        .iter()
        .find(|finding| finding.directive() == "RestrictFileSystems")
        .and_then(|finding| finding.recommended_value());
    assert_eq!(value, Some("ext4 tmpfs"));
    assert!(
        !summary
            .findings
            .iter()
            .any(|finding| finding.directive() == "PrivateUsers"),
        "PrivateUsers must be withheld with RestrictFileSystems due to systemd BPF/userns conflict"
    );
}
