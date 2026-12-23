//! Compatibility provenance, target resolution, and fail-closed output tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on the compatibility boundary"
)]

use sysdhardener_core::{
    CONCISE_WARNING, Capability, Fixture, RestrictAddressFamilies, SERVICE_HEADER,
    SystemdCompatibility, merge_fixtures, parse_fixture, run_analysis_from_fixture,
    serialize_fixture_v2,
};

const HAPPY: &[u8] = include_bytes!("fixtures/happy.json");

fn happy_without_metadata() -> Fixture {
    parse_fixture(HAPPY)
        .expect("happy fixture parses")
        .with_capture_metadata(None, None)
        .with_target_systemd_version(None)
}

fn analyze(fixture: &Fixture, explicit_target: Option<u32>) -> sysdhardener_core::OutputSummary {
    run_analysis_from_fixture(
        fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        explicit_target.map(|major| sysdhardener_core::SystemdVersion { major }),
        &[],
    )
    .expect("analysis succeeds")
}

#[test]
fn metadata_roundtrips_and_resolution_prefers_explicit_then_target_then_capture() {
    let fixture = parse_fixture(HAPPY)
        .expect("happy fixture parses")
        .with_capture_metadata(Some("6.8.0-test".to_owned()), Some(250))
        .with_target_systemd_version(Some(240));

    let bytes = serialize_fixture_v2(&fixture).expect("fixture serializes");
    let parsed = parse_fixture(&bytes).expect("fixture parses");

    assert_eq!(parsed.capture_kernel_version(), Some("6.8.0-test"));
    assert_eq!(parsed.capture_systemd_version(), Some(250));
    assert_eq!(parsed.target_systemd_version(), Some(240));
    assert_eq!(
        parsed
            .resolved_target_systemd_version(None)
            .map(|version| version.major),
        Some(240)
    );
    assert_eq!(
        parsed
            .resolved_target_systemd_version(Some(262))
            .map(|version| version.major),
        Some(262)
    );
    let no_explicit_target = parsed.with_target_systemd_version(None);
    assert_eq!(
        no_explicit_target
            .resolved_target_systemd_version(None)
            .map(|version| version.major),
        Some(250)
    );
    assert!(
        no_explicit_target
            .with_capture_metadata(None, None)
            .resolved_target_systemd_version(None)
            .is_none()
    );
    let zero_target = parse_fixture(HAPPY)
        .expect("happy fixture parses")
        .with_capture_metadata(None, None)
        .with_target_systemd_version(Some(0));
    assert!(
        zero_target.resolved_target_systemd_version(None).is_none(),
        "zero target version must stay unresolved"
    );
}

#[test]
fn report_records_capture_and_resolved_target_separately() {
    let fixture = parse_fixture(HAPPY)
        .expect("happy fixture parses")
        .with_capture_metadata(Some("6.8.0-test".to_owned()), Some(250))
        .with_target_systemd_version(Some(262));
    let summary = analyze(&fixture, None);
    let report: serde_json::Value =
        serde_json::from_slice(&summary.report_bytes).expect("report is JSON");

    assert_eq!(
        report
            .get("capture_kernel_version")
            .and_then(serde_json::Value::as_str),
        Some("6.8.0-test")
    );
    assert_eq!(
        report
            .get("capture_systemd_version")
            .and_then(serde_json::Value::as_u64),
        Some(250)
    );
    assert_eq!(
        report
            .get("target_systemd_version")
            .and_then(serde_json::Value::as_u64),
        Some(262)
    );
    assert!(summary.concise.has_settings());
}

#[test]
fn merge_preserves_shared_metadata_and_withdraws_conflicting_metadata() {
    let base = happy_without_metadata();
    let a = base
        .clone()
        .with_capture_metadata(Some("6.8-shared".to_owned()), Some(255))
        .with_target_systemd_version(Some(260));
    let b = a.clone();

    let merged = merge_fixtures(&[a, b]).expect("matching metadata merges");
    assert_eq!(merged.capture_kernel_version(), Some("6.8-shared"));
    assert_eq!(merged.capture_systemd_version(), Some(255));
    assert_eq!(merged.target_systemd_version(), Some(260));

    let left = base
        .clone()
        .with_capture_metadata(Some("6.8-left".to_owned()), Some(255))
        .with_target_systemd_version(Some(260));
    let right = base
        .with_capture_metadata(Some("6.8-right".to_owned()), Some(262))
        .with_target_systemd_version(Some(259));
    let conflicting = merge_fixtures(&[left, right]).expect("conflicting metadata merges");
    assert!(conflicting.capture_kernel_version().is_none());
    assert!(conflicting.capture_systemd_version().is_none());
    assert!(conflicting.target_systemd_version().is_none());
    assert!(conflicting.resolved_target_systemd_version(None).is_none());

    let summary = analyze(&conflicting, None);
    assert!(summary.actionability.is_actionable());
    assert!(summary.concise.lines() == [CONCISE_WARNING, SERVICE_HEADER]);
    assert!(
        summary
            .findings
            .iter()
            .all(|finding| finding.systemd_compatibility() == SystemdCompatibility::Unknown)
    );
}

#[test]
fn unknown_compatibility_never_authorizes_concise_settings() {
    let fixture = happy_without_metadata();
    let summary = analyze(&fixture, None);
    let report: serde_json::Value =
        serde_json::from_slice(&summary.report_bytes).expect("report is JSON");

    assert!(summary.actionability.is_actionable());
    assert_eq!(summary.concise.lines(), [CONCISE_WARNING, SERVICE_HEADER]);
    assert!(!summary.concise.has_settings());
    assert!(
        summary
            .findings
            .iter()
            .all(|finding| finding.systemd_compatibility() == SystemdCompatibility::Unknown)
    );
    assert_eq!(
        report.get("capture_kernel_version"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(
        report.get("capture_systemd_version"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(
        report.get("target_systemd_version"),
        Some(&serde_json::Value::Null)
    );
}

#[test]
fn every_versioned_directive_checks_unknown_below_minimum_and_minimum() {
    use sysdhardener_core::{SystemdVersion, compatibility_for, directive_introduced_in};

    const DIRECTIVES: &[(&str, u32)] = &[
        ("CapabilityBoundingSet", 1),
        ("PrivateTmp", 1),
        ("PrivateNetwork", 1),
        ("AmbientCapabilities", 229),
        ("RestrictAddressFamilies", 211),
        ("ProtectSystem", 214),
        ("ProtectHome", 214),
        ("ProtectControlGroups", 232),
        ("ProtectKernelModules", 232),
        ("ProtectKernelTunables", 232),
        ("RemoveIPC", 232),
        ("PrivateUsers", 232),
        ("ReadWritePaths", 231),
        ("ReadOnlyPaths", 231),
        ("UMask", 231),
        ("RestrictRealtime", 231),
        ("MemoryDenyWriteExecute", 231),
        ("ProtectKernelLogs", 244),
        ("ProtectClock", 245),
        ("ProtectHostname", 242),
        ("RestrictSUIDSGID", 242),
        ("PrivateDevices", 209),
        ("SystemCallArchitectures", 209),
        ("SystemCallErrorNumber", 209),
        ("ProtectProc", 247),
        ("ProcSubset", 247),
        ("DeviceAllow", 208),
        ("DevicePolicy", 208),
        ("RestrictNamespaces", 233),
        ("LockPersonality", 235),
        ("IPAddressAllow", 235),
        ("IPAddressDeny", 235),
        ("PrivateIPC", 248),
        ("RestrictFileSystems", 250),
        ("SystemCallFilter", 187),
    ];

    for &(directive, introduced) in DIRECTIVES {
        assert_eq!(directive_introduced_in(directive), Some(introduced));
        assert_eq!(
            compatibility_for(None, Some(introduced)),
            SystemdCompatibility::Unknown,
            "{directive} without a resolved target must stay unknown"
        );
        assert_eq!(
            compatibility_for(Some(SystemdVersion { major: introduced }), Some(introduced)),
            SystemdCompatibility::Supported,
            "{directive} at its introduced version"
        );
        if introduced > 1 {
            assert_eq!(
                compatibility_for(
                    Some(SystemdVersion {
                        major: introduced - 1,
                    }),
                    Some(introduced),
                ),
                SystemdCompatibility::Unsupported,
                "{directive} below its introduced version"
            );
        }
    }

    assert_eq!(directive_introduced_in("UnlistedDirective"), None);
}
