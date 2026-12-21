//! Device-policy and version-gate tests for extended filesystem directives.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert extended filesystem recommendation behavior"
)]

use sysdhardener_core::filesystem::{
    DeviceIdentity, DeviceKind, FsAccessEvent, FsAggregator, derive_filesystem_findings_with_host,
};
use sysdhardener_core::{Capability, CoverageQuality, EventOutcome, SystemdVersion};

fn derive(events: &[FsAccessEvent], version: u32) -> Vec<sysdhardener_core::Finding> {
    let mut aggregator = FsAggregator::new();
    for event in events {
        aggregator.record(event.clone());
    }
    derive_filesystem_findings_with_host(
        &aggregator,
        Capability::ExpectedRoot,
        CoverageQuality::Complete,
        Some(SystemdVersion { major: version }),
    )
}

fn value<'a>(findings: &'a [sysdhardener_core::Finding], directive: &str) -> Option<&'a str> {
    findings
        .iter()
        .find(|finding| finding.directive() == directive)
        .and_then(sysdhardener_core::Finding::recommended_value)
}

#[test]
fn captured_device_identity_produces_allow_and_closed_policy() {
    let read_null = FsAccessEvent::new("/dev/null", false, EventOutcome::Success)
        .with_device(DeviceIdentity::new(DeviceKind::Char, 1, 3));
    let findings = derive(&[read_null], 255);
    assert!(value(&findings, "PrivateDevices").is_none());
    assert_eq!(value(&findings, "DeviceAllow"), Some("/dev/null r"));
    assert_eq!(value(&findings, "DevicePolicy"), Some("closed"));

    let write_null = FsAccessEvent::new("/dev/null", true, EventOutcome::Success)
        .with_device(DeviceIdentity::new(DeviceKind::Char, 1, 3));
    let findings = derive(&[write_null], 255);
    assert_eq!(value(&findings, "DeviceAllow"), Some("/dev/null rw"));

    let both = FsAccessEvent::new("/dev/null", false, EventOutcome::Success)
        .with_device(DeviceIdentity::new(DeviceKind::Char, 1, 3));
    let findings = derive(
        &[
            both,
            FsAccessEvent::new("/dev/null", true, EventOutcome::Success)
                .with_device(DeviceIdentity::new(DeviceKind::Char, 1, 3)),
        ],
        255,
    );
    assert_eq!(value(&findings, "DeviceAllow"), Some("/dev/null rw"));
}

#[test]
fn extended_directives_are_individually_version_gated() {
    let at_208 = derive(
        &[
            FsAccessEvent::new("/dev/null", false, EventOutcome::Success)
                .with_device(DeviceIdentity::new(DeviceKind::Char, 1, 3)),
        ],
        208,
    );
    assert_eq!(value(&at_208, "PrivateTmp"), Some("yes"));
    assert_eq!(value(&at_208, "DeviceAllow"), Some("/dev/null r"));
    assert_eq!(value(&at_208, "DevicePolicy"), Some("closed"));
    assert!(value(&at_208, "PrivateDevices").is_none());
    assert!(value(&at_208, "ReadOnlyPaths").is_none());
    assert!(value(&at_208, "UMask").is_none());
    assert!(value(&at_208, "ProtectKernelTunables").is_none());
    assert!(value(&at_208, "ProtectProc").is_none());
    assert!(value(&at_208, "ProcSubset").is_none());

    let at_209 = derive(
        &[FsAccessEvent::new(
            "/etc/app/conf",
            false,
            EventOutcome::Success,
        )],
        209,
    );
    assert_eq!(value(&at_209, "PrivateDevices"), Some("yes"));

    let at_231 = derive(
        &[FsAccessEvent::new("/etc/app/conf", false, EventOutcome::Success).with_umask(0o077)],
        231,
    );
    assert_eq!(value(&at_231, "ReadOnlyPaths"), Some("/etc/app"));
    assert_eq!(value(&at_231, "UMask"), Some("0077"));
    assert!(value(&at_231, "ProtectKernelTunables").is_none());

    let at_232 = derive(
        &[FsAccessEvent::new(
            "/etc/app/conf",
            false,
            EventOutcome::Success,
        )],
        232,
    );
    assert_eq!(value(&at_232, "ProtectKernelTunables"), Some("yes"));
    assert!(value(&at_232, "ProtectProc").is_none());

    let at_247 = derive(
        &[FsAccessEvent::new(
            "/etc/app/conf",
            false,
            EventOutcome::Success,
        )],
        247,
    );
    assert_eq!(value(&at_247, "ProtectProc"), Some("invisible"));
    assert_eq!(value(&at_247, "ProcSubset"), Some("pid"));
}
