//! Path, device, proc/sys, read-only, and umask recommendations.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert extended filesystem recommendation behavior"
)]

use sysdhardener_core::filesystem::{
    DeviceIdentity, DeviceKind, FsAccessEvent, FsAggregator, derive_filesystem_findings_with_host,
};
use sysdhardener_core::{
    AddressFamily, Capability, CoverageQuality, EventOutcome, FixtureTimestamp, ObservedEvent,
    RestrictAddressFamilies, SourceId, SystemdVersion, parse_fixture, run_analysis_from_fixture,
};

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
fn private_tmp_is_suppressed_when_tmp_is_accessed() {
    let clean = derive(
        &[FsAccessEvent::new(
            "/var/log/app.log",
            true,
            EventOutcome::Success,
        )],
        255,
    );
    assert_eq!(value(&clean, "PrivateTmp"), Some("yes"));

    for path in ["/tmp/app.sock", "/var/tmp/app/cache"] {
        let used = derive(
            &[FsAccessEvent::new(path, false, EventOutcome::Success)],
            255,
        );
        assert!(
            value(&used, "PrivateTmp").is_none(),
            "access to {path} must suppress PrivateTmp"
        );
    }
}

#[test]
fn private_devices_is_suppressed_by_path_or_device_access() {
    let clean = derive(
        &[FsAccessEvent::new(
            "/etc/app.conf",
            false,
            EventOutcome::Success,
        )],
        255,
    );
    assert_eq!(value(&clean, "PrivateDevices"), Some("yes"));

    let path_only = derive(
        &[FsAccessEvent::new(
            "/dev/null",
            false,
            EventOutcome::Success,
        )],
        255,
    );
    assert!(value(&path_only, "PrivateDevices").is_none());
    assert!(
        path_only
            .iter()
            .all(|finding| finding.directive() != "DeviceAllow"
                && finding.directive() != "DevicePolicy"),
        "path-only /dev evidence must not produce a device-policy claim"
    );
}

#[test]
fn protect_kernel_tunables_suppresses_sys_and_proc_sys_writes() {
    let clean = derive(
        &[FsAccessEvent::new(
            "/etc/app.conf",
            false,
            EventOutcome::Success,
        )],
        255,
    );
    assert_eq!(value(&clean, "ProtectKernelTunables"), Some("yes"));

    for event in [
        FsAccessEvent::new(
            "/sys/devices/system/cpu/online",
            true,
            EventOutcome::Success,
        ),
        FsAccessEvent::new("/proc/sys/kernel/hostname", true, EventOutcome::Success),
        FsAccessEvent::new("/proc/kallsyms", false, EventOutcome::Success),
    ] {
        let findings = derive(&[event], 255);
        assert!(value(&findings, "ProtectKernelTunables").is_none());
    }
}

#[test]
fn protect_proc_and_proc_subset_distinguish_proc_access() {
    let self_read = derive(
        &[FsAccessEvent::new(
            "/proc/self/exe",
            false,
            EventOutcome::Success,
        )],
        255,
    );
    assert_eq!(value(&self_read, "ProtectProc"), Some("invisible"));
    assert_eq!(value(&self_read, "ProcSubset"), Some("pid"));

    let other_process = derive(
        &[FsAccessEvent::new(
            "/proc/1234/status",
            false,
            EventOutcome::Success,
        )],
        255,
    );
    assert!(value(&other_process, "ProtectProc").is_none());
    assert_eq!(value(&other_process, "ProcSubset"), Some("pid"));

    let own_process = derive(
        &[FsAccessEvent::new("/proc/1234/status", false, EventOutcome::Success).with_pid(1234)],
        255,
    );
    assert_eq!(value(&own_process, "ProtectProc"), Some("invisible"));

    let non_pid_entry = derive(
        &[FsAccessEvent::new(
            "/proc/cpuinfo",
            false,
            EventOutcome::Success,
        )],
        255,
    );
    assert_eq!(value(&non_pid_entry, "ProtectProc"), Some("invisible"));
    assert!(value(&non_pid_entry, "ProcSubset").is_none());
}

#[test]
fn read_only_paths_cover_read_only_clusters_and_skip_written_ones() {
    let findings = derive(
        &[
            FsAccessEvent::new("/etc/app/config.toml", false, EventOutcome::Success),
            FsAccessEvent::new("/var/lib/app/data.db", true, EventOutcome::Success),
        ],
        255,
    );
    assert_eq!(value(&findings, "ReadOnlyPaths"), Some("/etc/app"));

    let overlapping = derive(
        &[
            FsAccessEvent::new("/etc/app/config.toml", false, EventOutcome::Success),
            FsAccessEvent::new("/etc/app/state.toml", true, EventOutcome::Success),
        ],
        255,
    );
    assert!(value(&overlapping, "ReadOnlyPaths").is_none());
}

#[test]
fn umask_requires_consistent_observed_metadata() {
    let findings = derive(
        &[FsAccessEvent::new("/var/lib/app/db", true, EventOutcome::Success).with_umask(0o022)],
        255,
    );
    assert_eq!(value(&findings, "UMask"), Some("0022"));

    let conflicting = derive(
        &[
            FsAccessEvent::new("/var/lib/app/a", true, EventOutcome::Success).with_umask(0o022),
            FsAccessEvent::new("/var/lib/app/b", true, EventOutcome::Success).with_umask(0o077),
        ],
        255,
    );
    assert!(value(&conflicting, "UMask").is_none());

    let absent = derive(
        &[FsAccessEvent::new(
            "/var/lib/app/a",
            true,
            EventOutcome::Success,
        )],
        255,
    );
    assert!(value(&absent, "UMask").is_none());
}

#[test]
fn canonical_fs_extended_fixture_produces_device_umask_and_path_candidates() {
    let bytes = std::fs::read("tests/fixtures/fs-extended.json").expect("fixture");
    let fixture = parse_fixture(&bytes).expect("fs fixture parses");
    let summary = run_analysis_from_fixture(
        &fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        Some(SystemdVersion { major: 255 }),
        &[],
    )
    .expect("analysis");
    let value = |directive: &str| {
        summary
            .findings
            .iter()
            .find(|finding| finding.directive() == directive)
            .and_then(sysdhardener_core::Finding::recommended_value)
            .map(ToOwned::to_owned)
    };
    assert!(value("PrivateTmp").is_none());
    assert!(value("PrivateDevices").is_none());
    assert_eq!(value("DeviceAllow").as_deref(), Some("/dev/null r"));
    assert_eq!(value("DevicePolicy").as_deref(), Some("closed"));
    assert_eq!(value("UMask").as_deref(), Some("0022"));
    assert_eq!(value("ReadOnlyPaths").as_deref(), Some("/etc/app"));
}

#[test]
fn observed_event_args_round_trip_device_and_umask_metadata() {
    let event = ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        "dev-event".to_owned(),
        FixtureTimestamp::from_raw_checked(100),
        AddressFamily::Other("fs"),
        EventOutcome::Success,
        "openat family=fs ret=3 path=/dev/null write=false umask=0022 dev_kind=char dev_major=1 dev_minor=3"
            .to_owned(),
    );
    let aggregator = FsAggregator::from_events(&[event]);
    let parsed = aggregator.events().first().expect("event parsed");
    assert_eq!(parsed.path(), "/dev/null");
    assert!(!parsed.is_write());
    assert_eq!(parsed.umask(), Some(0o022));
    assert_eq!(
        parsed.device(),
        Some(DeviceIdentity::new(DeviceKind::Char, 1, 3))
    );
}
