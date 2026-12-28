//! Contract test: `AmbientCapabilities` must never grant root bypass
//! capabilities (`CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_IPC_LOCK`)
//! merely because a service performed normal unprivileged file/memory syscalls.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests use expect/unwrap for direct assertions"
)]

use sysdhardener_core::{
    AddressFamily, EventOutcome, FixtureTimestamp, LinuxCapability, ObservedEvent, SourceId,
    recommend_ambient_capabilities,
};

fn make_cap_event(syscall: &'static str, outcome: EventOutcome) -> ObservedEvent {
    ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        format!("test-{syscall}"),
        FixtureTimestamp::from_raw_checked(100),
        AddressFamily::Other("capability"),
        outcome,
        format!("{syscall} family=capability ret=0"),
    )
}

#[test]
fn unprivileged_file_and_memory_syscalls_do_not_grant_dangerous_ambient_caps() {
    let events = vec![
        make_cap_event("openat", EventOutcome::Success),
        make_cap_event("open", EventOutcome::Success),
        make_cap_event("creat", EventOutcome::Success),
        make_cap_event("readlink", EventOutcome::Success),
        make_cap_event("access", EventOutcome::Success),
        make_cap_event("mmap", EventOutcome::Success),
        make_cap_event("chmod", EventOutcome::Success),
        make_cap_event("kill", EventOutcome::Success),
        make_cap_event("timerfd_create", EventOutcome::Success),
    ];

    let ambient = recommend_ambient_capabilities(&events);

    assert!(
        !ambient.contains(&LinuxCapability::DacOverride),
        "AmbientCapabilities must not grant CAP_DAC_OVERRIDE for standard openat"
    );
    assert!(
        !ambient.contains(&LinuxCapability::DacReadSearch),
        "AmbientCapabilities must not grant CAP_DAC_READ_SEARCH for standard openat"
    );
    assert!(
        !ambient.contains(&LinuxCapability::IpcLock),
        "AmbientCapabilities must not grant CAP_IPC_LOCK for standard mmap"
    );
    assert!(
        !ambient.contains(&LinuxCapability::Fowner),
        "AmbientCapabilities must not grant CAP_FOWNER for standard chmod"
    );
    assert!(
        !ambient.contains(&LinuxCapability::Kill),
        "AmbientCapabilities must not grant CAP_KILL for standard kill"
    );
    assert!(
        !ambient.contains(&LinuxCapability::WakeAlarm),
        "AmbientCapabilities must not grant CAP_WAKE_ALARM for standard timerfd_create"
    );
}

#[test]
fn inherently_privileged_syscalls_grant_ambient_caps() {
    let events = vec![
        make_cap_event("mount", EventOutcome::Success),
        make_cap_event("chroot", EventOutcome::Success),
        make_cap_event("setdomainname", EventOutcome::Success),
        make_cap_event("clock_adjtime", EventOutcome::Success),
        make_cap_event("swapoff", EventOutcome::Success),
        make_cap_event("kexec_file_load", EventOutcome::Success),
        make_cap_event("pivot_root", EventOutcome::Success),
    ];

    let ambient = recommend_ambient_capabilities(&events);

    assert!(
        ambient.contains(&LinuxCapability::SysAdmin),
        "mount must grant CAP_SYS_ADMIN"
    );
    assert!(
        ambient.contains(&LinuxCapability::SysChroot),
        "chroot must grant CAP_SYS_CHROOT"
    );
    assert!(
        ambient.contains(&LinuxCapability::SysAdmin),
        "setdomainname must grant CAP_SYS_ADMIN"
    );
    assert!(
        ambient.contains(&LinuxCapability::SysTime),
        "clock_adjtime must grant CAP_SYS_TIME"
    );
    assert!(
        ambient.contains(&LinuxCapability::SysAdmin),
        "swapoff must grant CAP_SYS_ADMIN"
    );
    assert!(
        ambient.contains(&LinuxCapability::SysBoot),
        "kexec_file_load must grant CAP_SYS_BOOT"
    );
    assert!(
        ambient.contains(&LinuxCapability::SysAdmin),
        "pivot_root must grant CAP_SYS_ADMIN"
    );
}

#[test]
fn successful_privileged_operation_stays_advisory_in_config() {
    let events = vec![make_cap_event("mount", EventOutcome::Success)];
    let finding = sysdhardener_core::recommend_ambient_capabilities_finding(
        &events,
        sysdhardener_core::CoverageQuality::Complete,
        finding_dummy_loss(),
        &sysdhardener_core::RestrictAddressFamilies::record(),
    );

    assert!(
        finding
            .recommended_capabilities()
            .contains(&LinuxCapability::SysAdmin)
    );
    assert_eq!(finding.directive(), "AmbientCapabilities");
    let config = sysdhardener_core::project_concise(&[finding]).unwrap();
    assert!(
        !config
            .lines()
            .iter()
            .any(|line| line.starts_with("AmbientCapabilities="))
    );
}

#[test]
fn capability_restrictions_remain_emittable_for_unobserved_caps() {
    let events = vec![make_cap_event("mount", EventOutcome::Success)];
    let finding = sysdhardener_core::recommend_capability_bounding_set_finding(
        &events,
        sysdhardener_core::CoverageQuality::Complete,
        finding_dummy_loss(),
        &sysdhardener_core::RestrictAddressFamilies::record(),
    );
    let config = sysdhardener_core::project_concise(&[finding]).unwrap();
    assert!(
        config
            .lines()
            .iter()
            .any(|line| line.starts_with("CapabilityBoundingSet=~"))
    );
}

fn finding_dummy_loss() -> sysdhardener_core::EventLoss {
    let fixture = sysdhardener_core::Fixture::from_events(vec![]);
    let compat = sysdhardener_core::RestrictAddressFamilies::record();
    let summary = sysdhardener_core::run_analysis_from_fixture(
        &fixture,
        sysdhardener_core::Capability::ExpectedRoot,
        &compat,
        10,
        None,
        &[],
    )
    .unwrap();
    summary.finding.event_loss()
}

#[test]
fn capability_finding_preserves_event_source_ids() {
    let event = ObservedEvent::new(
        SourceId::from_static("SRC-14"),
        "ebpf-test".to_string(),
        FixtureTimestamp::from_raw_checked(100),
        AddressFamily::Other("capability"),
        EventOutcome::Success,
        "mount family=capability ret=0".to_string(),
    );
    let compat = sysdhardener_core::RestrictAddressFamilies::record();
    let finding = sysdhardener_core::recommend_ambient_capabilities_finding(
        &[event],
        sysdhardener_core::CoverageQuality::Complete,
        finding_dummy_loss(),
        &compat,
    );
    assert_eq!(finding.source_ids(), vec!["SRC-14"]);
}
