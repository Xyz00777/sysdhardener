//! Capability syscall mapping and advisory safeguard tests.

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
fn sched_priority_syscalls_map_to_sys_nice() {
    assert_eq!(
        sysdhardener_core::syscall_to_capabilities("sched_setparam"),
        &[LinuxCapability::SysNice]
    );
    assert_eq!(
        sysdhardener_core::syscall_to_capabilities("sched_setattr"),
        &[LinuxCapability::SysNice]
    );
}

#[test]
fn boot_and_credential_syscalls_map_to_capabilities() {
    assert_eq!(
        sysdhardener_core::syscall_to_capabilities("reboot"),
        &[LinuxCapability::SysBoot]
    );
    assert_eq!(
        sysdhardener_core::syscall_to_capabilities("kexec_load"),
        &[LinuxCapability::SysBoot]
    );
    assert_eq!(
        sysdhardener_core::syscall_to_capabilities("kexec_file_load"),
        &[LinuxCapability::SysBoot]
    );
    assert_eq!(
        sysdhardener_core::syscall_to_capabilities("setregid"),
        &[LinuxCapability::Setgid]
    );
}

#[test]
fn reboot_preserves_cap_sys_boot_in_bounding_set() {
    let events = vec![make_cap_event("reboot", EventOutcome::Success)];
    let drop_caps = sysdhardener_core::recommend_capability_bounding_set(&events);
    assert!(
        !drop_caps.contains(&LinuxCapability::SysBoot),
        "reboot must preserve CAP_SYS_BOOT in bounding set"
    );
}

#[test]
fn privileged_admin_and_group_syscalls_grant_ambient_caps() {
    let events = vec![
        make_cap_event("setgroups", EventOutcome::Success),
        make_cap_event("quotactl_fd", EventOutcome::Success),
        make_cap_event("fanotify_init", EventOutcome::Success),
        make_cap_event("fsmount", EventOutcome::Success),
        make_cap_event("lookup_dcookie", EventOutcome::Success),
    ];
    let ambient = recommend_ambient_capabilities(&events);
    assert!(ambient.contains(&LinuxCapability::Setgid));
    assert!(ambient.contains(&LinuxCapability::SysAdmin));
}

#[test]
fn userfaultfd_and_mount_api_map_to_capabilities() {
    assert_eq!(
        sysdhardener_core::syscall_to_capabilities("userfaultfd"),
        &[LinuxCapability::SysPtrace]
    );
    assert_eq!(
        sysdhardener_core::syscall_to_capabilities("quotactl_fd"),
        &[LinuxCapability::SysAdmin]
    );
    assert_eq!(
        sysdhardener_core::syscall_to_capabilities("open_tree"),
        &[LinuxCapability::SysAdmin]
    );
}

#[test]
fn privilege_transitions_are_recorded_without_authorizing_grants() {
    let events = vec![
        make_cap_event("setuid", EventOutcome::Success),
        make_cap_event("capset", EventOutcome::Success),
        make_cap_event("mount", EventOutcome::Success),
        make_cap_event("setgid", EventOutcome::Error),
    ];
    let transitions = sysdhardener_core::privilege_transitions(&events);
    let observed: Vec<(&str, EventOutcome)> = transitions
        .iter()
        .map(|transition| (transition.syscall.as_str(), transition.outcome))
        .collect();
    assert_eq!(
        observed,
        vec![
            ("setuid", EventOutcome::Success),
            ("capset", EventOutcome::Success),
            ("setgid", EventOutcome::Error),
        ]
    );

    let compat = sysdhardener_core::RestrictAddressFamilies::record();
    let ambient = sysdhardener_core::recommend_ambient_capabilities_finding(
        &events,
        sysdhardener_core::CoverageQuality::Complete,
        finding_dummy_loss(),
        &compat,
    );
    assert!(ambient.is_advisory());
    let config = sysdhardener_core::project_concise(&[ambient]).unwrap();
    assert!(
        !config.has_settings(),
        "advisory findings must not emit settings"
    );
}

#[test]
fn detailed_entry_found_considers_capabilities() {
    let events = vec![make_cap_event("reboot", EventOutcome::Success)];
    let compat = sysdhardener_core::RestrictAddressFamilies::record();
    let finding = sysdhardener_core::recommend_ambient_capabilities_finding(
        &events,
        sysdhardener_core::CoverageQuality::Complete,
        finding_dummy_loss(),
        &compat,
    );
    let detailed = sysdhardener_core::project_detailed(std::slice::from_ref(&finding));
    let entry = detailed.entries().first().unwrap();
    assert_eq!(entry.found(), Some("found"));
}
