//! Capability evidence classes: possible, observed, and substantiated.
//!
//! Locks the evidence-based capability contract:
//! - unobservable (audit) capabilities are never drop candidates;
//! - ambiguous observed capabilities stay out of both drop and ambient lists;
//! - a successful unprivileged syscall is not proof of a discretionary
//!   capability requirement;
//! - only substantiated inherent capabilities become ambient grants;
//! - raw/packet sockets substantiate `CAP_NET_RAW` only.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests use direct assertions on the capability contract"
)]

use sysdhardener_core::{
    AddressFamily, EventOutcome, FixtureTimestamp, LinuxCapability, ObservedEvent, SourceId,
    capability_has_complete_observation_mapping, observed_capabilities, possible_capabilities,
    recommend_ambient_capabilities, recommend_capability_bounding_set, substantiated_capabilities,
};

fn cap_event(syscall: &'static str, outcome: EventOutcome) -> ObservedEvent {
    ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        format!("event-{syscall}-{outcome:?}"),
        FixtureTimestamp::from_raw_checked(100),
        AddressFamily::Other("capability"),
        outcome,
        format!("{syscall} family=capability ret=0"),
    )
}

fn raw_socket(outcome: EventOutcome) -> ObservedEvent {
    ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        format!("raw-{outcome:?}"),
        FixtureTimestamp::from_raw_checked(101),
        AddressFamily::Inet,
        outcome,
        "socket family=AF_INET ret=3 type=raw".to_owned(),
    )
}

#[test]
fn audit_capabilities_are_unobservable_and_never_drop_candidates() {
    for cap in [
        LinuxCapability::AuditWrite,
        LinuxCapability::AuditControl,
        LinuxCapability::AuditRead,
    ] {
        assert!(
            !capability_has_complete_observation_mapping(cap),
            "{cap:?} has no complete observation mapping"
        );
    }
    let drops = recommend_capability_bounding_set(&[]);
    for cap in [
        LinuxCapability::AuditWrite,
        LinuxCapability::AuditControl,
        LinuxCapability::AuditRead,
    ] {
        assert!(
            !drops.contains(&cap),
            "unobservable {cap:?} must never be a drop candidate"
        );
    }
    assert!(
        !possible_capabilities().contains(&LinuxCapability::AuditWrite),
        "possible set must exclude unobservable capabilities"
    );
}

#[test]
fn successful_unprivileged_syscall_is_observed_but_not_substantiated() {
    let events = [cap_event("openat", EventOutcome::Success)];
    let observed = observed_capabilities(&events);
    let substantiated = substantiated_capabilities(&events);

    assert!(observed.contains(&LinuxCapability::DacOverride));
    assert!(observed.contains(&LinuxCapability::DacReadSearch));
    assert!(
        substantiated.is_empty(),
        "openat success must not substantiate discretionary file capabilities"
    );
    assert!(
        recommend_ambient_capabilities(&events).is_empty(),
        "unprivileged openat must not become an ambient grant"
    );
    let drops = recommend_capability_bounding_set(&events);
    assert!(
        !drops.contains(&LinuxCapability::DacOverride)
            && !drops.contains(&LinuxCapability::DacReadSearch),
        "observed-but-ambiguous capabilities stay out of the drop list"
    );
}

#[test]
fn observed_failed_attempt_is_ambiguous_and_excluded_from_both_lists() {
    let events = [cap_event("mount", EventOutcome::Error)];
    let drops = recommend_capability_bounding_set(&events);
    let ambient = recommend_ambient_capabilities(&events);
    assert!(!drops.contains(&LinuxCapability::SysAdmin));
    assert!(ambient.is_empty());
}

#[test]
fn successful_inherent_syscall_is_substantiated_ambient_not_dropped() {
    let events = [cap_event("mount", EventOutcome::Success)];
    assert_eq!(
        substantiated_capabilities(&events),
        vec![LinuxCapability::SysAdmin]
    );
    assert_eq!(
        recommend_ambient_capabilities(&events),
        vec![LinuxCapability::SysAdmin]
    );
    assert!(!recommend_capability_bounding_set(&events).contains(&LinuxCapability::SysAdmin));
}

#[test]
fn raw_socket_substantiates_net_raw_only() {
    let events = [raw_socket(EventOutcome::Success)];
    let substantiated = substantiated_capabilities(&events);
    assert!(substantiated.contains(&LinuxCapability::NetRaw));
    assert!(!substantiated.contains(&LinuxCapability::NetAdmin));
    let ambient = recommend_ambient_capabilities(&events);
    assert!(ambient.contains(&LinuxCapability::NetRaw));
    assert!(!ambient.contains(&LinuxCapability::NetAdmin));
}

#[test]
fn failed_raw_socket_is_observed_but_not_substantiated() {
    let events = [raw_socket(EventOutcome::Error)];
    assert!(observed_capabilities(&events).contains(&LinuxCapability::NetRaw));
    assert!(!substantiated_capabilities(&events).contains(&LinuxCapability::NetRaw));
    assert!(!recommend_capability_bounding_set(&events).contains(&LinuxCapability::NetRaw));
    assert!(recommend_ambient_capabilities(&events).is_empty());
}
