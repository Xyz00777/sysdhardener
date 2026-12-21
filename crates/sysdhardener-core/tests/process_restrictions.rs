//! Argument-sensitive process, namespace, memory, and IPC restriction tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert process restriction behavior"
)]

use sysdhardener_core::{
    AddressFamily, Capability, CoverageQuality, EventLoss, EventOutcome, Fixture, FixtureTimestamp,
    ObservedEvent, RestrictAddressFamilies, SourceId, SystemdVersion, derive_process_restrictions,
    run_analysis_from_fixture,
};

fn event(id: &str, syscall: &str, outcome: EventOutcome, extra: &str) -> ObservedEvent {
    ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        id.to_owned(),
        FixtureTimestamp::from_raw_checked(100),
        AddressFamily::Other("capability"),
        outcome,
        format!("{syscall} family=capability ret=0 {extra}"),
    )
}

fn active(id: &str, syscall: &str, extra: &str) -> ObservedEvent {
    event(id, syscall, EventOutcome::Success, extra)
}

fn loss(dropped: u32) -> EventLoss {
    let fixture = Fixture::from_observation(vec![], CoverageQuality::Complete, dropped, false);
    run_analysis_from_fixture(
        &fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        None,
        &[],
    )
    .expect("empty analysis")
    .finding
    .event_loss()
}

fn directives(events: &[ObservedEvent], host: Option<SystemdVersion>) -> Vec<String> {
    derive_process_restrictions(
        events,
        Capability::ExpectedRoot,
        CoverageQuality::Complete,
        loss(0),
        host,
    )
    .into_iter()
    .map(|finding| finding.directive().to_owned())
    .collect()
}

fn at_255(events: &[ObservedEvent]) -> Vec<String> {
    directives(events, Some(SystemdVersion { major: 255 }))
}

const ALL: [&str; 8] = [
    "RestrictNamespaces",
    "RestrictRealtime",
    "RestrictSUIDSGID",
    "LockPersonality",
    "MemoryDenyWriteExecute",
    "PrivateIPC",
    "RemoveIPC",
    "PrivateUsers",
];

#[test]
fn absent_evidence_with_complete_coverage_emits_all_candidates() {
    assert_eq!(at_255(&[]), ALL);

    let findings = derive_process_restrictions(
        &[],
        Capability::ExpectedRoot,
        CoverageQuality::Complete,
        loss(0),
        Some(SystemdVersion { major: 255 }),
    );
    for finding in findings {
        assert_eq!(finding.recommended_value(), Some("yes"));
        assert_eq!(finding.evidence_domain().as_str(), "capabilities");
        assert!(finding.evidence_sufficient());
    }
}

#[test]
fn namespace_family_handles_safe_and_unsafe_arguments() {
    let safe = at_255(&[active("e1", "unshare", "flags=0x0")]);
    assert!(safe.contains(&"RestrictNamespaces".to_owned()));

    let unsafe_net = at_255(&[active("e1", "unshare", "flags=0x40000000")]);
    assert!(!unsafe_net.contains(&"RestrictNamespaces".to_owned()));

    let unsafe_user = at_255(&[active("e1", "unshare", "flags=0x10000000")]);
    assert!(!unsafe_user.contains(&"RestrictNamespaces".to_owned()));
    assert!(!unsafe_user.contains(&"PrivateUsers".to_owned()));

    for extra in ["flags=0x20000000", "flags=0x02000000"] {
        for syscall in ["clone", "clone3"] {
            let result = at_255(&[active("e1", syscall, extra)]);
            assert!(
                !result.contains(&"RestrictNamespaces".to_owned()),
                "{syscall} {extra} must suppress RestrictNamespaces"
            );
        }
    }

    let setns_used = at_255(&[active("e1", "setns", "nstype=0x40000000")]);
    assert!(!setns_used.contains(&"RestrictNamespaces".to_owned()));
    let setns_query = at_255(&[active("e1", "setns", "nstype=0x0")]);
    assert!(!setns_query.contains(&"RestrictNamespaces".to_owned()));
    let setns_unknown = at_255(&[active("e1", "setns", "nstype=0x80000000")]);
    assert!(!setns_unknown.contains(&"RestrictNamespaces".to_owned()));
}

#[test]
fn realtime_family_handles_policy_and_indirect_arguments() {
    let safe = at_255(&[active("e1", "sched_setscheduler", "policy=0")]);
    assert!(safe.contains(&"RestrictRealtime".to_owned()));
    let safe_batch = at_255(&[active("e1", "sched_setscheduler", "policy=3")]);
    assert!(safe_batch.contains(&"RestrictRealtime".to_owned()));
    for policy in [1, 2, 6] {
        let result = at_255(&[active(
            "e1",
            "sched_setscheduler",
            &format!("policy={policy}"),
        )]);
        assert!(!result.contains(&"RestrictRealtime".to_owned()));
    }
    let unknown_policy = at_255(&[active("e1", "sched_setscheduler", "policy=99")]);
    assert!(!unknown_policy.contains(&"RestrictRealtime".to_owned()));

    let setattr = at_255(&[active("e1", "sched_setattr", "policy=0")]);
    assert!(!setattr.contains(&"RestrictRealtime".to_owned()));

    let setparam_zero = at_255(&[active("e1", "sched_setparam", "priority=0")]);
    assert!(setparam_zero.contains(&"RestrictRealtime".to_owned()));
    let setparam_rt = at_255(&[active("e1", "sched_setparam", "priority=10")]);
    assert!(!setparam_rt.contains(&"RestrictRealtime".to_owned()));
}

#[test]
fn suidsgid_family_handles_mode_arguments() {
    let safe = at_255(&[active("e1", "chmod", "mode=644")]);
    assert!(safe.contains(&"RestrictSUIDSGID".to_owned()));

    for mode in ["4755", "2755", "0o4755"] {
        let unsafe_mode = at_255(&[active("e1", "chmod", &format!("mode={mode}"))]);
        assert!(
            !unsafe_mode.contains(&"RestrictSUIDSGID".to_owned()),
            "mode {mode} must suppress RestrictSUIDSGID"
        );
    }
    let fchmodat = at_255(&[active("e1", "fchmodat", "mode=4755")]);
    assert!(!fchmodat.contains(&"RestrictSUIDSGID".to_owned()));
    let fchmodat2 = at_255(&[active("e1", "fchmodat2", "mode=2755")]);
    assert!(!fchmodat2.contains(&"RestrictSUIDSGID".to_owned()));

    let create_safe = at_255(&[active("e1", "openat", "mode=644 mode_create=true")]);
    assert!(create_safe.contains(&"RestrictSUIDSGID".to_owned()));
    let create_unsafe = at_255(&[active("e1", "openat", "mode=4755 mode_create=true")]);
    assert!(!create_unsafe.contains(&"RestrictSUIDSGID".to_owned()));
    let non_create = at_255(&[active("e1", "openat", "mode_create=false")]);
    assert!(non_create.contains(&"RestrictSUIDSGID".to_owned()));
    let indirect = at_255(&[active("e1", "openat2", "mode_indirect=true")]);
    assert!(!indirect.contains(&"RestrictSUIDSGID".to_owned()));
}

#[test]
fn personality_arguments_lock_only_non_default_personas() {
    let query = at_255(&[active("e1", "personality", "persona=0xffffffff")]);
    assert!(!query.contains(&"LockPersonality".to_owned()));
    let default = at_255(&[active("e1", "personality", "persona=0x0")]);
    assert!(default.contains(&"LockPersonality".to_owned()));
    let changed = at_255(&[active("e1", "personality", "persona=0x8")]);
    assert!(!changed.contains(&"LockPersonality".to_owned()));
}
