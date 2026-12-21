//! Additional process/memory/IPC restriction tests: memory, IPC, unknown
//! arguments, coverage/loss, version gates, and canonical fixtures.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert process restriction behavior"
)]

use sysdhardener_core::{
    AddressFamily, Capability, CoverageQuality, EventLoss, EventOutcome, Fixture, FixtureTimestamp,
    ObservedEvent, RestrictAddressFamilies, SourceId, SystemdVersion, derive_process_restrictions,
    parse_fixture, run_analysis_from_fixture,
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
fn memory_directives_handle_protection_and_shm_flags() {
    let safe_mmap = at_255(&[active("e1", "mmap", "prot=0x5")]);
    assert!(safe_mmap.contains(&"MemoryDenyWriteExecute".to_owned()));
    let w_x_mmap = at_255(&[active("e1", "mmap", "prot=0x7")]);
    assert!(!w_x_mmap.contains(&"MemoryDenyWriteExecute".to_owned()));
    let exec_mprotect = at_255(&[active("e1", "mprotect", "prot=0x4")]);
    assert!(!exec_mprotect.contains(&"MemoryDenyWriteExecute".to_owned()));
    let safe_mprotect = at_255(&[active("e1", "mprotect", "prot=0x3")]);
    assert!(safe_mprotect.contains(&"MemoryDenyWriteExecute".to_owned()));
    let exec_shmat = at_255(&[active("e1", "shmat", "shmflg=0x8000")]);
    assert!(!exec_shmat.contains(&"MemoryDenyWriteExecute".to_owned()));
    let safe_shmat = at_255(&[active("e1", "shmat", "shmflg=0x0")]);
    assert!(safe_shmat.contains(&"MemoryDenyWriteExecute".to_owned()));
}

#[test]
fn ipc_and_private_users_mappings_follow_observed_use() {
    for syscall in ["shmget", "shmat", "mq_open", "msgctl"] {
        let used = at_255(&[active("e1", syscall, "")]);
        assert!(!used.contains(&"PrivateIPC".to_owned()), "{syscall}");
        assert!(!used.contains(&"RemoveIPC".to_owned()), "{syscall}");
    }
    for syscall in ["setuid", "setgroups", "capset"] {
        let used = at_255(&[active("e1", syscall, "")]);
        assert!(!used.contains(&"PrivateUsers".to_owned()), "{syscall}");
    }
    let user_ns = at_255(&[active("e1", "unshare", "flags=0x10000000")]);
    assert!(!user_ns.contains(&"PrivateUsers".to_owned()));
    let setns_user = at_255(&[active("e1", "setns", "nstype=0x10000000")]);
    assert!(!setns_user.contains(&"PrivateUsers".to_owned()));
    let failed = at_255(&[event("e1", "shmget", EventOutcome::Error, "")]);
    assert!(failed.contains(&"PrivateIPC".to_owned()));
}

#[test]
fn unknown_or_truncated_arguments_fail_closed() {
    for (syscall, extra) in [
        ("unshare", ""),
        ("unshare", "args_unknown=true"),
        ("setns", ""),
        ("clone3", "args_unknown=true"),
    ] {
        let result = at_255(&[active("e1", syscall, extra)]);
        assert!(!result.contains(&"RestrictNamespaces".to_owned()));
        assert!(!result.contains(&"PrivateUsers".to_owned()));
    }
    let missing_policy = at_255(&[active("e1", "sched_setscheduler", "")]);
    assert!(!missing_policy.contains(&"RestrictRealtime".to_owned()));
    let missing_mode = at_255(&[active("e1", "chmod", "")]);
    assert!(!missing_mode.contains(&"RestrictSUIDSGID".to_owned()));
    let missing_persona = at_255(&[active("e1", "personality", "")]);
    assert!(!missing_persona.contains(&"LockPersonality".to_owned()));
    let missing_prot = at_255(&[active("e1", "mmap", "")]);
    assert!(!missing_prot.contains(&"MemoryDenyWriteExecute".to_owned()));
}

#[test]
fn incomplete_coverage_or_loss_emits_no_candidates() {
    assert!(
        derive_process_restrictions(
            &[],
            Capability::ExpectedRoot,
            CoverageQuality::Degraded,
            loss(0),
            Some(SystemdVersion { major: 255 }),
        )
        .is_empty()
    );
    assert!(
        derive_process_restrictions(
            &[],
            Capability::DegradedNonRoot,
            CoverageQuality::Complete,
            loss(0),
            Some(SystemdVersion { major: 255 }),
        )
        .is_empty()
    );
    assert!(
        derive_process_restrictions(
            &[],
            Capability::ExpectedRoot,
            CoverageQuality::Complete,
            loss(1),
            Some(SystemdVersion { major: 255 }),
        )
        .is_empty()
    );
}

#[test]
fn each_directive_is_version_gated() {
    let at = |major: u32| directives(&[], Some(SystemdVersion { major }));
    assert!(at(230).is_empty());
    assert_eq!(at(231), vec!["RestrictRealtime", "MemoryDenyWriteExecute"]);
    assert_eq!(
        at(232),
        vec![
            "RestrictRealtime",
            "MemoryDenyWriteExecute",
            "RemoveIPC",
            "PrivateUsers"
        ]
    );
    assert_eq!(
        at(233),
        vec![
            "RestrictNamespaces",
            "RestrictRealtime",
            "MemoryDenyWriteExecute",
            "RemoveIPC",
            "PrivateUsers"
        ]
    );
    assert_eq!(
        at(235),
        vec![
            "RestrictNamespaces",
            "RestrictRealtime",
            "LockPersonality",
            "MemoryDenyWriteExecute",
            "RemoveIPC",
            "PrivateUsers"
        ]
    );
    assert_eq!(
        at(242),
        vec![
            "RestrictNamespaces",
            "RestrictRealtime",
            "RestrictSUIDSGID",
            "LockPersonality",
            "MemoryDenyWriteExecute",
            "RemoveIPC",
            "PrivateUsers"
        ]
    );
    assert_eq!(at(248), ALL);
    assert_eq!(directives(&[], None), ALL);
}

#[test]
fn canonical_fixtures_cover_safe_and_unknown_argument_shapes() {
    let safe_bytes = std::fs::read("tests/fixtures/process-restrictions.json").expect("fixture");
    let safe_fixture = parse_fixture(&safe_bytes).expect("safe fixture parses");
    let safe_summary = run_analysis_from_fixture(
        &safe_fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        Some(SystemdVersion { major: 255 }),
        &[],
    )
    .expect("safe analysis");
    let safe_directives: Vec<&str> = safe_summary
        .findings
        .iter()
        .map(sysdhardener_core::Finding::directive)
        .collect();
    for directive in ALL {
        assert!(safe_directives.contains(&directive), "missing {directive}");
    }

    let unknown_bytes =
        std::fs::read("tests/fixtures/process-restrictions-unknown.json").expect("fixture");
    let unknown_fixture = parse_fixture(&unknown_bytes).expect("unknown fixture parses");
    let unknown_summary = run_analysis_from_fixture(
        &unknown_fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        Some(SystemdVersion { major: 255 }),
        &[],
    )
    .expect("unknown analysis");
    let unknown_directives: Vec<&str> = unknown_summary
        .findings
        .iter()
        .map(sysdhardener_core::Finding::directive)
        .collect();
    assert!(!unknown_directives.contains(&"RestrictNamespaces"));
    assert!(!unknown_directives.contains(&"RestrictSUIDSGID"));
    assert!(!unknown_directives.contains(&"MemoryDenyWriteExecute"));
    assert!(!unknown_directives.contains(&"PrivateUsers"));
}
