//! Production seccomp fail-closed refusal contracts (part 2).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert seccomp refusal contracts"
)]

use sysdhardener_core::{
    AddressFamily, CoverageQuality, EventOutcome, Fixture, FixtureTimestamp, ObservedEvent,
    SeccompMode, SeccompRefusal, SeccompRequest, SourceId, derive_seccomp_from_fixture,
    derive_seccomp_policy, merge_fixtures,
};

fn window(id: &str, names: &[&str], coverage: CoverageQuality) -> Fixture {
    let base = if id == "a" { 100 } else { 1000 };
    let events = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            ObservedEvent::new(
                SourceId::from_static("SRC-12"),
                format!("e-{name}-{i}"),
                FixtureTimestamp::from_raw_checked(base + i64::try_from(i).unwrap()),
                AddressFamily::Other("syscall"),
                EventOutcome::Success,
                format!("{name} family=syscall ret=0"),
            )
            .with_syscall_metadata(Some((*name).to_owned()), false)
        })
        .collect();
    Fixture::from_observation_with_id(id.to_owned(), events, coverage, 0, false)
}

fn two(names: &[&str]) -> Fixture {
    let a = window("a", names, CoverageQuality::Complete);
    let b = window("b", names, CoverageQuality::Complete);
    merge_fixtures(&[a, b]).expect("merge")
}

fn groups(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn refuse(mode: SeccompMode, names: &[&str], selected: &[&str]) -> SeccompRefusal {
    let fixture = two(names);
    derive_seccomp_from_fixture(&fixture, "x86_64", mode, &groups(selected), 259)
        .expect_err("must refuse")
}

#[test]
fn refuses_empty_invalid_and_version_mismatched_inputs() {
    let empty_a = Fixture::from_observation_with_id(
        "a".to_owned(),
        vec![],
        CoverageQuality::Complete,
        0,
        false,
    );
    let empty_b = Fixture::from_observation_with_id(
        "b".to_owned(),
        vec![],
        CoverageQuality::Complete,
        0,
        false,
    );
    let empty = merge_fixtures(&[empty_a, empty_b]).expect("merge");
    assert_eq!(
        derive_seccomp_from_fixture(
            &empty,
            "x86_64",
            SeccompMode::AllowList,
            &groups(&["@basic-io"]),
            259
        ),
        Err(SeccompRefusal::EmptySyscallSet)
    );
    assert_eq!(
        refuse(SeccompMode::AllowList, &["read"], &[]),
        SeccompRefusal::EmptySyscallGroups
    );
    assert_eq!(
        refuse(SeccompMode::AllowList, &["read"], &["@unknown"]),
        SeccompRefusal::UnknownSyscallGroup("@unknown".to_owned())
    );
    assert_eq!(
        refuse(SeccompMode::AllowList, &["not_a_syscall"], &["@basic-io"]),
        SeccompRefusal::UnknownSyscall("not_a_syscall".to_owned())
    );
    let fixture = two(&["read"]);
    assert_eq!(
        derive_seccomp_from_fixture(
            &fixture,
            "x86_64",
            SeccompMode::AllowList,
            &groups(&["@basic-io"]),
            258
        ),
        Err(SeccompRefusal::UnsupportedSystemdVersion(258))
    );
    assert_eq!(
        derive_seccomp_from_fixture(
            &fixture,
            "riscv64",
            SeccompMode::AllowList,
            &groups(&["@basic-io"]),
            259
        ),
        Err(SeccompRefusal::UnsupportedArchitecture(
            "riscv64".to_owned()
        ))
    );
}

#[test]
fn refuses_argument_sensitive_allowlist_and_deny_group_overlap() {
    assert_eq!(
        refuse(SeccompMode::AllowList, &["mmap"], &["@basic-io"]),
        SeccompRefusal::ArgumentPredicateNotEmittable("mmap".to_owned())
    );
    assert_eq!(
        refuse(SeccompMode::DenyList, &["read"], &["@basic-io"]),
        SeccompRefusal::DenyGroupOverlap {
            group: "@basic-io".to_owned(),
            syscall: "read".to_owned()
        }
    );
}

#[test]
fn direct_request_checks_argument_and_gap_refusals() {
    let observed = groups(&["read"]);
    let selected = groups(&["@basic-io"]);
    let request = SeccompRequest {
        architecture: "x86_64",
        mode: SeccompMode::AllowList,
        groups: &selected,
        observed_syscalls: &observed,
        complete_window: true,
        syscall_set_complete: true,
        argument_decoding_complete: false,
        windows_evaluated: 2,
        dropped_events: 0,
        truncated: false,
        known_gaps: &[],
        systemd_version: 259,
    };
    assert_eq!(
        derive_seccomp_policy(&request),
        Err(SeccompRefusal::IncompleteArgumentDecoding)
    );
}
