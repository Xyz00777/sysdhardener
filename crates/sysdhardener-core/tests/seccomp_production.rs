//! Production seccomp policy happy-path contracts.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert production seccomp policy contracts"
)]

use sysdhardener_core::{
    AddressFamily, CoverageQuality, EventOutcome, Fixture, FixtureTimestamp, ObservedEvent,
    SeccompMode, SeccompRequest, SourceId, derive_seccomp_from_fixture, derive_seccomp_policy,
    merge_fixtures,
};

fn event(name: &str, index: usize) -> ObservedEvent {
    ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        format!("e-{name}-{index}"),
        FixtureTimestamp::from_raw_checked(100 + i64::try_from(index).unwrap()),
        AddressFamily::Other("syscall"),
        EventOutcome::Success,
        format!("{name} family=syscall ret=0"),
    )
    .with_syscall_metadata(Some(name.to_owned()), false)
}

fn two_windows(names: &[&str]) -> Fixture {
    let a = Fixture::from_observation_with_id(
        "window-a".to_owned(),
        names.iter().enumerate().map(|(i, n)| event(n, i)).collect(),
        CoverageQuality::Complete,
        0,
        false,
    );
    let b = Fixture::from_observation_with_id(
        "window-b".to_owned(),
        names
            .iter()
            .enumerate()
            .map(|(i, n)| event(n, i + 10))
            .collect(),
        CoverageQuality::Complete,
        0,
        false,
    );
    merge_fixtures(&[a, b]).expect("merge succeeds")
}

fn groups(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

#[test]
fn allow_list_emits_native_eperm_and_sorted_groups_and_syscalls() {
    let observed = groups(&["write", "read"]);
    let selected = groups(&["@basic-io"]);
    let request = SeccompRequest {
        architecture: "x86_64",
        mode: SeccompMode::AllowList,
        groups: &selected,
        observed_syscalls: &observed,
        complete_window: true,
        syscall_set_complete: true,
        argument_decoding_complete: true,
        windows_evaluated: 2,
        dropped_events: 0,
        truncated: false,
        known_gaps: &[],
        systemd_version: 259,
    };
    let policy = derive_seccomp_policy(&request).expect("policy");
    assert_eq!(policy.mode(), SeccompMode::AllowList);
    assert_eq!(policy.filter(), "@basic-io read write");
    assert_eq!(policy.architectures(), "native");
    assert_eq!(policy.error_number(), "EPERM");
    assert_eq!(policy.windows_evaluated(), 2);
    assert_eq!(policy.groups(), &["@basic-io"]);
}

#[test]
fn deny_list_emits_inverted_groups_and_unobserved_dangerous_syscalls() {
    let fixture = two_windows(&["read", "write"]);
    let policy = derive_seccomp_from_fixture(
        &fixture,
        "x86_64",
        SeccompMode::DenyList,
        &groups(&["@privileged"]),
        262,
    )
    .expect("deny policy");
    assert_eq!(policy.mode(), SeccompMode::DenyList);
    assert!(policy.filter().starts_with("~@privileged "));
    let filter = policy.filter();
    assert!(filter.contains(" mount"));
    assert!(filter.contains(" reboot"));
    assert!(!filter.split_whitespace().any(|token| token == "read"));
    assert_eq!(policy.architectures(), "native");
    assert_eq!(policy.error_number(), "EPERM");
}

#[test]
fn fixture_derivation_accepts_aarch64_names() {
    let fixture = two_windows(&["read", "write", "openat"]);
    let policy = derive_seccomp_from_fixture(
        &fixture,
        "aarch64",
        SeccompMode::AllowList,
        &groups(&["@basic-io"]),
        259,
    )
    .expect("aarch64 allow policy");
    assert!(policy.filter().contains("openat"));
}
