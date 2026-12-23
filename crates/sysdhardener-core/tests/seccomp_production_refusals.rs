//! Production seccomp fail-closed refusal contracts.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert seccomp refusal contracts"
)]

use sysdhardener_core::{
    AddressFamily, CoverageQuality, EventOutcome, Fixture, FixtureTimestamp, ObservedEvent,
    SeccompMode, SeccompRefusal, SourceId, derive_seccomp_from_fixture, merge_fixtures,
};

fn event(name: &str, index: usize, args_unknown: bool) -> ObservedEvent {
    ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        format!("e-{name}-{index}"),
        FixtureTimestamp::from_raw_checked(100 + i64::try_from(index).unwrap()),
        AddressFamily::Other("syscall"),
        EventOutcome::Success,
        format!("{name} family=syscall ret=0"),
    )
    .with_syscall_metadata(Some(name.to_owned()), args_unknown)
}

fn window(
    id: &str,
    names: &[&str],
    coverage: CoverageQuality,
    dropped: u32,
    truncated: bool,
    gaps: Vec<&str>,
) -> Fixture {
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
    Fixture::from_observation_with_id(id.to_owned(), events, coverage, dropped, truncated)
        .with_known_gaps(gaps.into_iter().map(ToOwned::to_owned).collect())
}

fn groups(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

#[test]
fn refuses_single_window_and_incomplete_evidence() {
    let single = window(
        "one",
        &["read"],
        CoverageQuality::Complete,
        0,
        false,
        vec![],
    );
    assert_eq!(
        derive_seccomp_from_fixture(
            &single,
            "x86_64",
            SeccompMode::AllowList,
            &groups(&["@basic-io"]),
            259
        ),
        Err(SeccompRefusal::SingleWindow)
    );
    let degraded = two_window_degraded();
    assert_eq!(
        derive_seccomp_from_fixture(
            &degraded,
            "x86_64",
            SeccompMode::AllowList,
            &groups(&["@basic-io"]),
            259
        ),
        Err(SeccompRefusal::IncompleteWindow)
    );
    let dropped = {
        let a = window("a", &["read"], CoverageQuality::Complete, 1, false, vec![]);
        let b = window("b", &["read"], CoverageQuality::Complete, 0, false, vec![]);
        merge_fixtures(&[a, b]).expect("merge")
    };
    assert_eq!(
        derive_seccomp_from_fixture(
            &dropped,
            "x86_64",
            SeccompMode::AllowList,
            &groups(&["@basic-io"]),
            259
        ),
        Err(SeccompRefusal::DroppedEvents)
    );
    let truncated = {
        let a = window("a", &["read"], CoverageQuality::Complete, 0, true, vec![]);
        let b = window("b", &["read"], CoverageQuality::Complete, 0, false, vec![]);
        merge_fixtures(&[a, b]).expect("merge")
    };
    assert_eq!(
        derive_seccomp_from_fixture(
            &truncated,
            "x86_64",
            SeccompMode::AllowList,
            &groups(&["@basic-io"]),
            259
        ),
        Err(SeccompRefusal::DroppedEvents)
    );
    let gaps = {
        let a = window(
            "a",
            &["read"],
            CoverageQuality::Complete,
            0,
            false,
            vec!["getpeername"],
        );
        let b = window("b", &["read"], CoverageQuality::Complete, 0, false, vec![]);
        merge_fixtures(&[a, b]).expect("merge")
    };
    assert_eq!(
        derive_seccomp_from_fixture(
            &gaps,
            "x86_64",
            SeccompMode::AllowList,
            &groups(&["@basic-io"]),
            259
        ),
        Err(SeccompRefusal::KnownObservationGaps)
    );
}

fn two_window_degraded() -> Fixture {
    let a = window("a", &["read"], CoverageQuality::Degraded, 0, false, vec![]);
    let b = window("b", &["read"], CoverageQuality::Complete, 0, false, vec![]);
    merge_fixtures(&[a, b]).expect("merge")
}

#[test]
fn refuses_missing_syscall_metadata_and_unknown_arguments() {
    let a = Fixture::from_observation_with_id(
        "a".to_owned(),
        vec![ObservedEvent::new(
            SourceId::from_static("SRC-12"),
            "e-a".to_owned(),
            FixtureTimestamp::from_raw_checked(1),
            AddressFamily::Other("syscall"),
            EventOutcome::Success,
            "read".to_owned(),
        )],
        CoverageQuality::Complete,
        0,
        false,
    );
    let b = window("b", &["read"], CoverageQuality::Complete, 0, false, vec![]);
    let missing = merge_fixtures(&[a, b]).expect("merge");
    assert_eq!(
        derive_seccomp_from_fixture(
            &missing,
            "x86_64",
            SeccompMode::AllowList,
            &groups(&["@basic-io"]),
            259
        ),
        Err(SeccompRefusal::PartialSyscallSet)
    );
    let unknown = Fixture::from_observation_with_id(
        "a".to_owned(),
        vec![event("read", 0, true)],
        CoverageQuality::Complete,
        0,
        false,
    );
    let unknown_b = window("b", &["read"], CoverageQuality::Complete, 0, false, vec![]);
    let fixture = merge_fixtures(&[unknown, unknown_b]).expect("merge");
    assert_eq!(
        derive_seccomp_from_fixture(
            &fixture,
            "x86_64",
            SeccompMode::AllowList,
            &groups(&["@basic-io"]),
            259
        ),
        Err(SeccompRefusal::IncompleteArgumentDecoding)
    );
}
