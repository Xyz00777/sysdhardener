//! Bounded tests for the experimental, feature-gated seccomp prototype.

#![cfg(feature = "seccomp-experimental")]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the experimental prototype contract"
)]

use sysdhardener_core::seccomp_prototype::{
    ArchitectureRequest, ArgumentFilter, ExperimentalSeccompPolicy, FailurePolicy, FilterMode,
    PrototypeArchitecture, PrototypeOutcome, PrototypeRefusal, PrototypeRequest,
    evaluate_seccomp_prototype,
};

const SYSCALLS: &[&str] = &["read", "write", "exit_group"];
const GROUPS: &[&str] = &["@basic-io"];

const fn request<'a>(
    architecture: ArchitectureRequest,
    mode: FilterMode,
    syscalls: &'a [&'a str],
    groups: &'a [&'a str],
    filters: &'a [ArgumentFilter],
) -> PrototypeRequest<'a> {
    PrototypeRequest {
        architecture,
        mode,
        observed_syscalls: syscalls,
        syscall_groups: groups,
        argument_filters: filters,
        syscall_set_complete: true,
        argument_decoding_complete: true,
        complete_window: true,
        windows_evaluated: 2,
        dropped_events: 0,
        failure_policy: FailurePolicy::ErrorNumber("EPERM"),
    }
}

fn policy(request: &PrototypeRequest<'_>) -> ExperimentalSeccompPolicy {
    match evaluate_seccomp_prototype(request) {
        PrototypeOutcome::ExperimentalPolicy(policy) => policy,
        PrototypeOutcome::Refused(reason) => panic!("unexpected refusal: {reason:?}"),
    }
}

fn refusal(request: &PrototypeRequest<'_>) -> PrototypeRefusal {
    match evaluate_seccomp_prototype(request) {
        PrototypeOutcome::ExperimentalPolicy(_) => panic!("expected refusal"),
        PrototypeOutcome::Refused(reason) => reason,
    }
}

#[test]
fn partial_syscall_sets_single_windows_drops_and_incomplete_args_refuse() {
    let base = request(
        ArchitectureRequest::Supported(PrototypeArchitecture::X86_64),
        FilterMode::AllowList,
        SYSCALLS,
        GROUPS,
        &[],
    );
    let mut partial = base.clone();
    partial.syscall_set_complete = false;
    assert_eq!(refusal(&partial), PrototypeRefusal::PartialSyscallSet);

    let mut single = base.clone();
    single.windows_evaluated = 1;
    assert_eq!(refusal(&single), PrototypeRefusal::SingleWindow);

    let mut incomplete = base.clone();
    incomplete.complete_window = false;
    assert_eq!(refusal(&incomplete), PrototypeRefusal::IncompleteWindow);

    let mut dropped = base.clone();
    dropped.dropped_events = 1;
    assert_eq!(refusal(&dropped), PrototypeRefusal::DroppedEvents);

    let mut args = base.clone();
    args.argument_decoding_complete = false;
    assert_eq!(refusal(&args), PrototypeRefusal::IncompleteArgumentDecoding);

    let mut empty = base.clone();
    empty.observed_syscalls = &[];
    assert_eq!(refusal(&empty), PrototypeRefusal::EmptySyscallSet);

    let mut groups = base;
    groups.syscall_groups = &[];
    assert_eq!(refusal(&groups), PrototypeRefusal::EmptySyscallGroups);
}

#[test]
fn unknown_syscalls_groups_and_invalid_failure_policies_refuse() {
    let unknown_syscall = ["definitely_not_a_syscall"];
    assert_eq!(
        refusal(&request(
            ArchitectureRequest::Supported(PrototypeArchitecture::X86_64),
            FilterMode::AllowList,
            &unknown_syscall,
            GROUPS,
            &[],
        )),
        PrototypeRefusal::UnknownSyscall("definitely_not_a_syscall".to_owned())
    );
    let unknown_group = ["@not-a-group"];
    assert_eq!(
        refusal(&request(
            ArchitectureRequest::Supported(PrototypeArchitecture::X86_64),
            FilterMode::AllowList,
            SYSCALLS,
            &unknown_group,
            &[],
        )),
        PrototypeRefusal::UnknownSyscallGroup("@not-a-group".to_owned())
    );
    let mut bad_failure = request(
        ArchitectureRequest::Supported(PrototypeArchitecture::X86_64),
        FilterMode::AllowList,
        SYSCALLS,
        GROUPS,
        &[],
    );
    bad_failure.failure_policy = FailurePolicy::ErrorNumber("SIGSYS");
    assert_eq!(
        refusal(&bad_failure),
        PrototypeRefusal::InvalidFailurePolicy("SIGSYS")
    );
}

#[test]
fn argument_sensitive_syscalls_require_explicit_filters() {
    let observed = ["socket", "read"];
    assert_eq!(
        refusal(&request(
            ArchitectureRequest::Supported(PrototypeArchitecture::X86_64),
            FilterMode::AllowList,
            &observed,
            GROUPS,
            &[],
        )),
        PrototypeRefusal::MissingArgumentFilter("socket".to_owned())
    );
    let empty_predicate = [ArgumentFilter {
        syscall: "socket",
        predicate: "  ",
    }];
    assert_eq!(
        refusal(&request(
            ArchitectureRequest::Supported(PrototypeArchitecture::X86_64),
            FilterMode::AllowList,
            &observed,
            GROUPS,
            &empty_predicate,
        )),
        PrototypeRefusal::InvalidArgumentFilter("socket".to_owned())
    );
    let valid = [ArgumentFilter {
        syscall: "socket",
        predicate: "family == AF_INET",
    }];
    let result = policy(&request(
        ArchitectureRequest::Supported(PrototypeArchitecture::X86_64),
        FilterMode::AllowList,
        &observed,
        GROUPS,
        &valid,
    ));
    assert_eq!(result.argument_filters(), &valid);
}

#[test]
fn prototype_output_is_deterministic_and_not_emitted_by_production_pipeline() {
    let duplicated = ["write", "read", "write", "exit_group"];
    let result = policy(&request(
        ArchitectureRequest::Supported(PrototypeArchitecture::X86_64),
        FilterMode::AllowList,
        &duplicated,
        GROUPS,
        &[],
    ));
    assert_eq!(
        result.system_call_filter(),
        "@basic-io exit_group read write"
    );

    let fixture = sysdhardener_core::Fixture::from_observation(
        vec![sysdhardener_core::ObservedEvent::new(
            sysdhardener_core::SourceId::from_static("SRC-12"),
            "e1".to_owned(),
            sysdhardener_core::FixtureTimestamp::from_raw_checked(1),
            sysdhardener_core::AddressFamily::Inet,
            sysdhardener_core::EventOutcome::Success,
            "socket family=inet ret=3".to_owned(),
        )],
        sysdhardener_core::CoverageQuality::Complete,
        0,
        false,
    );
    let summary = sysdhardener_core::run_analysis_from_fixture(
        &fixture,
        sysdhardener_core::Capability::ExpectedRoot,
        &sysdhardener_core::RestrictAddressFamilies::record(),
        10,
        None,
        &[],
    )
    .expect("analysis");
    assert!(
        !summary
            .findings
            .iter()
            .any(|finding| finding.directive() == "SystemCallFilter"),
        "production pipeline must not emit SystemCallFilter"
    );
}
