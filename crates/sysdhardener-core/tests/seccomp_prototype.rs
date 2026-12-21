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
    PolicyLabel, PrototypeArchitecture, PrototypeOutcome, PrototypeRefusal, PrototypeRequest,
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
fn allowlist_and_denylist_produce_different_experimental_policies() {
    let allow = policy(&request(
        ArchitectureRequest::Supported(PrototypeArchitecture::X86_64),
        FilterMode::AllowList,
        SYSCALLS,
        GROUPS,
        &[],
    ));
    assert_eq!(allow.label(), PolicyLabel::ExperimentalOnly);
    assert!(!allow.is_production_emittable());
    assert_eq!(allow.system_call_architectures(), "native");
    assert_eq!(allow.system_call_error_number(), "EPERM");
    assert_eq!(allow.windows_evaluated(), 2);
    assert!(allow.system_call_filter().starts_with("@basic-io "));
    assert!(allow.system_call_filter().contains("read"));
    assert!(allow.system_call_filter().contains("write"));
    assert!(!allow.system_call_filter().contains('~'));

    let deny = policy(&request(
        ArchitectureRequest::Supported(PrototypeArchitecture::X86_64),
        FilterMode::DenyList,
        SYSCALLS,
        GROUPS,
        &[],
    ));
    assert_eq!(deny.label(), PolicyLabel::ExperimentalOnly);
    assert!(!deny.is_production_emittable());
    assert!(deny.system_call_filter().starts_with("~@basic-io "));
    assert!(deny.system_call_filter().contains("mount"));
    assert!(deny.system_call_filter().contains("reboot"));
    assert_ne!(allow.system_call_filter(), deny.system_call_filter());
}

#[test]
fn unsupported_architecture_and_arch_specific_syscalls_fail_closed() {
    let unsupported = refusal(&request(
        PrototypeArchitecture::parse("riscv64"),
        FilterMode::AllowList,
        SYSCALLS,
        GROUPS,
        &[],
    ));
    assert_eq!(
        unsupported,
        PrototypeRefusal::UnsupportedArchitecture("riscv64".to_owned())
    );

    let legacy_open = ["open"];
    let x86 = policy(&request(
        ArchitectureRequest::Supported(PrototypeArchitecture::X86_64),
        FilterMode::AllowList,
        &legacy_open,
        GROUPS,
        &[],
    ));
    assert!(x86.system_call_filter().contains("open"));
    let arm = refusal(&request(
        ArchitectureRequest::Supported(PrototypeArchitecture::Aarch64),
        FilterMode::AllowList,
        &legacy_open,
        GROUPS,
        &[],
    ));
    assert_eq!(arm, PrototypeRefusal::UnknownSyscall("open".to_owned()));

    let openat = ["openat"];
    assert!(
        policy(&request(
            ArchitectureRequest::Supported(PrototypeArchitecture::Aarch64),
            FilterMode::AllowList,
            &openat,
            GROUPS,
            &[],
        ))
        .system_call_filter()
        .contains("openat")
    );
}
