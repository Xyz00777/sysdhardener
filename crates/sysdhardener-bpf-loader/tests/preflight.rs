//! Preflight contract tests for the eBPF loader.

use sysdhardener_bpf_loader::{AvailabilityCode, PreflightInput, preflight};

const PROGRAMS: [&str; 13] = [
    "sys_enter",
    "sys_exit",
    "task_fork",
    "task_exec",
    "task_exit",
    "bind4",
    "bind6",
    "connect4",
    "connect6",
    "sendmsg4",
    "sendmsg6",
    "recvmsg4",
    "recvmsg6",
];

const fn ready(architecture: &str) -> PreflightInput<'_> {
    PreflightInput {
        architecture,
        object_readable: true,
        object_valid: true,
        programs: &PROGRAMS,
        maps: &["EVENTS", "CONTROL", "LOST"],
        cgroup_is_directory: true,
        cgroup_fs_magic: 0x6367_7270,
        effective_capabilities: (1 << 39) | (1 << 12) | (1 << 38),
    }
}

#[test]
fn preflight_refuses_unsupported_architecture_first() {
    let report = preflight(&PreflightInput {
        architecture: "riscv64",
        object_readable: false,
        ..ready("riscv64")
    });
    assert_eq!(
        report.codes(),
        vec![AvailabilityCode::ArchitectureUnsupported]
    );
}

#[test]
fn preflight_refuses_unreadable_object() {
    let report = preflight(&PreflightInput {
        object_readable: false,
        ..ready("x86_64")
    });
    assert_eq!(
        report.codes(),
        vec![AvailabilityCode::ObjectMissingOrUnreadable]
    );
}

#[test]
fn preflight_refuses_malformed_object() {
    let report = preflight(&PreflightInput {
        object_valid: false,
        ..ready("x86_64")
    });
    assert_eq!(
        report.codes(),
        vec![AvailabilityCode::ObjectInvalidOrMissingSymbols]
    );
}

#[test]
fn preflight_refuses_missing_program_or_map() {
    let report = preflight(&PreflightInput {
        programs: &["bind4"],
        maps: &[],
        ..ready("x86_64")
    });
    assert_eq!(
        report.codes(),
        vec![AvailabilityCode::ObjectInvalidOrMissingSymbols]
    );
}

#[test]
fn preflight_refuses_missing_or_non_directory_cgroup() {
    let report = preflight(&PreflightInput {
        cgroup_is_directory: false,
        ..ready("x86_64")
    });
    assert_eq!(
        report.codes(),
        vec![AvailabilityCode::CgroupMissingOrNotDirectory]
    );
}

#[test]
fn preflight_refuses_non_v2_cgroup() {
    let report = preflight(&PreflightInput {
        cgroup_fs_magic: 0,
        ..ready("x86_64")
    });
    assert_eq!(report.codes(), vec![AvailabilityCode::CgroupNotV2]);
}

#[test]
fn preflight_refuses_missing_capabilities() {
    let report = preflight(&PreflightInput {
        effective_capabilities: 0,
        ..ready("x86_64")
    });
    assert_eq!(report.codes(), vec![AvailabilityCode::PrivilegeMissing]);
}

#[test]
fn preflight_accepts_capability_triple_or_admin_and_all_pass() {
    for caps in [(1_u64 << 39) | (1_u64 << 12) | (1_u64 << 38), 1_u64 << 21] {
        let report = preflight(&PreflightInput {
            effective_capabilities: caps,
            ..ready("aarch64")
        });
        assert!(report.available);
        assert!(report.codes().is_empty());
        assert_eq!(report.checks.len(), 6);
    }
}
