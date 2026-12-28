//! Production seccomp policy derivation.
//!
//! Derives `SystemCallFilter=`, `SystemCallArchitectures=native`, and
//! `SystemCallErrorNumber=EPERM` from complete structured syscall evidence for
//! both allow-list and deny-list modes, with typed fail-closed refusals.

use crate::fixture::Fixture;

mod automatic;
#[allow(
    clippy::redundant_pub_crate,
    reason = "internal gate shared by sibling analysis modules"
)]
pub(super) use automatic::automatic_policy;

pub use crate::seccomp_production_model::{
    SeccompMode, SeccompPolicy, SeccompRefusal, SeccompRequest,
};

const SYSTEMD_GROUPS: &str = include_str!("seccomp_group_members.txt");
const DANGEROUS_SYSCALLS: &[&str] = &[
    "bpf",
    "chroot",
    "delete_module",
    "finit_module",
    "init_module",
    "kexec_file_load",
    "kexec_load",
    "mount",
    "pivot_root",
    "ptrace",
    "reboot",
    "setns",
    "swapoff",
    "swapon",
    "syslog",
    "umount2",
    "unshare",
    "userfaultfd",
];
const ARGUMENT_SENSITIVE: &[&str] = &[
    "clone", "clone3", "fcntl", "ioctl", "mmap", "mprotect", "prctl", "seccomp", "setns", "socket",
    "unshare",
];
const SUPPORTED_SYSTEMD_MAJORS: &[u32] = &[259, 262];

fn group_members(group: &str) -> Option<&'static str> {
    SYSTEMD_GROUPS.lines().find_map(|line| {
        line.strip_prefix(group)
            .and_then(|rest| rest.starts_with(' ').then_some(rest.trim()))
    })
}

fn group_contains(group: &str, syscall: &str) -> bool {
    group_members(group)
        .is_some_and(|members| members.split_whitespace().any(|name| name == syscall))
}

/// Derive a production seccomp policy or return a typed fail-closed refusal.
pub fn derive_seccomp_policy(
    request: &SeccompRequest<'_>,
) -> Result<SeccompPolicy, SeccompRefusal> {
    derive(request, false)
}

fn derive(request: &SeccompRequest<'_>, automatic: bool) -> Result<SeccompPolicy, SeccompRefusal> {
    if !matches!(request.architecture, "x86_64" | "aarch64") {
        return Err(SeccompRefusal::UnsupportedArchitecture(
            request.architecture.to_owned(),
        ));
    }
    if !SUPPORTED_SYSTEMD_MAJORS.contains(&request.systemd_version) {
        return Err(SeccompRefusal::UnsupportedSystemdVersion(
            request.systemd_version,
        ));
    }
    if !request.complete_window {
        return Err(SeccompRefusal::IncompleteWindow);
    }
    if request.dropped_events > 0 || request.truncated {
        return Err(SeccompRefusal::DroppedEvents);
    }
    if !request.known_gaps.is_empty() {
        return Err(SeccompRefusal::KnownObservationGaps);
    }
    if request.windows_evaluated < 2 {
        return Err(SeccompRefusal::SingleWindow);
    }
    if !request.syscall_set_complete {
        return Err(SeccompRefusal::PartialSyscallSet);
    }
    if !request.argument_decoding_complete {
        return Err(SeccompRefusal::IncompleteArgumentDecoding);
    }
    if request.observed_syscalls.is_empty() {
        return Err(SeccompRefusal::EmptySyscallSet);
    }
    if !automatic && request.groups.is_empty() {
        return Err(SeccompRefusal::EmptySyscallGroups);
    }
    for group in request.groups {
        if group_members(group).is_none() {
            return Err(SeccompRefusal::UnknownSyscallGroup(group.clone()));
        }
    }
    for syscall in request.observed_syscalls {
        if syscall.is_empty() || !crate::syscall_known_for_arch(request.architecture, syscall) {
            return Err(SeccompRefusal::UnknownSyscall(syscall.clone()));
        }
    }
    let mut observed: Vec<String> = request.observed_syscalls.to_vec();
    observed.sort_unstable();
    observed.dedup();
    let mut groups: Vec<String> = request.groups.to_vec();
    groups.sort_unstable();
    groups.dedup();
    let filter = match request.mode {
        SeccompMode::AllowList => {
            if let Some(sensitive) = observed
                .iter()
                .find(|name| ARGUMENT_SENSITIVE.contains(&name.as_str()))
            {
                return Err(SeccompRefusal::ArgumentPredicateNotEmittable(
                    sensitive.clone(),
                ));
            }
            groups
                .iter()
                .chain(observed.iter())
                .cloned()
                .collect::<Vec<_>>()
                .join(" ")
        }
        SeccompMode::DenyList => {
            for group in &groups {
                if let Some(syscall) = observed.iter().find(|name| group_contains(group, name)) {
                    return Err(SeccompRefusal::DenyGroupOverlap {
                        group: group.clone(),
                        syscall: syscall.clone(),
                    });
                }
            }
            let dangerous = DANGEROUS_SYSCALLS.iter().filter(|name| {
                crate::syscall_known_for_arch(request.architecture, name)
                    && !observed.iter().any(|seen| seen == *name)
            });
            let tokens: Vec<String> = groups
                .iter()
                .cloned()
                .chain(dangerous.map(|n| (*n).to_owned()))
                .collect();
            if tokens.is_empty() {
                return Err(SeccompRefusal::EmptySyscallSet);
            }
            format!("~{}", tokens.join(" "))
        }
    };
    Ok(SeccompPolicy {
        mode: request.mode,
        filter,
        groups,
        windows_evaluated: request.windows_evaluated,
    })
}

/// Derive a production seccomp policy from a parsed fixture.
///
/// Requires structured `syscall` metadata on every event and at least two
/// merged windows. Missing metadata is treated as a partial syscall set.
///
/// # Errors
/// Returns the same typed refusals as [`derive_seccomp_policy`].
pub fn derive_seccomp_from_fixture(
    fixture: &Fixture,
    architecture: &str,
    mode: SeccompMode,
    groups: &[String],
    systemd_version: u32,
) -> Result<SeccompPolicy, SeccompRefusal> {
    from_fixture(fixture, architecture, mode, groups, systemd_version, false)
}

fn from_fixture(
    fixture: &Fixture,
    architecture: &str,
    mode: SeccompMode,
    groups: &[String],
    systemd_version: u32,
    automatic: bool,
) -> Result<SeccompPolicy, SeccompRefusal> {
    if fixture
        .capture_architecture()
        .is_some_and(|arch| arch != architecture)
    {
        return Err(SeccompRefusal::UnsupportedArchitecture(
            architecture.to_owned(),
        ));
    }
    let mut observed: Vec<String> = Vec::new();
    let mut complete = true;
    let mut args_complete = true;
    for event in fixture.events() {
        match event.syscall() {
            Some(name) => observed.push(name.to_owned()),
            None => complete = false,
        }
        args_complete &= !event.args_unknown();
    }
    derive(
        &SeccompRequest {
            architecture,
            mode,
            groups,
            observed_syscalls: &observed,
            complete_window: fixture.coverage() == crate::CoverageQuality::Complete,
            syscall_set_complete: complete,
            argument_decoding_complete: args_complete,
            windows_evaluated: fixture.windows_evaluated(),
            dropped_events: fixture.dropped_events(),
            truncated: fixture.truncated(),
            known_gaps: fixture.known_gaps(),
            systemd_version,
        },
        automatic,
    )
}
