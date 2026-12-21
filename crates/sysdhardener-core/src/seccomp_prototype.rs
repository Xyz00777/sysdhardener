//! Experimental seccomp evaluation prototype.
//!
//! **Experimental only.** This module is feature-gated behind
//! `seccomp-experimental`, is never wired into the production recommendation
//! pipeline or output projections, and always returns a policy labeled
//! `ExperimentalOnly` with `production_emission = false`. It exists to
//! evaluate allow-list vs deny-list safety; see `docs/seccomp-evaluation.md`.

use crate::seccomp_prototype_tables as tables;

pub use crate::seccomp_prototype_model::{
    ArchitectureRequest, ArgumentFilter, ExperimentalSeccompPolicy, FailurePolicy, FilterMode,
    PolicyLabel, PrototypeArchitecture, PrototypeOutcome, PrototypeRefusal, PrototypeRequest,
};

fn validate_request(
    request: &PrototypeRequest<'_>,
) -> Result<PrototypeArchitecture, PrototypeRefusal> {
    let architecture = match &request.architecture {
        ArchitectureRequest::Supported(arch) => *arch,
        ArchitectureRequest::Unsupported(name) => {
            return Err(PrototypeRefusal::UnsupportedArchitecture(name.clone()));
        }
    };
    if !request.complete_window {
        return Err(PrototypeRefusal::IncompleteWindow);
    }
    if request.dropped_events > 0 {
        return Err(PrototypeRefusal::DroppedEvents);
    }
    if request.windows_evaluated < 2 {
        return Err(PrototypeRefusal::SingleWindow);
    }
    if !request.syscall_set_complete {
        return Err(PrototypeRefusal::PartialSyscallSet);
    }
    if !request.argument_decoding_complete {
        return Err(PrototypeRefusal::IncompleteArgumentDecoding);
    }
    if request.observed_syscalls.is_empty() {
        return Err(PrototypeRefusal::EmptySyscallSet);
    }
    if request.syscall_groups.is_empty() {
        return Err(PrototypeRefusal::EmptySyscallGroups);
    }
    Ok(architecture)
}

fn validate_failure_policy(policy: FailurePolicy) -> Result<&'static str, PrototypeRefusal> {
    match policy {
        FailurePolicy::ErrorNumber("EPERM") => Ok("EPERM"),
        FailurePolicy::ErrorNumber("ENOSYS") => Ok("ENOSYS"),
        FailurePolicy::ErrorNumber(other) => Err(PrototypeRefusal::InvalidFailurePolicy(other)),
    }
}

fn validate_syscalls(
    arch: PrototypeArchitecture,
    observed: &[&str],
) -> Result<Vec<String>, PrototypeRefusal> {
    let mut unique = Vec::new();
    for syscall in observed {
        if !tables::syscall_known_for_arch(arch.as_str(), syscall) {
            return Err(PrototypeRefusal::UnknownSyscall((*syscall).to_owned()));
        }
        if !unique.iter().any(|existing| existing == syscall) {
            unique.push(*syscall);
        }
    }
    unique.sort_unstable();
    Ok(unique.into_iter().map(ToOwned::to_owned).collect())
}

fn validate_groups(groups: &[&str]) -> Result<Vec<String>, PrototypeRefusal> {
    let mut valid = Vec::new();
    for group in groups {
        if !tables::SYSTEMD_GROUPS.contains(group) {
            return Err(PrototypeRefusal::UnknownSyscallGroup((*group).to_owned()));
        }
        if !valid.iter().any(|existing| existing == group) {
            valid.push(*group);
        }
    }
    valid.sort_unstable();
    Ok(valid.into_iter().map(ToOwned::to_owned).collect())
}

fn validate_argument_filters(
    observed: &[String],
    filters: &[ArgumentFilter],
) -> Result<Vec<ArgumentFilter>, PrototypeRefusal> {
    for filter in filters {
        if filter.predicate.trim().is_empty() {
            return Err(PrototypeRefusal::InvalidArgumentFilter(
                filter.syscall.to_owned(),
            ));
        }
    }
    for syscall in observed {
        if tables::ARGUMENT_SENSITIVE_SYSCALLS.contains(&syscall.as_str())
            && !filters
                .iter()
                .any(|filter| filter.syscall == syscall && !filter.predicate.trim().is_empty())
        {
            return Err(PrototypeRefusal::MissingArgumentFilter(syscall.clone()));
        }
    }
    Ok(filters.to_vec())
}

fn build_filter_value(
    arch: PrototypeArchitecture,
    mode: FilterMode,
    observed: &[String],
    groups: &[String],
) -> String {
    let tokens: Vec<String> = if mode == FilterMode::AllowList {
        groups
            .iter()
            .cloned()
            .chain(observed.iter().cloned())
            .collect()
    } else {
        let mut deny: Vec<&str> = tables::DANGEROUS_SYSCALLS
            .iter()
            .copied()
            .filter(|syscall| {
                tables::syscall_known_for_arch(arch.as_str(), syscall)
                    && !observed.iter().any(|seen| seen == syscall)
            })
            .collect();
        deny.sort_unstable();
        groups
            .iter()
            .cloned()
            .chain(deny.into_iter().map(str::to_owned))
            .collect()
    };
    if mode == FilterMode::DenyList {
        format!("~{}", tokens.join(" "))
    } else {
        tokens.join(" ")
    }
}

/// Evaluate an experimental seccomp prototype policy. All successful results
/// are labeled `ExperimentalOnly` and are never production-emittable.
#[must_use]
pub fn evaluate_seccomp_prototype(request: &PrototypeRequest<'_>) -> PrototypeOutcome {
    let result = (|| -> Result<ExperimentalSeccompPolicy, PrototypeRefusal> {
        let arch = validate_request(request)?;
        let error_number = validate_failure_policy(request.failure_policy)?;
        let observed = validate_syscalls(arch, request.observed_syscalls)?;
        let groups = validate_groups(request.syscall_groups)?;
        let filters = validate_argument_filters(&observed, request.argument_filters)?;
        let value = build_filter_value(arch, request.mode, &observed, &groups);
        Ok(ExperimentalSeccompPolicy {
            label: PolicyLabel::ExperimentalOnly,
            architecture: arch,
            mode: request.mode,
            system_call_filter: value,
            system_call_architectures: "native",
            system_call_error_number: error_number,
            syscall_groups: groups,
            argument_filters: filters,
            windows_evaluated: request.windows_evaluated,
            production_emission: false,
        })
    })();
    match result {
        Ok(policy) => PrototypeOutcome::ExperimentalPolicy(policy),
        Err(refusal) => PrototypeOutcome::Refused(refusal),
    }
}
