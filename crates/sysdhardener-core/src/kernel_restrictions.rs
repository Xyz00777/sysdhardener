//! Kernel, clock, and hostname restriction recommendations.
//!
//! These directives are derived only from their corresponding
//! capability-syscall events (never from network or filesystem activity).
//! Absence is only a candidate when effective observation coverage is
//! complete and no event loss is declared.

use crate::capability::LinuxCapability;
use crate::compatibility::{SupportStatus, VerificationStatus};
use crate::evidence::EvidenceDomain;
use crate::finding::Finding;
use crate::fixture::{AddressFamily, CoverageQuality, EventOutcome};
use crate::observed_event::ObservedEvent;
use crate::ports::Capability;
use crate::recommendation::{
    CompatibilityRisk, EventLoss, FindingBasis, ProvisionalStatus, ValidationProcedure,
};
use crate::source_id::SourceId;
use crate::systemd_version::{SystemdVersion, directive_introduced_in};

/// Syscalls that exercise module loading/unloading.
const MODULE_SYSCALLS: &[&str] = &["init_module", "finit_module", "delete_module"];
/// Syscalls that access the kernel log buffer.
const KERNEL_LOG_SYSCALLS: &[&str] = &["syslog", "klogctl"];
/// Syscalls that change the system clock.
const CLOCK_SYSCALLS: &[&str] = &[
    "settimeofday",
    "clock_settime",
    "adjtimex",
    "clock_adjtime",
    "stime",
];
/// Syscalls that change the hostname or domain name.
const HOSTNAME_SYSCALLS: &[&str] = &["sethostname", "setdomainname"];

const KERNEL_DIRECTIVES: [(&str, &[&str]); 4] = [
    ("ProtectKernelModules", MODULE_SYSCALLS),
    ("ProtectKernelLogs", KERNEL_LOG_SYSCALLS),
    ("ProtectClock", CLOCK_SYSCALLS),
    ("ProtectHostname", HOSTNAME_SYSCALLS),
];

fn active_capability_syscall(event: &ObservedEvent) -> Option<&str> {
    if event.address_family() != AddressFamily::Other("capability") {
        return None;
    }
    if matches!(
        event.outcome(),
        EventOutcome::Error | EventOutcome::Interrupted
    ) {
        return None;
    }
    event.args().split(' ').next()
}

fn make_finding(
    directive: &'static str,
    coverage: CoverageQuality,
    event_loss: EventLoss,
) -> Finding {
    Finding {
        directive,
        basis: FindingBasis::Observation {
            observed: Vec::new(),
        },
        observed_families: Vec::new(),
        recommended_families: Vec::new(),
        not_observed_families: Vec::new(),
        recommended_capabilities: Vec::new(),
        systemd_compatibility: crate::compatibility::SystemdCompatibility::Supported,
        evidence_domain: EvidenceDomain::Capabilities,
        evidence_sufficient: coverage == CoverageQuality::Complete && !event_loss.has_loss(),
        recommended_value: Some("yes".to_owned()),
        provisional: ProvisionalStatus::Provisional,
        coverage,
        event_loss,
        contradiction_conditions: Vec::new(),
        compatibility_risk: CompatibilityRisk {
            support: SupportStatus::Supported,
            verification: VerificationStatus::Unverified,
            source_ref: SourceId::from_static("SRC-01"),
        },
        validation_procedure: ValidationProcedure::ConfirmNoOutOfSetUse,
        source_ids: vec![SourceId::from_static("SRC-01")],
        aggregate_keys: Vec::new(),
    }
}

fn host_supports(host: Option<SystemdVersion>, directive: &str) -> bool {
    host.is_none_or(|version| {
        directive_introduced_in(directive).is_none_or(|introduced| version.major >= introduced)
    })
}

/// Derive kernel, clock, and hostname restriction candidates from observed
/// capability syscall events.
///
/// Returns no findings when effective coverage is not complete or event loss
/// was declared, so absence never becomes a candidate from incomplete
/// observation. Each directive is version-gated against `host`.
#[must_use]
pub fn derive_kernel_restrictions(
    events: &[ObservedEvent],
    capability: Capability,
    coverage: CoverageQuality,
    event_loss: EventLoss,
    host: Option<SystemdVersion>,
) -> Vec<Finding> {
    let effective_coverage = crate::combine_visibility(capability, coverage);
    if effective_coverage != CoverageQuality::Complete || event_loss.has_loss() {
        return Vec::new();
    }
    let mut observed: Vec<&str> = events
        .iter()
        .filter_map(active_capability_syscall)
        .collect();
    observed.sort_unstable();
    observed.dedup();

    let mut findings = Vec::new();
    for (directive, syscalls) in KERNEL_DIRECTIVES {
        if !host_supports(host, directive) {
            continue;
        }
        if syscalls.iter().any(|syscall| observed.contains(syscall)) {
            continue;
        }
        findings.push(make_finding(directive, effective_coverage, event_loss));
    }
    findings
}

/// Kernel/clock/hostname directive names, for coverage-matrix tests.
#[must_use]
pub const fn kernel_restriction_directives() -> [&'static str; 4] {
    [
        "ProtectKernelModules",
        "ProtectKernelLogs",
        "ProtectClock",
        "ProtectHostname",
    ]
}

/// Capability that gates the module syscalls; kept as a compile-time link to
/// the capability registry so the mapping cannot silently drift.
const _: LinuxCapability = LinuxCapability::SysModule;
