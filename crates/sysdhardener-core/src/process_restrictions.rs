//! Namespace, scheduling, privilege-bit, memory, and IPC restrictions.
//!
//! Argument-sensitive evidence is classified as absent/safe (candidate),
//! used (suppressed), or unknown (unsupported/truncated arguments fail
//! closed and emit no candidate).

use crate::compatibility::{SupportStatus, VerificationStatus};
use crate::evidence::EvidenceDomain;
use crate::finding::Finding;
use crate::fixture::CoverageQuality;
use crate::observed_event::ObservedEvent;
use crate::ports::Capability;
use crate::process_arg_states::{
    memory_state, namespace_state, personality_state, realtime_state, suidsgid_state,
};
use crate::process_ipc_users::{ipc_state, private_users_state};
use crate::recommendation::{
    CompatibilityRisk, EventLoss, FindingBasis, ProvisionalStatus, ValidationProcedure,
};
use crate::source_id::SourceId;
use crate::systemd_version::{SystemdVersion, directive_introduced_in};

fn host_supports(host: Option<SystemdVersion>, directive: &str) -> bool {
    host.is_none_or(|version| {
        directive_introduced_in(directive).is_none_or(|introduced| version.major >= introduced)
    })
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

/// Derive namespace, scheduling, privilege-bit, memory, and IPC restriction
/// candidates from argument-sensitive syscall evidence.
#[must_use]
#[allow(
    clippy::too_many_lines,
    reason = "one ordered directive table keeps all argument-sensitive mappings together"
)]
pub fn derive_process_restrictions(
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
    let ipc = ipc_state(events);
    let mut findings = Vec::new();
    for (directive, state) in [
        ("RestrictNamespaces", namespace_state(events)),
        ("RestrictRealtime", realtime_state(events)),
        ("RestrictSUIDSGID", suidsgid_state(events)),
        ("LockPersonality", personality_state(events)),
        ("MemoryDenyWriteExecute", memory_state(events)),
        ("PrivateIPC", ipc),
        ("RemoveIPC", ipc),
        ("PrivateUsers", private_users_state(events)),
    ] {
        if state.allows_candidate() && host_supports(host, directive) {
            findings.push(make_finding(directive, effective_coverage, event_loss));
        }
    }
    findings
}

/// Process/memory/IPC directive names, for coverage-matrix tests.
#[must_use]
pub const fn process_restriction_directives() -> [&'static str; 8] {
    [
        "RestrictNamespaces",
        "RestrictRealtime",
        "RestrictSUIDSGID",
        "LockPersonality",
        "MemoryDenyWriteExecute",
        "PrivateIPC",
        "RemoveIPC",
        "PrivateUsers",
    ]
}
