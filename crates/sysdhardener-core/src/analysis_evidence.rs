//! Evidence-gate application for one analysis run.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible helpers are private to the core analysis module"
)]

use crate::evidence::{
    ActionableOutput, CoverageState, EvidenceContext, EvidenceDomain, ExecutionContext,
};
use crate::evidence_gate::{EvidenceSignals, gate_with_gaps};
use crate::finding::Finding;
use crate::fixture::{AddressFamily, Fixture};

/// Build the gate signals from the analysis evidence.
pub(crate) fn has_unknown_address_family(fixture: &Fixture) -> bool {
    fixture.events().iter().any(|event| {
        matches!(
            event.address_family(),
            AddressFamily::Other(tag) if tag != "capability" && tag != "fs" && tag != "syscall"
        )
    })
}

pub(crate) fn assess_evidence(
    fixture: &Fixture,
    finding: &Finding,
    restrictions: &crate::analysis_restrictions::RestrictionOutcome,
    context: &EvidenceContext,
    seccomp: CoverageState,
    gaps: &[&str],
) -> ActionableOutput {
    let status = match context.target_outcome() {
        crate::TargetStatus::Exited { code: 0 } => context.target_status(),
        crate::TargetStatus::NotApplicable
            if context.execution_context() != ExecutionContext::LiveObserved =>
        {
            context.target_status()
        }
        _ if context.target_status().is_sufficient() => CoverageState::Partial,
        _ => context.target_status(),
    };
    let unknown_address_family = has_unknown_address_family(fixture);
    // Absence-only kernel candidates cannot establish an independent domain
    // when the only observations came from a compromised network scope.
    let has_capability_evidence = (restrictions.has_kernel_restriction
        && !unknown_address_family
        && context.address_family_scope().is_sufficient()
        && gaps.is_empty())
        || fixture
            .events()
            .iter()
            .any(crate::capability_evidence::is_capability_event);
    gate_with_gaps(
        EvidenceSignals {
            coverage: if fixture.events().is_empty() {
                crate::CoverageQuality::Unknown
            } else {
                finding.coverage()
            },
            dropped_events: fixture.dropped_events(),
            truncated: fixture.truncated(),
            unknown_address_family,
            address_family_scope: context.address_family_scope(),
            has_capability_evidence,
            has_filesystem_evidence: restrictions.has_filesystem_evidence,
            process_tree: context.process_tree(),
            target_status: status,
            seccomp,
        },
        gaps,
        context.identity_mismatch()
            || context.identity_warning().is_some()
            || (context.expected_identity().is_some()
                && context.expected_identity() != context.target_identity()),
    )
}

/// Apply the gate's per-domain decision to every emitted finding.
pub(crate) fn apply_actionability(
    actionability: &ActionableOutput,
    finding: &mut Finding,
    capability_finding: &mut Finding,
    ambient_finding: &mut Finding,
    findings: &mut [Finding],
) {
    let network = actionability.domain_is_sufficient(EvidenceDomain::AddressFamilies);
    for candidate in [finding, capability_finding, ambient_finding]
        .into_iter()
        .chain(findings)
    {
        candidate.evidence_sufficient &= actionability.is_actionable()
            && actionability.domains().iter().any(|status| {
                status.domain() == candidate.evidence_domain()
                    && status.state() == CoverageState::Complete
            })
            && (network || !matches!(candidate.directive(), "RestrictNamespaces" | "PrivateUsers"));
    }
}

/// Emit the stable refusal diagnostic when the gate withholds settings.
pub(crate) fn warn_if_withheld(actionability: &ActionableOutput) {
    if let Some(reason) = actionability.withheld_reason() {
        tracing::warn!(
            target: "sysdhardener.analysis",
            phase = "evidence",
            actionable = actionability.is_actionable(),
            withheld_domains = %reason,
            "actionable configuration withheld: incomplete evidence"
        );
    }
}
