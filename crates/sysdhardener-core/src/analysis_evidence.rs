//! Evidence-gate application for one analysis run.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible helpers are private to the core analysis module"
)]

use crate::evidence::{ActionableOutput, EvidenceContext};
use crate::evidence_gate::{EvidenceSignals, gate_actionable_output};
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
    has_capability_evidence: bool,
    has_filesystem_evidence: bool,
    context: &EvidenceContext,
    seccomp: crate::evidence::CoverageState,
) -> ActionableOutput {
    gate_actionable_output(EvidenceSignals {
        coverage: finding.coverage(),
        dropped_events: fixture.dropped_events(),
        truncated: fixture.truncated(),
        unknown_address_family: has_unknown_address_family(fixture),
        address_family_scope: context.address_family_scope(),
        has_capability_evidence,
        has_filesystem_evidence,
        process_tree: context.process_tree(),
        target_status: context.target_status(),
        seccomp,
    })
}

/// Apply the gate's per-domain decision to every emitted finding.
pub(crate) fn apply_actionability(
    actionability: &ActionableOutput,
    finding: &mut Finding,
    capability_finding: &mut Finding,
    ambient_finding: &mut Finding,
    findings: &mut [Finding],
) {
    for candidate in [finding, capability_finding, ambient_finding] {
        candidate.evidence_sufficient =
            actionability.domain_is_sufficient(candidate.evidence_domain());
    }
    for candidate in findings {
        candidate.evidence_sufficient =
            actionability.domain_is_sufficient(candidate.evidence_domain());
    }
}

/// Emit the stable refusal diagnostic when the gate withholds settings.
pub(crate) fn warn_if_withheld(actionability: &ActionableOutput) {
    if let Some(reason) = actionability.withheld_reason() {
        tracing::warn!(
            target: "sysdhardener.analysis",
            phase = "evidence",
            actionable = false,
            withheld_domains = %reason,
            "actionable configuration withheld: incomplete evidence"
        );
    }
}
