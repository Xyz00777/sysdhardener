//! The single actionable-output gate.
//!
//! Findings, projections, and sinks consume the recorded decision; they do
//! not independently decide whether evidence is sufficient.

use crate::evidence::{ActionableOutput, CoverageState, EvidenceDomain, EvidenceDomainStatus};
use crate::fixture::CoverageQuality;

/// Inputs to the central actionable-output gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent evidence-presence flags are the gate's explicit input contract"
)]
pub struct EvidenceSignals {
    /// Effective observation coverage (visibility composed with wire coverage).
    pub coverage: CoverageQuality,
    /// Declared dropped events.
    pub dropped_events: u32,
    /// Whether a capture budget truncated the observation window.
    pub truncated: bool,
    /// Whether an address family outside the modeled set was observed.
    pub unknown_address_family: bool,
    /// Whether the observer mode covers the complete address-family scope.
    pub address_family_scope: CoverageState,
    /// Whether capability evidence was present.
    pub has_capability_evidence: bool,
    /// Whether filesystem evidence was present.
    pub has_filesystem_evidence: bool,
    /// Coverage of the observed process tree.
    pub process_tree: CoverageState,
    /// Final target-status evidence.
    pub target_status: CoverageState,
    /// Seccomp evidence state (`NotApplicable` unless seccomp mode requested).
    pub seccomp: CoverageState,
}

const fn coverage_detail(coverage: CoverageQuality) -> &'static str {
    match coverage {
        CoverageQuality::Complete => "observation coverage complete",
        CoverageQuality::Degraded => "observation coverage degraded",
        CoverageQuality::Unknown => "observation coverage unknown",
    }
}

const fn optional_domain(
    domain: EvidenceDomain,
    present: bool,
    coverage: CoverageQuality,
) -> EvidenceDomainStatus {
    if present {
        EvidenceDomainStatus::new(
            domain,
            CoverageState::from_coverage(coverage),
            coverage_detail(coverage),
        )
    } else {
        EvidenceDomainStatus::new(
            domain,
            CoverageState::NotApplicable,
            "no directive from this domain was emitted",
        )
    }
}

const fn address_domain(signals: EvidenceSignals) -> EvidenceDomainStatus {
    if signals.unknown_address_family {
        EvidenceDomainStatus::new(
            EvidenceDomain::AddressFamilies,
            CoverageState::Partial,
            "an address family outside the modeled set was observed",
        )
    } else if !signals.address_family_scope.is_sufficient() {
        EvidenceDomainStatus::new(
            EvidenceDomain::AddressFamilies,
            CoverageState::Partial,
            "observer mode does not cover the complete address-family scope",
        )
    } else {
        EvidenceDomainStatus::new(
            EvidenceDomain::AddressFamilies,
            CoverageState::from_coverage(signals.coverage),
            coverage_detail(signals.coverage),
        )
    }
}

const fn event_loss_domain(dropped_events: u32, truncated: bool) -> EvidenceDomainStatus {
    if dropped_events > 0 {
        EvidenceDomainStatus::new(
            EvidenceDomain::EventLoss,
            CoverageState::Partial,
            "events were dropped during observation",
        )
    } else if truncated {
        EvidenceDomainStatus::new(
            EvidenceDomain::EventLoss,
            CoverageState::Partial,
            "a capture budget truncated the observation window",
        )
    } else {
        EvidenceDomainStatus::new(
            EvidenceDomain::EventLoss,
            CoverageState::Complete,
            "no events were reported dropped",
        )
    }
}

const fn process_tree_detail(state: CoverageState) -> &'static str {
    match state {
        CoverageState::Complete => "process-tree observation complete",
        CoverageState::Partial => "process-tree observation incomplete",
        CoverageState::Unknown => "process-tree coverage unknown",
        CoverageState::Missing => "process-tree evidence missing",
        CoverageState::NotApplicable => "no live process tree applies",
    }
}

const fn seccomp_detail(state: CoverageState) -> &'static str {
    match state {
        CoverageState::Complete => "seccomp evidence complete",
        CoverageState::Partial => "seccomp evidence incomplete",
        CoverageState::Unknown => "seccomp evidence unknown",
        CoverageState::Missing => "seccomp evidence missing",
        CoverageState::NotApplicable => "no seccomp directive was emitted",
    }
}

const fn target_status_detail(state: CoverageState) -> &'static str {
    match state {
        CoverageState::Complete => "target status observed",
        CoverageState::Partial => "target status incomplete",
        CoverageState::Unknown => "target status unknown",
        CoverageState::Missing => "target status missing",
        CoverageState::NotApplicable => "no spawned target applies",
    }
}

/// Decide whether actionable configuration output is permitted.
///
/// The analysis seam applies the returned per-domain sufficiency to every
/// finding and replaces actionable settings with the warning-only view when
/// this result is not actionable.
#[must_use]
pub fn gate_actionable_output(signals: EvidenceSignals) -> ActionableOutput {
    gate_with_gaps(signals, &[], false)
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "internal gate shared by sibling analysis modules"
)]
pub(super) fn gate_with_gaps(
    signals: EvidenceSignals,
    gaps: &[&str],
    identity_problem: bool,
) -> ActionableOutput {
    let mut domains = vec![
        address_domain(signals),
        optional_domain(
            EvidenceDomain::Capabilities,
            signals.has_capability_evidence,
            signals.coverage,
        ),
        optional_domain(
            EvidenceDomain::Filesystem,
            signals.has_filesystem_evidence,
            signals.coverage,
        ),
        EvidenceDomainStatus::new(
            EvidenceDomain::ProcessTree,
            signals.process_tree,
            process_tree_detail(signals.process_tree),
        ),
        EvidenceDomainStatus::new(
            EvidenceDomain::TargetStatus,
            signals.target_status,
            target_status_detail(signals.target_status),
        ),
        event_loss_domain(signals.dropped_events, signals.truncated),
        EvidenceDomainStatus::new(
            EvidenceDomain::Syscalls,
            signals.seccomp,
            seccomp_detail(signals.seccomp),
        ),
    ];
    let mut block = |domain, detail| {
        if let Some(status) = domains.iter_mut().find(|status| status.domain() == domain) {
            *status = EvidenceDomainStatus::new(domain, CoverageState::Partial, detail);
        }
    };
    if identity_problem {
        block(EvidenceDomain::TargetStatus, "target identity not verified");
    }
    for gap in gaps {
        match *gap {
            "getpeername" | "getsockname" | "socketpair" => {
                block(EvidenceDomain::AddressFamilies, "socket observation gap");
            }
            "setpriority" => block(EvidenceDomain::Capabilities, "capability observation gap"),
            _ => block(EvidenceDomain::Syscalls, "unscoped observation gap"),
        }
    }
    let global = signals.coverage == CoverageQuality::Complete
        && domains.iter().all(|status| {
            matches!(
                status.domain(),
                EvidenceDomain::AddressFamilies
                    | EvidenceDomain::Capabilities
                    | EvidenceDomain::Filesystem
            ) || status.state().is_sufficient()
        });
    let actionable = global
        && domains.iter().any(|status| {
            matches!(
                status.domain(),
                EvidenceDomain::AddressFamilies
                    | EvidenceDomain::Capabilities
                    | EvidenceDomain::Filesystem
                    | EvidenceDomain::Syscalls
            ) && status.state() == CoverageState::Complete
        });
    ActionableOutput::new(actionable, domains)
}
