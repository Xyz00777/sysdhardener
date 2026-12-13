//! Typed evidence domains and the result of the actionable-output gate.
//!
//! The gate itself lives in [`crate::evidence_gate`]; this module owns the
//! public value types that findings, projections, and reports carry.

use serde::Serialize;

use crate::fixture::CoverageQuality;
use crate::target_status::TargetStatus;

/// How the evidence for one run was acquired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ExecutionContext {
    /// The run consumed a fixture file.
    Fixture,
    /// The run spawned and observed a target process.
    LiveObserved,
    /// The run attached to an existing process.
    AttachObserved,
    /// The run observed a cgroup through eBPF.
    CgroupObserved,
}

/// The evidence family that supports an emitted directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EvidenceDomain {
    /// Socket address-family evidence.
    AddressFamilies,
    /// Capability-relevant syscall evidence.
    Capabilities,
    /// Filesystem path and write evidence.
    Filesystem,
    /// Coverage of the observed process tree.
    ProcessTree,
    /// Final status of the observed target.
    TargetStatus,
    /// Declared captured/dropped event accounting.
    EventLoss,
}

impl EvidenceDomain {
    /// Stable snake-case name used in reports and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AddressFamilies => "address_families",
            Self::Capabilities => "capabilities",
            Self::Filesystem => "filesystem",
            Self::ProcessTree => "process_tree",
            Self::TargetStatus => "target_status",
            Self::EventLoss => "event_loss",
        }
    }
}

/// Coverage of one evidence domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CoverageState {
    /// The domain was observed completely.
    Complete,
    /// The domain was observed only partially.
    Partial,
    /// The domain's coverage cannot be determined.
    Unknown,
    /// The domain is required but no evidence was supplied.
    Missing,
    /// The domain does not apply to this observation mode.
    NotApplicable,
}

impl CoverageState {
    /// Whether this state is strong enough to support actionable output.
    #[must_use]
    pub const fn is_sufficient(self) -> bool {
        matches!(self, Self::Complete | Self::NotApplicable)
    }

    /// Map the fixture/report coverage quality into an evidence state.
    #[must_use]
    pub const fn from_coverage(coverage: CoverageQuality) -> Self {
        match coverage {
            CoverageQuality::Complete => Self::Complete,
            CoverageQuality::Degraded => Self::Partial,
            CoverageQuality::Unknown => Self::Unknown,
        }
    }
}

/// The state of one evidence domain plus a stable explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvidenceDomainStatus {
    domain: EvidenceDomain,
    state: CoverageState,
    detail: &'static str,
}

impl EvidenceDomainStatus {
    pub(crate) const fn new(
        domain: EvidenceDomain,
        state: CoverageState,
        detail: &'static str,
    ) -> Self {
        Self {
            domain,
            state,
            detail,
        }
    }

    /// The evidence domain this status describes.
    #[must_use]
    pub const fn domain(&self) -> EvidenceDomain {
        self.domain
    }

    /// The observed coverage state.
    #[must_use]
    pub const fn state(&self) -> CoverageState {
        self.state
    }

    /// A stable, human-readable explanation of the state.
    #[must_use]
    pub const fn detail(&self) -> &'static str {
        self.detail
    }
}

/// Observation-mode context that cannot be derived from fixture bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceContext {
    execution_context: ExecutionContext,
    process_tree: CoverageState,
    target_status: CoverageState,
    target_outcome: TargetStatus,
}

impl EvidenceContext {
    /// A parsed fixture has no live process tree or target status.
    #[must_use]
    pub const fn fixture() -> Self {
        Self::new(CoverageState::NotApplicable, CoverageState::NotApplicable)
    }

    /// A spawned target whose final status and process tree were observed.
    #[must_use]
    pub const fn live_observed() -> Self {
        Self {
            execution_context: ExecutionContext::LiveObserved,
            process_tree: CoverageState::Complete,
            target_status: CoverageState::Complete,
            target_outcome: TargetStatus::Unknown,
        }
    }

    /// A spawned target whose observation window ended before its
    /// termination was observed.
    #[must_use]
    pub const fn live_observed_incomplete() -> Self {
        Self {
            execution_context: ExecutionContext::LiveObserved,
            process_tree: CoverageState::Partial,
            target_status: CoverageState::Unknown,
            target_outcome: TargetStatus::Unknown,
        }
    }

    /// An attached target: the existing process tree is not yet complete.
    #[must_use]
    pub const fn attach_observed() -> Self {
        Self {
            execution_context: ExecutionContext::AttachObserved,
            process_tree: CoverageState::Partial,
            target_status: CoverageState::NotApplicable,
            target_outcome: TargetStatus::NotApplicable,
        }
    }

    /// A cgroup-wide observation with no single spawned target status.
    #[must_use]
    pub const fn cgroup_observed() -> Self {
        Self {
            execution_context: ExecutionContext::CgroupObserved,
            process_tree: CoverageState::Complete,
            target_status: CoverageState::NotApplicable,
            target_outcome: TargetStatus::NotApplicable,
        }
    }

    /// Build a fixture context from explicit coverage states.
    #[must_use]
    pub const fn new(process_tree: CoverageState, target_status: CoverageState) -> Self {
        Self {
            execution_context: ExecutionContext::Fixture,
            process_tree,
            target_status,
            target_outcome: TargetStatus::NotApplicable,
        }
    }

    /// Attach the observed target's final status.
    #[must_use]
    pub const fn with_target_outcome(mut self, outcome: TargetStatus) -> Self {
        self.target_outcome = outcome;
        self
    }

    /// How this run acquired its evidence.
    #[must_use]
    pub const fn execution_context(&self) -> ExecutionContext {
        self.execution_context
    }

    /// Process-tree coverage for this observation mode.
    #[must_use]
    pub const fn process_tree(&self) -> CoverageState {
        self.process_tree
    }

    /// Target-status coverage for this observation mode.
    #[must_use]
    pub const fn target_status(&self) -> CoverageState {
        self.target_status
    }

    /// Final target status carried into the report.
    #[must_use]
    pub const fn target_outcome(&self) -> TargetStatus {
        self.target_outcome
    }
}

/// The central decision: whether configuration may be rendered as actionable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActionableOutput {
    actionable: bool,
    domains: Vec<EvidenceDomainStatus>,
}

impl ActionableOutput {
    pub(crate) const fn new(actionable: bool, domains: Vec<EvidenceDomainStatus>) -> Self {
        Self {
            actionable,
            domains,
        }
    }

    /// Whether configuration output is safe to emit.
    #[must_use]
    pub const fn is_actionable(&self) -> bool {
        self.actionable
    }

    /// Every evidence domain considered by the gate.
    #[must_use]
    pub fn domains(&self) -> &[EvidenceDomainStatus] {
        &self.domains
    }

    /// Domains whose evidence is insufficient for actionable output.
    pub fn insufficient_domains(&self) -> impl Iterator<Item = &EvidenceDomainStatus> {
        self.domains
            .iter()
            .filter(|status| !status.state.is_sufficient())
    }

    /// Whether a specific domain is sufficient.
    #[must_use]
    pub fn domain_is_sufficient(&self, domain: EvidenceDomain) -> bool {
        self.domains
            .iter()
            .find(|status| status.domain == domain)
            .is_some_and(|status| status.state.is_sufficient())
    }

    /// Stable comma-separated names of insufficient domains.
    #[must_use]
    pub fn withheld_reason(&self) -> Option<String> {
        let names: Vec<&str> = self
            .insufficient_domains()
            .map(|status| status.domain.as_str())
            .collect();
        (!names.is_empty()).then(|| names.join(", "))
    }
}
