//! Observation-mode evidence context (process tree, target status, identity).

use crate::evidence::{CoverageState, ExecutionContext};
use crate::identity::ProcessIdentity;
use crate::target_status::TargetStatus;

/// Observation-mode context that cannot be derived from fixture bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceContext {
    execution_context: ExecutionContext,
    process_tree: CoverageState,
    target_status: CoverageState,
    target_outcome: TargetStatus,
    address_family_scope: CoverageState,
    target_identity: Option<ProcessIdentity>,
    expected_identity: Option<ProcessIdentity>,
    identity_mismatch: bool,
    identity_warning: Option<&'static str>,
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
            address_family_scope: CoverageState::Complete,
            target_identity: None,
            expected_identity: None,
            identity_mismatch: false,
            identity_warning: None,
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
            address_family_scope: CoverageState::Complete,
            target_identity: None,
            expected_identity: None,
            identity_mismatch: false,
            identity_warning: None,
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
            address_family_scope: CoverageState::Complete,
            target_identity: None,
            expected_identity: None,
            identity_mismatch: false,
            identity_warning: None,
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
            address_family_scope: CoverageState::Partial,
            target_identity: None,
            expected_identity: None,
            identity_mismatch: false,
            identity_warning: None,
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
            address_family_scope: CoverageState::Complete,
            target_identity: None,
            expected_identity: None,
            identity_mismatch: false,
            identity_warning: None,
        }
    }

    /// Attach the observed target's final status.
    #[must_use]
    pub const fn with_target_outcome(mut self, outcome: TargetStatus) -> Self {
        self.target_outcome = outcome;
        self
    }

    /// Override the process-tree coverage state from the observer.
    #[must_use]
    pub const fn with_process_tree(mut self, coverage: CoverageState) -> Self {
        self.process_tree = coverage;
        self
    }

    /// Attach the observed and expected process identity assessment.
    #[must_use]
    pub fn with_identity(
        mut self,
        target_identity: Option<ProcessIdentity>,
        expected_identity: Option<ProcessIdentity>,
        identity_mismatch: bool,
        identity_warning: Option<&'static str>,
    ) -> Self {
        self.target_identity = target_identity;
        self.expected_identity = expected_identity;
        self.identity_mismatch = identity_mismatch;
        self.identity_warning = identity_warning;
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

    /// Whether this observation mode covers the full address-family scope
    /// needed for actionable `RestrictAddressFamilies=` output. The
    /// current cgroup/eBPF mode reports `Partial` until its family scope
    /// and loss accounting are complete.
    #[must_use]
    pub const fn address_family_scope(&self) -> CoverageState {
        self.address_family_scope
    }

    /// Actual observed process identity, when available.
    #[must_use]
    pub const fn target_identity(&self) -> Option<&ProcessIdentity> {
        self.target_identity.as_ref()
    }

    /// Requested/expected service identity, when supplied.
    #[must_use]
    pub const fn expected_identity(&self) -> Option<&ProcessIdentity> {
        self.expected_identity.as_ref()
    }

    /// Whether the observed identity differs from the expected service
    /// identity (or an unspecified root observation risk was flagged).
    #[must_use]
    pub const fn identity_mismatch(&self) -> bool {
        self.identity_mismatch
    }

    /// Stable warning when the identity is mismatched or root was observed
    /// without an explicit context.
    #[must_use]
    pub const fn identity_warning(&self) -> Option<&'static str> {
        self.identity_warning
    }
}
