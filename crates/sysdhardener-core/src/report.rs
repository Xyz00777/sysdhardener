//! Report envelope v2: private wire DTO plus public typed values.
//!
//! The report envelope is the machine-readable output of the tool. The
//! typed `Report` carries the schema-version-bearing envelope, the
//! `Finding` collection, and the run-level evidence metadata that
//! explains whether the findings were sufficient for actionable output.
//! The public surface here is deliberately minimal: [`Report::empty_v2`],
//! [`Report::with_findings`], [`Report::with_observation`],
//! [`Report::findings`], and [`serialize_report_v2`]. Wire DTOs never
//! escape the crate.

use serde::Serialize;

use crate::error::{Error, SUPPORTED_REPORT_SCHEMA};
use crate::evidence::{ActionableOutput, EvidenceContext, EvidenceDomainStatus, ExecutionContext};
use crate::finding::Finding;
use crate::identity::ProcessIdentity;
use crate::recommendation::EventLoss;
use crate::schema::SchemaVersion;
use crate::target_status::TargetStatus;

/// A typed report envelope, version v2, carrying the `Finding`
/// collection and run-level evidence metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report<'a> {
    schema_version: SchemaVersion,
    findings: &'a [Finding],
    pub(crate) capture_kernel_version: Option<&'a str>,
    pub(crate) bpf_collection: Option<crate::BpfCollection>,
    pub(crate) capture_systemd_version: Option<u32>,
    pub(crate) target_systemd_version: Option<u32>,
    pub(crate) privilege_transitions: &'a [crate::PrivilegeTransition],
    pub(crate) known_gaps: &'a [&'a str],
    pub(crate) observed_cgroups: &'a [String],
    pub(crate) execution_context: ExecutionContext,
    pub(crate) target_status: TargetStatus,
    pub(crate) coverage: &'a [EvidenceDomainStatus],
    pub(crate) evidence_sufficient: bool,
    pub(crate) event_loss: EventLoss,
    pub(crate) target_identity: Option<ProcessIdentity>,
    pub(crate) expected_identity: Option<ProcessIdentity>,
    pub(crate) identity_mismatch: bool,
    pub(crate) identity_warning: Option<&'static str>,
}

impl<'a> Report<'a> {
    /// Construct an empty v2 report envelope.
    #[must_use]
    pub const fn empty_v2() -> Self {
        Self {
            schema_version: SchemaVersion::v2_report(),
            findings: &[],
            bpf_collection: None,
            capture_kernel_version: None,
            capture_systemd_version: None,
            target_systemd_version: None,
            privilege_transitions: &[],
            known_gaps: &[],
            observed_cgroups: &[],
            execution_context: ExecutionContext::Fixture,
            target_status: TargetStatus::NotApplicable,
            coverage: &[],
            evidence_sufficient: false,
            event_loss: EventLoss::from_counts(0, 0),
            target_identity: None,
            expected_identity: None,
            identity_mismatch: false,
            identity_warning: None,
        }
    }

    /// Construct a v2 report envelope borrowing the given findings.
    #[must_use]
    pub const fn with_findings(findings: &'a [Finding]) -> Self {
        Self {
            schema_version: SchemaVersion::v2_report(),
            findings,
            bpf_collection: None,
            capture_kernel_version: None,
            capture_systemd_version: None,
            target_systemd_version: None,
            privilege_transitions: &[],
            known_gaps: &[],
            observed_cgroups: &[],
            execution_context: ExecutionContext::Fixture,
            target_status: TargetStatus::NotApplicable,
            coverage: &[],
            evidence_sufficient: false,
            event_loss: EventLoss::from_counts(0, 0),
            target_identity: None,
            expected_identity: None,
            identity_mismatch: false,
            identity_warning: None,
        }
    }

    /// Construct a v2 report envelope from one analysis run.
    #[must_use]
    #[allow(clippy::too_many_arguments, reason = "report metadata is explicit")]
    pub fn with_observation(
        findings: &'a [Finding],
        capture_kernel_version: Option<&'a str>,
        capture_systemd_version: Option<u32>,
        target_systemd_version: Option<u32>,
        privilege_transitions: &'a [crate::PrivilegeTransition],
        known_gaps: &'a [&'a str],
        observed_cgroups: &'a [String],
        context: &EvidenceContext,
        actionability: &'a ActionableOutput,
        event_loss: EventLoss,
    ) -> Self {
        Self {
            schema_version: SchemaVersion::v2_report(),
            findings,
            bpf_collection: None,
            capture_kernel_version,
            capture_systemd_version,
            target_systemd_version,
            privilege_transitions,
            known_gaps,
            observed_cgroups,
            execution_context: context.execution_context(),
            target_status: context.target_outcome(),
            coverage: actionability.domains(),
            evidence_sufficient: actionability.is_actionable(),
            event_loss,
            target_identity: context.target_identity().cloned(),
            expected_identity: context.expected_identity().cloned(),
            identity_mismatch: context.identity_mismatch(),
            identity_warning: context.identity_warning(),
        }
    }

    /// Schema version of the envelope.
    #[must_use]
    pub const fn schema_version(&self) -> SchemaVersion {
        self.schema_version
    }

    /// The findings collection borrowed by the envelope.
    #[must_use]
    pub const fn findings(&self) -> &[Finding] {
        self.findings
    }

    /// The kernel release captured with the observations, when known.
    #[must_use]
    pub const fn capture_kernel_version(&self) -> Option<&'a str> {
        self.capture_kernel_version
    }

    /// The host systemd major version captured with the observations.
    #[must_use]
    pub const fn capture_systemd_version(&self) -> Option<u32> {
        self.capture_systemd_version
    }

    /// The resolved target systemd major version used for analysis.
    #[must_use]
    pub const fn target_systemd_version(&self) -> Option<u32> {
        self.target_systemd_version
    }

    /// Recorded identity and capability transition attempts, when present.
    #[must_use]
    pub const fn privilege_transitions(&self) -> &[crate::PrivilegeTransition] {
        self.privilege_transitions
    }

    /// The known observation gaps (undelivered syscalls, E-04).
    #[must_use]
    pub const fn known_gaps(&self) -> &[&str] {
        self.known_gaps
    }

    /// The observed cgroup paths, sorted and deduplicated.
    #[must_use]
    pub const fn observed_cgroups(&self) -> &[String] {
        self.observed_cgroups
    }

    /// How this run acquired its evidence.
    #[must_use]
    pub const fn execution_context(&self) -> ExecutionContext {
        self.execution_context
    }

    /// Final status of the observed target, when one exists.
    #[must_use]
    pub const fn target_status(&self) -> TargetStatus {
        self.target_status
    }

    /// Per-domain evidence coverage recorded by the actionable-output gate.
    #[must_use]
    pub const fn coverage(&self) -> &[EvidenceDomainStatus] {
        self.coverage
    }

    /// Whether the evidence was sufficient for actionable output.
    #[must_use]
    pub const fn evidence_sufficient(&self) -> bool {
        self.evidence_sufficient
    }

    /// Captured and dropped event counts for the observation window.
    #[must_use]
    pub const fn event_loss(&self) -> EventLoss {
        self.event_loss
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

    /// Whether the observed identity differs from the expected context.
    #[must_use]
    pub const fn identity_mismatch(&self) -> bool {
        self.identity_mismatch
    }

    /// Stable identity warning, when present.
    #[must_use]
    pub const fn identity_warning(&self) -> Option<&'static str> {
        self.identity_warning
    }
}

#[derive(Debug, Serialize)]
struct ReportWireV2<'a> {
    schema_version: u32,
    execution_context: ExecutionContext,
    evidence_sufficient: bool,
    target_status: TargetStatus,
    event_loss: EventLoss,
    coverage: &'a [EvidenceDomainStatus],
    findings: &'a [Finding],
    #[serde(skip_serializing_if = "Option::is_none")]
    bpf_collection: Option<crate::BpfCollection>,
    capture_kernel_version: Option<&'a str>,
    capture_systemd_version: Option<u32>,
    target_systemd_version: Option<u32>,
    privilege_transitions: &'a [crate::PrivilegeTransition],
    known_gaps: &'a [&'a str],
    observed_cgroups: &'a [String],
    target_identity: Option<ProcessIdentity>,
    expected_identity: Option<ProcessIdentity>,
    identity_mismatch: bool,
    identity_warning: Option<&'static str>,
}

/// Serialize a v2 report envelope to wire bytes.
///
/// # Errors
/// Returns [`Error::SchemaUnknown`] if the report carries an
/// unsupported schema version, or [`Error::ReportSerialize`] if
/// `serde_json` itself fails.
pub fn serialize_report_v2(report: &Report<'_>) -> Result<Vec<u8>, Error> {
    let version = report.schema_version.get();
    if !SUPPORTED_REPORT_SCHEMA.contains(&version) {
        return Err(Error::SchemaUnknown {
            found: version,
            supported: SUPPORTED_REPORT_SCHEMA,
        });
    }
    let wire = ReportWireV2 {
        schema_version: version,
        execution_context: report.execution_context,
        evidence_sufficient: report.evidence_sufficient,
        target_status: report.target_status,
        event_loss: report.event_loss,
        coverage: report.coverage,
        findings: report.findings,
        bpf_collection: report.bpf_collection,
        capture_kernel_version: report.capture_kernel_version,
        capture_systemd_version: report.capture_systemd_version,
        target_systemd_version: report.target_systemd_version,
        privilege_transitions: report.privilege_transitions,
        known_gaps: report.known_gaps,
        observed_cgroups: report.observed_cgroups,
        target_identity: report.target_identity.clone(),
        expected_identity: report.expected_identity.clone(),
        identity_mismatch: report.identity_mismatch,
        identity_warning: report.identity_warning,
    };
    serde_json::to_vec(&wire).map_err(|e| Error::ReportSerialize(e.to_string()))
}
