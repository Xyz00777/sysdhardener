//! Projection and serialization phases for one analysis run.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible helpers are private to the core analysis module"
)]

use crate::error::Error;
use crate::evidence::{ActionableOutput, EvidenceContext};
use crate::finding::Finding;
use crate::projection::{ConciseProjection, DetailedProjection, project_concise, project_detailed};
use crate::recommendation::EventLoss;
use crate::report::{Report, serialize_report_v2};

pub(crate) fn project_outputs(
    findings: &[Finding],
) -> Result<(DetailedProjection, ConciseProjection), Error> {
    let detailed = project_detailed(findings);
    let concise = if findings.is_empty() {
        ConciseProjection::empty()
    } else {
        project_concise(findings).map_err(|e| phase_failed("project", e))?
    };
    tracing::info!(target: "sysdhardener.analysis", phase = "project", "outputs projected");
    Ok((detailed, concise))
}

#[allow(
    clippy::too_many_arguments,
    reason = "serialization input mirrors the explicit analysis metadata"
)]
pub(crate) fn serialize_output(
    findings: &[Finding],
    fixture: &crate::Fixture,
    target_systemd_version: Option<crate::systemd_version::SystemdVersion>,
    privilege_transitions: &[crate::PrivilegeTransition],
    known_gaps: &[&str],
    observed_cgroups: &[String],
    context: &EvidenceContext,
    actionability: &ActionableOutput,
    event_loss: EventLoss,
) -> Result<Vec<u8>, Error> {
    let mut report = Report::with_observation(
        findings,
        fixture.capture_kernel_version(),
        fixture.capture_systemd_version(),
        target_systemd_version.map(|v| v.major),
        privilege_transitions,
        known_gaps,
        observed_cgroups,
        context,
        actionability,
        event_loss,
    );
    report.bpf_collection = fixture.bpf_collection();
    let report_bytes = serialize_report_v2(&report).map_err(|e| phase_failed("serialize", e))?;
    tracing::info!(target: "sysdhardener.analysis", phase = "serialize", findings = findings.len(), bytes = report_bytes.len(), "analysis complete");
    Ok(report_bytes)
}

/// Log a fatal phase failure at `ERROR`, then return the error.
pub(crate) fn phase_failed(phase: &'static str, error: Error) -> Error {
    tracing::error!(
        target: "sysdhardener.analysis",
        phase,
        error = %error,
        "analysis phase failed"
    );
    error
}
