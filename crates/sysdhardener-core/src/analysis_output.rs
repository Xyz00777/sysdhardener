//! Projection and serialization phases for one analysis run.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible helpers are private to the core analysis module"
)]

use crate::error::Error;
use crate::finding::Finding;
use crate::projection::{ConciseProjection, DetailedProjection, project_concise, project_detailed};
use crate::report::{Report, serialize_report_v1};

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

pub(crate) fn serialize_output(
    findings: &[Finding],
    host: Option<crate::systemd_version::SystemdVersion>,
    known_gaps: &[&'static str],
    observed_cgroups: &[String],
) -> Result<Vec<u8>, Error> {
    let report = Report::with_findings_and_host(
        findings,
        host.map(|v| v.major),
        known_gaps,
        observed_cgroups,
    );
    let report_bytes = serialize_report_v1(&report).map_err(|e| phase_failed("serialize", e))?;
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
