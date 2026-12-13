#![allow(
    clippy::redundant_pub_crate,
    reason = "the sibling analysis module calls this helper"
)]

use crate::aggregate::AddressFamilyBundle;
use crate::analysis_output::phase_failed;
use crate::compatibility::CompatibilityRecord;
use crate::error::Error;
use crate::finding::Finding;
use crate::fixture::CoverageQuality;
use crate::ports::Capability;
use crate::recommendation::recommend_restrict_address_families;

pub(super) fn derive_candidate(
    bundle: &AddressFamilyBundle,
    visibility: Capability,
    compatibility: &CompatibilityRecord,
) -> Result<Finding, Error> {
    let finding = recommend_restrict_address_families(bundle, visibility, compatibility)
        .map_err(|e| phase_failed("recommend", e))?;
    tracing::info!(
        target: "sysdhardener.analysis",
        phase = "recommend",
        directive = %finding.directive(),
        "candidate derived"
    );
    if matches!(
        visibility,
        Capability::DegradedNonRoot | Capability::Unknown
    ) {
        tracing::warn!(target: "sysdhardener.analysis", phase = "recommend", visibility = ?visibility, "degraded visibility; complete observation cannot be established");
    }
    if finding.coverage() == CoverageQuality::Degraded {
        tracing::warn!(target: "sysdhardener.analysis", phase = "recommend", coverage = ?finding.coverage(), "effective coverage is degraded; absence remains provisional");
    }
    tracing::debug!(
        target: "sysdhardener.analysis",
        phase = "recommend",
        basis = ?finding.basis(),
        provisional = ?finding.provisional(),
        recommended_families = ?finding.recommended_families(),
        "mapping decision"
    );
    Ok(finding)
}
