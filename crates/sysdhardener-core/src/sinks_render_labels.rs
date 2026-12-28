//! Label renderers for detailed findings.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible renderers are private to the core sinks module"
)]

use crate::compatibility::{SupportStatus, VerificationStatus};
use crate::recommendation::{CompatibilityRisk, ValidationProcedure};

pub(crate) const fn render_support(support: SupportStatus) -> &'static str {
    match support {
        SupportStatus::Supported => "supported",
        SupportStatus::Unknown => "unknown",
    }
}

pub(crate) const fn render_verification(verification: VerificationStatus) -> &'static str {
    match verification {
        VerificationStatus::Verified => "verified",
        VerificationStatus::Unverified => "unverified",
        VerificationStatus::Unknown => "unknown",
    }
}

pub(crate) const fn render_validation_procedure(procedure: ValidationProcedure) -> &'static str {
    match procedure {
        ValidationProcedure::ConfirmNoOutOfSetUse => "confirm_no_out_of_set_use",
    }
}

pub(crate) fn render_compatibility_risk(risk: &CompatibilityRisk) -> String {
    format!(
        "support={} verification={} source={} unverified={}",
        render_support(risk.support()),
        render_verification(risk.verification()),
        risk.source_ref().as_str(),
        risk.unverified()
    )
}
