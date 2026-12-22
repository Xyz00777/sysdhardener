//! Production seccomp findings rendered into the standard findings list.

#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible helpers are private to their sibling analysis modules"
)]

use crate::compatibility::CompatibilityRecord;
use crate::evidence::EvidenceDomain;
use crate::finding::Finding;
use crate::recommendation::{FindingBasis, ProvisionalStatus, ValidationProcedure};
use crate::seccomp_production_model::{SeccompPolicy, SeccompRefusal};

fn value_finding(
    directive: &'static str,
    value: &str,
    finding: &Finding,
    compatibility: &CompatibilityRecord,
) -> Finding {
    Finding {
        directive,
        basis: FindingBasis::Observation {
            observed: Vec::new(),
        },
        observed_families: Vec::new(),
        recommended_families: Vec::new(),
        not_observed_families: Vec::new(),
        recommended_capabilities: Vec::new(),
        systemd_compatibility: crate::compatibility::SystemdCompatibility::Supported,
        evidence_domain: EvidenceDomain::Syscalls,
        evidence_sufficient: true,
        recommended_value: Some(value.to_owned()),
        provisional: ProvisionalStatus::Provisional,
        coverage: finding.coverage(),
        event_loss: finding.event_loss(),
        contradiction_conditions: Vec::new(),
        compatibility_risk: finding.compatibility_risk().clone(),
        validation_procedure: ValidationProcedure::ConfirmNoOutOfSetUse,
        source_ids: vec![compatibility.source_ref().clone()],
        aggregate_keys: Vec::new(),
    }
}

/// Convert a derived policy into three directive findings.
#[must_use]
pub(crate) fn policy_findings(
    policy: &SeccompPolicy,
    finding: &Finding,
    compatibility: &CompatibilityRecord,
) -> Vec<Finding> {
    vec![
        value_finding("SystemCallFilter", policy.filter(), finding, compatibility),
        value_finding(
            "SystemCallArchitectures",
            policy.architectures(),
            finding,
            compatibility,
        ),
        value_finding(
            "SystemCallErrorNumber",
            policy.error_number(),
            finding,
            compatibility,
        ),
    ]
}

/// Log a typed refusal without emitting any seccomp finding.
pub(crate) fn log_refusal(refusal: &SeccompRefusal) {
    tracing::warn!(
        target: "sysdhardener.analysis",
        seccomp_refusal = %refusal.as_str(),
        "seccomp recommendation refused"
    );
}
