//! End-to-end evidence-gate tests.
//!
//! A complete fixture produces actionable settings, records the evidence
//! domain on every finding, and exposes the sufficiency flag in the detailed
//! and JSON reports. Incomplete evidence keeps the report but withholds the
//! settings.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests use expect/unwrap for direct assertions on the evidence gate"
)]

use sysdhardener_core::{
    CONCISE_WARNING, Capability, CoverageState, EvidenceContext, EvidenceDomain, Fixture,
    OutputSummary, RestrictAddressFamilies, parse_fixture_v1,
    run_analysis_from_fixture_with_context, serialize_report_v1,
};

fn fixture(path: &str) -> Fixture {
    let bytes = std::fs::read(path).expect("fixture must be readable");
    parse_fixture_v1(&bytes).expect("fixture must parse")
}

fn analyze(path: &str, context: EvidenceContext) -> OutputSummary {
    let fixture = fixture(path);
    run_analysis_from_fixture_with_context(
        &fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        None,
        &[],
        context,
    )
    .expect("analysis must succeed")
}

fn report_json(summary: &OutputSummary) -> serde_json::Value {
    serde_json::from_slice(&summary.report_bytes).expect("report bytes must be valid JSON")
}

#[test]
fn complete_fixture_is_actionable_and_records_evidence_metadata() {
    let summary = analyze("tests/fixtures/happy.json", EvidenceContext::fixture());

    assert!(summary.actionability.is_actionable());
    assert_eq!(
        summary.finding.evidence_domain(),
        EvidenceDomain::AddressFamilies
    );
    assert!(summary.finding.evidence_sufficient());
    assert_eq!(
        summary.concise.lines().len(),
        2,
        "complete fixture must keep the warning + setting line"
    );

    let entry = summary
        .detailed
        .entries()
        .first()
        .expect("one address-family finding");
    assert_eq!(entry.evidence_domain(), EvidenceDomain::AddressFamilies);
    assert!(entry.evidence_sufficient());

    let report = report_json(&summary);
    let finding = report
        .get("findings")
        .and_then(serde_json::Value::as_array)
        .and_then(|findings| findings.first())
        .expect("report finding");
    assert_eq!(
        finding
            .get("evidence_domain")
            .and_then(serde_json::Value::as_str),
        Some("address_families")
    );
    assert_eq!(
        finding
            .get("evidence_sufficient")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
}

#[test]
fn degraded_fixture_withholds_settings_but_keeps_report() {
    let summary = analyze("tests/fixtures/degraded.json", EvidenceContext::fixture());

    assert!(!summary.actionability.is_actionable());
    assert!(
        summary
            .actionability
            .withheld_reason()
            .is_some_and(|reason| reason.contains("address_families"))
    );
    assert_eq!(summary.concise.lines(), &[CONCISE_WARNING]);
    assert!(!summary.finding.evidence_sufficient());
    assert!(
        !summary.findings.is_empty(),
        "the diagnostic findings must remain available"
    );
    assert!(!summary.report_bytes.is_empty());

    let report = report_json(&summary);
    let finding = report
        .get("findings")
        .and_then(serde_json::Value::as_array)
        .and_then(|findings| findings.first())
        .expect("report finding");
    assert_eq!(
        finding
            .get("evidence_sufficient")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
}

#[test]
fn missing_target_status_withholds_settings() {
    let summary = analyze(
        "tests/fixtures/happy.json",
        EvidenceContext::new(CoverageState::NotApplicable, CoverageState::Missing),
    );

    assert!(!summary.actionability.is_actionable());
    assert!(
        summary
            .actionability
            .withheld_reason()
            .is_some_and(|reason| reason.contains("target_status"))
    );
    assert_eq!(summary.concise.lines(), &[CONCISE_WARNING]);
    assert!(!summary.findings.is_empty());
}

#[test]
fn event_loss_withholds_settings() {
    let summary = analyze("tests/fixtures/with-loss.json", EvidenceContext::fixture());

    assert!(!summary.actionability.is_actionable());
    let reason = summary
        .actionability
        .withheld_reason()
        .expect("withheld reason");
    assert!(reason.contains("event_loss"), "reason: {reason}");
    assert_eq!(summary.concise.lines(), &[CONCISE_WARNING]);
}

#[test]
fn report_without_actionability_metadata_is_not_claimed() {
    let summary = analyze("tests/fixtures/happy.json", EvidenceContext::fixture());
    let report = report_json(&summary);
    assert_eq!(
        report
            .get("schema_version")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    assert!(
        report.get("actionable").is_none(),
        "report schema v1 keeps actionability provenance on each finding"
    );
    let serialized = serialize_report_v1(&sysdhardener_core::Report::with_findings(
        std::slice::from_ref(&summary.finding),
    ))
    .expect("finding report serializes");
    assert!(!serialized.is_empty());
}
