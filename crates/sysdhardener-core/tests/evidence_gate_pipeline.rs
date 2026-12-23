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
    OutputSummary, RestrictAddressFamilies, SERVICE_HEADER, TargetStatus, parse_fixture_v1,
    run_analysis_from_fixture_with_context, serialize_report_v2,
};

fn fixture(path: &str) -> Fixture {
    let bytes = std::fs::read(path).expect("fixture must be readable");
    parse_fixture_v1(&bytes)
        .expect("fixture must parse")
        .with_target_systemd_version(Some(262))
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
        15,
        "complete fixture must keep warning + [Service] + address + four kernel + eight process restrictions"
    );
    for expected in [
        "ProtectKernelModules=yes",
        "ProtectKernelLogs=yes",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "RestrictNamespaces=yes",
        "RestrictRealtime=yes",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "MemoryDenyWriteExecute=yes",
        "PrivateIPC=yes",
        "RemoveIPC=yes",
        "PrivateUsers=yes",
    ] {
        assert!(
            summary.concise.lines().iter().any(|line| line == expected),
            "complete fixture must emit {expected}: {:?}",
            summary.concise.lines()
        );
    }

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
    assert_eq!(
        finding
            .get("systemd_compatibility")
            .and_then(serde_json::Value::as_str),
        Some("supported"),
        "an explicit supported target must authorize output"
    );
    assert_eq!(
        report
            .get("execution_context")
            .and_then(serde_json::Value::as_str),
        Some("fixture")
    );
    assert_eq!(
        report
            .get("target_status")
            .and_then(serde_json::Value::as_object)
            .and_then(|status| status.get("kind"))
            .and_then(serde_json::Value::as_str),
        Some("not_applicable")
    );
    assert_eq!(
        report
            .get("event_loss")
            .and_then(serde_json::Value::as_object)
            .and_then(|loss| loss.get("seen_events"))
            .and_then(serde_json::Value::as_u64),
        Some(3)
    );
    let coverage = report
        .get("coverage")
        .and_then(serde_json::Value::as_array)
        .expect("per-domain coverage");
    assert!(
        coverage.iter().any(|entry| {
            entry.get("domain").and_then(serde_json::Value::as_str) == Some("address_families")
                && entry.get("state").and_then(serde_json::Value::as_str) == Some("complete")
        }),
        "report must expose per-domain coverage: {coverage:?}"
    );
}

#[test]
fn live_observation_records_target_status_and_execution_context() {
    let summary = analyze(
        "tests/fixtures/happy.json",
        EvidenceContext::live_observed().with_target_outcome(TargetStatus::Exited { code: 0 }),
    );
    let report = report_json(&summary);

    assert_eq!(
        report
            .get("execution_context")
            .and_then(serde_json::Value::as_str),
        Some("live_observed")
    );
    assert_eq!(
        report
            .get("target_status")
            .and_then(serde_json::Value::as_object)
            .and_then(|status| status.get("kind"))
            .and_then(serde_json::Value::as_str),
        Some("exited")
    );
    assert_eq!(
        report
            .get("target_status")
            .and_then(serde_json::Value::as_object)
            .and_then(|status| status.get("code"))
            .and_then(serde_json::Value::as_i64),
        Some(0)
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
    assert_eq!(summary.concise.lines(), &[CONCISE_WARNING, SERVICE_HEADER]);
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
    assert_eq!(summary.concise.lines(), &[CONCISE_WARNING, SERVICE_HEADER]);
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
    assert_eq!(summary.concise.lines(), &[CONCISE_WARNING, SERVICE_HEADER]);
}

#[test]
fn report_without_actionability_metadata_is_not_claimed() {
    let summary = analyze("tests/fixtures/happy.json", EvidenceContext::fixture());
    let report = report_json(&summary);
    assert_eq!(
        report
            .get("schema_version")
            .and_then(serde_json::Value::as_u64),
        Some(2)
    );
    assert_eq!(
        report
            .get("evidence_sufficient")
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "the pipeline report records the gate decision"
    );
    let serialized = serialize_report_v2(&sysdhardener_core::Report::with_findings(
        std::slice::from_ref(&summary.finding),
    ))
    .expect("finding report serializes");
    let bare: serde_json::Value =
        serde_json::from_slice(&serialized).expect("bare finding report is JSON");
    assert_eq!(
        bare.get("evidence_sufficient")
            .and_then(serde_json::Value::as_bool),
        Some(false),
        "a report without actionability metadata must not claim sufficiency"
    );
}
