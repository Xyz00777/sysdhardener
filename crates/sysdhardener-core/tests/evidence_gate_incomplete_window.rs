//! Duration-truncated spawn coverage regression.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the evidence gate directly"
)]

use sysdhardener_core::{
    Capability, EvidenceContext, OutputSummary, RestrictAddressFamilies, parse_fixture_v1,
    run_analysis_from_fixture_with_context,
};

fn report_json(summary: &OutputSummary) -> serde_json::Value {
    serde_json::from_slice(&summary.report_bytes).expect("report bytes must be valid JSON")
}

fn analyze(context: EvidenceContext) -> OutputSummary {
    let bytes = std::fs::read("tests/fixtures/happy.json").expect("fixture readable");
    let fixture = parse_fixture_v1(&bytes).expect("fixture parses");
    run_analysis_from_fixture_with_context(
        &fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        None,
        &[],
        context,
    )
    .expect("analysis succeeds")
}

#[test]
fn incomplete_live_window_withholds_process_tree_and_target_status() {
    let summary = analyze(EvidenceContext::live_observed_incomplete());

    assert!(!summary.actionability.is_actionable());
    let reason = summary
        .actionability
        .withheld_reason()
        .expect("withheld reason");
    assert!(reason.contains("process_tree"), "reason: {reason}");
    assert!(reason.contains("target_status"), "reason: {reason}");

    let report = report_json(&summary);
    let coverage = report
        .get("coverage")
        .and_then(serde_json::Value::as_array)
        .expect("coverage array");
    assert!(coverage.iter().any(|entry| {
        entry.get("domain").and_then(serde_json::Value::as_str) == Some("process_tree")
            && entry.get("state").and_then(serde_json::Value::as_str) == Some("partial")
    }));
    assert!(coverage.iter().any(|entry| {
        entry.get("domain").and_then(serde_json::Value::as_str) == Some("target_status")
            && entry.get("state").and_then(serde_json::Value::as_str) == Some("unknown")
    }));
}
