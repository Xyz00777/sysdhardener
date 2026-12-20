//! Report envelope + projection round-trip contract.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests use direct assertions on the public projection contract"
)]

use std::fs;

use sysdhardener_core::{
    CONCISE_WARNING, Capability, ConciseProjection, DetailedProjection, Finding, Report,
    RestrictAddressFamilies, SERVICE_HEADER, aggregate_address_family_evidence, parse_fixture_v1,
    project_concise, project_detailed, recommend_restrict_address_families, serialize_report_v2,
};

fn lines_of(concise: &ConciseProjection) -> Vec<String> {
    concise.lines().to_vec()
}

fn recommend_happy() -> Finding {
    let bytes = fs::read("tests/fixtures/happy.json").expect("fixture must be readable");
    let parsed = parse_fixture_v1(&bytes).expect("fixture must parse");
    let bundle = aggregate_address_family_evidence(parsed.events(), &parsed).expect("aggregate");
    recommend_restrict_address_families(
        &bundle,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
    )
    .expect("candidate must surface")
}

#[test]
fn report_v2_round_trip_with_findings_then_projections() {
    let happy = recommend_happy();
    let findings = [happy];
    let report: Report<'_> = Report::with_findings(&findings);
    let bytes: Vec<u8> = serialize_report_v2(&report).expect("report must serialize");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("valid JSON");
    assert_eq!(
        value
            .get("schema_version")
            .and_then(serde_json::Value::as_i64),
        Some(2)
    );
    let detailed: DetailedProjection = project_detailed(report.findings());
    let concise: ConciseProjection = project_concise(report.findings()).expect("projection");
    assert_eq!(detailed.entries().len(), 1);
    assert_eq!(lines_of(&concise).len(), 3);
    assert_eq!(
        lines_of(&concise).first().map(String::as_str),
        Some(CONCISE_WARNING)
    );
    assert_eq!(
        lines_of(&concise).get(1).map(String::as_str),
        Some(SERVICE_HEADER)
    );
    let _ = happy;
}
