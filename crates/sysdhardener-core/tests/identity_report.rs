//! Live identity fields are recorded in report JSON and the detailed view.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the identity report contract"
)]

use sysdhardener_core::{
    Capability, DetailedFileSink, EvidenceContext, Fixture, OutputSink, ProcessIdentity,
    RestrictAddressFamilies, parse_fixture_v1, run_analysis_from_fixture_with_context,
};

fn happy_fixture() -> Fixture {
    let bytes = std::fs::read("tests/fixtures/happy.json").expect("fixture readable");
    parse_fixture_v1(&bytes).expect("fixture parses")
}

#[test]
fn report_and_detailed_view_record_identity_and_mismatch_warning() {
    let fixture = happy_fixture();
    let actual = ProcessIdentity::new(1000, 100, vec![100, 27]);
    let expected = ProcessIdentity::new(0, 0, vec![0]);
    let warning = "target execution identity differs from the requested service context";
    let context =
        EvidenceContext::fixture().with_identity(Some(actual), Some(expected), true, Some(warning));
    let summary = run_analysis_from_fixture_with_context(
        &fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        None,
        &[],
        context,
    )
    .expect("analysis succeeds");

    let report: serde_json::Value =
        serde_json::from_slice(&summary.report_bytes).expect("report JSON");
    let field = |path: &[&str]| -> &serde_json::Value {
        path.iter()
            .fold(&report, |value, key| value.get(*key).expect("report field"))
    };
    assert_eq!(field(&["identity_mismatch"]), &serde_json::json!(true));
    assert_eq!(field(&["identity_warning"]), &serde_json::json!(warning));
    assert_eq!(field(&["target_identity", "uid"]), &serde_json::json!(1000));
    assert_eq!(field(&["target_identity", "gid"]), &serde_json::json!(100));
    assert_eq!(
        field(&["target_identity", "groups"]),
        &serde_json::json!([27, 100])
    );
    assert_eq!(field(&["expected_identity", "uid"]), &serde_json::json!(0));
    assert_eq!(field(&["expected_identity", "gid"]), &serde_json::json!(0));

    let dir = std::env::temp_dir().join(format!("sysdhardener-identity-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tempdir");
    let path = dir.join("findings.txt");
    let sink = DetailedFileSink::new_with_observation(
        &path,
        &summary.findings,
        &summary.observed_pids,
        &summary.known_gaps,
        &summary.observed_cgroups,
        summary.target_identity.as_ref(),
        summary.expected_identity.as_ref(),
        summary.identity_mismatch,
        summary.identity_warning,
    );
    sink.write().expect("detailed sink writes");
    let detailed = std::fs::read_to_string(&path).expect("detailed readable");
    assert!(detailed.contains("target_identity: uid=1000 gid=100 groups=[27, 100]"));
    assert!(detailed.contains("expected_identity: uid=0 gid=0 groups=[0]"));
    assert!(detailed.contains("identity_mismatch: true"));
    assert!(detailed.contains(&format!("identity_warning: {warning}")));
    let _ = std::fs::remove_dir_all(&dir);
}
