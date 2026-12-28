//! Phase 5 report format, history comparison, and fleet inventory tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on report formats and fleet aggregation"
)]

use sysdhardener_core::{
    Capability, FleetUnitEntry, RestrictAddressFamilies, build_fleet_inventory, compare_history,
    parse_fixture, run_analysis_from_fixture, to_html, to_markdown, to_nixos, to_sarif,
};

const HAPPY: &[u8] = include_bytes!("fixtures/happy.json");

fn happy_findings() -> Vec<sysdhardener_core::Finding> {
    let fixture = parse_fixture(HAPPY).expect("happy parses");
    let compat = RestrictAddressFamilies::record();
    run_analysis_from_fixture(
        &fixture,
        Capability::ExpectedRoot,
        &compat,
        10,
        Some(sysdhardener_core::SystemdVersion { major: 262 }),
        &[],
    )
    .expect("analysis")
    .findings
}

#[test]
fn sarif_markdown_html_and_nixos_formats_are_deterministic() {
    let findings = happy_findings();
    let sarif = to_sarif(&findings);
    let parsed: serde_json::Value = serde_json::from_str(&sarif).expect("valid SARIF JSON");
    assert_eq!(parsed.get("version"), Some(&serde_json::json!("2.1.0")));
    assert!(
        parsed
            .get("runs")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|runs| !runs.is_empty())
    );
    assert_eq!(sarif, to_sarif(&findings));

    let markdown = to_markdown(&findings);
    assert!(markdown.contains("# sysdhardener report"));
    assert!(markdown.contains("RestrictAddressFamilies"));
    assert_eq!(markdown, to_markdown(&findings));

    let html = to_html(&findings);
    assert!(html.contains("<!doctype html>"));
    assert!(html.contains("RestrictAddressFamilies"));
    assert!(!html.contains("<script>"));
    assert_eq!(html, to_html(&findings));

    let nixos = to_nixos("demo.service", &findings);
    assert!(nixos.contains("systemd.services.\"demo.service\""));
    assert!(nixos.contains("RestrictAddressFamilies"));
    assert!(!nixos.contains("AmbientCapabilities"));
    assert_eq!(nixos, to_nixos("demo.service", &findings));
}

#[test]
fn history_diff_tracks_added_removed_changed_and_regression() {
    let findings = happy_findings();
    let unchanged = compare_history(&findings, &findings);
    assert!(!unchanged.changed);
    assert!(!unchanged.regressed);
    assert!(unchanged.changes.is_empty());

    let after = findings
        .iter()
        .skip(1)
        .cloned()
        .collect::<Vec<sysdhardener_core::Finding>>();
    let removed = compare_history(&findings, &after);
    assert!(removed.changed);
    assert!(removed.regressed);
    assert!(
        removed
            .changes
            .iter()
            .any(|change| change.change == "removed")
    );
    let text = sysdhardener_core::render_history_diff(&removed);
    assert!(text.contains("regressed: true"));

    let added = compare_history(&after, &findings);
    assert!(added.changed);
    assert!(!added.regressed);
    assert!(added.changes.iter().any(|change| change.change == "added"));
}

#[test]
fn fleet_inventory_sorts_units_and_preserves_partial_failure() {
    let inventory = build_fleet_inventory(vec![
        FleetUnitEntry {
            unit: "b.service".to_owned(),
            target_systemd_version: Some(262),
            actionable: false,
            findings: 2,
            directives: vec!["ProtectSystem".to_owned()],
            error: None,
        },
        FleetUnitEntry {
            unit: "a.service".to_owned(),
            target_systemd_version: None,
            actionable: false,
            findings: 0,
            directives: Vec::new(),
            error: Some("parse failed".to_owned()),
        },
        FleetUnitEntry {
            unit: "c.service".to_owned(),
            target_systemd_version: Some(262),
            actionable: true,
            findings: 4,
            directives: vec!["NoNewPrivileges".to_owned()],
            error: None,
        },
    ]);
    assert_eq!(inventory.total_units, 3);
    assert_eq!(inventory.successful_units, 2);
    assert_eq!(inventory.actionable_units, 1);
    assert!(inventory.partial_failure);
    assert_eq!(inventory.failed_units.len(), 1);
    assert_eq!(
        inventory
            .units
            .iter()
            .map(|entry| entry.unit.as_str())
            .collect::<Vec<_>>(),
        vec!["a.service", "b.service", "c.service"]
    );
}
