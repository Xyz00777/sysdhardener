//! CLI tests for report formats, history comparison, fleet inventory, and
//! extended audit/redaction behavior.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on Phase 4/5 CLI behavior"
)]

mod common;

use std::process::Command;

use common::{binary_path, fixture_path, unique_tempdir};

#[test]
fn report_supports_sarif_markdown_html_nixos_and_rejects_bad_format() {
    for (format, marker) in [
        ("sarif", "\"version\": \"2.1.0\""),
        ("markdown", "# sysdhardener report"),
        ("html", "<!doctype html>"),
        ("nixos", "systemd.services"),
    ] {
        let output = Command::new(binary_path())
            .args(["report"])
            .arg(fixture_path("happy.json"))
            .args(["--format", format, "--service", "demo.service"])
            .output()
            .expect("report runs");
        assert_eq!(
            output.status.code(),
            Some(0),
            "format {format} stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(marker), "format {format} output: {stdout}");
    }
    let bad = Command::new(binary_path())
        .args([
            "report",
            fixture_path("happy.json").to_str().expect("path"),
            "--format",
            "bogus",
        ])
        .output()
        .expect("bad report runs");
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn history_detects_regression_between_fixtures() {
    let same = Command::new(binary_path())
        .args(["history"])
        .arg(fixture_path("happy.json"))
        .arg(fixture_path("happy.json"))
        .arg("--json")
        .output()
        .expect("history runs");
    assert_eq!(same.status.code(), Some(0));
    let same_json: serde_json::Value = serde_json::from_slice(&same.stdout).expect("history JSON");
    assert_eq!(same_json.get("changed"), Some(&serde_json::json!(false)));

    let different = Command::new(binary_path())
        .args(["history"])
        .arg(fixture_path("happy.json"))
        .arg(fixture_path("kernel-restrictions.json"))
        .arg("--json")
        .output()
        .expect("history diff runs");
    assert_eq!(different.status.code(), Some(0));
    let diff: serde_json::Value = serde_json::from_slice(&different.stdout).expect("diff JSON");
    assert_eq!(diff.get("changed"), Some(&serde_json::json!(true)));
    assert!(
        diff.get("changes")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|changes| !changes.is_empty())
    );
}

#[test]
fn fleet_inventory_reports_valid_reports_and_preserves_partial_failure() {
    let root = unique_tempdir("fleet");
    let out = root.path().join("unit-a");
    let report = root.path().join("reports").join("unit-a.json");
    std::fs::create_dir_all(report.parent().expect("parent")).expect("reports dir");
    let analyze = Command::new(binary_path())
        .args(["analyze-fixture"])
        .arg(fixture_path("happy.json"))
        .arg("--output-dir")
        .arg(&out)
        .arg("--json")
        .arg(&report)
        .output()
        .expect("analyze runs");
    assert!(analyze.status.success());
    let clean = Command::new(binary_path())
        .args(["fleet"])
        .arg(report.parent().expect("parent"))
        .arg("--json")
        .output()
        .expect("fleet clean runs");
    assert_eq!(clean.status.code(), Some(0));
    let inventory: serde_json::Value = serde_json::from_slice(&clean.stdout).expect("fleet JSON");
    assert_eq!(
        inventory.get("partial_failure"),
        Some(&serde_json::json!(false))
    );
    assert_eq!(inventory.get("total_units"), Some(&serde_json::json!(1)));

    std::fs::write(
        report.parent().expect("parent").join("broken.json"),
        "{not json",
    )
    .expect("write broken report");
    let partial = Command::new(binary_path())
        .args(["fleet"])
        .arg(report.parent().expect("parent"))
        .arg("--json")
        .output()
        .expect("fleet partial runs");
    assert_eq!(partial.status.code(), Some(4));
    let inventory: serde_json::Value =
        serde_json::from_slice(&partial.stdout).expect("partial fleet JSON");
    assert_eq!(
        inventory.get("partial_failure"),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        inventory
            .get("failed_units")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(1)
    );
}

#[test]
fn audit_reports_extended_assessments_and_redacts_environment_secrets() {
    let root = unique_tempdir("audit-secret");
    let dir = root.path().join("etc");
    std::fs::create_dir_all(&dir).expect("etc");
    std::fs::write(
        dir.join("secret.service"),
        "[Service]\nExecStart=/bin/true\nEnvironment=API_TOKEN=SYNTHETIC_SECRET_12345\nLoadCredential=creds:secret-file\n",
    )
    .expect("unit write");
    let output = Command::new(binary_path())
        .args(["audit", "--unit", "secret.service", "--offline", "--json"])
        .arg("--unit-dir")
        .arg(&dir)
        .output()
        .expect("audit runs");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("SYNTHETIC_SECRET_12345"),
        "secret leaked in audit output: {stdout}"
    );
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("audit JSON");
    assert_eq!(
        report
            .get("extended_assessments")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(41)
    );
    let policy_text = report
        .get("policy")
        .map(ToString::to_string)
        .unwrap_or_default();
    assert!(policy_text.contains("<redacted>"));
}
