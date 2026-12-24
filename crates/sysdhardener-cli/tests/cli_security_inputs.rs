//! CLI symlink/TOCTOU hardening tests for file inputs and baseline output.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on CLI security boundary behavior"
)]

mod common;

use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;

use common::{binary_path, fixture_path, unique_tempdir};

fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("parent");
    }
    std::fs::write(path, text).expect("write");
}

#[test]
fn analyze_fixture_rejects_symlink_input_without_outputs() {
    let root = unique_tempdir("symlink-fixture");
    let link = root.path().join("fixture-link.json");
    symlink(fixture_path("happy.json"), &link).expect("symlink fixture");
    let out = root.path().join("out");
    let report = out.join("report.json");
    let output = Command::new(binary_path())
        .arg("analyze-fixture")
        .arg(&link)
        .arg("--output-dir")
        .arg(&out)
        .arg("--json")
        .arg(&report)
        .output()
        .expect("analyze runs");
    assert_eq!(
        output.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("symbolic link"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!out.join("findings.txt").exists());
    assert!(!report.exists());
}

#[test]
fn policy_baseline_output_and_input_refuse_symlinks() {
    let root = unique_tempdir("symlink-policy");
    let unit = root.path().join("demo.service");
    write(
        &unit,
        "[Service]\nNoNewPrivileges=yes\nProtectSystem=strict\n",
    );
    let victim = root.path().join("victim.txt");
    write(&victim, "KEEP");
    let baseline_link = root.path().join("baseline.json");
    symlink(&victim, &baseline_link).expect("symlink baseline output");
    let approve = Command::new(binary_path())
        .args([
            "policy",
            "approve",
            "--unit",
            "demo.service",
            "--approved-by",
            "ops",
        ])
        .arg("--unit-file")
        .arg(&unit)
        .arg("--baseline")
        .arg(&baseline_link)
        .output()
        .expect("approve runs");
    assert_eq!(
        approve.status.code(),
        Some(4),
        "stderr: {}",
        String::from_utf8_lossy(&approve.stderr)
    );
    assert_eq!(std::fs::read_to_string(&victim).expect("victim"), "KEEP");

    let real_baseline = root.path().join("real-baseline.json");
    let approve_real = Command::new(binary_path())
        .args([
            "policy",
            "approve",
            "--unit",
            "demo.service",
            "--approved-by",
            "ops",
        ])
        .arg("--unit-file")
        .arg(&unit)
        .arg("--baseline")
        .arg(&real_baseline)
        .output()
        .expect("approve real runs");
    assert_eq!(approve_real.status.code(), Some(0));
    let input_link = root.path().join("baseline-link.json");
    symlink(&real_baseline, &input_link).expect("symlink baseline input");
    let drift = Command::new(binary_path())
        .args(["policy", "drift", "--baseline"])
        .arg(&input_link)
        .arg("--unit-file")
        .arg(&unit)
        .output()
        .expect("drift runs");
    assert_eq!(
        drift.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&drift.stderr)
    );
    assert!(String::from_utf8_lossy(&drift.stderr).contains("symbolic link"));
}

#[test]
fn fleet_reports_symlink_as_failure_and_audit_allows_unit_symlinks() {
    let root = unique_tempdir("symlink-fleet-audit");
    let reports = root.path().join("reports");
    let real_report = reports.join("unit-a.json");
    write(
        &real_report,
        r#"{"findings":[],"evidence_sufficient":true}"#,
    );
    symlink(&real_report, reports.join("unit-link.json")).expect("symlink report");
    let fleet = Command::new(binary_path())
        .arg("fleet")
        .arg(&reports)
        .arg("--json")
        .output()
        .expect("fleet runs");
    assert_eq!(
        fleet.status.code(),
        Some(4),
        "stderr: {}",
        String::from_utf8_lossy(&fleet.stderr)
    );
    let inventory: serde_json::Value = serde_json::from_slice(&fleet.stdout).expect("fleet JSON");
    assert_eq!(
        inventory.get("partial_failure"),
        Some(&serde_json::json!(true))
    );
    assert_eq!(inventory.get("total_units"), Some(&serde_json::json!(2)));
    let failed = inventory
        .get("failed_units")
        .and_then(serde_json::Value::as_array)
        .expect("failed units");
    assert_eq!(failed.len(), 1);

    let etc = root.path().join("etc");
    let usr = root.path().join("usr");
    write(
        &usr.join("demo.service"),
        "[Service]\nExecStart=/bin/true\nNoNewPrivileges=yes\n",
    );
    std::fs::create_dir_all(&etc).expect("etc dir");
    symlink(usr.join("demo.service"), etc.join("demo.service")).expect("unit symlink");
    let audit = Command::new(binary_path())
        .args(["audit", "--unit", "demo.service", "--offline", "--json"])
        .arg("--unit-dir")
        .arg(&etc)
        .arg("--unit-dir")
        .arg(&usr)
        .output()
        .expect("audit symlink unit runs");
    assert_eq!(
        audit.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&audit.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&audit.stdout).expect("audit JSON");
    assert_eq!(report.get("unit"), Some(&serde_json::json!("demo.service")));
    assert_eq!(
        report
            .get("assessments")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(8)
    );

    let real_candidate = root.path().join("real-candidate.conf");
    write(&real_candidate, "[Service]\nNoNewPrivileges=yes\n");
    let candidate_link = root.path().join("candidate-link.conf");
    symlink(&real_candidate, &candidate_link).expect("candidate symlink");
    let rejected = Command::new(binary_path())
        .args(["audit", "--unit", "demo.service", "--offline"])
        .arg("--unit-dir")
        .arg(&etc)
        .arg("--unit-dir")
        .arg(&usr)
        .arg("--candidate")
        .arg(&candidate_link)
        .output()
        .expect("candidate symlink audit runs");
    assert_eq!(
        rejected.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&rejected.stderr)
    );
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("symbolic link"));
}
