//! CLI tests for policy profiles, baseline store, and drift checks.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on CLI policy workflows"
)]

mod common;

use std::process::Command;

use common::{binary_path, fixture_path, unique_tempdir};

fn write(path: &std::path::Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("parent");
    }
    std::fs::write(path, text).expect("write");
}

#[test]
fn policy_apply_uses_fixture_evidence_and_honors_exceptions() {
    let root = unique_tempdir("policy-apply");
    let unit = root.path().join("demo.service");
    write(
        &unit,
        "[Service]\nUser=app\nProtectSystem=full\nEnvironment=API_TOKEN=SECRET_POLICY_1\n",
    );
    let output = Command::new(binary_path())
        .args(["policy", "apply", "--profile", "strict", "--unit-file"])
        .arg(&unit)
        .arg("--fixture")
        .arg(fixture_path("happy.json"))
        .args(["--now-unix-ms", "100", "--json"])
        .output()
        .expect("apply runs");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("SECRET_POLICY_1"),
        "secret leaked: {stdout}"
    );
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("apply JSON");
    assert_eq!(report.get("refusal"), Some(&serde_json::Value::Null));
    let candidate = report.get("candidate").expect("candidate");
    assert_eq!(
        candidate
            .get("entries")
            .and_then(|entries| entries.get("NoNewPrivileges"))
            .and_then(|entry| entry.get("value")),
        Some(&serde_json::json!("yes"))
    );

    let degraded = Command::new(binary_path())
        .args(["policy", "apply", "--profile", "strict", "--unit-file"])
        .arg(&unit)
        .args(["--fixture"])
        .arg(fixture_path("degraded.json"))
        .args(["--json"])
        .output()
        .expect("degraded apply runs");
    assert_eq!(degraded.status.code(), Some(4));
    let report: serde_json::Value =
        serde_json::from_slice(&degraded.stdout).expect("degraded JSON");
    assert_eq!(
        report.get("refusal"),
        Some(&serde_json::json!("insufficient_evidence"))
    );

    let stricter = root.path().join("stricter.service");
    write(&stricter, "[Service]\nProtectHome=yes\n");
    let unsafe_change = Command::new(binary_path())
        .args(["policy", "apply", "--profile", "balanced", "--unit-file"])
        .arg(&stricter)
        .arg("--fixture")
        .arg(fixture_path("happy.json"))
        .args(["--json"])
        .output()
        .expect("unsafe apply runs");
    assert_eq!(unsafe_change.status.code(), Some(4));
    let report: serde_json::Value =
        serde_json::from_slice(&unsafe_change.stdout).expect("unsafe JSON");
    assert_eq!(
        report.get("refusal"),
        Some(&serde_json::json!("unsafe_change"))
    );

    let bad_profile = Command::new(binary_path())
        .args(["policy", "apply", "--profile", "bogus", "--unit-file"])
        .arg(&unit)
        .arg("--fixture")
        .arg(fixture_path("happy.json"))
        .output()
        .expect("bad profile runs");
    assert_eq!(bad_profile.status.code(), Some(2));
}

#[test]
fn approve_baseline_redacts_and_drift_detects_regression_and_expiry() {
    let root = unique_tempdir("policy-drift");
    let unit = root.path().join("demo.service");
    let baseline = root.path().join("baseline.json");
    write(
        &unit,
        "[Service]\nUser=app\nNoNewPrivileges=yes\nProtectSystem=full\nEnvironment=API_TOKEN=SECRET_BASELINE_2\n",
    );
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
        .arg(&baseline)
        .args(["--now-unix-ms", "100", "--json"])
        .output()
        .expect("approve runs");
    assert_eq!(
        approve.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&approve.stderr)
    );
    let baseline_text = std::fs::read_to_string(&baseline).expect("baseline file");
    assert!(!baseline_text.contains("SECRET_BASELINE_2"));
    assert!(baseline_text.contains("approved_by"));

    let same = Command::new(binary_path())
        .args(["policy", "drift", "--baseline"])
        .arg(&baseline)
        .arg("--unit-file")
        .arg(&unit)
        .args(["--now-unix-ms", "200", "--json"])
        .output()
        .expect("drift same runs");
    assert_eq!(same.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&same.stdout).expect("drift JSON");
    assert_eq!(report.get("unchanged"), Some(&serde_json::json!(true)));

    write(
        &unit,
        "[Service]\nUser=app\nNoNewPrivileges=no\nProtectSystem=full\n",
    );
    let regressed = Command::new(binary_path())
        .args(["policy", "drift", "--baseline"])
        .arg(&baseline)
        .arg("--unit-file")
        .arg(&unit)
        .args(["--now-unix-ms", "200", "--json"])
        .output()
        .expect("drift regression runs");
    assert_eq!(regressed.status.code(), Some(4));
    let report: serde_json::Value =
        serde_json::from_slice(&regressed.stdout).expect("regression JSON");
    assert_eq!(report.get("regressed"), Some(&serde_json::json!(true)));

    let exceptions = root.path().join("exceptions.json");
    write(
        &exceptions,
        r#"[{"directive":"ProtectSystem","value":"full","expires_unix_ms":150,"reason":"temporary"}]"#,
    );
    let expired = Command::new(binary_path())
        .args(["policy", "drift", "--baseline"])
        .arg(&baseline)
        .arg("--unit-file")
        .arg(&unit)
        .arg("--exceptions")
        .arg(&exceptions)
        .args(["--now-unix-ms", "200", "--json"])
        .output()
        .expect("drift expired runs");
    assert_eq!(expired.status.code(), Some(4));
    let report: serde_json::Value = serde_json::from_slice(&expired.stdout).expect("expired JSON");
    assert!(
        report
            .get("expired_exceptions")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|items| items.contains(&serde_json::json!("ProtectSystem:expired")))
    );
}
