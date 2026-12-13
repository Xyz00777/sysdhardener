//! E2E target-crash status regression.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the crash-status boundary contract"
)]

mod common;

use std::process::Command;

use common::{binary_path, unique_tempdir};

#[test]
fn observe_reports_signaled_target_and_keeps_analysis_exit_zero() {
    let dir = unique_tempdir("observe-crash");
    let json = dir.path().join("report.json");
    let output = Command::new(binary_path())
        .arg("observe")
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--json")
        .arg(&json)
        .arg("sh")
        .arg("-c")
        .arg("kill -SEGV $$")
        .output()
        .expect("observe runs");
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("target_status=\"signaled\""),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("target_signal=11"), "stderr: {stderr}");
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json).expect("report readable"))
            .expect("report JSON");
    let status = value
        .get("target_status")
        .and_then(serde_json::Value::as_object)
        .expect("target status object");
    assert_eq!(
        status.get("kind").and_then(serde_json::Value::as_str),
        Some("signaled")
    );
    assert_eq!(
        status.get("signal").and_then(serde_json::Value::as_i64),
        Some(11)
    );
}
