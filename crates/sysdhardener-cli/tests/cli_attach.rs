//! E2E attach coverage test.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the attach boundary contract"
)]

mod common;

use std::process::Command;
use std::time::Duration;

use common::{binary_path, is_ptrace_permission_denied, unique_tempdir};

fn repeating_binary() -> std::path::PathBuf {
    let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.pop();
    path.push("target");
    path.push("debug");
    path.push("repeating_target");
    path
}

#[test]
fn attach_reports_partial_process_tree_and_withholds_settings() {
    let mut target = Command::new(repeating_binary())
        .spawn()
        .expect("target must spawn");
    std::thread::sleep(Duration::from_millis(150));
    let pid = target.id().to_string();
    let dir = unique_tempdir("attach-partial");
    let json = dir.path().join("report.json");
    let output = Command::new(binary_path())
        .arg("attach")
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--json")
        .arg(&json)
        .arg("--duration-ms")
        .arg("250")
        .arg(&pid)
        .output()
        .expect("attach runs");
    let _ = target.kill();
    let _ = target.wait();
    if is_ptrace_permission_denied(&output.stderr) {
        eprintln!("skipping attach test: host denies non-descendant ptrace");
        return;
    }
    assert!(
        output.status.success(),
        "attach must exit 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json).expect("report readable"))
            .expect("report JSON");
    assert_eq!(
        value
            .get("execution_context")
            .and_then(serde_json::Value::as_str),
        Some("attach_observed")
    );
    assert_eq!(
        value
            .get("evidence_sufficient")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
    let coverage = value
        .get("coverage")
        .and_then(serde_json::Value::as_array)
        .expect("coverage array");
    assert!(coverage.iter().any(|entry| {
        entry.get("domain").and_then(serde_json::Value::as_str) == Some("process_tree")
            && entry.get("state").and_then(serde_json::Value::as_str) == Some("partial")
    }));
    assert!(
        !dir.path().join("hardening.conf").exists(),
        "report-only default must not write hardening.conf"
    );
}
