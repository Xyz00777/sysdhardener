//! Bounded observe E2E tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests use direct assertions on the boundary contract"
)]

mod common;

use std::process::Command;

use common::{binary_path, unique_tempdir};

fn target_binary() -> std::path::PathBuf {
    let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.pop();
    path.push("target");
    path.push("debug");
    path.push("syscall_target");
    path
}

fn sleepy_binary() -> std::path::PathBuf {
    let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.pop();
    path.push("target");
    path.push("debug");
    path.push("sleepy_target");
    path
}

#[test]
fn observe_event_budget_is_inconclusive_and_records_drops() {
    let dir = unique_tempdir("observe-event-budget");
    let json_path = dir.path().join("report.json");
    let output = Command::new(binary_path())
        .arg("observe")
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--json")
        .arg(&json_path)
        .arg("--max-events")
        .arg("1")
        .arg(target_binary())
        .output()
        .expect("observe runs");
    assert!(
        output.status.success(),
        "bounded observe must still exit 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json_path).expect("report readable"))
            .expect("report must be JSON");
    let loss = value
        .get("event_loss")
        .and_then(serde_json::Value::as_object)
        .expect("event_loss object");
    assert!(
        loss.get("dropped_events")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|dropped| dropped > 0),
        "event budget must record dropped events: {loss:?}"
    );
    assert_eq!(
        loss.get("truncated").and_then(serde_json::Value::as_bool),
        Some(true),
        "event budget must mark the window truncated"
    );
    assert_eq!(
        value
            .get("evidence_sufficient")
            .and_then(serde_json::Value::as_bool),
        Some(false),
        "truncated live evidence must remain inconclusive"
    );
    let conf = std::fs::read_to_string(dir.path().join("hardening.conf"))
        .expect("hardening.conf readable");
    assert!(
        !conf.contains("RestrictAddressFamilies="),
        "truncated live evidence must not emit actionable settings"
    );
}

#[test]
fn duration_budget_marks_process_tree_and_target_status_incomplete() {
    let dir = unique_tempdir("observe-duration-budget");
    let json = dir.path().join("report.json");
    let output = Command::new(binary_path())
        .arg("observe")
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--json")
        .arg(&json)
        .arg("--duration-ms")
        .arg("200")
        .arg(sleepy_binary())
        .output()
        .expect("observe runs");
    assert!(
        output.status.success(),
        "duration-bounded observe must exit 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json).expect("report readable"))
            .expect("report JSON");
    let loss = value
        .get("event_loss")
        .and_then(serde_json::Value::as_object)
        .expect("event_loss object");
    assert_eq!(
        loss.get("truncated").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        value
            .get("target_status")
            .and_then(serde_json::Value::as_object)
            .and_then(|status| status.get("kind"))
            .and_then(serde_json::Value::as_str),
        Some("unknown")
    );
    let coverage = value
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
