//! Capture, replay, and merge E2E regressions.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the capture workflow boundary"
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

fn v1_fixture() -> std::path::PathBuf {
    let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.push("sysdhardener-core");
    path.push("tests");
    path.push("fixtures");
    path.push("happy.json");
    path
}

fn observe_capture(dir: &std::path::Path, capture: &std::path::Path, max_events: Option<&str>) {
    let mut command = Command::new(binary_path());
    command
        .arg("observe")
        .arg("--output-dir")
        .arg(dir)
        .arg("--no-detailed")
        .arg("--no-concise")
        .arg("--capture-fixture")
        .arg(capture);
    if let Some(max) = max_events {
        command.arg("--max-events").arg(max);
    }
    command.arg(target_binary());
    let output = command.output().expect("observe runs");
    let expected = if max_events.is_some() { 6 } else { 0 };
    assert_eq!(
        output.status.code(),
        Some(expected),
        "capture observe must exit {expected}, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        capture.is_file(),
        "capture must exist: {}",
        capture.display()
    );
}

#[test]
fn captured_fixture_replays_deterministically() {
    let dir = unique_tempdir("capture-replay");
    let capture = dir.path().join("window-a.json");
    observe_capture(&dir.path().join("capture-out"), &capture, None);

    let replay_a = unique_tempdir("replay-a");
    let replay_b = unique_tempdir("replay-b");
    for out in [&replay_a, &replay_b] {
        let output = Command::new(binary_path())
            .arg("analyze-fixture")
            .arg("--output-dir")
            .arg(out.path())
            .arg("--json")
            .arg(out.path().join("report.json"))
            .arg(&capture)
            .output()
            .expect("replay runs");
        assert!(
            output.status.success(),
            "replay must exit 0, stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(
        std::fs::read(replay_a.path().join("report.json")).expect("report a"),
        std::fs::read(replay_b.path().join("report.json")).expect("report b"),
        "same captured fixture must replay byte-identically"
    );
}

#[test]
fn merge_preserves_provenance_loss_and_replays() {
    let dir = unique_tempdir("merge");
    let capture_a = dir.path().join("window-a.json");
    let capture_b = dir.path().join("window-b.json");
    observe_capture(&dir.path().join("capture-a"), &capture_a, None);
    observe_capture(&dir.path().join("capture-b"), &capture_b, Some("5"));
    let merged = dir.path().join("merged.json");
    let output = Command::new(binary_path())
        .arg("merge-fixtures")
        .arg("--output")
        .arg(&merged)
        .arg(&capture_a)
        .arg(&capture_b)
        .output()
        .expect("merge runs");
    assert!(
        output.status.success(),
        "merge must exit 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&merged).expect("merged readable"))
            .expect("merged JSON");
    assert_eq!(
        value
            .get("schema_version")
            .and_then(serde_json::Value::as_u64),
        Some(2)
    );
    assert_eq!(
        value
            .get("merged_from")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(2)
    );
    assert!(
        value
            .get("dropped_events")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|dropped| dropped > 0)
    );
    assert_eq!(
        value.get("truncated").and_then(serde_json::Value::as_bool),
        Some(true)
    );

    let replay = unique_tempdir("merge-replay");
    let output = Command::new(binary_path())
        .arg("analyze-fixture")
        .arg("--output-dir")
        .arg(replay.path())
        .arg("--json")
        .arg(replay.path().join("report.json"))
        .arg(&merged)
        .output()
        .expect("merged replay runs");
    assert!(
        output.status.success(),
        "merged replay must exit 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn merge_rejects_mixed_schema_versions_with_exit_three() {
    let dir = unique_tempdir("merge-mixed");
    let capture = dir.path().join("window-a.json");
    observe_capture(&dir.path().join("capture"), &capture, None);
    let output = Command::new(binary_path())
        .arg("merge-fixtures")
        .arg("--output")
        .arg(dir.path().join("merged.json"))
        .arg(v1_fixture())
        .arg(capture)
        .output()
        .expect("merge runs");
    assert_eq!(output.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("schema versions"), "stderr: {stderr}");
}
