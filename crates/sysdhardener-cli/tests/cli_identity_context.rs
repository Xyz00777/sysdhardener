//! Live execution identity recording and mismatch diagnostics.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the CLI identity contract"
)]

mod common;

use std::process::Command;
use std::time::Duration;

use common::{binary_path, is_ptrace_permission_denied, unique_tempdir};

fn target_binary() -> std::path::PathBuf {
    let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.pop();
    path.push("target");
    path.push("debug");
    path.push("syscall_target");
    path
}

fn repeating_binary() -> std::path::PathBuf {
    let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.pop();
    path.push("target");
    path.push("debug");
    path.push("repeating_target");
    path
}

struct CurrentIdentity {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
}

fn current_identity() -> CurrentIdentity {
    let status = std::fs::read_to_string("/proc/self/status").expect("status readable");
    let field = |name: &str| -> Vec<u32> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(|rest| {
                rest.split_whitespace()
                    .filter_map(|value| value.parse::<u32>().ok())
                    .collect()
            })
            .unwrap_or_default()
    };
    let uid_fields = field("Uid:");
    let gid_fields = field("Gid:");
    let mut groups = field("Groups:");
    groups.sort_unstable();
    groups.dedup();
    CurrentIdentity {
        uid: *uid_fields.get(1).expect("effective uid"),
        gid: *gid_fields.get(1).expect("effective gid"),
        groups,
    }
}

fn report_field<'a>(report: &'a serde_json::Value, path: &[&str]) -> &'a serde_json::Value {
    path.iter()
        .fold(report, |value, key| value.get(*key).expect("report field"))
}

#[test]
fn observe_with_explicit_current_identity_records_matching_context() {
    let current = current_identity();
    let groups: String = current
        .groups
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let dir = unique_tempdir("identity-observe");
    let json = dir.path().join("report.json");
    let output = Command::new(binary_path())
        .arg("observe")
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--json")
        .arg(&json)
        .arg("--target-uid")
        .arg(current.uid.to_string())
        .arg("--target-gid")
        .arg(current.gid.to_string())
        .arg("--target-groups")
        .arg(&groups)
        .arg(target_binary())
        .output()
        .expect("observe runs");
    assert!(
        output.status.success(),
        "observe with matching explicit identity must succeed; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json).expect("json readable"))
            .expect("report JSON");
    assert_eq!(
        report_field(&report, &["target_identity", "uid"]),
        &serde_json::json!(current.uid)
    );
    assert_eq!(
        report_field(&report, &["target_identity", "gid"]),
        &serde_json::json!(current.gid)
    );
    assert_eq!(
        report_field(&report, &["target_identity", "groups"]),
        &serde_json::json!(current.groups)
    );
    assert_eq!(
        report_field(&report, &["expected_identity", "uid"]),
        &serde_json::json!(current.uid)
    );
    assert_eq!(
        report_field(&report, &["identity_mismatch"]),
        &serde_json::json!(false)
    );
    assert!(report_field(&report, &["identity_warning"]).is_null());

    let detailed =
        std::fs::read_to_string(dir.path().join("findings.txt")).expect("findings readable");
    assert!(detailed.contains(&format!("target_identity: uid={}", current.uid)));
    assert!(detailed.contains("identity_mismatch: false"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("differs from the requested service context"),
        "matching context must not warn: {stderr}"
    );
}

#[test]
fn attach_with_different_expected_identity_records_mismatch_warning() {
    let current = current_identity();
    let expected_user = if current.uid == 0 { 12345 } else { 0 };
    let expected_group = if current.gid == 0 { 12345 } else { 0 };
    let mut target = Command::new(repeating_binary())
        .spawn()
        .expect("target spawns");
    std::thread::sleep(Duration::from_millis(150));
    let dir = unique_tempdir("identity-attach-mismatch");
    let json = dir.path().join("report.json");
    let output = Command::new(binary_path())
        .arg("attach")
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--json")
        .arg(&json)
        .arg("--duration-ms")
        .arg("250")
        .arg("--target-uid")
        .arg(expected_user.to_string())
        .arg("--target-gid")
        .arg(expected_group.to_string())
        .arg(target.id().to_string())
        .output()
        .expect("attach runs");
    let _ = target.kill();
    let _ = target.wait();
    if is_ptrace_permission_denied(&output.stderr) {
        eprintln!("skipping identity attach test: host denies non-descendant ptrace");
        return;
    }
    assert!(
        output.status.success(),
        "identity mismatch is a warning, not a failure; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json).expect("json readable"))
            .expect("report JSON");
    assert_eq!(
        report_field(&report, &["identity_mismatch"]),
        &serde_json::json!(true)
    );
    assert_eq!(
        report_field(&report, &["target_identity", "uid"]),
        &serde_json::json!(current.uid)
    );
    assert_eq!(
        report_field(&report, &["expected_identity", "uid"]),
        &serde_json::json!(expected_user)
    );
    assert!(
        report_field(&report, &["identity_warning"])
            .as_str()
            .is_some_and(|text| text.contains("service context")),
        "mismatch warning must be recorded: {report}"
    );
    let detailed =
        std::fs::read_to_string(dir.path().join("findings.txt")).expect("findings readable");
    assert!(detailed.contains("identity_mismatch: true"));
    assert!(detailed.contains("identity_warning:"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("identity_mismatch=true")
            && stderr.contains("differs from the requested service context"),
        "stderr must carry the mismatch warning: {stderr}"
    );
}

#[test]
fn identity_flag_without_gid_is_a_usage_error() {
    let dir = unique_tempdir("identity-usage");
    let output = Command::new(binary_path())
        .arg("observe")
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--target-uid")
        .arg("1000")
        .arg(target_binary())
        .output()
        .expect("observe runs");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--target-uid") && stderr.contains("--target-gid"),
        "stderr: {stderr}"
    );
}
