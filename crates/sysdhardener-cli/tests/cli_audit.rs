//! Offline unit audit, loaded/offline comparison, and candidate guard tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on audit CLI behavior"
)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{binary_path, unique_tempdir};

fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("parent");
    }
    std::fs::write(path, text).expect("write");
}

fn stage_unit(root: &Path) -> (PathBuf, PathBuf) {
    let etc = root.join("etc");
    let usr = root.join("usr");
    let executable = binary_path();
    write(
        &usr.join("demo.service"),
        &format!(
            "[Service]\nExecStart={}\nUser=root\nProtectSystem=strict\n",
            executable.display()
        ),
    );
    write(
        &etc.join("demo.service.d/10-override.conf"),
        "[Service]\nNoNewPrivileges=yes\nReadWritePaths=/var/lib/demo\n",
    );
    (etc, usr)
}

#[test]
fn audit_resolves_overrides_and_reports_assessments_as_json() {
    let root = unique_tempdir("audit-basic");
    let (etc, usr) = stage_unit(root.path());
    let output = Command::new(binary_path())
        .args(["audit", "--unit", "demo.service", "--offline", "--json"])
        .arg("--unit-dir")
        .arg(&etc)
        .arg("--unit-dir")
        .arg(&usr)
        .output()
        .expect("audit runs");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("audit JSON");
    assert_eq!(report.get("unit"), Some(&serde_json::json!("demo.service")));
    assert_eq!(report.get("masked"), Some(&serde_json::json!(false)));
    assert_eq!(
        report
            .get("fragments")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(2)
    );
    assert_eq!(
        report
            .get("assessments")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(8)
    );
    assert_eq!(
        report
            .get("identity")
            .and_then(|identity| identity.get("user")),
        Some(&serde_json::json!("root"))
    );
    assert!(
        report
            .get("differences")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|diffs| diffs
                .iter()
                .any(|diff| { diff.get("resolution") == Some(&serde_json::json!("unresolved")) }))
    );
}

#[test]
fn candidate_weakening_or_invalid_unit_is_blocked_with_report_preserved() {
    let root = unique_tempdir("audit-candidate");
    let (etc, usr) = stage_unit(root.path());
    let candidate = root.path().join("candidate.conf");
    write(
        &candidate,
        "[Service]\nNoNewPrivileges=no\nReadWritePaths=/etc\n",
    );
    let output = Command::new(binary_path())
        .args(["audit", "--unit", "demo.service", "--offline", "--json"])
        .arg("--unit-dir")
        .arg(&etc)
        .arg("--unit-dir")
        .arg(&usr)
        .arg("--candidate")
        .arg(&candidate)
        .output()
        .expect("audit candidate runs");
    assert_eq!(output.status.code(), Some(4));
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("blocked report JSON");
    let candidate_report = report.get("candidate").expect("candidate report");
    assert_eq!(
        candidate_report
            .get("comparison")
            .and_then(|c| c.get("weakened")),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        candidate_report.get("blocked"),
        Some(&serde_json::json!(true))
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("candidate blocked"));

    let invalid = root.path().join("invalid.conf");
    write(
        &invalid,
        "[Service]\nNoNewPrivileges=yes\nReadWritePaths=/var/lib/demo\n",
    );
    let output = Command::new(binary_path())
        .args(["audit", "--unit", "demo.service", "--offline"])
        .arg("--unit-dir")
        .arg(&etc)
        .arg("--unit-dir")
        .arg(&usr)
        .arg("--candidate")
        .arg(&invalid)
        .output()
        .expect("audit safe candidate runs");
    let text = String::from_utf8_lossy(&output.stdout);
    if output.status.code() == Some(0) {
        assert!(text.contains("candidate_blocked: false"), "text: {text}");
        assert!(text.contains("unit_valid=Some(true)"), "text: {text}");
    } else {
        assert!(
            text.contains("tool_available=false") || text.contains("unit_valid=Some(false)"),
            "unexpected non-zero candidate verification: {text}"
        );
    }
}

#[test]
fn missing_unit_and_masked_unit_are_explicit() {
    let root = unique_tempdir("audit-missing");
    let etc = root.path().join("etc");
    std::fs::create_dir_all(&etc).expect("etc");
    let missing = Command::new(binary_path())
        .args(["audit", "--unit", "absent.service", "--offline"])
        .arg("--unit-dir")
        .arg(&etc)
        .output()
        .expect("missing audit runs");
    assert_eq!(missing.status.code(), Some(3));

    write(&etc.join("masked.service"), "");
    let masked = Command::new(binary_path())
        .args(["audit", "--unit", "masked.service", "--offline", "--json"])
        .arg("--unit-dir")
        .arg(&etc)
        .output()
        .expect("masked audit runs");
    assert_eq!(masked.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&masked.stdout).expect("mask JSON");
    assert_eq!(report.get("masked"), Some(&serde_json::json!(true)));

    let usage = Command::new(binary_path())
        .args(["audit"])
        .output()
        .expect("audit usage");
    assert_eq!(usage.status.code(), Some(2));
}
