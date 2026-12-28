//! CLI opt-in seccomp behavior contracts.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the opt-in seccomp CLI contract"
)]

use std::path::PathBuf;
use std::process::Command;

use assert_cmd::cargo::cargo_bin;

fn field<'a>(value: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    value
        .get(name)
        .unwrap_or_else(|| panic!("missing JSON field {name}"))
}

fn binary() -> PathBuf {
    cargo_bin("sysdhardener")
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sysd-seccomp-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("tempdir");
    dir
}

fn fixture(path: &PathBuf, syscall: &str, windows: bool) {
    let merged = if windows {
        r#","merged_from":["a","b"]"#
    } else {
        ""
    };
    let body = format!(
        r#"{{"schema_version":2,"fixture_id":"seccomp-fixture","first_timestamp_unix_ms":0,"last_timestamp_unix_ms":1,"coverage":"complete","seen_events":1,"dropped_events":0,"truncated":false,"capture_systemd_version":262{merged},"events":[{{"source_id":"SRC-12","event_id":"e1","timestamp_unix_ms":0,"address_family":"syscall","outcome":"success","args":"{syscall} family=syscall ret=0","syscall":"{syscall}"}}]}}"#
    );
    std::fs::write(path, body).expect("fixture write");
}

#[test]
fn allow_list_and_deny_list_emit_seccomp_findings_only_when_opted_in() {
    let dir = temp_dir("modes");
    let fixture_path = dir.join("fixture.json");
    fixture(&fixture_path, "read", true);
    let out = dir.join("allow-out");
    let report = dir.join("allow.json");
    let status = Command::new(binary())
        .args([
            "analyze-fixture",
            "--seccomp-mode",
            "allow-list",
            "--seccomp-groups",
            "@basic-io",
            "--emit-config",
            "--json",
        ])
        .arg(&report)
        .arg("--output-dir")
        .arg(&out)
        .arg(&fixture_path)
        .status()
        .expect("binary runs");
    assert_eq!(status.code(), Some(0));
    let report_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report).expect("report")).expect("json");
    let findings = field(&report_json, "findings")
        .as_array()
        .expect("findings");
    let filter = findings
        .iter()
        .find(|finding| finding.get("directive") == Some(&serde_json::json!("SystemCallFilter")))
        .and_then(|finding| finding.get("recommended_value"))
        .and_then(serde_json::Value::as_str)
        .expect("allow-list filter finding");
    assert_eq!(filter, "@basic-io read");
    assert!(findings.iter().any(|finding| {
        finding.get("directive") == Some(&serde_json::json!("SystemCallArchitectures"))
            && finding.get("recommended_value") == Some(&serde_json::json!("native"))
    }));
    assert!(findings.iter().any(|finding| {
        finding.get("directive") == Some(&serde_json::json!("SystemCallErrorNumber"))
            && finding.get("recommended_value") == Some(&serde_json::json!("EPERM"))
    }));
    assert!(
        field(&report_json, "coverage")
            .as_array()
            .expect("coverage")
            .iter()
            .any(|entry| {
                entry.get("domain") == Some(&serde_json::json!("syscalls"))
                    && entry.get("state") == Some(&serde_json::json!("complete"))
            })
    );

    let deny_report = dir.join("deny.json");
    let deny_out = dir.join("deny-out");
    let status = Command::new(binary())
        .args([
            "analyze-fixture",
            "--seccomp-mode",
            "deny-list",
            "--seccomp-groups",
            "@privileged",
            "--json",
        ])
        .arg(&deny_report)
        .args(["--output-dir"])
        .arg(&deny_out)
        .arg(&fixture_path)
        .status()
        .expect("binary runs");
    assert_eq!(status.code(), Some(0));
    let deny_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&deny_report).expect("deny json")).expect("json");
    let deny_filter = field(&deny_json, "findings")
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding.get("directive") == Some(&serde_json::json!("SystemCallFilter")))
        .and_then(|finding| finding.get("recommended_value"))
        .and_then(serde_json::Value::as_str)
        .expect("deny filter finding");
    assert!(deny_filter.starts_with("~@privileged "), "{deny_filter}");

    let default_report = dir.join("default.json");
    let default_out = dir.join("default-out");
    let status = Command::new(binary())
        .args(["analyze-fixture", "--json"])
        .arg(&default_report)
        .args(["--output-dir"])
        .arg(&default_out)
        .arg(&fixture_path)
        .status()
        .expect("binary runs");
    assert_eq!(status.code(), Some(0));
    let default_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&default_report).expect("default json"))
            .expect("json");
    assert!(!field(&default_json, "findings")
        .as_array()
        .expect("findings")
        .iter()
        .any(|finding| finding.get("directive") == Some(&serde_json::json!("SystemCallFilter"))));
}

#[test]
fn missing_or_invalid_seccomp_flags_and_single_window_refuse_config() {
    let dir = temp_dir("refusals");
    let fixture_path = dir.join("fixture.json");
    fixture(&fixture_path, "read", false);
    let out = dir.join("missing-groups");
    let status = Command::new(binary())
        .args([
            "analyze-fixture",
            "--seccomp-mode",
            "allow-list",
            "--output-dir",
        ])
        .arg(&out)
        .arg(&fixture_path)
        .output()
        .expect("binary runs");
    assert_eq!(status.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&status.stderr).contains("--seccomp-groups"));
    let bad_mode = Command::new(binary())
        .args([
            "analyze-fixture",
            "--seccomp-mode",
            "bogus",
            "--seccomp-groups",
            "@basic-io",
            "--output-dir",
        ])
        .arg(dir.join("bad"))
        .arg(&fixture_path)
        .output()
        .expect("binary runs");
    assert_eq!(bad_mode.status.code(), Some(2));

    let single_out = dir.join("single");
    let single = Command::new(binary())
        .args([
            "analyze-fixture",
            "--seccomp-mode",
            "allow-list",
            "--seccomp-groups",
            "@basic-io",
            "--emit-config",
            "--output-dir",
        ])
        .arg(&single_out)
        .arg(&fixture_path)
        .output()
        .expect("binary runs");
    assert!(String::from_utf8_lossy(&single.stderr).contains("single_window"));
    assert!(!single_out.join("hardening.conf").exists());
}

#[test]
fn sensitive_allowlist_refuses_without_emitting_config() {
    let dir = temp_dir("sensitive");
    let fixture_path = dir.join("fixture.json");
    fixture(&fixture_path, "mmap", true);
    let out = dir.join("out");
    let result = Command::new(binary())
        .args([
            "analyze-fixture",
            "--seccomp-mode",
            "allow-list",
            "--seccomp-groups",
            "@basic-io",
            "--emit-config",
            "--output-dir",
        ])
        .arg(&out)
        .arg(&fixture_path)
        .output()
        .expect("binary runs");
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("argument_predicate_not_emittable:mmap")
    );
    assert!(!out.join("hardening.conf").exists());
}

#[test]
fn help_surfaces_seccomp_flags_for_analysis_and_live_modes() {
    for sub in ["analyze-fixture", "observe", "attach"] {
        let output = Command::new(binary())
            .args([sub, "--help"])
            .output()
            .expect("help");
        assert!(output.status.success());
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            text.contains("--seccomp-mode"),
            "{sub} help missing seccomp-mode"
        );
        assert!(
            text.contains("--seccomp-groups"),
            "{sub} help missing seccomp-groups"
        );
    }
}
