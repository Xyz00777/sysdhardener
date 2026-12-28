//! CLI tests for user/trigger audits, policy diffs, workload coverage, and
//! generated completions/man pages.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on CLI extension behavior"
)]

mod common;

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
#[allow(
    clippy::too_many_lines,
    reason = "one end-to-end test covers user scope, triggers, JSON diff, and text diff together"
)]
fn audit_supports_user_units_triggers_and_unified_diff() {
    let root = unique_tempdir("audit-extensions");
    let config = root.path().join("config");
    let user_dir = config.join("systemd/user");
    write(
        &user_dir.join("demo.service"),
        "[Service]\nExecStart=/bin/true\nNoNewPrivileges=yes\nProtectSystem=full\nEnvironment=TOKEN=secret-one\n",
    );
    write(
        &user_dir.join("demo.socket"),
        "[Socket]\nListenStream=/run/user/1000/demo.sock\nService=demo.service\n",
    );
    write(
        &user_dir.join("demo.timer"),
        "[Timer]\nOnCalendar=daily\nUnit=demo.service\n",
    );
    let audit = Command::new(binary_path())
        .args([
            "audit",
            "--unit",
            "demo.service",
            "--user",
            "--offline",
            "--json",
        ])
        .env("XDG_CONFIG_HOME", &config)
        .env("HOME", root.path().join("home"))
        .output()
        .expect("audit runs");
    assert_eq!(
        audit.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&audit.stderr)
    );
    let stdout = String::from_utf8_lossy(&audit.stdout);
    assert!(!stdout.contains("secret-one"));
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("audit JSON");
    assert_eq!(report.get("user"), Some(&serde_json::json!(true)));
    assert_eq!(
        report.get("loaded").and_then(|loaded| loaded.get("scope")),
        Some(&serde_json::json!("user"))
    );
    let triggers = report
        .get("triggers")
        .and_then(serde_json::Value::as_array)
        .expect("triggers");
    assert_eq!(triggers.len(), 2);
    assert!(triggers.iter().any(|trigger| {
        trigger.get("unit") == Some(&serde_json::json!("demo.socket"))
            && trigger
                .get("settings")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|settings| {
                    settings.iter().any(|setting| {
                        setting.get("directive") == Some(&serde_json::json!("ListenStream"))
                    })
                })
    }));

    let socket = Command::new(binary_path())
        .args([
            "audit",
            "--unit",
            "demo.socket",
            "--user",
            "--offline",
            "--json",
        ])
        .env("XDG_CONFIG_HOME", &config)
        .env("HOME", root.path().join("home"))
        .output()
        .expect("socket audit runs");
    assert_eq!(socket.status.code(), Some(0));
    let socket_report: serde_json::Value =
        serde_json::from_slice(&socket.stdout).expect("socket JSON");
    assert_eq!(
        socket_report.get("unit"),
        Some(&serde_json::json!("demo.service"))
    );
    assert_eq!(
        socket_report.get("requested_unit"),
        Some(&serde_json::json!("demo.socket"))
    );

    let candidate = root.path().join("candidate.conf");
    write(
        &candidate,
        "[Service]\nProtectSystem=strict\nReadWritePaths=/var/lib/demo\nEnvironment=TOKEN=secret-two\n",
    );
    let diff_command = Command::new(binary_path())
        .args([
            "audit",
            "--unit",
            "demo.service",
            "--unit-dir",
            user_dir.to_str().expect("path"),
            "--offline",
            "--candidate",
            candidate.to_str().expect("path"),
            "--json",
        ])
        .output()
        .expect("candidate audit runs");
    let diff_stdout = String::from_utf8_lossy(&diff_command.stdout);
    assert!(!diff_stdout.contains("secret-two"));
    let candidate_report: serde_json::Value =
        serde_json::from_str(&diff_stdout).expect("candidate audit JSON");
    let diff = candidate_report
        .get("candidate")
        .and_then(|candidate| candidate.get("diff"))
        .and_then(serde_json::Value::as_str)
        .expect("diff string");
    assert!(diff.contains("--- a/demo.service"));
    assert!(diff.contains("+ProtectSystem=strict"));

    let text_diff = Command::new(binary_path())
        .args([
            "audit",
            "--unit",
            "demo.service",
            "--unit-dir",
            user_dir.to_str().expect("path"),
            "--offline",
            "--candidate",
            candidate.to_str().expect("path"),
            "--diff",
        ])
        .output()
        .expect("diff mode runs");
    let text = String::from_utf8_lossy(&text_diff.stdout);
    assert!(text.contains("--- a/demo.service"), "text: {text}");
    assert!(
        text.contains("+ReadWritePaths=/var/lib/demo"),
        "text: {text}"
    );

    let missing_candidate = Command::new(binary_path())
        .args(["audit", "--unit", "demo.service", "--offline", "--diff"])
        .output()
        .expect("bad diff usage");
    assert_eq!(missing_candidate.status.code(), Some(2));
}

#[test]
fn explain_and_report_surface_workload_coverage() {
    let explain = Command::new(binary_path())
        .args(["explain"])
        .arg(fixture_path("happy.json"))
        .arg("--json")
        .output()
        .expect("explain runs");
    assert_eq!(explain.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&explain.stdout).expect("explain JSON");
    let domains = report
        .get("workload_coverage")
        .and_then(|coverage| coverage.get("domains"))
        .and_then(serde_json::Value::as_array)
        .expect("workload domains");
    let address = domains
        .iter()
        .find(|entry| entry.get("domain") == Some(&serde_json::json!("address_families")))
        .expect("address domain");
    assert_eq!(
        address.get("activity"),
        Some(&serde_json::json!("exercised"))
    );
    let capabilities = domains
        .iter()
        .find(|entry| entry.get("domain") == Some(&serde_json::json!("capabilities")))
        .expect("capabilities domain");
    assert_eq!(
        capabilities.get("activity"),
        Some(&serde_json::json!("inferred_absent"))
    );

    let markdown = Command::new(binary_path())
        .args(["report"])
        .arg(fixture_path("happy.json"))
        .args(["--format", "markdown"])
        .output()
        .expect("markdown report runs");
    let text = String::from_utf8_lossy(&markdown.stdout);
    assert!(text.contains("## Workload coverage"), "text: {text}");
    assert!(text.contains("`address_families`"), "text: {text}");
    assert!(text.contains("inferred_absent"), "text: {text}");
}

#[test]
fn completions_and_man_pages_generate_for_supported_targets() {
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let output = Command::new(binary_path())
            .args(["completions", shell])
            .output()
            .expect("completions runs");
        assert_eq!(output.status.code(), Some(0), "shell: {shell}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("sysdhardener"),
            "shell {shell} output empty: {stdout}"
        );
    }
    let man = Command::new(binary_path())
        .args(["man"])
        .output()
        .expect("man runs");
    assert_eq!(man.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&man.stdout).contains(".TH sysdhardener"));

    let root = unique_tempdir("man-pages");
    let output = Command::new(binary_path())
        .args(["man", "--output-dir"])
        .arg(root.path())
        .output()
        .expect("man dir runs");
    assert_eq!(output.status.code(), Some(0));
    assert!(root.path().join("sysdhardener.1").is_file());
    assert!(root.path().join("sysdhardener-audit.1").is_file());
    assert!(root.path().join("sysdhardener-policy.1").is_file());
    for name in ["features", "coverage", "monitor", "validate", "doctor"] {
        assert!(root.path().join(format!("sysdhardener-{name}.1")).is_file());
    }
}
