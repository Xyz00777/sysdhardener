//! Operational command tests for `doctor` and `explain`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on CLI operational reports"
)]

mod common;

use std::process::Command;

use common::{binary_path, fixture_path};

#[test]
fn doctor_reports_text_and_json_and_fails_when_tools_missing() {
    let output = Command::new(binary_path())
        .args(["doctor", "--json"])
        .output()
        .expect("doctor runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("doctor JSON");
    assert!(report.get("kernel_version").is_some());
    assert!(report.get("visibility").is_some());
    assert!(report.get("backends").is_some());
    assert!(report.get("tools").is_some());
    assert!(matches!(
        report
            .get("host_manager_bpf_framework")
            .and_then(serde_json::Value::as_str),
        Some("unknown" | "disabled" | "build_present_enforcement_unverified")
    ));
    assert!(report.get("suppression_reasons").is_some());
    let probe = report.get("observer_probe").expect("automatic self-test");
    let expected = probe
        .get("expected")
        .and_then(serde_json::Value::as_array)
        .expect("expected syscalls");
    let observed = probe
        .get("observed")
        .and_then(serde_json::Value::as_array)
        .expect("delivered syscalls");
    let gaps = probe
        .get("known_gaps")
        .and_then(serde_json::Value::as_array)
        .expect("runtime gaps");
    for syscall in ["socketpair", "getsockname", "getpeername", "setpriority"] {
        let name = serde_json::json!(syscall);
        assert!(expected.contains(&name));
        assert_ne!(observed.contains(&name), gaps.contains(&name));
    }
    assert!(
        observed.contains(&serde_json::json!("socketpair")),
        "real ptrace probe: {probe}"
    );
    let text = Command::new(binary_path())
        .arg("doctor")
        .output()
        .expect("doctor text");
    assert!(String::from_utf8_lossy(&text.stdout).contains("observer_probe: "));
    assert!(String::from_utf8_lossy(&text.stdout).contains("host_manager_bpf_framework: "));

    let missing = Command::new(binary_path())
        .args(["doctor", "--json"])
        .env("PATH", "")
        .output()
        .expect("doctor without PATH runs");
    assert_eq!(missing.status.code(), Some(4));
    let missing_stdout = String::from_utf8_lossy(&missing.stdout);
    let missing_report: serde_json::Value =
        serde_json::from_str(&missing_stdout).expect("missing-tools JSON");
    assert_eq!(missing_report.get("ok"), Some(&serde_json::json!(false)));
    assert!(
        !missing_report
            .get("missing_tools")
            .and_then(serde_json::Value::as_array)
            .expect("missing tools")
            .is_empty()
    );
    assert!(String::from_utf8_lossy(&missing.stderr).contains("missing tools"));

    let usage = Command::new(binary_path())
        .args(["doctor", "--target-systemd-version", "0"])
        .output()
        .expect("doctor usage runs");
    assert_eq!(usage.status.code(), Some(2));
}

#[test]
fn explain_reports_evidence_uncertainty_and_suppression_reasons() {
    let output = Command::new(binary_path())
        .args(["explain"])
        .arg(fixture_path("happy.json"))
        .arg("--json")
        .output()
        .expect("explain runs");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("explain JSON");
    assert_eq!(report.get("actionable"), Some(&serde_json::json!(true)));
    assert_eq!(
        report.get("target_systemd_version"),
        Some(&serde_json::json!(262))
    );
    let findings = report
        .get("findings")
        .and_then(serde_json::Value::as_array)
        .expect("findings");
    assert!(!findings.is_empty());
    assert!(findings.iter().all(|finding| {
        finding.get("evidence_domain").is_some()
            && finding.get("validation").is_some()
            && finding.get("event_loss").is_some()
    }));

    let ambient_output = Command::new(binary_path())
        .args(["explain"])
        .arg(fixture_path("kernel-restrictions.json"))
        .arg("--json")
        .output()
        .expect("ambient explain runs");
    let ambient_report: serde_json::Value =
        serde_json::from_slice(&ambient_output.stdout).expect("ambient explain JSON");
    let ambient = ambient_report
        .get("findings")
        .and_then(serde_json::Value::as_array)
        .expect("findings")
        .iter()
        .find(|finding| finding.get("directive") == Some(&serde_json::json!("AmbientCapabilities")))
        .expect("ambient finding explained");
    assert_eq!(ambient.get("advisory"), Some(&serde_json::json!(true)));
    assert_eq!(
        ambient.get("suppression_reason"),
        Some(&serde_json::json!("advisory_only"))
    );

    let degraded = Command::new(binary_path())
        .args(["explain"])
        .arg(fixture_path("degraded.json"))
        .arg("--json")
        .output()
        .expect("explain degraded runs");
    assert_eq!(degraded.status.code(), Some(0));
    let report: serde_json::Value =
        serde_json::from_slice(&degraded.stdout).expect("degraded explain JSON");
    assert_eq!(report.get("actionable"), Some(&serde_json::json!(false)));
    assert!(report.get("withheld_reason").is_some());
    let suppressed = report
        .get("findings")
        .and_then(serde_json::Value::as_array)
        .expect("findings")
        .iter()
        .filter_map(|finding| {
            finding
                .get("suppression_reason")
                .and_then(serde_json::Value::as_str)
        })
        .collect::<Vec<_>>();
    assert!(
        suppressed
            .iter()
            .any(|reason| reason.starts_with("evidence_insufficient")),
        "suppressed: {suppressed:?}"
    );
}

#[test]
fn explain_rejects_malformed_fixture_with_exit_three() {
    let output = Command::new(binary_path())
        .args(["explain"])
        .arg(fixture_path("malformed.json"))
        .output()
        .expect("explain malformed runs");
    assert_eq!(output.status.code(), Some(3));
}
