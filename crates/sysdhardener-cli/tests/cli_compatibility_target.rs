//! Compatibility target override and fail-closed config refusal tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the public CLI compatibility contract"
)]

mod common;

use std::process::Command;

use common::{binary_path, unique_tempdir};

fn write_unresolved_fixture(path: &std::path::Path) {
    std::fs::write(
        path,
        r#"{
            "schema_version": 1,
            "fixture_id": "unresolved-host",
            "first_timestamp_unix_ms": 1700000000000,
            "last_timestamp_unix_ms": 1700000001000,
            "coverage": "complete",
            "seen_events": 1,
            "dropped_events": 0,
            "events": [{
                "source_id": "SRC-01",
                "event_id": "evt-001",
                "timestamp_unix_ms": 1700000000000,
                "address_family": "unix",
                "outcome": "success",
                "args": "connect /var/run/sock"
            }]
        }"#,
    )
    .expect("fixture writes");
}

#[test]
fn unresolved_compatibility_refuses_config_but_explicit_target_authorizes_it() {
    let dir = unique_tempdir("target-gating");
    let fixture = dir.path().join("unresolved.json");
    write_unresolved_fixture(&fixture);

    let refused_out = dir.path().join("refused");
    let refused = Command::new(binary_path())
        .args(["analyze-fixture", "--emit-config", "--output-dir"])
        .arg(&refused_out)
        .arg(&fixture)
        .output()
        .expect("analyze-fixture runs");
    assert!(
        refused.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(refused_out.join("findings.txt").is_file());
    assert!(
        !refused_out.join("hardening.conf").exists(),
        "unknown compatibility must not authorize hardening.conf"
    );
    let refused_stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        refused_stderr.contains("configuration output refused")
            && refused_stderr.contains("no supported actionable settings"),
        "stderr: {refused_stderr}"
    );

    let allowed_out = dir.path().join("allowed");
    let allowed = Command::new(binary_path())
        .args([
            "analyze-fixture",
            "--target-systemd-version",
            "262",
            "--emit-config",
            "--output-dir",
        ])
        .arg(&allowed_out)
        .arg(&fixture)
        .output()
        .expect("analyze-fixture runs");
    assert!(
        allowed.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    let config = allowed_out.join("hardening.conf");
    assert!(
        config.is_file(),
        "explicit supported target must authorize config"
    );
    let text = std::fs::read_to_string(config).expect("config readable");
    assert!(
        text.contains("RestrictAddressFamilies=AF_UNIX"),
        "config: {text}"
    );
}

#[test]
fn strict_mode_treats_withheld_unknown_compatibility_as_inconclusive() {
    let dir = unique_tempdir("target-strict");
    let fixture = dir.path().join("unresolved.json");
    write_unresolved_fixture(&fixture);
    let out = dir.path().join("strict-refused");
    let report = dir.path().join("report.json");
    let output = Command::new(binary_path())
        .args([
            "analyze-fixture",
            "--require-actionable",
            "--emit-config",
            "--json",
        ])
        .arg(&report)
        .arg("--output-dir")
        .arg(&out)
        .arg(&fixture)
        .output()
        .expect("analyze-fixture runs");
    assert_eq!(output.status.code(), Some(6));
    assert!(out.join("findings.txt").is_file());
    assert!(
        report.is_file(),
        "strict refusal must preserve the JSON report"
    );
    assert!(!out.join("hardening.conf").exists());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("insufficient_evidence"),
        "strict refusal must name the reason, stderr: {stderr}"
    );
}

#[test]
fn zero_target_systemd_version_is_a_usage_error() {
    let dir = unique_tempdir("target-zero");
    let fixture = dir.path().join("unresolved.json");
    write_unresolved_fixture(&fixture);
    let output = Command::new(binary_path())
        .args([
            "analyze-fixture",
            "--target-systemd-version",
            "0",
            "--output-dir",
        ])
        .arg(dir.path().join("out"))
        .arg(&fixture)
        .output()
        .expect("analyze-fixture runs");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("must be greater than zero"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
