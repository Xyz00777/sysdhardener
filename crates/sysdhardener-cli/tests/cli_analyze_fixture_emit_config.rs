//! Report-only default and `--emit-config` refusal contract.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the output-policy boundary"
)]

mod common;

use std::process::Command;

use common::{binary_path, fixture_path, unique_tempdir};

#[test]
fn emit_config_with_degraded_evidence_refuses_config_file() {
    let dir = unique_tempdir("emit-config-refused");
    let output = Command::new(binary_path())
        .arg("analyze-fixture")
        .arg(fixture_path("degraded.json"))
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--emit-config")
        .output()
        .expect("run");
    assert!(output.status.success());
    assert!(dir.path().join("findings.txt").is_file());
    assert!(
        !dir.path().join("hardening.conf").exists(),
        "incomplete evidence must refuse hardening.conf even with --emit-config"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("actionable configuration withheld")
            || stderr.contains("configuration output refused"),
        "stderr must carry a refusal diagnostic, got: {stderr}"
    );
}
