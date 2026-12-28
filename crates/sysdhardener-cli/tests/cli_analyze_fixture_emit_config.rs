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

#[test]
fn require_actionable_changes_degraded_refusal_to_exit_six() {
    let dir = unique_tempdir("strict-refusal");
    let output = Command::new(binary_path())
        .arg("analyze-fixture")
        .arg(fixture_path("degraded.json"))
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--require-actionable")
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(6));
    assert!(dir.path().join("findings.txt").is_file());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("inconclusive"));
    assert!(stderr.contains("insufficient_evidence"), "stderr: {stderr}");
}

#[test]
fn successful_fixture_satisfies_require_actionable() {
    let dir = unique_tempdir("strict-success");
    let output = Command::new(binary_path())
        .arg("analyze-fixture")
        .arg(fixture_path("happy.json"))
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--require-actionable")
        .output()
        .expect("run");
    assert!(output.status.success());
    assert!(dir.path().join("findings.txt").is_file());
}

#[test]
fn refused_run_invalidates_old_config_and_preserves_unrelated_files() {
    let dir = unique_tempdir("stale-config");
    let config = dir.path().join("hardening.conf");
    let unrelated = dir.path().join("keep.txt");
    std::fs::write(&unrelated, "user data").expect("seed unrelated file");
    let success = Command::new(binary_path())
        .arg("analyze-fixture")
        .arg(fixture_path("happy.json"))
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--emit-config")
        .output()
        .expect("successful run");
    assert!(success.status.success());
    assert!(config.is_file());
    let output = Command::new(binary_path())
        .arg("analyze-fixture")
        .arg(fixture_path("degraded.json"))
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--emit-config")
        .output()
        .expect("run");
    assert!(output.status.success());
    assert!(!config.exists());
    assert_eq!(
        std::fs::read_to_string(unrelated).expect("read unrelated"),
        "user data"
    );
    let manifest =
        std::fs::read_to_string(dir.path().join(".sysdhardener-current-run")).expect("manifest");
    assert!(manifest.contains("state=complete"));
    assert!(manifest.contains("hardening_conf_current=false"));
}

#[test]
fn processing_failure_invalidates_old_config_and_manifest() {
    let dir = unique_tempdir("processing-failure-stale");
    let config = dir.path().join("hardening.conf");
    let unrelated = dir.path().join("keep.txt");
    std::fs::write(&unrelated, "user data").expect("seed unrelated file");
    let success = Command::new(binary_path())
        .arg("analyze-fixture")
        .arg(fixture_path("happy.json"))
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--emit-config")
        .output()
        .expect("successful run");
    assert!(success.status.success());
    assert!(config.is_file());

    let output = Command::new(binary_path())
        .arg("analyze-fixture")
        .arg(fixture_path("malformed.json"))
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--emit-config")
        .output()
        .expect("invalid fixture run");
    assert_eq!(output.status.code(), Some(3));
    assert!(
        !config.exists(),
        "processing failure must invalidate the previous run's owned configuration"
    );
    assert!(
        !dir.path().join(".sysdhardener-current-run").exists(),
        "abandoned run must not leave a current-run manifest"
    );
    assert_eq!(
        std::fs::read_to_string(unrelated).expect("read unrelated"),
        "user data"
    );
}

#[test]
fn sink_failure_invalidates_old_config_and_preserves_unrelated_files() {
    let dir = unique_tempdir("sink-failure-stale");
    let config = dir.path().join("hardening.conf");
    let unrelated = dir.path().join("keep.txt");
    std::fs::write(&unrelated, "user data").expect("seed unrelated file");
    let success = Command::new(binary_path())
        .arg("analyze-fixture")
        .arg(fixture_path("happy.json"))
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--emit-config")
        .output()
        .expect("successful run");
    assert!(success.status.success());
    assert!(config.is_file());

    let blocked_json = dir.path().join("blocked.json");
    std::fs::create_dir(&blocked_json).expect("blocked JSON destination");
    let output = Command::new(binary_path())
        .arg("analyze-fixture")
        .arg(fixture_path("happy.json"))
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--emit-config")
        .arg("--json")
        .arg(&blocked_json)
        .output()
        .expect("sink failure run");
    assert_eq!(output.status.code(), Some(5));
    assert!(
        !config.exists(),
        "sink failure must invalidate the previous run's owned configuration"
    );
    assert_eq!(
        std::fs::read_to_string(unrelated).expect("read unrelated"),
        "user data"
    );
    let manifest =
        std::fs::read_to_string(dir.path().join(".sysdhardener-current-run")).expect("manifest");
    assert!(manifest.contains("state=partial"));
    assert!(manifest.contains("hardening_conf_current=false"));
}
