//! E2E test for `sysdhardener observe`: the live-observer mode of
//! the product. The binary spawns the syscall target under the
//! ptrace observer, captures its real syscalls, runs them through
//! the analysis engine, and writes the recommendation artifacts.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests use expect/unwrap/panic for direct assertions on the boundary contract"
)]

mod common;

use std::process::Command;

use common::{binary_path, unique_tempdir};

/// Path to the syscall target binary. The bin lives in the observer
/// crate; the workspace target dir is shared, so the path is
/// `target/debug/syscall_target` relative to the workspace root.
fn target_binary() -> std::path::PathBuf {
    binary_path().with_file_name("syscall_target")
}

#[test]
fn observe_writes_findings_and_report_only_default_has_no_config() {
    let dir = unique_tempdir("observe");
    let fixture_path = dir.path().join("capture.json");
    let output = Command::new(binary_path())
        .arg("observe")
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--capture-fixture")
        .arg(&fixture_path)
        .arg(target_binary())
        .output()
        .expect("observe runs");
    assert!(
        output.status.success(),
        "observe must exit 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let findings = dir.path().join("findings.txt");
    let hardening = dir.path().join("hardening.conf");
    assert!(findings.is_file(), "findings.txt must exist: {findings:?}");
    assert!(
        !hardening.exists(),
        "report-only default must not write hardening.conf: {hardening:?}"
    );
    let findings_text = std::fs::read_to_string(&findings).expect("findings.txt readable");
    assert!(
        findings_text.contains("RestrictAddressFamilies"),
        "findings.txt must mention the directive, got: {findings_text}"
    );
    assert!(
        findings_text.contains("SRC-12"),
        "findings.txt must carry the observer source ID, got: {findings_text}"
    );
    let fixture = sysdhardener_core::parse_fixture_v2(
        &std::fs::read(fixture_path).expect("fixture readable"),
    )
    .expect("fixture JSON");
    assert_eq!(fixture.capture_architecture(), Some(std::env::consts::ARCH));
    assert!(
        fixture
            .executable_version()
            .is_some_and(|v| v.starts_with("stat-v1:"))
    );
    let captured = |name| fixture.events().iter().any(|e| e.syscall() == Some(name));
    assert!(captured("close"));
    assert!(
        !captured("setpriority"),
        "probe events leaked into workload"
    );
    let gaps = fixture.known_gaps();
    if gaps.is_empty() {
        assert!(!findings_text.contains("known_gaps: ["));
    } else {
        assert!(findings_text.contains(&format!("known_gaps: [{}]", gaps.join(", "))));
    }
}

#[test]
fn observe_compute_target_without_network_or_capabilities_succeeds_with_no_findings() {
    let dir = unique_tempdir("observe-compute");
    let output = Command::new(binary_path())
        .arg("observe")
        .arg("--output-dir")
        .arg(dir.path())
        .arg("true")
        .output()
        .expect("observe runs");
    assert!(
        output.status.success(),
        "observe must exit 0 on a successful compute target; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let findings = dir.path().join("findings.txt");
    assert!(findings.is_file());
    assert!(
        !dir.path().join("hardening.conf").exists(),
        "report-only default must not write hardening.conf"
    );
    let findings_text = std::fs::read_to_string(&findings).expect("read findings");
    assert!(
        !findings_text.contains("RestrictAddressFamilies"),
        "findings.txt must not contain RestrictAddressFamilies for non-network target"
    );
}

#[test]
fn observe_reports_nonzero_target_status_as_inconclusive_exit_six() {
    let dir = unique_tempdir("observe-nonzero-target");
    let fixture = dir.path().join("capture.json");
    let output = Command::new(binary_path())
        .arg("observe")
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--capture-fixture")
        .arg(&fixture)
        .arg("sh")
        .arg("-c")
        .arg("exit 23")
        .output()
        .expect("observe runs");

    assert_eq!(output.status.code(), Some(6));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("target_exit_code=23"), "stderr: {stderr}");
    assert!(stderr.contains("captured_events="), "stderr: {stderr}");
    assert!(stderr.contains("inconclusive"), "stderr: {stderr}");
    let capture = sysdhardener_core::parse_fixture_v2(&std::fs::read(fixture).expect("fixture"))
        .expect("fixture JSON");
    assert_eq!(
        capture.coverage(),
        sysdhardener_core::CoverageQuality::Degraded
    );
    let gaps = capture.known_gaps();
    assert!(gaps.iter().any(|gap| gap == "target_unsuccessful"));
    assert!(gaps.iter().any(|gap| gap == "inconclusive"));
    assert!(dir.path().join("findings.txt").is_file());
    assert!(!dir.path().join("hardening.conf").exists());
}

#[test]
fn require_actionable_turns_insufficient_live_evidence_into_exit_six() {
    let dir = unique_tempdir("observe-strict-refusal");
    let normal = Command::new(binary_path())
        .arg("observe")
        .arg("--output-dir")
        .arg(dir.path())
        .arg("true")
        .output()
        .expect("normal observe runs");
    assert!(normal.status.success());
    let strict = Command::new(binary_path())
        .arg("observe")
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--require-actionable")
        .args(["--max-events", "1"])
        .arg("true")
        .output()
        .expect("strict observe runs");
    assert_eq!(strict.status.code(), Some(6));
    assert!(dir.path().join("findings.txt").is_file());
    assert!(String::from_utf8_lossy(&strict.stderr).contains("inconclusive"));
}

#[test]
fn observe_with_json_writes_report_envelope() {
    let dir = unique_tempdir("observe-json");
    let json_path = dir.path().join("report.json");
    let output = Command::new(binary_path())
        .arg("observe")
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--json")
        .arg(&json_path)
        .arg(target_binary())
        .output()
        .expect("observe runs");
    assert!(
        output.status.success(),
        "observe must exit 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::fs::read_to_string(&json_path).expect("json readable");
    let value: serde_json::Value =
        serde_json::from_str(&text).expect("report envelope must be valid JSON");
    assert_eq!(
        value
            .get("schema_version")
            .and_then(serde_json::Value::as_i64),
        Some(2)
    );
    let findings = value
        .get("findings")
        .and_then(serde_json::Value::as_array)
        .expect("findings array");
    assert!(
        !findings.is_empty(),
        "the live observation must produce at least one finding"
    );
}

#[test]
fn observe_forwards_sigterm_on_stop_and_writes_output() {
    // The systemd stop flow: `systemctl stop` sends SIGTERM to the
    // service (the observer). The observer must forward the signal
    // to the target process tree, wait for it to die, and write the
    // recommendation before exiting cleanly.
    let dir = unique_tempdir("observe-stop");
    let mut child = Command::new(binary_path())
        .arg("observe")
        .arg("--output-dir")
        .arg(dir.path())
        .arg(sleepy_target_binary())
        .spawn()
        .expect("observe must spawn");
    std::thread::sleep(std::time::Duration::from_millis(500));
    // SAFETY: kill the observer process with SIGTERM, as systemd
    // would on `systemctl stop`.
    let pid = libc::pid_t::try_from(child.id()).expect("observer pid fits in pid_t");
    let _ = unsafe { libc::kill(pid, libc::SIGTERM) };
    let status = child
        .wait()
        .expect("observer must exit after forwarding SIGTERM");
    assert_eq!(
        status.code(),
        Some(6),
        "signaled target observation must be inconclusive, got {status:?}"
    );
    assert!(
        dir.path().join("findings.txt").is_file(),
        "the detailed report must be written after the stop"
    );
    assert!(
        !dir.path().join("hardening.conf").exists(),
        "report-only default must not write hardening.conf"
    );
}

#[test]
fn observe_passes_target_flags_without_intercepting_them() {
    let dir = unique_tempdir("observe-target-flags");
    // Pass flags that match sysdhardener's own option names (--output-dir, --verbose)
    // as arguments to the target command; trailing_var_arg ensures they are passed to the child.
    let output = Command::new(binary_path())
        .arg("observe")
        .arg("--output-dir")
        .arg(dir.path())
        .arg(target_binary())
        .arg("--output-dir")
        .arg("/ignored/child/path")
        .arg("--verbose")
        .arg("trace")
        .output()
        .expect("observe runs");
    assert!(
        output.status.success(),
        "observe must pass child flags without option collision; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(dir.path().join("findings.txt").is_file());
    assert!(!dir.path().join("hardening.conf").exists());
}

/// Path to the sleepy target binary: the long-running service that
/// must be terminated via signal forwarding.
fn sleepy_target_binary() -> std::path::PathBuf {
    binary_path().with_file_name("sleepy_target")
}
