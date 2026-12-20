//! An interrupted attach observation must exit inconclusive while keeping
//! diagnostic reports.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the attach interruption contract"
)]

mod common;

use std::process::{Command, Stdio};
use std::time::Duration;

use common::{binary_path, unique_tempdir};

fn repeating_binary() -> std::path::PathBuf {
    let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.pop();
    path.push("target");
    path.push("debug");
    path.push("repeating_target");
    path
}

#[test]
fn interrupted_attach_exits_six_and_records_interruption() {
    let mut target = Command::new(repeating_binary())
        .spawn()
        .expect("target spawns");
    std::thread::sleep(Duration::from_millis(150));
    let dir = unique_tempdir("attach-interrupt");
    let attach = Command::new(binary_path())
        .arg("attach")
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--duration-ms")
        .arg("10000")
        .arg(target.id().to_string())
        .stderr(Stdio::piped())
        .spawn()
        .expect("attach spawns");
    std::thread::sleep(Duration::from_millis(350));
    let attach_pid = i32::try_from(attach.id()).expect("attach pid fits pid_t");
    // SAFETY: signal the attach process we spawned.
    unsafe {
        libc::kill(attach_pid, libc::SIGTERM);
    }
    let output = attach
        .wait_with_output()
        .expect("attach exits after SIGTERM");
    let _ = target.kill();
    let _ = target.wait();
    assert_eq!(
        output.status.code(),
        Some(6),
        "interrupted attach must exit inconclusive 6, got {:?}, stderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(dir.path().join("findings.txt").is_file());
    assert!(
        !dir.path().join("hardening.conf").exists(),
        "report-only default must not write hardening.conf"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("inconclusive") && stderr.contains("interrupted"),
        "stderr must explain the interrupted observation: {stderr}"
    );
}
