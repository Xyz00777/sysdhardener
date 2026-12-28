//! An interrupted attach observation must exit inconclusive while keeping
//! diagnostic reports.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the attach interruption contract"
)]

mod common;

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::{binary_path, fixture_path, is_ptrace_permission_denied, unique_tempdir};

fn wait_until_traced(target: &Child, attach_process: &mut Child) -> bool {
    let status_path = format!("/proc/{}/status", target.id());
    let tracer_pid = attach_process.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if attach_process.try_wait().ok().flatten().is_some() {
            return false;
        }
        let traced = std::fs::read_to_string(&status_path).is_ok_and(|status| {
            status.lines().any(|line| {
                line.strip_prefix("TracerPid:")
                    .and_then(|value| value.trim().parse::<u32>().ok())
                    == Some(tracer_pid)
            })
        });
        assert!(
            traced || Instant::now() < deadline,
            "attach process never seized target {}",
            target.id()
        );
        if traced {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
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

#[test]
fn interrupted_attach_exits_six_and_records_interruption() {
    let dir = unique_tempdir("attach-interrupt");
    let seed = Command::new(binary_path())
        .arg("analyze-fixture")
        .arg(fixture_path("happy.json"))
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--emit-config")
        .output()
        .expect("seed fixture run");
    assert!(
        seed.status.success(),
        "seed failed: {}",
        String::from_utf8_lossy(&seed.stderr)
    );
    assert!(dir.path().join("hardening.conf").is_file());
    let mut target = Command::new(repeating_binary())
        .spawn()
        .expect("target spawns");
    std::thread::sleep(Duration::from_millis(150));
    let mut attach = Command::new(binary_path())
        .arg("attach")
        .arg("--output-dir")
        .arg(dir.path())
        .arg("--duration-ms")
        .arg("10000")
        .arg(target.id().to_string())
        .stderr(Stdio::piped())
        .spawn()
        .expect("attach spawns");
    let traced = wait_until_traced(&target, &mut attach);
    if !traced {
        let output = attach
            .wait_with_output()
            .expect("attach exits after permission failure");
        let _ = target.kill();
        let _ = target.wait();
        if is_ptrace_permission_denied(&output.stderr) {
            eprintln!("skipping interrupted attach test: host denies non-descendant ptrace");
            return;
        }
        panic!(
            "attach exited before seizing target: status {:?}, stderr: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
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
        "interruption must invalidate the previous run's owned configuration"
    );
    let manifest =
        std::fs::read_to_string(dir.path().join(".sysdhardener-current-run")).expect("manifest");
    assert!(manifest.contains("state=inconclusive"));
    assert!(manifest.contains("hardening_conf_current=false"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("inconclusive") && stderr.contains("interrupted"),
        "stderr must explain the interrupted observation: {stderr}"
    );
}
