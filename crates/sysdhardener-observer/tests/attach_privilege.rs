//! Least-privilege attach contract tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the privilege boundary directly"
)]

use std::process::Command;
use std::time::Duration;

use sysdhardener_observer::{ObserveError, observe_pid_with_duration};

fn repeating_binary() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_repeating_target"))
}

fn uid_line(pid: u32) -> String {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("status readable");
    status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .expect("Uid line")
        .to_owned()
}

#[test]
fn same_uid_attach_needs_no_extra_privilege_and_preserves_identity() {
    let mut target = Command::new(repeating_binary())
        .spawn()
        .expect("target must spawn");
    std::thread::sleep(Duration::from_millis(100));
    let pid = target.id();
    let before = uid_line(pid);
    let attached_pid = i32::try_from(pid).expect("pid fits in i32");
    let events = match observe_pid_with_duration(attached_pid, Some(250)) {
        Ok(events) => events,
        Err(ObserveError::Privilege { .. }) => {
            let _ = target.kill();
            let _ = target.wait();
            eprintln!("skipping same-uid attach test: host denies PTRACE_SEIZE");
            return;
        }
        Err(error) => panic!("same-uid attach works: {error}"),
    };
    let after = uid_line(pid);
    let _ = target.kill();
    let _ = target.wait();

    assert!(!events.is_empty(), "attach must capture same-uid events");
    assert_eq!(before, after, "attach must not change target identity");
}

#[test]
fn missing_ptrace_permission_is_a_typed_capability_error() {
    let error = ObserveError::Privilege {
        operation: "PTRACE_SEIZE",
        pid: 42,
        errno: libc::EPERM,
    };
    let text = error.to_string();
    assert!(text.contains("CAP_SYS_PTRACE"), "diagnostic: {text}");
    assert!(text.contains("PTRACE_SEIZE"), "diagnostic: {text}");
    assert!(text.contains("errno"), "diagnostic: {text}");
}
