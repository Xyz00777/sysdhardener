//! Attach must cover descendants that already existed before the attach.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the attach tree contract directly"
)]

use std::process::{Command, Stdio};
use std::time::Duration;

use sysdhardener_core::{CaptureLimits, CoverageState};
use sysdhardener_observer::{ObserveError, observe_pid_with_limits};

fn target_binary() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_parent_child_target"))
}

#[test]
fn attach_captures_existing_parent_and_child_processes() {
    let mut target = Command::new(target_binary())
        .stdout(Stdio::null())
        .spawn()
        .expect("target must spawn");
    std::thread::sleep(Duration::from_millis(300));

    let parent_pid = i32::try_from(target.id()).expect("pid fits i32");
    let limits = CaptureLimits::default().with_duration(Some(Duration::from_millis(500)));
    let result = match observe_pid_with_limits(parent_pid, limits) {
        Ok(result) => result,
        Err(ObserveError::Privilege { .. }) => {
            let _ = target.kill();
            let _ = target.wait();
            eprintln!("skipping attach tree test: host denies PTRACE_SEIZE");
            return;
        }
        Err(error) => panic!("attach must succeed: {error}"),
    };

    let _ = target.kill();
    let _ = target.wait();

    let pids: std::collections::BTreeSet<i32> = result
        .events()
        .iter()
        .filter_map(sysdhardener_core::ObservedEvent::pid)
        .collect();
    assert!(
        pids.contains(&parent_pid),
        "parent events must be captured: {pids:?}"
    );
    assert!(
        pids.len() >= 2,
        "an already-running child process must also be traced: {pids:?}"
    );
    assert_eq!(result.process_tree(), CoverageState::Partial);
    assert!(!result.interrupted());
}
