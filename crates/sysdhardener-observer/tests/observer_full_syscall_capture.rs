//! Complete syscall capture contract for ptrace observe/attach.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the full-syscall capture contract directly"
)]

use std::process::{Command, Stdio};
use std::time::Duration;

use sysdhardener_core::{AddressFamily, CaptureLimits};
use sysdhardener_observer::{
    CaptureOptions, ObserveError, observe_command_with_limits_and_options,
    observe_command_with_status, observe_pid_with_limits,
};

fn syscall_target() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_syscall_target"))
}

fn repeating_target() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_repeating_target"))
}

#[test]
fn focused_observe_does_not_emit_catalog_syscall_family() {
    let mut command = Command::new(syscall_target());
    let events = observe_command_with_limits_and_options(
        &mut command,
        CaptureLimits::default(),
        None,
        CaptureOptions {
            capture_all_syscalls: false,
        },
    )
    .expect("focused observe succeeds")
    .into_events();
    assert!(
        !events
            .iter()
            .any(|event| event.address_family() == AddressFamily::Other("syscall")),
        "focused capture must keep the focused event set"
    );
}

#[test]
fn default_observe_captures_complete_catalog_syscalls_with_metadata() {
    let mut command = Command::new(syscall_target());
    let result = observe_command_with_status(&mut command).expect("full capture succeeds");
    let events = result.events();
    let names: std::collections::BTreeSet<&str> =
        events.iter().filter_map(|event| event.syscall()).collect();
    for expected in ["read", "brk", "close", "socket", "exit_group"] {
        assert!(
            names.contains(expected),
            "missing syscall {expected}; got {names:?}"
        );
    }
    assert!(
        events
            .iter()
            .any(|event| event.address_family() == AddressFamily::Other("syscall")),
        "unmodeled syscalls must use the syscall family tag"
    );
    assert!(events.iter().all(|event| event.syscall().is_some()));
    assert!(events.iter().all(|event| !event.args_unknown()));
}

#[test]
fn default_attach_captures_catalog_syscalls() {
    let mut target = Command::new(repeating_target())
        .stdout(Stdio::null())
        .spawn()
        .expect("target spawns");
    std::thread::sleep(Duration::from_millis(150));
    let pid = i32::try_from(target.id()).expect("pid fits i32");
    let limits = CaptureLimits::default().with_duration(Some(Duration::from_millis(500)));
    let result = match observe_pid_with_limits(pid, limits) {
        Ok(result) => result,
        Err(ObserveError::Privilege { .. }) => {
            let _ = target.kill();
            let _ = target.wait();
            eprintln!("skipping full attach test: host denies PTRACE_SEIZE");
            return;
        }
        Err(error) => panic!("full attach succeeds: {error}"),
    };
    let _ = target.kill();
    let _ = target.wait();
    assert!(
        result
            .events()
            .iter()
            .any(|event| event.syscall().is_some()),
        "attach full-capture mode must populate syscall metadata"
    );
    assert!(
        result
            .events()
            .iter()
            .any(|event| event.syscall() == Some("clock_nanosleep")
                || event.syscall() == Some("nanosleep")
                || event.syscall() == Some("write")),
        "attach must capture the target's catalog syscalls"
    );
}
