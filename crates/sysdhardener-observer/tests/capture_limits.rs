//! Bounded live-capture integration tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests use direct assertions on the capture contract"
)]

use std::process::Command;
use std::time::Duration;

use sysdhardener_core::{CaptureLimit, CaptureLimits};
use sysdhardener_observer::{ObserveError, observe_pid_with_limits};

fn repeating_binary() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_repeating_target"))
}

#[test]
fn attach_event_budget_caps_retained_events_and_reports_drops() {
    let mut target = Command::new(repeating_binary())
        .spawn()
        .expect("target must spawn");
    std::thread::sleep(Duration::from_millis(100));
    let pid = i32::try_from(target.id()).expect("target pid fits in i32");
    let limits = CaptureLimits::new(
        1,
        sysdhardener_core::DEFAULT_MAX_CAPTURE_BYTES,
        Some(Duration::from_millis(400)),
    );
    let result = match observe_pid_with_limits(pid, limits) {
        Ok(result) => result,
        Err(ObserveError::Privilege { .. }) => {
            let _ = target.kill();
            let _ = target.wait();
            eprintln!("skipping capture-limit attach test: host denies PTRACE_SEIZE");
            return;
        }
        Err(error) => panic!("bounded attach succeeds: {error}"),
    };
    let stats = result.stats();
    let _ = target.kill();
    let _ = target.wait();

    assert!(
        result.events().len() <= 1,
        "retained events must respect cap"
    );
    assert!(
        stats.dropped_events() > 0,
        "events beyond the cap must be reported dropped"
    );
    assert_eq!(stats.limit_hit(), Some(CaptureLimit::Events));
}

#[test]
fn attach_duration_budget_reports_duration_truncation() {
    let mut target = Command::new(repeating_binary())
        .spawn()
        .expect("target must spawn");
    std::thread::sleep(Duration::from_millis(100));
    let pid = i32::try_from(target.id()).expect("target pid fits in i32");
    let limits = CaptureLimits::new(
        sysdhardener_core::DEFAULT_MAX_CAPTURE_EVENTS,
        sysdhardener_core::DEFAULT_MAX_CAPTURE_BYTES,
        Some(Duration::from_millis(250)),
    );
    let result = match observe_pid_with_limits(pid, limits) {
        Ok(result) => result,
        Err(ObserveError::Privilege { .. }) => {
            let _ = target.kill();
            let _ = target.wait();
            eprintln!("skipping duration-limit attach test: host denies PTRACE_SEIZE");
            return;
        }
        Err(error) => panic!("bounded attach succeeds: {error}"),
    };
    let stats = result.stats();
    let _ = target.kill();
    let _ = target.wait();

    assert_eq!(stats.limit_hit(), Some(CaptureLimit::Duration));
    assert_eq!(stats.dropped_events(), 0);
}
