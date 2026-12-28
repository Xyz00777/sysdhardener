//! A disposable tracer isolates waitpid(-1), signal handlers and alarms from
//! the real observation. Only a fixed-size delivery mask crosses that boundary.

use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use serde::Serialize;
use sysdhardener_core::{AddressFamily, CaptureLimits, EventOutcome, ObservedEvent};
use sysdhardener_observer::{TargetStatus, observe_command_with_limits};

pub const EXPECTED: &[&str] = &["getpeername", "setpriority", "getsockname", "socketpair"];
const MODE: &str = "__observer-probe";
// Successful worker exit codes 64..=79 encode one bit per syscall. Ordinary
// child exits, errors, panics and signal deaths must never look like success.
const MASK_BASE: u8 = 64;

#[derive(Debug, Serialize)]
pub struct ObserverProbe {
    pub status: &'static str,
    pub expected: &'static [&'static str],
    pub observed: Vec<&'static str>,
    pub known_gaps: Vec<&'static str>,
    pub error: Option<&'static str>,
}

fn delivery_mask(events: &[ObservedEvent]) -> u8 {
    let mut mask = 0;
    for (index, &name) in EXPECTED.iter().enumerate() {
        if events.iter().any(|event| {
            event.syscall() == Some(name)
                && event.outcome() == EventOutcome::Success
                && !event.args_unknown()
                && (name == "setpriority" || event.address_family() == AddressFamily::Unix)
        }) {
            mask |= 1 << index;
        }
    }
    mask
}

/// Private entry point before logging or argument parsing. Only the tracer
/// submode can spawn, and it always runs the fixed local workload.
pub fn run_child() -> ExitCode {
    if std::env::args_os().nth(2).as_deref() != Some(std::ffi::OsStr::new("trace")) {
        return if sysdhardener_observer::exercise_probe_syscalls().is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    let mut target = Command::new("/proc/self/exe");
    target.arg(MODE);
    let limits = CaptureLimits::from_millis(4096, 4 * 1024 * 1024, 2000);
    let Ok(result) = observe_command_with_limits(&mut target, limits) else {
        return ExitCode::from(2);
    };
    if result.target_status() != TargetStatus::Exited(0) {
        return ExitCode::from(3);
    }
    if result.stats().limit_hit().is_some()
        || result.stats().dropped_events() != 0
        || result.unknown_syscall()
    {
        return ExitCode::from(4);
    }
    ExitCode::from(MASK_BASE | delivery_mask(result.events()))
}

fn worker_mask() -> Result<u8, &'static str> {
    let start = Instant::now();
    let mut worker = Command::new("/proc/self/exe")
        .args([MODE, "trace"])
        .env_clear()
        .current_dir("/")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "cannot start isolated observer self-test")?;
    loop {
        match worker.try_wait() {
            Ok(Some(status)) => {
                return match status.code().and_then(|code| u8::try_from(code).ok()) {
                    Some(2) => Err("ptrace self-test unavailable or denied"),
                    Some(3) => Err("probe workload did not complete successfully"),
                    Some(4) => Err("probe capture incomplete or unknown syscall encountered"),
                    Some(code @ 65..=79) => Ok(code - MASK_BASE),
                    Some(MASK_BASE) => Err("no expected syscalls delivered"),
                    _ => Err("observer self-test worker failed"),
                };
            }
            Ok(None) if start.elapsed() < Duration::from_secs(3) => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => {
                let _ = worker.kill();
                let _ = worker.wait();
                return Err("observer self-test timed out or wait failed");
            }
        }
    }
}

fn summarize(result: Result<u8, &'static str>) -> ObserverProbe {
    let mut known_gaps = Vec::new();
    let mut observed = Vec::new();
    let mask = result.unwrap_or_default();
    for (index, &name) in EXPECTED.iter().enumerate() {
        if mask & (1 << index) == 0 {
            known_gaps.push(name);
        } else {
            observed.push(name);
        }
    }
    let status = if result.is_err() {
        known_gaps.push("observer_probe_failed");
        "failed"
    } else if known_gaps.is_empty() {
        "passed"
    } else {
        "partial"
    };
    ObserverProbe {
        status,
        expected: EXPECTED,
        observed,
        known_gaps,
        error: result.err(),
    }
}

pub fn run() -> ObserverProbe {
    summarize(worker_mask())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_delivery_is_scoped_and_failure_is_global() {
        let partial = summarize(Ok(0b1101));
        assert_eq!(partial.status, "partial");
        assert_eq!(partial.known_gaps, ["setpriority"]);
        let failed = summarize(Err("timeout"));
        assert!(failed.observed.is_empty());
        assert!(failed.known_gaps.contains(&"observer_probe_failed"));
        assert!(EXPECTED.iter().all(|gap| failed.known_gaps.contains(gap)));
        assert!(summarize(Ok(0b1111)).known_gaps.is_empty());
    }
}
