//! Independent-observer attach: capture a running process's tree.
//!
//! The production interposition fork is the independent observer: it does
//! not spawn or modify the target — it attaches to an already-running
//! process (e.g. a systemd-managed unit), discovers its existing
//! descendants and threads, follows the whole tree, and detaches when the
//! observation window ends. `PTRACE_SEIZE` performs the attach; the
//! eBPF cgroup-attached mechanism remains the deferred future swap.

use sysdhardener_core::{CaptureLimits, ObservedEvent};

use crate::CaptureOptions;

use super::attach_seize::{RealAttachOps, seize_attachment};
use super::attach_tree::discover_attachment_plan;
use super::capture::OBSERVE_LOCK;
use super::capture::ObserveError;
use super::capture::TraceMode;
use super::capture::run_trace_loop;
use super::signal::install_forward_handlers;
use crate::ObservationResult;
use crate::TargetStatus;
use crate::identity::read_process_identity;

/// Attach to an already-running process (`pid`) and capture the
/// address-family and capability-relevant syscalls of its whole
/// process tree.
///
/// The target is not spawned by this tool and keeps its systemd-managed
/// identity; the observer attaches via `PTRACE_SEIZE`, follows every
/// fork/vfork/clone, and detaches when the target exits or the duration
/// window ends. Requires the ptrace permission (same-UID descendant, or
/// root; Yama `ptrace_scope` permits descendants).
///
/// # Errors
/// Returns [`ObserveError`] when the attach fails (target not found,
/// no ptrace permission, interrupted transition) or the wait loop hits
/// an unexpected state.
pub fn observe_pid(pid: libc::pid_t) -> Result<Vec<ObservedEvent>, ObserveError> {
    observe_pid_with_duration(pid, None)
}

/// Attach to an already-running process (`pid`) and capture syscalls
/// for up to `duration_ms` milliseconds (or until target exit if `None`).
///
/// # Errors
/// Returns [`ObserveError`] when the attach fails or the wait loop hits
/// an unexpected state.
pub fn observe_pid_with_duration(
    pid: libc::pid_t,
    duration_ms: Option<u64>,
) -> Result<Vec<ObservedEvent>, ObserveError> {
    let duration = duration_ms.map(std::time::Duration::from_millis);
    let limits = CaptureLimits::default().with_duration(duration);
    observe_pid_with_limits(pid, limits).map(ObservationResult::into_events)
}

/// Attach to an already-running process and capture under explicit
/// event, byte, and duration limits.
///
/// # Errors
/// Returns [`ObserveError`] when the attach fails or the wait loop hits
/// an unexpected state.
pub fn observe_pid_with_limits(
    pid: libc::pid_t,
    limits: CaptureLimits,
) -> Result<ObservationResult, ObserveError> {
    observe_pid_with_limits_and_options(pid, limits, CaptureOptions::default())
}

/// Attach to an existing process and capture with explicit limits/options.
///
/// # Errors
/// Returns [`ObserveError`] when the attach fails or the wait loop hits an
/// unexpected state.
pub fn observe_pid_with_limits_and_options(
    pid: libc::pid_t,
    limits: CaptureLimits,
    options: CaptureOptions,
) -> Result<ObservationResult, ObserveError> {
    let _guard = OBSERVE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _sig_guard = install_forward_handlers();
    let identity = read_process_identity(pid);
    let plan = discover_attachment_plan(pid)?;
    let seized = seize_attachment(&plan, &RealAttachOps)?;
    let capture = run_trace_loop(&seized.tids, TraceMode::Attach, limits, options)?;
    Ok(ObservationResult::new(
        capture.events,
        TargetStatus::Unknown,
        capture.stats,
        seized.coverage,
        capture.interrupted,
        identity,
    ))
}

/// Extract the systemd unit name from a cgroup path.
///
/// On a systemd host a unit's cgroup is `system.slice/<unit>.service`
/// (or `user.slice/.../app.slice/<unit>.service` for user units). The
/// unit name is the path component ending in `.service`. Returns
/// `None` when no such component is present (e.g. a non-systemd
/// hierarchy or a scope/session).
///
/// This is the "which systemd unit does this evidence belong to"
/// mapping the production observer needs: the cgroup path is the
/// attribution unit systemd sandboxes, and the unit name is the
/// human/systemd-API handle for it.
#[must_use]
pub fn systemd_unit_from_cgroup(cgroup: &str) -> Option<&str> {
    cgroup
        .trim_end_matches('/')
        .rsplit('/')
        .find(|component| component.ends_with(".service"))
}
