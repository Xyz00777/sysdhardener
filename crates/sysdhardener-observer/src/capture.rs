//! Ptrace-based syscall capture loop.
//!
//! This is the **only** module in the workspace that calls raw libc.
//! The unsafe is confined here: `ptrace`, `waitpid`, and `PEEKDATA`
//! are inherently unsafe FFI. Every unsafe block has a safety comment
//! stating the invariant it relies on.

// `pub(super)` items inside a private module trip
// `redundant_pub_crate`; the explicit marker is intentional for the
// sibling-module contract (`attach.rs` reuses the trace loop).
#![allow(
    clippy::redundant_pub_crate,
    reason = "pub(super) markers document the sibling-module contract"
)]
//!
//! # Capture model
//!
//! The observer forks the target under `PTRACE_TRACEME`, then drives
//! it with `PTRACE_SYSCALL` (with `PTRACE_O_TRACESYSGOOD` so syscall
//! stops are distinguishable from signal stops). At each syscall
//! entry stop the register file is read (syscall number + arguments);
//! at the matching exit stop the return value is read. The pair is
//! decoded into an [`ObservedEvent`] and collected.
//!
//! # Whole-process-tree observation
//!
//! The observer follows every fork/vfork/clone the target performs
//! (`PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE`):
//! each new child is added to the tracee set with its own per-process
//! state, so the syscalls of the whole process tree — the service and
//! every subprocess it spawns — are captured from start to finish.
//!
//! # Signal forwarding
//!
//! The observer installs handlers for `SIGTERM` and `SIGINT` (the
//! signals systemd sends on `systemctl stop`). The handler only sets
//! an atomic flag; the wait loop notices the flag and resumes every
//! tracee with the signal, so the target process tree actually
//! terminates and the observer can write its output. The observer
//! never injects code and never modifies the target's memory.

use std::collections::HashMap;
use std::process::Command;
use std::sync::atomic::Ordering;

use sysdhardener_core::{BoundedEventBuffer, CaptureLimits, ObservedEvent, ProcessIdentity};

use crate::identity::current_process_identity;
use crate::live_metadata::init_deadline;
use crate::ptrace_abi::{capture_entry, handle_exit, read_regs};
use crate::signal::{
    FORWARD_SIGNAL, alarm_fired, disarm_timer, handle_forward_flag, install_forward_handlers,
};
use crate::spawn::spawn_tracee;
use crate::tracee::{
    TraceeState, clean_up_tracees, handle_fork_event, handle_tracee_exit, is_fork_event,
    register_new_tracee, resume, setup_trace_options, wait_for_stop,
};
use crate::{CaptureOptions, ObservationResult, TargetStatus, process_status::TraceCapture};

/// The tracing mode: spawn a child or attach to an existing process tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TraceMode {
    Spawn,
    Attach,
}

/// Typed failure of the capture loop.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ObserveError {
    /// The target could not be spawned.
    #[error("target could not be spawned: {0}")]
    Spawn(String),
    /// The ptrace wait loop hit an unexpected wait status.
    #[error("unexpected wait status: {0}")]
    Wait(String),
    /// Reading the register file failed.
    #[error("register read failed: {0}")]
    Registers(String),
    /// Reading the target's memory (sockaddr) failed.
    #[error("target memory read failed: {0}")]
    Memory(String),
    /// The observer lacked permission for a ptrace operation.
    #[error(
        "ptrace permission denied during {operation} for pid {pid} (errno {errno}); requires a same-uid descendant or CAP_SYS_PTRACE"
    )]
    Privilege {
        /// The ptrace operation that was denied.
        operation: &'static str,
        /// The target pid.
        pid: i32,
        /// The errno returned by ptrace.
        errno: i32,
    },
    /// A `PTRACE_INTERRUPT` transition failed.
    #[error("ptrace interrupt failed for pid {pid} (errno {errno})")]
    Interrupt {
        /// The thread whose interrupt failed.
        pid: i32,
        /// The errno returned by ptrace.
        errno: i32,
    },
}

/// The ptrace-based observer. A unit value; each [`observe`] call
/// spawns and traces a fresh target.
#[derive(Debug, Clone, Copy, Default)]
pub struct PtraceObserver;

impl PtraceObserver {
    /// Spawn `command` under ptrace, capture the address-family
    /// syscalls of the whole process tree, and return the typed event
    /// stream.
    ///
    /// # Errors
    /// Returns [`ObserveError`] when the target cannot be spawned or
    /// the wait loop hits an unexpected state.
    pub fn observe(&self, command: &mut Command) -> Result<Vec<ObservedEvent>, ObserveError> {
        observe_command(command)
    }
}

/// Serializes concurrent `observe_command` calls within one process.
/// The wait loop uses `waitpid(-1)`, which would otherwise reap
/// another thread's traced children, and the signal handlers are
/// process-global. The observer is a process-level operation; the
/// lock keeps two threads (e.g. tests in parallel) from interfering.
pub(super) static OBSERVE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Spawn `command` under ptrace and capture the address-family
/// syscalls of the whole process tree as typed events.
///
/// # Errors
/// Returns [`ObserveError`] when the target cannot be spawned or the
/// wait loop hits an unexpected state.
pub fn observe_command(command: &mut Command) -> Result<Vec<ObservedEvent>, ObserveError> {
    observe_command_with_status(command).map(ObservationResult::into_events)
}

/// Spawn `command` and capture process-tree events with its main-process status.
///
/// # Errors
/// Returns [`ObserveError`] when spawning or tracing fails.
pub fn observe_command_with_status(
    command: &mut Command,
) -> Result<ObservationResult, ObserveError> {
    observe_command_with_limits(command, CaptureLimits::default())
}

/// Spawn `command` and capture process-tree events under explicit
/// event, byte, and duration limits.
///
/// # Errors
/// Returns [`ObserveError`] when spawning or tracing fails.
pub fn observe_command_with_limits(
    command: &mut Command,
    limits: CaptureLimits,
) -> Result<ObservationResult, ObserveError> {
    observe_command_with_limits_and_identity(command, limits, None)
}

/// Spawn `command` under explicit limits with an optional target execution
/// identity. Changing identity requires root; specifying the current
/// identity is accepted without privilege changes.
///
/// # Errors
/// Returns [`ObserveError`] when spawning, credential transition, or
/// tracing fails.
pub fn observe_command_with_limits_and_identity(
    command: &mut Command,
    limits: CaptureLimits,
    identity: Option<&ProcessIdentity>,
) -> Result<ObservationResult, ObserveError> {
    observe_command_with_limits_and_options(command, limits, identity, CaptureOptions::default())
}

/// Spawn `command` with explicit limits, optional identity, and capture options.
///
/// # Errors
/// Returns [`ObserveError`] when spawning, credential transition, or
/// tracing fails.
pub fn observe_command_with_limits_and_options(
    command: &mut Command,
    limits: CaptureLimits,
    identity: Option<&ProcessIdentity>,
    options: CaptureOptions,
) -> Result<ObservationResult, ObserveError> {
    let _guard = OBSERVE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _sig_guard = install_forward_handlers();
    let current = current_process_identity();
    let changes_identity = identity.is_some_and(|requested| requested != &current);
    if changes_identity && unsafe { libc::geteuid() } != 0 {
        return Err(ObserveError::Spawn(
            "changing target uid/gid/groups requires root".to_owned(),
        ));
    }
    let pid = spawn_tracee(command, changes_identity.then_some(identity).flatten())?;
    let capture = run_trace_loop(&[pid], TraceMode::Spawn, limits, options)?;
    Ok(ObservationResult::new(
        capture,
        sysdhardener_core::CoverageState::Complete,
    ))
}

/// The main wait loop: drive every tracee until the process tree is
/// gone or the observation window elapses.
struct TraceLoopGuard<'a> {
    tracees: &'a mut HashMap<libc::pid_t, TraceeState>,
    mode: TraceMode,
}

impl Drop for TraceLoopGuard<'_> {
    fn drop(&mut self) {
        disarm_timer();
        clean_up_tracees(self.tracees, self.mode);
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "the ptrace wait loop is one state machine; extracting branches obscures the stop transitions"
)]
pub(super) fn run_trace_loop(
    initial_pids: &[libc::pid_t],
    mode: TraceMode,
    limits: CaptureLimits,
    options: CaptureOptions,
) -> Result<TraceCapture, ObserveError> {
    let deadline = init_deadline(limits.duration())?;
    let main_pid = initial_pids.first().copied().unwrap_or(0);
    // Parent: drive the trace loop over the whole process tree.
    let mut events = BoundedEventBuffer::new(limits);
    let mut main_status = TargetStatus::Unknown;
    let mut interrupted = false;
    let mut unknown_syscall = false;
    let mut executable_version = None;
    let mut identity = None;
    let mut tracees: HashMap<libc::pid_t, TraceeState> = initial_pids
        .iter()
        .map(|&p| (p, TraceeState::new()))
        .collect();
    let guard = TraceLoopGuard {
        tracees: &mut tracees,
        mode,
    };

    loop {
        if let Some(dl) = deadline {
            if std::time::Instant::now() >= dl || alarm_fired() {
                events.note_duration_limit();
                break;
            }
        }
        if mode == TraceMode::Attach && FORWARD_SIGNAL.load(Ordering::SeqCst) != 0 {
            FORWARD_SIGNAL.store(0, Ordering::SeqCst);
            interrupted = true;
            break;
        }
        if mode == TraceMode::Spawn && handle_forward_flag(guard.tracees) {
            continue;
        }

        let Some((waited, status)) = wait_for_stop()? else {
            // All tracees are gone; the observation is complete.
            break;
        };
        if waited == 0 {
            // EINTR: loop to re-check the forward flag or deadline.
            continue;
        }
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            if libc::WIFEXITED(status) {
                if let Some(state) = guard.tracees.get_mut(&waited) {
                    if let Some(event) =
                        crate::ptrace_abi::terminal_event(waited, events.seen_events(), state)
                    {
                        events.push(event);
                    }
                }
            }
            if waited == main_pid && mode == TraceMode::Spawn {
                main_status = TargetStatus::from_wait_status(status);
            }
            match handle_tracee_exit(waited, status, main_pid, mode, guard.tracees) {
                Ok(true) => break,
                Ok(false) => continue,
                Err(err) => return Err(err),
            }
        }
        if !libc::WIFSTOPPED(status) {
            return Err(ObserveError::Wait(format!("unexpected status {status}")));
        }

        let stop_sig: libc::c_int = libc::WSTOPSIG(status);
        let event: libc::c_int = (status >> 16) & 0xffff;

        // A fork/vfork/clone event: the new child is created stopped.
        // Read its pid, resume the parent, and let the main wait loop
        // pick up the child's initial stop (the unknown-pid branch
        // below sets its options when it arrives).
        if is_fork_event(event) {
            handle_fork_event(waited, guard.tracees)?;
            continue;
        }

        // A stop from an unknown pid: a newly forked child whose
        // initial stop arrived before (or without) the fork event.
        // Register it and set its options.
        if !guard.tracees.contains_key(&waited) {
            register_new_tracee(waited, guard.tracees)?;
            continue;
        }

        let state: &mut TraceeState = guard
            .tracees
            .get_mut(&waited)
            .ok_or_else(|| ObserveError::Wait(format!("untracked tracee {waited}")))?;

        if !state.options_set {
            // The first stop of a tracee (the exec stop for the
            // initial child, the creation stop for fork children).
            // Set the trace options so syscall stops carry
            // SIGTRAP|0x80 and fork events are reported.
            if waited == main_pid && mode == TraceMode::Spawn && stop_sig == libc::SIGTRAP {
                executable_version = crate::identity::executable_fingerprint(waited);
                identity = crate::identity::read_process_identity(waited);
            }
            setup_trace_options(waited)?;
            state.options_set = true;
            resume(waited, state, 0);
            continue;
        }

        if event == libc::PTRACE_EVENT_EXEC {
            // PTRACE_EVENT_EXEC occurs during execve before the syscall returns;
            // mark in_syscall = true so the upcoming execve syscall-exit stop is
            // recognized as an exit stop and does not invert subsequent syscalls.
            state.in_syscall = true;
            // Preserve the entry for a successful execve/execveat.
            resume(waited, state, 0);
            continue;
        }

        if event != 0 {
            // Ptrace event stops (e.g. PTRACE_EVENT_STOP, VFORK_DONE) are not
            // signal-delivery stops; never deliver stop_sig (SIGTRAP) as a signal.
            resume(waited, state, 0);
            continue;
        }

        if stop_sig == (libc::SIGTRAP | 0x80) {
            // Syscall stop.
            let regs = read_regs(waited)?;
            let is_entry: bool = !state.in_syscall;
            if is_entry {
                state.in_syscall = true;
                state.pending = capture_entry(waited, &regs, options.capture_all_syscalls);
                unknown_syscall |= options.capture_all_syscalls && state.pending.is_none();
            } else {
                state.in_syscall = false;
                let index: usize = usize::try_from(events.seen_events()).unwrap_or(usize::MAX);
                if let Some(event) = handle_exit(waited, &regs, index, state) {
                    events.push(event);
                }
            }
            resume(waited, state, 0);
        } else {
            // A signal stop: the tracee's own signal is pending;
            // deliver it (or the forward signal, if one is set).
            resume(waited, state, stop_sig);
        }
    }

    let captured = events.finish();
    let events = crate::live_endpoint::annotate_endpoint_stability(captured.events);
    Ok(TraceCapture {
        events,
        main_status,
        stats: captured.stats,
        interrupted,
        unknown_syscall,
        executable_version,
        identity,
    })
}
