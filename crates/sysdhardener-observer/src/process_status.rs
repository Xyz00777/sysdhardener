//! Exit status of the command directly spawned by the observer.

#![allow(
    clippy::redundant_pub_crate,
    reason = "pub(super) marks sibling-module access within this private module"
)]

/// The target process's final status, distinct from any traced child status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetStatus {
    /// The process exited normally with this code.
    Exited(i32),
    /// The process was terminated by this signal number.
    Signaled(i32),
    /// The observation stopped before the target's termination was observed.
    Unknown,
}

impl TargetStatus {
    pub(super) const fn from_wait_status(status: libc::c_int) -> Self {
        if libc::WIFEXITED(status) {
            Self::Exited(libc::WEXITSTATUS(status))
        } else {
            Self::Signaled(libc::WTERMSIG(status))
        }
    }
}

/// Events, target status, and coverage accounting for one observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationResult {
    events: Vec<sysdhardener_core::ObservedEvent>,
    target_status: TargetStatus,
    stats: sysdhardener_core::CaptureStats,
    process_tree: sysdhardener_core::CoverageState,
    interrupted: bool,
    unknown_syscall: bool,
    executable_version: Option<String>,
    identity: Option<sysdhardener_core::ProcessIdentity>,
}

pub(super) struct TraceCapture {
    pub(super) events: Vec<sysdhardener_core::ObservedEvent>,
    pub(super) main_status: TargetStatus,
    pub(super) stats: sysdhardener_core::CaptureStats,
    pub(super) interrupted: bool,
    pub(super) unknown_syscall: bool,
    pub(super) executable_version: Option<String>,
    pub(super) identity: Option<sysdhardener_core::ProcessIdentity>,
}

impl ObservationResult {
    pub(super) fn new(
        capture: TraceCapture,
        process_tree: sysdhardener_core::CoverageState,
    ) -> Self {
        Self {
            events: capture.events,
            target_status: capture.main_status,
            stats: capture.stats,
            process_tree,
            interrupted: capture.interrupted,
            unknown_syscall: capture.unknown_syscall,
            executable_version: capture.executable_version,
            identity: capture.identity,
        }
    }

    /// Local metadata fingerprint of the initial executable at its exec stop.
    /// Absent for attach and when procfs does not expose the executable.
    #[must_use]
    pub fn executable_version(&self) -> Option<&str> {
        self.executable_version.as_deref()
    }

    /// How completely the observed process tree was covered.
    #[must_use]
    pub const fn process_tree(&self) -> sysdhardener_core::CoverageState {
        self.process_tree
    }

    /// Whether an attach observation was interrupted before its window ended.
    #[must_use]
    pub const fn interrupted(&self) -> bool {
        self.interrupted
    }

    /// Full capture encountered a syscall outside the architecture catalog.
    /// Sticky even when the retention budget is exhausted.
    #[must_use]
    pub const fn unknown_syscall(&self) -> bool {
        self.unknown_syscall
    }

    /// Actual observed process identity, when known.
    #[must_use]
    pub const fn identity(&self) -> Option<&sysdhardener_core::ProcessIdentity> {
        self.identity.as_ref()
    }

    /// Captured address-family syscall events from the process tree.
    #[must_use]
    pub fn events(&self) -> &[sysdhardener_core::ObservedEvent] {
        &self.events
    }

    /// Final status of the main spawned process, or [`TargetStatus::Unknown`]
    /// when observation ended before its termination was seen.
    #[must_use]
    pub const fn target_status(&self) -> TargetStatus {
        self.target_status
    }

    /// Retention accounting for the capture.
    #[must_use]
    pub const fn stats(&self) -> sysdhardener_core::CaptureStats {
        self.stats
    }

    /// Consume the result and return its captured events.
    #[must_use]
    pub fn into_events(self) -> Vec<sysdhardener_core::ObservedEvent> {
        self.events
    }
}
