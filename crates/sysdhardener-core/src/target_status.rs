//! Report-level target process status.

use serde::Serialize;

/// Final status of the directly observed target, when one exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum TargetStatus {
    /// The target exited normally with this code.
    Exited {
        /// Process exit code.
        code: i32,
    },
    /// The target was terminated by this signal number.
    Signaled {
        /// Terminating signal number.
        signal: i32,
    },
    /// Observation ended before the target's final status was observed.
    Unknown,
    /// This observation mode has no directly spawned target.
    NotApplicable,
}
