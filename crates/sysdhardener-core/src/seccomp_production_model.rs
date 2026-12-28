//! Production seccomp request, policy, and refusal types.

/// Explicit seccomp policy mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompMode {
    /// Allow only listed groups and observed syscalls.
    AllowList,
    /// Deny listed groups and unobserved dangerous syscalls.
    DenyList,
}

impl SeccompMode {
    /// Stable mode name used in diagnostics and docs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowList => "allow-list",
            Self::DenyList => "deny-list",
        }
    }

    /// Parse a CLI mode value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "allow-list" => Some(Self::AllowList),
            "deny-list" => Some(Self::DenyList),
            _ => None,
        }
    }
}

/// Typed refusal reason for seccomp policy derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeccompRefusal {
    /// Architecture is not `x86_64` or `aarch64`.
    UnsupportedArchitecture(String),
    /// Observation did not cover a complete window.
    IncompleteWindow,
    /// Fewer than two independent windows were merged.
    SingleWindow,
    /// Events were dropped during capture.
    DroppedEvents,
    /// Known observation gaps are present (for example undelivered ptrace stops).
    KnownObservationGaps,
    /// Structured syscall metadata was missing from an event.
    PartialSyscallSet,
    /// Argument decoding was incomplete or unknown.
    IncompleteArgumentDecoding,
    /// No observed syscalls were supplied.
    EmptySyscallSet,
    /// No systemd syscall groups were supplied.
    EmptySyscallGroups,
    /// Syscall is not known for the target architecture.
    UnknownSyscall(String),
    /// Syscall group is not in the closed group table.
    UnknownSyscallGroup(String),
    /// Host systemd major version is not in the verified table.
    UnsupportedSystemdVersion(u32),
    /// Argument-sensitive syscall cannot be represented safely by systemd.
    ArgumentPredicateNotEmittable(String),
    /// Deny group overlaps an observed syscall and would break the workload.
    DenyGroupOverlap {
        /// Selected deny group.
        group: String,
        /// Observed syscall inside the group.
        syscall: String,
    },
}

impl SeccompRefusal {
    /// Stable machine-readable refusal string.
    #[must_use]
    pub fn as_str(&self) -> String {
        match self {
            Self::UnsupportedArchitecture(name) => format!("unsupported_architecture:{name}"),
            Self::IncompleteWindow => "incomplete_window".to_owned(),
            Self::SingleWindow => "single_window".to_owned(),
            Self::DroppedEvents => "dropped_events".to_owned(),
            Self::KnownObservationGaps => "known_observation_gaps".to_owned(),
            Self::PartialSyscallSet => "partial_syscall_set".to_owned(),
            Self::IncompleteArgumentDecoding => "incomplete_argument_decoding".to_owned(),
            Self::EmptySyscallSet => "empty_syscall_set".to_owned(),
            Self::EmptySyscallGroups => "empty_syscall_groups".to_owned(),
            Self::UnknownSyscall(name) => format!("unknown_syscall:{name}"),
            Self::UnknownSyscallGroup(name) => format!("unknown_syscall_group:{name}"),
            Self::UnsupportedSystemdVersion(major) => {
                format!("unsupported_systemd_version:{major}")
            }
            Self::ArgumentPredicateNotEmittable(name) => {
                format!("argument_predicate_not_emittable:{name}")
            }
            Self::DenyGroupOverlap { group, syscall } => {
                format!("deny_group_overlap:{group}:{syscall}")
            }
        }
    }
}

/// Complete evidence request for production seccomp derivation.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "evidence-completeness flags are independent explicit request fields"
)]
pub struct SeccompRequest<'a> {
    /// Target architecture name.
    pub architecture: &'a str,
    /// Allow-list or deny-list mode.
    pub mode: SeccompMode,
    /// Explicitly supplied systemd syscall groups.
    pub groups: &'a [String],
    /// Canonical observed syscall names.
    pub observed_syscalls: &'a [String],
    /// Whether the observation window was complete.
    pub complete_window: bool,
    /// Whether every event carried structured syscall metadata.
    pub syscall_set_complete: bool,
    /// Whether every argument was decoded/known.
    pub argument_decoding_complete: bool,
    /// Number of independent merged windows.
    pub windows_evaluated: usize,
    /// Declared dropped events.
    pub dropped_events: u32,
    /// Whether a capture budget truncated the window.
    pub truncated: bool,
    /// Known observation gaps.
    pub known_gaps: &'a [String],
    /// Host systemd major version.
    pub systemd_version: u32,
}

/// CLI/analysis options for production seccomp derivation.
#[derive(Debug, Clone, Copy)]
pub struct SeccompOptions<'a> {
    /// Requested policy mode.
    pub mode: SeccompMode,
    /// Explicitly supplied group list.
    pub groups: &'a [String],
    /// Target architecture.
    pub architecture: &'a str,
    /// Host systemd major version (0 when unresolved).
    pub systemd_version: u32,
}

/// Derived production policy directives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeccompPolicy {
    pub(crate) mode: SeccompMode,
    pub(crate) filter: String,
    pub(crate) groups: Vec<String>,
    pub(crate) windows_evaluated: usize,
}

impl SeccompPolicy {
    /// Mode used to build the policy.
    #[must_use]
    pub const fn mode(&self) -> SeccompMode {
        self.mode
    }

    /// `SystemCallFilter=` value.
    #[must_use]
    pub fn filter(&self) -> &str {
        &self.filter
    }

    /// Always `native` for production candidates.
    #[must_use]
    pub const fn architectures(&self) -> &'static str {
        "native"
    }

    /// Always `EPERM` for production candidates.
    #[must_use]
    pub const fn error_number(&self) -> &'static str {
        "EPERM"
    }

    /// Validated groups used by the policy.
    #[must_use]
    pub fn groups(&self) -> &[String] {
        &self.groups
    }

    /// Independent windows evaluated.
    #[must_use]
    pub const fn windows_evaluated(&self) -> usize {
        self.windows_evaluated
    }
}
