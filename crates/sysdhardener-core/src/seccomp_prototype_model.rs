//! Types for the experimental seccomp prototype.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible types are re-exported by the public prototype module"
)]

//! Experimental seccomp evaluation prototype.
//!
//! **Experimental only.** This module is feature-gated behind
//! `seccomp-experimental`, is never wired into the production recommendation
//! pipeline or output projections, and always returns a policy labeled
//! `ExperimentalOnly` with `production_emission = false`. It exists to
//! evaluate allow-list vs deny-list safety; see `docs/seccomp-evaluation.md`.

/// Supported architectures for the prototype.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrototypeArchitecture {
    /// Linux x86-64.
    X86_64,
    /// Linux aarch64.
    Aarch64,
}

impl PrototypeArchitecture {
    /// Stable architecture name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    /// Parse an architecture name, returning an explicit unsupported request
    /// for anything other than `x86_64`/`aarch64` (fail-closed).
    #[must_use]
    pub fn parse(input: &str) -> ArchitectureRequest {
        match input {
            "x86_64" => ArchitectureRequest::Supported(Self::X86_64),
            "aarch64" => ArchitectureRequest::Supported(Self::Aarch64),
            other => ArchitectureRequest::Unsupported(other.to_owned()),
        }
    }
}

/// Architecture request; unsupported names are represented explicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchitectureRequest {
    /// A supported architecture.
    Supported(PrototypeArchitecture),
    /// An unsupported architecture name.
    Unsupported(String),
}

/// Filter strategy being evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterMode {
    /// Allow only listed groups/syscalls.
    AllowList,
    /// Deny listed groups/syscalls and allow everything else.
    DenyList,
}

impl FilterMode {
    /// Stable mode name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowList => "allowlist",
            Self::DenyList => "denylist",
        }
    }
}

/// Explicit kernel failure policy for blocked syscalls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailurePolicy {
    /// Return the given errno name (only `EPERM` and `ENOSYS` are allowed).
    ErrorNumber(&'static str),
}

/// An argument-sensitive predicate required for a syscall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgumentFilter {
    /// Syscall the predicate applies to.
    pub syscall: &'static str,
    /// Non-empty predicate description.
    pub predicate: &'static str,
}

/// Input evidence for one experimental prototype evaluation.
#[derive(Debug, Clone)]
pub struct PrototypeRequest<'a> {
    /// Requested architecture (unsupported values fail closed).
    pub architecture: ArchitectureRequest,
    /// Allow-list or deny-list mode.
    pub mode: FilterMode,
    /// Observed syscall names.
    pub observed_syscalls: &'a [&'a str],
    /// Required systemd syscall groups (at least one).
    pub syscall_groups: &'a [&'a str],
    /// Explicit argument-sensitive filters.
    pub argument_filters: &'a [ArgumentFilter],
    /// Whether the syscall set is complete.
    pub syscall_set_complete: bool,
    /// Whether argument decoding is complete.
    pub argument_decoding_complete: bool,
    /// Whether the observation window is complete.
    pub complete_window: bool,
    /// Number of independent windows evaluated.
    pub windows_evaluated: u32,
    /// Declared dropped events.
    pub dropped_events: u32,
    /// Explicit failure policy.
    pub failure_policy: FailurePolicy,
}

/// Why the prototype refused to produce an experimental policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrototypeRefusal {
    /// Architecture not supported.
    UnsupportedArchitecture(String),
    /// Window was not complete.
    IncompleteWindow,
    /// Fewer than two windows were evaluated.
    SingleWindow,
    /// Events were dropped.
    DroppedEvents,
    /// Partial syscall set supplied.
    PartialSyscallSet,
    /// Argument decoding was incomplete.
    IncompleteArgumentDecoding,
    /// No observed syscalls supplied.
    EmptySyscallSet,
    /// No syscall groups supplied.
    EmptySyscallGroups,
    /// Syscall not known for the architecture.
    UnknownSyscall(String),
    /// Unknown systemd syscall group.
    UnknownSyscallGroup(String),
    /// Missing argument-sensitive filter.
    MissingArgumentFilter(String),
    /// Invalid argument filter predicate.
    InvalidArgumentFilter(String),
    /// Invalid failure policy.
    InvalidFailurePolicy(&'static str),
}

impl PrototypeRefusal {
    /// Stable machine-readable refusal reason.
    #[must_use]
    pub fn as_str(&self) -> String {
        match self {
            Self::UnsupportedArchitecture(name) => format!("unsupported_architecture:{name}"),
            Self::IncompleteWindow => "incomplete_window".to_owned(),
            Self::SingleWindow => "single_window".to_owned(),
            Self::DroppedEvents => "dropped_events".to_owned(),
            Self::PartialSyscallSet => "partial_syscall_set".to_owned(),
            Self::IncompleteArgumentDecoding => "incomplete_argument_decoding".to_owned(),
            Self::EmptySyscallSet => "empty_syscall_set".to_owned(),
            Self::EmptySyscallGroups => "empty_syscall_groups".to_owned(),
            Self::UnknownSyscall(name) => format!("unknown_syscall:{name}"),
            Self::UnknownSyscallGroup(name) => format!("unknown_syscall_group:{name}"),
            Self::MissingArgumentFilter(name) => format!("missing_argument_filter:{name}"),
            Self::InvalidArgumentFilter(name) => format!("invalid_argument_filter:{name}"),
            Self::InvalidFailurePolicy(name) => format!("invalid_failure_policy:{name}"),
        }
    }
}

/// The prototype always labels its result experimental.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyLabel {
    /// Experimental only, never production-emitted.
    ExperimentalOnly,
}

/// The experimental policy artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExperimentalSeccompPolicy {
    pub(crate) label: PolicyLabel,
    pub(crate) architecture: PrototypeArchitecture,
    pub(crate) mode: FilterMode,
    pub(crate) system_call_filter: String,
    pub(crate) system_call_architectures: &'static str,
    pub(crate) system_call_error_number: &'static str,
    pub(crate) syscall_groups: Vec<String>,
    pub(crate) argument_filters: Vec<ArgumentFilter>,
    pub(crate) windows_evaluated: u32,
    pub(crate) production_emission: bool,
}

impl ExperimentalSeccompPolicy {
    /// Always `ExperimentalOnly`.
    #[must_use]
    pub const fn label(&self) -> PolicyLabel {
        self.label
    }

    /// Architecture of the policy.
    #[must_use]
    pub const fn architecture(&self) -> PrototypeArchitecture {
        self.architecture
    }

    /// Filter mode.
    #[must_use]
    pub const fn mode(&self) -> FilterMode {
        self.mode
    }

    /// Experimental `SystemCallFilter=` value.
    #[must_use]
    pub fn system_call_filter(&self) -> &str {
        &self.system_call_filter
    }

    /// Experimental `SystemCallArchitectures=` value.
    #[must_use]
    pub const fn system_call_architectures(&self) -> &'static str {
        self.system_call_architectures
    }

    /// Experimental `SystemCallErrorNumber=` value.
    #[must_use]
    pub const fn system_call_error_number(&self) -> &'static str {
        self.system_call_error_number
    }

    /// Validated syscall groups used by the policy.
    #[must_use]
    pub fn syscall_groups(&self) -> &[String] {
        &self.syscall_groups
    }

    /// Argument-sensitive filters attached to the policy.
    #[must_use]
    pub fn argument_filters(&self) -> &[ArgumentFilter] {
        &self.argument_filters
    }

    /// Windows evaluated for this experimental policy.
    #[must_use]
    pub const fn windows_evaluated(&self) -> u32 {
        self.windows_evaluated
    }

    /// Always `false`: the prototype must never emit production output.
    #[must_use]
    pub const fn is_production_emittable(&self) -> bool {
        self.production_emission
    }
}

/// Result of one prototype evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrototypeOutcome {
    /// Experimental policy (never production-emittable).
    ExperimentalPolicy(ExperimentalSeccompPolicy),
    /// Refused with a typed reason.
    Refused(PrototypeRefusal),
}
