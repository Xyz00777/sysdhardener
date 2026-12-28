//! CLI argument definitions for the `observe` subcommand.

use std::path::PathBuf;

use crate::cli_identity::validate_identity_flags;
use crate::sinks_select::validate_sink_selection;
use crate::tracing_init::{Verbosity, resolve_verbosity};

/// The argument set for `sysdhardener observe`: the program to run under
/// observation (variadic, so arguments are passed through); the output
/// surface mirrors `analyze-fixture`.
#[derive(Debug, clap::Args)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "clap flag DTO carries independent boolean switches"
)]
pub struct ObserveArgs {
    /// The command to run under observation, with its arguments.
    #[arg(
        value_name = "COMMAND",
        required = true,
        num_args = 1..,
        trailing_var_arg = true,
        help = "The program to run under observation, with its arguments."
    )]
    pub command: Vec<String>,

    /// Output directory for the file sinks (`findings.txt`, optionally
    /// `hardening.conf` with `--emit-config`). Created recursively.
    #[arg(
        long = "output-dir",
        value_name = "DIR",
        help = "Output directory for the detailed and optional concise file sinks."
    )]
    pub output_dir: PathBuf,

    /// Optional report envelope v2 JSON output.
    #[arg(
        long = "json",
        value_name = "PATH",
        help = "Optional path for the report envelope v2 JSON sink."
    )]
    pub json: Option<PathBuf>,

    /// Optional path for a v2 fixture capture.
    #[arg(
        long = "capture-fixture",
        value_name = "PATH",
        help = "Write the observed window as a replayable v2 fixture."
    )]
    pub capture_fixture: Option<PathBuf>,

    /// Emit the actionable systemd drop-in `hardening.conf`. Report-only
    /// is the default; incomplete evidence still refuses the file.
    #[arg(
        long = "emit-config",
        help = "Write actionable hardening.conf (report-only is the default).",
        default_value_t = false
    )]
    pub emit_config: bool,

    /// Return exit code 6 when evidence is insufficient for actionable analysis.
    #[arg(
        long = "require-actionable",
        help = "Fail with exit code 6 when evidence is inconclusive or insufficient."
    )]
    pub require_actionable: bool,

    /// Drop the default detailed (`<DIR>/findings.txt`) sink.
    #[arg(
        long = "no-detailed",
        help = "Do not write the detailed findings file.",
        default_value_t = false
    )]
    pub no_detailed: bool,

    /// Suppress the concise sink even when `--emit-config` is set.
    #[arg(
        long = "no-concise",
        help = "Do not write the concise hardening.conf file.",
        default_value_t = false
    )]
    pub no_concise: bool,

    /// Run the target under this user ID (requires root when changing).
    #[arg(
        long = "target-uid",
        value_name = "UID",
        help = "Target execution UID for the observed process."
    )]
    pub target_uid: Option<u32>,

    /// Run the target under this group ID (requires root when changing).
    #[arg(
        long = "target-gid",
        value_name = "GID",
        help = "Target execution GID for the observed process."
    )]
    pub target_gid: Option<u32>,

    /// Supplementary group IDs (comma-separated) for the target.
    #[arg(
        long = "target-groups",
        value_name = "GID,...",
        help = "Target supplementary group IDs (comma-separated)."
    )]
    pub target_groups: Option<String>,

    /// Emit an event for every syscall in the complete architecture catalog.
    #[arg(
        long = "capture-syscalls",
        hide = true,
        help = "Capture all catalog syscalls (default; retained for compatibility).",
        default_value_t = true
    )]
    pub capture_syscalls: bool,

    /// Explicit target systemd major version for compatibility gating.
    #[arg(
        long = "target-systemd-version",
        value_name = "MAJOR",
        help = "Explicit target systemd major version used for compatibility gating."
    )]
    pub target_systemd_version: Option<u32>,

    /// Scenario label for this observation window.
    #[arg(
        long = "scenario",
        value_name = "NAME",
        help = "Scenario label recorded in fixture provenance (startup, normal, maintenance, recovery, shutdown)."
    )]
    pub scenario: Option<String>,

    /// Explicit overrides for automatic seccomp assessment.
    #[command(flatten)]
    pub seccomp: crate::cli_seccomp::SeccompFlags,

    /// Include per-process pid attribution in the detailed findings when
    /// the evidence was captured live by the observer.
    #[arg(
        long = "show-pids",
        help = "Include the observing process tree's pids in the detailed findings.",
        default_value_t = false
    )]
    pub show_pids: bool,

    /// Observation duration in milliseconds (0 disables the limit).
    #[arg(
        long = "duration-ms",
        value_name = "MS",
        default_value_t = 300_000,
        help = "Observation duration in milliseconds (0 disables the limit)."
    )]
    pub duration_ms: u64,

    /// Maximum live events retained in memory.
    #[arg(
        long = "max-events",
        value_name = "N",
        default_value_t = sysdhardener_core::DEFAULT_MAX_CAPTURE_EVENTS,
        help = "Maximum live events retained in memory."
    )]
    pub max_events: usize,

    /// Maximum estimated live bytes retained in memory.
    #[arg(
        long = "max-bytes",
        value_name = "N",
        default_value_t = sysdhardener_core::DEFAULT_MAX_CAPTURE_BYTES,
        help = "Maximum estimated live bytes retained in memory."
    )]
    pub max_bytes: usize,

    /// Cap on raw event TRACE lines (0 disables).
    #[arg(
        long = "max-trace-events",
        alias = "max-raw-events",
        value_name = "N",
        help = "Cap on raw event TRACE lines (0 disables).",
        default_value_t = sysdhardener_core::DEFAULT_RAW_EVENT_LOG_LIMIT
    )]
    pub max_trace_events: usize,

    /// Optional file path to write raw event TRACE lines to.
    #[arg(
        long = "trace-file",
        value_name = "PATH",
        help = "Optional file path for raw event TRACE lines."
    )]
    pub trace_file: Option<PathBuf>,

    /// Verbosity dial. Accepts `trace`, `debug`, `info`, `warn`,
    /// `error`, `off`, or `default` (which defers to `RUST_LOG`).
    #[arg(
        long = "verbose",
        value_name = "LEVEL",
        num_args = 0..=1,
        default_missing_value = "default",
        help = "Verbosity level: trace|debug|info|warn|error|off (default: RUST_LOG or info)."
    )]
    pub verbose: Vec<String>,
}

impl ObserveArgs {
    /// Return the resolved trace file path.
    #[must_use]
    pub fn trace_file_path(&self, verbosity: Verbosity) -> Option<PathBuf> {
        self.trace_file.clone().or_else(|| {
            (verbosity == Verbosity::Trace).then(|| self.output_dir.join("raw-events.log"))
        })
    }

    /// Business-level validation: identity flags and sink selection.
    pub fn validate(&self) -> Result<(), String> {
        crate::cli::validate_target_systemd_version(self.target_systemd_version)?;
        validate_identity_flags(
            self.target_uid,
            self.target_gid,
            self.target_groups.as_deref(),
        )?;
        self.seccomp.validate()?;
        validate_sink_selection(
            self.no_detailed,
            self.no_concise,
            self.emit_config,
            self.json.as_deref(),
            self.capture_fixture.as_deref(),
            &self.output_dir,
        )
    }

    /// Resolve the verbosity dial.
    #[must_use]
    pub fn verbosity(&self) -> (Verbosity, Option<&str>) {
        resolve_verbosity(&self.verbose)
    }
}
