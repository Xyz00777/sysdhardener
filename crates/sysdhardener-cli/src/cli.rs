//! Command-line argument parsing for the `sysdhardener` binary.
//!
//! The binary exposes subcommands for analyzing fixtures (`analyze-fixture`),
//! live process observation (`observe`), process tree attachment (`attach`),
//! and optional eBPF cgroup tracing (`bpf-observe`),
//! plus the inherited `--help`/`--version` flags. The
//! `analyze-fixture` surface provides:
//! - positional `<FIXTURE>` (path to a v1 or v2 fixture envelope);
//! - required `--output-dir <DIR>`;
//! - opt-in `--json <PATH>` to write the report envelope v2;
//! - `--no-detailed` / `--no-concise` to drop a default file sink;
//! - `--max-trace-events <N>` (alias `--max-raw-events`) to cap the bounded raw-event TRACE
//!   emission (0 disables);
//! - opt-in `--trace-file <PATH>` for dedicated raw event debug logging;
//! - repeated `--verbose <LEVEL>` to drive the verbosity dial
//!   through `trace|debug|info|warn|error|off` (multiple uses are
//!   accepted but the first occurrence wins, `default` included).
//!
//! Parse errors are clap's: clap returns its own usage error to
//! stderr and exits with code 2. The "no selected file sink" case
//! (selecting `--no-detailed` and `--no-concise` without supplying
//! `--json`) is a *business* usage error, not a clap error; the
//! parser still returns a value and the binary maps the
//! validation to its own message + clap's exit code 2.

// `pub(crate)` items inside a private module trip
// `redundant_pub_crate`; the explicit marker is intentional for the
// sibling-module contract (`bpf_observe.rs` reuses the verbosity
// parser).
#![allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) markers document the sibling-module contract"
)]

use std::path::PathBuf;

use clap::Parser;

use crate::sinks_select::validate_sink_selection;
use crate::tracing_init::{Verbosity, resolve_verbosity};

/// Top-level clap entry point. The binary is `sysdhardener`; the
/// subcommand is `analyze-fixture`. Help and version are clap-owned
/// and produce the standard exit codes 0 and 2.
#[derive(Debug, Parser)]
#[command(
    name = "sysdhardener",
    about = "Provisional systemd hardening recommender.",
    long_about = "Analyzes fixture evidence or observes a real target, derives \
                  provisional systemd hardening recommendations, and writes \
                  selected output files. JSON is opt-in; lifecycle logs go to stderr.",
    version
)]
pub struct Cli {
    /// Subcommand to execute. `None` is impossible because `clap`
    /// returns its own error when the subcommand is missing.
    #[command(subcommand)]
    pub command: Commands,
}

/// Commands shipped in this deliverable.
#[derive(Debug, clap::Subcommand)]
pub enum Commands {
    /// Analyze a fixture envelope (v1 or v2) and write the recommendation
    /// artifacts to `--output-dir` (and optionally `--json`).
    AnalyzeFixture(AnalyzeFixtureArgs),
    /// Observe a real process: spawn the given command under the
    /// ptrace observer, capture process-tree syscall evidence, run it
    /// through the analysis engine, and write the recommendation
    /// artifacts. This is the live-observer mode of the product.
    Observe(ObserveArgs),
    /// Attach to an already-running process (the independent
    /// observer interposition): the target is not spawned by this
    /// tool and keeps its systemd-managed identity. Requires the
    /// ptrace permission (same-UID or root).
    Attach(AttachArgs),
    /// Observe a cgroup through eBPF; requires kernel support and permissions.
    #[cfg(feature = "bpf-observe")]
    BpfObserve(crate::bpf_observe::BpfObserveArgs),
    /// Merge multiple v2 capture fixtures into one replayable window.
    MergeFixtures(MergeFixturesArgs),
    /// Check kernel, permissions, backend, tools, and compatibility readiness.
    Doctor(crate::cli_ops::DoctorArgs),
    /// List compiled commands and hardening capabilities.
    Features(crate::discovery::FeaturesArgs),
    /// Show which parts of a service's lifecycle the capture covers.
    Coverage(crate::discovery::CoverageArgs),
    /// Sample a system service, including restarts, children and resources.
    Monitor(crate::monitor::MonitorArgs),
    /// Compare a proposed service policy with captured workloads offline.
    Validate(crate::validate::ValidateArgs),
    /// Explain findings, uncertainty, and suppression reasons for a fixture.
    Explain(crate::cli_ops::ExplainArgs),
    /// Audit an installed or explicit systemd unit and compare candidate policy.
    Audit(crate::cli_ops::AuditArgs),
    /// Convert fixture findings to Markdown, HTML, SARIF, `NixOS`, or JSON.
    Report(crate::cli_ops::ReportArgs),
    /// Compare two fixture snapshots for history/upgrade changes.
    History(crate::cli_ops::HistoryArgs),
    /// Aggregate report JSON files into a fleet inventory.
    Fleet(crate::cli_ops::FleetArgs),
    /// Manage policy profiles, baselines, and drift checks.
    Policy(crate::cli_policy::PolicyArgs),
    /// Generate shell completions for bash, zsh, fish, `PowerShell`, or Elvish.
    Completions(crate::cli_generate::CompletionsArgs),
    /// Render man pages to stdout or write all pages to a directory.
    Man(crate::cli_generate::ManArgs),
}
pub use crate::cli_attach::AttachArgs;
pub use crate::cli_observe::ObserveArgs;

/// The argument set for `sysdhardener merge-fixtures`.
#[derive(Debug, clap::Args)]
pub struct MergeFixturesArgs {
    /// Capture fixtures to merge, in window order.
    #[arg(
        value_name = "FIXTURE",
        required = true,
        num_args = 1..,
        help = "V2 capture fixtures to merge, in window order."
    )]
    pub fixtures: Vec<PathBuf>,

    /// Destination for the merged v2 fixture.
    #[arg(
        long = "output",
        value_name = "PATH",
        required = true,
        help = "Write the merged v2 fixture to this path."
    )]
    pub output: PathBuf,

    /// Optional fixture identifier override.
    #[arg(
        long = "fixture-id",
        value_name = "ID",
        help = "Override the deterministic merged fixture identifier."
    )]
    pub fixture_id: Option<String>,
}

/// The argument set for `sysdhardener analyze-fixture`. Clap
/// enforces the shape at the boundary. The parser
/// is a pure DTO: validation that is not a clap parse error
/// (e.g. "no selected file sink") lives in [`Self::validate`].
#[allow(
    clippy::struct_excessive_bools,
    reason = "clap flag fields map directly to mutually independent CLI switches"
)]
#[derive(Debug, clap::Args)]
pub struct AnalyzeFixtureArgs {
    /// Path to the fixture envelope (v1 or v2). Read from disk; rejected
    /// with exit code 3 when missing or malformed.
    #[arg(
        value_name = "FIXTURE",
        help = "Path to a fixture envelope (JSON, schema v1 or v2)."
    )]
    pub fixture: PathBuf,

    /// Output directory for the default file sinks
    /// (`<DIR>/findings.txt`, `<DIR>/hardening.conf`). Created
    /// recursively when missing.
    #[arg(
        long = "output-dir",
        value_name = "DIR",
        help = "Output directory for the detailed and concise file sinks."
    )]
    pub output_dir: PathBuf,

    /// Optional report envelope v2 JSON output. When unset, the
    /// JSON sink is not selected.
    #[arg(
        long = "json",
        value_name = "PATH",
        help = "Optional path for the report envelope v2 JSON sink."
    )]
    pub json: Option<PathBuf>,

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

    /// Explicit target systemd major version for compatibility gating.
    #[arg(
        long = "target-systemd-version",
        value_name = "MAJOR",
        help = "Explicit target systemd major version used for compatibility gating."
    )]
    pub target_systemd_version: Option<u32>,

    /// Explicit overrides for automatic seccomp assessment.
    #[command(flatten)]
    pub seccomp: crate::cli_seccomp::SeccompFlags,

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
    /// The first occurrence wins; later occurrences are accepted
    /// but ignored, matching the "verbosity is a dial,
    /// not a confidence input" contract.
    #[arg(
        long = "verbose",
        value_name = "LEVEL",
        num_args = 0..=1,
        default_missing_value = "default",
        help = "Verbosity level: trace|debug|info|warn|error|off (default: RUST_LOG or info)."
    )]
    pub verbose: Vec<String>,
}

pub(crate) fn validate_target_systemd_version(version: Option<u32>) -> Result<(), String> {
    if version == Some(0) {
        Err("--target-systemd-version must be greater than zero".to_owned())
    } else {
        Ok(())
    }
}

impl AnalyzeFixtureArgs {
    /// Return the resolved trace file path.
    #[must_use]
    pub(crate) fn trace_file_path(&self, verbosity: Verbosity) -> Option<PathBuf> {
        self.trace_file.clone().or_else(|| {
            (verbosity == Verbosity::Trace).then(|| self.output_dir.join("raw-events.log"))
        })
    }

    /// Business-level validation. Returns `Err(message)` when the
    /// caller selected no file sink at all, or when the optional
    /// `--json` path collides with a *selected* default sink's
    /// destination (a silent last-writer clobber). Both are usage
    /// errors assigned to exit code 2, owned by the binary
    /// boundary.
    pub(crate) fn validate(&self) -> Result<(), String> {
        validate_target_systemd_version(self.target_systemd_version)?;
        validate_sink_selection(
            self.no_detailed,
            self.no_concise,
            self.emit_config,
            self.json.as_deref(),
            None,
            &self.output_dir,
        )?;
        self.seccomp.validate()
    }

    /// Resolve the verbosity dial into a typed
    /// [`crate::tracing_init::Verbosity`]. Unknown strings map to
    /// `Default` (which itself falls back to `RUST_LOG` or `info`).
    /// The `Option<&str>` carries the raw unknown value so the
    /// binary can emit the fallback warning *after* the stderr
    /// subscriber is installed (a `tracing` event emitted before
    /// the subscriber exists is dropped).
    #[must_use]
    pub(crate) fn verbosity(&self) -> (Verbosity, Option<&str>) {
        resolve_verbosity(&self.verbose)
    }
}
