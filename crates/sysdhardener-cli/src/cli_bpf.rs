//! Clap argument behavior for `bpf-observe`.

use std::path::PathBuf;

use crate::tracing_init::Verbosity;

/// Argument set for `sysdhardener bpf-observe`.
///
/// The target is a cgroup directory (the unit's cgroup path on a
/// systemd host, e.g. `/sys/fs/cgroup/system.slice/foo.service`); the
/// loader attaches the cgroup sockaddr programs to that cgroup.
#[derive(Debug, clap::Args)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "clap flag DTO carries independent boolean switches"
)]
pub struct BpfObserveArgs {
    /// Path to the compiled eBPF object (see `scripts/build-ebpf.sh`).
    #[arg(
        long = "object",
        value_name = "PATH",
        required = true,
        help = "Path to the trusted, compiled sysdhardener eBPF object (BPF ELF)."
    )]
    pub object: PathBuf,

    /// Cgroup directory to attach the sockaddr programs to.
    #[arg(
        long = "cgroup",
        value_name = "PATH",
        required = true,
        help = "Exact cgroup v2 directory to monitor (excludes descendant cgroups)."
    )]
    pub cgroup: PathBuf,

    /// Capture window in milliseconds.
    #[arg(
        long = "duration-ms",
        value_name = "N",
        default_value_t = 10_000,
        help = "Capture window in milliseconds (default: 10000)."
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

    /// Output directory for the default file sinks.
    #[arg(
        long = "output-dir",
        value_name = "DIR",
        help = "Output directory for the detailed and concise file sinks."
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
        help = "Write the observed cgroup window as a replayable v2 fixture."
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

    /// Drop the default detailed sink.
    #[arg(
        long = "no-detailed",
        help = "Do not write the detailed findings file.",
        default_value_t = false
    )]
    pub no_detailed: bool,

    /// Drop the default concise sink.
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

    /// Scenario label for this observation window.
    #[arg(
        long = "scenario",
        value_name = "NAME",
        help = "Scenario label recorded in fixture provenance (startup, normal, maintenance, recovery, shutdown)."
    )]
    pub scenario: Option<String>,

    /// Opt-in production seccomp flags.
    #[command(flatten)]
    pub seccomp: crate::cli_seccomp::SeccompFlags,

    /// Include per-process pid attribution in the detailed findings.
    #[arg(
        long = "show-pids",
        help = "Include the observed pids in the detailed findings.",
        default_value_t = false
    )]
    pub show_pids: bool,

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

    /// Verbosity dial.
    #[arg(
        long = "verbose",
        value_name = "LEVEL",
        num_args = 0..=1,
        default_missing_value = "default",
        help = "Verbosity level: trace|debug|info|warn|error|off (default: RUST_LOG or info)."
    )]
    pub verbose: Vec<String>,
}

impl BpfObserveArgs {
    /// Business-level sink validation (mirrors the other commands).
    pub(crate) fn validate(&self) -> Result<(), String> {
        crate::cli::validate_target_systemd_version(self.target_systemd_version)?;
        crate::sinks_select::validate_sink_selection(
            self.no_detailed,
            self.no_concise,
            self.emit_config,
            self.json.as_deref(),
            self.capture_fixture.as_deref(),
            &self.output_dir,
        )?;
        self.seccomp.validate()
    }

    /// Return the resolved trace file path.
    #[must_use]
    pub(crate) fn trace_file_path(&self, verbosity: Verbosity) -> Option<PathBuf> {
        self.trace_file.clone().or_else(|| {
            (verbosity == Verbosity::Trace).then(|| self.output_dir.join("raw-events.log"))
        })
    }

    /// Resolve the verbosity dial.
    #[must_use]
    pub(crate) fn verbosity(&self) -> (Verbosity, Option<&str>) {
        self.verbose
            .first()
            .map_or((Verbosity::Default, None), |raw| {
                crate::tracing_init::parse_verbosity(raw.as_str())
            })
    }
}
