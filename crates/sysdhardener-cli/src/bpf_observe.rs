//! `bpf-observe` application logic (feature-gated: `bpf-observe`).
//!
//! Attaches the eBPF observer to a target cgroup and runs the
//! captured evidence through the standard analysis engine. The
//! cgroup sockaddr hooks fire pre-operation, so every event is
//! stamped `EventOutcome::Unknown`; an attempted family is a needed
//! family, so the observed families enter the `RestrictAddressFamilies=`
//! allow-list.
//!
//! This module is only compiled when the `bpf-observe` feature is
//! enabled (it pulls the aya-based loader into the binary).

use std::path::PathBuf;

use sysdhardener_core::BoundedEventBuffer;
use sysdhardener_core::CaptureLimits;
use sysdhardener_core::CoverageQuality;
use sysdhardener_core::EvidenceContext;
use sysdhardener_core::ProcessOutcome;

use crate::app::classify_analysis_error;
use crate::finalize::{abandon_on_failure, finalize_summary, processing_failure};
use crate::sinks_select::SinkSelection;

const EBPF_SECCOMP_REFUSAL: &str = "seccomp requires ptrace/fixture syscall evidence; cgroup eBPF capture covers socket families only";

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
        help = "Path to the compiled sysdhardener eBPF object (BPF ELF)."
    )]
    pub object: PathBuf,

    /// Cgroup directory to attach the sockaddr programs to.
    #[arg(
        long = "cgroup",
        value_name = "PATH",
        required = true,
        help = "Cgroup directory to attach the eBPF programs to."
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

/// Run one `bpf-observe` invocation.
///
/// The eBPF attach requires root/`CAP_BPF` and a BPF-enabled kernel;
/// any loader failure (object unreadable, garbage object, attach
/// denied) is a processing failure (exit 4).
#[must_use]
#[allow(
    clippy::too_many_lines,
    reason = "the eBPF observation flow keeps preflight, capture, fixture construction, analysis, and sink finalization explicit"
)]
pub fn run_bpf_observe(args: &BpfObserveArgs) -> ProcessOutcome {
    match args.seccomp.selection() {
        Ok(Some(_)) => return processing_failure(&args.output_dir, EBPF_SECCOMP_REFUSAL),
        Ok(None) => {}
        Err(message) => {
            return processing_failure(
                &args.output_dir,
                format!("invalid seccomp flags: {message}"),
            );
        }
    }
    let object_bytes = match crate::bpf_preflight::preflight_object(args) {
        Ok(bytes) => bytes,
        Err(outcome) => return abandon_on_failure(&args.output_dir, outcome),
    };
    if let Err(error) = crate::finalize::prepare_output_run(&args.output_dir) {
        return ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::OutputDirUnavailable {
            context: format!("cannot establish output-run ownership: {error}"),
        });
    }
    let cgroup_file = match std::fs::File::open(&args.cgroup) {
        Ok(file) => file,
        Err(error) => {
            return processing_failure(&args.output_dir, format!("failed to open cgroup: {error}"));
        }
    };

    let batch = match sysdhardener_bpf_loader::observe_cgroup_events_bounded(
        &object_bytes,
        &cgroup_file,
        args.duration_ms,
        args.max_events,
    ) {
        Ok(batch) => batch,
        Err(error) => {
            return processing_failure(&args.output_dir, format!("bpf observer failed: {error}"));
        }
    };
    let normalized_cgroup = sysdhardener_core::normalize_path(&args.cgroup);
    let cgroup_str = normalized_cgroup.to_str().map(|s| {
        let trimmed = s.trim_end_matches('/');
        if trimmed.is_empty() { "/" } else { trimmed }
    });
    let observed =
        sysdhardener_bpf_loader::sock_events_to_observed_with_cgroup(&batch.events, cgroup_str);
    let mut buffer = BoundedEventBuffer::new(CaptureLimits::from_millis(
        args.max_events,
        args.max_bytes,
        args.duration_ms,
    ));
    for event in observed {
        buffer.push(event);
    }
    let captured = buffer.finish();
    let stats = captured.stats;
    let dropped_events = batch.dropped_events.saturating_add(stats.dropped_events());
    let truncated = batch.limit_hit.is_some() || stats.limit_hit().is_some();
    let inconclusive = crate::live_outcome::classify_cgroup(
        captured.events.is_empty(),
        dropped_events,
        batch.limit_hit.or_else(|| stats.limit_hit()),
    );
    tracing::info!(
        target: "sysdhardener.cli",
        captured_events = captured.events.len(),
        dropped_events,
        capture_limit = ?batch.limit_hit,
        "eBPF observation complete"
    );
    let coverage = if truncated {
        CoverageQuality::Degraded
    } else {
        CoverageQuality::Complete
    };
    let fixture = crate::live_capture::with_capture_metadata(
        sysdhardener_core::Fixture::from_observation_with_id(
            crate::live_capture::window_id(args.capture_fixture.as_deref(), "cgroup-observer"),
            captured.events,
            coverage,
            dropped_events,
            truncated,
        ),
    )
    .with_target_systemd_version(args.target_systemd_version)
    .with_provenance(
        Some(args.cgroup.display().to_string()),
        None,
        args.scenario.clone(),
        Some(args.duration_ms),
    );
    let summary = match crate::live_capture::analyze(
        &fixture,
        args.max_trace_events,
        &[],
        EvidenceContext::cgroup_observed(),
        None,
    ) {
        Ok(summary) => summary,
        Err(error) => return abandon_on_failure(&args.output_dir, classify_analysis_error(error)),
    };

    finalize_summary(
        &summary,
        &SinkSelection::from_bpf(args),
        args.capture_fixture.as_deref().map(|path| (path, &fixture)),
        inconclusive,
    )
}
