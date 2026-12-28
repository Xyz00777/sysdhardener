//! `bpf-observe` application logic (feature-gated: `bpf-observe`).
//!
//! Attaches the eBPF observer to a target cgroup and runs the
//! captured evidence through the standard analysis engine. Socket hooks
//! report attempts; only matched syscall exits supply return categories.
//!
//! This module is only compiled when the `bpf-observe` feature is
//! enabled (it pulls the aya-based loader into the binary).

use sysdhardener_core::BoundedEventBuffer;
use sysdhardener_core::CaptureLimits;
use sysdhardener_core::CoverageQuality;
use sysdhardener_core::EvidenceContext;
use sysdhardener_core::ProcessOutcome;

use crate::app::classify_analysis_error;
use crate::finalize::{abandon_on_failure, finalize_summary, processing_failure};
use crate::sinks_select::SinkSelection;

const EBPF_SECCOMP_REFUSAL: &str = "seccomp requires ptrace/fixture syscall evidence; cgroup eBPF cannot establish syscall ABI or argument coverage";
const BPF_GAPS: &[&str] = &[
    "exact_cgroup_only",
    "syscall_abi_unverified",
    "argument_coverage_incomplete",
];

pub use crate::cli_bpf::BpfObserveArgs;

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

    let batch = match sysdhardener_bpf_loader::observe_activity(
        &object_bytes,
        &cgroup_file,
        args.duration_ms,
        args.max_events
            .min(args.max_bytes / sysdhardener_bpf_loader::ActivityBatch::FRAME_BYTES),
    ) {
        Ok(batch) => batch,
        Err(error) => {
            return processing_failure(&args.output_dir, format!("bpf observer failed: {error}"));
        }
    };
    let normalized_cgroup = sysdhardener_core::normalize_path(&args.cgroup);
    let Some(cgroup_str) = normalized_cgroup.to_str() else {
        return processing_failure(&args.output_dir, "invalid cgroup label");
    };
    let mut buffer = BoundedEventBuffer::new(CaptureLimits::from_millis(
        args.max_events,
        args.max_bytes,
        args.duration_ms,
    ));
    for event in batch.observed(cgroup_str) {
        buffer.push(event);
    }
    let captured = buffer.finish();
    let stats = captured.stats;
    let dropped_events = batch.dropped_events.saturating_add(stats.dropped_events());
    let truncated = dropped_events > 0
        || batch.interrupted
        || batch.limit_hit.is_some()
        || stats.limit_hit().is_some();
    let inconclusive = crate::live_outcome::classify_cgroup(
        captured.events.is_empty(),
        dropped_events,
        batch.limit_hit.or_else(|| stats.limit_hit()),
    )
    .or_else(|| {
        batch
            .interrupted
            .then_some(sysdhardener_core::InconclusiveReason::Interrupted)
    });
    tracing::info!(
        target: "sysdhardener.cli",
        captured_events = captured.events.len(),
        ring_bytes = batch.ring_bytes,
        received_records = batch.received_records,
        kernel_dropped_records = batch.kernel_dropped_records,
        dropped_events,
        capture_limit = ?batch.limit_hit,
        "eBPF observation complete"
    );
    // Neither task ancestry nor argument/compat ABI coverage is established.
    let coverage = CoverageQuality::Degraded;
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
    .with_bpf_collection(sysdhardener_core::BpfCollection {
        ring_bytes: batch.ring_bytes,
        received_records: batch.received_records,
        kernel_dropped_records: batch.kernel_dropped_records,
    })
    .with_known_gaps(BPF_GAPS.iter().map(|gap| (*gap).to_owned()).collect())
    .with_provenance(
        Some(args.cgroup.display().to_string()),
        None,
        args.scenario.clone(),
        Some(args.duration_ms),
    );
    let summary = match crate::live_capture::analyze(
        &fixture,
        args.max_trace_events,
        BPF_GAPS,
        EvidenceContext::cgroup_observed()
            .with_process_tree(sysdhardener_core::CoverageState::Partial),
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
