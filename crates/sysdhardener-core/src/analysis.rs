//! Deterministic analysis orchestration with structured lifecycle,
//! decision, and bounded raw-event logging.
//!
//! [`run_analysis`] is the first seam that composes the pure core into
//! one call: parse envelope, aggregate evidence, derive the single
//! provisional candidate, project the two views, serialize the report.
//! The seam itself is pure — no I/O, no wall clock, no sink, no process
//! outcome — and all observability flows through `tracing` into
//! whatever writer the process installed (stderr in the CLI, an
//! injected writer in tests). The diagnostic stream therefore never
//! touches the report outputs.
//!
//! Log-level contract:
//! - `INFO`  lifecycle: phase boundaries plus the fixture envelope
//!   summary and the final finding count;
//! - `WARN`  gaps: declared event loss, degraded visibility, degraded
//!   effective coverage;
//! - `DEBUG` aggregated evidence and mapping decisions;
//! - `ERROR` fatal phase failure, followed by the typed error return;
//! - raw individual events only through [`crate::logging::RawEventLog`]
//!   at `TRACE`, bounded and truncation-reported.
//!
//! The recommendation is fully deterministic in the input: the log
//! level is a verbosity control, never a confidence input, so the
//! report output is byte-identical at every level.

#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible helpers are read by sibling analysis modules"
)]

use crate::aggregate::{AddressFamilyBundle, aggregate_address_family_evidence};
use crate::analysis_output::phase_failed;
use crate::compatibility::CompatibilityRecord;
use crate::error::Error;
use crate::evidence::{ActionableOutput, EvidenceContext};
use crate::finding::Finding;
use crate::fixture::Fixture;
use crate::identity::ProcessIdentity;
use crate::logging::RawEventLog;
use crate::observed_event::ObservedEvent;
use crate::ports::Capability;
use crate::projection::{ConciseProjection, DetailedProjection};

/// Default cap for raw-event TRACE lines per run.
///
/// The default keeps raw event volume bounded without configuration;
/// callers can raise or lower it per run through
/// [`AnalysisInput::raw_event_log_limit`].
pub const DEFAULT_RAW_EVENT_LOG_LIMIT: usize = 10;

/// Everything one deterministic analysis run needs to know.
#[derive(Debug)]
pub struct AnalysisInput<'a> {
    /// Raw wire bytes of a v1 fixture envelope.
    pub fixture_bytes: &'a [u8],
    /// Process visibility classification for the run.
    pub visibility: Capability,
    /// Registry compatibility evidence for the directive.
    pub compatibility: &'a CompatibilityRecord,
    /// Explicit target systemd major version override, when supplied.
    pub target_systemd_version: Option<u32>,
    /// Maximum number of raw events to emit at `TRACE`; `0` disables.
    pub raw_event_log_limit: usize,
}

/// The recommendation surface produced by one analysis run: the typed
/// findings plus the two projections and the serialized report bytes.
#[derive(Debug)]
pub struct OutputSummary {
    /// The single provisional address-family candidate with all
    /// mandatory labels.
    pub finding: Finding,
    /// The provisional `CapabilityBoundingSet=` candidate (empty
    /// recommended set when no capability evidence was observed).
    pub capability_finding: Finding,
    /// The provisional `AmbientCapabilities=` candidate (the
    /// capabilities the service provably used; empty when no
    /// capability evidence was observed).
    pub ambient_finding: Finding,
    /// The evidence-bearing findings, in order: the address-family
    /// finding (when address-family evidence exists) and the
    /// capability finding (when capability evidence exists). The
    /// sinks render this list; evidence-less findings are excluded.
    pub findings: Vec<Finding>,
    /// Detailed view derived from the findings.
    pub detailed: DetailedProjection,
    /// Concise view (warning line + setting lines). When the evidence
    /// gate withholds actionable output, this contains only the warning.
    pub concise: ConciseProjection,
    /// The central evidence-sufficiency decision for this run.
    pub actionability: ActionableOutput,
    /// Serialized v1 report envelope bytes.
    pub report_bytes: Vec<u8>,
    /// The pids of the processes that produced the observed events,
    /// sorted and deduplicated. Empty for fixture input (fixture
    /// events carry no pid); populated by the live observer so the
    /// detailed report can attribute evidence across the service
    /// tree when `--show-pids` is selected.
    pub observed_pids: Vec<i32>,
    /// Syscalls whose ptrace stops are not delivered on this kernel
    /// (backlog E-04): absence of these in the captured stream is an
    /// observation gap, not evidence of non-use. Empty for fixture
    /// input.
    pub known_gaps: Vec<&'static str>,
    /// The cgroup paths of the processes that produced the observed
    /// events, sorted and deduplicated. Empty for fixture input.
    pub observed_cgroups: Vec<String>,
    /// Actual observed process identity, when available.
    pub target_identity: Option<ProcessIdentity>,
    /// Requested/expected service identity, when supplied.
    pub expected_identity: Option<ProcessIdentity>,
    /// Whether the observed identity differs from the expected context.
    pub identity_mismatch: bool,
    /// Stable identity warning, when present.
    pub identity_warning: Option<&'static str>,
    /// Recorded identity and capability transition attempts from the capture.
    pub privilege_transitions: Vec<crate::PrivilegeTransition>,
}

/// Run the deterministic analysis pipeline over one fixture envelope.
///
/// Phases are parse, aggregate, recommend, project, serialize. Every
/// phase boundary is logged at `INFO` with stable machine fields; gaps
/// warn at `WARN`; evidence and mapping decisions log at `DEBUG`; raw
/// events flow through a bounded [`RawEventLog`] at `TRACE`. On the
/// first failing phase an `ERROR` event is emitted and the typed
/// [`Error`] is returned.
///
/// # Errors
/// Returns the typed [`Error`] of the first failing phase (parse,
/// aggregate, recommend, project, or serialize).
pub fn run_analysis(input: &AnalysisInput<'_>) -> Result<OutputSummary, Error> {
    run_analysis_with_seccomp(input, None)
}

/// Run the deterministic fixture pipeline with optional opt-in seccomp options.
///
/// # Errors
/// Returns the typed error of the first failing phase.
pub fn run_analysis_with_seccomp(
    input: &AnalysisInput<'_>,
    seccomp: Option<&crate::SeccompOptions<'_>>,
) -> Result<OutputSummary, Error> {
    let fixture = parse_fixture(input.fixture_bytes)?;
    let target = input
        .target_systemd_version
        .map(|major| crate::systemd_version::SystemdVersion { major });
    run_analysis_from_fixture_with_context_and_seccomp(
        &fixture,
        input.visibility,
        input.compatibility,
        input.raw_event_log_limit,
        target,
        &[],
        EvidenceContext::fixture(),
        seccomp,
    )
}

/// Run the deterministic analysis pipeline over an already-parsed
/// [`Fixture`]. Shared by the fixture path ([`run_analysis`]) and the
/// live-observer path, so both evidence sources run the same engine.
///
/// `host` is an explicit target override or probed host systemd version
/// used after fixture metadata when resolving the compatibility target.
/// The gate marks each finding's `systemd_compatibility` tri-state:
/// unsupported and unknown directives stay in detailed/JSON reports but
/// are skipped by the concise projection and cannot authorize settings.
///
/// # Errors
/// Returns the typed [`Error`] of the first failing phase (aggregate,
/// recommend, project, or serialize).
pub fn run_analysis_from_fixture(
    fixture: &Fixture,
    visibility: Capability,
    compatibility: &CompatibilityRecord,
    raw_event_log_limit: usize,
    host: Option<crate::systemd_version::SystemdVersion>,
    known_gaps: &[&'static str],
) -> Result<OutputSummary, Error> {
    run_analysis_from_fixture_with_context(
        fixture,
        visibility,
        compatibility,
        raw_event_log_limit,
        host,
        known_gaps,
        EvidenceContext::fixture(),
    )
}

/// Run the deterministic analysis pipeline with explicit observation-mode
/// evidence that cannot be derived from fixture bytes.
///
/// The central gate runs after all findings are derived and before the
/// projections are built. Insufficient evidence preserves the detailed and
/// JSON report but replaces actionable settings with the warning-only view.
///
/// # Errors
/// Returns the typed [`Error`] of the first failing phase (aggregate,
/// recommend, project, or serialize).
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::needless_pass_by_value,
    reason = "the public analysis seam keeps fixture, visibility, compatibility, host, gaps, and owned context explicit"
)]
pub fn run_analysis_from_fixture_with_context(
    fixture: &Fixture,
    visibility: Capability,
    compatibility: &CompatibilityRecord,
    raw_event_log_limit: usize,
    host: Option<crate::systemd_version::SystemdVersion>,
    known_gaps: &[&'static str],
    context: EvidenceContext,
) -> Result<OutputSummary, Error> {
    run_analysis_from_fixture_with_context_and_seccomp(
        fixture,
        visibility,
        compatibility,
        raw_event_log_limit,
        host,
        known_gaps,
        context,
        None,
    )
}

/// Run deterministic analysis with optional opt-in seccomp derivation.
///
/// # Errors
/// Returns the same typed phase errors as [`run_analysis_from_fixture_with_context`].
#[allow(
    clippy::too_many_arguments,
    clippy::needless_pass_by_value,
    reason = "the public analysis seam keeps fixture, visibility, compatibility, host, gaps, context, and seccomp options explicit"
)]
pub fn run_analysis_from_fixture_with_context_and_seccomp(
    fixture: &Fixture,
    visibility: Capability,
    compatibility: &CompatibilityRecord,
    raw_event_log_limit: usize,
    host: Option<crate::systemd_version::SystemdVersion>,
    known_gaps: &[&'static str],
    context: EvidenceContext,
    seccomp: Option<&crate::SeccompOptions<'_>>,
) -> Result<OutputSummary, Error> {
    crate::analysis_run::run_analysis_from_fixture_with_context_and_seccomp(
        fixture,
        visibility,
        compatibility,
        raw_event_log_limit,
        host,
        known_gaps,
        context,
        seccomp,
    )
}

pub(crate) fn capability_events(fixture: &Fixture) -> Vec<ObservedEvent> {
    fixture
        .events()
        .iter()
        .filter(|event| crate::capability_evidence::is_capability_event(event))
        .cloned()
        .collect()
}

fn parse_fixture(bytes: &[u8]) -> Result<Fixture, Error> {
    let fixture = crate::fixture::parse_fixture(bytes).map_err(|e| phase_failed("parse", e))?;
    tracing::info!(
        target: "sysdhardener.analysis",
        phase = "parse",
        fixture_id = %fixture.fixture_id(),
        schema_version = fixture.schema_version().get(),
        seen_events = fixture.seen_events(),
        dropped_events = fixture.dropped_events(),
        "fixture envelope parsed"
    );
    Ok(fixture)
}

pub(crate) fn aggregate_evidence(
    fixture: &Fixture,
    raw_event_log_limit: usize,
) -> Result<AddressFamilyBundle, Error> {
    let bundle = aggregate_address_family_evidence(fixture.events(), fixture)
        .map_err(|e| phase_failed("aggregate", e))?;
    let mut raw_events = RawEventLog::new(raw_event_log_limit);
    for (index, event) in fixture.events().iter().enumerate() {
        raw_events.record(index, event);
    }
    raw_events.finish(fixture.events().len());
    tracing::info!(
        target: "sysdhardener.analysis",
        phase = "aggregate",
        "evidence aggregated"
    );
    if fixture.dropped_events() > 0 {
        tracing::warn!(
            target: "sysdhardener.analysis",
            phase = "aggregate",
            dropped_events = fixture.dropped_events(),
            coverage = ?bundle.coverage(),
            "declared event loss; the recommendation reflects incomplete observation"
        );
    }
    for entry in bundle.entries() {
        tracing::debug!(
            target: "sysdhardener.analysis",
            phase = "aggregate",
            aggregate_key = %entry.key(),
            aggregate_count = entry.count(),
            aggregate_family = ?entry.family(),
            "per-family evidence"
        );
    }
    Ok(bundle)
}
