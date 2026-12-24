//! Application logic for the `sysdhardener` command surface.
//!
//! The seam is the single place that:
//! 1. reads the fixture bytes from disk and maps a filesystem
//!    failure to the typed `Error::Io` discriminant;
//! 2. runs the deterministic analysis pipeline exactly once
//!    through [`sysdhardener_core::run_analysis`];
//! 3. builds every selected `OutputSink` from the same
//!    `OutputSummary` (so the recommendation logic is not
//!    re-run per sink);
//! 4. drives every selected sink through
//!    [`sysdhardener_core::attempt_all_sinks`] exactly once and
//!    folds the typed `SinkWriteReport` into a
//!    [`ProcessOutcome`].
//!
//! Each error category maps to exactly one exit code at the
//! binary boundary (clap owns 2, the library owns 0/3/4/5). The
//! library has no notion of a process exit; the binary is the
//! only place that calls `ExitCode::from(u8)`.

// `pub(crate)` items inside a private module trip
// `redundant_pub_crate`; the explicit marker is intentional for the
// sibling-module contract (`bpf_observe.rs` reuses the analysis-error
// classification and the sink driver).
#![allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) markers document the sibling-module contract"
)]

use std::path::Path;
use std::process::ExitCode;

use sysdhardener_core::AnalysisInput;
use sysdhardener_core::CompatibilityRecord;
use sysdhardener_core::EvidenceContext;
use sysdhardener_core::Fixture;
use sysdhardener_core::OutputSink;
use sysdhardener_core::OutputSummary;
use sysdhardener_core::ProcessOutcome;
use sysdhardener_core::RestrictAddressFamilies;
use sysdhardener_core::SystemdVersion;
use sysdhardener_core::attempt_all_sinks;
use sysdhardener_core::exit_code_to_u8;
use sysdhardener_core::run_analysis_from_fixture_with_context_and_seccomp;
use sysdhardener_core::run_analysis_with_seccomp;
use sysdhardener_core::usage_exit_code;

use crate::cli::AnalyzeFixtureArgs;
use crate::outcome_map::render_outcome;
use crate::sinks_select::SinkSelection;

/// Run one `analyze-fixture` invocation and return the typed
/// `ProcessOutcome`. The function performs no process-exit and
/// no `tracing-subscriber` installation; the caller (`main.rs`)
/// owns the boundary.
pub fn run_analyze_fixture(args: &AnalyzeFixtureArgs) -> ProcessOutcome {
    if let Err(error) = crate::finalize::prepare_output_run(&args.output_dir) {
        return ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::OutputDirUnavailable {
            context: format!("cannot establish output-run ownership: {error}"),
        });
    }
    let fixture_bytes = match load_fixture_bytes(&args.fixture) {
        Ok(bytes) => bytes,
        Err(outcome) => {
            crate::finalize::abandon_output_run(&args.output_dir);
            return outcome;
        }
    };

    // Fixture evidence records capture visibility. The replay process's
    // current UID does not change what the fixture captured.
    let visibility = sysdhardener_core::Capability::ExpectedRoot;
    let compatibility = RestrictAddressFamilies::record();
    let analysis_input = AnalysisInput {
        fixture_bytes: &fixture_bytes,
        visibility,
        compatibility: &compatibility,
        target_systemd_version: args.target_systemd_version,
        raw_event_log_limit: args.max_trace_events,
    };
    let seccomp_selection = match args.seccomp.selection() {
        Ok(selection) => selection,
        Err(message) => {
            crate::finalize::abandon_output_run(&args.output_dir);
            return ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::Io {
                context: format!("invalid seccomp flags: {message}"),
            });
        }
    };
    let target_major = args.target_systemd_version.unwrap_or(0);
    let seccomp_options = seccomp_selection
        .as_ref()
        .map(|selection| selection.options(target_major));
    let summary = match run_analysis_with_seccomp(&analysis_input, seccomp_options.as_ref()) {
        Ok(summary) => summary,
        Err(error) => {
            // The first failing phase carries the typed
            // discriminant:
            //   parse / aggregate / recommend -> InvalidInput
            //   project / serialize -> ProcessingFailed
            //
            // `run_analysis` already logged the phase at ERROR
            // and returned the typed error; the binary maps
            // the error to exit 3 or 4.
            crate::finalize::abandon_output_run(&args.output_dir);
            return classify_analysis_error(error);
        }
    };

    crate::finalize::finalize_summary(&summary, &SinkSelection::from_analyze(args), None, None)
}

/// Run the shared analysis and compatibility-warning path for live evidence.
/// The caller supplies the observer-specific gap list; ptrace supplies its
/// known undelivered syscalls while eBPF supplies an empty list.
#[allow(
    clippy::too_many_arguments,
    reason = "the shared live-analysis seam keeps fixture, visibility, compatibility, host, gaps, and context explicit"
)]
pub(crate) fn analyze_observed_fixture(
    fixture: &Fixture,
    visibility: sysdhardener_core::Capability,
    compatibility: &CompatibilityRecord,
    raw_event_log_limit: usize,
    target_version: Option<SystemdVersion>,
    known_gaps: &[&'static str],
    context: EvidenceContext,
    seccomp: Option<&sysdhardener_core::SeccompOptions<'_>>,
) -> Result<OutputSummary, sysdhardener_core::Error> {
    let summary = run_analysis_from_fixture_with_context_and_seccomp(
        fixture,
        visibility,
        compatibility,
        raw_event_log_limit,
        target_version,
        known_gaps,
        context,
        seccomp,
    )?;

    crate::compat_warn::warn_incompatible_findings(&summary.findings, target_version);

    Ok(summary)
}

/// Read the fixture bytes from disk. The typed `Error::Io` is
/// constructed with a stable, redacted context string (no
/// absolute host paths leak into the discriminant) and returned
/// to the caller as `ProcessOutcome::InvalidInput`.
pub(crate) fn load_fixture_bytes(path: &Path) -> Result<Vec<u8>, ProcessOutcome> {
    sysdhardener_core::read_regular_file(path, sysdhardener_core::MAX_INPUT_BYTES, false).map_err(
        |error| {
            ProcessOutcome::InvalidInput(sysdhardener_core::Error::Io {
                context: format!("failed to read fixture file: {error}"),
            })
        },
    )
}

/// Map an analysis-phase error to the typed `ProcessOutcome`.
/// `run_analysis` and `build_sinks` both return `Error`; the
/// typed discriminant decides whether the failure is "invalid
/// input" (parse/serialize) or "processing failed" (everything
/// else). This mapping is maintained in one place, not scattered.
///
/// `Error` is `#[non_exhaustive]`; the wildcard arm is
/// required and maps to `ProcessingFailed` (exit 4) so a
/// future variant added by the library is never silently
/// downgraded to "invalid input".
pub(crate) const fn classify_analysis_error(error: sysdhardener_core::Error) -> ProcessOutcome {
    use sysdhardener_core::Error as E;
    match error {
        // Schema/JSON/fixture shape rejections are all input
        // boundary failures, exit 3.
        E::SchemaUnknown { .. }
        | E::SourceIdMalformed(_)
        | E::TimestampReversed { .. }
        | E::AddressFamilyUnknown(_)
        | E::EventOutcomeUnknown(_)
        | E::CoverageTagUnknown(_)
        | E::FixtureFieldMissing { .. }
        | E::EventCountMismatch { .. }
        | E::EventLossInconsistent { .. }
        | E::EventIdDuplicate { .. }
        | E::EventIdEmpty { .. }
        | E::SyscallMetadataMalformed { .. }
        | E::Io { .. }
        | E::JsonSyntax { .. }
        | E::JsonShape(_)
        | E::MergeEmpty
        | E::MergeSchemaIncompatible { .. }
        | E::MergeUnrelatedProvenance { .. } => ProcessOutcome::InvalidInput(error),
        E::ReportSerialize(_)
        | E::ReportFieldMissing { .. }
        | E::OutputDirUnavailable { .. }
        | E::CompatibilityUnknownSource(_)
        | E::UnlinkedConciseSetting { .. }
        | E::SinkWriteFailed { .. }
        | _ => ProcessOutcome::ProcessingFailed(error),
    }
}

/// Drive every selected sink through
/// [`sysdhardener_core::attempt_all_sinks`], then fold the
/// `SinkWriteReport` into a typed `ProcessOutcome`. The success
/// surface is preserved on partial failure; the function never
/// re-runs a sink and never deletes a successful output.
pub(crate) fn attempt_sinks(sinks: &[Box<dyn OutputSink>]) -> ProcessOutcome {
    match attempt_all_sinks(sinks) {
        Ok(report) => {
            if report.any_failed() {
                ProcessOutcome::SinkWritePartialFailure(report)
            } else {
                ProcessOutcome::Success
            }
        }
        // `attempt_all_sinks` is infallible by contract; the
        // `Err` arm documents the invariant.
        Err(error) => ProcessOutcome::ProcessingFailed(error),
    }
}

/// The binary boundary: convert a `ProcessOutcome` into the
/// numeric exit code, write the stderr diagnostics, and return
/// the `ExitCode`. The function is the only place that calls
/// `ExitCode::from(u8)`.
#[must_use]
pub fn exit_code_for_outcome(outcome: &ProcessOutcome) -> ExitCode {
    ExitCode::from(exit_code_to_u8(outcome))
}

/// The usage-exit boundary. Used by `main.rs` when the binary
/// validates the parsed args and finds a business-level
/// configuration error (e.g. no file sink selected). clap owns
/// the parse-error 2; this function exposes the same value so
/// the binary has one call site for the usage constant.
///
/// `ExitCode::from(u8)` is not `const` in stable Rust, so the
/// function is not `const` either; the call site is still a
/// single expression, so the boundary stays in one place.
#[must_use]
pub fn exit_code_for_usage_error() -> ExitCode {
    ExitCode::from(usage_exit_code())
}

/// Write the typed stderr diagnostics for the outcome. Each line
/// is a stable, machine-greppable string (the E2E tests assert
/// on the typed discriminants, not on prose).
pub fn write_stderr_diagnostics(outcome: &ProcessOutcome) {
    use std::io::Write as _;
    let stderr = std::io::stderr();
    let mut handle = stderr.lock();
    for line in render_outcome(outcome) {
        let _ = writeln!(handle, "{}", line.0);
    }
}
