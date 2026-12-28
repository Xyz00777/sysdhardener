//! Application logic for the live `observe` and `attach` subcommands.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use sysdhardener_core::CaptureLimits;
use sysdhardener_core::EvidenceContext;
use sysdhardener_core::ProcessOutcome;
use sysdhardener_core::TargetStatus;
use sysdhardener_observer::CaptureOptions;
use sysdhardener_observer::observe_command_with_limits_and_options;
use sysdhardener_observer::observe_pid_with_limits_and_options;

use crate::cli_attach::AttachArgs;
use crate::cli_identity::{assess_identity, expected_identity, warn_identity};
use crate::cli_observe::ObserveArgs;
use crate::cli_seccomp::SeccompSelection;
use crate::finalize::{
    abandon_on_failure, finalize_summary, ownership_failure, prepare_output_run, processing_failure,
};
use crate::sinks_select::SinkSelection;

fn select_seccomp(
    output_dir: &Path,
    selection: Result<Option<SeccompSelection>, String>,
) -> Result<Option<SeccompSelection>, ProcessOutcome> {
    selection.map_err(|message| {
        processing_failure(output_dir, format!("invalid seccomp flags: {message}"))
    })
}

/// Run one `observe` invocation: spawn the command under ptrace, capture
/// its syscalls, analyze the evidence, and write the selected sinks.
#[allow(
    clippy::too_many_lines,
    reason = "the observe flow keeps capture, identity context, fixture provenance, analysis, and sink finalization explicit"
)]
pub fn run_observe(args: &ObserveArgs) -> ProcessOutcome {
    if let Err(error) = prepare_output_run(&args.output_dir) {
        return ownership_failure(&error);
    }
    let Some((program, rest)) = args.command.split_first() else {
        return processing_failure(&args.output_dir, "observe requires a COMMAND argument");
    };
    let mut command = Command::new(program);
    command.args(rest);

    let current_groups = sysdhardener_observer::current_process_identity()
        .groups()
        .to_vec();
    let expected = match expected_identity(
        args.target_uid,
        args.target_gid,
        args.target_groups.as_deref(),
        &current_groups,
    ) {
        Ok(identity) => identity,
        Err(message) => {
            return processing_failure(
                &args.output_dir,
                format!("invalid target identity: {message}"),
            );
        }
    };

    let limits = CaptureLimits::from_millis(args.max_events, args.max_bytes, args.duration_ms);
    let options = CaptureOptions {
        capture_all_syscalls: args.capture_syscalls,
    };
    let observation = match observe_command_with_limits_and_options(
        &mut command,
        limits,
        expected.as_ref(),
        options,
    ) {
        Ok(observation) => observation,
        Err(error) => {
            return processing_failure(&args.output_dir, format!("observer failed: {error}"));
        }
    };
    crate::target_status::report(observation.target_status());
    let report_status = crate::target_status::report_target(observation.target_status());
    let stats = observation.stats();
    let actual = observation.identity().cloned();
    let inconclusive = crate::live_outcome::classify_observe(
        observation.events().is_empty(),
        observation.target_status(),
        stats,
    );
    let (mismatch, warning) = assess_identity(actual.as_ref(), expected.as_ref());
    let gaps = crate::live_capture::ptrace_gaps(
        &observation,
        false,
        mismatch || warning.is_some(),
        inconclusive.is_some(),
    );
    let version = observation.executable_version().map(ToOwned::to_owned);
    let events = observation.into_events();
    tracing::info!(
        target: "sysdhardener.cli",
        captured_events = events.len(),
        dropped_events = stats.dropped_events(),
        capture_limit = ?stats.limit_hit(),
        "live observation complete"
    );
    let fixture = crate::live_capture::ptrace_fixture(
        crate::live_capture::window_id(args.capture_fixture.as_deref(), "live-observer"),
        events,
        stats,
        &gaps,
    )
    .with_target_systemd_version(args.target_systemd_version)
    .with_provenance(
        Some(program.clone()),
        version,
        args.scenario.clone(),
        Some(args.duration_ms),
    );
    warn_identity(actual.as_ref(), expected.as_ref(), mismatch, warning);
    let context = if matches!(report_status, TargetStatus::Unknown) {
        EvidenceContext::live_observed_incomplete()
    } else {
        EvidenceContext::live_observed()
    }
    .with_target_outcome(report_status)
    .with_identity(actual, expected, mismatch, warning);
    let seccomp_selection = match select_seccomp(&args.output_dir, args.seccomp.selection()) {
        Ok(selection) => selection,
        Err(outcome) => return outcome,
    };
    let summary = match crate::live_capture::analyze(
        &fixture,
        args.max_trace_events,
        &gaps,
        context,
        seccomp_selection.as_ref(),
    ) {
        Ok(summary) => summary,
        Err(error) => {
            return abandon_on_failure(
                &args.output_dir,
                crate::app::classify_analysis_error(error),
            );
        }
    };

    finalize_summary(
        &summary,
        &SinkSelection::from_observe(args),
        args.capture_fixture.as_deref().map(|path| (path, &fixture)),
        inconclusive,
    )
}

/// Run one `attach` invocation: attach to an existing process tree,
/// capture its syscalls, analyze the evidence, and write the selected sinks.
pub fn run_attach(args: &AttachArgs) -> ProcessOutcome {
    if let Err(error) = prepare_output_run(&args.output_dir) {
        return ownership_failure(&error);
    }
    let Ok(pid) = i32::try_from(args.pid) else {
        return processing_failure(&args.output_dir, "pid does not fit in pid_t");
    };
    let duration = args.duration_ms.map(Duration::from_millis);
    let limits = CaptureLimits::new(args.max_events, args.max_bytes, duration);
    let options = CaptureOptions {
        capture_all_syscalls: args.capture_syscalls,
    };
    let observation = match observe_pid_with_limits_and_options(pid, limits, options) {
        Ok(observation) => observation,
        Err(error) => {
            return processing_failure(&args.output_dir, format!("attach failed: {error}"));
        }
    };
    let stats = observation.stats();
    let process_tree = observation.process_tree();
    let interrupted = observation.interrupted();
    let actual = observation.identity().cloned();
    let inconclusive =
        crate::live_outcome::classify_attach(observation.events().is_empty(), stats, interrupted);
    tracing::info!(
        target: "sysdhardener.cli",
        attached_pid = pid,
        captured_events = observation.events().len(),
        dropped_events = stats.dropped_events(),
        capture_limit = ?stats.limit_hit(),
        process_tree = ?process_tree,
        "independent observation complete"
    );

    let executable = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.display().to_string());
    let default_groups = actual
        .as_ref()
        .map(|identity| identity.groups().to_vec())
        .unwrap_or_default();
    let expected = match expected_identity(
        args.target_uid,
        args.target_gid,
        args.target_groups.as_deref(),
        &default_groups,
    ) {
        Ok(identity) => identity,
        Err(message) => {
            return processing_failure(
                &args.output_dir,
                format!("invalid target identity: {message}"),
            );
        }
    };
    let (mismatch, warning) = assess_identity(actual.as_ref(), expected.as_ref());
    warn_identity(actual.as_ref(), expected.as_ref(), mismatch, warning);
    let gaps = crate::live_capture::ptrace_gaps(
        &observation,
        true,
        mismatch || warning.is_some(),
        inconclusive.is_some(),
    );
    let fixture = crate::live_capture::ptrace_fixture(
        crate::live_capture::window_id(args.capture_fixture.as_deref(), "attach-observer"),
        observation.into_events(),
        stats,
        &gaps,
    )
    .with_target_systemd_version(args.target_systemd_version)
    .with_provenance(executable, None, args.scenario.clone(), args.duration_ms);
    let context = EvidenceContext::attach_observed()
        .with_process_tree(process_tree)
        .with_identity(actual, expected, mismatch, warning);
    let seccomp_selection = match select_seccomp(&args.output_dir, args.seccomp.selection()) {
        Ok(selection) => selection,
        Err(outcome) => return outcome,
    };
    let summary = match crate::live_capture::analyze(
        &fixture,
        args.max_trace_events,
        &gaps,
        context,
        seccomp_selection.as_ref(),
    ) {
        Ok(summary) => summary,
        Err(error) => {
            return abandon_on_failure(
                &args.output_dir,
                crate::app::classify_analysis_error(error),
            );
        }
    };

    finalize_summary(
        &summary,
        &SinkSelection::from_attach(args),
        args.capture_fixture.as_deref().map(|path| (path, &fixture)),
        inconclusive,
    )
}
