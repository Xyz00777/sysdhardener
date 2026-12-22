//! Application logic for the live `observe` and `attach` subcommands.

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
use crate::sinks_select::SinkSelection;

/// Run one `observe` invocation: spawn the command under ptrace, capture
/// its syscalls, analyze the evidence, and write the selected sinks.
pub fn run_observe(args: &ObserveArgs) -> ProcessOutcome {
    let Some((program, rest)) = args.command.split_first() else {
        return ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::Io {
            context: "observe requires a COMMAND argument".to_owned(),
        });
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
            return ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::Io {
                context: format!("invalid target identity: {message}"),
            });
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
            return ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::Io {
                context: format!("observer failed: {error}"),
            });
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
        false,
    );
    let (mismatch, warning) = assess_identity(actual.as_ref(), expected.as_ref());
    warn_identity(actual.as_ref(), expected.as_ref(), mismatch, warning);
    let context = if matches!(report_status, TargetStatus::Unknown) {
        EvidenceContext::live_observed_incomplete()
    } else {
        EvidenceContext::live_observed()
    }
    .with_target_outcome(report_status)
    .with_identity(actual, expected, mismatch, warning);
    let seccomp_selection = match args.seccomp.selection() {
        Ok(selection) => selection,
        Err(message) => {
            return ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::Io {
                context: format!("invalid seccomp flags: {message}"),
            });
        }
    };
    let summary = match crate::live_capture::analyze(
        &fixture,
        args.max_trace_events,
        sysdhardener_observer::KNOWN_UNDELIVERED_SYSCALLS,
        context,
        seccomp_selection.as_ref(),
    ) {
        Ok(summary) => summary,
        Err(error) => return crate::app::classify_analysis_error(error),
    };

    crate::finalize::finalize_summary(
        &summary,
        &SinkSelection::from_observe(args),
        args.capture_fixture.as_deref().map(|path| (path, &fixture)),
        inconclusive,
    )
}

/// Run one `attach` invocation: attach to an existing process tree,
/// capture its syscalls, analyze the evidence, and write the selected sinks.
pub fn run_attach(args: &AttachArgs) -> ProcessOutcome {
    let Ok(pid) = i32::try_from(args.pid) else {
        return ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::Io {
            context: "pid does not fit in pid_t".to_owned(),
        });
    };
    let duration = args.duration_ms.map(Duration::from_millis);
    let limits = CaptureLimits::new(args.max_events, args.max_bytes, duration);
    let options = CaptureOptions {
        capture_all_syscalls: args.capture_syscalls,
    };
    let observation = match observe_pid_with_limits_and_options(pid, limits, options) {
        Ok(observation) => observation,
        Err(error) => {
            return ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::Io {
                context: format!("attach failed: {error}"),
            });
        }
    };
    let stats = observation.stats();
    let process_tree = observation.process_tree();
    let interrupted = observation.interrupted();
    let actual = observation.identity().cloned();
    let inconclusive =
        crate::live_outcome::classify_attach(observation.events().is_empty(), stats, interrupted);
    let events = observation.into_events();
    tracing::info!(
        target: "sysdhardener.cli",
        attached_pid = pid,
        captured_events = events.len(),
        dropped_events = stats.dropped_events(),
        capture_limit = ?stats.limit_hit(),
        process_tree = ?process_tree,
        "independent observation complete"
    );

    let fixture = crate::live_capture::ptrace_fixture(
        crate::live_capture::window_id(args.capture_fixture.as_deref(), "attach-observer"),
        events,
        stats,
        true,
    );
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
            return ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::Io {
                context: format!("invalid target identity: {message}"),
            });
        }
    };
    let (mismatch, warning) = assess_identity(actual.as_ref(), expected.as_ref());
    warn_identity(actual.as_ref(), expected.as_ref(), mismatch, warning);
    let context = EvidenceContext::attach_observed()
        .with_process_tree(process_tree)
        .with_identity(actual, expected, mismatch, warning);
    let seccomp_selection = match args.seccomp.selection() {
        Ok(selection) => selection,
        Err(message) => {
            return ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::Io {
                context: format!("invalid seccomp flags: {message}"),
            });
        }
    };
    let summary = match crate::live_capture::analyze(
        &fixture,
        args.max_trace_events,
        sysdhardener_observer::KNOWN_UNDELIVERED_SYSCALLS,
        context,
        seccomp_selection.as_ref(),
    ) {
        Ok(summary) => summary,
        Err(error) => return crate::app::classify_analysis_error(error),
    };

    crate::finalize::finalize_summary(
        &summary,
        &SinkSelection::from_attach(args),
        args.capture_fixture.as_deref().map(|path| (path, &fixture)),
        inconclusive,
    )
}
