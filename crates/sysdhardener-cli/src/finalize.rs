//! Shared sink construction and execution for one completed analysis.

#![allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) markers document sibling-module access in a private module"
)]

use std::path::Path;

use sysdhardener_core::Fixture;
use sysdhardener_core::FixtureFileSink;
use sysdhardener_core::OutputSummary;
use sysdhardener_core::{InconclusiveReason, ProcessOutcome};

use crate::app::attempt_sinks;
use crate::sinks_select::SinkSelection;
use crate::sinks_select::build_sinks;

const RUN_MANIFEST: &str = ".sysdhardener-current-run";

/// Create the selected output directory, build every sink from one summary,
/// and drive each sink exactly once.
pub fn finalize_summary(
    summary: &OutputSummary,
    selection: &SinkSelection<'_>,
    capture: Option<(&Path, &Fixture)>,
    inconclusive: Option<InconclusiveReason>,
) -> ProcessOutcome {
    if let Err(error) = ensure_output_run(selection.output_dir) {
        return ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::OutputDirUnavailable {
            context: format!("output-run manifest is not active: {error}"),
        });
    }

    let config_refused = selection.concise_requested()
        && (inconclusive.is_some()
            || !summary.actionability.is_actionable()
            || !summary.concise.has_settings());
    if config_refused {
        let reason = inconclusive.map_or_else(
            || {
                summary
                    .actionability
                    .withheld_reason()
                    .unwrap_or_else(|| "no supported actionable settings".to_owned())
            },
            |reason| reason.to_string(),
        );
        tracing::warn!(
            target: "sysdhardener.cli",
            emit_config = true,
            reason = %reason,
            "configuration output refused: evidence is insufficient or the observation is inconclusive"
        );
    }

    let mut sinks = build_sinks(selection, summary, inconclusive.is_none());
    if let Some((path, fixture)) = capture {
        match FixtureFileSink::new(path, fixture) {
            Ok(sink) => sinks.push(Box::new(sink)),
            Err(error) => {
                abandon_output_run(selection.output_dir);
                return ProcessOutcome::ProcessingFailed(error);
            }
        }
    }
    let outcome = attempt_sinks(&sinks);
    let outcome = match (outcome, inconclusive) {
        (ProcessOutcome::Success, Some(reason)) => ProcessOutcome::Inconclusive(reason),
        (ProcessOutcome::Success, None)
            if selection.require_actionable
                && !(summary.actionability.is_actionable() && summary.concise.has_settings()) =>
        {
            ProcessOutcome::Inconclusive(InconclusiveReason::InsufficientEvidence)
        }
        (outcome, _) => outcome,
    };
    let config_current = matches!(outcome, ProcessOutcome::Success)
        && selection.concise_requested()
        && summary.actionability.is_actionable()
        && summary.concise.has_settings();
    if !config_current {
        if let Err(error) = remove_owned_config(selection.output_dir) {
            abandon_output_run(selection.output_dir);
            return ProcessOutcome::ProcessingFailed(
                sysdhardener_core::Error::OutputDirUnavailable {
                    context: format!("cannot invalidate stale concise output: {error}"),
                },
            );
        }
    }
    if let Err(error) = finish_output_run(
        selection.output_dir,
        manifest_state(&outcome),
        config_current,
    ) {
        abandon_output_run(selection.output_dir);
        return ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::OutputDirUnavailable {
            context: format!("cannot finalize output-run manifest: {error}"),
        });
    }
    outcome
}

const fn manifest_state(outcome: &ProcessOutcome) -> &'static str {
    match outcome {
        ProcessOutcome::Success => "complete",
        ProcessOutcome::SinkWritePartialFailure(_) => "partial",
        ProcessOutcome::Inconclusive(_) => "inconclusive",
        ProcessOutcome::InvalidInput(_) | ProcessOutcome::ProcessingFailed(_) => "failed",
        _ => "unknown",
    }
}

pub(crate) fn prepare_output_run(output_dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(output_dir)?;
    let run_id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    write_manifest(
        output_dir,
        &format!("{}-{run_id}", std::process::id()),
        "started",
        false,
    )?;
    if let Err(error) = remove_owned_config(output_dir) {
        abandon_output_run(output_dir);
        return Err(error);
    }
    Ok(())
}

pub(crate) fn ownership_failure(error: &std::io::Error) -> ProcessOutcome {
    ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::OutputDirUnavailable {
        context: format!("cannot establish output-run ownership: {error}"),
    })
}

pub(crate) fn abandon_on_failure<T>(output_dir: &Path, outcome: T) -> T {
    abandon_output_run(output_dir);
    outcome
}

pub(crate) fn processing_failure(output_dir: &Path, context: impl Into<String>) -> ProcessOutcome {
    abandon_on_failure(
        output_dir,
        ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::Io {
            context: context.into(),
        }),
    )
}

pub(crate) fn abandon_output_run(output_dir: &Path) {
    let _ = remove_owned_config(output_dir);
    let _ = std::fs::remove_file(output_dir.join(RUN_MANIFEST));
    let _ =
        std::fs::remove_file(output_dir.join(format!("{RUN_MANIFEST}.{}.tmp", std::process::id())));
}

fn ensure_output_run(output_dir: &Path) -> std::io::Result<()> {
    let manifest = std::fs::read_to_string(output_dir.join(RUN_MANIFEST))?;
    if manifest.lines().any(|line| line == "state=started") {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "run manifest is not in started state",
        ))
    }
}

fn finish_output_run(output_dir: &Path, state: &str, config_current: bool) -> std::io::Result<()> {
    let existing = std::fs::read_to_string(output_dir.join(RUN_MANIFEST))?;
    let run_id = existing
        .lines()
        .find_map(|line| line.strip_prefix("run_id="))
        .unwrap_or("unknown");
    write_manifest(output_dir, run_id, state, config_current)
}

fn remove_owned_config(output_dir: &Path) -> std::io::Result<()> {
    let path = output_dir.join(crate::sinks_select::CONCISE_FILENAME);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let marker = sysdhardener_core::CONCISE_WARNING.as_bytes();
    if bytes.starts_with(marker) {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

fn write_manifest(
    output_dir: &Path,
    run_id: &str,
    state: &str,
    config_current: bool,
) -> std::io::Result<()> {
    use std::io::Write as _;
    let path = output_dir.join(RUN_MANIFEST);
    let temporary = output_dir.join(format!("{RUN_MANIFEST}.{}.tmp", std::process::id()));
    let result = (|| {
        let mut file = std::fs::File::create(&temporary)?;
        writeln!(file, "run_id={run_id}")?;
        writeln!(file, "state={state}")?;
        writeln!(file, "hardening_conf_current={config_current}")?;
        file.sync_all()?;
        std::fs::rename(&temporary, &path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}
