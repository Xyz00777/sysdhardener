//! Shared sink construction and execution for one completed analysis.

use std::path::Path;

use sysdhardener_core::Fixture;
use sysdhardener_core::FixtureFileSink;
use sysdhardener_core::OutputSummary;
use sysdhardener_core::{InconclusiveReason, ProcessOutcome};

use crate::app::attempt_sinks;
use crate::sinks_select::SinkSelection;
use crate::sinks_select::build_sinks;

/// Create the selected output directory, build every sink from one summary,
/// and drive each sink exactly once.
pub fn finalize_summary(
    summary: &OutputSummary,
    selection: &SinkSelection<'_>,
    capture: Option<(&Path, &Fixture)>,
    inconclusive: Option<InconclusiveReason>,
) -> ProcessOutcome {
    if let Err(error) = std::fs::create_dir_all(selection.output_dir) {
        return ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::OutputDirUnavailable {
            context: format!("{error}"),
        });
    }

    let config_refused = selection.concise_requested()
        && (inconclusive.is_some() || !summary.actionability.is_actionable());
    if config_refused {
        let reason = inconclusive.map_or_else(
            || summary.actionability.withheld_reason().unwrap_or_default(),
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
            Err(error) => return ProcessOutcome::ProcessingFailed(error),
        }
    }
    let outcome = attempt_sinks(&sinks);
    match (outcome, inconclusive) {
        (ProcessOutcome::Success, Some(reason)) => ProcessOutcome::Inconclusive(reason),
        (outcome, _) => outcome,
    }
}
