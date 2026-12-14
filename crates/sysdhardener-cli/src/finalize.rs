//! Shared sink construction and execution for one completed analysis.

use std::path::Path;

use sysdhardener_core::Fixture;
use sysdhardener_core::FixtureFileSink;
use sysdhardener_core::OutputSummary;
use sysdhardener_core::ProcessOutcome;

use crate::app::attempt_sinks;
use crate::sinks_select::SinkSelection;
use crate::sinks_select::build_sinks;

/// Create the selected output directory, build every sink from one summary,
/// and drive each sink exactly once.
pub fn finalize_summary(
    summary: &OutputSummary,
    selection: &SinkSelection<'_>,
    capture: Option<(&Path, &Fixture)>,
) -> ProcessOutcome {
    if let Err(error) = std::fs::create_dir_all(selection.output_dir) {
        return ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::OutputDirUnavailable {
            context: format!("{error}"),
        });
    }

    let mut sinks = build_sinks(selection, summary);
    if let Some((path, fixture)) = capture {
        match FixtureFileSink::new(path, fixture) {
            Ok(sink) => sinks.push(Box::new(sink)),
            Err(error) => return ProcessOutcome::ProcessingFailed(error),
        }
    }
    attempt_sinks(&sinks)
}
