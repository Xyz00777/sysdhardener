//! `merge-fixtures` application logic.

use sysdhardener_core::FixtureFileSink;
use sysdhardener_core::ProcessOutcome;
use sysdhardener_core::merge_fixtures;
use sysdhardener_core::parse_fixture;

use crate::app::{attempt_sinks, classify_analysis_error, load_fixture_bytes};
use crate::cli::MergeFixturesArgs;

/// Merge v2 capture fixtures and write one replayable fixture.
#[must_use]
pub fn run_merge_fixtures(args: &MergeFixturesArgs) -> ProcessOutcome {
    let mut fixtures = Vec::with_capacity(args.fixtures.len());
    for path in &args.fixtures {
        let bytes = match load_fixture_bytes(path) {
            Ok(bytes) => bytes,
            Err(outcome) => return outcome,
        };
        match parse_fixture(&bytes) {
            Ok(fixture) => fixtures.push(fixture),
            Err(error) => return classify_analysis_error(error),
        }
    }
    let merged = match merge_fixtures(&fixtures) {
        Ok(mut fixture) => {
            if let Some(id) = &args.fixture_id {
                fixture = fixture.with_id(id.clone());
            }
            fixture
        }
        Err(error) => return classify_analysis_error(error),
    };
    let sink = match FixtureFileSink::new(&args.output, &merged) {
        Ok(sink) => sink,
        Err(error) => return ProcessOutcome::ProcessingFailed(error),
    };
    attempt_sinks(&[Box::new(sink)])
}
