//! Shared fixture analysis helper for operational commands.

#![allow(
    clippy::redundant_pub_crate,
    reason = "sibling CLI modules call this crate-visible helper"
)]

use std::path::Path;

use sysdhardener_core::{
    Capability, Fixture, OutputSummary, ProcessOutcome, RestrictAddressFamilies, SystemdVersion,
    parse_fixture, run_analysis_from_fixture,
};

/// Analyze one fixture path with the standard replay visibility/target rules.
pub(crate) fn analyze_fixture_path_with_fixture(
    path: &Path,
    target_systemd_version: Option<u32>,
    max_trace_events: usize,
) -> Result<(OutputSummary, Fixture), ProcessOutcome> {
    let bytes = crate::app::load_fixture_bytes(path)?;
    let fixture = parse_fixture(&bytes).map_err(ProcessOutcome::InvalidInput)?;
    let compatibility = RestrictAddressFamilies::record();
    let target = target_systemd_version.map(|major| SystemdVersion { major });
    let summary = run_analysis_from_fixture(
        &fixture,
        Capability::ExpectedRoot,
        &compatibility,
        max_trace_events,
        target,
        &[],
    )
    .map_err(crate::app::classify_analysis_error)?;
    Ok((summary, fixture))
}

pub(crate) fn analyze_fixture_path(
    path: &Path,
    target_systemd_version: Option<u32>,
    max_trace_events: usize,
) -> Result<OutputSummary, ProcessOutcome> {
    analyze_fixture_path_with_fixture(path, target_systemd_version, max_trace_events)
        .map(|(summary, _fixture)| summary)
}
