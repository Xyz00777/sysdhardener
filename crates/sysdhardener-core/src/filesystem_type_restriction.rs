//! Filesystem-type restriction (`RestrictFileSystems=`) derivation.
//!
//! Requires captured filesystem-type metadata for every active filesystem
//! event; path-only evidence fails closed and emits no candidate.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible helper is private to the filesystem module"
)]

use std::collections::BTreeSet;

use crate::filesystem::FsAggregator;
use crate::filesystem_event::FsAccessEvent;
use crate::filesystem_path::make_finding;
use crate::fixture::{CoverageQuality, EventOutcome};
use crate::recommendation::EventLoss;
use crate::systemd_version::{SystemdVersion, directive_introduced_in};

const fn active(event: &FsAccessEvent) -> bool {
    !matches!(
        event.outcome(),
        EventOutcome::Error | EventOutcome::Interrupted
    )
}

fn host_supports(host: Option<SystemdVersion>, directive: &str) -> bool {
    host.is_none_or(|version| {
        directive_introduced_in(directive).is_none_or(|introduced| version.major >= introduced)
    })
}

/// Derive `RestrictFileSystems=` from captured filesystem-type metadata.
/// Returns no candidate when metadata is absent/unknown or the host is older
/// than the directive's introduction version (v250).
#[must_use]
pub(crate) fn derive_restrict_file_systems(
    aggregator: &FsAggregator,
    coverage: CoverageQuality,
    event_loss: EventLoss,
    host: Option<SystemdVersion>,
) -> Vec<crate::Finding> {
    if !host_supports(host, "RestrictFileSystems") {
        return Vec::new();
    }
    let mut types: BTreeSet<&'static str> = BTreeSet::new();
    let mut saw_active = false;
    for event in aggregator.events().iter().filter(|event| active(event)) {
        saw_active = true;
        let Some(filesystem_type) = event.filesystem_type() else {
            return Vec::new();
        };
        types.insert(filesystem_type);
    }
    if !saw_active || types.is_empty() {
        return Vec::new();
    }
    let value = types.into_iter().collect::<Vec<_>>().join(" ");
    vec![make_finding(
        "RestrictFileSystems",
        Some(value),
        coverage,
        event_loss,
    )]
}
