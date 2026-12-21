//! Merge multiple observation windows into one v2 fixture.

// `pub(crate)` items inside a private module trip
// `redundant_pub_crate`; the items are crate-visible by construction.
#![allow(
    clippy::redundant_pub_crate,
    reason = "the helper is crate-visible to keep the public surface minimal"
)]

use crate::error::Error;
use crate::fixture::{CoverageQuality, Fixture};
use crate::fixture_events::check_unique_event_ids;
use crate::observed_event::ObservedEvent;
use crate::schema::SchemaVersion;

/// Merge fixtures from the same schema generation into a v2 fixture.
///
/// Each event ID is rewritten as `<window-index>:<fixture-id>:<event-id>`
/// so per-window provenance survives and IDs stay unique. Coverage is the
/// worst input coverage; loss and truncation are summed/OR-ed.
///
/// # Errors
/// Returns [`Error::MergeEmpty`] for no inputs,
/// [`Error::MergeSchemaIncompatible`] for mixed generations, and
/// [`Error::EventIdDuplicate`] if rewriting somehow collides.
pub fn merge_fixtures(fixtures: &[Fixture]) -> Result<Fixture, Error> {
    let Some(first) = fixtures.first() else {
        return Err(Error::MergeEmpty);
    };
    let version = first.schema_version.get();
    if let Some(conflict) = fixtures
        .iter()
        .find(|fixture| fixture.schema_version.get() != version)
    {
        return Err(Error::MergeSchemaIncompatible {
            left: version,
            right: conflict.schema_version.get(),
        });
    }

    let mut merged_from: Vec<String> = Vec::new();
    let mut known_gaps: Vec<String> = Vec::new();
    let mut events: Vec<ObservedEvent> = Vec::new();
    let mut seen_events: u32 = 0;
    let mut dropped_events: u32 = 0;
    let mut truncated = false;
    let mut coverage = CoverageQuality::Complete;
    let mut first_timestamp = first.first_timestamp.unix_ms();
    let mut last_timestamp = first.last_timestamp.unix_ms();

    for (window, fixture) in fixtures.iter().enumerate() {
        for id in provenance(fixture) {
            if !merged_from.contains(&id) {
                merged_from.push(id);
            }
        }
        for gap in &fixture.known_gaps {
            if !known_gaps.contains(gap) {
                known_gaps.push(gap.clone());
            }
        }
        seen_events = seen_events.saturating_add(fixture.seen_events);
        dropped_events = dropped_events.saturating_add(fixture.dropped_events);
        truncated |= fixture.truncated;
        coverage = worse_coverage(coverage, fixture.coverage);
        first_timestamp = first_timestamp.min(fixture.first_timestamp.unix_ms());
        last_timestamp = last_timestamp.max(fixture.last_timestamp.unix_ms());
        for event in &fixture.events {
            let event_id = format!("{window}:{}:{}", fixture.id, event.event_id());
            events.push(
                ObservedEvent::new_with_pid_cgroup(
                    event.source_id().clone(),
                    event_id,
                    crate::timestamp::FixtureTimestamp::from_raw_checked(event.timestamp_unix_ms()),
                    event.address_family(),
                    event.outcome(),
                    event.args().to_owned(),
                    event.pid(),
                    event.cgroup().map(ToOwned::to_owned),
                )
                .with_syscall_metadata(
                    event.syscall().map(ToOwned::to_owned),
                    event.args_unknown(),
                ),
            );
        }
    }
    check_unique_event_ids(&events)?;

    let id = format!(
        "merged[{}]",
        fixtures
            .iter()
            .map(|fixture| fixture.id.as_str())
            .collect::<Vec<_>>()
            .join("+")
    );
    Ok(Fixture {
        schema_version: SchemaVersion::v2_fixture(),
        id,
        first_timestamp: crate::timestamp::FixtureTimestamp::from_raw_checked(first_timestamp),
        last_timestamp: crate::timestamp::FixtureTimestamp::from_raw_checked(last_timestamp),
        coverage,
        seen_events,
        dropped_events,
        truncated,
        merged_from,
        known_gaps,
        events,
    })
}

fn provenance(fixture: &Fixture) -> Vec<String> {
    if fixture.merged_from.is_empty() {
        vec![fixture.id.clone()]
    } else {
        fixture.merged_from.clone()
    }
}

const fn worse_coverage(left: CoverageQuality, right: CoverageQuality) -> CoverageQuality {
    match (left, right) {
        (CoverageQuality::Unknown, _) | (_, CoverageQuality::Unknown) => CoverageQuality::Unknown,
        (CoverageQuality::Degraded, _) | (_, CoverageQuality::Degraded) => {
            CoverageQuality::Degraded
        }
        (CoverageQuality::Complete, CoverageQuality::Complete) => CoverageQuality::Complete,
    }
}
