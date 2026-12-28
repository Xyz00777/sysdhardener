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
/// [`Error::MergeSchemaIncompatible`] for mixed generations,
/// [`Error::MergeUnrelatedProvenance`] for different executables/versions, and
/// [`Error::EventIdDuplicate`] if rewriting somehow collides.
#[allow(
    clippy::too_many_lines,
    reason = "fixture merge keeps provenance validation, window accounting, event rewriting, and metadata combination in one deterministic pass"
)]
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

    check_unrelated_provenance(fixtures)?;
    let mut windows: Vec<crate::fixture_provenance::WindowMetadata> = Vec::new();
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
        if fixture.seen_events > 0 {
            for entry in fixture.window_provenance() {
                let duplicate = windows.iter().any(|seen| {
                    seen.fixture_id == entry.fixture_id
                        && seen.first_timestamp_unix_ms == entry.first_timestamp_unix_ms
                        && seen.last_timestamp_unix_ms == entry.last_timestamp_unix_ms
                });
                if !duplicate {
                    windows.push(entry);
                }
            }
        }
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

    let capture_kernel_version = shared(fixtures, |fixture| fixture.capture_kernel_version.clone());
    // A shared capture version must not silently become the fallback target
    // when the input windows explicitly disagree about deployment.
    let capture_systemd_version = shared(fixtures, |fixture| fixture.capture_systemd_version)
        .filter(|_| {
            shared(fixtures, |fixture| {
                fixture.resolved_target_systemd_version(None)
            })
            .is_some()
        });
    let target_systemd_version = shared(fixtures, |fixture| fixture.target_systemd_version);
    let executable = shared(fixtures, |fixture| fixture.executable.clone());
    let executable_version = shared(fixtures, |fixture| fixture.executable_version.clone());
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
        capture_architecture: shared(fixtures, |fixture| fixture.capture_architecture.clone()),
        manager_bpf_framework: shared(fixtures, Fixture::manager_bpf_framework),
        bpf_collection: first.bpf_collection.filter(|_| fixtures.len() == 1),
        capture_kernel_version,
        capture_systemd_version,
        target_systemd_version,
        executable,
        executable_version,
        scenario: None,
        duration_ms: None,
        windows,
        merged_from,
        known_gaps,
        events,
    })
}

fn check_unrelated_provenance(fixtures: &[Fixture]) -> Result<(), Error> {
    for field in ["executable", "executable_version"] {
        let mut first: Option<String> = None;
        for fixture in fixtures {
            for window in fixture.window_provenance() {
                let value = if field == "executable" {
                    window.executable
                } else {
                    window.executable_version
                };
                let Some(value) = value.filter(|value| !value.trim().is_empty()) else {
                    continue;
                };
                if let Some(left) = first.as_ref() {
                    if left != &value {
                        return Err(Error::MergeUnrelatedProvenance {
                            field,
                            left: left.clone(),
                            right: value,
                        });
                    }
                } else {
                    first = Some(value);
                }
            }
        }
    }
    Ok(())
}

fn shared<T: Clone + PartialEq>(
    fixtures: &[Fixture],
    get: impl Fn(&Fixture) -> Option<T>,
) -> Option<T> {
    let first = get(fixtures.first()?)?;
    fixtures.iter().skip(1).try_fold(first, |value, fixture| {
        let other = get(fixture)?;
        (value == other).then_some(value)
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
