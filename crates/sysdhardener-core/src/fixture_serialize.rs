//! Deterministic v2 fixture serialization for live capture and merge.

use crate::error::Error;
use crate::fixture::{AddressFamily, Fixture};
use crate::fixture_wire::{EventWireV1, FixtureWireV1};

/// Serialize a fixture as a v2 envelope. Live pid/cgroup attribution and
/// merged-window provenance are preserved when present.
///
/// # Errors
/// Returns [`Error::EventCountMismatch`] if the in-memory fixture is
/// internally inconsistent, [`Error::FixtureOtherFamilyUnsupported`]
/// for an unrepresentable live tag, or [`Error::ReportSerialize`] if
/// JSON serialization fails.
pub fn serialize_fixture_v2(fixture: &Fixture) -> Result<Vec<u8>, Error> {
    if fixture.events.len() != fixture.seen_events as usize {
        return Err(Error::EventCountMismatch {
            declared: fixture.seen_events,
            actual: u32::try_from(fixture.events.len()).unwrap_or(u32::MAX),
        });
    }
    let mut events = Vec::with_capacity(fixture.events.len());
    for event in &fixture.events {
        let family = event.address_family();
        if let AddressFamily::Other(tag) = family {
            if !matches!(tag, "capability" | "fs" | "syscall" | "unknown") {
                return Err(Error::FixtureOtherFamilyUnsupported((*tag).to_owned()));
            }
        }
        events.push(EventWireV1 {
            source_id: event.source_id().as_str().to_owned(),
            event_id: event.event_id().to_owned(),
            timestamp_unix_ms: event.timestamp_unix_ms(),
            address_family: family.wire_tag().to_owned(),
            outcome: event.outcome().wire_tag().to_owned(),
            args: event.args().to_owned(),
            pid: event.pid(),
            cgroup: event.cgroup().map(ToOwned::to_owned),
            syscall: event.syscall().map(ToOwned::to_owned),
            args_unknown: event.args_unknown(),
        });
    }
    let wire = FixtureWireV1 {
        raw_schema_version: 2,
        fixture_id: fixture.id.clone(),
        first_timestamp_unix_ms: fixture.first_timestamp.unix_ms(),
        last_timestamp_unix_ms: fixture.last_timestamp.unix_ms(),
        coverage: fixture.coverage.wire_tag().to_owned(),
        seen_events: fixture.seen_events,
        dropped_events: fixture.dropped_events,
        truncated: fixture.truncated,
        capture_architecture: fixture.capture_architecture.clone(),
        manager_bpf_framework: fixture.manager_bpf_framework,
        bpf_collection: fixture.bpf_collection,
        capture_kernel_version: fixture.capture_kernel_version.clone(),
        capture_systemd_version: fixture.capture_systemd_version,
        target_systemd_version: fixture.target_systemd_version,
        executable: fixture.executable.clone(),
        executable_version: fixture.executable_version.clone(),
        scenario: fixture.scenario.clone(),
        duration_ms: fixture.duration_ms,
        windows: fixture
            .windows
            .iter()
            .map(|window| crate::fixture_wire::WindowWireV1 {
                fixture_id: window.fixture_id.clone(),
                first_timestamp_unix_ms: window.first_timestamp_unix_ms,
                last_timestamp_unix_ms: window.last_timestamp_unix_ms,
                scenario: window.scenario.clone(),
                executable: window.executable.clone(),
                executable_version: window.executable_version.clone(),
                duration_ms: window.duration_ms,
            })
            .collect(),
        merged_from: fixture.merged_from.clone(),
        known_gaps: fixture.known_gaps.clone(),
        events,
    };
    serde_json::to_vec(&wire).map_err(|error| Error::ReportSerialize(error.to_string()))
}
