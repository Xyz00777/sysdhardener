//! Fixture envelope parsing (v1 and v2).

use crate::error::Error;
use crate::fixture::{AddressFamily, CoverageQuality, EventOutcome, Fixture};
use crate::fixture_events::check_unique_event_ids;
use crate::fixture_wire::{FixtureWireV1, map_serde_error};
use crate::observed_event::ObservedEvent;
use crate::schema::SchemaVersion;
use crate::source_id::SourceId;
use crate::timestamp::{FixtureTimestamp, check_fixture_window};

/// Parse a fixture envelope from raw wire bytes.
///
/// v1 envelopes keep their closed address-family tags. v2 envelopes
/// additionally accept the live-capture tags `capability`, `fs`, and
/// `unknown`, plus optional per-event `pid`/`cgroup` attribution and
/// merged-fixture provenance.
///
/// # Errors
/// See [`Error`] for the typed failure discriminants.
pub fn parse_fixture(bytes: &[u8]) -> Result<Fixture, Error> {
    let wire: FixtureWireV1 = match serde_json::from_slice(bytes) {
        Ok(w) => w,
        Err(e) => return Err(map_serde_error(&e)),
    };
    let version = wire.raw_schema_version;
    let schema_version = SchemaVersion::new_fixture(version)?;
    check_fixture_window(wire.first_timestamp_unix_ms, wire.last_timestamp_unix_ms)?;
    if version == 1 && wire.dropped_events > wire.seen_events {
        return Err(Error::EventLossInconsistent {
            seen: wire.seen_events,
            dropped: wire.dropped_events,
        });
    }
    if wire.events.len() != wire.seen_events as usize {
        return Err(Error::EventCountMismatch {
            declared: wire.seen_events,
            actual: u32::try_from(wire.events.len()).unwrap_or(u32::MAX),
        });
    }
    let coverage = CoverageQuality::from_wire_tag(&wire.coverage)?;
    let mut events: Vec<ObservedEvent> = Vec::with_capacity(wire.events.len());
    for (index, raw) in (0_u32..).zip(wire.events) {
        if raw.event_id.is_empty() {
            return Err(Error::EventIdEmpty { index });
        }
        let family = if version == 2 {
            AddressFamily::from_wire_tag_v2(&raw.address_family)?
        } else {
            AddressFamily::from_wire_tag(&raw.address_family)?
        };
        if let Some(syscall) = &raw.syscall {
            if syscall.is_empty() || syscall.chars().any(char::is_whitespace) {
                return Err(Error::SyscallMetadataMalformed { index });
            }
        }
        events.push(
            ObservedEvent::new_with_pid_cgroup(
                SourceId::parse(&raw.source_id)?,
                raw.event_id,
                FixtureTimestamp::from_raw_checked(raw.timestamp_unix_ms),
                family,
                EventOutcome::from_wire_tag(&raw.outcome)?,
                raw.args,
                raw.pid,
                raw.cgroup,
            )
            .with_syscall_metadata(raw.syscall, raw.args_unknown),
        );
    }

    check_unique_event_ids(&events)?;

    let fixture = Fixture {
        schema_version,
        id: wire.fixture_id,
        first_timestamp: FixtureTimestamp::from_raw_checked(wire.first_timestamp_unix_ms),
        last_timestamp: FixtureTimestamp::from_raw_checked(wire.last_timestamp_unix_ms),
        coverage,
        seen_events: wire.seen_events,
        dropped_events: wire.dropped_events,
        truncated: wire.truncated,
        capture_architecture: wire.capture_architecture,
        manager_bpf_framework: wire.manager_bpf_framework,
        bpf_collection: None,
        capture_kernel_version: wire.capture_kernel_version,
        capture_systemd_version: wire.capture_systemd_version,
        target_systemd_version: wire.target_systemd_version,
        executable: wire.executable,
        executable_version: wire.executable_version,
        scenario: wire.scenario,
        duration_ms: wire.duration_ms,
        windows: crate::fixture_provenance::parse_windows(wire.windows),
        merged_from: wire.merged_from,
        known_gaps: wire.known_gaps,
        events,
    };
    Ok(match wire.bpf_collection {
        Some(counters) if version == 2 => fixture.with_bpf_collection(counters),
        _ => fixture,
    })
}

/// Parse a legacy v1 fixture envelope. Kept as the stable public name
/// used by older callers; v2 envelopes are accepted by [`parse_fixture`].
///
/// # Errors
/// See [`Error`] for the typed failure discriminants.
pub fn parse_fixture_v1(bytes: &[u8]) -> Result<Fixture, Error> {
    parse_fixture(bytes)
}

/// Parse a v2 fixture envelope, rejecting v1 input.
///
/// # Errors
/// Returns [`Error::SchemaUnknown`] when the envelope is not v2, or
/// the same boundary errors as [`parse_fixture`].
pub fn parse_fixture_v2(bytes: &[u8]) -> Result<Fixture, Error> {
    let fixture = parse_fixture(bytes)?;
    if fixture.schema_version.get() == 2 {
        Ok(fixture)
    } else {
        Err(Error::SchemaUnknown {
            found: fixture.schema_version.get(),
            supported: &[2],
        })
    }
}
