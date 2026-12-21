//! Fixture envelope v1: private wire DTO + public typed values.
//!
//! The wire DTO ([`FixtureWireV1`]) is private and never escapes the
//! crate; on success it is converted into the public [`Fixture`]
//! value, which uses the typed newtypes. After conversion the raw
//! wire shape is dropped.

use serde::Serialize;

use crate::error::Error;
use crate::fixture_events::check_unique_event_ids;
use crate::fixture_wire::{FixtureWireV1, map_serde_error};
use crate::observed_event::ObservedEvent;
use crate::ports::Capability;
use crate::schema::SchemaVersion;
use crate::source_id::SourceId;
use crate::timestamp::{FixtureTimestamp, check_fixture_window};

/// Address family observed for a single event. The wire tags are an
/// explicitly closed set; unknown tags fail at the boundary with
/// [`Error::AddressFamilyUnknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AddressFamily {
    /// `AF_UNIX` — local domain sockets.
    Unix,
    /// `AF_INET` — IPv4 sockets.
    Inet,
    /// `AF_INET6` — IPv6 sockets.
    Inet6,
    /// `AF_NETLINK` — netlink sockets.
    Netlink,
    /// `AF_PACKET` — raw packet sockets.
    Packet,
    /// Any other recognized family the parser does not model. Carries
    /// the wire tag for diagnostic display.
    Other(&'static str),
}

impl AddressFamily {
    pub(crate) fn from_wire_tag(tag: &str) -> Result<Self, Error> {
        match tag {
            "unix" => Ok(Self::Unix),
            "inet" => Ok(Self::Inet),
            "inet6" => Ok(Self::Inet6),
            "netlink" => Ok(Self::Netlink),
            "packet" => Ok(Self::Packet),
            other => Err(Error::AddressFamilyUnknown(other.to_owned())),
        }
    }

    pub(crate) fn from_wire_tag_v2(tag: &str) -> Result<Self, Error> {
        match tag {
            "capability" => Ok(Self::Other("capability")),
            "fs" => Ok(Self::Other("fs")),
            "syscall" => Ok(Self::Other("syscall")),
            "unknown" => Ok(Self::Other("unknown")),
            _ => Self::from_wire_tag(tag),
        }
    }

    pub(crate) const fn wire_tag(self) -> &'static str {
        match self {
            Self::Unix => "unix",
            Self::Inet => "inet",
            Self::Inet6 => "inet6",
            Self::Netlink => "netlink",
            Self::Packet => "packet",
            Self::Other(tag) => tag,
        }
    }
}

/// Event outcome observed for a single event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EventOutcome {
    /// The operation completed successfully.
    Success,
    /// The operation returned an error.
    Error,
    /// The operation was interrupted (e.g. by a signal).
    Interrupted,
    /// Any other recognized outcome the parser does not model.
    Unknown,
}

impl EventOutcome {
    pub(crate) fn from_wire_tag(tag: &str) -> Result<Self, Error> {
        match tag {
            "success" => Ok(Self::Success),
            "error" => Ok(Self::Error),
            "interrupted" => Ok(Self::Interrupted),
            "unknown" => Ok(Self::Unknown),
            other => Err(Error::EventOutcomeUnknown(other.to_owned())),
        }
    }

    pub(crate) const fn wire_tag(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Error => "error",
            Self::Interrupted => "interrupted",
            Self::Unknown => "unknown",
        }
    }
}

/// Quality of observation coverage for the fixture. The wire tags are
/// an explicitly closed set; unknown tags fail at the boundary with
/// [`Error::CoverageTagUnknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CoverageQuality {
    /// Observation window is complete.
    Complete,
    /// Observation window is partial; non-root, dropped events, or
    /// otherwise incomplete.
    Degraded,
    /// Coverage cannot be determined.
    Unknown,
}

impl CoverageQuality {
    pub(crate) fn from_wire_tag(tag: &str) -> Result<Self, Error> {
        match tag {
            "complete" => Ok(Self::Complete),
            "degraded" => Ok(Self::Degraded),
            "unknown" => Ok(Self::Unknown),
            other => Err(Error::CoverageTagUnknown(other.to_owned())),
        }
    }

    pub(crate) const fn wire_tag(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Degraded => "degraded",
            Self::Unknown => "unknown",
        }
    }

    /// The visibility-to-coverage transformation: what a
    /// [`Capability`] classification alone can say about coverage.
    ///
    /// Deliberately incapable of producing
    /// [`CoverageQuality::Complete`]: completeness can only be
    /// carried by the fixture wire envelope's `coverage` tag and
    /// composed with visibility via [`crate::combine_visibility`].
    /// Root yields [`CoverageQuality::Unknown`]; non-root and
    /// unknown visibility degrade to [`CoverageQuality::Degraded`].
    #[must_use]
    pub const fn from_capability(capability: Capability) -> Self {
        match capability {
            Capability::ExpectedRoot => Self::Unknown,
            Capability::DegradedNonRoot | Capability::Unknown => Self::Degraded,
        }
    }
}

/// A parsed fixture envelope, version v1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixture {
    pub(crate) schema_version: SchemaVersion,
    pub(crate) id: String,
    pub(crate) first_timestamp: FixtureTimestamp,
    pub(crate) last_timestamp: FixtureTimestamp,
    pub(crate) coverage: CoverageQuality,
    pub(crate) seen_events: u32,
    pub(crate) dropped_events: u32,
    pub(crate) truncated: bool,
    pub(crate) merged_from: Vec<String>,
    pub(crate) known_gaps: Vec<String>,
    pub(crate) events: Vec<ObservedEvent>,
}

impl Fixture {
    /// Schema version of the envelope.
    #[must_use]
    pub const fn schema_version(&self) -> SchemaVersion {
        self.schema_version
    }

    /// Caller-supplied fixture identifier (opaque).
    #[must_use]
    pub fn fixture_id(&self) -> &str {
        &self.id
    }

    /// Unix-epoch-millisecond timestamp of the first event in the
    /// declared window.
    #[must_use]
    pub const fn first_timestamp_unix_ms(&self) -> i64 {
        self.first_timestamp.unix_ms()
    }

    /// Unix-epoch-millisecond timestamp of the last event in the
    /// declared window.
    #[must_use]
    pub const fn last_timestamp_unix_ms(&self) -> i64 {
        self.last_timestamp.unix_ms()
    }

    /// Coverage quality carried on the envelope.
    #[must_use]
    pub const fn coverage(&self) -> CoverageQuality {
        self.coverage
    }

    /// Number of events the observer actually captured in the
    /// declared window. The boundary guarantees
    /// `seen_events() == events().len()`.
    #[must_use]
    pub const fn seen_events(&self) -> u32 {
        self.seen_events
    }

    /// Number of events the observer reports were dropped.
    /// The boundary guarantees `dropped_events() <= seen_events()`.
    #[must_use]
    pub const fn dropped_events(&self) -> u32 {
        self.dropped_events
    }

    /// Whether a capture budget truncated the observation window.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }

    /// Fixture identifiers that contributed to this merged envelope.
    #[must_use]
    pub fn merged_from(&self) -> &[String] {
        &self.merged_from
    }

    /// Events carried on the envelope, in wire order.
    #[must_use]
    pub fn events(&self) -> &[ObservedEvent] {
        &self.events
    }
}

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
        if let Some(syscall) = &raw.syscall
            && (syscall.is_empty() || syscall.chars().any(char::is_whitespace))
        {
            return Err(Error::SyscallMetadataMalformed { index });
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

    Ok(Fixture {
        schema_version,
        id: wire.fixture_id,
        first_timestamp: FixtureTimestamp::from_raw_checked(wire.first_timestamp_unix_ms),
        last_timestamp: FixtureTimestamp::from_raw_checked(wire.last_timestamp_unix_ms),
        coverage,
        seen_events: wire.seen_events,
        dropped_events: wire.dropped_events,
        truncated: wire.truncated,
        merged_from: wire.merged_from,
        known_gaps: wire.known_gaps,
        events,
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
