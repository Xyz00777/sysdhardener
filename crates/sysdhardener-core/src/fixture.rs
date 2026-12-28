//! Fixture envelope v1: private wire DTO + public typed values.
//!
//! The wire DTO ([`FixtureWireV1`]) is private and never escapes the
//! crate; on success it is converted into the public [`Fixture`]
//! value, which uses the typed newtypes. After conversion the raw
//! wire shape is dropped.

use serde::Serialize;

use crate::error::Error;
use crate::observed_event::ObservedEvent;
use crate::ports::Capability;
use crate::schema::SchemaVersion;
use crate::timestamp::FixtureTimestamp;

#[allow(
    clippy::redundant_pub_crate,
    reason = "sibling modules call the parser through crate::fixture::parse_fixture"
)]
pub(crate) use crate::fixture_parse::parse_fixture;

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
    pub(crate) capture_architecture: Option<String>,
    pub(crate) manager_bpf_framework: Option<bool>,
    pub(crate) bpf_collection: Option<BpfCollection>,
    pub(crate) capture_kernel_version: Option<String>,
    pub(crate) capture_systemd_version: Option<u32>,
    pub(crate) target_systemd_version: Option<u32>,
    pub(crate) executable: Option<String>,
    pub(crate) executable_version: Option<String>,
    pub(crate) scenario: Option<String>,
    pub(crate) duration_ms: Option<u64>,
    pub(crate) windows: Vec<crate::fixture_provenance::WindowMetadata>,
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
    /// In v2, dropped records may outnumber retained events.
    #[must_use]
    pub const fn dropped_events(&self) -> u32 {
        self.dropped_events
    }

    /// Events carried on the envelope, in wire order.
    #[must_use]
    pub fn events(&self) -> &[ObservedEvent] {
        &self.events
    }
}

/// Transport counters for one eBPF window. Entry/exit records are separate.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct BpfCollection {
    /// Capacity of the kernel ring in bytes.
    pub ring_bytes: u32,
    /// Frames consumed before decoding and pairing.
    pub received_records: u64,
    /// Failed kernel reservations, not a count of distinct syscalls.
    pub kernel_dropped_records: u64,
}

impl Fixture {
    /// Attach transport counters without allowing loss to be hidden on replay.
    #[must_use]
    pub fn with_bpf_collection(mut self, counters: BpfCollection) -> Self {
        self.bpf_collection = Some(counters);
        let lost = u32::try_from(counters.kernel_dropped_records).unwrap_or(u32::MAX);
        self.dropped_events = self.dropped_events.max(lost);
        self.truncated |= lost > 0;
        self.coverage = CoverageQuality::Degraded;
        self
    }

    /// Single-window transport counters, not meaningful across merged captures.
    #[must_use]
    pub const fn bpf_collection(&self) -> Option<BpfCollection> {
        self.bpf_collection
    }
}
