//! Capture budgets and bounded live-event collection.
//!
//! Live capture must never accumulate an unbounded event vector. The
//! observer and the eBPF loader admit events through these limits; events
//! beyond the configured budget are counted as dropped, not silently lost.

use std::time::Duration;

use crate::fixture::CoverageQuality;
use crate::observed_event::ObservedEvent;

/// Default maximum number of live events retained in one run.
pub const DEFAULT_MAX_CAPTURE_EVENTS: usize = 1_000_000;
/// Default maximum estimated bytes retained in one run.
pub const DEFAULT_MAX_CAPTURE_BYTES: usize = 256 * 1024 * 1024;

/// The budget that stopped a live capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CaptureLimit {
    /// The retained-event count reached the configured limit.
    Events,
    /// The estimated retained bytes reached the configured limit.
    Bytes,
    /// The observation duration elapsed.
    Duration,
}

impl CaptureLimit {
    /// Stable snake-case name used in diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Events => "events",
            Self::Bytes => "bytes",
            Self::Duration => "duration",
        }
    }
}

/// Limits applied to one live capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureLimits {
    max_events: usize,
    max_bytes: usize,
    duration: Option<Duration>,
}

impl CaptureLimits {
    /// Build explicit limits. A zero event or byte limit drops every
    /// candidate; use [`usize::MAX`] for an effectively unbounded value.
    #[must_use]
    pub const fn new(max_events: usize, max_bytes: usize, duration: Option<Duration>) -> Self {
        Self {
            max_events,
            max_bytes,
            duration,
        }
    }

    /// Build limits from a millisecond duration; `0` means no duration
    /// limit.
    #[must_use]
    pub fn from_millis(max_events: usize, max_bytes: usize, duration_ms: u64) -> Self {
        let duration = (duration_ms > 0).then(|| Duration::from_millis(duration_ms));
        Self::new(max_events, max_bytes, duration)
    }

    /// Maximum retained events.
    #[must_use]
    pub const fn max_events(&self) -> usize {
        self.max_events
    }

    /// Maximum estimated retained bytes.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Optional observation duration.
    #[must_use]
    pub const fn duration(&self) -> Option<Duration> {
        self.duration
    }

    /// Replace the duration limit.
    #[must_use]
    pub const fn with_duration(mut self, duration: Option<Duration>) -> Self {
        self.duration = duration;
        self
    }
}

impl Default for CaptureLimits {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_CAPTURE_EVENTS, DEFAULT_MAX_CAPTURE_BYTES, None)
    }
}

/// Accounting for one completed capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureStats {
    seen_events: u32,
    captured_events: u32,
    captured_bytes: u64,
    dropped_events: u32,
    limit_hit: Option<CaptureLimit>,
}

impl CaptureStats {
    /// Every event the capture loop produced, retained or dropped.
    #[must_use]
    pub const fn seen_events(&self) -> u32 {
        self.seen_events
    }

    /// Events retained in memory.
    #[must_use]
    pub const fn captured_events(&self) -> u32 {
        self.captured_events
    }

    /// Estimated bytes retained in memory.
    #[must_use]
    pub const fn captured_bytes(&self) -> u64 {
        self.captured_bytes
    }

    /// Events dropped because of a limit.
    #[must_use]
    pub const fn dropped_events(&self) -> u32 {
        self.dropped_events
    }

    /// The first budget that stopped retention, when any.
    #[must_use]
    pub const fn limit_hit(&self) -> Option<CaptureLimit> {
        self.limit_hit
    }

    /// Coverage implied by retention accounting.
    #[must_use]
    pub const fn coverage(&self) -> CoverageQuality {
        if self.limit_hit.is_some() {
            CoverageQuality::Degraded
        } else {
            CoverageQuality::Complete
        }
    }
}

/// A capture result with its bounded event vector and accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedEvents {
    /// Events retained in memory.
    pub events: Vec<ObservedEvent>,
    /// Retention accounting for the capture.
    pub stats: CaptureStats,
}

/// Bounded collector for decoded live events.
#[derive(Debug)]
pub struct BoundedEventBuffer {
    limits: CaptureLimits,
    events: Vec<ObservedEvent>,
    bytes: usize,
    seen: u32,
    dropped: u32,
    limit_hit: Option<CaptureLimit>,
}

impl BoundedEventBuffer {
    /// Create an empty buffer with the given limits.
    #[must_use]
    pub const fn new(limits: CaptureLimits) -> Self {
        Self {
            limits,
            events: Vec::new(),
            bytes: 0,
            seen: 0,
            dropped: 0,
            limit_hit: None,
        }
    }

    /// Admit one event. Returns `true` when retained and `false` when
    /// dropped because a limit was already reached.
    pub fn push(&mut self, event: ObservedEvent) -> bool {
        self.seen = self.seen.saturating_add(1);
        if self.limit_hit.is_some() {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        if self.events.len() >= self.limits.max_events {
            self.limit_hit = Some(CaptureLimit::Events);
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        let event_bytes: usize = estimated_event_bytes(&event);
        if self.bytes.saturating_add(event_bytes) > self.limits.max_bytes {
            self.limit_hit = Some(CaptureLimit::Bytes);
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        self.bytes = self.bytes.saturating_add(event_bytes);
        self.events.push(event);
        true
    }

    /// Record that the duration limit stopped the loop.
    pub fn note_duration_limit(&mut self) {
        self.limit_hit.get_or_insert(CaptureLimit::Duration);
    }

    /// Current number of produced events, retained or dropped.
    #[must_use]
    pub const fn seen_events(&self) -> u32 {
        self.seen
    }

    /// Finish the capture and return retained events plus accounting.
    #[must_use]
    pub fn finish(self) -> CapturedEvents {
        CapturedEvents {
            stats: CaptureStats {
                seen_events: self.seen,
                captured_events: u32::try_from(self.events.len()).unwrap_or(u32::MAX),
                captured_bytes: u64::try_from(self.bytes).unwrap_or(u64::MAX),
                dropped_events: self.dropped,
                limit_hit: self.limit_hit,
            },
            events: self.events,
        }
    }
}

fn estimated_event_bytes(event: &ObservedEvent) -> usize {
    std::mem::size_of::<ObservedEvent>()
        .saturating_add(event.event_id().len())
        .saturating_add(event.args().len())
        .saturating_add(event.cgroup().map_or(0, str::len))
}
