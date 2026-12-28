//! Live-observer envelope construction and event-ID uniqueness
//! validation.
//!
//! [`Fixture::from_events`] and [`check_unique_event_ids`] live here
//! (not in `fixture.rs`) to keep that module under the 250 pure-LOC
//! ceiling; the observer crate consumes the constructor to wrap
//! captured events into the envelope shape the aggregator expects.

// `pub(crate)` items inside a private module trip
// `redundant_pub_crate`; the items are crate-visible by
// construction and the explicit marker is intentional for the
// helper module's contract.
#![allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) markers document the helper module's crate-local intent"
)]

use std::collections::HashMap;

use crate::error::Error;
use crate::fixture::{CoverageQuality, Fixture};
use crate::observed_event::ObservedEvent;
use crate::schema::SchemaVersion;
use crate::timestamp::FixtureTimestamp;

impl Fixture {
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

    /// Build a fixture from a live-observed event stream. The live
    /// observer (sibling crate) produces typed events directly; this
    /// constructor wraps them in the envelope shape the aggregator
    /// consumes, with the window derived from the event timestamps
    /// and coverage `Unknown` (the observer cannot claim completeness;
    /// that is the engine's composition with visibility).
    #[must_use]
    pub fn from_events(events: Vec<ObservedEvent>) -> Self {
        Self::from_observation(events, CoverageQuality::Unknown, 0, false)
    }

    /// Build a fixture from live observation accounting. The observer
    /// supplies coverage, dropped-event counts, and whether a capture
    /// budget truncated the window.
    #[must_use]
    pub fn from_observation(
        events: Vec<ObservedEvent>,
        coverage: CoverageQuality,
        dropped_events: u32,
        truncated: bool,
    ) -> Self {
        Self::from_observation_with_id(
            "live-observer".to_owned(),
            events,
            coverage,
            dropped_events,
            truncated,
        )
    }

    /// Build a named live-observation fixture. Capture commands use the
    /// caller's window identifier so merged provenance is meaningful.
    #[must_use]
    pub fn from_observation_with_id(
        id: String,
        events: Vec<ObservedEvent>,
        coverage: CoverageQuality,
        dropped_events: u32,
        truncated: bool,
    ) -> Self {
        let first: i64 = events
            .iter()
            .map(ObservedEvent::timestamp_unix_ms)
            .min()
            .unwrap_or(0);
        let last: i64 = events
            .iter()
            .map(ObservedEvent::timestamp_unix_ms)
            .max()
            .unwrap_or(0);
        let seen: u32 = u32::try_from(events.len()).unwrap_or(u32::MAX);
        Self {
            schema_version: SchemaVersion::v2_fixture(),
            id,
            first_timestamp: FixtureTimestamp::from_raw_checked(first),
            last_timestamp: FixtureTimestamp::from_raw_checked(last),
            coverage,
            seen_events: seen,
            dropped_events,
            truncated,
            capture_architecture: None,
            manager_bpf_framework: None,
            bpf_collection: None,
            capture_kernel_version: None,
            capture_systemd_version: None,
            target_systemd_version: None,
            executable: None,
            executable_version: None,
            scenario: None,
            duration_ms: None,
            windows: Vec::new(),
            merged_from: Vec::new(),
            known_gaps: Vec::new(),
            events,
        }
    }

    /// Record the native architecture of the capture.
    #[must_use]
    pub fn with_capture_architecture(mut self, architecture: &str) -> Self {
        self.capture_architecture = Some(architecture.to_owned());
        self
    }

    /// Common native architecture, when recorded for every input.
    #[must_use]
    pub fn capture_architecture(&self) -> Option<&str> {
        self.capture_architecture.as_deref()
    }

    /// Record the running manager's build flag, not proof of enforcement.
    #[must_use]
    pub const fn with_manager_bpf_framework(mut self, flag: Option<bool>) -> Self {
        self.manager_bpf_framework = flag;
        self
    }

    /// Capture-time manager build flag, unknown for missing or mixed evidence.
    #[must_use]
    pub const fn manager_bpf_framework(&self) -> Option<bool> {
        self.manager_bpf_framework
    }

    /// Attach captured environment provenance to this fixture.
    #[must_use]
    pub fn with_capture_metadata(
        mut self,
        kernel_version: Option<String>,
        systemd_version: Option<u32>,
    ) -> Self {
        self.capture_kernel_version = kernel_version;
        self.capture_systemd_version = systemd_version;
        self
    }

    /// Record an explicit target systemd major version separately from
    /// the captured environment.
    #[must_use]
    pub const fn with_target_systemd_version(mut self, target_version: Option<u32>) -> Self {
        self.target_systemd_version = target_version;
        self
    }

    /// Captured kernel release string, when known.
    #[must_use]
    pub fn capture_kernel_version(&self) -> Option<&str> {
        self.capture_kernel_version.as_deref()
    }

    /// Captured host systemd major version, when known.
    #[must_use]
    pub const fn capture_systemd_version(&self) -> Option<u32> {
        self.capture_systemd_version
    }

    /// Explicit target systemd major version, when supplied.
    #[must_use]
    pub const fn target_systemd_version(&self) -> Option<u32> {
        self.target_systemd_version
    }

    /// Resolve the target version using an explicit override, recorded
    /// target, then captured systemd version.
    #[must_use]
    pub fn resolved_target_systemd_version(
        &self,
        explicit_major: Option<u32>,
    ) -> Option<crate::systemd_version::SystemdVersion> {
        explicit_major
            .or(self.target_systemd_version)
            .or(self.capture_systemd_version)
            .filter(|major| *major > 0)
            .map(|major| crate::systemd_version::SystemdVersion { major })
    }

    /// Attach known observation gaps to this fixture.
    #[must_use]
    pub fn with_known_gaps(mut self, known_gaps: Vec<String>) -> Self {
        self.known_gaps = known_gaps;
        self
    }

    /// Known observation gaps recorded in the fixture envelope.
    #[must_use]
    pub fn known_gaps(&self) -> &[String] {
        &self.known_gaps
    }

    /// Override the opaque fixture identifier.
    #[must_use]
    pub fn with_id(mut self, id: String) -> Self {
        self.id = id;
        self
    }

    /// Return the deduplicated, sorted pids of processes in the fixture.
    #[must_use]
    pub fn observed_pids(&self) -> Vec<i32> {
        let mut pids: Vec<i32> = self.events.iter().filter_map(ObservedEvent::pid).collect();
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    /// Return the deduplicated, sorted cgroup paths of processes in the fixture.
    #[must_use]
    pub fn observed_cgroups(&self) -> Vec<String> {
        let mut cgroups: Vec<String> = self
            .events
            .iter()
            .filter_map(|e| e.cgroup().map(ToOwned::to_owned))
            .collect();
        cgroups.sort_unstable();
        cgroups.dedup();
        cgroups
    }
}

/// Enforce unique `event_id` values within a single fixture.
///
/// The pass is single-scan O(n): the first occurrence index of each
/// `event_id` is remembered, and every later duplicate pair is
/// considered; the pair whose *first* occurrence is earliest wins.
/// This reproduces the nested-loop contract exactly, so the reported
/// `(first_index, second_index)` values are unchanged for every input.
pub(crate) fn check_unique_event_ids(events: &[ObservedEvent]) -> Result<(), Error> {
    let mut first_seen: HashMap<&str, u32> = HashMap::with_capacity(events.len());
    let mut best_pair: Option<(u32, u32, &str)> = None;
    for (index_u32, event) in (0_u32..).zip(events) {
        if let Some(first_index) = first_seen.get(event.event_id()).copied() {
            let replace = match best_pair {
                Some((best_first, _, _)) => first_index < best_first,
                None => true,
            };
            if replace {
                best_pair = Some((first_index, index_u32, event.event_id()));
            }
        } else {
            first_seen.insert(event.event_id(), index_u32);
        }
    }
    if let Some((first_index, second_index, event_id)) = best_pair {
        return Err(Error::EventIdDuplicate {
            event_id: event_id.to_owned(),
            first_index,
            second_index,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::{AddressFamily, EventOutcome};
    use crate::source_id::SourceId;

    #[test]
    fn from_events_computes_window_from_min_and_max_timestamps() {
        let e1 = ObservedEvent::new(
            SourceId::from_static("SRC-01"),
            "e1".to_owned(),
            FixtureTimestamp::from_raw_checked(1000),
            AddressFamily::Unix,
            EventOutcome::Success,
            "args".to_owned(),
        );
        let e2 = ObservedEvent::new(
            SourceId::from_static("SRC-01"),
            "e2".to_owned(),
            FixtureTimestamp::from_raw_checked(500),
            AddressFamily::Unix,
            EventOutcome::Success,
            "args".to_owned(),
        );
        let fixture = Fixture::from_events(vec![e1, e2]);
        assert_eq!(fixture.first_timestamp_unix_ms(), 500);
        assert_eq!(fixture.last_timestamp_unix_ms(), 1000);
    }
}
