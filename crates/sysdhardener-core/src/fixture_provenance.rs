//! Capture provenance: executable/version, scenario, duration, and
//! independent-window accounting.

#![allow(
    clippy::redundant_pub_crate,
    reason = "the private provenance module is crate-visible by construction"
)]

use serde::Serialize;

use crate::fixture::Fixture;

/// Required coverage scenarios for a defensible multi-window profile.
pub const REQUIRED_SCENARIOS: [&str; 5] =
    ["startup", "normal", "maintenance", "recovery", "shutdown"];

/// Convert parsed wire window entries into typed provenance metadata.
#[must_use]
pub(crate) fn parse_windows(
    windows: Vec<crate::fixture_wire::WindowWireV1>,
) -> Vec<WindowMetadata> {
    windows
        .into_iter()
        .map(|window| WindowMetadata {
            fixture_id: window.fixture_id,
            first_timestamp_unix_ms: window.first_timestamp_unix_ms,
            last_timestamp_unix_ms: window.last_timestamp_unix_ms,
            scenario: window.scenario,
            executable: window.executable,
            executable_version: window.executable_version,
            duration_ms: window.duration_ms,
        })
        .collect()
}

/// Provenance metadata for one captured window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WindowMetadata {
    /// Fixture/window identifier.
    pub fixture_id: String,
    /// First observed event timestamp.
    pub first_timestamp_unix_ms: i64,
    /// Last observed event timestamp.
    pub last_timestamp_unix_ms: i64,
    /// Scenario label, when recorded.
    pub scenario: Option<String>,
    /// Target executable path/name, when recorded.
    pub executable: Option<String>,
    /// Target executable version, when recorded.
    pub executable_version: Option<String>,
    /// Explicit window duration in milliseconds, when recorded.
    pub duration_ms: Option<u64>,
}

fn normalize_scenario(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "steady" | "steady-state" | "steady state" => "normal".to_owned(),
        "failover" => "recovery".to_owned(),
        _ => lower,
    }
}

impl Fixture {
    /// Attach executable/version, scenario, and duration provenance.
    #[must_use]
    pub fn with_provenance(
        mut self,
        executable: Option<String>,
        executable_version: Option<String>,
        scenario: Option<String>,
        duration_ms: Option<u64>,
    ) -> Self {
        self.executable = executable;
        self.executable_version = executable_version;
        self.scenario = scenario.map(|value| normalize_scenario(&value));
        self.duration_ms = duration_ms;
        self
    }

    /// Recorded target executable, when known.
    #[must_use]
    pub fn executable(&self) -> Option<&str> {
        self.executable.as_deref()
    }

    /// Recorded target executable version, when known.
    #[must_use]
    pub fn executable_version(&self) -> Option<&str> {
        self.executable_version.as_deref()
    }

    /// Recorded scenario label, when known.
    #[must_use]
    pub fn scenario(&self) -> Option<&str> {
        self.scenario.as_deref()
    }

    /// Effective duration in milliseconds.
    #[must_use]
    pub fn duration_ms(&self) -> u64 {
        self.duration_ms.unwrap_or_else(|| {
            u64::try_from(
                self.last_timestamp
                    .unix_ms()
                    .saturating_sub(self.first_timestamp.unix_ms()),
            )
            .unwrap_or(0)
        })
    }

    /// Provenance for every contributing window (or this single window).
    #[must_use]
    pub fn window_provenance(&self) -> Vec<WindowMetadata> {
        if self.windows.is_empty() {
            vec![WindowMetadata {
                fixture_id: self.id.clone(),
                first_timestamp_unix_ms: self.first_timestamp.unix_ms(),
                last_timestamp_unix_ms: self.last_timestamp.unix_ms(),
                scenario: self.scenario.clone(),
                executable: self.executable.clone(),
                executable_version: self.executable_version.clone(),
                duration_ms: Some(self.duration_ms()),
            }]
        } else {
            self.windows.clone()
        }
    }

    /// Deduplicated sorted scenarios represented by this envelope.
    #[must_use]
    pub fn scenarios(&self) -> Vec<String> {
        let mut scenarios: Vec<String> = self
            .window_provenance()
            .into_iter()
            .filter_map(|window| window.scenario)
            .map(|value| normalize_scenario(&value))
            .collect();
        scenarios.sort();
        scenarios.dedup();
        scenarios
    }

    /// Required scenarios not yet represented in this envelope.
    #[must_use]
    pub fn missing_scenarios(&self) -> Vec<&'static str> {
        let present = self.scenarios();
        REQUIRED_SCENARIOS
            .iter()
            .copied()
            .filter(|required| !present.iter().any(|seen| seen == required))
            .collect()
    }

    /// Number of pairwise non-overlapping windows represented.
    ///
    /// Duplicate or overlapping windows count only once, so they cannot
    /// satisfy multi-window independence rules. Legacy fixtures without
    /// per-window metadata fall back to `merged_from` length.
    #[must_use]
    pub fn windows_evaluated(&self) -> usize {
        if self.windows.is_empty() {
            return self.merged_from.len().max(1);
        }
        let mut windows = self.window_provenance();
        windows.sort_by_key(|window| {
            (
                window.last_timestamp_unix_ms,
                window.first_timestamp_unix_ms,
            )
        });
        let mut count = 0_usize;
        let mut last_end: Option<i64> = None;
        for window in windows {
            if last_end.is_none_or(|end| window.first_timestamp_unix_ms > end) {
                count += 1;
                last_end = Some(window.last_timestamp_unix_ms);
            }
        }
        count.max(1)
    }
}
