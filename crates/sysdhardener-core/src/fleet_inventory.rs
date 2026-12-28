//! Fleet inventory aggregation over per-unit report snapshots.

use serde::Serialize;

/// One unit entry supplied to a fleet inventory run.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FleetUnitEntry {
    /// Unit name or report source label.
    pub unit: String,
    /// Target systemd major version, when resolved.
    pub target_systemd_version: Option<u32>,
    /// Whether the report was actionable.
    pub actionable: bool,
    /// Number of findings in the report.
    pub findings: usize,
    /// Directives present in the report in sorted order.
    pub directives: Vec<String>,
    /// Error text when this unit could not be parsed/analysed.
    pub error: Option<String>,
}

/// Aggregated fleet inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FleetInventory {
    /// Total submitted units.
    pub total_units: usize,
    /// Units successfully processed.
    pub successful_units: usize,
    /// Units that failed; partial fleet failure is never reported as success.
    pub failed_units: Vec<FleetUnitEntry>,
    /// Actionable unit count.
    pub actionable_units: usize,
    /// Per-unit entries in deterministic unit-name order.
    pub units: Vec<FleetUnitEntry>,
    /// Whether at least one unit failed.
    pub partial_failure: bool,
}

/// Build a deterministic fleet inventory and preserve partial failures.
#[must_use]
pub fn build_fleet_inventory(mut entries: Vec<FleetUnitEntry>) -> FleetInventory {
    entries.sort_by(|left, right| left.unit.cmp(&right.unit));
    let total_units = entries.len();
    let failed_units: Vec<FleetUnitEntry> = entries
        .iter()
        .filter(|entry| entry.error.is_some())
        .cloned()
        .collect();
    let successful_units = total_units.saturating_sub(failed_units.len());
    let actionable_units = entries
        .iter()
        .filter(|entry| entry.error.is_none() && entry.actionable)
        .count();
    FleetInventory {
        total_units,
        successful_units,
        partial_failure: !failed_units.is_empty(),
        failed_units,
        actionable_units,
        units: entries,
    }
}
