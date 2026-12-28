//! `sysdhardener fleet`: aggregate report JSON files into a fleet inventory.

#![allow(
    clippy::print_stdout,
    clippy::use_debug,
    reason = "fleet inventory reports are printed to stdout as text or JSON"
)]

use std::path::Path;

use sysdhardener_core::{
    Error, FleetInventory, FleetUnitEntry, ProcessOutcome, build_fleet_inventory,
};

use crate::cli_ops::FleetArgs;

fn parse_report_entry(path: &Path) -> FleetUnitEntry {
    let unit = path
        .file_stem()
        .and_then(|name| name.to_str())
        .unwrap_or("<report>")
        .to_owned();
    let bytes =
        match sysdhardener_core::read_regular_file(path, sysdhardener_core::MAX_INPUT_BYTES, false)
        {
            Ok(bytes) => bytes,
            Err(error) => {
                return FleetUnitEntry {
                    unit,
                    target_systemd_version: None,
                    actionable: false,
                    findings: 0,
                    directives: Vec::new(),
                    error: Some(format!("read failed: {error}")),
                };
            }
        };
    let value: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(error) => {
            return FleetUnitEntry {
                unit,
                target_systemd_version: None,
                actionable: false,
                findings: 0,
                directives: Vec::new(),
                error: Some(format!("invalid report JSON: {error}")),
            };
        }
    };
    let directives: Vec<String> = value
        .get("findings")
        .and_then(serde_json::Value::as_array)
        .map(|findings| {
            findings
                .iter()
                .filter_map(|finding| {
                    finding
                        .get("directive")
                        .and_then(serde_json::Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .collect()
        })
        .unwrap_or_default();
    let findings = directives.len();
    FleetUnitEntry {
        unit,
        target_systemd_version: value
            .get("target_systemd_version")
            .and_then(serde_json::Value::as_u64)
            .and_then(|major| u32::try_from(major).ok()),
        actionable: value
            .get("evidence_sufficient")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        findings,
        directives,
        error: None,
    }
}

fn render_text(inventory: &FleetInventory) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "total_units: {} successful_units: {} failed_units: {} actionable_units: {} partial_failure: {}",
        inventory.total_units,
        inventory.successful_units,
        inventory.failed_units.len(),
        inventory.actionable_units,
        inventory.partial_failure
    );
    for entry in &inventory.units {
        let _ = writeln!(
            out,
            "unit: {} target={:?} actionable={} findings={} directives={:?} error={:?}",
            entry.unit,
            entry.target_systemd_version,
            entry.actionable,
            entry.findings,
            entry.directives,
            entry.error
        );
    }
    out
}

/// Run one `fleet` invocation.
#[must_use]
pub fn run_fleet(args: &FleetArgs) -> ProcessOutcome {
    let entries = match std::fs::read_dir(&args.report_dir) {
        Ok(entries) => entries,
        Err(error) => {
            return ProcessOutcome::InvalidInput(Error::Io {
                context: format!("cannot read fleet report directory: {error}"),
            });
        }
    };
    let mut parsed = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let inspectable = path
            .symlink_metadata()
            .is_ok_and(|meta| meta.is_file() || meta.file_type().is_symlink());
        if inspectable && path.extension().is_some_and(|ext| ext == "json") {
            parsed.push(parse_report_entry(&path));
        }
    }
    let inventory = build_fleet_inventory(parsed);
    if args.json {
        match serde_json::to_string_pretty(&inventory) {
            Ok(rendered) => println!("{rendered}"),
            Err(error) => {
                return ProcessOutcome::ProcessingFailed(Error::Io {
                    context: format!("cannot serialize fleet inventory: {error}"),
                });
            }
        }
    } else {
        print!("{}", render_text(&inventory));
    }
    if inventory.partial_failure {
        return ProcessOutcome::ProcessingFailed(Error::Io {
            context: format!(
                "fleet inventory has {} failed unit(s)",
                inventory.failed_units.len()
            ),
        });
    }
    ProcessOutcome::Success
}
