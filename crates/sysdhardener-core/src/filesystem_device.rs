//! Device-policy recommendations requiring captured device identity.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible helper is private to the filesystem module"
)]

use std::collections::BTreeMap;

use crate::filesystem::FsAggregator;
use crate::filesystem_event::FsAccessEvent;
use crate::filesystem_path::make_finding;
use crate::fixture::{CoverageQuality, EventOutcome};
use crate::fs_cluster::touches;
use crate::recommendation::EventLoss;
use crate::systemd_version::{SystemdVersion, directive_introduced_in};

const fn active(event: &FsAccessEvent) -> bool {
    !matches!(
        event.outcome(),
        EventOutcome::Error | EventOutcome::Interrupted
    )
}

fn active_events(aggregator: &FsAggregator) -> impl Iterator<Item = &FsAccessEvent> {
    aggregator.events().iter().filter(|event| active(event))
}

fn host_supports(host: Option<SystemdVersion>, directive: &str) -> bool {
    host.is_none_or(|version| {
        directive_introduced_in(directive).is_none_or(|introduced| version.major >= introduced)
    })
}

fn push_if_supported(
    findings: &mut Vec<crate::Finding>,
    host: Option<SystemdVersion>,
    directive: &'static str,
    value: Option<String>,
    coverage: CoverageQuality,
    event_loss: EventLoss,
) {
    if value.is_some() && host_supports(host, directive) {
        findings.push(make_finding(directive, value, coverage, event_loss));
    }
}

pub(crate) fn device_policy_findings(
    aggregator: &FsAggregator,
    coverage: CoverageQuality,
    event_loss: EventLoss,
    host: Option<SystemdVersion>,
) -> Vec<crate::Finding> {
    let mut devices: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    let mut missing_identity = false;
    for event in active_events(aggregator) {
        let path = event.path();
        if event.device().is_none() {
            if touches(path, "/dev") {
                missing_identity = true;
            }
            continue;
        }
        let entry = devices.entry(path.to_owned()).or_insert((false, false));
        if event.is_write() {
            entry.1 = true;
        } else {
            entry.0 = true;
        }
    }
    if missing_identity || devices.is_empty() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for (path, (read, write)) in devices {
        let access = if write {
            "rw"
        } else if read {
            "r"
        } else {
            continue;
        };
        push_if_supported(
            &mut findings,
            host,
            "DeviceAllow",
            Some(format!("{path} {access}")),
            coverage,
            event_loss,
        );
    }
    push_if_supported(
        &mut findings,
        host,
        "DevicePolicy",
        Some("closed".to_owned()),
        coverage,
        event_loss,
    );
    findings
}
