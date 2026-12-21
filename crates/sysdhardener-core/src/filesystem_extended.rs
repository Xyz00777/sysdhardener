//! Path, device, proc/sys, read-only, and umask restrictions.
//!
//! All findings come from observed filesystem access events and their
//! captured metadata. Device-policy claims require captured device
//! identity (kind/major/minor); path strings alone never produce them.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible helper is private to the filesystem module"
)]

use std::collections::BTreeSet;
use std::path::Path;

use crate::filesystem::FsAggregator;
use crate::filesystem_event::FsAccessEvent;
use crate::filesystem_path::{make_finding, serialize_write_paths};
use crate::fixture::{CoverageQuality, EventOutcome};
use crate::fs_cluster::{cluster_write_paths, touches};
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

fn tmp_accessed(aggregator: &FsAggregator) -> bool {
    active_events(aggregator)
        .any(|event| touches(event.path(), "/tmp") || touches(event.path(), "/var/tmp"))
}

fn device_accessed(aggregator: &FsAggregator) -> bool {
    active_events(aggregator).any(|event| event.device().is_some() || touches(event.path(), "/dev"))
}

const TUNABLE_PROC_WRITE_PATHS: &[&str] = &[
    "/proc/sys",
    "/proc/sysrq-trigger",
    "/proc/latency_stats",
    "/proc/acpi",
    "/proc/timer_stats",
    "/proc/fs",
    "/proc/irq",
];

fn kernel_tunables_used(aggregator: &FsAggregator) -> bool {
    active_events(aggregator).any(|event| {
        let path = event.path();
        let tunable_write = event.is_write()
            && (touches(path, "/sys")
                || TUNABLE_PROC_WRITE_PATHS
                    .iter()
                    .any(|prefix| touches(path, prefix)));
        tunable_write || touches(path, "/proc/kallsyms") || touches(path, "/proc/kcore")
    })
}

struct ProcUsage {
    other_process: bool,
    non_pid_entry: bool,
}

fn proc_usage(aggregator: &FsAggregator) -> ProcUsage {
    let mut usage = ProcUsage {
        other_process: false,
        non_pid_entry: false,
    };
    for event in active_events(aggregator) {
        let path = event.path();
        if !touches(path, "/proc") {
            continue;
        }
        let rest = path
            .strip_prefix("/proc")
            .unwrap_or("")
            .trim_start_matches('/');
        let first = rest.split('/').next().unwrap_or("");
        if first.is_empty() {
            usage.non_pid_entry = true;
        } else if first == "self" || first == "thread-self" {
            // Own process metadata remains available under both directives.
        } else if let Ok(pid) = first.parse::<i32>() {
            if event.pid() != Some(pid) {
                usage.other_process = true;
            }
        } else {
            usage.non_pid_entry = true;
        }
    }
    usage
}

fn umask_candidate(aggregator: &FsAggregator) -> Option<String> {
    let masks: BTreeSet<u32> = active_events(aggregator)
        .filter_map(FsAccessEvent::umask)
        .collect();
    if masks.len() == 1 {
        masks.iter().next().map(|mask| format!("{mask:04o}"))
    } else {
        None
    }
}

fn excluded_read_prefix(path: &str) -> bool {
    path == "/"
        || touches(path, "/proc")
        || touches(path, "/sys")
        || touches(path, "/dev")
        || touches(path, "/tmp")
        || touches(path, "/var/tmp")
        || touches(path, "/home")
        || touches(path, "/root")
        || touches(path, "/run/user")
}

fn read_only_candidate(aggregator: &FsAggregator) -> Option<String> {
    let writes = cluster_write_paths(aggregator.events());
    let mut clusters: BTreeSet<String> = BTreeSet::new();
    for event in active_events(aggregator) {
        let path = event.path();
        if event.is_write() || !path.starts_with('/') || excluded_read_prefix(path) {
            continue;
        }
        let cluster = Path::new(path)
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map_or_else(
                || path.to_owned(),
                |parent| parent.to_string_lossy().into_owned(),
            );
        let overlaps_write = writes
            .iter()
            .any(|write| touches(&cluster, write) || touches(write, &cluster));
        if !overlaps_write {
            clusters.insert(cluster);
        }
    }
    if clusters.is_empty() {
        return None;
    }
    serialize_write_paths(&clusters.into_iter().collect::<Vec<_>>())
}

/// Derive the extended filesystem/path/device directives from observed
/// filesystem evidence and captured metadata.
#[must_use]
pub(crate) fn derive_extended_filesystem_findings(
    aggregator: &FsAggregator,
    coverage: CoverageQuality,
    event_loss: EventLoss,
    host: Option<SystemdVersion>,
) -> Vec<crate::Finding> {
    let mut findings = Vec::new();
    if !tmp_accessed(aggregator) {
        push_if_supported(
            &mut findings,
            host,
            "PrivateTmp",
            Some("yes".to_owned()),
            coverage,
            event_loss,
        );
    }
    if !device_accessed(aggregator) {
        push_if_supported(
            &mut findings,
            host,
            "PrivateDevices",
            Some("yes".to_owned()),
            coverage,
            event_loss,
        );
    }
    if !kernel_tunables_used(aggregator) {
        push_if_supported(
            &mut findings,
            host,
            "ProtectKernelTunables",
            Some("yes".to_owned()),
            coverage,
            event_loss,
        );
    }
    let proc = proc_usage(aggregator);
    if !proc.other_process {
        push_if_supported(
            &mut findings,
            host,
            "ProtectProc",
            Some("invisible".to_owned()),
            coverage,
            event_loss,
        );
    }
    if !proc.non_pid_entry {
        push_if_supported(
            &mut findings,
            host,
            "ProcSubset",
            Some("pid".to_owned()),
            coverage,
            event_loss,
        );
    }
    push_if_supported(
        &mut findings,
        host,
        "ReadOnlyPaths",
        read_only_candidate(aggregator),
        coverage,
        event_loss,
    );
    push_if_supported(
        &mut findings,
        host,
        "UMask",
        umask_candidate(aggregator),
        coverage,
        event_loss,
    );
    findings.extend(crate::filesystem_device::device_policy_findings(
        aggregator, coverage, event_loss, host,
    ));
    findings
}
