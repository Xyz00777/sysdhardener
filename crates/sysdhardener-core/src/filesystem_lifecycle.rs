//! Mount namespace and device lifecycle observations plus clustered
//! writable-scope reporting.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::filesystem::FsAggregator;
use crate::fixture::{AddressFamily, EventOutcome};
use crate::fs_cluster::{cluster_write_paths, touches};
use crate::observed_event::ObservedEvent;

/// One observed mount-namespace-affecting call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MountLifecycleEvent {
    /// Canonical syscall name.
    pub syscall: String,
    /// Path/source/target token, when captured.
    pub path: Option<String>,
    /// Whether the call is a remount operation.
    pub remount: bool,
    /// Observed outcome.
    pub outcome: EventOutcome,
}

/// A device path whose captured identity changed during observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceIdentityChange {
    /// Device path.
    pub path: String,
    /// First captured identity.
    pub before: String,
    /// Later captured identity.
    pub after: String,
}

/// Clustered writable scope summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct WritableScope {
    /// Narrow parent clusters derived from observed write paths.
    pub clusters: Vec<String>,
    /// Broad clusters (root or top-level system trees) that expand scope.
    pub broad_clusters: Vec<String>,
    /// Stable notes about extra writable scope.
    pub notes: Vec<String>,
}

/// Filesystem lifecycle and writable-scope summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct FilesystemLifecycle {
    /// Observed mount operations in capture order.
    pub mounts: Vec<MountLifecycleEvent>,
    /// Device identity changes in capture order.
    pub device_changes: Vec<DeviceIdentityChange>,
    /// Clustered writable scope summary.
    pub writable_scope: WritableScope,
}

fn token<'a>(args: &'a str, key: &str) -> Option<&'a str> {
    args.split_whitespace().find_map(|part| {
        part.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
    })
}

fn syscall_name(event: &ObservedEvent) -> Option<&str> {
    event
        .syscall()
        .or_else(|| event.args().split_whitespace().next())
}

fn device_identity(args: &str) -> Option<String> {
    let kind = token(args, "dev_kind")?;
    let major = token(args, "dev_major")?;
    let minor = token(args, "dev_minor")?;
    Some(format!("{kind}:{major}:{minor}"))
}

fn is_broad_cluster(cluster: &str) -> bool {
    cluster == "/"
        || ["/etc", "/usr", "/var", "/home", "/root", "/run"]
            .iter()
            .any(|top| cluster == *top || touches(top, cluster))
}

fn analyze_mounts(events: &[ObservedEvent]) -> Vec<MountLifecycleEvent> {
    let mut mounts = Vec::new();
    for event in events {
        let Some(syscall) = syscall_name(event) else {
            continue;
        };
        if !matches!(
            syscall,
            "mount" | "umount2" | "mount_setattr" | "pivot_root" | "move_mount" | "fsmount"
        ) {
            continue;
        }
        let args = event.args();
        mounts.push(MountLifecycleEvent {
            syscall: syscall.to_owned(),
            path: token(args, "target")
                .or_else(|| token(args, "path"))
                .map(ToOwned::to_owned),
            remount: token(args, "remount") == Some("true") || args.contains("MS_REMOUNT"),
            outcome: event.outcome(),
        });
    }
    mounts
}

fn analyze_device_changes(events: &[ObservedEvent]) -> Vec<DeviceIdentityChange> {
    let mut first: BTreeMap<String, String> = BTreeMap::new();
    let mut changes: Vec<DeviceIdentityChange> = Vec::new();
    for event in events {
        if event.address_family() != AddressFamily::Other("fs") {
            continue;
        }
        let Some(path) = token(event.args(), "path") else {
            continue;
        };
        let Some(identity) = device_identity(event.args()) else {
            continue;
        };
        let path = path.to_owned();
        match first.get(&path) {
            None => {
                first.insert(path, identity);
            }
            Some(before) if before != &identity => {
                let change = DeviceIdentityChange {
                    path: path.clone(),
                    before: before.clone(),
                    after: identity.clone(),
                };
                if !changes.iter().any(|seen| {
                    seen.path == change.path
                        && seen.before == change.before
                        && seen.after == change.after
                }) {
                    changes.push(change);
                }
                first.insert(path, identity);
            }
            Some(_) => {}
        }
    }
    changes
}

fn writable_scope(events: &[ObservedEvent]) -> WritableScope {
    let aggregator = FsAggregator::from_events(events);
    let clusters = cluster_write_paths(aggregator.events());
    let mut broad = BTreeSet::new();
    let mut notes = Vec::new();
    for cluster in &clusters {
        if is_broad_cluster(cluster) {
            broad.insert(cluster.clone());
            notes.push(format!(
                "broad clustered write exception {cluster} widens writable scope; verify narrow path exceptions"
            ));
        } else {
            notes.push(format!(
                "clustered write exception {cluster} includes sibling paths beyond observed writes; verify narrow exceptions"
            ));
        }
    }
    WritableScope {
        clusters,
        broad_clusters: broad.into_iter().collect(),
        notes,
    }
}

/// Analyze mount lifecycle, device identity changes, and clustered writable
/// scope from observed events.
#[must_use]
pub fn analyze_filesystem_lifecycle(events: &[ObservedEvent]) -> FilesystemLifecycle {
    FilesystemLifecycle {
        mounts: analyze_mounts(events),
        device_changes: analyze_device_changes(events),
        writable_scope: writable_scope(events),
    }
}
