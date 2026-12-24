//! Loaded-vs-offline unit view comparison using `systemctl show` only.

use std::collections::BTreeMap;
use std::process::Command;

use serde::Serialize;
use sysdhardener_core::{EffectivePolicy, ResolvedUnit};

/// One labeled difference between offline and loaded unit views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ViewDifference {
    /// Compared field name.
    pub field: &'static str,
    /// Offline-side value.
    pub offline: String,
    /// Loaded-side value.
    pub loaded: String,
    /// `resolved` when the views agree, otherwise `unresolved`.
    pub resolution: &'static str,
}

/// Loaded unit properties queried read-only through `systemctl show`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct LoadedView {
    /// Manager scope queried (`system` or `user`).
    pub scope: String,
    /// Whether the loaded view could be queried.
    pub available: bool,
    /// Why the view is unavailable, if it is.
    pub unavailable_reason: Option<String>,
    /// Loaded fragment path.
    pub fragment_path: Option<String>,
    /// Loaded drop-in paths.
    pub dropin_paths: Vec<String>,
    /// Loaded main PID.
    pub main_pid: Option<u32>,
    /// Loaded process cgroup path, when available.
    pub cgroup: Option<String>,
    /// Loaded service user property.
    pub user: Option<String>,
    /// Loaded service group property.
    pub group: Option<String>,
}

fn parse_show(output: &str) -> BTreeMap<String, String> {
    output
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            Some((key.trim().to_owned(), value.trim().to_owned()))
        })
        .collect()
}

fn cgroup_for_pid(pid: u32) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let line = text.lines().next()?;
    let (_, path) = line.rsplit_once(':')?;
    (!path.is_empty()).then(|| path.to_owned())
}

/// Query the loaded unit view read-only; never reloads or restarts anything.
#[must_use]
pub fn query_loaded(unit: &str, offline: bool, user: bool) -> LoadedView {
    let scope = if user { "user" } else { "system" }.to_owned();
    if offline {
        return LoadedView {
            scope,
            available: false,
            unavailable_reason: Some("offline mode requested".to_owned()),
            ..LoadedView::default()
        };
    }
    let mut command = Command::new("systemctl");
    if user {
        command.arg("--user");
    }
    let output = command
        .args([
            "show",
            "-p",
            "FragmentPath,DropInPaths,MainPID,User,Group",
            unit,
        ])
        .output();
    let output = match output {
        Ok(output) if output.status.success() => output,
        Ok(output) => {
            return LoadedView {
                scope,
                available: false,
                unavailable_reason: Some(format!(
                    "systemctl show exited with {}: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                )),
                ..LoadedView::default()
            };
        }
        Err(error) => {
            return LoadedView {
                scope,
                available: false,
                unavailable_reason: Some(format!("systemctl unavailable: {error}")),
                ..LoadedView::default()
            };
        }
    };
    let props = parse_show(&String::from_utf8_lossy(&output.stdout));
    let main_pid = props
        .get("MainPID")
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|pid| *pid > 0);
    let dropin_paths = props
        .get("DropInPaths")
        .map(|value| {
            value
                .split_whitespace()
                .filter(|entry| !entry.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let opt = |key: &str| {
        props
            .get(key)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned)
    };
    LoadedView {
        scope,
        available: true,
        unavailable_reason: None,
        fragment_path: opt("FragmentPath"),
        dropin_paths,
        main_pid,
        cgroup: main_pid.and_then(cgroup_for_pid),
        user: opt("User"),
        group: opt("Group"),
    }
}

fn push_difference(
    differences: &mut Vec<ViewDifference>,
    field: &'static str,
    offline: String,
    loaded: String,
) {
    let resolution = if offline == loaded {
        "resolved"
    } else {
        "unresolved"
    };
    if resolution == "unresolved" {
        differences.push(ViewDifference {
            field,
            offline,
            loaded,
            resolution,
        });
    }
}

/// Compare offline resolution and parsed policy with the loaded systemd view.
#[must_use]
pub fn compare_views(
    offline: &ResolvedUnit,
    policy: Option<&EffectivePolicy>,
    loaded: &LoadedView,
) -> Vec<ViewDifference> {
    if !loaded.available {
        return vec![ViewDifference {
            field: "loaded_view",
            offline: offline.name.clone(),
            loaded: loaded
                .unavailable_reason
                .clone()
                .unwrap_or_else(|| "unavailable".to_owned()),
            resolution: "unresolved",
        }];
    }
    let mut differences = Vec::new();
    let offline_fragment = offline
        .fragments
        .iter()
        .find(|fragment| sysdhardener_core::UnitOrigin::UnitFile == fragment.origin)
        .map_or_else(
            || "<missing>".to_owned(),
            |fragment| fragment.path.display().to_string(),
        );
    push_difference(
        &mut differences,
        "fragment_path",
        offline_fragment,
        loaded
            .fragment_path
            .clone()
            .unwrap_or_else(|| "<none>".to_owned()),
    );
    let mut offline_dropins: Vec<String> = offline
        .fragments
        .iter()
        .filter(|fragment| sysdhardener_core::UnitOrigin::DropIn == fragment.origin)
        .map(|fragment| fragment.path.display().to_string())
        .collect();
    offline_dropins.sort();
    let mut loaded_dropins = loaded.dropin_paths.clone();
    loaded_dropins.sort();
    push_difference(
        &mut differences,
        "dropin_paths",
        offline_dropins.join(" "),
        loaded_dropins.join(" "),
    );
    if let Some(policy) = policy {
        let identity = policy.identity();
        push_difference(
            &mut differences,
            "user",
            identity.user.unwrap_or_else(|| "<default/root>".to_owned()),
            loaded.user.clone().unwrap_or_else(|| "<none>".to_owned()),
        );
        push_difference(
            &mut differences,
            "group",
            identity.group.unwrap_or_else(|| "<default>".to_owned()),
            loaded.group.clone().unwrap_or_else(|| "<none>".to_owned()),
        );
    }
    differences
}
