//! Directive strength ranking, list-change classification, implications,
//! and value validation used by effective policy comparison.

#![allow(
    clippy::redundant_pub_crate,
    reason = "the private rules module is crate-visible by construction"
)]

use std::collections::BTreeSet;

use crate::policy_compare::ChangeClass;
use crate::unit_policy::EffectivePolicy;

const BOOL_DIRECTIVES: &[&str] = &[
    "NoNewPrivileges",
    "PrivateTmp",
    "PrivateDevices",
    "ProtectKernelTunables",
    "ProtectKernelModules",
    "ProtectKernelLogs",
    "ProtectClock",
    "ProtectHostname",
    "ProtectControlGroups",
    "RestrictNamespaces",
    "RestrictRealtime",
    "RestrictSUIDSGID",
    "LockPersonality",
    "MemoryDenyWriteExecute",
    "PrivateIPC",
    "RemoveIPC",
    "PrivateUsers",
    "PrivateNetwork",
    "PrivateMounts",
];
const SUBSET_STRONGER_LISTS: &[&str] = &[
    "RestrictAddressFamilies",
    "AmbientCapabilities",
    "IPAddressAllow",
    "ReadWritePaths",
    "BindPaths",
    "BindReadOnlyPaths",
];
const SUPERSET_STRONGER_LISTS: &[&str] = &[
    "ReadOnlyPaths",
    "InaccessiblePaths",
    "ExecPaths",
    "NoExecPaths",
    "IPAddressDeny",
];

fn tokens(value: Option<&str>) -> BTreeSet<&str> {
    value
        .map(|raw| raw.split_whitespace().collect())
        .unwrap_or_default()
}

pub(crate) fn scalar_rank(directive: &str, value: Option<&str>) -> Option<u8> {
    if BOOL_DIRECTIVES.contains(&directive) {
        return Some(u8::from(value == Some("yes")));
    }
    match directive {
        "ProtectSystem" => Some(match value {
            None | Some("no") => 0,
            Some("yes" | "full") => 1,
            Some("strict") => 2,
            _ => return None,
        }),
        "ProtectHome" => Some(match value {
            None | Some("no") => 0,
            Some("read-only") => 1,
            Some("tmpfs") => 2,
            Some("yes") => 3,
            _ => return None,
        }),
        "ProtectProc" => Some(match value {
            None | Some("default" | "ptraceable") => 0,
            Some("invisible") => 1,
            _ => return None,
        }),
        "ProcSubset" => Some(match value {
            None | Some("all") => 0,
            Some("pid") => 1,
            _ => return None,
        }),
        "KeyringMode" => Some(match value {
            None | Some("inherit" | "shared") => 0,
            Some("private") => 1,
            _ => return None,
        }),
        _ => None,
    }
}

pub(crate) fn list_change(
    directive: &str,
    current: Option<&str>,
    candidate: Option<&str>,
) -> Option<(ChangeClass, &'static str)> {
    let current_set = tokens(current);
    let candidate_set = tokens(candidate);
    if current_set == candidate_set {
        return None;
    }
    if directive == "CapabilityBoundingSet" {
        let current_drop = current.unwrap_or("").trim_start().starts_with('~');
        let candidate_drop = candidate.unwrap_or("").trim_start().starts_with('~');
        if candidate_drop && !current_drop {
            return Some((ChangeClass::Stronger, "adds capability drop set"));
        }
        if current_drop && !candidate_drop {
            return Some((ChangeClass::Weaker, "removes capability drop set"));
        }
        if current_drop && candidate_drop {
            let class = if candidate_set.is_superset(&current_set) {
                ChangeClass::Stronger
            } else if candidate_set.is_subset(&current_set) {
                ChangeClass::Weaker
            } else {
                ChangeClass::Ambiguous
            };
            return Some((class, "changes capability drop set"));
        }
        return Some((ChangeClass::Ambiguous, "changes capability set"));
    }
    if SUBSET_STRONGER_LISTS.contains(&directive) {
        if current.is_none() && candidate.is_some() && directive != "ReadWritePaths" {
            return Some((ChangeClass::Stronger, "adds explicit restriction list"));
        }
        let class = if candidate_set.is_subset(&current_set) {
            ChangeClass::Stronger
        } else if candidate_set.is_superset(&current_set) {
            ChangeClass::Weaker
        } else {
            ChangeClass::Ambiguous
        };
        return Some((class, "changes restriction list"));
    }
    if SUPERSET_STRONGER_LISTS.contains(&directive) {
        let class = if candidate_set.is_superset(&current_set) {
            ChangeClass::Stronger
        } else if candidate_set.is_subset(&current_set) {
            ChangeClass::Weaker
        } else {
            ChangeClass::Ambiguous
        };
        return Some((class, "changes path or policy list"));
    }
    Some((
        ChangeClass::Ambiguous,
        "list directive change requires review",
    ))
}

/// Return stable implication notes for a policy.
#[must_use]
pub fn policy_implications(policy: &EffectivePolicy) -> Vec<String> {
    let mut notes = Vec::new();
    if policy.get("ProtectSystem") == Some("strict") {
        notes.push(
            "ProtectSystem=strict implies read-only system paths; verify explicit write exceptions"
                .to_owned(),
        );
    }
    if policy.get("DynamicUser") == Some("yes") {
        notes.push("DynamicUser=yes allocates an ephemeral identity; persistent state needs explicit directories".to_owned());
    }
    if policy.get("PrivateUsers") == Some("yes") && policy.get("RestrictFileSystems").is_some() {
        notes.push("PrivateUsers=yes combined with RestrictFileSystems= can conflict on systemd 259 BPF map setup".to_owned());
    }
    if policy.get("Delegate") == Some("yes") {
        notes.push("Delegate=yes intentionally grants delegated cgroup control".to_owned());
    }
    notes
}

/// Validate known directive values in one policy.
#[must_use]
pub fn validate_policy(policy: &EffectivePolicy) -> Vec<String> {
    let mut errors = Vec::new();
    for directive in BOOL_DIRECTIVES {
        if let Some(value) = policy.get(directive) {
            if !matches!(value, "yes" | "no") {
                errors.push(format!("{directive}={value}: expected yes or no"));
            }
        }
    }
    for directive in ["ProtectSystem", "ProtectHome", "ProtectProc", "ProcSubset"] {
        if scalar_rank(directive, policy.get(directive)).is_none() {
            errors.push(format!(
                "{directive}={}: unsupported value",
                policy.get(directive).unwrap_or_default()
            ));
        }
    }
    errors
}
