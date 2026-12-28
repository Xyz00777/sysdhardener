//! Recorded credential and capability transitions from observed events.
//!
//! These transitions are reported as provenance only. They do not authorize
//! capability grants or identity changes; ambient additions remain advisory.

use serde::Serialize;

use crate::fixture::{AddressFamily, EventOutcome};
use crate::observed_event::ObservedEvent;

/// Category of a recorded privilege transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeTransitionKind {
    /// Credential/group identity change syscall.
    Identity,
    /// Capability set or bounding-set manipulation syscall.
    Capability,
}

/// One observed privilege-transition syscall attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrivilegeTransition {
    /// Canonical syscall name from the event.
    pub syscall: String,
    /// Identity or capability transition category.
    pub kind: PrivilegeTransitionKind,
    /// Observed operation outcome.
    pub outcome: EventOutcome,
}

const IDENTITY_SYSCALLS: &[&str] = &[
    "setuid",
    "setreuid",
    "setresuid",
    "setfsuid",
    "setgid",
    "setregid",
    "setresgid",
    "setfsgid",
    "setgroups",
];

const CAPABILITY_SYSCALLS: &[&str] = &["capset", "prctl"];

fn syscall_name(event: &ObservedEvent) -> Option<&str> {
    if event.address_family() != AddressFamily::Other("capability") {
        return None;
    }
    let name = event.args().split(' ').next()?;
    (!name.is_empty()).then_some(name)
}

/// Deterministically record identity and capability transitions in capture
/// order, deduplicated by syscall, kind, and outcome.
#[must_use]
pub fn privilege_transitions(events: &[ObservedEvent]) -> Vec<PrivilegeTransition> {
    let mut transitions: Vec<PrivilegeTransition> = Vec::new();
    for event in events {
        let Some(syscall) = syscall_name(event) else {
            continue;
        };
        let kind = if IDENTITY_SYSCALLS.contains(&syscall) {
            PrivilegeTransitionKind::Identity
        } else if CAPABILITY_SYSCALLS.contains(&syscall) {
            PrivilegeTransitionKind::Capability
        } else {
            continue;
        };
        let candidate = PrivilegeTransition {
            syscall: syscall.to_owned(),
            kind,
            outcome: event.outcome(),
        };
        if !transitions.contains(&candidate) {
            transitions.push(candidate);
        }
    }
    transitions
}
