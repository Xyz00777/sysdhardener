//! Capability evidence classification and recommendations.
//!
//! Capability evidence is separated into three classes:
//!
//! - *possible*: the capability has a complete observation mapping and
//!   can be inferred from a known syscall or socket operation;
//! - *observed*: an event for a mapped operation was captured, even if
//!   the operation failed (an attempted privileged operation is still
//!   ambiguous evidence);
//! - *substantiated*: a successful inherently privileged operation was
//!   observed, so the capability is required for the workload.
//!
//! Only *possible* capabilities may become `CapabilityBoundingSet=`
//! drop candidates, and only when they were never observed. Unobservable
//! capabilities are never drop candidates; ambiguous (observed but not
//! substantiated) capabilities appear in neither the drop nor the ambient
//! list. Only substantiated capabilities become `AmbientCapabilities=`
//! grants. Raw and packet sockets substantiate `CAP_NET_RAW` only, never
//! `CAP_NET_ADMIN`.

use crate::capability::{
    ALL_CAPABILITIES, LinuxCapability, syscall_to_capabilities, syscall_to_inherent_capabilities,
};
use crate::fixture::{AddressFamily, EventOutcome};
use crate::observed_event::ObservedEvent;

/// Whether a capability has a complete observation mapping.
///
/// Every meaningful use of the capability is visible through a mapped
/// syscall or socket operation we decode. The audit capabilities are not
/// mapped by the syscall table, so absence of their events is not evidence
/// of non-use and they must never become drop candidates.
#[must_use]
pub const fn capability_has_complete_observation_mapping(cap: LinuxCapability) -> bool {
    !matches!(
        cap,
        LinuxCapability::AuditWrite | LinuxCapability::AuditControl | LinuxCapability::AuditRead
    )
}

/// The set of *possible* capabilities: those with a complete observation
/// mapping, in canonical order.
#[must_use]
pub fn possible_capabilities() -> Vec<LinuxCapability> {
    ALL_CAPABILITIES
        .iter()
        .copied()
        .filter(|cap| capability_has_complete_observation_mapping(*cap))
        .collect()
}

fn is_raw_or_packet_socket(event: &ObservedEvent) -> bool {
    event.address_family() == AddressFamily::Packet
        || (event.args().starts_with("socket") && event.args().contains("type=raw"))
}

fn capability_syscall(event: &ObservedEvent) -> Option<&str> {
    (event.address_family() == AddressFamily::Other("capability"))
        .then(|| event.args().split(' ').next().unwrap_or(""))
}

fn push_unique(caps: &mut Vec<LinuxCapability>, cap: LinuxCapability) {
    if !caps.contains(&cap) {
        caps.push(cap);
    }
}

fn collect_observed(events: &[ObservedEvent], include_failed: bool) -> Vec<LinuxCapability> {
    let mut caps: Vec<LinuxCapability> = Vec::new();
    for event in events {
        if !include_failed
            && matches!(
                event.outcome(),
                EventOutcome::Error | EventOutcome::Interrupted
            )
        {
            continue;
        }
        if let Some(syscall) = capability_syscall(event) {
            for cap in syscall_to_capabilities(syscall) {
                push_unique(&mut caps, *cap);
            }
        } else if is_raw_or_packet_socket(event) {
            // Raw/packet socket creation is evidence for CAP_NET_RAW only;
            // interface configuration (CAP_NET_ADMIN) is a separate,
            // unobserved operation and must never be implied.
            push_unique(&mut caps, LinuxCapability::NetRaw);
        }
    }
    caps.sort_unstable();
    caps
}

/// Capabilities observed through a mapped operation, including failed
/// attempts.
///
/// These are ambiguous evidence: out of both drop and ambient lists until
/// a successful inherently privileged operation substantiates them.
#[must_use]
pub fn observed_capabilities(events: &[ObservedEvent]) -> Vec<LinuxCapability> {
    collect_observed(events, true)
}

/// Capabilities substantiated by a successful inherently privileged
/// operation (or a successful raw/packet socket creation for
/// `CAP_NET_RAW`).
///
/// Only these capabilities may be granted as ambient capabilities.
#[must_use]
pub fn substantiated_capabilities(events: &[ObservedEvent]) -> Vec<LinuxCapability> {
    let mut caps: Vec<LinuxCapability> = Vec::new();
    for event in events {
        if event.outcome() != EventOutcome::Success {
            continue;
        }
        if let Some(syscall) = capability_syscall(event) {
            for cap in syscall_to_inherent_capabilities(syscall) {
                push_unique(&mut caps, *cap);
            }
        } else if is_raw_or_packet_socket(event) {
            push_unique(&mut caps, LinuxCapability::NetRaw);
        }
    }
    caps.sort_unstable();
    caps
}

/// Capabilities with at least one observed non-failed use of a gated
/// syscall. Retained for callers that want successful/unknown observations
/// without the full ambiguous-attempt classification.
#[must_use]
pub fn successfully_used_capabilities(events: &[ObservedEvent]) -> Vec<LinuxCapability> {
    collect_observed(events, false)
}

/// The provisional `CapabilityBoundingSet=` candidate: possible
/// capabilities that were never observed in the event stream.
///
/// Unobservable capabilities are never included, and any capability that
/// was observed (even only in a failed attempt) is kept out of the drop
/// list. Absence of use is not proof of non-need — the candidate remains
/// provisional.
#[must_use]
pub fn recommend_capability_bounding_set(events: &[ObservedEvent]) -> Vec<LinuxCapability> {
    let observed = observed_capabilities(events);
    possible_capabilities()
        .into_iter()
        .filter(|cap| !observed.contains(cap))
        .collect()
}

/// The `AmbientCapabilities=` candidate: capabilities substantiated by
/// successful inherently privileged operations.
#[must_use]
pub fn recommend_ambient_capabilities(events: &[ObservedEvent]) -> Vec<LinuxCapability> {
    substantiated_capabilities(events)
}

/// Returns true if the observed event represents capability evidence:
/// either a capability-gated syscall (`Other("capability")`), packet socket,
/// or a raw socket creation.
#[must_use]
pub fn is_capability_event(event: &ObservedEvent) -> bool {
    is_raw_or_packet_socket(event)
        || capability_syscall(event)
            .is_some_and(|syscall| !syscall_to_capabilities(syscall).is_empty())
}
