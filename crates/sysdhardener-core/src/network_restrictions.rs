//! Network endpoint and private-network restriction derivation.
//!
//! `IPAddressAllow=`/`IPAddressDeny=` require captured endpoint tokens on
//! every active IP socket operation; address-family evidence alone never
//! produces endpoint policy. Unknown, missing, wildcard, or family-mismatched
//! endpoints fail closed.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::str::FromStr;

use crate::compatibility::{SupportStatus, VerificationStatus};
use crate::evidence::EvidenceDomain;
use crate::finding::Finding;
use crate::fixture::{AddressFamily, CoverageQuality, EventOutcome};
use crate::observed_event::ObservedEvent;
use crate::ports::Capability;
use crate::recommendation::{
    CompatibilityRisk, EventLoss, FindingBasis, ProvisionalStatus, ValidationProcedure,
};
use crate::source_id::SourceId;
use crate::systemd_version::{SystemdVersion, directive_introduced_in};

const fn active(event: &ObservedEvent) -> bool {
    !matches!(
        event.outcome(),
        EventOutcome::Error | EventOutcome::Interrupted
    )
}

fn token<'a>(args: &'a str, key: &str) -> Option<&'a str> {
    args.split_whitespace().find_map(|part| {
        part.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
    })
}

fn syscall_name(args: &str) -> &str {
    args.split(' ').next().unwrap_or("")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NetState {
    Absent,
    Used,
    Unknown,
}

fn private_network_state(events: &[ObservedEvent]) -> NetState {
    let mut state = NetState::Absent;
    for event in events.iter().filter(|event| active(event)) {
        let next = match event.address_family() {
            AddressFamily::Unix | AddressFamily::Other("capability" | "fs" | "syscall") => {
                NetState::Absent
            }
            AddressFamily::Inet
            | AddressFamily::Inet6
            | AddressFamily::Netlink
            | AddressFamily::Packet => NetState::Used,
            _ => NetState::Unknown,
        };
        if next == NetState::Unknown || (state == NetState::Absent && next == NetState::Used) {
            return next;
        }
        state = next;
    }
    state
}

enum EndpointState {
    NoEndpoints,
    Known(BTreeSet<IpAddr>),
    Unknown,
}

fn endpoint_ip(value: &str) -> Option<IpAddr> {
    let ip_part = if let Some(rest) = value.strip_prefix('[') {
        let (inside, _) = rest.split_once(']')?;
        inside
    } else {
        value.rsplit_once(':').map_or(value, |(ip, _)| ip)
    };
    IpAddr::from_str(ip_part).ok()
}

fn endpoint_state(events: &[ObservedEvent]) -> EndpointState {
    let mut state = EndpointState::NoEndpoints;
    for event in events.iter().filter(|event| active(event)) {
        let family = event.address_family();
        if !matches!(family, AddressFamily::Inet | AddressFamily::Inet6) {
            continue;
        }
        let args = event.args();
        if syscall_name(args) == "socket" {
            continue;
        }
        if token(args, "endpoint_unknown") == Some("true") {
            return EndpointState::Unknown;
        }
        let Some(endpoint) = token(args, "endpoint") else {
            return EndpointState::Unknown;
        };
        let Some(ip) = endpoint_ip(endpoint) else {
            return EndpointState::Unknown;
        };
        let family_matches = matches!(
            (family, ip),
            (AddressFamily::Inet, IpAddr::V4(_)) | (AddressFamily::Inet6, IpAddr::V6(_))
        );
        if !family_matches || ip.is_unspecified() {
            return EndpointState::Unknown;
        }
        match &mut state {
            EndpointState::NoEndpoints => {
                let mut set = BTreeSet::new();
                set.insert(ip);
                state = EndpointState::Known(set);
            }
            EndpointState::Known(set) => {
                set.insert(ip);
            }
            EndpointState::Unknown => {}
        }
    }
    state
}

fn host_supports(host: Option<SystemdVersion>, directive: &str) -> bool {
    host.is_none_or(|version| {
        directive_introduced_in(directive).is_none_or(|introduced| version.major >= introduced)
    })
}

fn make_finding(
    directive: &'static str,
    value: String,
    coverage: CoverageQuality,
    event_loss: EventLoss,
) -> Finding {
    Finding {
        directive,
        basis: FindingBasis::Observation {
            observed: Vec::new(),
        },
        observed_families: Vec::new(),
        recommended_families: Vec::new(),
        not_observed_families: Vec::new(),
        recommended_capabilities: Vec::new(),
        systemd_compatibility: crate::compatibility::SystemdCompatibility::Supported,
        evidence_domain: EvidenceDomain::AddressFamilies,
        evidence_sufficient: coverage == CoverageQuality::Complete && !event_loss.has_loss(),
        recommended_value: Some(value),
        provisional: ProvisionalStatus::Provisional,
        coverage,
        event_loss,
        contradiction_conditions: Vec::new(),
        compatibility_risk: CompatibilityRisk {
            support: SupportStatus::Supported,
            verification: VerificationStatus::Unverified,
            source_ref: SourceId::from_static("SRC-02"),
        },
        validation_procedure: ValidationProcedure::ConfirmNoOutOfSetUse,
        source_ids: vec![SourceId::from_static("SRC-02")],
        aggregate_keys: Vec::new(),
    }
}

/// Derive `IPAddressAllow=`, `IPAddressDeny=`, and `PrivateNetwork=` from
/// captured endpoint and address-family evidence.
#[must_use]
pub fn derive_network_restrictions(
    events: &[ObservedEvent],
    capability: Capability,
    coverage: CoverageQuality,
    event_loss: EventLoss,
    host: Option<SystemdVersion>,
) -> Vec<Finding> {
    let effective_coverage = crate::combine_visibility(capability, coverage);
    if effective_coverage != CoverageQuality::Complete || event_loss.has_loss() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let endpoint_stability = crate::endpoint_stability::analyze_endpoint_stability(events);
    if !endpoint_stability.allowlist_permitted() {
        tracing::debug!(
            target: "sysdhardener.analysis",
            stability = ?endpoint_stability.kind,
            reason = ?endpoint_stability.reason,
            "IP allow-list withheld due to endpoint rotation or incomplete endpoint evidence"
        );
    } else if let EndpointState::Known(ips) = endpoint_state(events) {
        if !ips.is_empty() {
            let allow = ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" ");
            if host_supports(host, "IPAddressAllow") {
                findings.push(make_finding(
                    "IPAddressAllow",
                    allow,
                    effective_coverage,
                    event_loss,
                ));
            }
            if host_supports(host, "IPAddressDeny") {
                findings.push(make_finding(
                    "IPAddressDeny",
                    "any".to_owned(),
                    effective_coverage,
                    event_loss,
                ));
            }
        }
    }
    if private_network_state(events) == NetState::Absent && host_supports(host, "PrivateNetwork") {
        findings.push(make_finding(
            "PrivateNetwork",
            "yes".to_owned(),
            effective_coverage,
            event_loss,
        ));
    }
    findings
}

/// Network restriction directive names, for coverage-matrix tests.
#[must_use]
pub const fn network_restriction_directives() -> [&'static str; 3] {
    ["IPAddressAllow", "IPAddressDeny", "PrivateNetwork"]
}
