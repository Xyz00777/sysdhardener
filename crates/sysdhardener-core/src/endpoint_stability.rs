//! DNS and endpoint stability analysis across failover observations.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::str::FromStr;

use serde::Serialize;

use crate::fixture::{AddressFamily, EventOutcome};
use crate::observed_event::ObservedEvent;

/// Stability classification for observed endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointStabilityKind {
    /// Endpoints are fixed and complete enough for an allow-list candidate.
    Stable,
    /// DNS or failover rotates endpoints; a fixed allow-list is withheld.
    Rotating,
    /// Endpoint evidence is incomplete or explicitly unknown.
    Incomplete,
}

/// DNS/endpoint stability summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointStability {
    /// Unique observed endpoint tokens in sorted order.
    pub endpoints: Vec<String>,
    /// Observed DNS/host names in sorted order.
    pub dns_names: Vec<String>,
    /// Stability classification.
    pub kind: EndpointStabilityKind,
    /// Stable reason for withholding rotation/incomplete endpoints.
    pub reason: Option<&'static str>,
}

impl EndpointStability {
    /// Whether endpoints may become a fixed allow-list by default.
    #[must_use]
    pub const fn allowlist_permitted(&self) -> bool {
        matches!(self.kind, EndpointStabilityKind::Stable)
    }
}

fn token<'a>(args: &'a str, key: &str) -> Option<&'a str> {
    args.split_whitespace().find_map(|part| {
        part.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
    })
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

const fn active(event: &ObservedEvent) -> bool {
    !matches!(
        event.outcome(),
        EventOutcome::Error | EventOutcome::Interrupted
    )
}

/// Analyze DNS and endpoint stability from observed socket events.
#[must_use]
pub fn analyze_endpoint_stability(events: &[ObservedEvent]) -> EndpointStability {
    let mut endpoints = BTreeSet::new();
    let mut dns_names = BTreeSet::new();
    let mut by_name: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut rotating = false;
    let mut incomplete = false;
    for event in events.iter().filter(|event| active(event)) {
        if !matches!(
            event.address_family(),
            AddressFamily::Inet | AddressFamily::Inet6
        ) {
            continue;
        }
        let args = event.args();
        if token(args, "endpoint_unknown") == Some("true")
            || token(args, "dns_unknown") == Some("true")
        {
            incomplete = true;
        }
        if token(args, "endpoint_rotated") == Some("true")
            || token(args, "dns_stable") == Some("false")
        {
            rotating = true;
        }
        let name = token(args, "dns_name")
            .or_else(|| token(args, "host"))
            .or_else(|| token(args, "service"));
        if let Some(name) = name.filter(|name| !name.is_empty()) {
            dns_names.insert(name.to_owned());
            let stable = token(args, "dns_stable") == Some("true");
            if !stable {
                rotating = true;
            }
            if let Some(endpoint) = token(args, "endpoint").and_then(endpoint_ip) {
                by_name
                    .entry(name.to_owned())
                    .or_default()
                    .insert(endpoint.to_string());
            }
        }
        if let Some(endpoint) = token(args, "endpoint") {
            if let Some(ip) = endpoint_ip(endpoint) {
                endpoints.insert(ip.to_string());
            } else if endpoint != "any" {
                incomplete = true;
            }
        }
    }
    if by_name.values().any(|ips| ips.len() > 1) {
        rotating = true;
    }
    let (kind, reason) = if incomplete {
        (
            EndpointStabilityKind::Incomplete,
            Some("endpoint evidence is incomplete or explicitly unknown"),
        )
    } else if rotating {
        (
            EndpointStabilityKind::Rotating,
            Some("DNS/failover endpoints rotate; fixed allow-list withheld by default"),
        )
    } else {
        (EndpointStabilityKind::Stable, None)
    };
    EndpointStability {
        endpoints: endpoints.into_iter().collect(),
        dns_names: dns_names.into_iter().collect(),
        kind,
        reason,
    }
}
