//! Live endpoint rotation and DNS uncertainty annotation.

#![allow(
    clippy::redundant_pub_crate,
    reason = "pub(super) helpers are private to the observer crate"
)]

use std::collections::BTreeMap;

use sysdhardener_core::{AddressFamily, ObservedEvent};

use crate::event_patch::with_appended_args;

fn token<'a>(args: &'a str, key: &str) -> Option<&'a str> {
    args.split_whitespace().find_map(|part| {
        part.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
    })
}

fn endpoint_port(endpoint: &str) -> Option<&str> {
    endpoint
        .rsplit_once(':')
        .map(|(_, port)| port.trim_end_matches(']'))
}

/// Annotate live endpoint events with rotation and DNS uncertainty tokens.
#[must_use]
pub(super) fn annotate_endpoint_stability(mut events: Vec<ObservedEvent>) -> Vec<ObservedEvent> {
    let mut by_port: BTreeMap<String, String> = BTreeMap::new();
    for event in &mut events {
        if !matches!(
            event.address_family(),
            AddressFamily::Inet | AddressFamily::Inet6
        ) {
            continue;
        }
        let args = event.args().to_owned();
        let Some(endpoint) = token(&args, "endpoint") else {
            continue;
        };
        let endpoint = endpoint.to_owned();
        let mut suffix = String::new();
        if let Some(port) = endpoint_port(&endpoint) {
            if let Some(previous) = by_port.get(port) {
                if previous != &endpoint {
                    suffix.push_str(" endpoint_rotated=true");
                }
            }
            by_port.insert(port.to_owned(), endpoint.clone());
            let syscall = args.split_whitespace().next().unwrap_or("");
            if port == "53" && matches!(syscall, "connect" | "sendto") {
                suffix.push_str(" dns_unknown=true");
            }
        }
        if !suffix.is_empty() {
            *event = with_appended_args(event, &suffix);
        }
    }
    events
}
