//! Inherited-descriptor and Unix-socket correlation with external
//! dependency withholding for namespace changes.

use serde::Serialize;

use crate::fixture::AddressFamily;
use crate::observed_event::ObservedEvent;

/// Unix socket endpoint classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnixSocketKind {
    /// Abstract-namespace Unix socket (leading `@` or NUL).
    Abstract,
    /// Filesystem Unix socket path.
    Filesystem,
    /// Endpoint could not be classified.
    Unknown,
}

/// Correlated socket or inherited-file reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SocketReference {
    /// Endpoint/path or socket label.
    pub endpoint: String,
    /// Unix socket kind when applicable.
    pub kind: UnixSocketKind,
    /// Correlated systemd socket unit, when captured.
    pub unit: Option<String>,
    /// Inherited descriptor token, when captured.
    pub inherited_fd: Option<i32>,
    /// Whether external dependency resolution is unresolved.
    pub unresolved_external: bool,
}

/// Correlation summary for one event stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct SocketCorrelation {
    /// Correlated socket references in deterministic capture order.
    pub sockets: Vec<SocketReference>,
    /// Inherited descriptor tokens observed.
    pub inherited_descriptors: Vec<String>,
    /// Unresolved external dependencies that block namespace changes.
    pub unresolved_external_dependencies: Vec<String>,
}

fn token<'a>(args: &'a str, key: &str) -> Option<&'a str> {
    args.split_whitespace().find_map(|part| {
        part.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
    })
}

fn unix_endpoint(event: &ObservedEvent) -> Option<String> {
    if let Some(path) = token(event.args(), "path") {
        return Some(path.to_owned());
    }
    if let Some(endpoint) = token(event.args(), "endpoint") {
        return Some(endpoint.to_owned());
    }
    if event.address_family() == AddressFamily::Unix {
        let candidate = event.args().split_whitespace().nth(1)?;
        if candidate.starts_with('/') || candidate.starts_with('@') {
            return Some(candidate.to_owned());
        }
    }
    None
}

fn unix_kind(endpoint: &str) -> UnixSocketKind {
    if endpoint.starts_with('@') || endpoint.starts_with("\\0") {
        UnixSocketKind::Abstract
    } else if endpoint.starts_with('/') {
        UnixSocketKind::Filesystem
    } else {
        UnixSocketKind::Unknown
    }
}

/// Correlate inherited descriptors and Unix sockets from observed events.
#[must_use]
pub fn correlate_sockets(events: &[ObservedEvent]) -> SocketCorrelation {
    let mut correlation = SocketCorrelation::default();
    for event in events {
        let args = event.args();
        let fd = token(args, "fd").and_then(|value| value.parse::<i32>().ok());
        let inherited = token(args, "inherited") == Some("true");
        let unit = token(args, "socket_unit").map(ToOwned::to_owned);
        if inherited && fd.is_none() {
            let label = token(args, "fd_token")
                .or_else(|| token(args, "descriptor"))
                .unwrap_or_else(|| args.split_whitespace().next().unwrap_or("inherited"));
            if !correlation
                .inherited_descriptors
                .iter()
                .any(|seen| seen == label)
            {
                correlation.inherited_descriptors.push(label.to_owned());
            }
        }
        if let Some(fd) = fd {
            let label = format!("fd={fd}");
            if !correlation.inherited_descriptors.contains(&label) {
                correlation.inherited_descriptors.push(label.clone());
            }
            if unit.is_none() {
                let key = format!("inherited:{label}");
                if !correlation.unresolved_external_dependencies.contains(&key) {
                    correlation.unresolved_external_dependencies.push(key);
                }
            }
        }
        let explicit_unknown = token(args, "external") == Some("true")
            || token(args, "peer_unknown") == Some("true")
            || token(args, "socket_unit_unknown") == Some("true")
            || token(args, "endpoint_unknown") == Some("true");
        if let Some(endpoint) = unix_endpoint(event) {
            let kind = unix_kind(&endpoint);
            let unresolved = explicit_unknown;
            if unresolved
                && !correlation
                    .unresolved_external_dependencies
                    .contains(&endpoint)
            {
                correlation
                    .unresolved_external_dependencies
                    .push(endpoint.clone());
            }
            correlation.sockets.push(SocketReference {
                endpoint,
                kind,
                unit,
                inherited_fd: fd,
                unresolved_external: unresolved,
            });
        } else if explicit_unknown || (inherited && fd.is_none() && unit.is_none()) {
            let label = event.event_id().to_owned();
            if !correlation
                .unresolved_external_dependencies
                .contains(&label)
            {
                correlation.unresolved_external_dependencies.push(label);
            }
        }
    }
    correlation
}

/// Whether events carry unresolved external dependencies that should
/// withhold namespace-changing directives.
#[must_use]
pub fn has_unresolved_external_dependency(events: &[ObservedEvent]) -> bool {
    !correlate_sockets(events)
        .unresolved_external_dependencies
        .is_empty()
}
