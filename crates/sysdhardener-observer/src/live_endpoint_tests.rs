//! Unit tests for live metadata helpers.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "unit tests assert metadata helpers directly"
)]

use crate::live_endpoint::annotate_endpoint_stability;
use crate::live_metadata::socket_unit_candidate;
use sysdhardener_core::{AddressFamily, EventOutcome, FixtureTimestamp, ObservedEvent, SourceId};

fn socket_event(id: &str, args: &str, family: AddressFamily) -> ObservedEvent {
    ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        id.to_owned(),
        FixtureTimestamp::from_raw_checked(100),
        family,
        EventOutcome::Success,
        args.to_owned(),
    )
}

#[test]
fn socket_unit_candidate_maps_service_and_socket_leaves() {
    assert_eq!(
        socket_unit_candidate("/system.slice/demo.service").as_deref(),
        Some("demo.socket")
    );
    assert_eq!(
        socket_unit_candidate("/system.slice/demo.socket").as_deref(),
        Some("demo.socket")
    );
    assert!(socket_unit_candidate("/system.slice/app.slice").is_none());
}

#[test]
fn annotates_endpoint_rotation_and_dns_uncertainty() {
    let events = vec![
        socket_event(
            "e1",
            "connect family=inet ret=0 fd=3 endpoint=10.0.0.1:443",
            AddressFamily::Inet,
        ),
        socket_event(
            "e2",
            "connect family=inet ret=0 fd=4 endpoint=10.0.0.2:443",
            AddressFamily::Inet,
        ),
        socket_event(
            "e3",
            "connect family=inet ret=0 fd=5 endpoint=10.0.0.53:53",
            AddressFamily::Inet,
        ),
    ];
    let annotated = annotate_endpoint_stability(events);
    assert!(
        !annotated
            .first()
            .expect("first")
            .args()
            .contains("endpoint_rotated")
    );
    assert!(
        annotated
            .get(1)
            .expect("second")
            .args()
            .contains("endpoint_rotated=true")
    );
    assert!(
        annotated
            .get(2)
            .expect("third")
            .args()
            .contains("dns_unknown=true")
    );
}
