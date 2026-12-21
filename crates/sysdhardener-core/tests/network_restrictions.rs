//! Network endpoint and private-network restriction tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert network restrictions"
)]

use sysdhardener_core::{
    AddressFamily, Capability, CoverageQuality, EventLoss, EventOutcome, Fixture, FixtureTimestamp,
    ObservedEvent, RestrictAddressFamilies, SourceId, SystemdVersion, derive_network_restrictions,
    parse_fixture, run_analysis_from_fixture,
};

fn event(id: &str, family: AddressFamily, args: &str) -> ObservedEvent {
    ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        id.to_owned(),
        FixtureTimestamp::from_raw_checked(100),
        family,
        EventOutcome::Success,
        args.to_owned(),
    )
}

fn loss() -> EventLoss {
    let fixture = Fixture::from_observation(vec![], CoverageQuality::Complete, 0, false);
    run_analysis_from_fixture(
        &fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        None,
        &[],
    )
    .expect("empty analysis")
    .finding
    .event_loss()
}

fn derive(
    events: &[ObservedEvent],
    host: Option<SystemdVersion>,
) -> Vec<sysdhardener_core::Finding> {
    derive_network_restrictions(
        events,
        Capability::ExpectedRoot,
        CoverageQuality::Complete,
        loss(),
        host,
    )
}

fn value(events: &[ObservedEvent], directive: &str) -> Option<String> {
    derive(events, Some(SystemdVersion { major: 255 }))
        .into_iter()
        .find(|finding| finding.directive() == directive)
        .and_then(|finding| finding.recommended_value().map(ToOwned::to_owned))
}

#[test]
fn ipv4_and_ipv6_endpoints_produce_allow_and_deny_policies() {
    let events = [
        event("e1", AddressFamily::Inet, "socket family=inet ret=3"),
        event(
            "e2",
            AddressFamily::Inet,
            "connect family=inet ret=0 endpoint=203.0.113.10:443",
        ),
        event(
            "e3",
            AddressFamily::Inet,
            "sendto family=inet ret=3 endpoint=198.51.100.7:53",
        ),
    ];
    assert_eq!(
        value(&events, "IPAddressAllow").as_deref(),
        Some("198.51.100.7 203.0.113.10")
    );
    assert_eq!(value(&events, "IPAddressDeny").as_deref(), Some("any"));

    let v6 = [event(
        "e1",
        AddressFamily::Inet6,
        "connect family=inet6 ret=0 endpoint=[2001:db8::1]:443",
    )];
    assert_eq!(value(&v6, "IPAddressAllow").as_deref(), Some("2001:db8::1"));
    assert_eq!(value(&v6, "IPAddressDeny").as_deref(), Some("any"));
}

#[test]
fn unknown_missing_wildcard_or_mismatched_endpoints_fail_closed() {
    for args in [
        "connect family=inet ret=0",
        "connect family=inet ret=0 endpoint_unknown=true",
        "bind family=inet ret=0 endpoint=0.0.0.0:80",
        "bind family=inet ret=0 endpoint=[::]:80",
        "connect family=inet ret=0 endpoint=not-an-ip",
        "connect family=inet ret=0 endpoint=[2001:db8::1]:443",
    ] {
        let events = [event("e1", AddressFamily::Inet, args)];
        assert_eq!(value(&events, "IPAddressAllow"), None, "{args}");
        assert_eq!(value(&events, "IPAddressDeny"), None, "{args}");
    }
    let partial = [
        event(
            "e1",
            AddressFamily::Inet,
            "connect family=inet ret=0 endpoint=203.0.113.10:443",
        ),
        event("e2", AddressFamily::Inet, "connect family=inet ret=0"),
    ];
    assert_eq!(value(&partial, "IPAddressAllow"), None);
    let socket_only = [event("e1", AddressFamily::Inet, "socket family=inet ret=3")];
    assert_eq!(value(&socket_only, "IPAddressAllow"), None);
    assert_eq!(value(&socket_only, "IPAddressDeny"), None);
}

#[test]
fn private_network_requires_no_network_use() {
    for host in [None, Some(SystemdVersion { major: 255 })] {
        let empty = derive(&[], host);
        assert!(
            empty
                .iter()
                .any(|finding| finding.directive() == "PrivateNetwork")
        );
        let unix_only = derive(
            &[event("e1", AddressFamily::Unix, "bind family=unix ret=0")],
            host,
        );
        assert!(
            unix_only
                .iter()
                .any(|finding| finding.directive() == "PrivateNetwork")
        );
        let capability = derive(
            &[event(
                "e1",
                AddressFamily::Other("capability"),
                "chmod family=capability ret=0 mode=644",
            )],
            host,
        );
        assert!(
            capability
                .iter()
                .any(|finding| finding.directive() == "PrivateNetwork")
        );
    }
    for family in [
        AddressFamily::Inet,
        AddressFamily::Inet6,
        AddressFamily::Netlink,
        AddressFamily::Packet,
    ] {
        let events = [event("e1", family, "socket family=x ret=3")];
        assert_eq!(value(&events, "PrivateNetwork"), None);
    }
    let unknown_family = [event("e1", AddressFamily::Other("unknown"), "socket ret=3")];
    assert_eq!(value(&unknown_family, "PrivateNetwork"), None);
}

#[test]
fn incomplete_coverage_and_version_gates() {
    let degraded = derive_network_restrictions(
        &[],
        Capability::ExpectedRoot,
        CoverageQuality::Degraded,
        loss(),
        Some(SystemdVersion { major: 255 }),
    );
    assert!(degraded.is_empty());
    let non_root = derive_network_restrictions(
        &[],
        Capability::DegradedNonRoot,
        CoverageQuality::Complete,
        loss(),
        Some(SystemdVersion { major: 255 }),
    );
    assert!(non_root.is_empty());

    let at_234 = derive(&[], Some(SystemdVersion { major: 234 }));
    assert_eq!(
        at_234
            .iter()
            .map(sysdhardener_core::Finding::directive)
            .collect::<Vec<_>>(),
        vec!["PrivateNetwork"]
    );
    let at_235 = derive(&[], Some(SystemdVersion { major: 235 }));
    assert_eq!(
        at_235
            .iter()
            .map(sysdhardener_core::Finding::directive)
            .collect::<Vec<_>>(),
        vec!["PrivateNetwork"]
    );
    let with_endpoint = [event(
        "e1",
        AddressFamily::Inet,
        "connect family=inet ret=0 endpoint=203.0.113.10:443",
    )];
    let at_234_ep = derive(&with_endpoint, Some(SystemdVersion { major: 234 }));
    assert!(at_234_ep.is_empty());
    let at_235_ep = derive(&with_endpoint, Some(SystemdVersion { major: 235 }));
    assert_eq!(
        at_235_ep
            .iter()
            .map(sysdhardener_core::Finding::directive)
            .collect::<Vec<_>>(),
        vec!["IPAddressAllow", "IPAddressDeny"]
    );
}

#[test]
fn canonical_network_endpoint_fixture_produces_expected_policy() {
    let bytes = std::fs::read("tests/fixtures/network-endpoints.json").expect("fixture");
    let fixture = parse_fixture(&bytes).expect("network fixture parses");
    let summary = run_analysis_from_fixture(
        &fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        Some(SystemdVersion { major: 255 }),
        &[],
    )
    .expect("analysis");
    let allow = summary
        .findings
        .iter()
        .find(|finding| finding.directive() == "IPAddressAllow")
        .and_then(|finding| finding.recommended_value());
    let deny = summary
        .findings
        .iter()
        .find(|finding| finding.directive() == "IPAddressDeny")
        .and_then(|finding| finding.recommended_value());
    assert_eq!(allow, Some("198.51.100.7 203.0.113.10"));
    assert_eq!(deny, Some("any"));
}
