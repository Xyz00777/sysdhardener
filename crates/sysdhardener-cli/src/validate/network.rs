use std::net::{IpAddr, SocketAddr};

use super::{Label, ObservedEvent, Policy, Window, policy::boolean, token};
use sysdhardener_core::AddressFamily;

const fn family_name(family: AddressFamily) -> Option<Label> {
    match family {
        AddressFamily::Unix => Some("AF_UNIX"),
        AddressFamily::Inet => Some("AF_INET"),
        AddressFamily::Inet6 => Some("AF_INET6"),
        AddressFamily::Netlink => Some("AF_NETLINK"),
        AddressFamily::Packet => Some("AF_PACKET"),
        _ => None,
    }
}

fn ip_match(rule: &str, ip: IpAddr) -> Option<bool> {
    match rule {
        "any" => return Some(true),
        "localhost" => return Some(ip.is_loopback()),
        _ => {}
    }
    let Some((base, length)) = rule.split_once('/') else {
        return Some(rule.parse::<IpAddr>().ok()? == ip);
    };
    let prefix = length.parse::<u32>().ok()?;
    match (base.parse().ok()?, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            Some((a.to_bits() ^ b.to_bits()).leading_zeros() >= prefix)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            Some((a.to_bits() ^ b.to_bits()).leading_zeros() >= prefix)
        }
        (a, b) if a.is_ipv4() != b.is_ipv4() => Some(false),
        _ => None,
    }
}

fn port_match(rule: &str, port: u16) -> Option<bool> {
    if port == 0 {
        return None;
    }
    let (low, high) = rule.split_once('-').unwrap_or((rule, rule));
    let (low, high) = (low.parse::<u16>().ok()?, high.parse::<u16>().ok()?);
    (low > 0 && low <= high).then(|| (low..=high).contains(&port))
}

fn bind_match(rule: &str, family: &str, proto: Option<&str>, port: Option<u16>) -> Option<bool> {
    if rule == "any" {
        return Some(true);
    }
    let mut parts = rule.split(':').peekable();
    if let Some(&v @ ("ipv4" | "ipv6")) = parts.peek() {
        if family != v {
            return Some(false);
        }
        parts.next();
    }
    let mut matched = Some(true);
    if let Some(&v @ ("tcp" | "udp")) = parts.peek() {
        matched = proto.map(|p| p == v);
        parts.next();
    }
    if let Some(range) = parts.next() {
        if parts.next().is_some() {
            return None;
        }
        if !port_match(range, port?)? {
            return Some(false);
        }
    }
    matched
}

fn blocked(
    policy: &Policy<'_>,
    deny: Label,
    allow: Label,
    matches: impl Fn(&str) -> Option<bool>,
) -> Option<bool> {
    let any = |key| {
        if policy.unsupported.contains(key) {
            return None;
        }
        let mut result = Some(false);
        for rule in policy.words(key) {
            match matches(rule) {
                Some(true) => return Some(true),
                None => result = None,
                Some(false) => {}
            }
        }
        result
    };
    match (any(deny), any(allow)) {
        (Some(false), _) | (_, Some(true)) => Some(false),
        (Some(true), Some(false)) => Some(true),
        _ => None,
    }
}

pub(super) fn compare(
    policy: &Policy<'_>,
    window: &mut Window,
    event: &ObservedEvent,
    call: &str,
    n: usize,
) {
    let family = event.address_family();
    if call == "socket" {
        if let Some(filter) = &policy.families {
            window.record(
                "RestrictAddressFamilies",
                n,
                family_name(family).and_then(|f| filter.blocked(f)),
            );
        }
    }
    if !matches!(call, "connect" | "sendto" | "bind" | "sendmsg") {
        return;
    }
    let version = match family {
        AddressFamily::Inet => "ipv4",
        AddressFamily::Inet6 => "ipv6",
        _ => return,
    };
    let raw = token(event, "endpoint").or_else(|| event.args().split_whitespace().nth(1));
    let endpoint = raw.and_then(|r| r.parse::<SocketAddr>().ok());
    let ip = endpoint.map(|a| a.ip()).or_else(|| raw?.parse().ok());
    if ip.is_some_and(|addr| addr.is_ipv4() != (version == "ipv4")) {
        window.gaps.insert("inconsistent endpoint family");
        return;
    }
    if call == "bind" {
        if policy.get("SocketBindDeny").is_some() {
            let port = endpoint
                .map(|a| a.port())
                .or_else(|| token(event, "port")?.parse().ok());
            let proto = match token(event, "protocol").or_else(|| token(event, "proto")) {
                Some("tcp" | "TCP" | "6" | "IPPROTO_TCP") => Some("tcp"),
                Some("udp" | "UDP" | "17" | "IPPROTO_UDP") => Some("udp"),
                _ => None,
            };
            let result = blocked(policy, "SocketBindDeny", "SocketBindAllow", |rule| {
                bind_match(rule, version, proto, port)
            });
            window.record("SocketBindDeny", n, result);
        }
        return;
    }
    if let Some(value) = policy.get("PrivateNetwork") {
        let result =
            boolean(value).and_then(|on| Some(on && !ip?.is_loopback() && !ip?.is_unspecified()));
        window.record("PrivateNetwork", n, result);
    }
    if policy.get("IPAddressDeny").is_some() {
        let result = blocked(policy, "IPAddressDeny", "IPAddressAllow", |rule| {
            ip_match(rule, ip?)
        });
        window.record("IPAddressDeny", n, result);
    }
}
