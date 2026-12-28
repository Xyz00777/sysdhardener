//! Bounded samples of observed activity, never a complete allow-list.

use std::{collections::BTreeMap, fmt, net::SocketAddr};

use serde::Serialize;
use sysdhardener_core::{AddressFamily, EventOutcome, Fixture, ObservedEvent};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Topic {
    Bind,
    Network,
    Interface,
    Exec,
    Path,
    Call,
    Privilege,
    Tmp,
    Cgroup,
    Hostname,
    Identity,
    Pid,
    Mount,
    Api,
    Proc,
    Directory(&'static str),
}

#[derive(Clone, Debug, Default, Serialize)]
pub(super) struct Evidence {
    pub matches: usize,
    pub unresolved: usize,
    samples: Vec<String>,
}

impl fmt::Display for Evidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "matches={} unresolved={} samples: {}",
            self.matches,
            self.unresolved,
            self.samples.join("; ")
        )
    }
}

type Observations = BTreeMap<Topic, Evidence>;

fn record(
    data: &mut Observations,
    topic: Topic,
    event: &ObservedEvent,
    detail: &str,
    unknown: bool,
) {
    let evidence = data.entry(topic).or_default();
    evidence.matches += 1;
    evidence.unresolved +=
        usize::from(unknown || event.args_unknown() || event.outcome() != EventOutcome::Success);
    if evidence.samples.len() < 5 {
        let outcome = match event.outcome() {
            EventOutcome::Success => "success",
            EventOutcome::Error => "error",
            EventOutcome::Interrupted => "interrupted",
            _ => "unknown",
        };
        let id: String = event.event_id().escape_debug().take(64).collect();
        let sample: String = detail.escape_debug().take(160).collect();
        evidence.samples.push(format!("{id}: {outcome} {sample}"));
    }
}

fn token<'a>(args: &'a str, key: &str) -> Option<&'a str> {
    let mut values = args.split_whitespace().filter_map(|s| s.strip_prefix(key));
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn bind(event: &ObservedEvent) -> (String, bool) {
    let args = event.args();
    if event.outcome() != EventOutcome::Success {
        return ("bind success unconfirmed".into(), true);
    }
    if args.split_whitespace().any(|s| {
        matches!(
            s,
            "activated=true" | "socket_activation=true" | "inherited=true"
        )
    }) {
        return (
            "verify socket activation or inherited descriptor".into(),
            true,
        );
    }
    let endpoint = token(args, "endpoint=").or_else(|| args.split_whitespace().nth(1));
    let Some(addr) = endpoint.and_then(|s| s.parse::<SocketAddr>().ok()) else {
        return ("unresolved endpoint".into(), true);
    };
    let family = match (event.address_family(), addr) {
        (AddressFamily::Inet, SocketAddr::V4(_)) => "ipv4",
        (AddressFamily::Inet6, SocketAddr::V6(_)) => "ipv6",
        _ => return ("unresolved address family".into(), true),
    };
    if event.args_unknown() || args.contains("endpoint_unknown=true") {
        return ("unresolved bind arguments".into(), true);
    }
    let protocol = match token(args, "protocol=") {
        Some("tcp" | "6") => "tcp",
        Some("udp" | "17") => "udp",
        _ => "unresolved protocol",
    };
    if addr.port() == 0 {
        return (format!("{family}:{protocol}:ephemeral"), true);
    }
    (
        format!("{family}:{protocol}:{}", addr.port()),
        protocol.starts_with("unresolved"),
    )
}

fn paths(data: &mut Observations, event: &ObservedEvent, path: &str) {
    let write = token(event.args(), "write=") == Some("true");
    let detail = if write {
        format!("write {path}")
    } else {
        format!("access {path}")
    };
    let unresolved = !path.starts_with('/') || path.split('/').any(|p| matches!(p, "." | ".."));
    record(data, Topic::Path, event, &detail, unresolved);
    for (root, topic) in [
        ("/tmp", Topic::Tmp),
        ("/var/tmp", Topic::Tmp),
        ("/sys/fs/cgroup", Topic::Cgroup),
        ("/proc", Topic::Proc),
        ("/proc", Topic::Api),
        ("/dev", Topic::Api),
        ("/sys", Topic::Api),
    ] {
        if path == root || path.strip_prefix(root).is_some_and(|s| s.starts_with('/')) {
            record(data, topic, event, &detail, unresolved);
        }
    }
    if write && !unresolved && !event.args_unknown() && event.outcome() == EventOutcome::Success {
        for root in ["/var/lib/", "/var/cache/", "/run/", "/var/log/"] {
            if let Some((name, tail)) = path.strip_prefix(root).and_then(|s| s.split_once('/')) {
                if !name.is_empty() && !tail.is_empty() && name != "private" {
                    record(
                        data,
                        Topic::Directory(root),
                        event,
                        &format!("verify directory {name} for {detail}"),
                        false,
                    );
                }
            }
        }
    }
}

fn network(data: &mut Observations, event: &ObservedEvent, call: &str) {
    let family = match event.address_family() {
        AddressFamily::Inet => "AF_INET",
        AddressFamily::Inet6 => "AF_INET6",
        AddressFamily::Unix => "AF_UNIX",
        AddressFamily::Packet => "AF_PACKET",
        AddressFamily::Netlink => "AF_NETLINK",
        _ if matches!(call, "bind" | "socket" | "connect") => "unresolved",
        _ => return,
    };
    record(
        data,
        Topic::Network,
        event,
        &format!("{call} {family}"),
        family == "unresolved",
    );
    if family != "AF_UNIX" {
        let interface = token(event.args(), "interface=").filter(|name| !name.is_empty());
        record(
            data,
            Topic::Interface,
            event,
            &format!("{family} interface={}", interface.unwrap_or("unresolved")),
            interface.is_none(),
        );
    }
    if call == "bind" && matches!(family, "AF_INET" | "AF_INET6" | "unresolved") {
        let (detail, unknown) = bind(event);
        record(data, Topic::Bind, event, &detail, unknown);
    }
}

pub(super) fn collect(fixture: &Fixture) -> Observations {
    let mut data = Observations::new();
    for event in fixture.events() {
        let args = event.args();
        let call = event
            .syscall()
            .or_else(|| args.split_whitespace().next())
            .unwrap_or("");
        let path = token(args, "path=").filter(|_| {
            // Avoid interpreting just the first word of a path as a directory.
            args.split_once("path=")
                .is_some_and(|(_, tail)| tail.split_whitespace().skip(1).all(|s| s.contains('=')))
        });
        if let Some(path) = path {
            paths(&mut data, event, path);
        }
        network(&mut data, event, call);
        if !call.is_empty() && call.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            record(&mut data, Topic::Call, event, call, false);
        }
        let topic = match call {
            "execve" | "execveat" => {
                record(
                    &mut data,
                    Topic::Exec,
                    event,
                    path.unwrap_or("unresolved executable"),
                    !path.is_some_and(|p| p.starts_with('/')),
                );
                Topic::Privilege
            }
            "sethostname" | "setdomainname" | "uname" => Topic::Hostname,
            "setuid" | "setgid" | "setgroups" | "setresuid" | "setresgid" | "getuid" | "getgid" => {
                Topic::Identity
            }
            "capset" | "prctl" => Topic::Privilege,
            "kill" | "pidfd_open" | "wait4" | "clone" | "clone3" | "fork" | "getpid" => Topic::Pid,
            "mount" | "umount2" | "move_mount" | "mount_setattr" | "pivot_root" | "fsmount" => {
                Topic::Mount
            }
            _ => continue,
        };
        record(&mut data, topic, event, call, false);
    }
    data
}
