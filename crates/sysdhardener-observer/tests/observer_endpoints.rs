//! Observer must capture IPv4/IPv6 sockaddr endpoints for network policy.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert endpoint capture"
)]

use std::process::Command;

use sysdhardener_observer::observe_command;

fn target_binary() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_syscall_target"))
}

#[test]
fn observer_captures_ipv4_and_ipv6_endpoints() {
    let mut command = Command::new(target_binary());
    let events = observe_command(&mut command).expect("observer captures target");

    assert!(
        events
            .iter()
            .any(|event| event.args().contains("endpoint=127.0.0.1:")),
        "observer must capture IPv4 endpoint tokens: {:?}",
        events
            .iter()
            .filter(|event| event.args().contains("endpoint="))
            .map(sysdhardener_core::ObservedEvent::args)
            .collect::<Vec<_>>()
    );
    assert!(
        events
            .iter()
            .any(|event| event.args().contains("endpoint=[::1]:")),
        "observer must capture IPv6 endpoint tokens: {:?}",
        events
            .iter()
            .filter(|event| event.args().contains("endpoint="))
            .map(sysdhardener_core::ObservedEvent::args)
            .collect::<Vec<_>>()
    );
}
