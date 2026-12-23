//! Live observer Phase 3 metadata: fd tracking, errno, and mapping tokens.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert live metadata capture"
)]

use std::process::Command;

use sysdhardener_core::EventOutcome;
use sysdhardener_observer::observe_command;

fn target_binary() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_syscall_target"))
}

#[test]
fn live_socket_events_carry_fd_and_errno_metadata() {
    let mut command = Command::new(target_binary());
    let events = observe_command(&mut command).expect("observer captures target");

    let created = events
        .iter()
        .find(|event| {
            event.args().starts_with("socket") && event.outcome() == EventOutcome::Success
        })
        .expect("socket event captured");
    assert!(
        !created.args().contains("errno="),
        "successful socket must not carry errno: {}",
        created.args()
    );

    assert!(
        events.iter().any(|event| event.args().contains("fd=")),
        "socket operations should carry fd metadata: {:?}",
        events
            .iter()
            .filter(|event| event.args().contains("fd="))
            .map(sysdhardener_core::ObservedEvent::args)
            .collect::<Vec<_>>()
    );
    let inherited_connect = events.iter().filter(|event| {
        (event.args().starts_with("connect") || event.args().starts_with("bind"))
            && event.args().contains("inherited=true")
    });
    assert_eq!(
        inherited_connect.count(),
        0,
        "sockets created during tracing must not be marked inherited"
    );
    assert!(
        events
            .iter()
            .any(|event| { event.args().starts_with("socket") && event.args().contains("errno=") }),
        "deliberate failing socket must carry errno metadata"
    );
}

#[test]
fn live_mapping_events_carry_prot_tokens() {
    let mut command = Command::new(std::path::PathBuf::from(env!(
        "CARGO_BIN_EXE_restriction_target"
    )));
    let events = observe_command(&mut command).expect("observer captures restriction target");
    let mmap = events
        .iter()
        .find(|event| event.args().starts_with("mmap"))
        .expect("mmap event captured");
    assert!(
        mmap.args().contains(" prot=0x"),
        "mmap should carry prot token: {}",
        mmap.args()
    );
}
