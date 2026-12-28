//! Observer must capture restriction-relevant syscall arguments as tokens.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert restriction argument capture"
)]

use std::process::Command;

use sysdhardener_observer::observe_command;

fn target_binary() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_restriction_target"))
}

#[test]
fn observer_captures_namespace_scheduler_mode_personality_and_prot_arguments() {
    let mut command = Command::new(target_binary());
    let events = observe_command(&mut command).expect("observer captures target");

    let find = |syscall: &str| {
        events
            .iter()
            .find(|event| event.args().starts_with(syscall))
            .unwrap_or_else(|| {
                panic!(
                    "missing {syscall} event; got {:?}",
                    events
                        .iter()
                        .map(sysdhardener_core::ObservedEvent::args)
                        .collect::<Vec<_>>()
                )
            })
    };

    let unshare = find("unshare");
    assert!(
        unshare.args().contains(" flags=0x0"),
        "unshare args: {}",
        unshare.args()
    );

    let persona = find("personality");
    assert!(
        persona.args().contains(" persona=0xffffffff"),
        "personality args: {}",
        persona.args()
    );

    let chmod = find("chmod");
    assert!(
        chmod.args().contains(" mode=644"),
        "chmod args: {}",
        chmod.args()
    );

    let mmap = events
        .iter()
        .find(|event| event.args().starts_with("mmap") && event.args().contains(" prot=0x3"))
        .expect("safe mmap event with prot=0x3");
    assert!(mmap.args().contains(" prot=0x3"));
    assert!(
        events
            .iter()
            .all(|event| !event.args().contains("args_unknown=true")
                || !event.args().starts_with("unshare")),
        "unshare must not be marked unknown"
    );
}
