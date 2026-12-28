//! Seccomp-sensitive argument predicate capture contract.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert seccomp argument capture"
)]

use std::process::Command;

use sysdhardener_observer::observe_command;

fn target_binary() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_seccomp_args_target"))
}

#[test]
fn observer_captures_seccomp_sensitive_argument_tokens_and_unknown_flags() {
    let mut command = Command::new(target_binary());
    let events = observe_command(&mut command).expect("observer captures target");
    let find = |name: &str| {
        events
            .iter()
            .find(|event| event.args().starts_with(name))
            .unwrap_or_else(|| {
                panic!(
                    "missing {name} event; got {:?}",
                    events
                        .iter()
                        .map(sysdhardener_core::ObservedEvent::args)
                        .collect::<Vec<_>>()
                )
            })
    };
    for (name, token) in [
        ("unshare", " flags=0x0"),
        ("socket", " domain=0x2"),
        ("ioctl", " request=0x"),
        ("fcntl", " cmd=0x"),
        ("prctl", " option=0x"),
        ("mmap", " prot=0x3"),
        ("mprotect", " prot=0x"),
        ("seccomp", " op=0x2"),
        ("setns", " nstype=0x0"),
    ] {
        let event = find(name);
        assert!(
            event.args().contains(token),
            "{name} missing {token}: {}",
            event.args()
        );
        assert!(event.syscall().is_some());
    }
    let clone3 = events
        .iter()
        .find(|event| event.args().starts_with("clone3"))
        .expect("clone3 event");
    assert!(
        clone3.args().contains("args_unknown=true"),
        "{}",
        clone3.args()
    );
    assert!(clone3.args_unknown());
}
