//! Verification of clean signal forwarding and exit on SIGTERM.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests use expect/unwrap for direct assertions"
)]

use std::net::UdpSocket;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;
use sysdhardener_observer::{TargetStatus, observe_command_with_status};

#[test]
fn spawned_target_interrupted_with_sigterm_exits_cleanly() {
    let ready = UdpSocket::bind("127.0.0.1:0").expect("bind readiness socket");
    ready
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("bound readiness wait");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sleepy_target"));
    cmd.arg(
        ready
            .local_addr()
            .expect("readiness address")
            .port()
            .to_string(),
    );

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(observe_command_with_status(&mut cmd));
    });

    // Handlers are installed before spawn; the target announces only after bind.
    let mut buf = [0; 6];
    let (len, _) = ready.recv_from(&mut buf).expect("target ready within 5s");
    assert_eq!(buf.get(..len), Some(b"ready".as_slice()));
    assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGTERM) }, 0);

    let result = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("observer must finish within 5s of SIGTERM")
        .expect("observation must succeed");
    assert_eq!(
        result.target_status(),
        TargetStatus::Signaled(libc::SIGTERM)
    );
    let events = result.events();
    assert!(
        events.iter().any(|e| e.args().contains("family=inet")),
        "must capture inet event before SIGTERM"
    );
}
