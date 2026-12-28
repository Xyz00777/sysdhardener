//! Long-running target for the signal-forwarding test.
//!
//! The target opens an `AF_INET` socket, optionally announces readiness
//! to a loopback UDP port, then sleeps for ten seconds. The
//! observer test sends the observer `SIGTERM` (as systemd would on
//! `systemctl stop`) and asserts the observer forwards the signal,
//! the target dies, and the observer returns the captured events.

#![allow(
    clippy::expect_used,
    reason = "test target asserts its own syscalls succeed; a failure here means the test environment is broken"
)]

use std::time::Duration;

fn main() {
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("inet bind must succeed");
    drop(tcp);
    if let Some(port) = std::env::args().nth(1) {
        let port = port.parse::<u16>().expect("readiness port");
        std::net::UdpSocket::bind("127.0.0.1:0")
            .expect("bind readiness socket")
            .send_to(b"ready", ("127.0.0.1", port))
            .expect("announce readiness");
    }
    for _ in 0..100 {
        std::thread::sleep(Duration::from_millis(100));
    }
}
