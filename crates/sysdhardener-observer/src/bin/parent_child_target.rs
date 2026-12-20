//! Already-running parent + existing child target for attach-tree tests.
//!
//! Both processes opt into same-uid tracing and repeatedly create sockets
//! so the observer can prove it attached to an existing child, not only
//! the target's own threads.

#![allow(
    clippy::expect_used,
    clippy::print_stdout,
    reason = "test target asserts its own syscalls succeed and emits a readiness marker"
)]

use std::net::UdpSocket;
use std::time::{Duration, Instant};

fn announce_and_loop(label: &str) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let udp = UdpSocket::bind("127.0.0.1:0").expect("udp bind must succeed");
        drop(udp);
        println!("{label} ready");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn main() {
    // SAFETY: test target opts into same-uid tracing.
    unsafe {
        libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY, 0, 0, 0);
    }
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork must succeed");
    if pid == 0 {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let udp = UdpSocket::bind("127.0.0.1:0").expect("child udp bind must succeed");
            drop(udp);
            std::thread::sleep(Duration::from_millis(50));
        }
        unsafe {
            libc::_exit(0);
        }
    }
    announce_and_loop("parent");
}
