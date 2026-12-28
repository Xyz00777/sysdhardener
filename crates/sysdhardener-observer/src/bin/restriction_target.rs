//! Safe-argument target for process restriction argument capture.
//!
//! Exercises argument-sensitive syscalls with non-privileged safe arguments
//! so the observer must capture flags/policy/mode/persona/prot tokens.

#![allow(
    clippy::expect_used,
    reason = "test target asserts its own syscalls succeed; a failure here means the test environment is broken"
)]

use std::ffi::CString;
use std::io::Write as _;

fn main() {
    let unshare_rc = unsafe { libc::unshare(0) };
    assert_eq!(unshare_rc, 0, "unshare(0) must succeed");

    let persona = unsafe { libc::personality(0xffff_ffff) };
    assert!(persona >= 0, "personality query must succeed");

    let tmp = std::env::temp_dir().join(format!(
        "sysdhardener-restriction-{}.tmp",
        std::process::id()
    ));
    let mut file = std::fs::File::create(&tmp).expect("temp file");
    let _ = file.write_all(b"x");
    drop(file);
    let path = CString::new(tmp.to_string_lossy().as_bytes()).expect("path has no NUL");
    let chmod_rc = unsafe { libc::chmod(path.as_ptr(), 0o644) };
    assert_eq!(chmod_rc, 0, "chmod(0644) must succeed");
    let _ = std::fs::remove_file(&tmp);

    let mmap_rc = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(mmap_rc, libc::MAP_FAILED, "safe mmap must succeed");
    unsafe {
        libc::munmap(mmap_rc, 4096);
    }
}
