//! Test target exercising seccomp-sensitive syscall arguments.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test target asserts its own syscalls succeed; failure means broken environment"
)]

fn main() {
    let _ = unsafe { libc::unshare(0) };
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    assert!(fd >= 0, "socket must succeed");
    let mut pipe_fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
    let mut available: libc::c_int = 0;
    let _ = unsafe { libc::ioctl(pipe_fds[0], libc::FIONREAD, &mut available) };
    let _ = unsafe { libc::fcntl(pipe_fds[0], libc::F_GETFD) };
    let _ = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    let addr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(addr, libc::MAP_FAILED, "mmap must succeed");
    let _ = unsafe { libc::mprotect(addr, 4096, libc::PROT_READ | libc::PROT_WRITE) };
    unsafe { libc::munmap(addr, 4096) };
    let action: u32 = 0x7fff_0000;
    let _ = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            2usize,
            0usize,
            (&raw const action).cast::<libc::c_void>(),
        )
    };
    let _ = unsafe { libc::setns(-1, 0) };
    // Invalid pointer forces argument capture to record args_unknown=true.
    let _ = unsafe { libc::syscall(libc::SYS_clone3, 0usize, 0usize) };
    unsafe {
        libc::close(fd);
        libc::close(pipe_fds[0]);
        libc::close(pipe_fds[1]);
    }
}
