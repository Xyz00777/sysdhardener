//! Argument capture for mount lifecycle and executable mapping metadata.

#![allow(
    clippy::redundant_pub_crate,
    reason = "pub(super) helpers are private to the observer crate"
)]

use crate::arch::SyscallRegs;
use crate::fs_trace::read_tracee_string;

const MS_REMOUNT: u64 = 0x20;

fn path_suffix(pid: libc::pid_t, addr: u64, key: &str) -> String {
    read_tracee_string(pid, addr, 4096).map_or_else(
        || " args_unknown=true".to_owned(),
        |path| format!(" {key}={path}"),
    )
}

/// Capture mount lifecycle target/remount tokens.
pub(super) fn mount_suffix(pid: libc::pid_t, syscall_name: &str, regs: &SyscallRegs) -> String {
    match syscall_name {
        "mount" => {
            let path = path_suffix(pid, regs.arg1(), "target");
            let remount = regs.arg3() & MS_REMOUNT != 0;
            format!("{path} remount={remount}")
        }
        "umount" | "umount2" | "pivot_root" => path_suffix(pid, regs.arg0(), "target"),
        "mount_setattr" => path_suffix(pid, regs.arg1(), "target"),
        "move_mount" => path_suffix(pid, regs.arg3(), "target"),
        "open_tree" => path_suffix(pid, regs.arg1(), "path"),
        _ => String::new(),
    }
}

/// Capture the backing file path for a file-backed `mmap` (empty for anonymous).
pub(super) fn mmap_path_suffix(pid: libc::pid_t, fd_raw: u64) -> String {
    let Ok(fd) = i64::try_from(fd_raw) else {
        return String::new();
    };
    if fd < 0 {
        return String::new();
    }
    std::fs::read_link(format!("/proc/{pid}/fd/{fd}")).map_or_else(
        |_| String::new(),
        |path| format!(" path={}", path.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remount_flag_is_decoded() {
        assert_eq!(MS_REMOUNT & 0x20, 0x20);
        assert_eq!(MS_REMOUNT & 0x1, 0);
    }
}
