//! Argument capture for restriction-relevant capability syscalls.
//!
//! The captured tokens let the core derive argument-sensitive restrictions
//! (`RestrictNamespaces=`, `RestrictRealtime=`, `RestrictSUIDSGID=`,
//! `LockPersonality=`, `MemoryDenyWriteExecute=`) from concrete register
//! arguments. When an argument lives behind a pointer and cannot be read,
//! the event carries `args_unknown=true` so the core fails closed.

#![allow(
    clippy::redundant_pub_crate,
    reason = "pub(super) markers document the sibling-module contract"
)]

use crate::arch::SyscallRegs;
use crate::fs_trace::read_tracee_u64;

fn open_create_suffix(flags: u64, mode: u64) -> String {
    let create_flags = libc::O_CREAT as u64 | libc::O_TMPFILE as u64;
    if flags & create_flags != 0 {
        format!(" mode={mode:o} mode_create=true")
    } else {
        " mode_create=false".to_owned()
    }
}

/// Capture the restriction-relevant argument suffix for one capability
/// syscall. Unknown/non-restriction syscalls yield an empty string.
pub(super) fn capture_argument_suffix(
    pid: libc::pid_t,
    syscall_name: &str,
    regs: &SyscallRegs,
) -> String {
    match syscall_name {
        "unshare" | "clone" => format!(" flags=0x{:x}", regs.arg0()),
        "setns" => format!(" nstype=0x{:x}", regs.arg1()),
        "clone3" => read_tracee_u64(pid, regs.arg0()).map_or_else(
            || " args_unknown=true".to_owned(),
            |flags| format!(" flags=0x{flags:x}"),
        ),
        "personality" => format!(" persona=0x{:x}", regs.arg0()),
        "sched_setscheduler" => format!(" policy={}", regs.arg1()),
        "sched_setattr" => read_tracee_u64(pid, regs.arg1()).map_or_else(
            || " args_unknown=true".to_owned(),
            |word| format!(" policy={}", word >> 32),
        ),
        "sched_setparam" => read_tracee_u64(pid, regs.arg1()).map_or_else(
            || " args_unknown=true".to_owned(),
            |word| format!(" priority={}", word & 0xffff_ffff),
        ),
        "chmod" | "fchmod" | "mknod" => format!(" mode={:o}", regs.arg1()),
        "fchmodat" | "fchmodat2" | "mknodat" => format!(" mode={:o}", regs.arg2()),
        "open" => open_create_suffix(regs.arg1(), regs.arg2()),
        "openat" => open_create_suffix(regs.arg2(), regs.arg3()),
        "creat" => format!(" mode={:o} mode_create=true", regs.arg1()),
        "openat2" => " mode_indirect=true".to_owned(),
        "mmap" => format!(
            " prot=0x{:x}{}",
            regs.arg2(),
            crate::mapping_args::mmap_path_suffix(pid, regs.arg4())
        ),
        "mprotect" | "pkey_mprotect" => format!(" prot=0x{:x}", regs.arg2()),
        "shmat" => format!(" shmflg=0x{:x}", regs.arg2()),
        "mount" | "umount" | "umount2" | "mount_setattr" | "pivot_root" | "move_mount"
        | "open_tree" => crate::mapping_args::mount_suffix(pid, syscall_name, regs),
        "socket" => format!(
            " domain=0x{:x} type=0x{:x} protocol={}",
            regs.arg0(),
            regs.arg1(),
            regs.arg2()
        ),
        "prctl" => format!(" option=0x{:x} arg1=0x{:x}", regs.arg0(), regs.arg1()),
        "ioctl" => format!(" request=0x{:x}", regs.arg1()),
        "fcntl" => format!(" cmd=0x{:x} arg=0x{:x}", regs.arg1(), regs.arg2()),
        "seccomp" => format!(" op=0x{:x} flags=0x{:x}", regs.arg0(), regs.arg1()),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_create_suffix_marks_only_creating_opens() {
        assert_eq!(
            open_create_suffix(u64::try_from(libc::O_CREAT).unwrap() | 1, 0o644),
            " mode=644 mode_create=true"
        );
        assert_eq!(open_create_suffix(1, 0o644), " mode_create=false");
    }
}
