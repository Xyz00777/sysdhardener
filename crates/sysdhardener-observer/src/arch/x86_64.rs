//! x86-64 Linux ptrace register access and syscall mapping.

#![allow(
    clippy::redundant_pub_crate,
    reason = "nested architecture submodules expose crate-visible items"
)]

use crate::capture::ObserveError;
use crate::fs_trace::{
    dirfd_arg, is_write_flags, read_tracee_string, read_tracee_u64, resolve_path,
};

/// Wrapper around `libc::user_regs_struct` on x86-64.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SyscallRegs {
    raw: libc::user_regs_struct,
}

impl SyscallRegs {
    #[must_use]
    pub(crate) const fn from_raw(raw: libc::user_regs_struct) -> Self {
        Self { raw }
    }

    #[must_use]
    pub(crate) const fn syscall_nr(&self) -> u64 {
        self.raw.orig_rax
    }

    #[must_use]
    pub(crate) const fn retval(&self) -> i64 {
        i64::from_ne_bytes(self.raw.rax.to_ne_bytes())
    }

    #[must_use]
    pub(crate) const fn arg0(&self) -> u64 {
        self.raw.rdi
    }

    #[must_use]
    pub(crate) const fn arg1(&self) -> u64 {
        self.raw.rsi
    }

    #[must_use]
    pub(crate) const fn arg2(&self) -> u64 {
        self.raw.rdx
    }

    #[must_use]
    pub(crate) const fn arg3(&self) -> u64 {
        self.raw.r10
    }

    #[must_use]
    pub(crate) const fn arg4(&self) -> u64 {
        self.raw.r8
    }
}

pub(crate) fn read_regs(pid: libc::pid_t) -> Result<SyscallRegs, ObserveError> {
    let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let regs_ptr: *mut libc::c_void = std::ptr::addr_of_mut!(regs).cast();
    let rc: libc::c_long = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGS,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            regs_ptr,
        )
    };
    if rc < 0 {
        return Err(ObserveError::Registers("PTRACE_GETREGS failed".to_owned()));
    }
    Ok(SyscallRegs::from_raw(regs))
}

pub(crate) fn capture_fs_args(pid: libc::pid_t, regs: &SyscallRegs) -> Option<(String, bool)> {
    let (dirfd, path_addr) = match regs.syscall_nr() {
        257 => {
            let raw = read_tracee_string(pid, regs.arg1(), 4096)?;
            return Some((
                resolve_path(pid, dirfd_arg(regs.arg0()), &raw),
                is_write_flags(regs.arg2()),
            ));
        }
        437 => {
            let raw = read_tracee_string(pid, regs.arg1(), 4096)?;
            let flags = read_tracee_u64(pid, regs.arg2()).unwrap_or(0);
            return Some((
                resolve_path(pid, dirfd_arg(regs.arg0()), &raw),
                is_write_flags(flags),
            ));
        }
        2 => {
            let raw = read_tracee_string(pid, regs.arg0(), 4096)?;
            return Some((
                resolve_path(pid, i64::from(libc::AT_FDCWD), &raw),
                is_write_flags(regs.arg1()),
            ));
        }
        85 | 83 | 87 | 84 | 76 | 133 | 90 | 92 | 94 | 132 => {
            (i64::from(libc::AT_FDCWD), regs.arg0())
        }
        82 | 88 | 86 => (i64::from(libc::AT_FDCWD), regs.arg1()),
        258 | 263 | 259 | 268 | 260 | 280 => (dirfd_arg(regs.arg0()), regs.arg1()),
        266 => (dirfd_arg(regs.arg1()), regs.arg2()),
        264 | 316 | 265 => (dirfd_arg(regs.arg2()), regs.arg3()),
        _ => return None,
    };
    let raw = read_tracee_string(pid, path_addr, 4096)?;
    Some((resolve_path(pid, dirfd, &raw), true))
}
