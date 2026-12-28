//! AArch64 Linux ptrace register access and syscall mapping.

#![allow(
    clippy::redundant_pub_crate,
    reason = "nested architecture submodules expose crate-visible items"
)]

use crate::capture::ObserveError;
use crate::fs_trace::{
    dirfd_arg, is_write_flags, read_tracee_string, read_tracee_u64, resolve_path,
};

/// Wrapper around `libc::user_regs_struct` on aarch64.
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
        self.raw.regs[8]
    }

    #[must_use]
    pub(crate) const fn retval(&self) -> i64 {
        i64::from_ne_bytes(self.raw.regs[0].to_ne_bytes())
    }

    #[must_use]
    pub(crate) const fn arg0(&self) -> u64 {
        self.raw.regs[0]
    }

    #[must_use]
    pub(crate) const fn arg1(&self) -> u64 {
        self.raw.regs[1]
    }

    #[must_use]
    pub(crate) const fn arg2(&self) -> u64 {
        self.raw.regs[2]
    }

    #[must_use]
    pub(crate) const fn arg3(&self) -> u64 {
        self.raw.regs[3]
    }

    #[must_use]
    pub(crate) const fn arg4(&self) -> u64 {
        self.raw.regs[4]
    }
}

pub(crate) fn read_regs(pid: libc::pid_t) -> Result<SyscallRegs, ObserveError> {
    let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: std::ptr::addr_of_mut!(regs).cast(),
        iov_len: std::mem::size_of::<libc::user_regs_struct>(),
    };
    let rc: libc::c_long = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET,
            pid,
            libc::NT_PRSTATUS as *mut libc::c_void,
            std::ptr::addr_of_mut!(iov).cast::<libc::c_void>(),
        )
    };
    if rc < 0 {
        return Err(ObserveError::Registers(
            "PTRACE_GETREGSET failed".to_owned(),
        ));
    }
    Ok(SyscallRegs::from_raw(regs))
}

pub(crate) fn capture_fs_args(pid: libc::pid_t, regs: &SyscallRegs) -> Option<(String, bool)> {
    let (dirfd, path_addr) = match regs.syscall_nr() {
        56 => {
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
        45 => (i64::from(libc::AT_FDCWD), regs.arg0()),
        34 | 35 | 33 | 53 | 54 | 88 => (dirfd_arg(regs.arg0()), regs.arg1()),
        36 => (dirfd_arg(regs.arg1()), regs.arg2()),
        38 | 276 | 37 => (dirfd_arg(regs.arg2()), regs.arg3()),
        _ => return None,
    };
    let raw = read_tracee_string(pid, path_addr, 4096)?;
    Some((resolve_path(pid, dirfd, &raw), true))
}
