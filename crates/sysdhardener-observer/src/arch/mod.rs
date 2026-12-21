//! Target architecture register and syscall abstractions.

#![allow(
    clippy::redundant_pub_crate,
    reason = "nested architecture submodules expose crate-visible items"
)]

#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
mod x86_64_syscalls;
#[cfg(target_arch = "x86_64")]
pub(crate) use self::x86_64::*;
#[cfg(target_arch = "x86_64")]
pub(crate) use self::x86_64_syscalls::syscall_number_from_regs;

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "aarch64")]
mod aarch64_syscalls;
#[cfg(target_arch = "aarch64")]
pub(crate) use self::aarch64::*;
#[cfg(target_arch = "aarch64")]
pub(crate) use self::aarch64_syscalls::syscall_number_from_regs;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("sysdhardener-observer currently supports x86_64 and aarch64 Linux targets");
