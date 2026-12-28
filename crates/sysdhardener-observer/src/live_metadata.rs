//! Live capture metadata enrichment for Phase 3 correlations.

#![allow(
    clippy::redundant_pub_crate,
    reason = "pub(super) helpers are private to the observer crate"
)]

use std::fmt::Write as _;
use std::time::Duration;

use crate::capture::ObserveError;
use crate::signal::arm_timer;
use crate::syscall::SyscallNumber;
use crate::tracee::{PendingSyscall, TraceeState};

pub(super) fn init_deadline(
    duration: Option<Duration>,
) -> Result<Option<std::time::Instant>, ObserveError> {
    duration
        .map(|d| {
            let ms: u64 = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
            arm_timer(ms);
            std::time::Instant::now()
                .checked_add(d)
                .ok_or_else(|| ObserveError::Wait("duration overflow".to_owned()))
        })
        .transpose()
}

/// Socket descriptor argument (arg0) for socket operations that act on an fd.
pub(super) fn socket_fd_arg(syscall: SyscallNumber, arg0: u64) -> Option<i32> {
    match syscall {
        SyscallNumber::Connect
        | SyscallNumber::Bind
        | SyscallNumber::Accept
        | SyscallNumber::Accept4
        | SyscallNumber::SendTo
        | SyscallNumber::RecvFrom
        | SyscallNumber::GetSockName
        | SyscallNumber::GetPeerName => i32::try_from(arg0).ok(),
        SyscallNumber::Socket
        | SyscallNumber::SocketPair
        | SyscallNumber::Capability(_)
        | SyscallNumber::Syscall(_) => None,
    }
}

const fn is_socket_syscall(syscall: SyscallNumber) -> bool {
    matches!(
        syscall,
        SyscallNumber::Socket
            | SyscallNumber::Connect
            | SyscallNumber::Bind
            | SyscallNumber::Accept
            | SyscallNumber::Accept4
            | SyscallNumber::SendTo
            | SyscallNumber::RecvFrom
            | SyscallNumber::GetSockName
            | SyscallNumber::GetPeerName
    )
}

/// Infer a socket-unit name candidate from a cgroup leaf (`foo.socket`,
/// `foo.service` -> `foo.socket`). Returns `None` when the leaf has no unit.
#[must_use]
pub(super) fn socket_unit_candidate(cgroup: &str) -> Option<String> {
    let leaf = cgroup.rsplit('/').next().unwrap_or("").trim();
    if leaf.ends_with(".socket") {
        return Some(leaf.to_owned());
    }
    leaf.strip_suffix(".service")
        .filter(|stem| !stem.is_empty())
        .map(|stem| format!("{stem}.socket"))
}

fn socket_unit_exists(name: &str) -> bool {
    [
        "/etc/systemd/system",
        "/run/systemd/system",
        "/usr/local/lib/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
    ]
    .iter()
    .any(|dir| std::path::Path::new(dir).join(name).exists())
}

fn socket_unit_from_cgroup(cgroup: Option<&str>) -> Option<String> {
    let candidate = socket_unit_candidate(cgroup?)?;
    if candidate.ends_with(".socket") && socket_unit_exists(&candidate) {
        Some(candidate)
    } else {
        None
    }
}

fn endpoint_suffix_for(pid: libc::pid_t, pending: &PendingSyscall, retval: i64) -> String {
    match pending.syscall {
        SyscallNumber::Accept
        | SyscallNumber::Accept4
        | SyscallNumber::RecvFrom
        | SyscallNumber::GetSockName
        | SyscallNumber::GetPeerName
            if retval >= 0 =>
        {
            pending.sockaddr_addr.map_or_else(String::new, |addr| {
                crate::endpoint::endpoint_suffix(pid, addr)
            })
        }
        _ => String::new(),
    }
}

fn errno_suffix(retval: i64) -> String {
    if retval >= 0 {
        return String::new();
    }
    let errno = retval.saturating_abs();
    if errno == i64::from(libc::EPERM) || errno == i64::from(libc::EACCES) {
        format!(" errno={errno} denied=true")
    } else {
        format!(" errno={errno}")
    }
}

fn descriptor_suffix(
    pending: &PendingSyscall,
    retval: i64,
    state: &mut TraceeState,
    cgroup: Option<&str>,
) -> String {
    let mut suffix = String::new();
    if pending.syscall == SyscallNumber::Socket && retval >= 0 {
        if let Ok(fd) = i32::try_from(retval) {
            state.socket_fds.insert(fd);
        }
        return suffix;
    }
    if matches!(
        pending.syscall,
        SyscallNumber::Accept | SyscallNumber::Accept4
    ) && retval >= 0
    {
        if let Ok(new_fd) = i32::try_from(retval) {
            state.socket_fds.insert(new_fd);
        }
        if let Some(fd) = pending.socket_fd {
            if !state.socket_fds.contains(&fd) {
                let _ = write!(suffix, " fd={fd} inherited=true");
            }
        }
        return suffix;
    }
    if let Some(fd) = pending.socket_fd {
        if state.socket_fds.contains(&fd) {
            let _ = write!(suffix, " fd={fd}");
        } else {
            let _ = write!(suffix, " fd={fd} inherited=true");
        }
    }
    if let Some(unit) = socket_unit_from_cgroup(cgroup) {
        let _ = write!(suffix, " socket_unit={unit}");
    }
    suffix
}

pub(super) fn exit_suffix(
    pid: libc::pid_t,
    pending: &PendingSyscall,
    retval: i64,
    cgroup: Option<&str>,
    state: &mut TraceeState,
) -> String {
    let mut suffix = String::new();
    if let Some(capture) = &pending.fs_info {
        suffix.push_str(&capture.metadata_suffix());
    }
    suffix.push_str(&endpoint_suffix_for(pid, pending, retval));
    suffix.push_str(&pending.arg_suffix);
    suffix.push_str(&errno_suffix(retval));
    if is_socket_syscall(pending.syscall) {
        suffix.push_str(&descriptor_suffix(pending, retval, state, cgroup));
    }
    suffix
}
