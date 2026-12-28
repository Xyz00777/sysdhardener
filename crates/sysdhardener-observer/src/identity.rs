//! Process identity reading and construction for live observation.

use std::os::unix::fs::MetadataExt;
use sysdhardener_core::ProcessIdentity;

/// Stat only the kernel's link to the stopped tracee's current image. Never
/// resolve the caller's command on PATH or execute workload version options.
#[allow(clippy::redundant_pub_crate, reason = "observer sibling module helper")]
pub(super) fn executable_fingerprint(pid: libc::pid_t) -> Option<String> {
    let meta = std::fs::metadata(format!("/proc/{pid}/exe")).ok()?;
    meta.is_file().then(|| {
        format!(
            "stat-v1:{}:{}:{}:{}.{:09}:{}.{:09}",
            meta.dev(),
            meta.ino(),
            meta.size(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec()
        )
    })
}

/// The calling process's effective identity (effective UID/GID and
/// supplementary groups). Used as the actual identity for spawned
/// observations that do not change credentials.
#[must_use]
pub fn current_process_identity() -> ProcessIdentity {
    // SAFETY: geteuid/getegid have no preconditions.
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    // SAFETY: getgroups with a zero length reports the needed count.
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    let groups: Vec<libc::gid_t> = if count > 0 {
        let len = usize::try_from(count).unwrap_or(0);
        let mut buffer: Vec<libc::gid_t> = vec![0; len];
        // SAFETY: buffer has room for `len` gids and getgroups writes at
        // most that many entries.
        let written = unsafe { libc::getgroups(count, buffer.as_mut_ptr()) };
        if written < 0 {
            Vec::new()
        } else {
            buffer.truncate(usize::try_from(written).unwrap_or(0));
            buffer
        }
    } else {
        Vec::new()
    };
    ProcessIdentity::new(uid, gid, groups)
}

/// Parse effective UID/GID and supplementary groups from `/proc/<pid>/status`
/// text. The second numeric field of `Uid:`/`Gid:` is the effective value.
fn parse_status_identity(status: &str) -> Option<ProcessIdentity> {
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut groups: Vec<u32> = Vec::new();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().nth(1).and_then(|v| v.parse().ok());
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            gid = rest.split_whitespace().nth(1).and_then(|v| v.parse().ok());
        } else if let Some(rest) = line.strip_prefix("Groups:") {
            groups = rest
                .split_whitespace()
                .filter_map(|v| v.parse::<u32>().ok())
                .collect();
        }
    }
    Some(ProcessIdentity::new(uid?, gid?, groups))
}

/// Read a live process's effective UID/GID and supplementary groups from
/// `/proc/<pid>/status`.
#[must_use]
pub fn read_process_identity(pid: libc::pid_t) -> Option<ProcessIdentity> {
    if pid <= 0 {
        return None;
    }
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    parse_status_identity(&status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_identity_matches_proc_self_status() {
        let current = current_process_identity();
        let proc_identity =
            read_process_identity(i32::try_from(std::process::id()).expect("pid fits i32"))
                .expect("self status readable");
        assert_eq!(current, proc_identity);
    }

    #[test]
    fn invalid_pid_has_no_identity() {
        assert!(read_process_identity(0).is_none());
        assert!(read_process_identity(-1).is_none());
    }

    #[test]
    fn status_parser_uses_effective_uid_and_gid() {
        let identity = parse_status_identity(
            "Name:\tapp\nUid:\t1000\t0\t0\t0\nGid:\t100\t0\t0\t0\nGroups:\t27 100\n",
        )
        .expect("identity parses");
        assert_eq!(identity.uid(), 0);
        assert_eq!(identity.gid(), 0);
        assert_eq!(identity.groups(), &[27, 100]);
    }
}
