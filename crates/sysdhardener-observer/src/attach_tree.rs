//! Existing process-tree discovery for independent attach.
//!
//! Discovery prefers systemd service cgroup membership (all processes in
//! the unit's cgroup), then falls back to a `/proc` PPID scan. The
//! returned coverage state is `Complete` only when dedicated cgroup
//! membership was available; the `/proc` fallback is conservatively
//! marked `Partial` because reparented daemon descendants cannot be
//! proven present from the PPID tree alone.
#![allow(
    clippy::redundant_pub_crate,
    reason = "pub(super) markers document the sibling-module contract"
)]

use std::collections::{BTreeSet, HashMap};

use sysdhardener_core::CoverageState;

use crate::capture::ObserveError;

/// The attachment plan: every thread ID that must be seized and the
/// coverage of the discovery that produced it.
#[derive(Debug, Clone)]
pub(super) struct AttachmentPlan {
    pub(super) tids: Vec<libc::pid_t>,
    pub(super) coverage: CoverageState,
}

/// Enumerate all active thread IDs for one process from `/proc/<pid>/task/`.
fn enumerate_threads(pid: libc::pid_t) -> Option<Vec<libc::pid_t>> {
    let task_dir = format!("/proc/{pid}/task");
    let entries = std::fs::read_dir(task_dir).ok()?;
    let mut tids = Vec::new();
    for entry in entries.flatten() {
        if let Ok(tid) = entry.file_name().to_string_lossy().parse::<libc::pid_t>() {
            tids.push(tid);
        }
    }
    if !tids.contains(&pid) {
        tids.push(pid);
    }
    tids.sort_unstable();
    Some(tids)
}

fn read_cgroup_path(pid: libc::pid_t) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    text.lines().find_map(|line| {
        line.strip_prefix("0::")
            .filter(|path| !path.is_empty())
            .map(ToOwned::to_owned)
    })
}

/// A dedicated systemd service cgroup has the unit's `.service` directory
/// as its leaf. Scopes and nested user-manager scopes share unrelated
/// processes and therefore use the `/proc` fallback instead.
fn is_dedicated_service_cgroup(path: &str) -> bool {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .is_some_and(|leaf| leaf.ends_with(".service"))
}

fn cgroup_members(cgroup_path: &str) -> Option<Vec<libc::pid_t>> {
    let procs_path = if cgroup_path.starts_with('/') {
        format!("/sys/fs/cgroup{cgroup_path}/cgroup.procs")
    } else {
        format!("/sys/fs/cgroup/{cgroup_path}/cgroup.procs")
    };
    let text = std::fs::read_to_string(procs_path).ok()?;
    let pids: Vec<libc::pid_t> = text
        .lines()
        .filter_map(|line| line.trim().parse::<libc::pid_t>().ok())
        .filter(|pid| *pid > 0)
        .collect();
    (!pids.is_empty()).then_some(pids)
}

/// Parse the parent PID from `/proc/<pid>/stat`, tolerating a `comm`
/// field that itself contains spaces or parentheses.
fn parent_pid_from_stat(text: &str) -> Option<libc::pid_t> {
    let close = text.rfind(')')?;
    let mut fields = text.get(close + 1..)?.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse::<libc::pid_t>().ok()
}

fn proc_children_map() -> HashMap<libc::pid_t, Vec<libc::pid_t>> {
    let mut children: HashMap<libc::pid_t, Vec<libc::pid_t>> = HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return children;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_string_lossy()
            .parse::<libc::pid_t>()
            .ok()
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        if let Some(ppid) = parent_pid_from_stat(&stat) {
            children.entry(ppid).or_default().push(pid);
        }
    }
    children
}

fn proc_descendants(root: libc::pid_t) -> Vec<libc::pid_t> {
    let children = proc_children_map();
    let mut seen: BTreeSet<libc::pid_t> = BTreeSet::new();
    let mut queue = vec![root];
    while let Some(pid) = queue.pop() {
        for &child in children.get(&pid).map_or(&[][..], Vec::as_slice) {
            if seen.insert(child) {
                queue.push(child);
            }
        }
    }
    seen.into_iter().collect()
}

/// Discover the target process, its existing descendants, and every
/// active thread of each discovered process.
pub(super) fn discover_attachment_plan(pid: libc::pid_t) -> Result<AttachmentPlan, ObserveError> {
    if pid <= 0 {
        return Err(ObserveError::Wait(format!(
            "invalid pid {pid}; must be positive"
        )));
    }
    let (processes, coverage) = match read_cgroup_path(pid) {
        Some(path) if is_dedicated_service_cgroup(&path) => cgroup_members(&path).map_or_else(
            || (fallback_processes(pid), CoverageState::Partial),
            |mut pids| {
                if !pids.contains(&pid) {
                    pids.push(pid);
                }
                pids.sort_unstable();
                pids.dedup();
                (pids, CoverageState::Complete)
            },
        ),
        _ => (fallback_processes(pid), CoverageState::Partial),
    };

    let mut coverage = coverage;
    let mut other_tids: Vec<libc::pid_t> = Vec::new();
    for process in processes {
        match enumerate_threads(process) {
            Some(tids) => {
                for tid in tids {
                    if tid != pid {
                        other_tids.push(tid);
                    }
                }
            }
            None => {
                if process != pid {
                    coverage = CoverageState::Partial;
                }
            }
        }
    }
    other_tids.sort_unstable();
    other_tids.dedup();
    other_tids.retain(|tid| *tid != pid);
    let mut tids = Vec::with_capacity(other_tids.len() + 1);
    tids.push(pid);
    tids.extend(other_tids);
    Ok(AttachmentPlan { tids, coverage })
}

fn fallback_processes(pid: libc::pid_t) -> Vec<libc::pid_t> {
    let mut pids = proc_descendants(pid);
    pids.push(pid);
    pids.sort_unstable();
    pids.dedup();
    pids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_parser_tolerates_parentheses_in_comm() {
        let stat = "123 (weird ) name) S 42 123 123 0 -1";
        assert_eq!(parent_pid_from_stat(stat), Some(42));
    }

    #[test]
    fn service_cgroup_detection_uses_leaf_component() {
        assert!(is_dedicated_service_cgroup("/system.slice/nginx.service"));
        assert!(!is_dedicated_service_cgroup(
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app.scope"
        ));
    }
}
