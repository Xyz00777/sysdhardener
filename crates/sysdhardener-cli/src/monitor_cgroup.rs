//! Bounded cgroup v2 and procfs reads. Never open a process's descriptors.

use super::Sample;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

fn read(path: &Path) -> Option<String> {
    let mut text = String::new();
    fs::File::open(path)
        .ok()?
        .take(65_537)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() <= 65_536).then_some(text)
}

pub(super) fn group(root: &Path, path: &str, id: &str) -> Option<PathBuf> {
    let mut dir = root.to_owned();
    let mut parts = path.strip_prefix('/')?.split('/').peekable();
    while let Some(part) = parts.next() {
        if part.is_empty()
            || matches!(part, "." | "..")
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:@-".contains(&b))
            || (parts.peek().is_none() && part != id)
        {
            return None;
        }
        dir.push(part);
        if !dir.symlink_metadata().ok()?.is_dir() {
            return None;
        }
    }
    Some(dir)
}

fn field(line: &str, name: &str) -> Option<u64> {
    line.split_ascii_whitespace()
        .find_map(|s| {
            let (key, value) = s.split_once('=')?;
            (key == name).then_some(value)
        })?
        .parse()
        .ok()
}

fn counter(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| {
            let (name, value) = line.split_once(' ')?;
            (name == key).then_some(value)
        })?
        .parse()
        .ok()
}

pub(super) fn metrics(sample: &mut Sample, dir: &Path) {
    let mut put = |name, value| {
        if let Some(number) = value {
            sample.metrics.insert(name, number);
        } else {
            sample.gaps.insert(name);
        }
    };
    for (name, file) in [
        ("memory_bytes", "memory.current"),
        ("memory_peak_bytes", "memory.peak"),
        ("swap_bytes", "memory.swap.current"),
        ("tasks", "pids.current"),
    ] {
        put(
            name,
            read(&dir.join(file)).and_then(|v| v.trim().parse().ok()),
        );
    }
    let cpu = read(&dir.join("cpu.stat")).unwrap_or_default();
    put("cpu_usage_us", counter(&cpu, "usage_usec"));
    put("cpu_throttled_us", counter(&cpu, "throttled_usec"));
    let events = read(&dir.join("memory.events")).unwrap_or_default();
    for key in ["oom", "oom_kill", "high", "max"] {
        put(key, counter(&events, key));
    }
    let io = read(&dir.join("io.stat")).filter(|text| !text.trim().is_empty());
    for (name, key) in [("io_read_bytes", "rbytes"), ("io_write_bytes", "wbytes")] {
        put(
            name,
            io.as_ref().and_then(|text| {
                text.lines()
                    .try_fold(0_u64, |sum, line| sum.checked_add(field(line, key)?))
            }),
        );
    }
    for (name, file) in [
        ("cpu_pressure_some_us", "cpu.pressure"),
        ("io_pressure_some_us", "io.pressure"),
        ("memory_pressure_some_us", "memory.pressure"),
    ] {
        put(
            name,
            read(&dir.join(file)).and_then(|text| {
                field(
                    text.lines().find(|line| line.starts_with("some "))?,
                    "total",
                )
            }),
        );
    }
}

fn fds(proc: &Path, pid: u32, group: &str, budget: &mut usize, until: Instant) -> Option<u64> {
    let base = proc.join(pid.to_string());
    let belongs = || {
        read(&base.join("cgroup")).is_some_and(|text| {
            text.lines()
                .any(|line| line.strip_prefix("0::") == Some(group))
        })
    };
    if !belongs() {
        return None;
    }
    let mut count = 0;
    for entry in fs::read_dir(base.join("fd")).ok()? {
        entry.ok()?;
        *budget = budget.checked_sub(1)?;
        if Instant::now() >= until {
            return None;
        }
        count += 1;
    }
    belongs().then_some(count)
}

pub(super) fn members(sample: &mut Sample, root: &Path, dir: &Path, proc: &Path, until: Instant) {
    let mut todo = vec![dir.to_owned()];
    let mut groups = 1;
    let mut entries = 4096_usize;
    let mut budget = 32_768;
    while let Some(current) = todo.pop() {
        let Some(group) = current.strip_prefix(root).ok().and_then(Path::to_str) else {
            sample.gaps.insert("invalid subgroup");
            continue;
        };
        let Some(pids) = read(&current.join("cgroup.procs")) else {
            sample.gaps.insert("cgroup.procs unavailable or oversized");
            continue;
        };
        for line in pids.lines() {
            if sample.members.len() >= 256 || Instant::now() >= until {
                sample.gaps.insert("membership sampling truncated");
                return;
            }
            let Some(pid) = line.parse::<u32>().ok().filter(|p| *p > 0) else {
                sample.gaps.insert("invalid cgroup PID");
                continue;
            };
            let count = fds(proc, pid, &format!("/{group}"), &mut budget, until);
            if count.is_none() {
                sample
                    .gaps
                    .insert("FD count unavailable, raced or truncated");
            }
            sample.members.insert(pid, count);
        }
        let Ok(children) = fs::read_dir(current) else {
            sample.gaps.insert("subgroups unavailable");
            continue;
        };
        for entry in children {
            if entries == 0 || Instant::now() >= until {
                sample.gaps.insert("subgroup sampling truncated");
                return;
            }
            entries -= 1;
            let Ok((path, kind)) = entry.and_then(|e| Ok((e.path(), e.file_type()?))) else {
                sample.gaps.insert("subgroup entry unavailable");
                continue;
            };
            if kind.is_dir() {
                if groups >= 64 {
                    sample.gaps.insert("subgroup limit reached");
                    return;
                }
                groups += 1;
                todo.push(path);
            }
        }
    }
}
