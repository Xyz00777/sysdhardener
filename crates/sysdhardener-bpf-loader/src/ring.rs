//! Memory budget and readiness handling for the kernel event ring.
#![allow(
    clippy::redundant_pub_crate,
    reason = "only the loader calls these internal ring helpers"
)]
use crate::LoaderError;
use std::os::fd::RawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use std::{fs, io};

const MIB: u64 = 1 << 20;

fn available_ram(meminfo: &str) -> Option<u64> {
    let value = meminfo
        .lines()
        .find_map(|s| s.strip_prefix("MemAvailable:"))?;
    value
        .trim()
        .strip_suffix(" kB")?
        .trim()
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

// BPF memory is charged to the loader. A parent can constrain a leaf even
// when the leaf's own memory.max is unlimited.
fn headroom(root: &Path, membership: &str, mut free: u64) -> Option<u64> {
    let group = membership.lines().find_map(|s| s.strip_prefix("0::/"))?;
    let path = Path::new(group);
    if path
        .components()
        .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return None;
    }
    for ancestor in path.ancestors() {
        let dir = root.join(ancestor);
        for file in ["memory.max", "memory.high"] {
            free = free.min(remaining(&dir, file).unwrap_or(64 * MIB));
        }
    }
    Some(free)
}

fn remaining(dir: &Path, file: &str) -> Option<u64> {
    let limit = match fs::read_to_string(dir.join(file)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound && dir.is_dir() => return Some(u64::MAX),
        result => result.ok()?,
    };
    if limit.trim() == "max" {
        return Some(u64::MAX);
    }
    let limit: u64 = limit.trim().parse().ok()?;
    let used = fs::read_to_string(dir.join("memory.current")).ok()?;
    Some(limit.saturating_sub(used.trim().parse().ok()?))
}

fn size(free: u64) -> Result<u32, LoaderError> {
    // At most 1/64 of available memory, capped at 16 MiB. Keep a power
    // of two aligned even on 64 KiB page kernels.
    let budget = (free / 64).min(16 * MIB);
    if budget < 64 * 1024 {
        return Err(LoaderError::RingBuf(
            "insufficient memory for event ring".into(),
        ));
    }
    Ok(1 << budget.ilog2())
}

pub(super) fn capacity() -> Result<u32, LoaderError> {
    // Unknown memory data limits us to the original 1 MiB ring.
    let free = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| available_ram(&s))
        .unwrap_or(64 * MIB);
    let available = fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|s| headroom(Path::new("/sys/fs/cgroup"), &s, free))
        .unwrap_or_else(|| free.min(64 * MIB));
    size(available)
}

pub(super) fn readable(fd: RawFd, timeout_ms: i32) -> Result<bool, LoaderError> {
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll points to one writable descriptor for the whole call.
    if unsafe { libc::poll(&raw mut poll, 1, timeout_ms) } < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted && timeout_ms > 0 {
            return Ok(false); // Recheck the stop flag and deadline.
        }
        return Err(LoaderError::RingBuf(error.to_string()));
    }
    if poll.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
        return Err(LoaderError::RingBuf(format!(
            "ring poll error: {:#x}",
            poll.revents
        )));
    }
    Ok(poll.revents & libc::POLLIN != 0)
}

pub(super) fn drain_until(
    fd: RawFd,
    deadline: Instant,
    stop: &AtomicBool,
    mut consume: impl FnMut() -> bool,
) -> Result<(), LoaderError> {
    while !stop.load(Ordering::SeqCst) && Instant::now() < deadline {
        // Bound time between checks even under continuous production.
        for _ in 0..64 {
            if !consume() {
                // Bound the signal-before-poll race and signals handled on
                // another thread. Round fractional milliseconds up.
                let ms = deadline
                    .saturating_duration_since(Instant::now())
                    .as_nanos()
                    .div_ceil(1_000_000);
                if ms > 0 && !stop.load(Ordering::SeqCst) {
                    readable(fd, i32::try_from(ms).unwrap_or(100).min(100))?;
                }
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn memory_budget() -> Result<(), LoaderError> {
        assert_eq!(
            available_ram("MemFree: 1 kB\nMemAvailable:  4096 kB\n"),
            Some(4 * MIB)
        );
        assert_eq!(available_ram("MemAvailable: 18446744073709551615 kB"), None);
        assert!(size(4 * MIB - 1).is_err());
        assert_eq!(size(4 * MIB)?, 65536);
        assert_eq!(size(255 * MIB)?, 2 << 20);
        assert_eq!(size(u64::MAX)?, 16 << 20);
        Ok(())
    }

    #[test]
    fn ancestor_and_host_limit_leaf() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("ring-test-{}", std::process::id()));
        fs::create_dir(&root)?;
        fs::create_dir(root.join("leaf"))?;
        fs::write(root.join("leaf/memory.max"), "max\n")?;
        fs::write(root.join("memory.max"), "100\n")?;
        fs::write(root.join("memory.current"), "70\n")?;
        assert_eq!(headroom(&root, "0::/leaf", 80), Some(30));
        assert_eq!(headroom(&root, "0::/leaf", 20), Some(20));
        fs::write(root.join("memory.high"), "60\n")?;
        assert_eq!(headroom(&root, "0::/leaf", 80), Some(0));
        assert_eq!(headroom(&root, "0::/../leaf", 80), None);
        fs::remove_dir_all(root)
    }

    #[test]
    fn waits_for_data_and_bounds_busy_drain() -> Result<(), Box<dyn std::error::Error>> {
        let (reader, writer) = UnixDatagram::pair()?;
        let fd = reader.as_raw_fd();
        assert!(!readable(fd, 0)?);
        writer.send(b"x")?;
        assert!(readable(fd, 100)?);
        let stop = AtomicBool::new(false);
        let mut calls = 0;
        drain_until(fd, Instant::now(), &stop, || {
            calls += 1;
            true
        })?;
        assert_eq!(calls, 0);
        drain_until(
            fd,
            Instant::now() + std::time::Duration::from_secs(1),
            &stop,
            || {
                calls += 1;
                stop.store(true, Ordering::SeqCst);
                true
            },
        )?;
        assert!((1..=64).contains(&calls));
        Ok(())
    }
}
