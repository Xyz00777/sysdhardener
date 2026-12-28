#![allow(
    clippy::redundant_pub_crate,
    reason = "loader internals shared by sibling modules"
)]
//! Pair only exact task and syscall matches, retaining uncertain entries as unknown.
use std::collections::HashMap;
use sysdhardener_core::{
    AddressFamily, CaptureLimit, EventOutcome, FixtureTimestamp, ObservedEvent,
    syscall_name_for_arch, syscall_to_capabilities,
};
use sysdhardener_wire_format::{
    SockEvent, SockOp,
    activity::{ENTER, ERROR, EXEC, EXIT, FORK, Frame, INTERRUPTED, SUCCESS},
};

/// Bounded, ordered activity from one observation window.
#[derive(Debug, Default)]
pub struct ActivityBatch {
    pub(super) frames: Vec<Frame>,
    pending: HashMap<(u32, u32), usize>,
    /// Configured ring capacity in bytes, or zero if unknown.
    pub ring_bytes: u32,
    /// Ring records received, including malformed and unretained records.
    pub received_records: u64,
    /// Kernel loss counter before saturation into the aggregate.
    pub kernel_dropped_records: u64,
    /// Kernel, decoding, pairing and budget losses.
    pub dropped_events: u32,
    /// First retention limit.
    pub limit_hit: Option<CaptureLimit>,
    /// Whether a termination signal ended capture.
    pub interrupted: bool,
}

impl ActivityBatch {
    /// Wire bytes per activity record, excluding ring bookkeeping.
    pub const FRAME_BYTES: usize = size_of::<Frame>();

    const fn lose(&mut self) {
        self.dropped_events = self.dropped_events.saturating_add(1);
    }

    pub(super) fn admit(&mut self, frame: Option<Frame>, max: usize) {
        self.received_records = self.received_records.saturating_add(1);
        let Some(mut f) = frame else {
            self.pending.clear();
            self.lose();
            return;
        };
        let key = (f.pid, f.tid);
        if matches!(f.kind, SUCCESS | ERROR | INTERRUPTED) {
            if let Some(index) = self.pending.remove(&key) {
                if let Some(entry) = self
                    .frames
                    .get_mut(index)
                    .filter(|entry| entry.syscall_number() == f.code && entry.ms <= f.ms)
                {
                    entry.kind = f.kind;
                } else {
                    self.lose();
                }
                return;
            }
            // A task can already be in a blocking syscall at attachment.
            // Keep the observed name but don't assert a matching entry or outcome.
            f.kind = UNPAIRED_EXIT;
        }
        if matches!(f.kind, ENTER | EXIT) {
            let previous = self.pending.remove(&key);
            if previous.is_some() && f.kind == ENTER {
                self.lose();
            }
        }
        if self.frames.len() >= max {
            self.limit_hit = Some(CaptureLimit::Events);
            self.lose();
            return;
        }
        if f.kind == ENTER {
            self.pending.insert(key, self.frames.len());
        }
        self.frames.push(f);
    }

    pub(super) fn finish(&mut self, lost: u64, interrupted: bool) {
        self.kernel_dropped_records = lost;
        self.interrupted = interrupted;
        self.dropped_events = self
            .dropped_events
            .saturating_add(u32::try_from(lost).unwrap_or(u32::MAX));
        // A missed record can invalidate a pairing across thread reuse.
        if lost != 0 {
            for f in &mut self.frames {
                if matches!(f.kind, SUCCESS | ERROR | INTERRUPTED) {
                    f.kind = ENTER;
                }
            }
        }
    }

    /// Convert lazily so the caller can apply its byte budget as it goes.
    pub fn observed<'a>(&'a self, cgroup: &'a str) -> impl Iterator<Item = ObservedEvent> + 'a {
        self.frames.iter().copied().enumerate().map(move |(i, f)| {
            if let Some(sock) = socket(f) {
                return crate::bridge::sock_event_to_observed_indexed(&sock, i, Some(cgroup));
            }
            let syscall = if (ENTER..=INTERRUPTED).contains(&f.kind) || f.kind == UNPAIRED_EXIT {
                syscall_name_for_arch(std::env::consts::ARCH, u64::from(f.syscall_number()))
            } else {
                None
            };
            let name = match f.kind {
                FORK => "sched_process_fork",
                EXEC => "sched_process_exec",
                EXIT => "sched_process_exit",
                _ => syscall.unwrap_or("unknown"),
            };
            let outcome = match f.kind {
                SUCCESS => EventOutcome::Success,
                ERROR => EventOutcome::Error,
                INTERRUPTED => EventOutcome::Interrupted,
                _ => EventOutcome::Unknown,
            };
            let domain = domain(name);
            let relevant = !syscall_to_capabilities(name).is_empty();
            let detail = scalar_detail(std::env::consts::ARCH, name, f);
            ObservedEvent::new_with_pid_cgroup(
                crate::EBPF_SOURCE_ID,
                format!("ebpf-{name}-{}-{i}", f.ms),
                FixtureTimestamp::from_raw_checked(i64::try_from(f.ms).unwrap_or(i64::MAX)),
                AddressFamily::Other("syscall"),
                outcome,
                format!("{name} domain={domain} capability_relevant={relevant} args_unknown=true abi=unverified{detail}"),
                i32::try_from(f.pid).ok(),
                Some(cgroup.to_owned()),
            ).with_syscall_metadata(syscall.map(str::to_owned), true)
        })
    }
}

// Internal only; never accepted from the wire.
const UNPAIRED_EXIT: u32 = u32::MAX;

// Keep diagnostic keys distinct from complete argument tokens consumed
// by hardening rules. In particular, "mode" could imply a safe chmod.
fn scalar_detail(arch: &str, name: &str, frame: Frame) -> String {
    let Some(value) = frame.scalar() else {
        return String::new();
    };
    if !matches!(arch, "x86_64" | "aarch64") {
        return String::new();
    }
    match (frame.syscall_number(), name) {
        (428, "open_tree") | (433, "fspick") | (436, "close_range") | (442, "mount_setattr") => {
            format!(" partial_flags={value:#x}")
        }
        (432, "fsmount") => format!(" partial_attr_flags={value:#x}"),
        (439, "faccessat2") => format!(" partial_access={value:#x}"),
        (452, "fchmodat2") => format!(" partial_mode={value:#06o}"),
        _ => String::new(),
    }
}

fn domain(name: &str) -> &'static str {
    match name {
        "sched_process_fork" | "sched_process_exec" | "sched_process_exit" | "clone" | "clone3"
        | "fork" | "vfork" | "execve" | "execveat" | "exit" | "exit_group" => "process",
        "open" | "openat" | "openat2" | "creat" | "unlink" | "unlinkat" | "rename" | "renameat"
        | "renameat2" | "mkdir" | "mkdirat" | "statx" | "mount" | "umount2" | "chmod" | "chown"
        | "truncate" | "chroot" | "open_tree" | "fsmount" | "fspick" | "mount_setattr"
        | "faccessat2" | "fchmodat2" => "filesystem",
        "socket" | "socketpair" | "bind" | "connect" | "accept" | "accept4" | "listen"
        | "sendmsg" | "recvmsg" | "sendto" | "recvfrom" | "setsockopt" => "network",
        "setns" | "unshare" => "namespace",
        "mmap" | "mprotect" | "pkey_mprotect" | "munmap" | "mremap" | "brk" | "mlock"
        | "mlockall" | "memfd_create" | "madvise" => "memory",
        "setuid" | "setgid" | "setgroups" | "setresuid" | "setresgid" | "setfsuid" | "setfsgid"
        | "setreuid" | "setregid" | "capset" | "capget" | "prctl" => "credentials",
        "ioctl" | "mknod" | "mknodat" | "iopl" | "ioperm" => "device_related",
        _ => "syscall",
    }
}

pub(super) fn socket(f: Frame) -> Option<SockEvent> {
    SockOp::from_u32(f.kind)?;
    Some(SockEvent {
        pid: f.pid,
        op: f.kind,
        family: f.code,
        timestamp_ms: f.ms,
    })
}

#[cfg(test)]
mod tests;
