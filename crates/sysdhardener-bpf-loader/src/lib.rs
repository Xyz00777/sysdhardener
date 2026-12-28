//! Loads and attaches the sysdhardener eBPF program.
//!
//! This crate runs on the **root/systemd host** (the reference
//! environment): it loads the compiled `sysdhardener-ebpf` object
//! (built on a nightly-capable host), attaches its cgroup sockaddr
//! and cgroup-filtered tracepoint programs, and reads the event ring
//! buffer. It compiles on stable here; loading requires `CAP_BPF` /
//! `CAP_SYS_ADMIN` (root) and a kernel with BPF support.
//!
//! The ring-buffer frame layout is the shared wire contract in
//! `sysdhardener-wire-format` (the same crate the eBPF program
//! depends on), so the two sides can never drift apart.

mod activity;
mod bridge;
mod clock;
pub use activity::ActivityBatch;
mod error;
mod preflight;
mod ring;

pub use error::{LoaderError, REQUIRED_BPF_CAPABILITIES};
pub use preflight::{
    AvailabilityCheck, AvailabilityCode, AvailabilityReport, PreflightInput, check_startup,
    preflight,
};

use error::{map_ebpf_error, map_program_error};

use aya::maps::{Array, Map, PerCpuArray, RingBuf};
use aya::programs::{CgroupAttachMode, CgroupSockAddr, TracePoint};
use aya::{Ebpf, EbpfLoader};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, Ordering};

use sysdhardener_core::{CaptureLimit, DEFAULT_MAX_CAPTURE_EVENTS};
use sysdhardener_wire_format::{SockEvent, activity::Frame};

static STOP_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop_signal(_sig: libc::c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
}

struct SignalGuard {
    old_term: libc::sigaction,
    old_int: libc::sigaction,
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        // SAFETY: restore prior SIGTERM and SIGINT handlers using libc FFI.
        unsafe {
            libc::sigaction(
                libc::SIGTERM,
                &raw const self.old_term,
                std::ptr::null_mut(),
            );
            libc::sigaction(libc::SIGINT, &raw const self.old_int, std::ptr::null_mut());
        }
    }
}

#[allow(
    clippy::fn_to_numeric_cast_any,
    reason = "FFI: sigaction.sa_sigaction is sighandler_t; handler cast required by C ABI"
)]
fn install_signal_handlers() -> SignalGuard {
    STOP_FLAG.store(false, Ordering::SeqCst);
    // SAFETY: install process-level signal handlers for clean early detachment on SIGINT/SIGTERM.
    unsafe {
        let mut action: libc::sigaction = libc::sigaction {
            sa_sigaction: handle_stop_signal as *const () as libc::sighandler_t,
            ..std::mem::zeroed()
        };
        libc::sigemptyset(std::ptr::addr_of_mut!(action.sa_mask));
        let mut old_term: libc::sigaction = std::mem::zeroed();
        let mut old_int: libc::sigaction = std::mem::zeroed();
        libc::sigaction(
            libc::SIGTERM,
            &raw const action,
            std::ptr::addr_of_mut!(old_term),
        );
        libc::sigaction(
            libc::SIGINT,
            &raw const action,
            std::ptr::addr_of_mut!(old_int),
        );
        SignalGuard { old_term, old_int }
    }
}

pub use bridge::{
    EBPF_SOURCE_ID, fs_event_to_observed_with_cgroup, fs_events_to_observed_with_cgroup,
    sock_event_to_observed, sock_event_to_observed_with_cgroup, sock_events_to_observed,
    sock_events_to_observed_with_cgroup,
};

/// The event-ring map name in the eBPF object.
const EVENT_MAP: &str = "EVENTS";

/// A bounded eBPF capture batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SockEventBatch {
    /// Retained ring-buffer events.
    pub events: Vec<SockEvent>,
    /// Events dropped after a count or duration limit was reached.
    pub dropped_events: u32,
    /// The budget that stopped the capture, when any.
    pub limit_hit: Option<CaptureLimit>,
}

/// Attach the loaded program to a cgroup and capture events for
/// `duration_ms` milliseconds, returning the decoded events.
///
/// # Errors
/// Returns [`LoaderError`] when the object fails to load, a program
/// cannot be attached, or the ring buffer cannot be opened.
pub fn observe_cgroup_events(
    ebpf_object: &[u8],
    cgroup_fd: &std::fs::File,
    duration_ms: u64,
) -> Result<Vec<SockEvent>, LoaderError> {
    observe_cgroup_events_bounded(
        ebpf_object,
        cgroup_fd,
        duration_ms,
        DEFAULT_MAX_CAPTURE_EVENTS,
    )
    .map(|batch| batch.events)
}

/// Attach the loaded program to a cgroup and capture at most
/// `max_events` ring-buffer events for `duration_ms` milliseconds.
///
/// # Errors
/// Returns [`LoaderError`] when the object fails to load, a program
/// cannot be attached, or the ring buffer cannot be opened.
pub fn observe_cgroup_events_bounded(
    ebpf_object: &[u8],
    cgroup_fd: &std::fs::File,
    duration_ms: u64,
    max_events: usize,
) -> Result<SockEventBatch, LoaderError> {
    let batch = observe_activity(ebpf_object, cgroup_fd, duration_ms, max_events)?;
    Ok(SockEventBatch {
        events: batch
            .frames
            .into_iter()
            .filter_map(activity::socket)
            .collect(),
        dropped_events: batch.dropped_events,
        limit_hit: batch.limit_hit,
    })
}

/// Capture exact-cgroup syscall, task and socket activity from a trusted ELF.
///
/// # Errors
/// Rejects unavailable instrumentation, incompatible scope or failed accounting.
pub fn observe_activity(
    ebpf_object: &[u8],
    cgroup_fd: &std::fs::File,
    duration_ms: u64,
    max_events: usize,
) -> Result<ActivityBatch, LoaderError> {
    let metadata = cgroup_fd
        .metadata()
        .map_err(|e| LoaderError::Attach(e.to_string()))?;
    let scope = metadata.ino();
    if !metadata.is_dir()
        || scope == 0
        || !preflight::valid_fd(cgroup_fd)
        || !preflight::trace_layout()
    {
        return Err(LoaderError::Attach(
            "invalid scope or tracepoint layout".into(),
        ));
    }
    let mut bpf = EbpfLoader::new()
        .map_max_entries(EVENT_MAP, ring::capacity()?)
        .load(ebpf_object)
        .map_err(map_ebpf_error)?;
    attach_all(&mut bpf, cgroup_fd)?;
    let map_error = |e: aya::maps::MapError| LoaderError::RingBuf(e.to_string());
    let mut control = Array::<_, u64>::try_from(
        bpf.take_map("CONTROL")
            .ok_or_else(|| LoaderError::RingBuf("CONTROL missing".into()))?,
    )
    .map_err(map_error)?;
    let lost = PerCpuArray::<_, u64>::try_from(
        bpf.take_map("LOST")
            .ok_or_else(|| LoaderError::RingBuf("LOST missing".into()))?,
    )
    .map_err(map_error)?;
    let map = bpf
        .take_map(EVENT_MAP)
        .ok_or_else(|| LoaderError::RingBuf("EVENTS map not found".to_owned()))?;
    let Map::RingBuf(data) = &map else {
        return Err(LoaderError::RingBuf("EVENTS is not a ring buffer".into()));
    };
    let ring_bytes = data.info().map_err(map_error)?.max_entries();
    let mut ring = RingBuf::try_from(map).map_err(map_error)?;
    let fd = ring.as_raw_fd();

    let deadline = std::time::Instant::now()
        .checked_add(std::time::Duration::from_millis(duration_ms))
        .ok_or_else(|| LoaderError::RingBuf("duration overflow".to_owned()))?;

    let _sig_guard = install_signal_handlers();
    let mut batch = ActivityBatch::default();
    batch.ring_bytes = ring_bytes;
    let epoch_ms = clock::epoch_offset()?;
    // Keep all hooks disabled until every link and the reader are ready.
    control.set(0, scope, 0).map_err(map_error)?;
    let capture = ring::drain_until(fd, deadline, &STOP_FLAG, || {
        let Some(item) = ring.next() else {
            return false;
        };
        batch.admit(Frame::decode(&item, scope), max_events);
        true
    });
    control.set(0, 0, 0).map_err(map_error)?;
    drop(bpf);
    capture?;
    while let Some(item) = ring.next() {
        batch.admit(Frame::decode(&item, scope), max_events);
    }
    // A busy reservation can make next() report empty while data remains.
    if ring::readable(fd, 0)? {
        return Err(LoaderError::RingBuf("incomplete final drain".into()));
    }
    let losses = lost
        .get(&0, 0)
        .map_err(map_error)?
        .iter()
        .copied()
        .fold(0, u64::saturating_add);
    batch.finish(losses, STOP_FLAG.load(Ordering::SeqCst));
    for frame in &mut batch.frames {
        frame.ms = frame
            .ms
            .checked_add(epoch_ms)
            .ok_or_else(|| LoaderError::RingBuf("invalid kernel timestamp".into()))?;
    }
    Ok(batch)
}

/// Attach every sockaddr program in the object to the cgroup.
fn attach_all(bpf: &mut Ebpf, cgroup_fd: &std::fs::File) -> Result<(), LoaderError> {
    for name in preflight::SOCKETS {
        let program: &mut CgroupSockAddr = bpf
            .program_mut(name)
            .ok_or_else(|| LoaderError::Attach(format!("{name} not found")))?
            .try_into()
            .map_err(|e| LoaderError::Program(name.to_owned(), e))?;
        program
            .load()
            .map_err(|error| map_program_error(name, error))?;
        program
            // BPF_LINK_CREATE supplies multi-attach semantics itself. Passing
            // BPF_F_ALLOW_MULTI explicitly is rejected with EINVAL.
            .attach(cgroup_fd.as_fd(), CgroupAttachMode::Single)
            .map_err(|error| map_program_error(name, error))?;
    }
    for (name, group, event) in preflight::TRACES {
        let program: &mut TracePoint = bpf
            .program_mut(name)
            .ok_or_else(|| LoaderError::Attach(format!("{name} not found")))?
            .try_into()
            .map_err(|e| LoaderError::Program(name.into(), e))?;
        program
            .load()
            .and_then(|()| program.attach(group, event))
            .map_err(|e| map_program_error(name, e))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use sysdhardener_wire_format::SockOp;
    use sysdhardener_wire_format::decode;

    #[test]
    fn decodes_event_from_bytes() {
        let mut bytes = [0u8; 24];
        bytes[0..4].copy_from_slice(&2u32.to_ne_bytes()); // pid
        bytes[4..8].copy_from_slice(&10u32.to_ne_bytes()); // AF_INET6
        bytes[8..12].copy_from_slice(&SockOp::Bind.as_u32().to_ne_bytes());
        bytes[16..24].copy_from_slice(&1_700_000_000_000u64.to_ne_bytes());
        let event = decode(&bytes).expect("24-byte frame decodes");
        assert_eq!(event.pid, 2);
        assert_eq!(event.family, 10);
        assert_eq!(event.op, SockOp::Bind.as_u32());
        assert_eq!(event.timestamp_ms, 1_700_000_000_000);
    }
}
