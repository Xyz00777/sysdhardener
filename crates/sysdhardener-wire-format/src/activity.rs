//! A padding-free frame. Socket operation tags retain values 1 through 4.

/// Syscall entry.
pub const ENTER: u32 = 5;
/// Syscall exit, non-error return.
pub const SUCCESS: u32 = 6;
/// Syscall exit, error return.
pub const ERROR: u32 = 7;
/// Signal interruption or internal restart.
pub const INTERRUPTED: u32 = 8;
/// Scheduler process creation (caller only).
pub const FORK: u32 = 9;
/// Scheduler image replacement.
pub const EXEC: u32 = 10;
/// Scheduler task exit.
pub const EXIT: u32 = 11;

/// Reduce the kernel return to a category before crossing the ring.
#[must_use]
pub const fn outcome(ret: i64) -> u32 {
    match ret {
        -4 | -514..=-512 | -516 => INTERRUPTED,
        -4095..=-1 => ERROR,
        _ => SUCCESS,
    }
}

// The low 12 bits retain the syscall number. Only ENTER can set bit 31
// (distinguishes a sampled zero from absent) and bits 12..30 (scalar).
const PRESENT: u32 = 1 << 31;
const NUMBER: u32 = 0xfff;

/// Allowed bits of the third argument.
///
/// These Linux syscall numbers and argument positions agree across
/// x86-64, i386, arm64 and ARM compat.
/// Older calls such as mprotect can alias unrelated compat pointer slots.
#[must_use]
#[cfg_attr(target_arch = "bpf", inline(always))]
pub const fn third_arg_mask(nr: u32) -> u32 {
    match nr {
        428 => 0x9001, // open_tree: recursive, empty path, clone
        // fsmount: readonly, nosuid, nodev, noexec
        // fspick: cloexec, nofollow, no automount, empty path
        432 | 433 => 0xf,
        436 => 6,      // close_range: unshare, cloexec
        439 => 7,      // faccessat2: R_OK, W_OK, X_OK
        442 => 0x9100, // mount_setattr: recursive, empty path, nofollow
        452 => 0o7777, // fchmodat2: permission and special mode bits
        _ => 0,
    }
}

/// Encode a selected entry scalar, stripping all other bits before emission.
#[must_use]
#[cfg_attr(target_arch = "bpf", inline(always))]
pub const fn entry_code(nr: u32, arg: u32) -> u32 {
    let mask = third_arg_mask(nr);
    if mask == 0 {
        nr
    } else {
        PRESENT | ((arg & mask) << 12) | nr
    }
}

/// Live v2 record. Legacy syscall numbers carry no scalar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Frame {
    /// Current exact cgroup ID.
    pub scope: u64,
    /// Monotonic milliseconds.
    pub ms: u64,
    /// Process ID.
    pub pid: u32,
    /// Task ID.
    pub tid: u32,
    /// Operation or phase.
    pub kind: u32,
    /// Socket family, syscall number (optionally packed by [`entry_code`]
    /// on entry), or zero for scheduler events.
    pub code: u32,
}

impl Frame {
    /// Syscall number for an entry or exit, including paired entries.
    #[must_use]
    pub const fn syscall_number(self) -> u32 {
        self.code & NUMBER
    }

    /// Selected bits, if sampled. Only valid on decoded or paired entries.
    #[must_use]
    pub const fn scalar(self) -> Option<u32> {
        if self.code & PRESENT == 0 {
            None
        } else {
            Some((self.code & !PRESENT) >> 12)
        }
    }

    /// Decode only records from the selected cgroup with known shapes.
    #[must_use]
    pub fn decode(bytes: &[u8], scope: u64) -> Option<Self> {
        let mut words = bytes.chunks_exact(4);
        let mut next = || Some(u32::from_le_bytes(words.next()?.try_into().ok()?));
        let mut wide = || Some(u64::from(next()?) | (u64::from(next()?) << 32));
        let f = Self {
            scope: wide()?,
            ms: wide()?,
            pid: next()?,
            tid: next()?,
            kind: next()?,
            code: next()?,
        };
        let valid = match f.kind {
            1..=4 => matches!(f.code, 2 | 10),
            ENTER => f.scalar().map_or(f.code <= NUMBER, |arg| {
                entry_code(f.syscall_number(), arg) == f.code
            }),
            SUCCESS..=INTERRUPTED => f.code <= NUMBER,
            FORK..=EXIT => f.code == 0,
            _ => false,
        };
        (bytes.len() == 32 && scope != 0 && scope == f.scope && f.pid != 0 && f.tid != 0 && valid)
            .then_some(f)
    }
}
