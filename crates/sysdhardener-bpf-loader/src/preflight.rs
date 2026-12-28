#![allow(
    clippy::redundant_pub_crate,
    reason = "loader internals shared by sibling modules"
)]
//! Startup availability preflight for the exact-cgroup eBPF observer.
//!
//! The preflight runs before any object load or cgroup attach. It is pure
//! for callers that construct [`PreflightInput`], and [`check_startup`]
//! gathers the real filesystem and capability inputs for the CLI.

/// cgroup v2 filesystem magic (`CGROUP2_SUPER_MAGIC`).
const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;
pub(super) fn valid_fd(fd: &std::fs::File) -> bool {
    use std::os::fd::AsRawFd;
    let path = format!("/proc/self/fd/{}", fd.as_raw_fd());
    statfs_magic(std::path::Path::new(&path)) == Some(CGROUP2_SUPER_MAGIC)
}
pub(super) const SOCKETS: [&str; 8] = [
    "bind4", "bind6", "connect4", "connect6", "sendmsg4", "sendmsg6", "recvmsg4", "recvmsg6",
];
pub(super) const TRACES: [(&str, &str, &str); 5] = [
    ("sys_enter", "raw_syscalls", "sys_enter"),
    ("sys_exit", "raw_syscalls", "sys_exit"),
    ("task_fork", "sched", "sched_process_fork"),
    ("task_exec", "sched", "sched_process_exec"),
    ("task_exit", "sched", "sched_process_exit"),
];

fn field(format: &str, expected: &str) -> bool {
    format.lines().any(|line| {
        line.split_whitespace()
            .collect::<String>()
            .starts_with(expected)
    })
}

pub(super) fn trace_layout() -> bool {
    ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .iter()
        .any(|root| {
            TRACES.iter().all(|(_, group, name)| {
                let base = format!("{root}/events/{group}/{name}");
                std::path::Path::new(&format!("{base}/id")).is_file()
                    && (*group == "sched"
                        || std::fs::read_to_string(format!("{base}/format")).is_ok_and(|text| {
                            field(&text, "field:longid;offset:8;size:8;signed:1;")
                                && if *name == "sys_exit" {
                                    field(&text, "field:longret;offset:16;size:8;signed:1;")
                                } else {
                                    field(
                                        &text,
                                        "field:unsignedlongargs[6];offset:16;size:48;signed:0;",
                                    )
                                }
                        }))
            })
        })
}
const CAP_NET_ADMIN_BIT: u64 = 12;
const CAP_SYS_ADMIN_BIT: u64 = 21;
const CAP_BPF_BIT: u64 = 39;

/// Stable failure code for one availability check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvailabilityCode {
    /// Missing tracefs events or incompatible raw syscall fields.
    TracepointsUnavailable,
    /// Host architecture is not `x86_64` or `aarch64`.
    ArchitectureUnsupported,
    /// The BPF object could not be read.
    ObjectMissingOrUnreadable,
    /// The object is not a valid BPF ELF with required symbols.
    ObjectInvalidOrMissingSymbols,
    /// The cgroup path is missing or not a directory.
    CgroupMissingOrNotDirectory,
    /// The cgroup path is not a cgroup v2 filesystem.
    CgroupNotV2,
    /// Effective capabilities do not include the required BPF set.
    PrivilegeMissing,
}

impl AvailabilityCode {
    /// Stable machine-readable code used in CLI diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TracepointsUnavailable => "tracepoints_unavailable",
            Self::ArchitectureUnsupported => "architecture_unsupported",
            Self::ObjectMissingOrUnreadable => "object_missing_or_unreadable",
            Self::ObjectInvalidOrMissingSymbols => "object_invalid_or_missing_symbols",
            Self::CgroupMissingOrNotDirectory => "cgroup_missing_or_not_directory",
            Self::CgroupNotV2 => "cgroup_not_v2",
            Self::PrivilegeMissing => "privilege_missing",
        }
    }
}

/// One availability check and whether it passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvailabilityCheck {
    /// Stable check code.
    pub code: AvailabilityCode,
    /// Whether this check passed.
    pub passed: bool,
}

/// Result of the eBPF startup preflight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvailabilityReport {
    /// Whether all checks passed.
    pub available: bool,
    /// Checks evaluated before the first failure or all passing checks.
    pub checks: Vec<AvailabilityCheck>,
}

impl AvailabilityReport {
    /// Failed check codes in evaluation order.
    #[must_use]
    pub fn codes(&self) -> Vec<AvailabilityCode> {
        self.checks
            .iter()
            .filter(|check| !check.passed)
            .map(|check| check.code)
            .collect()
    }
}

/// Pure inputs to the availability evaluation.
#[derive(Debug, Clone)]
pub struct PreflightInput<'a> {
    /// Host architecture name (`x86_64` or `aarch64`).
    pub architecture: &'a str,
    /// Whether the BPF object bytes were readable.
    pub object_readable: bool,
    /// Whether the object parsed as a BPF ELF.
    pub object_valid: bool,
    /// Program names present in the object.
    pub programs: &'a [&'a str],
    /// Map names present in the object.
    pub maps: &'a [&'a str],
    /// Whether the cgroup path is a directory.
    pub cgroup_is_directory: bool,
    /// Filesystem magic of the cgroup path, or zero when unavailable.
    pub cgroup_fs_magic: u64,
    /// Effective capability bitmask from `/proc/self/status`.
    pub effective_capabilities: u64,
}

/// Gather real host inputs and evaluate availability before attach.
#[must_use]
pub fn check_startup(object: Option<&[u8]>, cgroup: &std::path::Path) -> AvailabilityReport {
    let architecture = std::env::consts::ARCH;
    let mut object_valid = false;
    let mut program_names: Vec<String> = Vec::new();
    let mut map_names: Vec<String> = Vec::new();
    if let Some(bytes) = object {
        if let Ok(parsed) = aya_obj::Object::parse(bytes) {
            object_valid = true;
            program_names = parsed.programs.keys().cloned().collect();
            map_names = parsed.maps.keys().cloned().collect();
        }
    }
    let programs: Vec<&str> = program_names.iter().map(String::as_str).collect();
    let maps: Vec<&str> = map_names.iter().map(String::as_str).collect();
    let cgroup_is_directory = std::fs::metadata(cgroup).is_ok_and(|meta| meta.is_dir());
    let cgroup_fs_magic = if cgroup_is_directory {
        statfs_magic(cgroup).unwrap_or(0)
    } else {
        0
    };
    let mut report = preflight(&PreflightInput {
        architecture,
        object_readable: object.is_some(),
        object_valid,
        programs: &programs,
        maps: &maps,
        cgroup_is_directory,
        cgroup_fs_magic,
        effective_capabilities: effective_capabilities(),
    });
    if report.available && !trace_layout() {
        report.available = false;
        report.checks.push(AvailabilityCheck {
            code: AvailabilityCode::TracepointsUnavailable,
            passed: false,
        });
    }
    report
}

fn effective_capabilities() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("CapEff:")
                    .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
            })
        })
        .unwrap_or(0)
}

#[allow(
    unsafe_code,
    reason = "libc statfs is required to distinguish cgroup v2 from ordinary directories"
)]
fn statfs_magic(path: &std::path::Path) -> Option<u64> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `c_path` is NUL-terminated and `info` points to writable storage.
    let result = unsafe { libc::statfs(c_path.as_ptr(), info.as_mut_ptr()) };
    if result != 0 {
        return None;
    }
    // SAFETY: statfs returned success and initialized the structure.
    let info = unsafe { info.assume_init() };
    u64::try_from(info.f_type).ok()
}

/// Evaluate the startup availability checks in fixed order.
#[must_use]
pub fn preflight(input: &PreflightInput<'_>) -> AvailabilityReport {
    let mut checks = Vec::with_capacity(6);
    let mut push = |code: AvailabilityCode, passed: bool| {
        checks.push(AvailabilityCheck { code, passed });
        passed
    };
    let architecture_ok = matches!(input.architecture, "x86_64" | "aarch64");
    if !push(AvailabilityCode::ArchitectureUnsupported, architecture_ok) {
        return AvailabilityReport {
            available: false,
            checks,
        };
    }
    if !push(
        AvailabilityCode::ObjectMissingOrUnreadable,
        input.object_readable,
    ) {
        return AvailabilityReport {
            available: false,
            checks,
        };
    }
    let symbols_ok = input.object_valid
        && SOCKETS.iter().all(|name| input.programs.contains(name))
        && TRACES
            .iter()
            .all(|(name, _, _)| input.programs.contains(name))
        && ["EVENTS", "CONTROL", "LOST"]
            .iter()
            .all(|name| input.maps.contains(name));
    if !push(AvailabilityCode::ObjectInvalidOrMissingSymbols, symbols_ok) {
        return AvailabilityReport {
            available: false,
            checks,
        };
    }
    if !push(
        AvailabilityCode::CgroupMissingOrNotDirectory,
        input.cgroup_is_directory,
    ) {
        return AvailabilityReport {
            available: false,
            checks,
        };
    }
    let cgroup_v2 = input.cgroup_fs_magic == CGROUP2_SUPER_MAGIC;
    if !push(AvailabilityCode::CgroupNotV2, cgroup_v2) {
        return AvailabilityReport {
            available: false,
            checks,
        };
    }
    let caps = input.effective_capabilities;
    let has_pair = caps & (1 << CAP_BPF_BIT) != 0 && caps & (1 << CAP_NET_ADMIN_BIT) != 0;
    let has_admin = caps & (1 << CAP_SYS_ADMIN_BIT) != 0;
    let privileges_ok = (has_pair && caps & (1 << 38) != 0) || has_admin;
    let _ = push(AvailabilityCode::PrivilegeMissing, privileges_ok);
    AvailabilityReport {
        available: privileges_ok,
        checks,
    }
}
