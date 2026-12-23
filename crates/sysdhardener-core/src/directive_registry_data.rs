//! Static directive registry rows. Kept separate so the registry module stays
//! compact and the table can be reviewed as one deterministic inventory.

#![allow(
    clippy::redundant_pub_crate,
    reason = "the private data module is crate-visible by construction"
)]

use crate::directive_registry::{DirectiveSpec, DirectiveValueSpec};
use crate::evidence::EvidenceDomain::{AddressFamilies, Capabilities, Filesystem, Syscalls};

const fn v(value: &'static str, introduced_in: u32) -> DirectiveValueSpec {
    DirectiveValueSpec::new(value, introduced_in)
}

macro_rules! d {
    ($name:literal, $intro:expr, $domain:expr, $ev:literal, [$($val:expr),*], [$($dep:literal),*], [$($conf:literal),*], $adv:expr, $opt:expr) => {
        DirectiveSpec {
            name: $name,
            introduced_in: $intro,
            evidence_domain: $domain,
            evidence_requirement: $ev,
            values: &[$($val),*],
            dependencies: &[$($dep),*],
            conflicts: &[$($conf),*],
            advisory_only: $adv,
            opt_in: $opt,
        }
    };
}

#[rustfmt::skip]
pub(crate) static DIRECTIVES: &[DirectiveSpec] = &[
    d!("AmbientCapabilities", 229, Capabilities, "Successful inherently privileged operations are advisory and never authorize an ambient grant.", [v("CAP_X", 229)], [], [], true, false),
    d!("CapabilityBoundingSet", 1, Capabilities, "Complete capability evidence; only never-observed capabilities with complete observation mapping may be dropped.", [v("~CAP_X", 1)], [], [], false, false),
    d!("DeviceAllow", 208, Filesystem, "Observed device-node path with captured kind/major/minor identity.", [v("<path> r", 208), v("<path> rw", 208)], ["DevicePolicy"], [], false, false),
    d!("DevicePolicy", 208, Filesystem, "At least one observed device node with captured identity and no path-only /dev evidence.", [v("closed", 208)], ["DeviceAllow"], [], false, false),
    d!("IPAddressAllow", 235, AddressFamilies, "Parsed non-wildcard IP endpoints on every active IP socket operation.", [v("<address>", 235)], [], [], false, false),
    d!("IPAddressDeny", 235, AddressFamilies, "Emitted as any alongside a complete non-wildcard IP allow-list.", [v("any", 235)], ["IPAddressAllow"], [], false, false),
    d!("LockPersonality", 235, Capabilities, "Parsed personality persona is PER_LINUX; missing arguments fail closed.", [v("yes", 235)], [], [], false, false),
    d!("MemoryDenyWriteExecute", 231, Capabilities, "Parsed mapping/protection calls show no executable writable memory.", [v("yes", 231)], [], [], false, false),
    d!("PrivateDevices", 209, Filesystem, "No /dev path or captured device-node access in the observed window.", [v("yes", 209)], [], [], false, false),
    d!("PrivateIPC", 248, Capabilities, "No observed SysV/POSIX IPC syscall in the active window.", [v("yes", 248)], [], [], false, false),
    d!("PrivateNetwork", 1, AddressFamilies, "No active network-family event; unknown families suppress.", [v("yes", 1)], [], [], false, false),
    d!("PrivateTmp", 1, Filesystem, "No access under /tmp or /var/tmp in the observed window.", [v("yes", 1)], [], [], false, false),
    d!("PrivateUsers", 232, Capabilities, "No credential-changing syscall or namespace use; namespace arguments parseable.", [v("yes", 232)], [], ["RestrictFileSystems"], false, false),
    d!("ProcSubset", 247, Filesystem, "No observed access to non-PID /proc entries.", [v("pid", 247)], [], [], false, false),
    d!("ProtectClock", 245, Capabilities, "No active clock-setting syscall and complete coverage without loss.", [v("yes", 245)], [], [], false, false),
    d!("ProtectControlGroups", 232, Filesystem, "No observed writes under /sys/fs/cgroup.", [v("yes", 232)], [], [], false, false),
    d!("ProtectHome", 214, Filesystem, "Observed home access/writes; read-only writes need ReadWritePaths support from v231.", [v("yes", 214), v("read-only", 214), v("tmpfs", 214)], [], [], false, false),
    d!("ProtectHostname", 242, Capabilities, "No active hostname/domainname-changing syscall and complete coverage without loss.", [v("yes", 242)], [], [], false, false),
    d!("ProtectKernelLogs", 244, Capabilities, "No active kernel-log syscall and complete coverage without loss.", [v("yes", 244)], [], [], false, false),
    d!("ProtectKernelModules", 232, Capabilities, "No active module load/unload syscall and complete coverage without loss.", [v("yes", 232)], [], [], false, false),
    d!("ProtectKernelTunables", 232, Filesystem, "No writes under /sys or /proc/sys and no access to kernel symbol/dev memory.", [v("yes", 232)], [], [], false, false),
    d!("ProtectProc", 247, Filesystem, "No observed access to another process's /proc/<pid> entry.", [v("invisible", 247)], [], [], false, false),
    d!("ProtectSystem", 214, Filesystem, "Observed filesystem writes; strict needs ReadWritePaths support from v231/v232.", [v("yes", 214), v("full", 214), v("strict", 232)], [], [], false, false),
    d!("ReadOnlyPaths", 231, Filesystem, "Observed read-only path clusters that do not overlap write paths.", [v("<path>", 231)], [], [], false, false),
    d!("ReadWritePaths", 231, Filesystem, "Observed accepted write paths clustered to narrow parent exceptions.", [v("<path>", 231)], ["ProtectSystem", "ProtectHome"], [], false, false),
    d!("RemoveIPC", 232, Capabilities, "No observed SysV/POSIX IPC syscall in the active window.", [v("yes", 232)], [], [], false, false),
    d!("RestrictAddressFamilies", 211, AddressFamilies, "Observed socket address families with complete coverage and no unknown families.", [v("AF_UNIX", 211), v("AF_INET", 211), v("AF_INET6", 211), v("AF_NETLINK", 211), v("AF_PACKET", 211)], [], [], false, false),
    d!("RestrictFileSystems", 250, Filesystem, "Every active filesystem event carries captured fstype metadata mapped to a known type.", [v("<fstype>", 250)], [], ["PrivateUsers"], false, false),
    d!("RestrictNamespaces", 233, Capabilities, "Parsed namespace flags and nstype show no namespace use; unknown arguments fail closed.", [v("yes", 233)], [], [], false, false),
    d!("RestrictRealtime", 231, Capabilities, "Parsed scheduler policy/priority is non-realtime; unknown values fail closed.", [v("yes", 231)], [], [], false, false),
    d!("RestrictSUIDSGID", 242, Capabilities, "Parsed mode arguments have no SUID/SGID bits; missing modes fail closed.", [v("yes", 242)], [], [], false, false),
    d!("SystemCallArchitectures", 209, Syscalls, "Emitted as native alongside a produced opt-in seccomp filter.", [v("native", 209)], ["SystemCallFilter"], [], false, true),
    d!("SystemCallErrorNumber", 209, Syscalls, "Emitted as EPERM alongside a produced opt-in seccomp filter.", [v("EPERM", 209)], ["SystemCallFilter"], [], false, true),
    d!("SystemCallFilter", 187, Syscalls, "Complete structured multi-window syscall evidence, no loss/gaps/unknown args, supported target.", [v("allow-list", 187), v("deny-list", 187)], ["SystemCallArchitectures", "SystemCallErrorNumber"], [], false, true),
    d!("UMask", 231, Filesystem, "A single consistent observed process umask from filesystem metadata.", [v("<octal>", 231)], [], [], false, false),
];
