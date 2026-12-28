//! Shared evidence types and arg-token helpers for process restrictions.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible helpers are private to the restriction modules"
)]

use crate::fixture::{AddressFamily, EventOutcome};
use crate::observed_event::ObservedEvent;

pub(crate) const CLONE_NEWUSER: u64 = 0x1000_0000;
pub(crate) const NS_MASK: u64 = 0x0000_0080
    | 0x0002_0000
    | 0x0200_0000
    | 0x0400_0000
    | 0x0800_0000
    | 0x1000_0000
    | 0x2000_0000
    | 0x4000_0000;
pub(crate) const PROT_WRITE: u64 = 0x2;
pub(crate) const PROT_EXEC: u64 = 0x4;
pub(crate) const SHM_EXEC: u64 = 0x8000;
pub(crate) const SUID_SGID_BITS: u32 = 0o6000;

pub(crate) const IPC_SYSCALLS: &[&str] = &[
    "shmget",
    "shmat",
    "shmctl",
    "semget",
    "semop",
    "semctl",
    "msgget",
    "msgsnd",
    "msgrcv",
    "msgctl",
    "mq_open",
    "mq_unlink",
    "mq_timedsend",
    "mq_timedreceive",
    "mq_notify",
    "mq_getsetattr",
];
pub(crate) const CREDENTIAL_SYSCALLS: &[&str] = &[
    "setuid",
    "setreuid",
    "setresuid",
    "setfsuid",
    "setgid",
    "setregid",
    "setresgid",
    "setfsgid",
    "setgroups",
    "capset",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Absent,
    Safe,
    Used,
    Unknown,
}

impl State {
    pub(crate) const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Used, _) | (_, Self::Used) => Self::Used,
            (Self::Safe, _) | (_, Self::Safe) => Self::Safe,
            (Self::Absent, Self::Absent) => Self::Absent,
        }
    }

    pub(crate) const fn allows_candidate(self) -> bool {
        matches!(self, Self::Absent | Self::Safe)
    }
}

pub(crate) fn active_capability(event: &ObservedEvent) -> Option<(&str, &str)> {
    if event.address_family() != AddressFamily::Other("capability")
        || matches!(
            event.outcome(),
            EventOutcome::Error | EventOutcome::Interrupted
        )
    {
        return None;
    }
    let args = event.args();
    let syscall = args.split(' ').next()?;
    Some((syscall, args))
}

pub(crate) fn token<'a>(args: &'a str, key: &str) -> Option<&'a str> {
    args.split_whitespace().find_map(|part| {
        part.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
    })
}

pub(crate) fn args_unknown(args: &str) -> bool {
    token(args, "args_unknown") == Some("true")
}

pub(crate) fn parse_u64(value: &str) -> Option<u64> {
    value.strip_prefix("0x").map_or_else(
        || value.parse::<u64>().ok(),
        |hex| u64::from_str_radix(hex, 16).ok(),
    )
}

pub(crate) fn parse_mode(value: &str) -> Option<u32> {
    let trimmed = value.strip_prefix("0o").unwrap_or(value);
    u32::from_str_radix(trimmed, 8).ok()
}
