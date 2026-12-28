use super::{ObservedEvent, Policy, Window, policy::boolean, token};

fn number(raw: &str) -> Option<u64> {
    raw.strip_prefix("0x")
        .map_or_else(|| raw.parse().ok(), |hex| u64::from_str_radix(hex, 16).ok())
}

fn memory(event: &ObservedEvent, call: &str) -> Option<bool> {
    if call == "shmat" {
        let flags = token(event, "shmflg")?;
        return Some(flags.split('|').any(|f| f == "SHM_EXEC") || number(flags)? & 0x8000 != 0);
    }
    let prot = token(event, "prot")?.split('|').try_fold(0, |bits, flag| {
        Some(
            bits | match flag {
                "PROT_EXEC" => 4,
                "PROT_WRITE" => 2,
                "PROT_READ" => 1,
                "PROT_NONE" => 0,
                _ => number(flag)?,
            },
        )
    })?;
    Some(prot & 4 != 0 && (!matches!(call, "mmap" | "mmap2") || prot & 2 != 0))
}

fn suid(event: &ObservedEvent) -> Option<bool> {
    let raw = token(event, "mode")?;
    let mode = u64::from_str_radix(raw.strip_prefix("0o").unwrap_or(raw), 8).ok()?;
    Some(mode & 0o6000 != 0)
}

pub(super) fn compare(
    policy: &Policy<'_>,
    window: &mut Window,
    event: &ObservedEvent,
    call: &str,
    n: usize,
) {
    let (key, conflict) = match call {
        "mmap" | "mmap2" | "mprotect" | "pkey_mprotect" | "shmat" => {
            ("MemoryDenyWriteExecute", memory(event, call))
        }
        "init_module" | "finit_module" | "delete_module" => ("ProtectKernelModules", Some(true)),
        "sethostname" | "setdomainname" => ("ProtectHostname", Some(true)),
        "clock_settime" | "clock_settime64" | "settimeofday" | "adjtimex" | "clock_adjtime" => {
            ("ProtectClock", Some(true))
        }
        "chmod" | "fchmod" | "fchmodat" | "fchmodat2" | "mknod" | "mknodat" => {
            ("RestrictSUIDSGID", suid(event))
        }
        "open" | "openat" | "creat" if token(event, "mode_create") == Some("true") => {
            ("RestrictSUIDSGID", suid(event))
        }
        "sched_setscheduler" | "sched_setattr" => (
            "RestrictRealtime",
            token(event, "policy").and_then(|v| match v {
                "SCHED_FIFO" | "SCHED_RR" | "1" | "2" => Some(true),
                "SCHED_OTHER" | "0" => Some(false),
                _ => None,
            }),
        ),
        "setns" => ("RestrictNamespaces", Some(true)),
        "unshare" | "clone" | "clone3" => {
            // CLONE_NEWTIME shares its bit with the legacy clone exit signal.
            let mask = if call == "clone" {
                0x7e02_0000
            } else {
                0x7e02_0080
            };
            (
                "RestrictNamespaces",
                token(event, "flags")
                    .and_then(number)
                    .map(|v| v & mask != 0),
            )
        }
        "personality" => (
            "LockPersonality",
            token(event, "persona")
                .and_then(number)
                .map(|v| v != 0 && v != 0xffff_ffff),
        ),
        _ => return,
    };
    if let Some(value) = policy.get(key) {
        window.record(
            key,
            n,
            boolean(value).and_then(|enabled| Some(enabled && conflict?)),
        );
    }
}
