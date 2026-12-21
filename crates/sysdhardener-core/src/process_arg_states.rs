//! Argument-sensitive state classification for namespace, scheduling,
//! privilege-bit, personality, and memory restrictions.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible state helpers are private to the restriction module"
)]

use crate::observed_event::ObservedEvent;
use crate::process_evidence::{
    NS_MASK, PROT_EXEC, PROT_WRITE, SHM_EXEC, SUID_SGID_BITS, State, active_capability,
    args_unknown, parse_mode, parse_u64, token,
};

pub(crate) fn namespace_state(events: &[ObservedEvent]) -> State {
    let mut state = State::Absent;
    for event in events {
        let Some((syscall, args)) = active_capability(event) else {
            continue;
        };
        let next = match syscall {
            "unshare" | "clone" | "clone3" => {
                if args_unknown(args) {
                    State::Unknown
                } else {
                    token(args, "flags")
                        .and_then(parse_u64)
                        .map_or(State::Unknown, |flags| {
                            if flags & NS_MASK != 0 {
                                State::Used
                            } else {
                                State::Safe
                            }
                        })
                }
            }
            "setns" => {
                if args_unknown(args) {
                    State::Unknown
                } else {
                    token(args, "nstype")
                        .and_then(parse_u64)
                        .map_or(State::Unknown, |nstype| {
                            if nstype & !NS_MASK != 0 {
                                State::Unknown
                            } else {
                                State::Used
                            }
                        })
                }
            }
            "open_tree" | "move_mount" => State::Unknown,
            _ => State::Absent,
        };
        state = state.merge(next);
    }
    state
}

pub(crate) fn realtime_state(events: &[ObservedEvent]) -> State {
    let mut state = State::Absent;
    for event in events {
        let Some((syscall, args)) = active_capability(event) else {
            continue;
        };
        let next = match syscall {
            "sched_setscheduler" => {
                token(args, "policy")
                    .and_then(parse_u64)
                    .map_or(State::Unknown, |policy| match policy {
                        1 | 2 | 6 => State::Used,
                        0 | 3 | 5 => State::Safe,
                        _ => State::Unknown,
                    })
            }
            "sched_setattr" => State::Used,
            "sched_setparam" => {
                token(args, "priority")
                    .and_then(parse_u64)
                    .map_or(State::Unknown, |priority| {
                        if priority == 0 {
                            State::Safe
                        } else {
                            State::Used
                        }
                    })
            }
            _ => State::Absent,
        };
        state = state.merge(next);
    }
    state
}

pub(crate) fn mode_state(args: &str) -> State {
    token(args, "mode")
        .and_then(parse_mode)
        .map_or(State::Unknown, |mode| {
            if mode & SUID_SGID_BITS != 0 {
                State::Used
            } else {
                State::Safe
            }
        })
}

pub(crate) fn suidsgid_state(events: &[ObservedEvent]) -> State {
    let mut state = State::Absent;
    for event in events {
        let Some((syscall, args)) = active_capability(event) else {
            continue;
        };
        let next = match syscall {
            "chmod" | "fchmod" | "fchmodat" | "fchmodat2" | "mknod" | "mknodat" => mode_state(args),
            "open" | "openat" | "creat" => match token(args, "mode_create") {
                Some("false") => State::Safe,
                Some("true") => mode_state(args),
                _ => token(args, "mode").map_or(State::Absent, |_| mode_state(args)),
            },
            "openat2" => State::Used,
            _ => State::Absent,
        };
        state = state.merge(next);
    }
    state
}

pub(crate) fn personality_state(events: &[ObservedEvent]) -> State {
    let mut state = State::Absent;
    for event in events {
        let Some(("personality", args)) = active_capability(event) else {
            continue;
        };
        let next = token(args, "persona")
            .and_then(parse_u64)
            .map_or(State::Unknown, |persona| {
                if persona == 0 {
                    State::Safe
                } else {
                    State::Used
                }
            });
        state = state.merge(next);
    }
    state
}

pub(crate) fn memory_state(events: &[ObservedEvent]) -> State {
    let mut state = State::Absent;
    for event in events {
        let Some((syscall, args)) = active_capability(event) else {
            continue;
        };
        let next = match syscall {
            "mmap" => token(args, "prot")
                .and_then(parse_u64)
                .map_or(State::Unknown, |prot| {
                    if prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0 {
                        State::Used
                    } else {
                        State::Safe
                    }
                }),
            "mprotect" | "pkey_mprotect" => {
                token(args, "prot")
                    .and_then(parse_u64)
                    .map_or(State::Unknown, |prot| {
                        if prot & PROT_EXEC != 0 {
                            State::Used
                        } else {
                            State::Safe
                        }
                    })
            }
            "shmat" => token(args, "shmflg")
                .and_then(parse_u64)
                .map_or(State::Unknown, |flags| {
                    if flags & SHM_EXEC != 0 {
                        State::Used
                    } else {
                        State::Safe
                    }
                }),
            _ => State::Absent,
        };
        state = state.merge(next);
    }
    state
}
