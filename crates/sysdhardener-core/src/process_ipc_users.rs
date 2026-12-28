//! IPC and user-namespace restriction state classification.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible state helpers are private to the restriction module"
)]

use crate::observed_event::ObservedEvent;
use crate::process_evidence::{
    CLONE_NEWUSER, CREDENTIAL_SYSCALLS, IPC_SYSCALLS, NS_MASK, State, active_capability,
    args_unknown, parse_u64, token,
};

pub(crate) fn ipc_state(events: &[ObservedEvent]) -> State {
    let used = events.iter().any(|event| {
        active_capability(event).is_some_and(|(syscall, _)| IPC_SYSCALLS.contains(&syscall))
    });
    if used { State::Used } else { State::Absent }
}

pub(crate) fn private_users_state(events: &[ObservedEvent]) -> State {
    let mut state = State::Absent;
    for event in events {
        let Some((syscall, args)) = active_capability(event) else {
            continue;
        };
        let next = if CREDENTIAL_SYSCALLS.contains(&syscall) {
            State::Used
        } else {
            match syscall {
                "unshare" | "clone" | "clone3" => {
                    if args_unknown(args) {
                        State::Unknown
                    } else {
                        token(args, "flags")
                            .and_then(parse_u64)
                            .map_or(State::Unknown, |flags| {
                                if flags & CLONE_NEWUSER != 0 {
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
                                } else if nstype == 0 || nstype & CLONE_NEWUSER != 0 {
                                    State::Used
                                } else {
                                    State::Safe
                                }
                            })
                    }
                }
                _ => State::Absent,
            }
        };
        state = state.merge(next);
    }
    state
}
