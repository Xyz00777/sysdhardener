//! Helpers for appending captured suffix tokens to decoded events.
#![allow(
    clippy::redundant_pub_crate,
    reason = "sibling observer module reuses this helper"
)]

use std::borrow::ToOwned;

use sysdhardener_core::ObservedEvent;
use sysdhardener_core::{FixtureTimestamp, SourceId};

/// Return a copy of `event` with `suffix` appended to its args, preserving
/// syscall metadata and propagating `args_unknown=true`.
pub(super) fn with_appended_args(event: &ObservedEvent, suffix: &str) -> ObservedEvent {
    ObservedEvent::new_with_pid_cgroup(
        SourceId::clone(event.source_id()),
        event.event_id().to_owned(),
        FixtureTimestamp::from_raw_checked(event.timestamp_unix_ms()),
        event.address_family(),
        event.outcome(),
        format!("{}{suffix}", event.args()),
        event.pid(),
        event.cgroup().map(ToOwned::to_owned),
    )
    .with_syscall_metadata(
        event.syscall().map(ToOwned::to_owned),
        event.args_unknown() || suffix.contains("args_unknown=true"),
    )
}
