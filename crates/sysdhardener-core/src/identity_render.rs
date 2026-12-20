//! Detailed-view rendering for process identity fields.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible renderer is private to the core sinks module"
)]

use std::fmt::Write as _;

use crate::identity::ProcessIdentity;

fn write_identity(out: &mut String, label: &str, identity: &ProcessIdentity) {
    let groups: Vec<String> = identity.groups().iter().map(u32::to_string).collect();
    let _ = writeln!(
        out,
        "{label}: uid={} gid={} groups=[{}]",
        identity.uid(),
        identity.gid(),
        groups.join(", ")
    );
}

/// Append the live identity and mismatch lines to the detailed report
/// header. Fixture runs with no identity emit nothing.
pub(crate) fn push_identity_fields(
    out: &mut String,
    target: Option<&ProcessIdentity>,
    expected: Option<&ProcessIdentity>,
    mismatch: bool,
    warning: Option<&str>,
) {
    if let Some(identity) = target {
        write_identity(out, "target_identity", identity);
    }
    if let Some(identity) = expected {
        write_identity(out, "expected_identity", identity);
    }
    if target.is_some() || expected.is_some() {
        let _ = writeln!(out, "identity_mismatch: {mismatch}");
    }
    if let Some(warning) = warning {
        let _ = writeln!(out, "identity_warning: {warning}");
    }
}
