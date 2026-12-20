//! Observed and expected process identity values.

use serde::Serialize;

/// The execution identity of a process: effective UID/GID and
/// supplementary groups. Recorded in live reports so the evidence can be
/// checked against the service's expected identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessIdentity {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) groups: Vec<u32>,
}

impl ProcessIdentity {
    /// Construct a normalized identity: supplementary groups are sorted
    /// and deduplicated for deterministic reports and comparisons.
    #[must_use]
    pub fn new(uid: u32, gid: u32, mut groups: Vec<u32>) -> Self {
        groups.sort_unstable();
        groups.dedup();
        Self { uid, gid, groups }
    }

    /// Effective user ID.
    #[must_use]
    pub const fn uid(&self) -> u32 {
        self.uid
    }

    /// Effective group ID.
    #[must_use]
    pub const fn gid(&self) -> u32 {
        self.gid
    }

    /// Sorted, deduplicated supplementary group IDs.
    #[must_use]
    pub fn groups(&self) -> &[u32] {
        &self.groups
    }
}
