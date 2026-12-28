//! Additional qualification required for automatic native deny lists.

use std::collections::BTreeSet;

use super::{Fixture, SeccompMode, SeccompPolicy, from_fixture};

/// Use only individual unobserved names. Group expansion varies across
/// targets and could deny additional workload syscalls.
#[allow(
    clippy::redundant_pub_crate,
    reason = "internal gate shared by sibling analysis modules"
)]
pub(crate) fn automatic_policy(fixture: &Fixture, target: u32) -> Option<SeccompPolicy> {
    let arch = std::env::consts::ARCH;
    if fixture.capture_architecture()? != arch
        || fixture.capture_systemd_version()? != target
        || fixture
            .target_systemd_version()
            .is_some_and(|v| v != target)
        || !independent_scenarios(fixture)
    {
        return None;
    }
    from_fixture(fixture, arch, SeccompMode::DenyList, &[], target, true).ok()
}

fn independent_scenarios(fixture: &Fixture) -> bool {
    let windows = &fixture.windows;
    if fixture.schema_version().get() != 2
        || windows.is_empty()
        || fixture.windows_evaluated() != windows.len()
        || !fixture.missing_scenarios().is_empty()
        || fixture.executable().is_none_or(|s| s.trim().is_empty())
        || fixture
            .executable_version()
            .is_none_or(|s| s.trim().is_empty())
    {
        return false;
    }
    let mut ids = BTreeSet::new();
    let mut times: BTreeSet<_> = fixture
        .events()
        .iter()
        .map(crate::ObservedEvent::timestamp_unix_ms)
        .collect();
    // Every declared window needs events, every event needs a window.
    for window in windows {
        let start = window.first_timestamp_unix_ms;
        let end = window.last_timestamp_unix_ms;
        if start > end
            || start < fixture.first_timestamp.unix_ms()
            || end > fixture.last_timestamp.unix_ms()
            || window.fixture_id.trim().is_empty()
            || !ids.insert(&window.fixture_id)
            || window.executable != fixture.executable
            || window.executable_version != fixture.executable_version
            || window
                .scenario
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
            || times.range(start..=end).next().is_none()
        {
            return false;
        }
        while let Some(time) = times.range(start..=end).next().copied() {
            times.remove(&time);
        }
    }
    times.is_empty()
        && (fixture.merged_from.is_empty()
            || (fixture.merged_from.len() == ids.len()
                && ids == fixture.merged_from.iter().collect()))
}
