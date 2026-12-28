//! Anchor kernel monotonic timestamps to the fixture's Unix time scale.

use crate::LoaderError;
use std::time::{SystemTime, UNIX_EPOCH};

#[allow(
    unsafe_code,
    clippy::redundant_pub_crate,
    reason = "internal Linux clock adapter for bpf_ktime_get_ns"
)]
pub(super) fn epoch_offset() -> Result<u64, LoaderError> {
    let invalid = || LoaderError::RingBuf("cannot correlate kernel and wall clocks".into());
    let mut stamp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: stamp is a writable, aligned timespec for the duration of the call.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut stamp) } != 0 {
        return Err(invalid());
    }
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid())?;
    let mono = std::time::Duration::new(
        u64::try_from(stamp.tv_sec).map_err(|_| invalid())?,
        u32::try_from(stamp.tv_nsec).map_err(|_| invalid())?,
    );
    u64::try_from(
        wall.as_millis()
            .checked_sub(mono.as_millis())
            .ok_or_else(invalid)?,
    )
    .map_err(|_| invalid())
}
