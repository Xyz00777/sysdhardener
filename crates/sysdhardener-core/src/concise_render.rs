//! Concise projection renderer.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible renderer is private to the core sinks module"
)]

use crate::projection::ConciseProjection;

/// Render the concise projection to UTF-8 bytes.
pub(crate) fn render_concise(projection: &ConciseProjection) -> Vec<u8> {
    let mut out = String::new();
    for (index, line) in projection.lines().iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str(line);
    }
    out.push('\n');
    out.into_bytes()
}
