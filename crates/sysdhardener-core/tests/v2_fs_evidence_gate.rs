//! v2 filesystem evidence must not poison address-family coverage.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the v2 evidence gate directly"
)]

use sysdhardener_core::{
    Capability, EvidenceContext, RestrictAddressFamilies, parse_fixture,
    run_analysis_from_fixture_with_context,
};

#[test]
fn fs_events_do_not_mark_address_families_partial() {
    let bytes = br#"{"schema_version":2,"fixture_id":"fs-gate","first_timestamp_unix_ms":0,"last_timestamp_unix_ms":2,"coverage":"complete","seen_events":2,"dropped_events":0,"truncated":false,"events":[{"source_id":"SRC-12","event_id":"e0","timestamp_unix_ms":0,"address_family":"inet","outcome":"success","args":"socket(AF_INET) ret=3"},{"source_id":"SRC-12","event_id":"e1","timestamp_unix_ms":1,"address_family":"fs","outcome":"success","args":"openat family=fs ret=4 path=/var/tmp/app/data write=true"}]}"#;
    let fixture = parse_fixture(bytes).expect("v2 fixture parses");
    let summary = run_analysis_from_fixture_with_context(
        &fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        None,
        &[],
        EvidenceContext::fixture(),
    )
    .expect("analysis succeeds");
    assert!(summary.actionability.is_actionable());
    assert!(summary.finding.evidence_sufficient());
    assert!(!summary.concise.lines().is_empty());
}
