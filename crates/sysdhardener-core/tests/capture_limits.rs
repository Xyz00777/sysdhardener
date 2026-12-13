//! Bounded live-capture accounting tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests use direct assertions on the capture contract"
)]

use std::time::Duration;

use sysdhardener_core::{
    AddressFamily, BoundedEventBuffer, CaptureLimit, CaptureLimits, CoverageQuality, EventOutcome,
    Fixture, FixtureTimestamp, ObservedEvent, SourceId,
};

fn event(id: &str, args: &str) -> ObservedEvent {
    ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        id.to_owned(),
        FixtureTimestamp::from_raw_checked(1_700_000_000_000),
        AddressFamily::Inet,
        EventOutcome::Success,
        args.to_owned(),
    )
}

#[test]
fn event_budget_retains_only_the_cap_and_counts_drops() {
    let limits = CaptureLimits::new(2, usize::MAX, None);
    let mut buffer = BoundedEventBuffer::new(limits);
    assert!(buffer.push(event("e1", "a")));
    assert!(buffer.push(event("e2", "b")));
    assert!(!buffer.push(event("e3", "c")));
    let captured = buffer.finish();
    assert_eq!(captured.events.len(), 2);
    assert_eq!(captured.stats.seen_events(), 3);
    assert_eq!(captured.stats.captured_events(), 2);
    assert_eq!(captured.stats.dropped_events(), 1);
    assert_eq!(captured.stats.limit_hit(), Some(CaptureLimit::Events));
    assert_eq!(captured.stats.coverage(), CoverageQuality::Degraded);
}

#[test]
fn byte_budget_drops_the_event_that_would_exceed_it() {
    let limits = CaptureLimits::new(usize::MAX, 200, None);
    let mut buffer = BoundedEventBuffer::new(limits);
    assert!(buffer.push(event("e1", "a")));
    assert!(!buffer.push(event("e2", &"x".repeat(400))));
    let captured = buffer.finish();
    assert_eq!(captured.events.len(), 1);
    assert_eq!(captured.stats.dropped_events(), 1);
    assert_eq!(captured.stats.limit_hit(), Some(CaptureLimit::Bytes));
}

#[test]
fn duration_limit_truncates_without_fabricating_dropped_events() {
    let limits = CaptureLimits::new(10, usize::MAX, Some(Duration::from_millis(250)));
    let mut buffer = BoundedEventBuffer::new(limits);
    buffer.push(event("e1", "a"));
    buffer.note_duration_limit();
    let captured = buffer.finish();
    assert_eq!(captured.stats.dropped_events(), 0);
    assert_eq!(captured.stats.limit_hit(), Some(CaptureLimit::Duration));
    assert_eq!(captured.stats.coverage(), CoverageQuality::Degraded);
}

#[test]
fn live_fixture_carries_coverage_drops_and_truncation() {
    let fixture =
        Fixture::from_observation(vec![event("e1", "a")], CoverageQuality::Degraded, 4, true);
    assert_eq!(fixture.coverage(), CoverageQuality::Degraded);
    assert_eq!(fixture.dropped_events(), 4);
    assert!(fixture.truncated());
}

#[test]
fn zero_limits_drop_everything_without_panicking() {
    let limits = CaptureLimits::new(0, 0, None);
    let mut buffer = BoundedEventBuffer::new(limits);
    assert!(!buffer.push(event("e1", "a")));
    let captured = buffer.finish();
    assert!(captured.events.is_empty());
    assert_eq!(captured.stats.dropped_events(), 1);
    assert_eq!(captured.stats.limit_hit(), Some(CaptureLimit::Events));
}
