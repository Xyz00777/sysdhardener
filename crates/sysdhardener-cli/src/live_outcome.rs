//! Inconclusive-run classification for live observations.

use sysdhardener_core::{CaptureLimit, CaptureStats, InconclusiveReason, TargetStatus};
use sysdhardener_observer::TargetStatus as ObserverTargetStatus;

/// Classify a spawned `observe` run. Any non-zero, signaled, or unknown
/// target status, an empty capture, or event loss is inconclusive.
pub fn classify_observe(
    events_empty: bool,
    status: ObserverTargetStatus,
    capture: CaptureStats,
) -> Option<InconclusiveReason> {
    let report_status = crate::target_status::report_target(status);
    if report_status != (TargetStatus::Exited { code: 0 }) {
        return Some(InconclusiveReason::TargetStatus(report_status));
    }
    if events_empty {
        return Some(InconclusiveReason::EmptyObservation);
    }
    if has_event_loss(capture) {
        return Some(InconclusiveReason::EventLoss);
    }
    None
}

/// Classify an `attach` run. Normal bounded detach is conclusive when it
/// captured events without loss; signal interruption, empty capture, or
/// event loss is inconclusive.
pub const fn classify_attach(
    events_empty: bool,
    stats: CaptureStats,
    interrupted: bool,
) -> Option<InconclusiveReason> {
    if interrupted {
        return Some(InconclusiveReason::Interrupted);
    }
    if events_empty {
        return Some(InconclusiveReason::EmptyObservation);
    }
    if has_event_loss(stats) {
        return Some(InconclusiveReason::EventLoss);
    }
    None
}

/// Classify an eBPF cgroup window: empty capture or counted loss is
/// inconclusive. The normal duration-bounded window end is not loss.
#[cfg_attr(
    not(feature = "bpf-observe"),
    allow(dead_code, reason = "used only by the feature-gated bpf-observe mode")
)]
pub const fn classify_cgroup(
    events_empty: bool,
    dropped_events: u32,
    limit_hit: Option<CaptureLimit>,
) -> Option<InconclusiveReason> {
    if dropped_events > 0 || matches!(limit_hit, Some(CaptureLimit::Events | CaptureLimit::Bytes)) {
        return Some(InconclusiveReason::EventLoss);
    }
    if events_empty {
        return Some(InconclusiveReason::EmptyObservation);
    }
    None
}

const fn has_event_loss(stats: CaptureStats) -> bool {
    stats.dropped_events() > 0
        || matches!(
            stats.limit_hit(),
            Some(CaptureLimit::Events | CaptureLimit::Bytes)
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sysdhardener_core::CaptureLimits;

    fn empty_stats() -> CaptureStats {
        sysdhardener_core::BoundedEventBuffer::new(CaptureLimits::default())
            .finish()
            .stats
    }

    fn dropped_stats() -> CaptureStats {
        let mut buffer = sysdhardener_core::BoundedEventBuffer::new(CaptureLimits::new(
            0,
            sysdhardener_core::DEFAULT_MAX_CAPTURE_BYTES,
            None,
        ));
        let event = sysdhardener_core::ObservedEvent::new(
            sysdhardener_core::SourceId::from_static("SRC-12"),
            "evt".to_owned(),
            sysdhardener_core::FixtureTimestamp::from_raw_checked(1),
            sysdhardener_core::AddressFamily::Inet,
            sysdhardener_core::EventOutcome::Success,
            "socket".to_owned(),
        );
        let _ = buffer.push(event);
        buffer.finish().stats
    }

    #[test]
    fn observe_status_and_empty_observation_classification() {
        let stats = empty_stats();
        assert_eq!(
            classify_observe(true, ObserverTargetStatus::Exited(0), stats),
            Some(InconclusiveReason::EmptyObservation)
        );
        assert_eq!(
            classify_observe(false, ObserverTargetStatus::Exited(0), stats),
            None
        );
        assert_eq!(
            classify_observe(false, ObserverTargetStatus::Exited(23), stats),
            Some(InconclusiveReason::TargetStatus(TargetStatus::Exited {
                code: 23
            }))
        );
        assert_eq!(
            classify_observe(false, ObserverTargetStatus::Signaled(11), stats),
            Some(InconclusiveReason::TargetStatus(TargetStatus::Signaled {
                signal: 11
            }))
        );
        assert_eq!(
            classify_observe(false, ObserverTargetStatus::Unknown, stats),
            Some(InconclusiveReason::TargetStatus(TargetStatus::Unknown))
        );
    }

    #[test]
    fn event_budget_loss_is_inconclusive() {
        let stats = dropped_stats();
        assert_eq!(
            classify_observe(false, ObserverTargetStatus::Exited(0), stats),
            Some(InconclusiveReason::EventLoss)
        );
        assert_eq!(
            classify_attach(false, stats, false),
            Some(InconclusiveReason::EventLoss)
        );
    }

    #[test]
    fn attach_interruption_and_empty_capture_are_inconclusive() {
        let stats = empty_stats();
        assert_eq!(
            classify_attach(false, stats, true),
            Some(InconclusiveReason::Interrupted)
        );
        assert_eq!(
            classify_attach(true, stats, false),
            Some(InconclusiveReason::EmptyObservation)
        );
        assert_eq!(classify_attach(false, stats, false), None);
    }

    #[test]
    fn cgroup_classification_treats_budget_loss_and_empty_capture_as_inconclusive() {
        assert_eq!(
            classify_cgroup(false, 1, Some(CaptureLimit::Duration)),
            Some(InconclusiveReason::EventLoss)
        );
        assert_eq!(
            classify_cgroup(true, 0, Some(CaptureLimit::Duration)),
            Some(InconclusiveReason::EmptyObservation)
        );
        assert_eq!(
            classify_cgroup(false, 0, Some(CaptureLimit::Duration)),
            None
        );
    }
}
