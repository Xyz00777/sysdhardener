//! Shared fixture construction and analysis for live capture modes.

use sysdhardener_core::CapabilityProbe;
use sysdhardener_core::CaptureStats;
use sysdhardener_core::CoverageQuality;
use sysdhardener_core::EvidenceContext;
use sysdhardener_core::Fixture;
use sysdhardener_core::ObservedEvent;
use sysdhardener_core::OutputSummary;
use sysdhardener_core::ProcStatusCapabilityProbe;
use sysdhardener_core::RestrictAddressFamilies;

pub fn window_id(path: Option<&std::path::Path>, fallback: &str) -> String {
    path.and_then(|path| path.file_stem())
        .and_then(|stem| stem.to_str())
        .filter(|stem| !stem.is_empty())
        .map_or_else(|| fallback.to_owned(), ToOwned::to_owned)
}

/// Called only after the actual observer has completed and detached.
pub fn ptrace_gaps(
    observation: &sysdhardener_observer::ObservationResult,
    attached: bool,
    identity_problem: bool,
    inconclusive: bool,
) -> Vec<&'static str> {
    let mut gaps = crate::observer_probe::run().known_gaps;
    if observation.unknown_syscall() {
        gaps.push("unknown_syscall");
    }
    if attached {
        gaps.push("partial_attach");
    } else if observation.target_status() != sysdhardener_observer::TargetStatus::Exited(0) {
        gaps.push("target_unsuccessful");
    }
    if observation.identity().is_none() || identity_problem {
        gaps.push("identity_unverified");
    }
    if inconclusive {
        gaps.push("inconclusive");
    }
    if ProcStatusCapabilityProbe.visibility() != sysdhardener_core::Capability::ExpectedRoot {
        gaps.push("degraded_visibility");
    }
    gaps
}

pub fn ptrace_fixture(
    id: String,
    events: Vec<ObservedEvent>,
    stats: CaptureStats,
    gaps: &[&str],
) -> Fixture {
    with_capture_metadata(ptrace_window(id, events, stats, gaps))
}

fn ptrace_window(
    id: String,
    events: Vec<ObservedEvent>,
    stats: CaptureStats,
    gaps: &[&str],
) -> Fixture {
    let coverage = if stats.limit_hit().is_some()
        || stats.dropped_events() > 0
        || gaps
            .iter()
            .any(|gap| !crate::observer_probe::EXPECTED.contains(gap))
    {
        CoverageQuality::Degraded
    } else {
        CoverageQuality::Complete
    };
    Fixture::from_observation_with_id(
        id,
        events,
        coverage,
        stats.dropped_events(),
        stats.limit_hit().is_some(),
    )
    .with_capture_architecture(std::env::consts::ARCH)
    .with_known_gaps(gaps.iter().map(|gap| (*gap).to_owned()).collect())
}

pub fn with_capture_metadata(fixture: Fixture) -> Fixture {
    let (manager, framework) = crate::manager_build::probe();
    fixture
        .with_capture_metadata(
            sysdhardener_core::probe_host_kernel_version(),
            manager
                .or_else(sysdhardener_core::probe_host_systemd_version)
                .map(|version| version.major),
        )
        .with_manager_bpf_framework(framework)
}

pub fn analyze(
    fixture: &Fixture,
    raw_event_log_limit: usize,
    known_gaps: &[&'static str],
    context: EvidenceContext,
    seccomp: Option<&crate::cli_seccomp::SeccompSelection>,
) -> Result<OutputSummary, sysdhardener_core::Error> {
    let visibility = ProcStatusCapabilityProbe.visibility();
    let compatibility = RestrictAddressFamilies::record();
    let target_version = fixture.resolved_target_systemd_version(None);
    if let Some(target) = target_version {
        tracing::info!(
            target: "sysdhardener.cli",
            target_systemd = target.major,
            "systemd compatibility target resolved; gating directives"
        );
    }
    let seccomp_options = seccomp
        .map(|selection| selection.options(target_version.map_or(0, |version| version.major)));
    crate::app::analyze_observed_fixture(
        fixture,
        visibility,
        &compatibility,
        raw_event_log_limit,
        target_version,
        known_gaps,
        context,
        seccomp_options.as_ref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_keeps_global_gaps_and_scopes_delivery_gaps() {
        let stats =
            sysdhardener_core::BoundedEventBuffer::new(sysdhardener_core::CaptureLimits::default())
                .finish()
                .stats;
        for gap in [
            "unknown_syscall",
            "observer_probe_failed",
            "partial_attach",
            "identity_unverified",
            "target_unsuccessful",
            "degraded_visibility",
            "inconclusive",
        ] {
            let fixture = ptrace_window("window".to_owned(), Vec::new(), stats, &[gap]);
            assert_eq!(fixture.coverage(), CoverageQuality::Degraded);
            assert_eq!(fixture.known_gaps(), &[gap]);
        }
        let fixture = ptrace_window("window".to_owned(), Vec::new(), stats, &["setpriority"]);
        assert_eq!(fixture.coverage(), CoverageQuality::Complete);
        assert_eq!(fixture.known_gaps(), &["setpriority"]);
    }
}
