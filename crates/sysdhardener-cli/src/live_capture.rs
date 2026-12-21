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

pub fn ptrace_fixture(
    id: String,
    events: Vec<ObservedEvent>,
    stats: CaptureStats,
    attached: bool,
) -> Fixture {
    let coverage = if stats.limit_hit().is_some()
        || attached
        || !sysdhardener_observer::KNOWN_UNDELIVERED_SYSCALLS.is_empty()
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
    .with_known_gaps(
        sysdhardener_observer::KNOWN_UNDELIVERED_SYSCALLS
            .iter()
            .map(|gap| (*gap).to_owned())
            .collect(),
    )
}

pub fn analyze(
    fixture: &Fixture,
    raw_event_log_limit: usize,
    known_gaps: &[&'static str],
    context: EvidenceContext,
) -> Result<OutputSummary, sysdhardener_core::Error> {
    let visibility = ProcStatusCapabilityProbe.visibility();
    let compatibility = RestrictAddressFamilies::record();
    let host_version = sysdhardener_core::probe_host_systemd_version();
    if let Some(host) = host_version {
        tracing::info!(
            target: "sysdhardener.cli",
            host_systemd = host.major,
            "host systemd version resolved; gating directives"
        );
    }
    crate::app::analyze_observed_fixture(
        fixture,
        visibility,
        &compatibility,
        raw_event_log_limit,
        host_version,
        known_gaps,
        context,
    )
}
