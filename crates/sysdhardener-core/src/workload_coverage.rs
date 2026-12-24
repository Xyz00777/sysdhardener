//! Workload-coverage summary: which evidence domains were exercised by the
//! captured workload versus inferred absent under complete coverage.

use serde::Serialize;

use crate::capability_evidence::is_capability_event;
use crate::evidence::EvidenceDomain;
use crate::fixture::{AddressFamily, CoverageQuality, Fixture};
use crate::observed_event::ObservedEvent;
use crate::outcome_class::{ClassifiedOutcome, OutcomeCounts, classify_event_outcome};

/// How a workload exercised one evidence domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadActivity {
    /// At least one supporting event was observed.
    Exercised,
    /// No supporting event was observed and coverage is complete; absence is
    /// still provisional because the workload may not represent all behavior.
    InferredAbsent,
    /// No supporting event was observed and coverage is incomplete.
    Unknown,
    /// The domain is not represented by this fixture's event stream.
    NotApplicable,
}

impl WorkloadActivity {
    /// Stable snake-case name for text reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exercised => "exercised",
            Self::InferredAbsent => "inferred_absent",
            Self::Unknown => "unknown",
            Self::NotApplicable => "not_applicable",
        }
    }
}

/// Per-domain workload activity plus event outcome counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkloadDomainCoverage {
    /// Evidence domain being summarized.
    pub domain: EvidenceDomain,
    /// Whether the workload exercised the domain.
    pub activity: WorkloadActivity,
    /// Number of events attributable to the domain.
    pub events: usize,
    /// Separated outcome counts for the attributable events.
    pub outcomes: OutcomeCounts,
    /// Stable explanation for the activity classification.
    pub detail: &'static str,
}

/// Workload-coverage summary for one fixture envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkloadCoverage {
    /// Recorded scenarios, normalized and sorted.
    pub scenarios: Vec<String>,
    /// Required scenarios not represented in the window provenance.
    pub missing_scenarios: Vec<&'static str>,
    /// Number of pairwise non-overlapping captured windows.
    pub windows_evaluated: usize,
    /// Effective observation duration in milliseconds.
    pub duration_ms: u64,
    /// Fixture-level coverage quality.
    pub coverage: CoverageQuality,
    /// Captured event count.
    pub seen_events: u32,
    /// Reported dropped event count.
    pub dropped_events: u32,
    /// Whether a capture budget truncated the window.
    pub truncated: bool,
    /// Per-domain activity and outcomes in stable domain order.
    pub domains: Vec<WorkloadDomainCoverage>,
}

const fn address_event(event: &ObservedEvent) -> bool {
    matches!(
        event.address_family(),
        AddressFamily::Unix
            | AddressFamily::Inet
            | AddressFamily::Inet6
            | AddressFamily::Netlink
            | AddressFamily::Packet
    )
}

fn filesystem_event(event: &ObservedEvent) -> bool {
    event.address_family() == AddressFamily::Other("fs")
        || event.args().starts_with("path=")
        || event.args().contains(" path=")
}

fn syscall_event(event: &ObservedEvent) -> bool {
    event.syscall().is_some() || event.address_family() == AddressFamily::Other("syscall")
}

fn outcomes(events: &[&ObservedEvent]) -> OutcomeCounts {
    let mut counts = OutcomeCounts::default();
    for event in events {
        match classify_event_outcome(event) {
            ClassifiedOutcome::Success => counts.success += 1,
            ClassifiedOutcome::Denied => counts.denied += 1,
            ClassifiedOutcome::Failed => counts.failed += 1,
            ClassifiedOutcome::Unknown => counts.unknown += 1,
        }
    }
    counts
}

fn domain_entry(
    domain: EvidenceDomain,
    matching: &[&ObservedEvent],
    coverage: CoverageQuality,
    exercised_detail: &'static str,
    absent_detail: &'static str,
) -> WorkloadDomainCoverage {
    let count = matching.len();
    let (activity, detail) = if count > 0 {
        (WorkloadActivity::Exercised, exercised_detail)
    } else if coverage == CoverageQuality::Complete {
        (WorkloadActivity::InferredAbsent, absent_detail)
    } else {
        (
            WorkloadActivity::Unknown,
            "coverage is incomplete; absence cannot be inferred",
        )
    };
    WorkloadDomainCoverage {
        domain,
        activity,
        events: count,
        outcomes: outcomes(matching),
        detail,
    }
}

fn not_applicable(domain: EvidenceDomain, detail: &'static str) -> WorkloadDomainCoverage {
    WorkloadDomainCoverage {
        domain,
        activity: WorkloadActivity::NotApplicable,
        events: 0,
        outcomes: OutcomeCounts::default(),
        detail,
    }
}

/// Summarize workload activity and provenance for one fixture.
#[must_use]
pub fn summarize_workload(fixture: &Fixture) -> WorkloadCoverage {
    let events: Vec<&ObservedEvent> = fixture.events().iter().collect();
    let coverage = fixture.coverage();
    let address: Vec<&ObservedEvent> = events
        .iter()
        .copied()
        .filter(|event| address_event(event))
        .collect();
    let capabilities: Vec<&ObservedEvent> = events
        .iter()
        .copied()
        .filter(|event| is_capability_event(event))
        .collect();
    let filesystem: Vec<&ObservedEvent> = events
        .iter()
        .copied()
        .filter(|event| filesystem_event(event))
        .collect();
    let syscalls: Vec<&ObservedEvent> = events
        .iter()
        .copied()
        .filter(|event| syscall_event(event))
        .collect();
    let mut domains = vec![
        domain_entry(
            EvidenceDomain::AddressFamilies,
            &address,
            coverage,
            "address-family events observed in this workload",
            "no address-family events in a complete window; absence remains provisional",
        ),
        domain_entry(
            EvidenceDomain::Capabilities,
            &capabilities,
            coverage,
            "capability-relevant syscall evidence observed",
            "no capability-relevant events in a complete window; absence remains provisional",
        ),
        domain_entry(
            EvidenceDomain::Filesystem,
            &filesystem,
            coverage,
            "filesystem access evidence observed",
            "no filesystem access events in a complete window; absence remains provisional",
        ),
        domain_entry(
            EvidenceDomain::Syscalls,
            &syscalls,
            coverage,
            "structured syscall evidence observed",
            "no structured syscall events in a complete window; absence remains provisional",
        ),
    ];
    if !fixture.observed_pids().is_empty() || !fixture.observed_cgroups().is_empty() {
        domains.push(WorkloadDomainCoverage {
            domain: EvidenceDomain::ProcessTree,
            activity: WorkloadActivity::Exercised,
            events: events.len(),
            outcomes: outcomes(&events),
            detail: "live process-tree attribution (pid/cgroup) was recorded",
        });
    } else {
        domains.push(not_applicable(
            EvidenceDomain::ProcessTree,
            "fixture events carry no live process-tree attribution",
        ));
    }
    domains.push(not_applicable(
        EvidenceDomain::TargetStatus,
        "target execution status is recorded on the report, not fixture events",
    ));
    let loss = fixture.dropped_events() > 0 || fixture.truncated();
    domains.push(WorkloadDomainCoverage {
        domain: EvidenceDomain::EventLoss,
        activity: if loss {
            WorkloadActivity::Exercised
        } else {
            WorkloadActivity::InferredAbsent
        },
        events: usize::try_from(fixture.dropped_events()).unwrap_or(usize::MAX),
        outcomes: OutcomeCounts::default(),
        detail: if loss {
            "event loss or capture truncation was recorded"
        } else {
            "no dropped events or truncation reported"
        },
    });
    WorkloadCoverage {
        scenarios: fixture.scenarios(),
        missing_scenarios: fixture.missing_scenarios(),
        windows_evaluated: fixture.windows_evaluated(),
        duration_ms: fixture.duration_ms(),
        coverage,
        seen_events: fixture.seen_events(),
        dropped_events: fixture.dropped_events(),
        truncated: fixture.truncated(),
        domains,
    }
}
