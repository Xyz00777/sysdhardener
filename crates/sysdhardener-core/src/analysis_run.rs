//! Core analysis execution seam with optional seccomp derivation.

#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible helpers are private to their sibling analysis modules"
)]

use crate::analysis_evidence::{apply_actionability, assess_evidence, warn_if_withheld};
use crate::analysis_output::{project_outputs, serialize_output};
use crate::analysis_recommend::derive_candidate;
use crate::compatibility::CompatibilityRecord;
use crate::error::Error;
use crate::evidence::EvidenceContext;
use crate::finding::Finding;
use crate::fixture::Fixture;
use crate::observed_event::ObservedEvent;
use crate::ports::Capability;
use crate::projection::ConciseProjection;
use crate::recommendation::EventLoss;

use crate::analysis::{OutputSummary, aggregate_evidence, capability_events};

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::needless_pass_by_value,
    reason = "the execution seam keeps fixture, visibility, compatibility, host, gaps, context, and seccomp options explicit"
)]
pub(crate) fn run_analysis_from_fixture_with_context_and_seccomp(
    fixture: &Fixture,
    visibility: Capability,
    compatibility: &CompatibilityRecord,
    raw_event_log_limit: usize,
    host: Option<crate::systemd_version::SystemdVersion>,
    known_gaps: &[&'static str],
    context: EvidenceContext,
    seccomp: Option<&crate::SeccompOptions<'_>>,
) -> Result<OutputSummary, Error> {
    let resolved_host = fixture.resolved_target_systemd_version(host.map(|v| v.major));
    let bundle = aggregate_evidence(fixture, raw_event_log_limit)?;
    let mut finding = derive_candidate(&bundle, visibility, compatibility)?;
    finding.event_loss.truncated = fixture.truncated();
    let capability_events: Vec<ObservedEvent> = capability_events(fixture);
    let mut capability_finding = crate::finding::recommend_capability_bounding_set_finding(
        &capability_events,
        finding.coverage(),
        finding.event_loss(),
        compatibility,
    );
    // AmbientCapabilities= re-grants the capabilities the service
    // provably used; meaningful only when capability evidence exists.
    let ambient_finding = crate::finding::recommend_ambient_capabilities_finding(
        &capability_events,
        finding.coverage(),
        finding.event_loss(),
        compatibility,
    );
    let gate = |f: &mut Finding| {
        let introduced = crate::systemd_version::directive_introduced_in(f.directive());
        f.systemd_compatibility =
            crate::systemd_version::compatibility_for(resolved_host, introduced);
    };
    gate(&mut finding);
    gate(&mut capability_finding);
    let mut ambient_finding = ambient_finding;
    gate(&mut ambient_finding);
    let mut findings: Vec<Finding> = Vec::new();
    let unknown_address_family = crate::analysis_evidence::has_unknown_address_family(fixture);
    let has_address_evidence = fixture.events().iter().any(|event| {
        !matches!(
            event.address_family(),
            crate::fixture::AddressFamily::Other("capability" | "fs" | "syscall")
        )
    });
    if has_address_evidence {
        findings.push(finding.clone());
    }
    if !capability_events.is_empty() {
        findings.push(capability_finding.clone());
        findings.push(ambient_finding.clone());
    }
    let restrictions = crate::analysis_restrictions::derive_restrictions(
        fixture,
        &capability_events,
        visibility,
        finding.coverage(),
        finding.event_loss(),
        resolved_host,
    );
    findings.extend(restrictions.findings);
    let mut seccomp_state = crate::evidence::CoverageState::NotApplicable;
    if let Some(options) = seccomp {
        match crate::derive_seccomp_from_fixture(
            fixture,
            options.architecture,
            options.mode,
            options.groups,
            resolved_host.map_or(0, |version| version.major),
        ) {
            Ok(policy) => {
                seccomp_state = crate::evidence::CoverageState::Complete;
                let mut seccomp_findings =
                    crate::seccomp_findings::policy_findings(&policy, &finding, compatibility);
                for candidate in &mut seccomp_findings {
                    gate(candidate);
                }
                findings.extend(seccomp_findings);
            }
            Err(refusal) => {
                seccomp_state = crate::evidence::CoverageState::Partial;
                crate::seccomp_findings::log_refusal(&refusal);
            }
        }
    }
    let actionability = assess_evidence(
        fixture,
        &finding,
        !capability_events.is_empty() || restrictions.has_kernel_restriction,
        restrictions.has_filesystem_evidence,
        &context,
        seccomp_state,
    );
    apply_actionability(
        &actionability,
        &mut finding,
        &mut capability_finding,
        &mut ambient_finding,
        &mut findings,
    );
    warn_if_withheld(&actionability);
    let (detailed, mut concise) = project_outputs(&findings, unknown_address_family)?;
    if !actionability.is_actionable() {
        concise = ConciseProjection::empty();
    }
    let observed_pids = fixture.observed_pids();
    let observed_cgroups = fixture.observed_cgroups();
    let event_loss = EventLoss::from_observation(
        fixture.seen_events(),
        fixture.dropped_events(),
        fixture.truncated(),
    );
    let privilege_transitions =
        crate::privilege_transition::privilege_transitions(fixture.events());
    let report_bytes = serialize_output(
        &findings,
        fixture.capture_kernel_version(),
        fixture.capture_systemd_version(),
        resolved_host,
        &privilege_transitions,
        known_gaps,
        &observed_cgroups,
        &context,
        &actionability,
        event_loss,
    )?;
    Ok(OutputSummary {
        finding,
        capability_finding,
        ambient_finding,
        findings,
        detailed,
        concise,
        actionability,
        report_bytes,
        observed_pids,
        known_gaps: known_gaps.to_vec(),
        observed_cgroups,
        target_identity: context.target_identity().cloned(),
        expected_identity: context.expected_identity().cloned(),
        identity_mismatch: context.identity_mismatch(),
        identity_warning: context.identity_warning(),
        privilege_transitions,
    })
}
