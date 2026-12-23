//! Derived kernel and filesystem restriction findings for one analysis run.
#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible helper is private to the core analysis module"
)]

use crate::finding::Finding;
use crate::fixture::Fixture;
use crate::observed_event::ObservedEvent;
use crate::ports::Capability;
use crate::recommendation::EventLoss;
use crate::systemd_version::{SystemdVersion, compatibility_for, directive_introduced_in};

pub(crate) struct RestrictionOutcome {
    pub(crate) findings: Vec<Finding>,
    pub(crate) has_kernel_restriction: bool,
    pub(crate) has_filesystem_evidence: bool,
}

fn gate_for_host(findings: &mut [Finding], host: Option<SystemdVersion>) {
    for finding in findings {
        finding.systemd_compatibility =
            compatibility_for(host, directive_introduced_in(finding.directive()));
    }
}

pub(crate) fn derive_restrictions(
    fixture: &Fixture,
    capability_events: &[ObservedEvent],
    visibility: Capability,
    coverage: crate::fixture::CoverageQuality,
    event_loss: EventLoss,
    host: Option<SystemdVersion>,
) -> RestrictionOutcome {
    let mut kernel_findings = crate::kernel_restrictions::derive_kernel_restrictions(
        capability_events,
        visibility,
        coverage,
        event_loss,
        host,
    );
    gate_for_host(&mut kernel_findings, host);
    let has_kernel_restriction = !kernel_findings.is_empty();
    let mut findings = kernel_findings;
    let mut process_findings = crate::process_restrictions::derive_process_restrictions(
        fixture.events(),
        visibility,
        coverage,
        event_loss,
        host,
    );
    gate_for_host(&mut process_findings, host);
    if crate::socket_correlation::has_unresolved_external_dependency(fixture.events()) {
        process_findings.retain(|finding| {
            !matches!(finding.directive(), "RestrictNamespaces" | "PrivateUsers")
        });
    }
    let has_process_restriction = !process_findings.is_empty();
    findings.extend(process_findings);
    let mut network_findings = crate::network_restrictions::derive_network_restrictions(
        fixture.events(),
        visibility,
        coverage,
        event_loss,
        host,
    );
    gate_for_host(&mut network_findings, host);
    findings.extend(network_findings);

    let fs_agg = crate::filesystem::FsAggregator::from_events(fixture.events());
    let has_filesystem_evidence = !fs_agg.events().is_empty();
    if has_filesystem_evidence {
        let mut fs_findings = crate::filesystem::derive_filesystem_findings_with_loss(
            &fs_agg, visibility, coverage, event_loss, host,
        );
        gate_for_host(&mut fs_findings, host);
        let has_restrict_fs = fs_findings
            .iter()
            .any(|finding| finding.directive() == "RestrictFileSystems");
        findings.extend(fs_findings);
        if has_restrict_fs {
            // systemd 259 fails to create its inner BPF map when
            // RestrictFileSystems= is combined with PrivateUsers=yes.
            findings.retain(|finding| finding.directive() != "PrivateUsers");
        }
    }
    RestrictionOutcome {
        findings,
        has_kernel_restriction: has_kernel_restriction || has_process_restriction,
        has_filesystem_evidence,
    }
}
