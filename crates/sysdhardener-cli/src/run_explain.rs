//! `sysdhardener explain`: per-finding evidence, uncertainty, compatibility,
//! and suppression-reason diagnostics for one fixture run.

#![allow(
    clippy::print_stdout,
    clippy::use_debug,
    reason = "explain reports are printed to stdout as text or JSON with Debug-formatted optional fields"
)]

use std::fmt::Write as _;

use serde::Serialize;
use sysdhardener_core::{
    AddressFamily, Capability, CoverageQuality, Error, EventLoss, EvidenceDomainStatus, Finding,
    LinuxCapability, ProcessOutcome, RestrictAddressFamilies, SystemdCompatibility, SystemdVersion,
    WorkloadCoverage, parse_fixture, project_detailed, run_analysis_from_fixture,
    summarize_workload,
};

use crate::cli_ops::ExplainArgs;

#[derive(Debug, Serialize)]
struct ExplainedFinding {
    directive: &'static str,
    recommended_value: Option<String>,
    recommended_capabilities: Vec<LinuxCapability>,
    recommended_families: Vec<AddressFamily>,
    advisory: bool,
    compatibility: SystemdCompatibility,
    evidence_domain: sysdhardener_core::EvidenceDomain,
    evidence_sufficient: bool,
    coverage: CoverageQuality,
    event_loss: EventLoss,
    contradiction_conditions: Vec<sysdhardener_core::ContradictionCondition>,
    source_ids: Vec<String>,
    validation: String,
    in_concise_config: bool,
    suppression_reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct ExplainReport {
    workload_coverage: WorkloadCoverage,
    target_systemd_version: Option<u32>,
    capture_kernel_version: Option<String>,
    capture_systemd_version: Option<u32>,
    capture_manager_bpf_framework: &'static str,
    actionable: bool,
    withheld_reason: Option<String>,
    evidence: Vec<EvidenceDomainStatus>,
    findings: Vec<ExplainedFinding>,
    hardening_review: Vec<crate::hardening_review::Review>,
}

fn concise_has_directive(finding: &Finding, concise_lines: &[String]) -> bool {
    concise_lines.iter().any(|line| {
        line.strip_prefix(finding.directive())
            .is_some_and(|rest| rest.starts_with('='))
    })
}

fn suppression_reason(
    finding: &Finding,
    actionable: bool,
    withheld: Option<&str>,
    in_concise: bool,
) -> Option<String> {
    if !actionable {
        return Some(format!(
            "evidence_insufficient: {}",
            withheld.unwrap_or("evidence gate withheld output")
        ));
    }
    if finding.systemd_compatibility() != SystemdCompatibility::Supported {
        return Some(format!(
            "compatibility_{}",
            finding.systemd_compatibility().as_str()
        ));
    }
    if finding.is_advisory() {
        return Some("advisory_only".to_owned());
    }
    if !in_concise {
        return Some("not_emitted: no actionable setting value".to_owned());
    }
    None
}

fn render_text(report: &ExplainReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "target_systemd_version: {:?}",
        report.target_systemd_version
    );
    let _ = writeln!(
        out,
        "capture_kernel_version: {:?}",
        report.capture_kernel_version
    );
    let _ = writeln!(
        out,
        "capture_systemd_version: {:?}",
        report.capture_systemd_version
    );
    let _ = writeln!(
        out,
        "capture_manager_bpf_framework: {}",
        report.capture_manager_bpf_framework
    );
    let _ = writeln!(out, "actionable: {}", report.actionable);
    let _ = writeln!(out, "withheld_reason: {:?}", report.withheld_reason);
    let workload = &report.workload_coverage;
    let _ = writeln!(
        out,
        "workload: scenarios={:?} missing_scenarios={:?} windows={} duration_ms={}",
        workload.scenarios,
        workload.missing_scenarios,
        workload.windows_evaluated,
        workload.duration_ms
    );
    for status in &report.evidence {
        let _ = writeln!(
            out,
            "evidence: {} state={:?} detail={}",
            status.domain().as_str(),
            status.state(),
            status.detail()
        );
    }
    for domain in &workload.domains {
        let _ = writeln!(
            out,
            "workload_domain: {} activity={:?} events={} outcomes={:?} detail={}",
            domain.domain.as_str(),
            domain.activity.as_str(),
            domain.events,
            domain.outcomes,
            domain.detail
        );
    }
    for finding in &report.findings {
        let _ = writeln!(out, "finding: {}", finding.directive);
        let _ = writeln!(
            out,
            "  value={:?} advisory={} compatibility={} domain={} sufficient={}",
            finding.recommended_value,
            finding.advisory,
            finding.compatibility.as_str(),
            finding.evidence_domain.as_str(),
            finding.evidence_sufficient
        );
        let _ = writeln!(
            out,
            "  coverage={:?} event_loss={:?} contradictions={}",
            finding.coverage,
            finding.event_loss,
            finding.contradiction_conditions.len()
        );
        let _ = writeln!(
            out,
            "  in_concise_config={} suppression_reason={:?}",
            finding.in_concise_config, finding.suppression_reason
        );
        let _ = writeln!(out, "  validation: {}", finding.validation);
        let _ = writeln!(out, "  sources: {}", finding.source_ids.join(","));
    }
    for review in &report.hardening_review {
        let _ = writeln!(out, "{review}");
    }
    out
}

/// Run one `explain` invocation.
#[must_use]
pub fn run_explain(args: &ExplainArgs) -> ProcessOutcome {
    let bytes = match crate::app::load_fixture_bytes(&args.fixture) {
        Ok(bytes) => bytes,
        Err(outcome) => return outcome,
    };
    let fixture = match parse_fixture(&bytes) {
        Ok(fixture) => fixture,
        Err(error) => return crate::app::classify_analysis_error(error),
    };
    let compatibility = RestrictAddressFamilies::record();
    let explicit = args
        .target_systemd_version
        .map(|major| SystemdVersion { major });
    let summary = match run_analysis_from_fixture(
        &fixture,
        Capability::ExpectedRoot,
        &compatibility,
        args.max_trace_events,
        explicit,
        &[],
    ) {
        Ok(summary) => summary,
        Err(error) => return crate::app::classify_analysis_error(error),
    };
    let resolved_target = fixture.resolved_target_systemd_version(args.target_systemd_version);
    let withheld = summary.actionability.withheld_reason();
    let detailed = project_detailed(&summary.findings);
    let explained: Vec<ExplainedFinding> = summary
        .findings
        .iter()
        .zip(detailed.entries())
        .map(|(finding, entry)| {
            let in_concise = concise_has_directive(finding, summary.concise.lines());
            ExplainedFinding {
                directive: finding.directive(),
                recommended_value: finding.recommended_value().map(ToOwned::to_owned),
                recommended_capabilities: finding.recommended_capabilities().to_vec(),
                recommended_families: finding.recommended_families().to_vec(),
                advisory: finding.is_advisory(),
                compatibility: finding.systemd_compatibility(),
                evidence_domain: finding.evidence_domain(),
                evidence_sufficient: finding.evidence_sufficient(),
                coverage: finding.coverage(),
                event_loss: finding.event_loss(),
                contradiction_conditions: finding.contradiction_conditions().to_vec(),
                source_ids: finding.source_ids(),
                validation: entry.validation_procedure_text().to_owned(),
                in_concise_config: in_concise,
                suppression_reason: suppression_reason(
                    finding,
                    summary.actionability.is_actionable(),
                    withheld.as_deref(),
                    in_concise,
                ),
            }
        })
        .collect();
    let report = ExplainReport {
        workload_coverage: summarize_workload(&fixture),
        target_systemd_version: resolved_target.map(|version| version.major),
        capture_kernel_version: fixture.capture_kernel_version().map(ToOwned::to_owned),
        capture_systemd_version: fixture.capture_systemd_version(),
        capture_manager_bpf_framework: crate::manager_build::label(fixture.manager_bpf_framework()),
        actionable: summary.actionability.is_actionable(),
        withheld_reason: withheld,
        evidence: summary.actionability.domains().to_vec(),
        findings: explained,
        hardening_review: crate::hardening_review::review(
            &fixture,
            resolved_target,
            summary.actionability.is_actionable(),
        ),
    };
    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(rendered) => println!("{rendered}"),
            Err(error) => {
                return ProcessOutcome::ProcessingFailed(Error::Io {
                    context: format!("cannot serialize explain report: {error}"),
                });
            }
        }
    } else {
        print!("{}", render_text(&report));
    }
    ProcessOutcome::Success
}
