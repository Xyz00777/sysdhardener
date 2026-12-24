//! Serializable audit report types, text renderer, and stdout writer.

#![allow(
    clippy::print_stdout,
    clippy::redundant_pub_crate,
    clippy::use_debug,
    reason = "audit text/JSON diagnostics are printed to stdout and use Debug formatting for structured values"
)]

use std::fmt::Write as _;

use serde::Serialize;
use sysdhardener_core::{
    EffectivePolicy, Error, ProcessOutcome, TriggerUnitInfo, UnitIdentity, UnitOrigin,
};

use crate::cli_ops::AuditArgs;
use crate::unit_runtime::{LoadedView, ViewDifference};
use crate::unit_verify::TemporaryVerification;

#[derive(Debug, Serialize)]
pub(crate) struct FragmentInfo {
    pub(crate) path: String,
    pub(crate) origin: UnitOrigin,
}

#[derive(Debug, Serialize)]
pub(crate) struct CandidateAudit {
    pub(crate) policy: EffectivePolicy,
    pub(crate) comparison: sysdhardener_core::PolicyComparison,
    pub(crate) verification: TemporaryVerification,
    pub(crate) blocked: bool,
    pub(crate) diff: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct AuditReport {
    pub(crate) unit: String,
    pub(crate) requested_unit: String,
    pub(crate) user: bool,
    pub(crate) masked: bool,
    pub(crate) missing: bool,
    pub(crate) fragments: Vec<FragmentInfo>,
    pub(crate) triggers: Vec<TriggerUnitInfo>,
    pub(crate) loaded: LoadedView,
    pub(crate) differences: Vec<ViewDifference>,
    pub(crate) policy: EffectivePolicy,
    pub(crate) identity: UnitIdentity,
    pub(crate) validation_errors: Vec<String>,
    pub(crate) implications: Vec<String>,
    pub(crate) assessments: Vec<sysdhardener_core::DirectiveAssessment>,
    pub(crate) extended_assessments: Vec<sysdhardener_core::DirectiveAssessment>,
    pub(crate) candidate: Option<CandidateAudit>,
}

fn render_triggers(report: &AuditReport, out: &mut String) {
    for trigger in &report.triggers {
        let _ = writeln!(
            out,
            "trigger_unit: {} kind={} service={} found={} masked={}",
            trigger.unit,
            trigger.kind.as_str(),
            trigger.service,
            trigger.found,
            trigger.masked
        );
        if let Some(mismatch) = &trigger.mismatch {
            let _ = writeln!(out, "  trigger_mismatch: {mismatch}");
        }
        if trigger.declared_by_service {
            let _ = writeln!(out, "  trigger_declared_by_service: true");
        }
        for fragment in &trigger.fragments {
            let _ = writeln!(out, "  trigger_fragment: {fragment}");
        }
        for setting in &trigger.settings {
            let _ = writeln!(
                out,
                "  trigger_setting: {}={} source={}",
                setting.directive, setting.value, setting.source
            );
        }
    }
}

fn render_text(report: &AuditReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "unit: {}", report.unit);
    let _ = writeln!(out, "requested_unit: {}", report.requested_unit);
    let _ = writeln!(
        out,
        "scope: {}",
        if report.user { "user" } else { "system" }
    );
    let _ = writeln!(out, "masked: {}", report.masked);
    let _ = writeln!(out, "missing: {}", report.missing);
    for fragment in &report.fragments {
        let _ = writeln!(out, "fragment: {:?} {}", fragment.origin, fragment.path);
    }
    render_triggers(report, &mut out);
    let _ = writeln!(out, "loaded_view_available: {}", report.loaded.available);
    for diff in &report.differences {
        let _ = writeln!(
            out,
            "view_difference: {} offline={:?} loaded={:?} resolution={}",
            diff.field, diff.offline, diff.loaded, diff.resolution
        );
    }
    let identity = &report.identity;
    let _ = writeln!(
        out,
        "identity: user={:?} group={:?} dynamic_user={} supplementary_groups={:?}",
        identity.user, identity.group, identity.dynamic_user, identity.supplementary_groups
    );
    for error in &report.validation_errors {
        let _ = writeln!(out, "validation_error: {error}");
    }
    for note in &report.implications {
        let _ = writeln!(out, "implication: {note}");
    }
    for assessment in report
        .assessments
        .iter()
        .chain(report.extended_assessments.iter())
    {
        let _ = writeln!(
            out,
            "assessment: {} {} status={:?} evidence={:?} current={:?} recommendation={:?}",
            assessment.id,
            assessment.directive,
            assessment.status,
            assessment.evidence,
            assessment.current,
            assessment.recommendation
        );
        for note in &assessment.notes {
            let _ = writeln!(out, "  note: {note}");
        }
    }
    if let Some(candidate) = &report.candidate {
        let _ = writeln!(out, "candidate_blocked: {}", candidate.blocked);
        let _ = writeln!(out, "candidate_weakened: {}", candidate.comparison.weakened);
        for change in &candidate.comparison.changes {
            let _ = writeln!(
                out,
                "candidate_change: {} {:?} current={:?} candidate={:?} note={}",
                change.directive, change.class, change.current, change.candidate, change.note
            );
        }
        let verification = &candidate.verification;
        let _ = writeln!(
            out,
            "verification: tool_available={} unit_valid={:?} security_error={:?} cleanup_ok={}",
            verification.tool_available,
            verification.unit_valid,
            verification.security_error,
            verification.cleanup_ok
        );
        for row in &verification.changed_rows {
            let _ = writeln!(
                out,
                "security_row_change: {} before={:?} after={:?}",
                row.name, row.before, row.after
            );
        }
        for line in &verification.verify_output {
            let _ = writeln!(out, "verify_output: {line}");
        }
    }
    out
}

pub(crate) fn print_result(args: &AuditArgs, report: &AuditReport) -> ProcessOutcome {
    if args.json {
        match serde_json::to_string_pretty(report) {
            Ok(rendered) => {
                println!("{rendered}");
                ProcessOutcome::Success
            }
            Err(error) => ProcessOutcome::ProcessingFailed(Error::Io {
                context: format!("cannot serialize audit report: {error}"),
            }),
        }
    } else if args.diff {
        if let Some(candidate) = &report.candidate {
            print!("{}", candidate.diff);
        }
        ProcessOutcome::Success
    } else {
        print!("{}", render_text(report));
        ProcessOutcome::Success
    }
}
