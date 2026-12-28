//! `sysdhardener audit`: offline unit resolution, loaded/offline comparison,
//! non-syscall assessments, and candidate policy weakening guard.

use std::path::{Path, PathBuf};

use sysdhardener_core::{
    EffectivePolicy, Error, ProcessOutcome, ResolvedUnit, SelectedFragment, TriggerResolution,
    UnitFragment, UnitOrigin, UnitParseError, UnitSearchPaths, assess_extended_unit_policy,
    assess_unit_policy, compare_policies, policy_implications, render_policy_diff,
    resolve_audit_unit, validate_policy,
};

use crate::audit_render::{AuditReport, CandidateAudit, FragmentInfo, print_result};
use crate::cli_ops::AuditArgs;
use crate::unit_runtime::{LoadedView, compare_views, query_loaded};
use crate::unit_verify::verify_candidate;

fn invalid_input(context: impl Into<String>) -> ProcessOutcome {
    ProcessOutcome::InvalidInput(Error::Io {
        context: context.into(),
    })
}

fn parse_error(error: &UnitParseError) -> ProcessOutcome {
    invalid_input(format!(
        "unit parse error in {}:{}: {}",
        error.source, error.line, error.reason
    ))
}

fn read_text(path: &Path, allow_symlink: bool) -> Result<String, ProcessOutcome> {
    sysdhardener_core::read_regular_file_to_string(
        path,
        sysdhardener_core::MAX_INPUT_BYTES,
        allow_symlink,
    )
    .map_err(|error| invalid_input(format!("cannot read {}: {error}", path.display())))
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "sibling policy command reuses explicit unit resolution"
)]
pub(crate) fn explicit_unit(path: &Path) -> Result<ResolvedUnit, ProcessOutcome> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| invalid_input("unit file path has no file name"))?
        .to_owned();
    let text = read_text(path, true)?;
    let mut fragments = vec![SelectedFragment {
        path: path.to_path_buf(),
        origin: UnitOrigin::UnitFile,
        text: Some(text),
    }];
    let dropin_dir = path.with_file_name(format!("{name}.d"));
    if let Ok(entries) = std::fs::read_dir(&dropin_dir) {
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|entry| entry.extension().is_some_and(|ext| ext == "conf"))
            .collect();
        paths.sort();
        for dropin in paths {
            fragments.push(SelectedFragment {
                path: dropin.clone(),
                origin: UnitOrigin::DropIn,
                text: Some(read_text(&dropin, true)?),
            });
        }
    }
    Ok(ResolvedUnit {
        name,
        fragments,
        masked: false,
        missing: false,
    })
}

fn resolve(args: &AuditArgs) -> Result<TriggerResolution, ProcessOutcome> {
    if let Some(path) = &args.unit_file {
        let explicit = explicit_unit(path)?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let paths = UnitSearchPaths::new(vec![parent]);
        return resolve_audit_unit(&explicit.name, &paths)
            .map_err(|error| invalid_input(format!("unit resolution failed: {error}")));
    }
    let name = args
        .unit
        .as_deref()
        .ok_or_else(|| invalid_input("audit requires --unit or --unit-file"))?;
    let paths = if args.unit_dirs.is_empty() {
        if args.user {
            UnitSearchPaths::user()
        } else {
            UnitSearchPaths::system()
        }
    } else {
        UnitSearchPaths::new(args.unit_dirs.clone())
    };
    let resolution = resolve_audit_unit(name, &paths)
        .map_err(|error| invalid_input(format!("unit resolution failed: {error}")))?;
    if resolution.service.missing {
        return Err(invalid_input(format!("unit {name} was not found")));
    }
    Ok(resolution)
}

fn policy_fragments(resolved: &ResolvedUnit) -> Vec<UnitFragment> {
    resolved
        .fragments
        .iter()
        .filter_map(|fragment| {
            fragment.text.as_ref().map(|text| UnitFragment {
                label: fragment
                    .path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map_or_else(|| fragment.path.display().to_string(), str::to_owned),
                text: text.clone(),
            })
        })
        .collect()
}

fn build_candidate(
    args: &AuditArgs,
    resolved: &ResolvedUnit,
    base_fragments: Vec<UnitFragment>,
    current_policy: &EffectivePolicy,
    candidate_text: Option<String>,
) -> Result<Option<CandidateAudit>, ProcessOutcome> {
    let Some(text) = candidate_text else {
        return Ok(None);
    };
    let mut fragments = base_fragments;
    let label = args
        .candidate
        .as_ref()
        .and_then(|path| path.file_name())
        .and_then(|name| name.to_str())
        .unwrap_or("candidate.conf")
        .to_owned();
    fragments.push(UnitFragment {
        label,
        text: text.clone(),
    });
    let policy = match EffectivePolicy::parse(&fragments) {
        Ok(policy) => policy,
        Err(error) => return Err(parse_error(&error)),
    };
    let comparison = compare_policies(current_policy, &policy);
    let verification = verify_candidate(&resolved.name, resolved, &text);
    let blocked = comparison.blocked
        || verification.unit_valid == Some(false)
        || !verification.tool_available
        || verification.security_error.is_some();
    let diff = render_policy_diff(
        &resolved.name,
        &current_policy.redacted(),
        &policy.redacted(),
    );
    Ok(Some(CandidateAudit {
        policy: policy.redacted(),
        comparison,
        verification,
        blocked,
        diff,
    }))
}

/// Run one `audit` invocation.
#[must_use]
pub fn run_audit(args: &AuditArgs) -> ProcessOutcome {
    let resolution = match resolve(args) {
        Ok(resolution) => resolution,
        Err(outcome) => return outcome,
    };
    let resolved = &resolution.service;
    let base_fragments = policy_fragments(resolved);
    let current_policy = match EffectivePolicy::parse(&base_fragments) {
        Ok(policy) => policy,
        Err(error) => return parse_error(&error),
    };
    let candidate_text = match args
        .candidate
        .as_deref()
        .map(|path| read_text(path, false))
        .transpose()
    {
        Ok(text) => text,
        Err(outcome) => return outcome,
    };
    let candidate = match build_candidate(
        args,
        resolved,
        base_fragments,
        &current_policy,
        candidate_text,
    ) {
        Ok(candidate) => candidate,
        Err(outcome) => return outcome,
    };
    let loaded = if args.unit_file.is_some() {
        LoadedView {
            scope: if args.user { "user" } else { "system" }.to_owned(),
            available: false,
            unavailable_reason: Some("explicit unit file; loaded view not queried".to_owned()),
            ..LoadedView::default()
        }
    } else {
        query_loaded(&resolved.name, args.offline, args.user)
    };
    let validation_errors = validate_policy(&current_policy);
    let report = AuditReport {
        unit: resolved.name.clone(),
        requested_unit: resolution.requested_unit,
        user: args.user,
        masked: resolved.masked,
        missing: resolved.missing,
        fragments: resolved
            .fragments
            .iter()
            .map(|fragment| FragmentInfo {
                path: fragment.path.display().to_string(),
                origin: fragment.origin,
            })
            .collect(),
        triggers: resolution.triggers,
        differences: compare_views(resolved, Some(&current_policy), &loaded),
        loaded,
        identity: current_policy.identity(),
        implications: policy_implications(&current_policy),
        assessments: assess_unit_policy(&current_policy),
        extended_assessments: assess_extended_unit_policy(&current_policy),
        policy: current_policy.redacted(),
        validation_errors,
        candidate,
    };
    let outcome = print_result(args, &report);
    if !outcome.is_success() {
        return outcome;
    }
    let blocked_candidate = report
        .candidate
        .as_ref()
        .is_some_and(|candidate| candidate.blocked);
    if blocked_candidate || !report.validation_errors.is_empty() {
        return ProcessOutcome::ProcessingFailed(Error::Io {
            context: if blocked_candidate {
                "audit: candidate blocked by weakening, ambiguity, invalid unit, or missing verification tool"
                    .to_owned()
            } else {
                "audit: base unit policy has invalid directive values".to_owned()
            },
        });
    }
    ProcessOutcome::Success
}
