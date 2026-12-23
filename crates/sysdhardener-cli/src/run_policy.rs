//! `sysdhardener policy`: profiles, approved baseline store, and drift checks.

#![allow(
    clippy::print_stdout,
    clippy::use_debug,
    reason = "policy reports are printed to stdout as text or JSON with optional fields"
)]

use std::fmt::Write as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sysdhardener_core::{
    ApprovedBaseline, DriftReport, EffectivePolicy, Error, PolicyException, PolicyProfile,
    ProcessOutcome, ProfileApplication, ProfileRefusal, apply_profile, check_drift,
};

use crate::cli_policy::{
    PolicyApplyArgs, PolicyApproveArgs, PolicyArgs, PolicyCommand, PolicyDriftArgs,
};
use crate::fixture_runner::analyze_fixture_path;

fn now_ms(explicit: Option<i64>) -> i64 {
    explicit.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| {
                i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
            })
    })
}

fn invalid(context: impl Into<String>) -> ProcessOutcome {
    ProcessOutcome::InvalidInput(Error::Io {
        context: context.into(),
    })
}

fn processing(context: impl Into<String>) -> ProcessOutcome {
    ProcessOutcome::ProcessingFailed(Error::Io {
        context: context.into(),
    })
}

fn load_policy(path: &Path) -> Result<EffectivePolicy, ProcessOutcome> {
    let resolved = crate::run_audit::explicit_unit(path)?;
    resolved.effective_policy().map_err(|error| {
        invalid(format!(
            "unit parse error in {}:{}: {}",
            error.source, error.line, error.reason
        ))
    })
}

fn load_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, ProcessOutcome> {
    let bytes = std::fs::read(path)
        .map_err(|error| invalid(format!("cannot read {}: {error}", path.display())))?;
    serde_json::from_slice(&bytes)
        .map_err(|error| invalid(format!("invalid JSON in {}: {error}", path.display())))
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), ProcessOutcome> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| processing(format!("cannot serialize baseline: {error}")))?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)
            .map_err(|error| processing(format!("cannot create baseline dir: {error}")))?;
    }
    let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
    std::fs::write(&temporary, &bytes)
        .map_err(|error| processing(format!("cannot write baseline: {error}")))?;
    std::fs::rename(&temporary, path)
        .map_err(|error| processing(format!("cannot replace baseline: {error}")))
}

#[derive(Debug, Serialize)]
struct PolicyApplyOutput {
    profile: &'static str,
    refusal: Option<ProfileRefusal>,
    expired_exceptions: Vec<String>,
    current: EffectivePolicy,
    candidate: Option<EffectivePolicy>,
    changes: Vec<sysdhardener_core::PolicyChange>,
    blocked: bool,
}

fn run_apply(args: &PolicyApplyArgs) -> ProcessOutcome {
    let Some(profile) = PolicyProfile::parse(&args.profile) else {
        return processing(format!("unknown profile {}", args.profile));
    };
    let current = match load_policy(&args.unit_file) {
        Ok(policy) => policy,
        Err(outcome) => return outcome,
    };
    let exceptions: Vec<PolicyException> = match args.exceptions.as_deref() {
        Some(path) => match load_json(path) {
            Ok(value) => value,
            Err(outcome) => return outcome,
        },
        None => Vec::new(),
    };
    let summary = match analyze_fixture_path(&args.fixture, args.target_systemd_version, 10) {
        Ok(summary) => summary,
        Err(outcome) => return outcome,
    };
    let sufficient = summary.actionability.is_actionable() && summary.concise.has_settings();
    let application: ProfileApplication = apply_profile(
        profile,
        &current,
        &exceptions,
        sufficient,
        now_ms(args.now_unix_ms),
    );
    let output = PolicyApplyOutput {
        profile: profile.as_str(),
        refusal: application.refusal,
        expired_exceptions: application.expired_exceptions,
        current: current.redacted(),
        candidate: application.policy.map(|policy| policy.redacted()),
        changes: application.comparison.changes,
        blocked: application.comparison.blocked,
    };
    if args.json {
        match serde_json::to_string_pretty(&output) {
            Ok(rendered) => println!("{rendered}"),
            Err(error) => return processing(format!("cannot serialize policy output: {error}")),
        }
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "profile: {}", output.profile);
        let _ = writeln!(out, "refusal: {:?}", output.refusal);
        let _ = writeln!(out, "expired_exceptions: {:?}", output.expired_exceptions);
        for change in &output.changes {
            let _ = writeln!(
                out,
                "change: {} {:?} current={:?} candidate={:?}",
                change.directive, change.class, change.current, change.candidate
            );
        }
        print!("{out}");
    }
    if output.refusal.is_some() {
        return processing(format!("policy profile refused: {:?}", output.refusal));
    }
    ProcessOutcome::Success
}

fn run_approve(args: &PolicyApproveArgs) -> ProcessOutcome {
    let policy = match load_policy(&args.unit_file) {
        Ok(policy) => policy.redacted(),
        Err(outcome) => return outcome,
    };
    let baseline = ApprovedBaseline {
        unit: args.unit.clone(),
        policy,
        approved_by: args.approved_by.clone(),
        approved_at_unix_ms: now_ms(args.now_unix_ms),
    };
    if let Err(outcome) = write_json(&args.baseline, &baseline) {
        return outcome;
    }
    if args.json {
        match serde_json::to_string_pretty(&baseline) {
            Ok(rendered) => println!("{rendered}"),
            Err(error) => return processing(format!("cannot serialize baseline: {error}")),
        }
    } else {
        println!(
            "approved baseline for {} by {} at {}",
            baseline.unit, baseline.approved_by, baseline.approved_at_unix_ms
        );
    }
    ProcessOutcome::Success
}

fn run_drift(args: &PolicyDriftArgs) -> ProcessOutcome {
    let baseline: ApprovedBaseline = match load_json(&args.baseline) {
        Ok(baseline) => baseline,
        Err(outcome) => return outcome,
    };
    let current = match load_policy(&args.unit_file) {
        Ok(policy) => policy,
        Err(outcome) => return outcome,
    };
    let exceptions: Vec<PolicyException> = match args.exceptions.as_deref() {
        Some(path) => match load_json(path) {
            Ok(value) => value,
            Err(outcome) => return outcome,
        },
        None => Vec::new(),
    };
    let report: DriftReport = check_drift(
        &baseline,
        &current.redacted(),
        &exceptions,
        now_ms(args.now_unix_ms),
    );
    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(rendered) => println!("{rendered}"),
            Err(error) => return processing(format!("cannot serialize drift report: {error}")),
        }
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "unchanged: {}", report.unchanged);
        let _ = writeln!(out, "regressed: {}", report.regressed);
        let _ = writeln!(out, "expired_exceptions: {:?}", report.expired_exceptions);
        for change in &report.comparison.changes {
            let _ = writeln!(
                out,
                "drift: {} {:?} baseline={:?} current={:?}",
                change.directive, change.class, change.current, change.candidate
            );
        }
        print!("{out}");
    }
    if report.regressed || !report.expired_exceptions.is_empty() {
        return processing("policy drift detected: regression or expired exceptions");
    }
    ProcessOutcome::Success
}

/// Run one `policy` invocation.
#[must_use]
pub fn run_policy(args: &PolicyArgs) -> ProcessOutcome {
    match &args.command {
        PolicyCommand::Apply(apply) => run_apply(apply),
        PolicyCommand::Approve(approve) => run_approve(approve),
        PolicyCommand::Drift(drift) => run_drift(drift),
    }
}
