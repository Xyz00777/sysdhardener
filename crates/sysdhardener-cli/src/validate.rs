//! Offline comparison of a single Service fragment with independent capture windows.

mod files;
mod network;
mod policy;
mod process;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::PathBuf;

use policy::Policy;
use serde::Serialize;
use sysdhardener_core::{
    CoverageQuality, Error, EventOutcome, Fixture, InconclusiveReason, MAX_INPUT_BYTES,
    MAX_UNIT_BYTES, ObservedEvent, ProcessOutcome, parse_fixture, read_regular_file,
    read_regular_file_to_string,
};

#[derive(Debug, clap::Args)]
pub struct ValidateArgs {
    /// Candidate systemd unit or drop-in with a [Service] section.
    #[arg(long, value_name = "FILE")]
    candidate: PathBuf,
    /// Capture fixture (v1 or v2); repeat for additional windows.
    #[arg(long, required = true, value_name = "FILE")]
    fixture: Vec<PathBuf>,
    /// Write a machine-readable comparison to stdout.
    #[arg(long)]
    json: bool,
}

type Label = &'static str;

#[derive(Default, Serialize)]
struct Check {
    checked: usize,
    conflicts: usize,
    first_conflict_event: Option<usize>,
    unknown: usize,
}

#[derive(Default, Serialize)]
struct Window {
    fixture: usize,
    events: usize,
    gaps: BTreeSet<Label>,
    checks: BTreeMap<Label, Check>,
}

impl Window {
    fn record(&mut self, key: Label, event: usize, blocked: Option<bool>) {
        let check = self.checks.entry(key).or_default();
        if let Some(blocked) = blocked {
            check.checked += 1;
            if blocked {
                check.conflicts += 1;
                check.first_conflict_event.get_or_insert(event);
            }
        } else {
            check.unknown += 1;
        }
    }

    fn compare(fixture: usize, capture: &Fixture, policy: &Policy<'_>) -> Self {
        let mut result = Self {
            fixture,
            events: capture.events().len(),
            ..Self::default()
        };
        for (missing, reason) in [
            (result.events == 0, "empty capture"),
            (
                capture.coverage() != CoverageQuality::Complete,
                "incomplete coverage",
            ),
            (capture.truncated(), "truncated capture"),
            (capture.dropped_events() != 0, "dropped events"),
            (!capture.known_gaps().is_empty(), "declared evidence gaps"),
        ] {
            if missing {
                result.gaps.insert(reason);
            }
        }
        for key in policy.active() {
            result.checks.entry(key).or_default();
        }
        for (index, event) in capture.events().iter().enumerate() {
            if event.outcome() != EventOutcome::Success {
                result
                    .gaps
                    .insert("unsuccessful or unresolved events omitted");
                continue;
            }
            let call = event
                .syscall()
                .or_else(|| event.args().split_whitespace().next())
                .unwrap_or("");
            let n = index + 1;
            if let Some(filter) = &policy.filter {
                result.record("SystemCallFilter", n, filter.blocked(call));
            }
            if event.args_unknown() || token(event, "args_unknown") == Some("true") {
                result.gaps.insert("unknown arguments");
                continue;
            }
            files::compare(policy, &mut result, event, call, n);
            network::compare(policy, &mut result, event, call, n);
            process::compare(policy, &mut result, event, call, n);
        }
        if result.checks.is_empty() || result.checks.values().any(|c| c.checked == 0) {
            result
                .gaps
                .insert("no comparable events for one or more directives");
        }
        if result.checks.values().any(|c| c.unknown != 0) {
            result.gaps.insert("unresolved comparisons");
        }
        result
    }
}

fn token<'a>(event: &'a ObservedEvent, key: &str) -> Option<&'a str> {
    let mut values = event
        .args()
        .split_whitespace()
        .filter_map(|s| s.strip_prefix(key)?.strip_prefix('='));
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

#[derive(Serialize)]
struct Report {
    status: Label,
    scope: Label,
    unsupported: BTreeSet<Label>,
    fixtures: Vec<Window>,
}

impl Report {
    fn load(args: &ValidateArgs) -> Result<Self, String> {
        let text = read_regular_file_to_string(&args.candidate, MAX_UNIT_BYTES, false)
            .map_err(|e| format!("candidate: {e}"))?;
        let policy = Policy::parse(&text)?;
        let mut fixtures = Vec::new();
        for (index, path) in args.fixture.iter().enumerate() {
            let n = index + 1;
            let bytes = read_regular_file(path, MAX_INPUT_BYTES, false)
                .map_err(|e| format!("fixture {n}: {e}"))?;
            let capture = parse_fixture(&bytes).map_err(|_| format!("invalid fixture {n}"))?;
            fixtures.push(Window::compare(n, &capture, &policy));
        }
        let status = if fixtures
            .iter()
            .any(|w| w.checks.values().any(|c| c.conflicts > 0))
        {
            "conflict"
        } else if !policy.unsupported.is_empty() || fixtures.iter().any(|w| !w.gaps.is_empty()) {
            "unknown"
        } else {
            "no_observed_conflict"
        };
        Ok(Self {
            status,
            scope: "Captured successful events only; verify in staging before deployment.",
            unsupported: policy.unsupported,
            fixtures,
        })
    }

    fn write(&self, json: bool) -> std::io::Result<()> {
        let mut out = std::io::stdout().lock();
        if json {
            serde_json::to_writer_pretty(&mut out, self)?;
            return writeln!(out);
        }
        writeln!(out, "{}: {}", self.status, self.scope)?;
        for key in &self.unsupported {
            writeln!(out, "unknown: unsupported {key}")?;
        }
        for window in &self.fixtures {
            writeln!(out, "fixture {}: {} events", window.fixture, window.events)?;
            for gap in &window.gaps {
                writeln!(out, "  gap: {gap}")?;
            }
            for (key, c) in &window.checks {
                write!(
                    out,
                    "  {key}: checked={} conflicts={} unknown={}",
                    c.checked, c.conflicts, c.unknown
                )?;
                if let Some(n) = c.first_conflict_event {
                    write!(out, " first conflict at event {n}")?;
                }
                writeln!(out)?;
            }
        }
        out.flush()
    }
}

pub fn run(args: &ValidateArgs) -> ProcessOutcome {
    let report = match Report::load(args) {
        Ok(report) => report,
        Err(context) => return ProcessOutcome::InvalidInput(Error::CandidateValidation(context)),
    };
    let failure = |reason: &str| {
        ProcessOutcome::ProcessingFailed(Error::CandidateValidation(reason.to_owned()))
    };
    if report.write(args.json).is_err() {
        return failure("cannot write validation report");
    }
    match report.status {
        "conflict" => failure("candidate conflicts with captured behavior"),
        "unknown" => ProcessOutcome::Inconclusive(InconclusiveReason::InsufficientEvidence),
        _ => ProcessOutcome::Success,
    }
}
