//! `sysdhardener report`: alternate report formats and history comparison.

#![allow(
    clippy::print_stdout,
    reason = "report and history commands print reports to stdout"
)]

use serde::Serialize;
use sysdhardener_core::{
    Error, ProcessOutcome, compare_history, render_history_diff, summarize_workload,
    to_html_with_workload, to_markdown_with_workload, to_nixos, to_sarif,
};

use crate::cli_ops::{HistoryArgs, ReportArgs};
use crate::fixture_runner::{analyze_fixture_path, analyze_fixture_path_with_fixture};

/// Run one `report` invocation.
#[must_use]
pub fn run_report(args: &ReportArgs) -> ProcessOutcome {
    let (summary, fixture) = match analyze_fixture_path_with_fixture(
        &args.fixture,
        args.target_systemd_version,
        args.max_trace_events,
    ) {
        Ok(result) => result,
        Err(outcome) => return outcome,
    };
    let workload = summarize_workload(&fixture);
    let rendered = match args.format.as_str() {
        "markdown" => to_markdown_with_workload(&summary.findings, Some(&workload)),
        "html" => to_html_with_workload(&summary.findings, Some(&workload)),
        "sarif" => to_sarif(&summary.findings),
        "nixos" => to_nixos(&args.service, &summary.findings),
        "json" => match String::from_utf8(summary.report_bytes) {
            Ok(text) => text,
            Err(error) => {
                return ProcessOutcome::ProcessingFailed(Error::Io {
                    context: format!("report bytes are not UTF-8: {error}"),
                });
            }
        },
        "text" => sysdhardener_core::render_history_diff(&compare_history(
            &summary.findings,
            &summary.findings,
        )),
        other => {
            return ProcessOutcome::ProcessingFailed(Error::Io {
                context: format!("unsupported report format {other}"),
            });
        }
    };
    println!("{rendered}");
    ProcessOutcome::Success
}

#[derive(Debug, Serialize)]
struct HistoryOutput {
    changed: bool,
    regressed: bool,
    changes: Vec<sysdhardener_core::FindingChange>,
}

/// Run one `history` invocation comparing two fixture reports.
#[must_use]
pub fn run_history(args: &HistoryArgs) -> ProcessOutcome {
    let before = match analyze_fixture_path(&args.before, args.target_systemd_version, 10) {
        Ok(summary) => summary,
        Err(outcome) => return outcome,
    };
    let after = match analyze_fixture_path(&args.after, args.target_systemd_version, 10) {
        Ok(summary) => summary,
        Err(outcome) => return outcome,
    };
    let diff = compare_history(&before.findings, &after.findings);
    if args.json {
        let output = HistoryOutput {
            changed: diff.changed,
            regressed: diff.regressed,
            changes: diff.changes,
        };
        match serde_json::to_string_pretty(&output) {
            Ok(rendered) => println!("{rendered}"),
            Err(error) => {
                return ProcessOutcome::ProcessingFailed(Error::Io {
                    context: format!("cannot serialize history diff: {error}"),
                });
            }
        }
    } else {
        print!("{}", render_history_diff(&diff));
    }
    ProcessOutcome::Success
}
