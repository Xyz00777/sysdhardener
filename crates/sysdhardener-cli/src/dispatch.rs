//! Command dispatch and usage-error boundary for the CLI binary.

#![allow(
    clippy::redundant_pub_crate,
    reason = "sibling binary modules call crate-visible dispatch functions"
)]

#[cfg(feature = "bpf-observe")]
use crate::bpf_observe;
use crate::cli::Commands;
use crate::{
    app, cli, cli_generate, cli_merge, cli_policy, live_modes, run_audit, run_doctor, run_explain,
    run_fleet, run_policy, run_report, tracing_init,
};
use clap::Parser as _;
use std::process::ExitCode;

fn usage_error(message: &str) -> ExitCode {
    #[allow(
        clippy::print_stderr,
        reason = "usage errors are formatted as human-readable CLI messages directly on stderr"
    )]
    {
        eprintln!("usage error: {message}");
    }
    app::exit_code_for_usage_error()
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "the typed ProcessOutcome is owned by the boundary before diagnostics and exit-code projection"
)]
fn finish(outcome: sysdhardener_core::ProcessOutcome) -> ExitCode {
    app::write_stderr_diagnostics(&outcome);
    app::exit_code_for_outcome(&outcome)
}

#[allow(
    clippy::too_many_lines,
    reason = "the binary boundary keeps the full command dispatch in one match"
)]
pub(crate) fn run_command(command: &Commands) -> ExitCode {
    match command {
        Commands::AnalyzeFixture(args) => {
            if let Err(message) = args.validate() {
                return usage_error(&message);
            }
            finish(app::run_analyze_fixture(args))
        }
        Commands::Observe(args) => {
            if let Err(message) = args.validate() {
                return usage_error(&message);
            }
            finish(live_modes::run_observe(args))
        }
        Commands::Attach(args) => {
            if let Err(message) = args.validate() {
                return usage_error(&message);
            }
            finish(live_modes::run_attach(args))
        }
        #[cfg(feature = "bpf-observe")]
        Commands::BpfObserve(args) => {
            if let Err(message) = args.validate() {
                return usage_error(&message);
            }
            finish(bpf_observe::run_bpf_observe(args))
        }
        Commands::MergeFixtures(args) => finish(cli_merge::run_merge_fixtures(args)),
        Commands::Features(args) => finish(crate::discovery::features(args)),
        Commands::Coverage(args) => finish(crate::discovery::coverage(args)),
        Commands::Monitor(args) => finish(crate::monitor::run(args)),
        Commands::Validate(args) => finish(crate::validate::run(args)),
        Commands::Doctor(args) => {
            if let Err(message) = args.validate() {
                return usage_error(&message);
            }
            finish(run_doctor::run_doctor(args))
        }
        Commands::Explain(args) => {
            if let Err(message) = args.validate() {
                return usage_error(&message);
            }
            finish(run_explain::run_explain(args))
        }
        Commands::Audit(args) => {
            if let Err(message) = args.validate() {
                return usage_error(&message);
            }
            finish(run_audit::run_audit(args))
        }
        Commands::Report(args) => {
            if let Err(message) = args.validate() {
                return usage_error(&message);
            }
            finish(run_report::run_report(args))
        }
        Commands::History(args) => {
            if let Err(message) = args.validate() {
                return usage_error(&message);
            }
            finish(run_report::run_history(args))
        }
        Commands::Fleet(args) => finish(run_fleet::run_fleet(args)),
        Commands::Policy(args) => {
            let validation = match &args.command {
                cli_policy::PolicyCommand::Apply(apply) => apply.validate(),
                cli_policy::PolicyCommand::Approve(approve) => approve.validate(),
                cli_policy::PolicyCommand::Drift(_) => Ok(()),
            };
            if let Err(message) = validation {
                return usage_error(&message);
            }
            finish(run_policy::run_policy(args))
        }
        Commands::Completions(args) => finish(cli_generate::run_completions(args)),
        Commands::Man(args) => finish(cli_generate::run_man(args)),
    }
}

pub(crate) fn parse_and_run() -> ExitCode {
    let cli = cli::Cli::parse();
    let (verbosity, unknown_verbose) = match &cli.command {
        Commands::AnalyzeFixture(args) => args.verbosity(),
        Commands::Observe(args) => args.verbosity(),
        Commands::Attach(args) => args.verbosity(),
        #[cfg(feature = "bpf-observe")]
        Commands::BpfObserve(args) => args.verbosity(),
        _ => (tracing_init::Verbosity::Default, None),
    };
    let trace_file = match &cli.command {
        Commands::AnalyzeFixture(args) => args.trace_file_path(verbosity),
        Commands::Observe(args) => args.trace_file_path(verbosity),
        Commands::Attach(args) => args.trace_file_path(verbosity),
        #[cfg(feature = "bpf-observe")]
        Commands::BpfObserve(args) => args.trace_file_path(verbosity),
        _ => None,
    };
    let handle = tracing_init::install_subscriber(verbosity, trace_file.as_deref());
    tracing::info!(
        target: "sysdhardener.cli",
        filter = %handle.filter_directive,
        verbosity = ?handle.verbosity,
        trace_file = ?handle.trace_file,
        "tracing subscriber installed"
    );
    if let Some(raw) = unknown_verbose {
        tracing::warn!(
            target: "sysdhardener.cli",
            level = raw,
            "unknown --verbose level; falling back to RUST_LOG / info"
        );
    }
    if handle.fell_back_from_invalid_rust_log {
        tracing::warn!(
            target: "sysdhardener.cli",
            "RUST_LOG is set but empty or unparseable; falling back to info"
        );
    }
    run_command(&cli.command)
}
