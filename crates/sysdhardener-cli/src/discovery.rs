//! Discover build capabilities and inspect a workload without writing any files.

use std::fmt::Write as _;
use std::path::PathBuf;

use clap::CommandFactory as _;
use serde::Serialize;
use sysdhardener_core::{
    Error, ProcessOutcome, REQUIRED_SCENARIOS, directive_registry, summarize_workload,
};

#[derive(Debug, clap::Args)]
pub struct FeaturesArgs {
    /// Print machine-readable inventory.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
pub struct CoverageArgs {
    /// Recorded fixture or merged workload.
    #[arg(long, value_name = "FILE")]
    fixture: PathBuf,
    /// Print machine-readable evidence and scenario coverage.
    #[arg(long)]
    json: bool,
}

fn print_json(value: &impl Serialize) -> ProcessOutcome {
    match serde_json::to_string_pretty(value) {
        Ok(text) => crate::cli_generate::write_stdout(format!("{text}\n").as_bytes()),
        Err(error) => ProcessOutcome::ProcessingFailed(Error::Io {
            context: format!("cannot serialize report: {error}"),
        }),
    }
}

pub fn features(args: &FeaturesArgs) -> ProcessOutcome {
    let cli = crate::cli::Cli::command();
    let commands = cli
        .get_subcommands()
        .filter(|command| !command.is_hide_set())
        .map(clap::Command::get_name)
        .collect::<Vec<_>>();
    let directives = directive_registry();
    if args.json {
        let inventory: Vec<_> = directives
            .iter()
            .map(|spec| {
                serde_json::json!({
                    "name": spec.name,
                    "since": spec.introduced_in,
                    "domain": spec.evidence_domain,
                    "advisory_only": spec.advisory_only,
                    "requires": spec.evidence_requirement,
                    "dependencies": spec.dependencies,
                    "conflicts": spec.conflicts,
                })
            })
            .collect();
        return print_json(&serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "architecture": std::env::consts::ARCH,
            "commands": commands,
            "bpf_compiled": cfg!(feature = "bpf-observe"),
            "runtime_check": "doctor",
            "directives": inventory,
            "hardening_review": crate::hardening_review::features(),
            "requires_manager_bpf_framework": crate::hardening_review::framework_settings(),
            "scenarios": REQUIRED_SCENARIOS,
        }));
    }
    let mut text = format!(
        "sysdhardener {} ({})\nCommands: {}\nRun doctor to check this host.\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH,
        commands.join(", ")
    );
    let _ = writeln!(
        text,
        "BPF loader compiled: {}\nReview only (explain): {}\nRequires manager +BPF_FRAMEWORK and separate enforcement checks: {}",
        cfg!(feature = "bpf-observe"),
        crate::hardening_review::features().join(", "),
        crate::hardening_review::framework_settings().join(", ")
    );
    for spec in directives {
        let kind = if spec.advisory_only {
            "review"
        } else {
            "gated"
        };
        let _ = writeln!(
            text,
            "{}=  systemd {}+  {}  {kind}",
            spec.name,
            spec.introduced_in,
            spec.evidence_domain.as_str()
        );
    }
    crate::cli_generate::write_stdout(text.as_bytes())
}

fn scenario_tip(name: &str) -> &'static str {
    match name {
        "startup" => "start the service and exercise initialization",
        "normal" => "run representative requests or regular jobs",
        "maintenance" => "exercise reloads, rotation or backups",
        "recovery" => "exercise safe retry and reconnection paths in staging",
        "shutdown" => "exercise graceful cleanup and flushing",
        _ => "record a representative window",
    }
}

pub fn coverage(args: &CoverageArgs) -> ProcessOutcome {
    let (summary, fixture) =
        match crate::fixture_runner::analyze_fixture_path_with_fixture(&args.fixture, None, 0) {
            Ok(result) => result,
            Err(error) => return error,
        };
    let workload = summarize_workload(&fixture);
    let evidence = &summary.actionability;
    let missing: Vec<_> = workload
        .missing_scenarios
        .iter()
        .map(|&name| (name, scenario_tip(name)))
        .collect();
    let unknown_args = fixture.events().iter().filter(|e| e.args_unknown()).count();
    let transport = fixture.bpf_collection();
    let retry = if transport.is_some_and(|c| c.kernel_dropped_records > 0) {
        Some(
            "Repeat the affected window with more observer CPU and memory headroom. Kernel records were lost; replay cannot recover them.",
        )
    } else if fixture.dropped_events() > 0 || fixture.truncated() {
        Some(
            "Check capture limits and interruptions, then recapture the affected window. Merging does not erase loss.",
        )
    } else {
        None
    };
    let unclassified = fixture
        .events()
        .iter()
        .filter(|e| e.syscall().is_none())
        .count();
    if args.json {
        return print_json(&serde_json::json!({
            "workload": workload,
            "evidence": evidence,
            "known_gaps": fixture.known_gaps(),
            "unknown_arguments": unknown_args,
            "bpf_collection": transport,
            "recapture_advice": retry,
            "missing_syscall_names": unclassified,
            "next_captures": missing,
        }));
    }
    let mut text = format!(
        "{} recorded window(s), {} events, {} dropped, truncated: {}\n\
         Events with unknown arguments: {unknown_args}; without syscall names: {unclassified}\n",
        workload.windows_evaluated,
        workload.seen_events,
        workload.dropped_events,
        workload.truncated
    );
    if let Some(counters) = transport {
        let _ = writeln!(
            text,
            "eBPF ring: {} bytes, {} records received, {} kernel records lost",
            counters.ring_bytes, counters.received_records, counters.kernel_dropped_records
        );
    }
    if let Some(advice) = retry {
        let _ = writeln!(text, "{advice}");
    }
    for name in REQUIRED_SCENARIOS {
        if workload.missing_scenarios.contains(&name) {
            let _ = writeln!(text, "{name}: missing — {}", scenario_tip(name));
        } else {
            let _ = writeln!(text, "{name}: recorded");
        }
    }
    for domain in &workload.domains {
        let _ = writeln!(
            text,
            "{}: {} ({} events)",
            domain.domain.as_str(),
            domain.activity.as_str(),
            domain.events
        );
    }
    for status in evidence.insufficient_domains() {
        let _ = writeln!(
            text,
            "Insufficient {}: {}",
            status.domain().as_str(),
            status.detail()
        );
    }
    for gap in fixture.known_gaps() {
        let _ = writeln!(text, "Gap: {}", gap.escape_default());
    }
    text.push_str(
        "Scenario labels describe recorded work, not a guarantee of lifetime coverage.\n",
    );
    crate::cli_generate::write_stdout(text.as_bytes())
}
