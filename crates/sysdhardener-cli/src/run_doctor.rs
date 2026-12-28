//! `sysdhardener doctor`: environment, permission, backend, and compatibility
//! diagnostics with explicit suppression reasons.

#![allow(
    clippy::print_stdout,
    clippy::use_debug,
    reason = "doctor reports are printed to stdout as text or JSON with Debug-formatted optional fields"
)]

use std::fmt::Write as _;
use std::process::Command;

use serde::Serialize;
use sysdhardener_core::CapabilityProbe as _;
use sysdhardener_core::{
    Capability, Error, ProcStatusCapabilityProbe, ProcessOutcome, parse_effective_uid,
    probe_host_kernel_version, probe_host_systemd_version, read_proc_status,
};

use crate::cli_ops::DoctorArgs;

#[derive(Debug, Serialize)]
struct ToolStatus {
    name: &'static str,
    available: bool,
    version: Option<String>,
}

#[derive(Debug, Serialize)]
struct BackendStatus {
    ptrace_observer: bool,
    fixture_replay: bool,
    bpf_observe_compiled: bool,
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    ok: bool,
    kernel_version: Option<String>,
    effective_uid: Option<u32>,
    visibility: &'static str,
    host_systemd_version: Option<u32>,
    host_manager_bpf_framework: &'static str,
    target_systemd_version: Option<u32>,
    tools: Vec<ToolStatus>,
    missing_tools: Vec<&'static str>,
    backends: BackendStatus,
    observer_probe: crate::observer_probe::ObserverProbe,
    uncertainty: Vec<&'static str>,
    suppression_reasons: Vec<String>,
}

const fn visibility_label(capability: Capability) -> &'static str {
    match capability {
        Capability::ExpectedRoot => "expected_root",
        Capability::DegradedNonRoot => "degraded_non_root",
        _ => "unknown",
    }
}

fn probe_tool(name: &'static str) -> ToolStatus {
    let output = Command::new(name).arg("--version").output();
    match output {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout);
            ToolStatus {
                name,
                available: true,
                version: text
                    .lines()
                    .next()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .map(ToOwned::to_owned),
            }
        }
        _ => ToolStatus {
            name,
            available: false,
            version: None,
        },
    }
}

fn render_text(report: &DoctorReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "ok: {}", report.ok);
    let _ = writeln!(out, "kernel_version: {:?}", report.kernel_version);
    let _ = writeln!(out, "effective_uid: {:?}", report.effective_uid);
    let _ = writeln!(out, "visibility: {}", report.visibility);
    let _ = writeln!(
        out,
        "host_systemd_version: {:?}",
        report.host_systemd_version
    );
    let _ = writeln!(
        out,
        "host_manager_bpf_framework: {}",
        report.host_manager_bpf_framework
    );
    let _ = writeln!(
        out,
        "target_systemd_version: {:?}",
        report.target_systemd_version
    );
    for tool in &report.tools {
        let _ = writeln!(
            out,
            "tool: {} available={} version={:?}",
            tool.name, tool.available, tool.version
        );
    }
    let _ = writeln!(
        out,
        "backends: ptrace={} fixture_replay={} bpf_observe={}",
        report.backends.ptrace_observer,
        report.backends.fixture_replay,
        report.backends.bpf_observe_compiled
    );
    let probe = &report.observer_probe;
    let _ = writeln!(
        out,
        "observer_probe: {} expected=[{}] observed=[{}] known_gaps=[{}]",
        probe.status,
        probe.expected.join(", "),
        probe.observed.join(", "),
        probe.known_gaps.join(", ")
    );
    for item in &report.uncertainty {
        let _ = writeln!(out, "uncertainty: {item}");
    }
    for reason in &report.suppression_reasons {
        let _ = writeln!(out, "suppression_reason: {reason}");
    }
    out
}

fn describe_framework(
    framework: Option<bool>,
    uncertainty: &mut Vec<&'static str>,
    suppression_reasons: &mut Vec<String>,
) {
    match framework {
        Some(true) => uncertainty.push(
            "local manager reports +BPF_FRAMEWORK; kernel and cgroup enforcement remain unverified",
        ),
        Some(false) => suppression_reasons.push(
            "local manager reports -BPF_FRAMEWORK; SocketBindAllow, SocketBindDeny and RestrictNetworkInterfaces require it".to_owned(),
        ),
        None => uncertainty.push(
            "local manager BPF_FRAMEWORK build flag unknown; check systemctl --system show --property=Version,Features",
        ),
    }
}

/// Run one `doctor` invocation.
#[must_use]
pub fn run_doctor(args: &DoctorArgs) -> ProcessOutcome {
    let capability = ProcStatusCapabilityProbe.visibility();
    let effective_uid = read_proc_status("/proc/self/status")
        .ok()
        .and_then(|text| parse_effective_uid(&text).ok())
        .map(sysdhardener_core::EffectiveUid::raw);
    let (manager_version, framework) = crate::manager_build::probe();
    let host_systemd = manager_version.or_else(probe_host_systemd_version);
    let target = args
        .target_systemd_version
        .or_else(|| host_systemd.map(|version| version.major))
        .filter(|major| *major > 0);
    let tools = vec![probe_tool("systemctl"), probe_tool("systemd-analyze")];
    let missing_tools: Vec<&'static str> = tools
        .iter()
        .filter(|tool| !tool.available)
        .map(|tool| tool.name)
        .collect();
    let mut uncertainty = Vec::new();
    let mut suppression_reasons = Vec::new();
    describe_framework(framework, &mut uncertainty, &mut suppression_reasons);
    if host_systemd.is_none() {
        uncertainty.push("host systemd version could not be probed");
    }
    if target.is_none() {
        uncertainty.push("systemd compatibility target is unresolved");
        suppression_reasons.push("unknown compatibility withholds actionable output".to_owned());
    }
    if capability == Capability::DegradedNonRoot {
        uncertainty.push("non-root observation visibility is degraded");
        suppression_reasons
            .push("non-root visibility degrades effective evidence coverage".to_owned());
    } else if capability == Capability::Unknown {
        uncertainty.push("process visibility could not be determined");
        suppression_reasons.push("unknown visibility degrades effective coverage".to_owned());
    }
    if !cfg!(feature = "bpf-observe") {
        suppression_reasons.push(
            "eBPF backend is not compiled into this build (bpf-observe feature off)".to_owned(),
        );
    }
    let observer_probe = crate::observer_probe::run();
    if let Some(error) = observer_probe.error {
        uncertainty.push(error);
    }
    if !observer_probe.known_gaps.is_empty() {
        suppression_reasons.push(format!(
            "ptrace self-test gaps limit affected evidence: {}",
            observer_probe.known_gaps.join(", ")
        ));
    }
    let ok = missing_tools.is_empty() && target.is_some() && observer_probe.error.is_none();
    let report = DoctorReport {
        ok,
        kernel_version: probe_host_kernel_version(),
        effective_uid,
        visibility: visibility_label(capability),
        host_systemd_version: host_systemd.map(|version| version.major),
        host_manager_bpf_framework: crate::manager_build::label(framework),
        target_systemd_version: target,
        tools,
        missing_tools: missing_tools.clone(),
        backends: BackendStatus {
            ptrace_observer: observer_probe.error.is_none(),
            fixture_replay: true,
            bpf_observe_compiled: cfg!(feature = "bpf-observe"),
        },
        observer_probe,
        uncertainty,
        suppression_reasons,
    };
    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(rendered) => println!("{rendered}"),
            Err(error) => {
                return ProcessOutcome::ProcessingFailed(Error::Io {
                    context: format!("cannot serialize doctor report: {error}"),
                });
            }
        }
    } else {
        print!("{}", render_text(&report));
    }
    if !ok {
        let detail = if !missing_tools.is_empty() {
            format!("missing tools: {}", missing_tools.join(", "))
        } else if let Some(error) = report.observer_probe.error {
            error.to_owned()
        } else {
            "compatibility target unresolved".to_owned()
        };
        return ProcessOutcome::ProcessingFailed(Error::Io {
            context: format!("doctor prerequisites incomplete: {detail}"),
        });
    }
    ProcessOutcome::Success
}
