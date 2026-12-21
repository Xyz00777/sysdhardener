//! Experimental seccomp prototype evaluation CLI (feature-gated example).
//!
//! Never used by the production binary or recommendation pipeline.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "experimental example prints its evaluation result for VM tests"
)]

use sysdhardener_core::seccomp_prototype::{
    ArgumentFilter, FailurePolicy, FilterMode, PrototypeArchitecture, PrototypeOutcome,
    PrototypeRequest, evaluate_seccomp_prototype,
};

fn static_token(value: &str) -> &'static str {
    match value {
        "clone" => "clone",
        "clone3" => "clone3",
        "fcntl" => "fcntl",
        "ioctl" => "ioctl",
        "mmap" => "mmap",
        "mprotect" => "mprotect",
        "prctl" => "prctl",
        "seccomp" => "seccomp",
        "setns" => "setns",
        "socket" => "socket",
        "unshare" => "unshare",
        "read" => "read",
        "write" => "write",
        "exit_group" => "exit_group",
        "open" => "open",
        "openat" => "openat",
        "@privileged" => "@privileged",
        "@basic-io" => "@basic-io",
        "@system-service" => "@system-service",
        "@network-io" => "@network-io",
        "@file-system" => "@file-system",
        "@process" => "@process",
        "@signal" => "@signal",
        "@ipc" => "@ipc",
        "@mount" => "@mount",
        "@reboot" => "@reboot",
        "@module" => "@module",
        "@raw-io" => "@raw-io",
        _ => "unknown",
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "experimental example parses a tiny flag surface in one place"
)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut architecture = String::new();
    let mut mode = String::new();
    let mut syscalls: Vec<&'static str> = Vec::new();
    let mut groups: Vec<&'static str> = Vec::new();
    let mut filters: Vec<ArgumentFilter> = Vec::new();
    let mut windows: u32 = 1;
    let mut complete_window = false;
    let mut syscall_set_complete = false;
    let mut argument_decoding_complete = false;
    let mut failure = "EPERM";
    let mut index = 0;
    while index < args.len() {
        let flag = args.get(index).map_or("", String::as_str);
        let value = args.get(index + 1).map(String::as_str);
        match flag {
            "--architecture" => value.unwrap_or("").clone_into(&mut architecture),
            "--mode" => value.unwrap_or("").clone_into(&mut mode),
            "--syscalls" => {
                syscalls = value
                    .unwrap_or("")
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(static_token)
                    .collect();
            }
            "--groups" => {
                groups = value
                    .unwrap_or("")
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(static_token)
                    .collect();
            }
            "--windows" => windows = value.and_then(|v| v.parse().ok()).unwrap_or(1),
            "--complete-window" => {
                complete_window = true;
                index += 1;
                continue;
            }
            "--syscall-set-complete" => {
                syscall_set_complete = true;
                index += 1;
                continue;
            }
            "--argument-decoding-complete" => {
                argument_decoding_complete = true;
                index += 1;
                continue;
            }
            "--failure-policy" => failure = value.unwrap_or("EPERM"),
            "--argument-filter" => {
                if let Some((syscall, predicate)) = value.unwrap_or("").split_once(':') {
                    filters.push(ArgumentFilter {
                        syscall: static_token(syscall),
                        predicate: if predicate.is_empty() {
                            ""
                        } else {
                            "experimental-syscall-arg-predicate"
                        },
                    });
                }
            }
            _ => {}
        }
        index += 2;
    }
    let mode = match mode.as_str() {
        "allowlist" => FilterMode::AllowList,
        "denylist" => FilterMode::DenyList,
        _ => {
            eprintln!("error: --mode must be allowlist or denylist");
            std::process::exit(2);
        }
    };
    let failure_policy = match failure {
        "EPERM" => FailurePolicy::ErrorNumber("EPERM"),
        "ENOSYS" => FailurePolicy::ErrorNumber("ENOSYS"),
        other => {
            eprintln!("error: unsupported failure policy {other}");
            std::process::exit(2);
        }
    };
    let request = PrototypeRequest {
        architecture: PrototypeArchitecture::parse(&architecture),
        mode,
        observed_syscalls: &syscalls,
        syscall_groups: &groups,
        argument_filters: &filters,
        syscall_set_complete,
        argument_decoding_complete,
        complete_window,
        windows_evaluated: windows,
        dropped_events: 0,
        failure_policy,
    };
    match evaluate_seccomp_prototype(&request) {
        PrototypeOutcome::ExperimentalPolicy(policy) => {
            println!("label=experimental");
            println!("architecture={}", policy.architecture().as_str());
            println!("mode={}", policy.mode().as_str());
            println!("system_call_filter={}", policy.system_call_filter());
            println!(
                "system_call_architectures={}",
                policy.system_call_architectures()
            );
            println!(
                "system_call_error_number={}",
                policy.system_call_error_number()
            );
            println!("production_emittable={}", policy.is_production_emittable());
        }
        PrototypeOutcome::Refused(reason) => {
            eprintln!("refused={}", reason.as_str());
            std::process::exit(1);
        }
    }
}
