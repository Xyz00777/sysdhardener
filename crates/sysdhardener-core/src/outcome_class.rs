//! Outcome separation and executable-mapping/JIT classification.

use serde::Serialize;

use crate::fixture::{AddressFamily, EventOutcome};
use crate::observed_event::ObservedEvent;

/// Separated event outcome class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassifiedOutcome {
    /// Operation completed successfully.
    Success,
    /// Operation was explicitly denied (EPERM/EACCES).
    Denied,
    /// Operation failed for another reason.
    Failed,
    /// Outcome is unknown or interrupted.
    Unknown,
}

/// Counts by separated outcome class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct OutcomeCounts {
    /// Successful operations.
    pub success: usize,
    /// Explicitly denied operations.
    pub denied: usize,
    /// Other failed operations.
    pub failed: usize,
    /// Unknown or interrupted operations.
    pub unknown: usize,
}

/// One executable-mapping observation, including JIT mappings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExecutableMapping {
    /// Canonical syscall name.
    pub syscall: String,
    /// Executable or anonymous mapping path, when known.
    pub path: Option<String>,
    /// Whether the mapping is executable.
    pub executable: bool,
    /// Whether the mapping appears to be JIT/anonymous executable memory.
    pub jit: bool,
    /// Whether argument decoding was incomplete.
    pub incomplete_arguments: bool,
    /// Separated outcome class.
    pub outcome: ClassifiedOutcome,
}

fn token<'a>(args: &'a str, key: &str) -> Option<&'a str> {
    args.split_whitespace().find_map(|part| {
        part.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
    })
}

/// Classify one event's outcome into success, denied, failed, or unknown.
#[must_use]
pub fn classify_event_outcome(event: &ObservedEvent) -> ClassifiedOutcome {
    match event.outcome() {
        EventOutcome::Success => ClassifiedOutcome::Success,
        EventOutcome::Unknown | EventOutcome::Interrupted => ClassifiedOutcome::Unknown,
        EventOutcome::Error => {
            let args = event.args();
            let denied_token = token(args, "denied") == Some("true");
            let errno = token(args, "errno").unwrap_or("");
            if denied_token || matches!(errno, "1" | "13" | "EPERM" | "EACCES" | "eperm" | "eacces")
            {
                ClassifiedOutcome::Denied
            } else {
                ClassifiedOutcome::Failed
            }
        }
    }
}

/// Count events by separated outcome class.
#[must_use]
pub fn count_outcomes(events: &[ObservedEvent]) -> OutcomeCounts {
    let mut counts = OutcomeCounts::default();
    for event in events {
        match classify_event_outcome(event) {
            ClassifiedOutcome::Success => counts.success += 1,
            ClassifiedOutcome::Denied => counts.denied += 1,
            ClassifiedOutcome::Failed => counts.failed += 1,
            ClassifiedOutcome::Unknown => counts.unknown += 1,
        }
    }
    counts
}

fn is_mapping_syscall(syscall: &str) -> bool {
    matches!(
        syscall,
        "mmap" | "mmap2" | "mprotect" | "pkey_mprotect" | "shmat" | "execve" | "execveat"
    )
}

fn has_exec_protection(args: &str) -> bool {
    token(args, "prot").is_some_and(|prot| {
        prot.split('|')
            .any(|flag| flag.eq_ignore_ascii_case("PROT_EXEC") || flag == "4")
            || {
                let raw = prot.strip_prefix("0x").unwrap_or(prot);
                !raw.is_empty()
                    && raw.chars().all(|c| c.is_ascii_hexdigit())
                    && u64::from_str_radix(raw, 16).is_ok_and(|value| value & 4 != 0)
            }
    })
}

/// Extract executable/exec mapping observations from events.
#[must_use]
pub fn executable_mappings(events: &[ObservedEvent]) -> Vec<ExecutableMapping> {
    let mut mappings = Vec::new();
    for event in events {
        let syscall = event
            .syscall()
            .or_else(|| event.args().split_whitespace().next())
            .unwrap_or("");
        if !is_mapping_syscall(syscall) {
            continue;
        }
        let args = event.args();
        let path = token(args, "path")
            .or_else(|| token(args, "executable"))
            .map(ToOwned::to_owned);
        let incomplete = event.args_unknown()
            || (matches!(
                syscall,
                "mmap" | "mmap2" | "mprotect" | "pkey_mprotect" | "shmat"
            ) && token(args, "prot").is_none()
                && token(args, "shmflg").is_none());
        let executable = has_exec_protection(args)
            || token(args, "mapping") == Some("exec")
            || token(args, "executable") == Some("true");
        let path_text = path.as_deref().unwrap_or("");
        let jit = executable
            && (token(args, "jit") == Some("true")
                || token(args, "mapping") == Some("anon_exec")
                || path_text.contains("[anon]")
                || path_text.contains("memfd")
                || path_text.is_empty());
        mappings.push(ExecutableMapping {
            syscall: syscall.to_owned(),
            path,
            executable,
            jit,
            incomplete_arguments: incomplete,
            outcome: classify_event_outcome(event),
        });
    }
    mappings
}

/// Whether events include JIT or other executable anonymous mappings.
#[must_use]
pub fn has_jit_executable_mappings(events: &[ObservedEvent]) -> bool {
    let _ = AddressFamily::Unix;
    executable_mappings(events)
        .iter()
        .any(|mapping| mapping.jit)
}
