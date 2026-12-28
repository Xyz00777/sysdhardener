//! Startup availability bridge for the feature-gated `bpf-observe` command.

use sysdhardener_core::ProcessOutcome;

use crate::bpf_observe::BpfObserveArgs;

/// Run the eBPF startup preflight and return the object bytes on success.
///
/// # Errors
/// Returns a processing-failure outcome (exit 4) with stable availability codes
/// when any preflight requirement fails.
pub fn preflight_object(args: &BpfObserveArgs) -> Result<Vec<u8>, ProcessOutcome> {
    let object_bytes = std::fs::read(&args.object).ok();
    let availability =
        sysdhardener_bpf_loader::check_startup(object_bytes.as_deref(), &args.cgroup);
    tracing::info!(
        target: "sysdhardener.cli",
        available = availability.available,
        checks = ?availability.checks,
        "eBPF startup availability preflight"
    );
    if availability.available {
        return object_bytes.ok_or_else(|| {
            ProcessOutcome::ProcessingFailed(sysdhardener_core::Error::Io {
                context: "bpf unavailable: object_missing_or_unreadable".to_owned(),
            })
        });
    }
    let codes = availability
        .codes()
        .iter()
        .map(|code| code.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    Err(ProcessOutcome::ProcessingFailed(
        sysdhardener_core::Error::Io {
            context: format!("bpf unavailable: {codes}"),
        },
    ))
}
