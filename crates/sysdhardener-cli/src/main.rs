//! `sysdhardener` CLI binary entry point.
//!
//! The binary is intentionally thin: it parses the CLI, installs
//! the stderr-only `tracing` subscriber, runs the typed
//! application seam, and maps the typed `ProcessOutcome` to an
//! `ExitCode`. Every domain decision lives in the library or in
//! the focused sibling modules (`cli`, `app`, `sinks_select`,
//! `outcome_map`, `tracing_init`); `main.rs` is the boundary
//! and the boundary only.
//!
//! Exit-code ownership:
//! - clap owns usage / parse errors (exit 2);
//! - the typed `ProcessOutcome` maps to 0 / 3 / 4 / 5 through
//!   [`sysdhardener_core::exit_code_to_u8`];
//! - the binary never calls `std::process::exit`; the boundary
//!   returns an `ExitCode` so the process-exit linter stays
//!   clean.

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]
// All sibling modules are reachable from `main.rs` (the binary
// entry point). They are not exposed outside the binary crate,
// so `pub(crate)` is the strictest visibility the workspace
// lints accept. The `unreachable_pub` warning is silenced at
// the bin level because the items are intentionally private
// to the binary.
#![allow(
    unreachable_pub,
    reason = "binary-crate modules and items are private to the binary by design"
)]

pub(crate) mod app;
pub(crate) mod audit_render;
#[cfg(feature = "bpf-observe")]
pub(crate) mod bpf_observe;
#[cfg(feature = "bpf-observe")]
pub(crate) mod bpf_preflight;
pub(crate) mod cli;
pub(crate) mod cli_attach;
#[cfg(feature = "bpf-observe")]
pub(crate) mod cli_bpf;
pub(crate) mod cli_generate;
pub(crate) mod cli_identity;
pub(crate) mod cli_merge;
pub(crate) mod cli_observe;
pub(crate) mod cli_ops;
pub(crate) mod cli_policy;
pub(crate) mod cli_seccomp;
pub(crate) mod compat_warn;
pub(crate) mod discovery;
pub(crate) mod dispatch;
pub(crate) mod finalize;
pub(crate) mod fixture_runner;
pub(crate) mod hardening_review;
pub(crate) mod live_capture;
pub(crate) mod live_modes;
pub(crate) mod live_outcome;
pub(crate) mod manager_build;
pub(crate) mod monitor;
pub(crate) mod observer_probe;
pub(crate) mod outcome_map;
pub(crate) mod run_audit;
pub(crate) mod run_doctor;
pub(crate) mod run_explain;
pub(crate) mod run_fleet;
pub(crate) mod run_policy;
pub(crate) mod run_report;
pub(crate) mod sinks_select;
pub(crate) mod target_status;
pub(crate) mod tracing_init;
pub(crate) mod unit_runtime;
pub(crate) mod unit_verify;
pub(crate) mod validate;

use std::process::ExitCode;

fn main() -> ExitCode {
    // Keep the disposable probe out of the public command/man-page surface.
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__observer-probe")) {
        return observer_probe::run_child();
    }
    dispatch::parse_and_run()
}
