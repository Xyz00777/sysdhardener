//! CLI argument definitions for operational commands: `doctor`, `explain`,
//! and `audit`.

use std::path::PathBuf;

/// Arguments for `sysdhardener doctor`.
#[derive(Debug, clap::Args)]
pub struct DoctorArgs {
    /// Emit the doctor report as JSON.
    #[arg(long = "json", help = "Print the doctor report as JSON.")]
    pub json: bool,

    /// Explicit target systemd major version for compatibility checks.
    #[arg(
        long = "target-systemd-version",
        value_name = "MAJOR",
        help = "Explicit target systemd major version used for compatibility gating."
    )]
    pub target_systemd_version: Option<u32>,
}

impl DoctorArgs {
    /// Validate business-level flags.
    ///
    /// # Errors
    /// Returns a usage message for an invalid version override.
    pub fn validate(&self) -> Result<(), String> {
        crate::cli::validate_target_systemd_version(self.target_systemd_version)
    }
}

/// Arguments for `sysdhardener explain`.
#[derive(Debug, clap::Args)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "clap flags map to independent output switches"
)]
pub struct ExplainArgs {
    /// Fixture envelope to explain (v1 or v2).
    #[arg(
        value_name = "FIXTURE",
        help = "Path to a fixture envelope (JSON, schema v1 or v2)."
    )]
    pub fixture: PathBuf,

    /// Emit the explanation as JSON.
    #[arg(long = "json", help = "Print the explanation as JSON.")]
    pub json: bool,

    /// Explicit target systemd major version for compatibility gating.
    #[arg(
        long = "target-systemd-version",
        value_name = "MAJOR",
        help = "Explicit target systemd major version used for compatibility gating."
    )]
    pub target_systemd_version: Option<u32>,

    /// Maximum raw events considered for trace logging (0 disables).
    #[arg(
        long = "max-trace-events",
        visible_alias = "max-raw-events",
        value_name = "N",
        default_value_t = sysdhardener_core::DEFAULT_RAW_EVENT_LOG_LIMIT,
        help = "Cap bounded raw-event logging per run (0 disables)."
    )]
    pub max_trace_events: usize,
}

impl ExplainArgs {
    /// Validate business-level flags.
    ///
    /// # Errors
    /// Returns a usage message for an invalid version override.
    pub fn validate(&self) -> Result<(), String> {
        crate::cli::validate_target_systemd_version(self.target_systemd_version)
    }
}

/// Arguments for `sysdhardener audit`.
#[derive(Debug, clap::Args)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "clap flags map to independent selection and output switches"
)]
pub struct AuditArgs {
    /// Installed unit name to resolve from system unit directories.
    #[arg(
        long = "unit",
        value_name = "NAME",
        conflicts_with = "unit_file",
        help = "Resolve and audit an installed unit by name."
    )]
    pub unit: Option<String>,

    /// Explicit unit file to audit without directory lookup.
    #[arg(
        long = "unit-file",
        value_name = "PATH",
        conflicts_with = "unit",
        help = "Audit one explicit unit file path."
    )]
    pub unit_file: Option<PathBuf>,

    /// Override unit search directories (repeatable, highest precedence first).
    #[arg(
        long = "unit-dir",
        value_name = "DIR",
        action = clap::ArgAction::Append,
        help = "Override systemd unit search directories for offline resolution."
    )]
    pub unit_dirs: Vec<PathBuf>,

    /// Optional candidate drop-in overriding the resolved unit.
    #[arg(
        long = "candidate",
        value_name = "PATH",
        help = "Candidate drop-in to compare against the current effective policy."
    )]
    pub candidate: Option<PathBuf>,

    /// Skip querying the live loaded unit view through systemctl.
    #[arg(
        long = "offline",
        help = "Do not query systemctl; report only the offline unit view."
    )]
    pub offline: bool,

    /// Resolve per-user unit search paths and query `systemctl --user`.
    #[arg(
        long = "user",
        help = "Audit per-user units using user search paths and systemctl --user."
    )]
    pub user: bool,

    /// Emit a unified diff between the current policy and candidate drop-in.
    #[arg(
        long = "diff",
        help = "Print a unified diff for --candidate instead of the audit report."
    )]
    pub diff: bool,

    /// Emit the audit report as JSON.
    #[arg(long = "json", help = "Print the audit report as JSON.")]
    pub json: bool,
}

impl AuditArgs {
    /// Validate business-level flags.
    ///
    /// # Errors
    /// Returns a usage message when neither or an empty unit selection is given.
    pub fn validate(&self) -> Result<(), String> {
        match (&self.unit, &self.unit_file) {
            (Some(name), None) if name.trim().is_empty() => {
                Err("--unit must not be empty".to_owned())
            }
            (None, None) => Err("audit requires --unit <NAME> or --unit-file <PATH>".to_owned()),
            _ => {
                if self.diff && self.candidate.is_none() {
                    Err("--diff requires --candidate <PATH>".to_owned())
                } else {
                    Ok(())
                }
            }
        }
    }
}

/// Arguments for `sysdhardener report`.
#[derive(Debug, clap::Args)]
pub struct ReportArgs {
    /// Fixture envelope to convert.
    #[arg(value_name = "FIXTURE", help = "Fixture envelope (v1 or v2).")]
    pub fixture: PathBuf,

    /// Output format.
    #[arg(
        long = "format",
        value_name = "FORMAT",
        default_value = "markdown",
        help = "Output format: markdown, html, sarif, nixos, json, or text."
    )]
    pub format: String,

    /// Service name used by the `NixOS` snippet.
    #[arg(
        long = "service",
        value_name = "NAME",
        default_value = "service",
        help = "Service attribute name for NixOS output."
    )]
    pub service: String,

    /// Explicit target systemd major version.
    #[arg(long = "target-systemd-version", value_name = "MAJOR")]
    pub target_systemd_version: Option<u32>,

    /// Maximum raw events considered for trace logging.
    #[arg(
        long = "max-trace-events",
        visible_alias = "max-raw-events",
        value_name = "N",
        default_value_t = sysdhardener_core::DEFAULT_RAW_EVENT_LOG_LIMIT
    )]
    pub max_trace_events: usize,
}

impl ReportArgs {
    /// Validate business-level flags.
    ///
    /// # Errors
    /// Returns a usage message for unsupported output formats or invalid version.
    pub fn validate(&self) -> Result<(), String> {
        crate::cli::validate_target_systemd_version(self.target_systemd_version)?;
        match self.format.as_str() {
            "markdown" | "html" | "sarif" | "nixos" | "json" | "text" => Ok(()),
            other => Err(format!(
                "unsupported report format {other:?}; expected markdown, html, sarif, nixos, json, or text"
            )),
        }
    }
}

/// Arguments for `sysdhardener history`.
#[derive(Debug, clap::Args)]
pub struct HistoryArgs {
    /// Earlier fixture snapshot.
    #[arg(value_name = "BEFORE", help = "Earlier fixture envelope.")]
    pub before: PathBuf,

    /// Later fixture snapshot.
    #[arg(value_name = "AFTER", help = "Later fixture envelope.")]
    pub after: PathBuf,

    /// Emit JSON diff.
    #[arg(long = "json", help = "Print the history diff as JSON.")]
    pub json: bool,

    /// Explicit target systemd major version.
    #[arg(long = "target-systemd-version", value_name = "MAJOR")]
    pub target_systemd_version: Option<u32>,
}

impl HistoryArgs {
    /// Validate business-level flags.
    ///
    /// # Errors
    /// Returns a usage message for an invalid version override.
    pub fn validate(&self) -> Result<(), String> {
        crate::cli::validate_target_systemd_version(self.target_systemd_version)
    }
}

/// Arguments for `sysdhardener fleet`.
#[derive(Debug, clap::Args)]
pub struct FleetArgs {
    /// Directory containing report JSON files.
    #[arg(value_name = "DIR", help = "Directory of report JSON files.")]
    pub report_dir: PathBuf,

    /// Emit JSON inventory.
    #[arg(long = "json", help = "Print the fleet inventory as JSON.")]
    pub json: bool,
}
