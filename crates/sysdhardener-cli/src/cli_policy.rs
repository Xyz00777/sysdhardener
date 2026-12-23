//! CLI arguments for policy profiles, approved baselines, and drift checks.

use std::path::PathBuf;

/// Arguments for `sysdhardener policy`.
#[derive(Debug, clap::Args)]
pub struct PolicyArgs {
    /// Policy subcommand.
    #[command(subcommand)]
    pub command: PolicyCommand,
}

/// Policy subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum PolicyCommand {
    /// Apply a profile to a unit using fixture evidence sufficiency.
    Apply(PolicyApplyArgs),
    /// Approve and persist a baseline snapshot from a unit file.
    Approve(PolicyApproveArgs),
    /// Compare a unit against a persisted approved baseline.
    Drift(PolicyDriftArgs),
}

/// Arguments for `policy apply`.
#[derive(Debug, clap::Args)]
pub struct PolicyApplyArgs {
    /// Profile name: conservative, balanced, or strict.
    #[arg(long = "profile", value_name = "NAME")]
    pub profile: String,
    /// Unit file to apply the profile against.
    #[arg(long = "unit-file", value_name = "PATH")]
    pub unit_file: PathBuf,
    /// Fixture whose evidence sufficiency must permit the profile.
    #[arg(long = "fixture", value_name = "PATH")]
    pub fixture: PathBuf,
    /// Optional JSON file containing a `PolicyException` array.
    #[arg(long = "exceptions", value_name = "PATH")]
    pub exceptions: Option<PathBuf>,
    /// Explicit target systemd major version for fixture analysis.
    #[arg(long = "target-systemd-version", value_name = "MAJOR")]
    pub target_systemd_version: Option<u32>,
    /// Deterministic current time (unix ms) for exception expiry checks.
    #[arg(long = "now-unix-ms", value_name = "MS")]
    pub now_unix_ms: Option<i64>,
    /// Emit JSON output.
    #[arg(long = "json")]
    pub json: bool,
}

impl PolicyApplyArgs {
    /// Validate profile and version flags.
    ///
    /// # Errors
    /// Returns a usage message for unknown profiles or invalid versions.
    pub fn validate(&self) -> Result<(), String> {
        crate::cli::validate_target_systemd_version(self.target_systemd_version)?;
        if sysdhardener_core::PolicyProfile::parse(&self.profile).is_none() {
            return Err(format!(
                "unknown profile {:?}; expected conservative, balanced, or strict",
                self.profile
            ));
        }
        Ok(())
    }
}

/// Arguments for `policy approve`.
#[derive(Debug, clap::Args)]
pub struct PolicyApproveArgs {
    /// Unit name for the baseline record.
    #[arg(long = "unit", value_name = "NAME")]
    pub unit: String,
    /// Unit file to snapshot.
    #[arg(long = "unit-file", value_name = "PATH")]
    pub unit_file: PathBuf,
    /// Approver identity/label.
    #[arg(long = "approved-by", value_name = "LABEL")]
    pub approved_by: String,
    /// Destination JSON path for the approved baseline.
    #[arg(long = "baseline", value_name = "PATH")]
    pub baseline: PathBuf,
    /// Deterministic approval time (unix ms).
    #[arg(long = "now-unix-ms", value_name = "MS")]
    pub now_unix_ms: Option<i64>,
    /// Emit JSON output.
    #[arg(long = "json")]
    pub json: bool,
}

impl PolicyApproveArgs {
    /// Validate required labels.
    ///
    /// # Errors
    /// Returns a usage message when unit or approver is empty.
    pub fn validate(&self) -> Result<(), String> {
        if self.unit.trim().is_empty() {
            return Err("--unit must not be empty".to_owned());
        }
        if self.approved_by.trim().is_empty() {
            return Err("--approved-by must not be empty".to_owned());
        }
        Ok(())
    }
}

/// Arguments for `policy drift`.
#[derive(Debug, clap::Args)]
pub struct PolicyDriftArgs {
    /// Persisted approved baseline JSON path.
    #[arg(long = "baseline", value_name = "PATH")]
    pub baseline: PathBuf,
    /// Current unit file to compare.
    #[arg(long = "unit-file", value_name = "PATH")]
    pub unit_file: PathBuf,
    /// Optional exceptions JSON path.
    #[arg(long = "exceptions", value_name = "PATH")]
    pub exceptions: Option<PathBuf>,
    /// Deterministic current time (unix ms).
    #[arg(long = "now-unix-ms", value_name = "MS")]
    pub now_unix_ms: Option<i64>,
    /// Emit JSON output.
    #[arg(long = "json")]
    pub json: bool,
}
