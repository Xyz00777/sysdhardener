//! Explicit overrides for the automatic, evidence-gated seccomp assessment.

use sysdhardener_core::{SeccompMode, SeccompOptions};

/// Shared `--seccomp-mode` / `--seccomp-groups` flags.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct SeccompFlags {
    /// Explicit seccomp policy mode (`allow-list` or `deny-list`).
    #[arg(
        long = "seccomp-mode",
        value_name = "MODE",
        help = "Override automatic deny-list assessment: allow-list or deny-list (requires groups)."
    )]
    pub mode: Option<String>,

    /// Comma-separated systemd syscall groups (required with --seccomp-mode).
    #[arg(
        long = "seccomp-groups",
        value_name = "GROUP,...",
        help = "Comma-separated systemd syscall groups for seccomp policy derivation."
    )]
    pub groups: Option<String>,
}

/// Validated seccomp CLI selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeccompSelection {
    /// Requested mode.
    pub mode: SeccompMode,
    /// Parsed group names.
    pub groups: Vec<String>,
}

impl SeccompFlags {
    /// Validate and parse the opt-in flags.
    ///
    /// # Errors
    /// Returns a usage-error message for mismatched/invalid flags.
    pub fn selection(&self) -> Result<Option<SeccompSelection>, String> {
        match (&self.mode, &self.groups) {
            (None, None) => Ok(None),
            (None, Some(_)) => Err("--seccomp-groups requires --seccomp-mode".to_owned()),
            (Some(raw), groups) => {
                let mode = SeccompMode::parse(raw).ok_or_else(|| {
                    format!("invalid --seccomp-mode {raw:?}; expected allow-list or deny-list")
                })?;
                let raw_groups = groups.as_deref().unwrap_or("");
                let parsed: Vec<String> = raw_groups
                    .split(',')
                    .map(str::trim)
                    .filter(|group| !group.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
                if parsed.is_empty() {
                    return Err("--seccomp-groups requires at least one @group".to_owned());
                }
                Ok(Some(SeccompSelection {
                    mode,
                    groups: parsed,
                }))
            }
        }
    }

    /// Clap-business validation wrapper.
    ///
    /// # Errors
    /// Returns the same usage message as [`Self::selection`].
    pub fn validate(&self) -> Result<(), String> {
        self.selection().map(|_| ())
    }
}

impl SeccompSelection {
    /// Build core options for the resolved target systemd major version.
    #[must_use]
    pub fn options(&self, systemd_version: u32) -> SeccompOptions<'_> {
        SeccompOptions {
            mode: self.mode,
            groups: &self.groups,
            architecture: std::env::consts::ARCH,
            systemd_version,
        }
    }
}
