//! Compatibility diagnostics for live analysis runs.

use sysdhardener_core::{Finding, SystemdCompatibility, SystemdVersion};

pub fn warn_incompatible_findings(findings: &[Finding], target_version: Option<SystemdVersion>) {
    for finding in findings {
        let compatibility = finding.systemd_compatibility();
        if compatibility.is_unsupported() {
            tracing::warn!(
                target: "sysdhardener.cli",
                directive = finding.directive(),
                target_systemd = target_version.map_or(0, |v| v.major),
                "directive skipped: resolved target systemd is older than the directive's introduced-in version"
            );
        } else if matches!(compatibility, SystemdCompatibility::Unknown) {
            tracing::warn!(
                target: "sysdhardener.cli",
                directive = finding.directive(),
                "directive withheld: unknown systemd compatibility"
            );
        }
    }
}
