//! Systemd version resolution and compatibility gating.
//!
//! The recommendation engine emits provisional hardening directives
//! (`RestrictAddressFamilies=`, `CapabilityBoundingSet=~CAP_X`, ...).
//! Each directive has an "introduced in" systemd version (the
//! capability map's Part 2/4 tables, SRC-01/SRC-02). The compatibility
//! target is resolved from an explicit override, fixture metadata,
//! captured host metadata, or the runtime probe, and a directive is
//! actionable only when its compatibility with that target is
//! `Supported`.
//!
//! The probe detects the host systemd version empirically: it runs
//! `systemd --version` and parses the first line. When no systemd
//! binary is reachable (e.g. a Nix dev shell), the probe returns
//! `None`; compatibility is then `Unknown`, which never authorizes
//! concise or configuration output.

use std::process::Command;

use crate::compatibility::SystemdCompatibility;

/// A parsed systemd version (`major[.minor...]`, e.g. 255).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemdVersion {
    /// The major version number (systemd versions are 255, 240, ...).
    pub major: u32,
}

impl SystemdVersion {
    /// Parse the first line of `systemd --version` output.
    ///
    /// The canonical first line is `systemd 255 (255.5-1-arch)`. The
    /// parser is deliberately strict: it reads `systemd <N>` and
    /// ignores the parenthesized detail. Returns `None` for any
    /// shape that does not match, so an unexpected host never
    /// silently fabricates a version.
    #[must_use]
    pub fn parse_version_output(first_line: &str) -> Option<Self> {
        let trimmed = first_line.trim();
        let rest = trimmed.strip_prefix("systemd")?;
        if !rest.starts_with(char::is_whitespace) {
            return None;
        }
        let rest = rest.trim_start();
        let major_str = rest
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap_or("");
        if major_str.is_empty() {
            return None;
        }
        let major: u32 = major_str.parse().ok()?;
        Some(Self { major })
    }
}

/// Whether a directive introduced in `since_version` is compatible
/// with the host.
///
/// `None` host (no systemd detected) is unresolved and therefore
/// **not supported**: unknown compatibility must never authorize output.
#[must_use]
pub const fn directive_supported(host: Option<SystemdVersion>, introduced_in_major: u32) -> bool {
    match host {
        Some(host) => host.major >= introduced_in_major,
        None => false,
    }
}

/// Classify directive compatibility without collapsing an unresolved
/// host into "supported".
#[must_use]
pub const fn compatibility_for(
    host: Option<SystemdVersion>,
    introduced_in_major: Option<u32>,
) -> SystemdCompatibility {
    match host {
        None => SystemdCompatibility::Unknown,
        Some(host) => match introduced_in_major {
            Some(introduced) if introduced > 0 && host.major >= introduced => {
                SystemdCompatibility::Supported
            }
            Some(_) => SystemdCompatibility::Unsupported,
            None => SystemdCompatibility::Unknown,
        },
    }
}

/// Classify a specific directive value against the resolved target.
///
/// Unknown directives or values, and unresolved targets, stay `Unknown` and
/// therefore never authorize output.
#[must_use]
pub fn compatibility_for_value(
    host: Option<SystemdVersion>,
    directive: &str,
    value: &str,
) -> SystemdCompatibility {
    let Some(spec) = crate::directive_registry::directive_spec(directive) else {
        return SystemdCompatibility::Unknown;
    };
    let introduced = spec.value(value).map_or(spec.introduced_in, |entry| {
        entry.introduced_in.max(spec.introduced_in)
    });
    compatibility_for(host, Some(introduced))
}

/// Probe the host kernel release string from `/proc/sys/kernel/osrelease`.
#[must_use]
pub fn probe_host_kernel_version() -> Option<String> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let trimmed = release.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Probe the host systemd version by querying `systemctl` or `systemd`.
///
/// Probes `systemctl` first (canonical tool on `$PATH` across Linux distributions),
/// then falls back to `systemd` and standard daemon paths. Returns `None` when
/// no binary is reachable or its output cannot be parsed.
#[must_use]
pub fn probe_host_systemd_version() -> Option<SystemdVersion> {
    for cmd in &[
        "systemctl",
        "/usr/bin/systemctl",
        "/bin/systemctl",
        "systemd",
        "/usr/lib/systemd/systemd",
        "/lib/systemd/systemd",
    ] {
        if let Ok(output) = Command::new(cmd).arg("--version").output() {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                if let Some(v) = text.lines().find_map(SystemdVersion::parse_version_output) {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// The systemd version that introduced a hardening directive.
///
/// The canonical metadata lives in the directive registry; this wrapper
/// preserves the original public query surface.
#[must_use]
#[allow(
    clippy::redundant_pub_crate,
    reason = "sibling modules call this crate-visible compatibility helper"
)]
pub(crate) fn directive_introduced_in(directive: &str) -> Option<u32> {
    crate::directive_registry::directive_introduced_in(directive)
}
