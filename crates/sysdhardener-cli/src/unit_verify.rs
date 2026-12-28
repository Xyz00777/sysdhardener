//! Offline temporary-unit verification using `systemd-analyze` only.
//!
//! Writes disposable files under a fresh temporary directory, verifies a
//! candidate combined unit, compares security rows before/after, and removes
//! the directory. Never reloads the host manager or modifies host units.

use std::collections::BTreeMap;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use sysdhardener_core::{ResolvedUnit, UnitOrigin};

/// One parsed `systemd-analyze security` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecurityRow {
    /// Security row label.
    pub name: String,
    /// Whether the row passed (`✓`) or failed (`✗`).
    pub passed: bool,
}

/// One before/after security row change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecurityRowChange {
    /// Security row label.
    pub name: String,
    /// Status before the candidate.
    pub before: Option<bool>,
    /// Status after the candidate.
    pub after: Option<bool>,
}

/// Result of temporary candidate verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct TemporaryVerification {
    /// Whether `systemd-analyze` was available.
    pub tool_available: bool,
    /// Tool availability error, when unavailable.
    pub tool_error: Option<String>,
    /// Whether `systemd-analyze verify` accepted the combined candidate.
    pub unit_valid: Option<bool>,
    /// Bounded verify output lines.
    pub verify_output: Vec<String>,
    /// Security rows parsed from the current unit.
    pub before_rows: Vec<SecurityRow>,
    /// Security rows parsed from the candidate unit.
    pub after_rows: Vec<SecurityRow>,
    /// Security rows whose status changed or appeared.
    pub changed_rows: Vec<SecurityRowChange>,
    /// Security command error, when it failed.
    pub security_error: Option<String>,
    /// Temporary directory removal status.
    pub cleanup_ok: bool,
}

fn unique_temp_dir() -> Result<PathBuf, String> {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    for _ in 0..16 {
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "sysdhardener-audit-{}-{stamp}-{sequence}",
            std::process::id()
        ));
        match std::fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(format!("cannot create temp dir: {error}")),
        }
    }
    Err("cannot allocate a unique temporary directory".to_owned())
}

fn write_layout(
    root: &Path,
    unit_name: &str,
    resolved: &ResolvedUnit,
    candidate: Option<&str>,
) -> Result<PathBuf, String> {
    std::fs::create_dir_all(root).map_err(|error| format!("cannot create temp dir: {error}"))?;
    let unit_path = root.join(unit_name);
    let unit_text = resolved
        .fragments
        .iter()
        .find(|fragment| fragment.origin == UnitOrigin::UnitFile)
        .and_then(|fragment| fragment.text.clone())
        .unwrap_or_default();
    std::fs::write(&unit_path, unit_text)
        .map_err(|error| format!("cannot write temp unit: {error}"))?;
    let dropin_dir = root.join(format!("{unit_name}.d"));
    for fragment in &resolved.fragments {
        if fragment.origin != UnitOrigin::DropIn {
            continue;
        }
        let Some(text) = &fragment.text else {
            continue;
        };
        let Some(name) = fragment.path.file_name() else {
            continue;
        };
        std::fs::create_dir_all(&dropin_dir)
            .map_err(|error| format!("cannot create temp drop-in dir: {error}"))?;
        std::fs::write(dropin_dir.join(name), text)
            .map_err(|error| format!("cannot write temp drop-in: {error}"))?;
    }
    if let Some(text) = candidate {
        std::fs::create_dir_all(&dropin_dir)
            .map_err(|error| format!("cannot create temp drop-in dir: {error}"))?;
        std::fs::write(dropin_dir.join("zz-sysdhardener-candidate.conf"), text)
            .map_err(|error| format!("cannot write candidate drop-in: {error}"))?;
    }
    Ok(unit_path)
}

fn parse_security_rows(output: &str) -> Vec<SecurityRow> {
    let mut rows = BTreeMap::new();
    for line in output.lines() {
        let trimmed = line.trim_start();
        let (passed, rest) = if let Some(rest) = trimmed.strip_prefix('✓') {
            (true, rest)
        } else if let Some(rest) = trimmed.strip_prefix('✗') {
            (false, rest)
        } else {
            continue;
        };
        let Some(name) = rest.split_whitespace().next() else {
            continue;
        };
        rows.insert(name.to_owned(), passed);
    }
    rows.into_iter()
        .map(|(name, passed)| SecurityRow { name, passed })
        .collect()
}

fn run_security(unit_path: &Path) -> Result<Vec<SecurityRow>, String> {
    let output = Command::new("systemd-analyze")
        .args(["security", "--offline=yes", "--no-pager"])
        .arg(unit_path)
        .output()
        .map_err(|error| format!("security command failed: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "security command exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(parse_security_rows(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

fn changed_rows(before: &[SecurityRow], after: &[SecurityRow]) -> Vec<SecurityRowChange> {
    let before_map: BTreeMap<&str, bool> = before
        .iter()
        .map(|row| (row.name.as_str(), row.passed))
        .collect();
    let after_map: BTreeMap<&str, bool> = after
        .iter()
        .map(|row| (row.name.as_str(), row.passed))
        .collect();
    let mut names: Vec<&str> = before_map.keys().chain(after_map.keys()).copied().collect();
    names.sort_unstable();
    names.dedup();
    names
        .into_iter()
        .filter_map(|name| {
            let old = before_map.get(name).copied();
            let new = after_map.get(name).copied();
            (old != new).then(|| SecurityRowChange {
                name: name.to_owned(),
                before: old,
                after: new,
            })
        })
        .collect()
}

/// Verify a temporary combined unit and compare security rows before/after.
#[must_use]
pub fn verify_candidate(
    unit_name: &str,
    resolved: &ResolvedUnit,
    candidate_text: &str,
) -> TemporaryVerification {
    let available = Command::new("systemd-analyze")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    if !available {
        return TemporaryVerification {
            tool_available: false,
            tool_error: Some("systemd-analyze is unavailable".to_owned()),
            cleanup_ok: true,
            ..TemporaryVerification::default()
        };
    }
    let safe_name = Path::new(unit_name)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("audited.service");
    let root = match unique_temp_dir() {
        Ok(root) => root,
        Err(error) => {
            return TemporaryVerification {
                tool_available: true,
                tool_error: None,
                security_error: Some(error),
                cleanup_ok: true,
                ..TemporaryVerification::default()
            };
        }
    };
    let before_root = root.join("before");
    let after_root = root.join("after");
    let result = (|| {
        let before_unit = write_layout(&before_root, safe_name, resolved, None)?;
        let after_unit = write_layout(&after_root, safe_name, resolved, Some(candidate_text))?;
        let verify = Command::new("systemd-analyze")
            .arg("verify")
            .arg(&after_unit)
            .output()
            .map_err(|error| format!("verify command failed: {error}"))?;
        let mut verify_output: Vec<String> = String::from_utf8_lossy(&verify.stderr)
            .lines()
            .chain(String::from_utf8_lossy(&verify.stdout).lines())
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .take(20)
            .map(ToOwned::to_owned)
            .collect();
        verify_output.sort();
        verify_output.dedup();
        let before_rows = run_security(&before_unit)?;
        let after_rows = run_security(&after_unit)?;
        let changed = changed_rows(&before_rows, &after_rows);
        Ok::<_, String>((
            verify.status.success(),
            verify_output,
            before_rows,
            after_rows,
            changed,
        ))
    })();
    let cleanup_ok = std::fs::remove_dir_all(&root).is_ok();
    match result {
        Ok((valid, output, before, after, changed)) => TemporaryVerification {
            tool_available: true,
            tool_error: None,
            unit_valid: Some(valid),
            verify_output: output,
            before_rows: before,
            after_rows: after,
            changed_rows: changed,
            security_error: None,
            cleanup_ok,
        },
        Err(error) => TemporaryVerification {
            tool_available: true,
            tool_error: None,
            unit_valid: None,
            verify_output: Vec::new(),
            before_rows: Vec::new(),
            after_rows: Vec::new(),
            changed_rows: Vec::new(),
            security_error: Some(error),
            cleanup_ok,
        },
    }
}
