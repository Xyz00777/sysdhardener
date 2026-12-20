//! Target identity flags and execution-context assessment.

use sysdhardener_core::ProcessIdentity;

/// Parse a comma-separated supplementary-group list.
pub fn parse_groups(raw: &str) -> Result<Vec<u32>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    trimmed
        .split(',')
        .map(|part| {
            let value = part.trim();
            value
                .parse::<u32>()
                .map_err(|_| format!("invalid supplementary group id {value:?}"))
        })
        .collect()
}

/// Validate the relationship between identity flags.
pub fn validate_identity_flags(
    uid: Option<u32>,
    gid: Option<u32>,
    groups: Option<&str>,
) -> Result<(), String> {
    if uid.is_some() != gid.is_some() {
        return Err("--target-uid and --target-gid must be provided together".to_owned());
    }
    if groups.is_some() && uid.is_none() {
        return Err("--target-groups requires --target-uid and --target-gid".to_owned());
    }
    if let Some(raw) = groups {
        let _ = parse_groups(raw)?;
    }
    Ok(())
}

/// Build the explicit expected identity when the caller supplied one.
/// Supplementary groups default to `default_groups` when omitted.
pub fn expected_identity(
    uid: Option<u32>,
    gid: Option<u32>,
    groups: Option<&str>,
    default_groups: &[u32],
) -> Result<Option<ProcessIdentity>, String> {
    let (Some(uid), Some(gid)) = (uid, gid) else {
        return Ok(None);
    };
    let groups = match groups {
        Some(raw) => parse_groups(raw)?,
        None => default_groups.to_vec(),
    };
    Ok(Some(ProcessIdentity::new(uid, gid, groups)))
}

/// Assess the observed identity against the expected context. Returns
/// `(mismatch, warning)`. Root observation without an explicit context is
/// flagged as a mismatch warning.
pub fn assess_identity(
    actual: Option<&ProcessIdentity>,
    expected: Option<&ProcessIdentity>,
) -> (bool, Option<&'static str>) {
    if let Some(expected) = expected {
        let mismatch = actual != Some(expected);
        let warning = mismatch
            .then_some("target execution identity differs from the requested service context");
        return (mismatch, warning);
    }
    if actual.is_some_and(|identity| identity.uid() == 0) {
        return (
            true,
            Some(
                "target observation ran as root without an explicit --target-uid/--target-gid context; evidence may not represent the service identity",
            ),
        );
    }
    (false, None)
}

/// Log the identity warning when present.
pub fn warn_identity(
    actual: Option<&ProcessIdentity>,
    expected: Option<&ProcessIdentity>,
    mismatch: bool,
    warning: Option<&'static str>,
) {
    if let Some(warning) = warning {
        tracing::warn!(
            target: "sysdhardener.cli",
            target_uid = actual.map_or(0, ProcessIdentity::uid),
            target_gid = actual.map_or(0, ProcessIdentity::gid),
            expected_uid = expected.map_or(0, ProcessIdentity::uid),
            expected_gid = expected.map_or(0, ProcessIdentity::gid),
            identity_mismatch = mismatch,
            "{warning}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_without_context_is_flagged_as_mismatch_warning() {
        let root = ProcessIdentity::new(0, 0, vec![0]);
        let (mismatch, warning) = assess_identity(Some(&root), None);
        assert!(mismatch);
        assert!(
            warning.is_some_and(|text| text.contains("--target-uid")),
            "root observation must carry an explicit context warning"
        );
    }

    #[test]
    fn non_root_without_context_is_not_flagged() {
        let user = ProcessIdentity::new(1000, 100, vec![100]);
        assert_eq!(assess_identity(Some(&user), None), (false, None));
    }

    #[test]
    fn expected_identity_mismatch_is_detected() {
        let actual = ProcessIdentity::new(1000, 100, vec![100]);
        let expected = ProcessIdentity::new(0, 0, vec![0]);
        let (mismatch, warning) = assess_identity(Some(&actual), Some(&expected));
        assert!(mismatch);
        assert!(warning.is_some());
    }

    #[test]
    fn identity_flags_require_uid_and_gid_together() {
        assert!(validate_identity_flags(Some(1000), None, None).is_err());
        assert!(validate_identity_flags(None, Some(100), None).is_err());
        assert!(
            validate_identity_flags(None, None, Some("100,27")).is_err(),
            "groups require an explicit identity context"
        );
        assert!(validate_identity_flags(Some(1000), Some(100), Some("100, 27")).is_ok());
    }
}
