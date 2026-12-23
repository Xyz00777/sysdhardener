//! Conservative/balanced/strict policy profiles, approved baselines,
//! expiring exceptions, and drift/regression checks.

use serde::{Deserialize, Serialize};

use crate::policy_compare::{PolicyComparison, compare_policies};
use crate::unit_policy::EffectivePolicy;

/// Built-in policy profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyProfile {
    /// Minimal baseline: privilege escalation protection only.
    Conservative,
    /// Balanced baseline adding temporary/file/kernel protections.
    Balanced,
    /// Strict baseline adding namespace, scheduling, personality, and IPC protections.
    Strict,
}

impl PolicyProfile {
    /// Parse a profile name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "conservative" => Some(Self::Conservative),
            "balanced" => Some(Self::Balanced),
            "strict" => Some(Self::Strict),
            _ => None,
        }
    }

    /// Stable profile name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Conservative => "conservative",
            Self::Balanced => "balanced",
            Self::Strict => "strict",
        }
    }

    /// Directives and values applied by this profile.
    #[must_use]
    pub const fn values(self) -> &'static [(&'static str, &'static str)] {
        const CONSERVATIVE: &[(&str, &str)] = &[("NoNewPrivileges", "yes")];
        const BALANCED: &[(&str, &str)] = &[
            ("NoNewPrivileges", "yes"),
            ("PrivateTmp", "yes"),
            ("ProtectSystem", "strict"),
            ("ProtectHome", "read-only"),
            ("ProtectKernelTunables", "yes"),
            ("ProtectKernelModules", "yes"),
            ("ProtectControlGroups", "yes"),
        ];
        const STRICT: &[(&str, &str)] = &[
            ("NoNewPrivileges", "yes"),
            ("PrivateTmp", "yes"),
            ("ProtectSystem", "strict"),
            ("ProtectHome", "yes"),
            ("ProtectKernelTunables", "yes"),
            ("ProtectKernelModules", "yes"),
            ("ProtectKernelLogs", "yes"),
            ("ProtectClock", "yes"),
            ("ProtectHostname", "yes"),
            ("ProtectControlGroups", "yes"),
            ("RestrictNamespaces", "yes"),
            ("RestrictRealtime", "yes"),
            ("RestrictSUIDSGID", "yes"),
            ("LockPersonality", "yes"),
            ("MemoryDenyWriteExecute", "yes"),
            ("PrivateDevices", "yes"),
            ("PrivateIPC", "yes"),
            ("RemoveIPC", "yes"),
        ];
        match self {
            Self::Conservative => CONSERVATIVE,
            Self::Balanced => BALANCED,
            Self::Strict => STRICT,
        }
    }
}

/// An approved baseline for one unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedBaseline {
    /// Unit name.
    pub unit: String,
    /// Approved policy snapshot.
    pub policy: EffectivePolicy,
    /// Approver identity/label.
    pub approved_by: String,
    /// Approval timestamp (unix milliseconds).
    pub approved_at_unix_ms: i64,
}

/// A time-bounded exception to a profile/baseline directive value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyException {
    /// Directive the exception applies to.
    pub directive: String,
    /// Value allowed during the exception; `None` means leave current/default.
    pub value: Option<String>,
    /// Expiry timestamp (unix milliseconds, inclusive).
    pub expires_unix_ms: i64,
    /// Reason/owner.
    pub reason: String,
}

impl PolicyException {
    /// Whether the exception is active at `now_unix_ms`.
    #[must_use]
    pub const fn is_active(&self, now_unix_ms: i64) -> bool {
        now_unix_ms <= self.expires_unix_ms
    }
}

/// Reason a profile could not be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileRefusal {
    /// Insufficient evidence: profiles never override the evidence gate.
    InsufficientEvidence,
    /// The profile candidate would weaken or ambiguously change the current policy.
    UnsafeChange,
}

/// Result of applying a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileApplication {
    /// Resulting candidate policy, when permitted.
    pub policy: Option<EffectivePolicy>,
    /// Comparison against the current policy.
    pub comparison: PolicyComparison,
    /// Expired exceptions ignored during application.
    pub expired_exceptions: Vec<String>,
    /// Refusal reason, when the profile was blocked.
    pub refusal: Option<ProfileRefusal>,
}

#[allow(
    clippy::option_option,
    reason = "the nested option distinguishes no exception from an active exception that leaves the current default"
)]
fn exception_value<'a>(
    exceptions: &'a [PolicyException],
    directive: &str,
    now: i64,
    expired: &mut Vec<String>,
) -> Option<Option<&'a str>> {
    let matching = exceptions
        .iter()
        .filter(|exception| exception.directive == directive)
        .min_by_key(|exception| exception.expires_unix_ms);
    if let Some(exception) = matching {
        if exception.is_active(now) {
            return Some(exception.value.as_deref());
        }
        expired.push(format!("{}:expired", exception.directive));
    }
    None
}

/// Apply a profile to a current policy, honoring active exceptions and
/// refusing when evidence is insufficient or the change weakens protection.
#[must_use]
pub fn apply_profile(
    profile: PolicyProfile,
    current: &EffectivePolicy,
    exceptions: &[PolicyException],
    evidence_sufficient: bool,
    now_unix_ms: i64,
) -> ProfileApplication {
    let mut candidate = current.clone();
    let mut expired = Vec::new();
    for (directive, value) in profile.values() {
        let value = exception_value(exceptions, directive, now_unix_ms, &mut expired)
            .unwrap_or(Some(*value));
        if let Some(value) = value {
            candidate = candidate.with_value(directive, Some(value), "profile");
        }
    }
    let comparison = compare_policies(current, &candidate);
    if !evidence_sufficient {
        return ProfileApplication {
            policy: None,
            comparison,
            expired_exceptions: expired,
            refusal: Some(ProfileRefusal::InsufficientEvidence),
        };
    }
    if comparison.blocked {
        return ProfileApplication {
            policy: None,
            comparison,
            expired_exceptions: expired,
            refusal: Some(ProfileRefusal::UnsafeChange),
        };
    }
    ProfileApplication {
        policy: Some(candidate),
        comparison,
        expired_exceptions: expired,
        refusal: None,
    }
}

/// Drift between an approved baseline and the current policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DriftReport {
    /// Whether the policy is unchanged from the baseline.
    pub unchanged: bool,
    /// Whether any change weakens protection.
    pub regressed: bool,
    /// Detailed comparison.
    pub comparison: PolicyComparison,
    /// Expired exceptions encountered at `now_unix_ms`.
    pub expired_exceptions: Vec<String>,
}

/// Compare an approved baseline against the current policy and exceptions.
#[must_use]
pub fn check_drift(
    baseline: &ApprovedBaseline,
    current: &EffectivePolicy,
    exceptions: &[PolicyException],
    now_unix_ms: i64,
) -> DriftReport {
    let mut expired: Vec<String> = exceptions
        .iter()
        .filter(|exception| !exception.is_active(now_unix_ms))
        .map(|exception| format!("{}:expired", exception.directive))
        .collect();
    expired.sort();
    expired.dedup();
    let comparison = compare_policies(&baseline.policy, current);
    DriftReport {
        unchanged: comparison.changes.is_empty() && expired.is_empty(),
        regressed: comparison.weakened,
        comparison,
        expired_exceptions: expired,
    }
}
