//! Non-syscall unit policy assessments (SD-01..SD-08).
//!
//! These assessments report configured policy state and manual-review needs;
//! they never select service accounts, generate MAC policies, or apply
//! changes to host units.

use serde::Serialize;

use crate::unit_assessment_extra::{
    assess_delegate, assess_keyring, assess_notify_access, assess_root_alternatives,
};
use crate::unit_policy::EffectivePolicy;

/// Assessment outcome category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentStatus {
    /// Current configuration satisfies the recommendation.
    Pass,
    /// Current configuration is weaker than a safe candidate.
    Fail,
    /// An improvement is available but not automatically applied.
    Improvement,
    /// The directive is already in a hardened state.
    AlreadyHardened,
    /// The directive does not apply to this unit.
    NotApplicable,
    /// Deployment policy or helper behavior needs human review.
    ManualReview,
}

/// Strength of the evidence behind an assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentEvidence {
    /// Effective policy was resolved from unit fragments.
    Supported,
    /// Evidence is missing or partial.
    Insufficient,
    /// Multiple fragments/views conflict and need review.
    Conflict,
    /// Assessment requires human or runtime validation.
    ManualReview,
    /// The directive is not derivable from observation or unit syntax alone.
    Unsupported,
}

/// One assessed unit directive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DirectiveAssessment {
    /// Assessment identifier/group.
    pub id: &'static str,
    /// Canonical directive or directive group.
    pub directive: &'static str,
    /// Current effective value, if configured.
    pub current: Option<String>,
    /// Assessment status.
    pub status: AssessmentStatus,
    /// Evidence strength for this assessment.
    pub evidence: AssessmentEvidence,
    /// Whether this directive can be recommended as an improvement.
    pub recommendation: Option<&'static str>,
    /// Risks, helper notes, or review requirements.
    pub notes: Vec<&'static str>,
}

fn value(policy: &EffectivePolicy, directive: &str) -> Option<String> {
    policy.get(directive).map(ToOwned::to_owned)
}

fn assess_no_new_privileges(policy: &EffectivePolicy) -> DirectiveAssessment {
    let current = value(policy, "NoNewPrivileges");
    let hard = current.as_deref() == Some("yes");
    DirectiveAssessment {
        id: "SD-01",
        directive: "NoNewPrivileges",
        current,
        status: if hard {
            AssessmentStatus::AlreadyHardened
        } else {
            AssessmentStatus::Improvement
        },
        evidence: AssessmentEvidence::Supported,
        recommendation: (!hard).then_some("NoNewPrivileges=yes"),
        notes: vec![
            "Validate setuid helpers, privilege-dependent ExecStartPre/Post commands, and root services in a test unit before deployment.",
        ],
    }
}

fn assess_identity(policy: &EffectivePolicy) -> DirectiveAssessment {
    let identity = policy.identity();
    let current = match (&identity.user, identity.dynamic_user) {
        (_, true) => Some("DynamicUser=yes".to_owned()),
        (Some(user), false) if user != "root" => Some(format!("User={user}")),
        (Some(user), false) => Some(format!("User={user}")),
        (None, false) => None,
    };
    let (status, recommendation, note) = if identity.dynamic_user {
        (
            AssessmentStatus::Pass,
            None,
            "DynamicUser=yes provides an ephemeral identity; verify persistent state uses explicit state/runtime directories.",
        )
    } else if identity
        .user
        .as_deref()
        .is_some_and(|user| user != "root" && !user.is_empty())
    {
        (
            AssessmentStatus::Pass,
            None,
            "Dedicated non-root User= is configured; verify supplementary groups and helper binaries separately.",
        )
    } else {
        (
            AssessmentStatus::ManualReview,
            Some(
                "Use a dedicated non-root identity or DynamicUser=yes after reviewing deployment policy.",
            ),
            "Do not select a service account automatically; root/unspecified identities require operator review.",
        )
    };
    DirectiveAssessment {
        id: "SD-02",
        directive: "User/DynamicUser",
        current,
        status,
        evidence: AssessmentEvidence::ManualReview,
        recommendation,
        notes: vec![note],
    }
}

fn assess_supplementary_groups(policy: &EffectivePolicy) -> DirectiveAssessment {
    let groups = policy.identity().supplementary_groups;
    let configured = !groups.is_empty();
    DirectiveAssessment {
        id: "SD-03",
        directive: "SupplementaryGroups",
        current: configured.then(|| groups.join(" ")),
        status: if configured {
            AssessmentStatus::ManualReview
        } else {
            AssessmentStatus::AlreadyHardened
        },
        evidence: if configured {
            AssessmentEvidence::ManualReview
        } else {
            AssessmentEvidence::Supported
        },
        recommendation: None,
        notes: vec![
            "Non-empty SupplementaryGroups= is treated as intentional group access; verify every group is required.",
        ],
    }
}

fn assess_private_mounts(policy: &EffectivePolicy) -> DirectiveAssessment {
    let current = value(policy, "PrivateMounts");
    let hard = current.as_deref() == Some("yes");
    let mount_topology = policy.get("RootDirectory").is_some() || policy.get("RootImage").is_some();
    DirectiveAssessment {
        id: "SD-04",
        directive: "PrivateMounts",
        current,
        status: if hard {
            AssessmentStatus::AlreadyHardened
        } else if mount_topology {
            AssessmentStatus::ManualReview
        } else {
            AssessmentStatus::Improvement
        },
        evidence: if mount_topology {
            AssessmentEvidence::ManualReview
        } else {
            AssessmentEvidence::Supported
        },
        recommendation: (!hard && !mount_topology).then_some("PrivateMounts=yes"),
        notes: vec![
            "Mount namespace changes can affect bind mounts, RootDirectory/RootImage, and volume persistence; validate in a test unit.",
        ],
    }
}

/// Assess the SD-01..SD-08 unit policy groups from an effective policy.
#[must_use]
pub fn assess_unit_policy(policy: &EffectivePolicy) -> Vec<DirectiveAssessment> {
    vec![
        assess_no_new_privileges(policy),
        assess_identity(policy),
        assess_supplementary_groups(policy),
        assess_private_mounts(policy),
        assess_delegate(policy),
        assess_notify_access(policy),
        assess_keyring(policy),
        assess_root_alternatives(policy),
    ]
}
