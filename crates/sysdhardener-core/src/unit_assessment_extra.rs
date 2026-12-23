//! Additional SD-05..SD-08 unit policy assessments.

#![allow(
    clippy::redundant_pub_crate,
    reason = "the private assessment module is crate-visible by construction"
)]

use crate::unit_assessment::{AssessmentEvidence, AssessmentStatus, DirectiveAssessment};
use crate::unit_policy::EffectivePolicy;

fn value(policy: &EffectivePolicy, directive: &str) -> Option<String> {
    policy.get(directive).map(ToOwned::to_owned)
}

pub(crate) fn assess_delegate(policy: &EffectivePolicy) -> DirectiveAssessment {
    let current = value(policy, "Delegate");
    let delegated = current.as_deref() == Some("yes");
    DirectiveAssessment {
        id: "SD-05",
        directive: "Delegate",
        current,
        status: if delegated {
            AssessmentStatus::ManualReview
        } else {
            AssessmentStatus::NotApplicable
        },
        evidence: if delegated {
            AssessmentEvidence::ManualReview
        } else {
            AssessmentEvidence::Supported
        },
        recommendation: None,
        notes: vec![
            "Delegate=yes is intentional cgroup delegation and is not a hardening defect by itself.",
        ],
    }
}

pub(crate) fn assess_notify_access(policy: &EffectivePolicy) -> DirectiveAssessment {
    let current = value(policy, "NotifyAccess");
    let broad = matches!(current.as_deref(), Some("all" | "exec"));
    DirectiveAssessment {
        id: "SD-06",
        directive: "NotifyAccess",
        current,
        status: if broad {
            AssessmentStatus::ManualReview
        } else {
            AssessmentStatus::Pass
        },
        evidence: if broad {
            AssessmentEvidence::ManualReview
        } else {
            AssessmentEvidence::Supported
        },
        recommendation: None,
        notes: vec![
            "NotifyAccess=all/exec may be required by notification helpers; confirm helper processes cannot be narrowed away.",
        ],
    }
}

pub(crate) fn assess_keyring(policy: &EffectivePolicy) -> DirectiveAssessment {
    let current = value(policy, "KeyringMode");
    let private = current.as_deref() == Some("private");
    let shared = current.as_deref() == Some("shared");
    DirectiveAssessment {
        id: "SD-07",
        directive: "KeyringMode",
        current,
        status: if private {
            AssessmentStatus::AlreadyHardened
        } else if shared {
            AssessmentStatus::ManualReview
        } else {
            AssessmentStatus::Improvement
        },
        evidence: AssessmentEvidence::Supported,
        recommendation: (!private && !shared).then_some("KeyringMode=private"),
        notes: vec![
            "KeyringMode=private isolates per-unit session keyrings; verify keyring access by helper processes.",
        ],
    }
}

pub(crate) fn assess_root_alternatives(policy: &EffectivePolicy) -> DirectiveAssessment {
    let current = policy.get("RootDirectory").map_or_else(
        || {
            policy
                .get("RootImage")
                .map(|value| format!("RootImage={value}"))
        },
        |value| Some(format!("RootDirectory={value}")),
    );
    DirectiveAssessment {
        id: "SD-08",
        directive: "RootDirectory/RootImage",
        current: current.clone(),
        status: if current.is_some() {
            AssessmentStatus::ManualReview
        } else {
            AssessmentStatus::NotApplicable
        },
        evidence: if current.is_some() {
            AssessmentEvidence::ManualReview
        } else {
            AssessmentEvidence::Unsupported
        },
        recommendation: None,
        notes: vec![
            "RootDirectory/RootImage encode deployment topology and are not derivable from syscall observation.",
        ],
    }
}
