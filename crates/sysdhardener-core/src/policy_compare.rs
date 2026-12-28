//! Effective policy comparison and weakening guard.
//!
//! Compares two resolved `[Service]` policies without touching the host
//! manager. List directives are compared set-wise; unknown semantic changes,
//! invalid values, and weaker scalar values are classified explicitly.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use serde::Serialize;

use crate::policy_compare_rules::{list_change, scalar_rank};
use crate::unit_policy::EffectivePolicy;

pub use crate::policy_compare_rules::{policy_implications, validate_policy};

/// Classification of one changed directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeClass {
    /// Candidate is at least as protective as the current value.
    Stronger,
    /// Candidate weakens the current protection.
    Weaker,
    /// Change has no built-in ordering and needs manual review.
    Ambiguous,
    /// Candidate contains an invalid value or conflicting combination.
    Invalid,
}

/// One directive change between current and candidate policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyChange {
    /// Canonical directive name.
    pub directive: String,
    /// Current effective value, if any.
    pub current: Option<String>,
    /// Candidate effective value, if any.
    pub candidate: Option<String>,
    /// Change classification.
    pub class: ChangeClass,
    /// Stable explanation or validation note.
    pub note: &'static str,
}

/// Result of comparing current and candidate effective policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct PolicyComparison {
    /// Directive changes in deterministic directive-name order.
    pub changes: Vec<PolicyChange>,
    /// Whether any change weakens protection.
    pub weakened: bool,
    /// Whether any change needs manual review or is invalid.
    pub blocked: bool,
    /// Stable notes about implications or conflicts.
    pub notes: Vec<String>,
}

/// Compare current and candidate effective policies.
#[must_use]
pub fn compare_policies(
    current: &EffectivePolicy,
    candidate: &EffectivePolicy,
) -> PolicyComparison {
    let mut comparison = PolicyComparison::default();
    for error in validate_policy(candidate) {
        comparison.notes.push(error);
        comparison.blocked = true;
    }
    let mut directives: BTreeSet<&str> = BTreeSet::new();
    directives.extend(current.entries().keys().map(String::as_str));
    directives.extend(candidate.entries().keys().map(String::as_str));
    for directive in directives {
        let cur = current.get(directive);
        let cand = candidate.get(directive);
        if cur == cand {
            continue;
        }
        let (class, note) = if let (Some(cur_rank), Some(cand_rank)) =
            (scalar_rank(directive, cur), scalar_rank(directive, cand))
        {
            match cand_rank.cmp(&cur_rank) {
                Ordering::Greater => (ChangeClass::Stronger, "increases protection strength"),
                Ordering::Less => (ChangeClass::Weaker, "reduces protection strength"),
                Ordering::Equal => (ChangeClass::Ambiguous, "equivalent-strength value change"),
            }
        } else if let Some((class, note)) = list_change(directive, cur, cand) {
            (class, note)
        } else {
            (ChangeClass::Ambiguous, "directive change requires review")
        };
        if matches!(class, ChangeClass::Weaker | ChangeClass::Invalid) {
            comparison.weakened = true;
            comparison.blocked = true;
        } else if matches!(class, ChangeClass::Ambiguous) {
            comparison.blocked = true;
        }
        comparison.changes.push(PolicyChange {
            directive: directive.to_owned(),
            current: cur.map(|value| crate::unit_policy::redact_directive_value(directive, value)),
            candidate: cand
                .map(|value| crate::unit_policy::redact_directive_value(directive, value)),
            class,
            note,
        });
    }
    comparison.notes.extend(policy_implications(candidate));
    comparison
}
