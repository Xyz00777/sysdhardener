//! History and upgrade comparison for report findings.

#![allow(
    clippy::use_debug,
    reason = "history text output renders optional before/after values for diagnostics"
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;

use crate::finding::Finding;
use crate::report_formats::rendered_finding_value;

/// Comparison entry for one directive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingChange {
    /// Directive name.
    pub directive: String,
    /// Previous value/projection, if present.
    pub before: Option<String>,
    /// New value/projection, if present.
    pub after: Option<String>,
    /// Stable change class (`added`, `removed`, `changed`).
    pub change: &'static str,
}

/// Result of comparing two finding snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct HistoryDiff {
    /// Whether any directive changed.
    pub changed: bool,
    /// Added/removed/changed directives in deterministic order.
    pub changes: Vec<FindingChange>,
    /// Whether a previously present non-advisory directive disappeared.
    pub regressed: bool,
}

/// Compare two finding lists as report history snapshots.
#[must_use]
pub fn compare_history(before: &[Finding], after: &[Finding]) -> HistoryDiff {
    let before_map: BTreeMap<&str, Option<String>> = before
        .iter()
        .map(|finding| {
            let rendered = rendered_finding_value(finding);
            (
                finding.directive(),
                (!rendered.is_empty()).then_some(rendered),
            )
        })
        .collect();
    let after_map: BTreeMap<&str, Option<String>> = after
        .iter()
        .map(|finding| {
            let rendered = rendered_finding_value(finding);
            (
                finding.directive(),
                (!rendered.is_empty()).then_some(rendered),
            )
        })
        .collect();
    let mut directives: Vec<&str> = before_map.keys().chain(after_map.keys()).copied().collect();
    directives.sort_unstable();
    directives.dedup();
    let mut changes = Vec::new();
    let mut regressed = false;
    for directive in directives {
        let old = before_map.get(directive).cloned().flatten();
        let new = after_map.get(directive).cloned().flatten();
        if old == new {
            continue;
        }
        let change = if old.is_none() {
            "added"
        } else if new.is_none() {
            regressed = true;
            "removed"
        } else {
            "changed"
        };
        changes.push(FindingChange {
            directive: directive.to_owned(),
            before: old,
            after: new,
            change,
        });
    }
    HistoryDiff {
        changed: !changes.is_empty(),
        changes,
        regressed,
    }
}

/// Render a history diff as text.
#[must_use]
pub fn render_history_diff(diff: &HistoryDiff) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "changed: {}", diff.changed);
    let _ = writeln!(out, "regressed: {}", diff.regressed);
    for change in &diff.changes {
        let _ = writeln!(
            out,
            "{}: {} before={:?} after={:?}",
            change.change, change.directive, change.before, change.after
        );
    }
    out
}
