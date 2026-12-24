//! Unified diff rendering for effective `[Service]` policies.

use std::fmt::Write as _;

use crate::unit_policy::{EffectivePolicy, redact_directive_value};

fn canonical_lines(policy: &EffectivePolicy) -> Vec<String> {
    policy
        .entries()
        .iter()
        .map(|(directive, entry)| {
            let value = entry.value.as_deref().unwrap_or("");
            format!("{directive}={value}")
        })
        .collect::<Vec<String>>()
}

fn redacted_line(line: &str) -> String {
    line.split_once('=').map_or_else(
        || line.to_owned(),
        |(directive, value)| format!("{directive}={}", redact_directive_value(directive, value)),
    )
}

fn safe_label(unit: &str) -> String {
    unit.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn cell(table: &[Vec<usize>], row: usize, col: usize) -> usize {
    table
        .get(row)
        .and_then(|values| values.get(col))
        .copied()
        .unwrap_or(0)
}

fn lcs_table(old: &[String], new: &[String]) -> Vec<Vec<usize>> {
    let mut table = vec![vec![0_usize; new.len() + 1]; old.len() + 1];
    for i in (0..old.len()).rev() {
        for j in (0..new.len()).rev() {
            let value = if old.get(i) == new.get(j) {
                cell(&table, i + 1, j + 1) + 1
            } else {
                cell(&table, i + 1, j).max(cell(&table, i, j + 1))
            };
            if let Some(row) = table.get_mut(i) {
                if let Some(entry) = row.get_mut(j) {
                    *entry = value;
                }
            }
        }
    }
    table
}

fn diff_body(old: &[String], new: &[String]) -> Vec<String> {
    let table = lcs_table(old, new);
    let mut body = Vec::new();
    let (mut i, mut j) = (0_usize, 0_usize);
    while i < old.len() && j < new.len() {
        let old_line = old.get(i).map_or("", String::as_str);
        let new_line = new.get(j).map_or("", String::as_str);
        if old_line == new_line {
            body.push(format!(" {}", redacted_line(old_line)));
            i += 1;
            j += 1;
        } else if cell(&table, i + 1, j) >= cell(&table, i, j + 1) {
            body.push(format!("-{}", redacted_line(old_line)));
            i += 1;
        } else {
            body.push(format!("+{}", redacted_line(new_line)));
            j += 1;
        }
    }
    while let Some(line) = old.get(i) {
        body.push(format!("-{}", redacted_line(line)));
        i += 1;
    }
    while let Some(line) = new.get(j) {
        body.push(format!("+{}", redacted_line(line)));
        j += 1;
    }
    body
}

/// Render a unified diff between two effective service policies.
///
/// The diff is a review artifact only; it never applies changes to a unit.
#[must_use]
pub fn render_policy_diff(
    unit: &str,
    current: &EffectivePolicy,
    candidate: &EffectivePolicy,
) -> String {
    let old = canonical_lines(current);
    let new = canonical_lines(candidate);
    let label = safe_label(unit);
    let mut out = format!("--- a/{label}\n+++ b/{label}\n");
    if old == new {
        return out;
    }
    let _ = writeln!(out, "@@ -1,{} +1,{} @@", old.len(), new.len());
    for line in diff_body(&old, &new) {
        out.push_str(&line);
        out.push('\n');
    }
    out
}
