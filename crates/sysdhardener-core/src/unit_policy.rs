//! Effective `[Service]` policy parsing for systemd units and drop-ins.
//!
//! Later fragments override earlier fragments. Assignment directives replace
//! the previous value, while list directives accumulate tokens across
//! fragments; an empty assignment resets the list or scalar to its default.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::unit_policy_tokens::{is_list_directive, split_tokens, valid_key};

/// One parsed unit/drop-in fragment in application order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitFragment {
    /// Human-readable source label (for example `10-override.conf`).
    pub label: String,
    /// Raw fragment text.
    pub text: String,
}

/// One effective directive assignment with its last contributing source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEntry {
    /// Effective value; `None` means explicitly reset to the directive default.
    pub value: Option<String>,
    /// Source label where the current value or reset came from.
    pub source: String,
}

/// Effective `[Service]` policy resolved across ordered unit fragments.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EffectivePolicy {
    entries: BTreeMap<String, PolicyEntry>,
}

/// Effective service identity directives derived from a unit policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitIdentity {
    /// Explicit `User=` value, if configured.
    pub user: Option<String>,
    /// Explicit `Group=` value, if configured.
    pub group: Option<String>,
    /// Whether `DynamicUser=yes` is configured.
    pub dynamic_user: bool,
    /// Explicit supplementary group names.
    pub supplementary_groups: Vec<String>,
}

const SENSITIVE_DIRECTIVES: &[&str] = &[
    "Environment",
    "LoadCredential",
    "LoadCredentialEncrypted",
    "SetCredential",
    "SetCredentialEncrypted",
];

/// Redact a directive value for reports/logs when it may contain secrets.
#[must_use]
pub fn redact_directive_value(directive: &str, value: &str) -> String {
    if SENSITIVE_DIRECTIVES.contains(&directive) {
        "<redacted>".to_owned()
    } else {
        value.to_owned()
    }
}

/// A malformed unit fragment or directive line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitParseError {
    /// Fragment source label.
    pub source: String,
    /// One-based line number.
    pub line: usize,
    /// Stable error reason.
    pub reason: &'static str,
}

impl EffectivePolicy {
    /// Parse ordered fragments into one effective policy.
    ///
    /// # Errors
    /// Returns [`UnitParseError`] for malformed section headers or assignment
    /// lines; unknown well-formed directives are preserved.
    pub fn parse(fragments: &[UnitFragment]) -> Result<Self, UnitParseError> {
        let mut policy = Self::default();
        for fragment in fragments {
            policy.apply_fragment(fragment)?;
        }
        Ok(policy)
    }

    fn apply_fragment(&mut self, fragment: &UnitFragment) -> Result<(), UnitParseError> {
        let mut section: Option<String> = None;
        for (index, raw_line) in fragment.text.lines().enumerate() {
            let line_no = index + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(rest) = line.strip_prefix('[') {
                let Some(name) = rest.strip_suffix(']') else {
                    return Err(UnitParseError {
                        source: fragment.label.clone(),
                        line: line_no,
                        reason: "malformed section header",
                    });
                };
                if name.trim().is_empty() {
                    return Err(UnitParseError {
                        source: fragment.label.clone(),
                        line: line_no,
                        reason: "empty section header",
                    });
                }
                section = Some(name.trim().to_owned());
                continue;
            }
            if section.is_none() {
                return Err(UnitParseError {
                    source: fragment.label.clone(),
                    line: line_no,
                    reason: "assignment outside section",
                });
            }
            let Some((raw_key, raw_value)) = line.split_once('=') else {
                return Err(UnitParseError {
                    source: fragment.label.clone(),
                    line: line_no,
                    reason: "assignment missing '='",
                });
            };
            let key = raw_key.trim();
            if !valid_key(key) {
                return Err(UnitParseError {
                    source: fragment.label.clone(),
                    line: line_no,
                    reason: "invalid directive name",
                });
            }
            if section.as_deref() != Some("Service") {
                continue;
            }
            let value = raw_value.trim();
            self.apply_assignment(key, value, &fragment.label);
        }
        Ok(())
    }

    fn apply_assignment(&mut self, key: &str, value: &str, source: &str) {
        if is_list_directive(key) {
            if value.is_empty() {
                self.entries.insert(
                    key.to_owned(),
                    PolicyEntry {
                        value: None,
                        source: source.to_owned(),
                    },
                );
                return;
            }
            let mut tokens = self
                .entries
                .get(key)
                .and_then(|entry| entry.value.as_deref())
                .map(split_tokens)
                .unwrap_or_default();
            for token in split_tokens(value) {
                if !tokens.contains(&token) {
                    tokens.push(token);
                }
            }
            self.entries.insert(
                key.to_owned(),
                PolicyEntry {
                    value: Some(tokens.join(" ")),
                    source: source.to_owned(),
                },
            );
        } else {
            self.entries.insert(
                key.to_owned(),
                PolicyEntry {
                    value: (!value.is_empty()).then(|| value.to_owned()),
                    source: source.to_owned(),
                },
            );
        }
    }

    /// Effective non-empty value of a directive.
    #[must_use]
    pub fn get(&self, directive: &str) -> Option<&str> {
        self.entries
            .get(directive)
            .and_then(|entry| entry.value.as_deref())
    }

    /// Whether a directive is explicitly reset to its default.
    #[must_use]
    pub fn is_reset(&self, directive: &str) -> bool {
        self.entries
            .get(directive)
            .is_some_and(|entry| entry.value.is_none())
    }

    /// Full entry including source provenance.
    #[must_use]
    pub fn entry(&self, directive: &str) -> Option<&PolicyEntry> {
        self.entries.get(directive)
    }

    /// All effective entries in deterministic key order.
    #[must_use]
    pub const fn entries(&self) -> &BTreeMap<String, PolicyEntry> {
        &self.entries
    }

    /// Whether a boolean-like directive is explicitly enabled with `yes`.
    #[must_use]
    pub fn is_yes(&self, directive: &str) -> bool {
        self.get(directive).is_some_and(|value| value == "yes")
    }

    /// Return a clone with one directive value replaced/added.
    #[must_use]
    pub fn with_value(mut self, directive: &str, value: Option<&str>, source: &str) -> Self {
        self.entries.insert(
            directive.to_owned(),
            PolicyEntry {
                value: value.map(ToOwned::to_owned),
                source: source.to_owned(),
            },
        );
        self
    }

    /// Clone with secret-bearing directive values redacted.
    #[must_use]
    pub fn redacted(&self) -> Self {
        let entries = self
            .entries
            .iter()
            .map(|(key, entry)| {
                let value = entry
                    .value
                    .as_deref()
                    .map(|value| redact_directive_value(key, value));
                (
                    key.clone(),
                    PolicyEntry {
                        value,
                        source: entry.source.clone(),
                    },
                )
            })
            .collect();
        Self { entries }
    }

    /// Effective identity directives, without selecting service accounts.
    #[must_use]
    pub fn identity(&self) -> UnitIdentity {
        UnitIdentity {
            user: self.get("User").map(ToOwned::to_owned),
            group: self.get("Group").map(ToOwned::to_owned),
            dynamic_user: self.is_yes("DynamicUser"),
            supplementary_groups: self
                .get("SupplementaryGroups")
                .map(split_tokens)
                .unwrap_or_default(),
        }
    }
}
