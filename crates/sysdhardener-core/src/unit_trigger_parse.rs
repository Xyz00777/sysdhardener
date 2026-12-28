//! Parsing helpers for socket/timer trigger units and declarations.

#![allow(
    clippy::redundant_pub_crate,
    reason = "the private helper module is crate-visible by construction"
)]

use crate::unit_policy::{UnitParseError, redact_directive_value};
use crate::unit_policy_tokens::split_tokens;
use crate::unit_selection::ResolvedUnit;
use crate::unit_triggers::{TriggerKind, TriggerSetting};

/// Return the trigger kind for a `.socket` or `.timer` unit name.
#[must_use]
#[allow(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "systemd unit type suffixes are lowercase and case-sensitive"
)]
pub fn trigger_kind(unit: &str) -> Option<TriggerKind> {
    if unit.ends_with(".socket") {
        Some(TriggerKind::Socket)
    } else if unit.ends_with(".timer") {
        Some(TriggerKind::Timer)
    } else {
        None
    }
}

pub(crate) fn base_name(unit: &str) -> Option<&str> {
    unit.strip_suffix(".socket")
        .or_else(|| unit.strip_suffix(".timer"))
        .or_else(|| unit.strip_suffix(".service"))
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn fragment_label(fragment: &crate::unit_selection::SelectedFragment) -> String {
    fragment
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .map_or_else(|| fragment.path.display().to_string(), str::to_owned)
}

fn parse_assignments(
    resolved: &ResolvedUnit,
    mut visit: impl FnMut(&str, &str, &str, &str) -> Result<(), UnitParseError>,
) -> Result<(), UnitParseError> {
    for fragment in &resolved.fragments {
        let Some(text) = &fragment.text else {
            continue;
        };
        let label = fragment_label(fragment);
        let mut section: Option<String> = None;
        for (index, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(rest) = line.strip_prefix('[') {
                let Some(name) = rest.strip_suffix(']') else {
                    return Err(UnitParseError {
                        source: label,
                        line: index + 1,
                        reason: "malformed section header",
                    });
                };
                section = Some(name.trim().to_owned());
                continue;
            }
            if section.is_none() {
                return Err(UnitParseError {
                    source: label,
                    line: index + 1,
                    reason: "assignment outside section",
                });
            }
            let Some((raw_key, raw_value)) = line.split_once('=') else {
                return Err(UnitParseError {
                    source: label,
                    line: index + 1,
                    reason: "assignment missing '='",
                });
            };
            let key = raw_key.trim();
            if !valid_key(key) {
                return Err(UnitParseError {
                    source: label,
                    line: index + 1,
                    reason: "invalid directive name",
                });
            }
            visit(
                section.as_deref().unwrap_or(""),
                key,
                raw_value.trim(),
                &label,
            )?;
        }
    }
    Ok(())
}

pub(crate) fn parse_trigger_settings(
    resolved: &ResolvedUnit,
    kind: TriggerKind,
) -> Result<Vec<TriggerSetting>, UnitParseError> {
    let wanted = match kind {
        TriggerKind::Socket => "Socket",
        TriggerKind::Timer => "Timer",
    };
    let mut settings = Vec::new();
    parse_assignments(resolved, |section, key, value, label| {
        if section == wanted {
            settings.push(TriggerSetting {
                directive: key.to_owned(),
                value: redact_directive_value(key, value),
                source: label.to_owned(),
            });
        }
        Ok(())
    })?;
    Ok(settings)
}

pub(crate) fn parse_declared_triggers(
    resolved: &ResolvedUnit,
) -> Result<Vec<String>, UnitParseError> {
    let mut triggers: Vec<String> = Vec::new();
    parse_assignments(resolved, |section, key, value, _label| {
        if section == "Unit" && key == "TriggeredBy" {
            if value.is_empty() {
                triggers.clear();
            } else {
                for token in split_tokens(value) {
                    if !triggers.contains(&token) {
                        triggers.push(token);
                    }
                }
            }
        }
        Ok(())
    })?;
    Ok(triggers)
}

pub(crate) fn has_accept_yes(settings: &[TriggerSetting]) -> bool {
    settings
        .iter()
        .rev()
        .find(|setting| setting.directive == "Accept")
        .is_some_and(|setting| setting.value.eq_ignore_ascii_case("yes"))
}

pub(crate) fn selected_service(
    kind: TriggerKind,
    settings: &[TriggerSetting],
    default_service: &str,
) -> String {
    let selector = match kind {
        TriggerKind::Socket => "Service",
        TriggerKind::Timer => "Unit",
    };
    settings
        .iter()
        .rev()
        .find(|setting| setting.directive == selector && !setting.value.is_empty())
        .map_or_else(
            || default_service.to_owned(),
            |setting| setting.value.clone(),
        )
}

pub(crate) fn default_service_for(
    unit: &str,
    kind: TriggerKind,
    settings: &[TriggerSetting],
) -> String {
    let Some(base) = base_name(unit) else {
        return format!("{unit}.service");
    };
    if kind == TriggerKind::Socket && has_accept_yes(settings) && !base.contains('@') {
        format!("{base}@.service")
    } else {
        format!("{base}.service")
    }
}

pub(crate) fn template_matches(selected: &str, service: &str) -> bool {
    let Some((selected_prefix, selected_instance)) = selected.split_once('@') else {
        return false;
    };
    let Some((service_prefix, service_instance)) = service.split_once('@') else {
        return false;
    };
    selected_prefix == service_prefix
        && (selected_instance == service_instance
            || selected_instance.strip_suffix(".service") == Some(""))
}
