//! Socket/timer trigger discovery and read-only trigger metadata.

use serde::Serialize;

use crate::unit_policy::{UnitParseError, redact_directive_value};
use crate::unit_selection::{ResolvedUnit, UnitSearchPaths, resolve_unit};

/// Kind of systemd trigger unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKind {
    /// A `.socket` unit.
    Socket,
    /// A `.timer` unit.
    Timer,
}

impl TriggerKind {
    /// Stable lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Socket => "socket",
            Self::Timer => "timer",
        }
    }
}

/// One effective setting from a trigger unit's `[Socket]` or `[Timer]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TriggerSetting {
    /// Directive name.
    pub directive: String,
    /// Redacted effective value.
    pub value: String,
    /// Source fragment label.
    pub source: String,
}

/// Resolved trigger unit metadata attached to a service audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TriggerUnitInfo {
    /// Trigger unit name (`.socket` or `.timer`).
    pub unit: String,
    /// Trigger kind.
    pub kind: TriggerKind,
    /// Service selected by this trigger.
    pub service: String,
    /// Whether the trigger unit exists in the search path.
    pub found: bool,
    /// Whether the trigger unit is masked.
    pub masked: bool,
    /// Selected fragment source paths.
    pub fragments: Vec<String>,
    /// Parsed trigger settings in application order.
    pub settings: Vec<TriggerSetting>,
}

/// Resolution of an audit request to a service plus its trigger metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerResolution {
    /// Unit name requested by the caller.
    pub requested_unit: String,
    /// Service unit that is actually audited.
    pub service: ResolvedUnit,
    /// Discovered socket/timer trigger units.
    pub triggers: Vec<TriggerUnitInfo>,
}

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

fn base_name(unit: &str) -> Option<&str> {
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

fn parse_trigger_settings(
    resolved: &ResolvedUnit,
    kind: TriggerKind,
) -> Result<Vec<TriggerSetting>, UnitParseError> {
    let wanted = match kind {
        TriggerKind::Socket => "Socket",
        TriggerKind::Timer => "Timer",
    };
    let mut settings = Vec::new();
    for fragment in &resolved.fragments {
        let Some(text) = &fragment.text else {
            continue;
        };
        let label = fragment
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .map_or_else(|| fragment.path.display().to_string(), str::to_owned);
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
            if section.as_deref() != Some(wanted) {
                continue;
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
            let value = raw_value.trim();
            settings.push(TriggerSetting {
                directive: key.to_owned(),
                value: redact_directive_value(key, value),
                source: label.clone(),
            });
        }
    }
    Ok(settings)
}

fn trigger_info(
    unit: &str,
    kind: TriggerKind,
    default_service: &str,
    paths: &UnitSearchPaths,
) -> Result<TriggerUnitInfo, String> {
    let resolved = resolve_unit(unit, paths)?;
    let settings = if resolved.missing || resolved.masked {
        Vec::new()
    } else {
        parse_trigger_settings(&resolved, kind).map_err(|error| {
            format!(
                "unit parse error in {}:{}: {}",
                error.source, error.line, error.reason
            )
        })?
    };
    let selector = match kind {
        TriggerKind::Socket => "Service",
        TriggerKind::Timer => "Unit",
    };
    let selected = settings
        .iter()
        .rev()
        .find(|setting| setting.directive == selector)
        .map_or_else(
            || default_service.to_owned(),
            |setting| setting.value.clone(),
        );
    Ok(TriggerUnitInfo {
        unit: unit.to_owned(),
        kind,
        service: selected,
        found: !resolved.missing,
        masked: resolved.masked,
        fragments: resolved.source_labels(),
        settings,
    })
}

fn discover_triggers(
    service: &str,
    paths: &UnitSearchPaths,
) -> Result<Vec<TriggerUnitInfo>, String> {
    let Some(base) = base_name(service) else {
        return Ok(Vec::new());
    };
    let mut triggers = Vec::new();
    for kind in [TriggerKind::Socket, TriggerKind::Timer] {
        let suffix = match kind {
            TriggerKind::Socket => ".socket",
            TriggerKind::Timer => ".timer",
        };
        let unit = format!("{base}{suffix}");
        let info = trigger_info(&unit, kind, service, paths)?;
        if info.found || info.masked {
            triggers.push(info);
        }
    }
    Ok(triggers)
}

/// Resolve an audit request, mapping `.socket`/`.timer` inputs to their
/// associated service and discovering sibling trigger units.
///
/// # Errors
/// Returns a stable parse/resolution message for malformed trigger units.
pub fn resolve_audit_unit(
    requested: &str,
    paths: &UnitSearchPaths,
) -> Result<TriggerResolution, String> {
    let Some(kind) = trigger_kind(requested) else {
        let service = resolve_unit(requested, paths)?;
        let triggers = if service.missing || service.masked {
            Vec::new()
        } else {
            discover_triggers(requested, paths)?
        };
        return Ok(TriggerResolution {
            requested_unit: requested.to_owned(),
            service,
            triggers,
        });
    };
    let trigger = resolve_unit(requested, paths)?;
    if trigger.missing {
        return Err(format!("unit {requested} was not found"));
    }
    let default_service = base_name(requested)
        .map(|base| format!("{base}.service"))
        .ok_or_else(|| format!("cannot derive service name from {requested}"))?;
    let settings = if trigger.masked {
        Vec::new()
    } else {
        parse_trigger_settings(&trigger, kind).map_err(|error| {
            format!(
                "unit parse error in {}:{}: {}",
                error.source, error.line, error.reason
            )
        })?
    };
    let selector = match kind {
        TriggerKind::Socket => "Service",
        TriggerKind::Timer => "Unit",
    };
    let service_name = settings
        .iter()
        .rev()
        .find(|setting| setting.directive == selector && !setting.value.is_empty())
        .map_or(default_service, |setting| setting.value.clone());
    let service = resolve_unit(&service_name, paths)?;
    if service.missing {
        return Err(format!(
            "associated service {service_name} for {requested} was not found"
        ));
    }
    let mut triggers = discover_triggers(&service_name, paths)?;
    if !triggers.iter().any(|entry| entry.unit == requested) {
        let info = trigger_info(requested, kind, &service_name, paths)?;
        triggers.insert(0, info);
    }
    Ok(TriggerResolution {
        requested_unit: requested.to_owned(),
        service,
        triggers,
    })
}
