//! Socket/timer trigger discovery and read-only trigger metadata.

use serde::Serialize;

use crate::unit_selection::{ResolvedUnit, UnitSearchPaths, resolve_unit};
use crate::unit_trigger_parse::{
    base_name, default_service_for, has_accept_yes, parse_declared_triggers,
    parse_trigger_settings, selected_service, template_matches,
};

pub use crate::unit_trigger_parse::trigger_kind;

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
    /// Whether the service declared this trigger with `TriggeredBy=`.
    pub declared_by_service: bool,
    /// Relationship or declaration mismatch, when present.
    pub mismatch: Option<String>,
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

fn parse_error(error: &crate::unit_policy::UnitParseError) -> String {
    format!(
        "unit parse error in {}:{}: {}",
        error.source, error.line, error.reason
    )
}

fn trigger_info(
    unit: &str,
    kind: TriggerKind,
    expected_service: Option<&str>,
    declared: bool,
    paths: &UnitSearchPaths,
) -> Result<TriggerUnitInfo, String> {
    let resolved = resolve_unit(unit, paths)?;
    let settings = if resolved.missing || resolved.masked {
        Vec::new()
    } else {
        parse_trigger_settings(&resolved, kind).map_err(|error| parse_error(&error))?
    };
    let default_service = default_service_for(unit, kind, &settings);
    let selected = selected_service(kind, &settings, &default_service);
    let mismatch = if resolved.missing {
        declared.then(|| "declared trigger unit was not found".to_owned())
    } else {
        expected_service.and_then(|expected| {
            if selected == expected || template_matches(&selected, expected) {
                None
            } else {
                Some(format!(
                    "trigger selects service {selected} instead of {expected}"
                ))
            }
        })
    };
    Ok(TriggerUnitInfo {
        unit: unit.to_owned(),
        kind,
        service: selected,
        found: !resolved.missing,
        masked: resolved.masked,
        declared_by_service: declared,
        mismatch,
        fragments: resolved.source_labels(),
        settings,
    })
}

fn candidate_unit(base: &str, kind: TriggerKind) -> String {
    let suffix = match kind {
        TriggerKind::Socket => ".socket",
        TriggerKind::Timer => ".timer",
    };
    format!("{base}{suffix}")
}

fn is_related_fallback(info: &TriggerUnitInfo, service: &str, kind: TriggerKind) -> bool {
    info.found
        || info.masked
            && (info.service == service
                || template_matches(&info.service, service)
                || (kind == TriggerKind::Socket && has_accept_yes(&info.settings)))
}

fn discover_triggers(
    service: &str,
    paths: &UnitSearchPaths,
) -> Result<Vec<TriggerUnitInfo>, String> {
    let Some(base) = base_name(service) else {
        return Ok(Vec::new());
    };
    let mut triggers: Vec<TriggerUnitInfo> = Vec::new();
    let mut push_unique = |info: TriggerUnitInfo| {
        if let Some(existing) = triggers.iter_mut().find(|entry| entry.unit == info.unit) {
            if info.declared_by_service {
                existing.declared_by_service = true;
            }
            if existing.found || existing.masked {
                if let Some(mismatch) = info.mismatch {
                    existing.mismatch = Some(mismatch);
                }
            } else {
                *existing = info;
            }
        } else {
            triggers.push(info);
        }
    };
    for kind in [TriggerKind::Socket, TriggerKind::Timer] {
        let exact = trigger_info(
            &candidate_unit(base, kind),
            kind,
            Some(service),
            false,
            paths,
        )?;
        if exact.found || exact.masked {
            push_unique(exact);
        }
        if let Some((prefix, _instance)) = base.split_once('@') {
            if !prefix.is_empty() {
                let fallback = trigger_info(
                    &candidate_unit(prefix, kind),
                    kind,
                    Some(service),
                    false,
                    paths,
                )?;
                if is_related_fallback(&fallback, service, kind) {
                    push_unique(fallback);
                }
            }
        }
    }
    let service_resolved = resolve_unit(service, paths)?;
    for declared in
        parse_declared_triggers(&service_resolved).map_err(|error| parse_error(&error))?
    {
        let Some(kind) = trigger_kind(&declared) else {
            continue;
        };
        let info = trigger_info(&declared, kind, Some(service), true, paths)?;
        push_unique(info);
    }
    Ok(triggers)
}

/// Resolve an audit request, mapping `.socket`/`.timer` inputs to their
/// associated service and discovering sibling or declared trigger units.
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
    let settings = if trigger.masked {
        Vec::new()
    } else {
        parse_trigger_settings(&trigger, kind).map_err(|error| parse_error(&error))?
    };
    let default_service = default_service_for(requested, kind, &settings);
    let service_name = selected_service(kind, &settings, &default_service);
    let service = resolve_unit(&service_name, paths)?;
    if service.missing {
        return Err(format!(
            "associated service {service_name} for {requested} was not found"
        ));
    }
    let mut triggers = discover_triggers(&service_name, paths)?;
    if !triggers.iter().any(|entry| entry.unit == requested) {
        triggers.insert(0, trigger_info(requested, kind, None, false, paths)?);
    }
    Ok(TriggerResolution {
        requested_unit: requested.to_owned(),
        service,
        triggers,
    })
}
