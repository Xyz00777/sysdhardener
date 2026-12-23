//! Alternate report formats: SARIF, Markdown, HTML, and NixOS snippets.

#![allow(
    clippy::use_debug,
    reason = "Markdown output renders finding coverage labels through Debug formatting"
)]

use std::fmt::Write as _;

use serde_json::json;

use crate::capability::LinuxCapability;
use crate::finding::Finding;
use crate::fixture::AddressFamily;
use crate::unit_policy::redact_directive_value;

fn family_tag(family: &AddressFamily) -> String {
    match family {
        AddressFamily::Unix => "AF_UNIX".to_owned(),
        AddressFamily::Inet => "AF_INET".to_owned(),
        AddressFamily::Inet6 => "AF_INET6".to_owned(),
        AddressFamily::Netlink => "AF_NETLINK".to_owned(),
        AddressFamily::Packet => "AF_PACKET".to_owned(),
        AddressFamily::Other(tag) => format!("AF_{}", tag.to_ascii_uppercase()),
    }
}

/// Safe rendered value for one finding, with secret-bearing values redacted.
#[must_use]
pub fn rendered_finding_value(finding: &Finding) -> String {
    if let Some(value) = finding.recommended_value() {
        return redact_directive_value(finding.directive(), value);
    }
    if !finding.recommended_capabilities().is_empty() {
        let caps: Vec<&str> = finding
            .recommended_capabilities()
            .iter()
            .map(|cap| cap.as_str())
            .collect();
        return caps.join(" ");
    }
    let families: Vec<String> = finding
        .recommended_families()
        .iter()
        .map(family_tag)
        .collect();
    families.join(" ")
}

fn capability_list(caps: &[LinuxCapability]) -> String {
    caps.iter()
        .map(|cap| cap.as_str())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Render findings as SARIF 2.1.0 JSON text.
#[must_use]
pub fn to_sarif(findings: &[Finding]) -> String {
    let mut rules = Vec::new();
    let mut results = Vec::new();
    for finding in findings {
        let directive = finding.directive();
        if !rules.iter().any(|rule: &serde_json::Value| {
            rule.get("id").and_then(serde_json::Value::as_str) == Some(directive)
        }) {
            rules.push(json!({
                "id": directive,
                "name": directive,
                "shortDescription": {"text": format!("{directive}= hardening candidate")}
            }));
        }
        let value = rendered_finding_value(finding);
        let suffix = if value.is_empty() {
            String::new()
        } else {
            format!("={value}")
        };
        results.push(json!({
            "ruleId": directive,
            "level": if finding.is_advisory() { "note" } else { "warning" },
            "message": {"text": format!("{directive}{suffix} (compatibility={}, coverage={:?})", finding.systemd_compatibility().as_str(), finding.coverage())},
            "properties": {
                "systemd_compatibility": finding.systemd_compatibility().as_str(),
                "evidence_domain": finding.evidence_domain().as_str(),
                "evidence_sufficient": finding.evidence_sufficient(),
                "advisory_only": finding.is_advisory(),
            }
        }));
    }
    let sarif = json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "sysdhardener", "rules": rules}},
            "results": results
        }]
    });
    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_owned())
}

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Render findings as Markdown.
#[must_use]
pub fn to_markdown(findings: &[Finding]) -> String {
    let mut out = String::from(
        "# sysdhardener report\n\n| Directive | Value | Advisory | Compatibility | Coverage |\n| --- | --- | --- | --- | --- |\n",
    );
    for finding in findings {
        let value = rendered_finding_value(finding).replace('|', "\\|");
        let _ = writeln!(
            out,
            "| `{}=` | {} | {} | {} | {:?} |",
            finding.directive(),
            value,
            finding.is_advisory(),
            finding.systemd_compatibility().as_str(),
            finding.coverage()
        );
    }
    out
}

/// Render findings as a self-contained HTML report.
#[must_use]
pub fn to_html(findings: &[Finding]) -> String {
    let mut out = String::from(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>sysdhardener report</title></head><body><h1>sysdhardener report</h1><table border=\"1\"><thead><tr><th>Directive</th><th>Value</th><th>Advisory</th><th>Compatibility</th></tr></thead><tbody>",
    );
    for finding in findings {
        let _ = write!(
            out,
            "<tr><td><code>{}=</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(finding.directive()),
            escape_html(&rendered_finding_value(finding)),
            finding.is_advisory(),
            escape_html(finding.systemd_compatibility().as_str())
        );
    }
    out.push_str("</tbody></table></body></html>\n");
    out
}

fn nix_string(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Render findings as a declarative NixOS `systemd.services` snippet.
#[must_use]
pub fn to_nixos(service_name: &str, findings: &[Finding]) -> String {
    let mut out = format!(
        "{{ config, lib, ... }}:\n{{\n  systemd.services.{} = {{\n    serviceConfig = {{\n",
        nix_string(service_name)
    );
    for finding in findings {
        if finding.is_advisory() || !finding.systemd_compatibility().is_supported() {
            continue;
        }
        let value = rendered_finding_value(finding);
        if value.is_empty() {
            continue;
        }
        if finding.directive() == crate::capability::CAPABILITY_DIRECTIVE {
            let caps = capability_list(finding.recommended_capabilities());
            let _ = writeln!(out, "      CapabilityBoundingSet = \"~{caps}\";");
        } else {
            let _ = writeln!(
                out,
                "      {} = {};",
                finding.directive(),
                nix_string(&value)
            );
        }
    }
    out.push_str("    };\n  };\n}\n");
    out
}
