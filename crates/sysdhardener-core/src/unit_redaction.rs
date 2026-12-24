//! Secret redaction for unit directive values shown in reports and diffs.

const SENSITIVE_DIRECTIVES: &[&str] = &[
    "Environment",
    "LoadCredential",
    "LoadCredentialEncrypted",
    "SetCredential",
    "SetCredentialEncrypted",
];

fn authority_end(value: &str) -> usize {
    value
        .find(|ch: char| {
            ch.is_whitespace() || matches!(ch, '/' | '?' | '#' | '"' | '\'' | ';' | ',' | ')')
        })
        .unwrap_or(value.len())
}

fn redact_urls(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(marker) = rest.find("://") {
        let authority_start = marker + 3;
        out.push_str(rest.get(..authority_start).unwrap_or(rest));
        let after = rest.get(authority_start..).unwrap_or("");
        let end = authority_end(after);
        let authority = after.get(..end).unwrap_or(after);
        if let Some(at) = authority.rfind('@') {
            out.push_str("<redacted>");
            out.push_str(after.get(at..end).unwrap_or(""));
        } else {
            out.push_str(authority);
        }
        rest = after.get(end..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// Redact a directive value for reports/logs when it may contain secrets.
///
/// Credential-bearing directives are replaced in full. Other directives still
/// have URL userinfo credentials redacted so embedded URLs cannot leak.
#[must_use]
pub fn redact_directive_value(directive: &str, value: &str) -> String {
    if SENSITIVE_DIRECTIVES.contains(&directive) {
        "<redacted>".to_owned()
    } else {
        redact_urls(value)
    }
}
