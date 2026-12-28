//! Lexical paths only. Never resolve a captured path on the validator's host.

use super::{ObservedEvent, Policy, Window, policy::boolean, token};
use std::path::{Component, Path};
use sysdhardener_core::AddressFamily;

fn absolute(raw: &str) -> Option<&Path> {
    let path = Path::new(raw);
    (path.is_absolute() && !path.components().any(|c| c == Component::ParentDir)).then_some(path)
}

fn matching_depth(policy: &Policy<'_>, key: &str, path: &Path) -> Option<usize> {
    if policy.unsupported.contains(key) {
        return None;
    }
    let mut depth = 0;
    for word in policy.words(key) {
        let prefix = absolute(word.strip_prefix('-').unwrap_or(word))?;
        if path.starts_with(prefix) {
            depth = depth.max(prefix.components().count());
        }
    }
    Some(depth)
}

fn system_depth(value: &str, path: &Path) -> Option<usize> {
    if value == "strict" {
        return Some(usize::from(
            !["/proc", "/sys", "/dev"]
                .iter()
                .any(|p| path.starts_with(p)),
        ));
    }
    if value != "full" && !boolean(value)? {
        return Some(0);
    }
    let matches = ["/usr", "/boot", "/efi"]
        .iter()
        .any(|p| path.starts_with(p))
        || (value == "full" && path.starts_with("/etc"));
    Some(if matches { 2 } else { 0 })
}

fn restricted(policy: &Policy<'_>, key: &str, path: &Path, write: Option<bool>) -> Option<bool> {
    let value = policy.get(key)?;
    let writable = || matching_depth(policy, "ReadWritePaths", path);
    match key {
        "InaccessiblePaths" => Some(matching_depth(policy, key, path)? > 0),
        "NoExecPaths" => {
            Some(matching_depth(policy, key, path)? > matching_depth(policy, "ExecPaths", path)?)
        }
        "ReadOnlyPaths" => Some(matching_depth(policy, key, path)? > writable()? && write?),
        "ProtectSystem" => Some(system_depth(value, path)? > writable()? && write?),
        "ProtectHome" => {
            if !["/home", "/root", "/run/user"]
                .iter()
                .any(|p| path.starts_with(p))
            {
                return Some(false);
            }
            match value {
                "read-only" => Some(writable()? == 0 && write?),
                "tmpfs" => None,
                _ => boolean(value),
            }
        }
        "ProtectKernelTunables" => Some(
            boolean(value)?
                && (path.starts_with("/proc/sys") || path.starts_with("/sys"))
                && write?,
        ),
        "ProtectControlGroups" => {
            Some(boolean(value)? && path.starts_with("/sys/fs/cgroup") && write?)
        }
        _ => None,
    }
}

pub(super) fn compare(
    policy: &Policy<'_>,
    window: &mut Window,
    event: &ObservedEvent,
    call: &str,
    n: usize,
) {
    let exec = matches!(call, "execve" | "execveat" | "exec");
    let fs = event.address_family() == AddressFamily::Other("fs")
        || matches!(
            call,
            "open"
                | "openat"
                | "openat2"
                | "creat"
                | "unlink"
                | "unlinkat"
                | "mkdir"
                | "mkdirat"
                | "truncate"
        );
    if !exec && !fs && token(event, "write").is_none() {
        return;
    }
    let path = token(event, "path")
        .or_else(|| {
            exec.then(|| {
                token(event, "executable").or_else(|| event.args().split_whitespace().nth(1))
            })
            .flatten()
        })
        .and_then(absolute);
    let write = match call {
        "creat" | "unlink" | "unlinkat" | "mkdir" | "mkdirat" | "truncate" => Some(true),
        _ if exec => Some(false),
        _ => token(event, "write").and_then(boolean),
    };
    for key in [
        "InaccessiblePaths",
        "ProtectHome",
        "ProtectSystem",
        "ReadOnlyPaths",
        "NoExecPaths",
        "ProtectKernelTunables",
        "ProtectControlGroups",
    ] {
        if policy.get(key).is_none() || (key == "NoExecPaths" && !exec) {
            continue;
        }
        let blocked = path.and_then(|p| restricted(policy, key, p, write));
        window.record(key, n, blocked);
    }
}
