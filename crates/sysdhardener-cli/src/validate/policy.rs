//! Preserve ordered filter assignments, including inversions and empty resets.

use super::{BTreeMap, BTreeSet, Label};
use sysdhardener_core::directive_spec;

const GROUPS: &str = include_str!("../../../sysdhardener-core/src/seccomp_group_members.txt");

const RULES: &[Label] = &[
    "SystemCallFilter",
    "RestrictAddressFamilies",
    "IPAddressDeny",
    "SocketBindDeny",
    "PrivateNetwork",
    "ProtectSystem",
    "ProtectHome",
    "ReadOnlyPaths",
    "InaccessiblePaths",
    "NoExecPaths",
    "MemoryDenyWriteExecute",
    "ProtectKernelModules",
    "ProtectClock",
    "ProtectHostname",
    "RestrictSUIDSGID",
    "RestrictRealtime",
    "ProtectKernelTunables",
    "ProtectControlGroups",
    "RestrictNamespaces",
    "LockPersonality",
];
const EXCEPTIONS: &[Label] = &[
    "IPAddressAllow",
    "SocketBindAllow",
    "ReadWritePaths",
    "ExecPaths",
];

pub(super) struct Policy<'a> {
    entries: BTreeMap<Label, Vec<&'a str>>,
    pub(super) unsupported: BTreeSet<Label>,
    pub(super) filter: Option<Filter>,
    pub(super) families: Option<Filter>,
}

impl<'a> Policy<'a> {
    pub(super) fn parse(text: &'a str) -> Result<Self, String> {
        let mut service = false;
        let mut section = false;
        let mut assignments = 0;
        let mut entries = BTreeMap::<Label, Vec<&str>>::new();
        let mut unsupported = BTreeSet::new();
        if text.contains('\0') {
            return Err("invalid candidate encoding".into());
        }
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with(['#', ';']) {
                continue;
            }
            let invalid = || format!("invalid candidate syntax at line {}", index + 1);
            if let Some(name) = line.strip_prefix('[') {
                let name = name.strip_suffix(']').ok_or_else(invalid)?;
                if name.is_empty() || name.contains(['[', ']']) {
                    return Err(invalid());
                }
                section = true;
                service = name == "Service";
                continue;
            }
            let (key, value) = line.split_once('=').ok_or_else(invalid)?;
            let (key, value) = (key.trim(), value.trim());
            if !section
                || key.is_empty()
                || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                || value.ends_with('\\')
            {
                return Err(invalid());
            }
            if !service {
                continue;
            }
            assignments += 1;
            let Some(&key) = RULES.iter().chain(EXCEPTIONS).find(|&&k| k == key) else {
                unsupported.insert(directive_spec(key).map_or("unmodeled directive", |s| s.name));
                continue;
            };
            if value.is_empty() {
                entries.remove(key);
                unsupported.remove(key);
                continue;
            }
            let list = key.ends_with("Paths")
                || key.ends_with("Allow")
                || key.ends_with("Deny")
                || matches!(key, "SystemCallFilter" | "RestrictAddressFamilies");
            let values = entries.entry(key).or_default();
            if !list {
                values.clear();
                unsupported.remove(key);
            }
            if value.contains(['%', '\\', '\'', '"']) {
                unsupported.insert(key);
            }
            values.push(value);
        }
        if assignments == 0 {
            return Err("candidate requires [Service] assignments".into());
        }
        for &key in &unsupported {
            entries.remove(key);
        }
        let mut compile = |key| {
            let lines = entries.get(key)?;
            let filter = Filter::compile(lines, key == "SystemCallFilter");
            if filter.is_none() {
                unsupported.insert(key);
            }
            filter
        };
        let filter = compile("SystemCallFilter");
        let families = compile("RestrictAddressFamilies");
        Ok(Self {
            entries,
            unsupported,
            filter,
            families,
        })
    }

    pub(super) fn active(&self) -> impl Iterator<Item = Label> + '_ {
        RULES
            .iter()
            .copied()
            .filter(|k| self.entries.contains_key(k))
    }

    pub(super) fn get(&self, key: &str) -> Option<&str> {
        self.entries.get(key)?.last().copied()
    }

    pub(super) fn words(&self, key: &str) -> impl Iterator<Item = &str> {
        self.entries
            .get(key)
            .into_iter()
            .flatten()
            .flat_map(|s| s.split_whitespace())
    }
}

pub(super) fn boolean(value: &str) -> Option<bool> {
    match value {
        "yes" | "true" | "on" | "1" => Some(true),
        "no" | "false" | "off" | "0" => Some(false),
        _ => None,
    }
}

pub(super) struct Filter {
    known: BTreeSet<Label>,
    blocked_by_default: bool,
    overrides: BTreeMap<String, bool>,
}

impl Filter {
    fn compile(lines: &[&str], syscall: bool) -> Option<Self> {
        let groups: BTreeMap<_, _> = GROUPS.lines().filter_map(|s| s.split_once(' ')).collect();
        let known = if syscall {
            groups.get("@known")?.split_whitespace().collect()
        } else {
            BTreeSet::from(["AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK", "AF_PACKET"])
        };
        let blocked_by_default = !lines.first()?.starts_with('~');
        let mut overrides = BTreeMap::new();
        if syscall && blocked_by_default {
            for name in groups.get("@default")?.split_whitespace() {
                overrides.insert(name.to_owned(), false);
            }
        }
        for line in lines {
            let deny = line.starts_with('~');
            let body = line.strip_prefix('~').unwrap_or(line).trim();
            if body.is_empty() {
                return None;
            }
            for token in body.split_whitespace() {
                if syscall && token.starts_with('@') {
                    for name in groups.get(token)?.split_whitespace() {
                        overrides.insert(name.to_owned(), deny);
                    }
                } else if known.contains(token) {
                    overrides.insert(token.to_owned(), deny);
                } else {
                    return None;
                }
            }
        }
        Some(Self {
            known,
            blocked_by_default,
            overrides,
        })
    }

    pub(super) fn blocked(&self, name: &str) -> Option<bool> {
        self.known.contains(name).then(|| {
            self.overrides
                .get(name)
                .copied()
                .unwrap_or(self.blocked_by_default)
        })
    }
}
