//! Fixture-only review prompts. No host checks or configuration projection.

mod evidence;

use std::fmt;

use serde::Serialize;
use sysdhardener_core::{Fixture, SystemdCompatibility, SystemdVersion, compatibility_for};

use evidence::Topic;

// systemd.exec(5), systemd.resource-control(5), and NEWS for individual
// values/directives whose manual entries share an older introduction date.
const CHECKS: &[(&str, u32, Topic, &str)] = &[
    (
        "SocketBindAllow",
        249,
        Topic::Bind,
        "Verify fixed family:protocol:port tuples against service-owned binds. Confirm socket activation and inherited descriptors separately.",
    ),
    (
        "SocketBindDeny",
        249,
        Topic::Bind,
        "Consider denying 'any' only after allowing required binds. Ephemeral or unresolved binds preclude a fixed list. Verify cgroup BPF enforcement.",
    ),
    (
        "NoExecPaths",
        248,
        Topic::Exec,
        "Start with writable trees; exclude required executables and executable mappings. Check interpreters and mount propagation.",
    ),
    (
        "ExecPaths",
        248,
        Topic::Exec,
        "Preserve executable paths under noexec trees. Trace loaders, libraries, plugins and helpers before narrowing exceptions.",
    ),
    (
        "InaccessiblePaths",
        231,
        Topic::Path,
        "Keep accessed trees reachable. Mask only independently verified unused secrets; check aliases and nested mounts.",
    ),
    (
        "RestrictNetworkInterfaces",
        250,
        Topic::Interface,
        "Capture ingress and egress interfaces including loopback and failover routes. Addresses alone cannot identify links. Verify cgroup BPF.",
    ),
    (
        "SystemCallLog",
        247,
        Topic::Call,
        "Audit observed sensitive or failed calls before filtering. Check seccomp logging, audit routing and volume; logging does not block calls.",
    ),
    (
        "NoNewPrivileges=yes",
        187,
        Topic::Privilege,
        "Check helpers for setuid/setgid and file capabilities. Test startup and reload without acquiring new privileges on exec.",
    ),
    (
        "PrivateTmp=disconnected",
        257,
        Topic::Tmp,
        "Check temporary files for cross-unit sharing and persistence. Budget tmpfs space and verify /var/tmp with DefaultDependencies=no.",
    ),
    (
        "ProtectControlGroups=strict",
        257,
        Topic::Cgroup,
        "Prefer a read-only private hierarchy only without required writes. Verify cgroup v2 and namespaces or expect fallback to yes.",
    ),
    (
        "ProtectControlGroups=private",
        257,
        Topic::Cgroup,
        "Consider writable isolation for delegated managers only. Verify delegation, cgroup v2 and namespaces or expect fallback to no.",
    ),
    (
        "ProtectHostname=private",
        258,
        Topic::Hostname,
        "Keep hostname changes local only if host updates need not propagate. Check UTS namespace support and hostname service access.",
    ),
    (
        "PrivateUsers=identity",
        257,
        Topic::Identity,
        "Verify user namespaces and IDs in 0–65535; test supplementary groups, ownership and host capability needs.",
    ),
    (
        "PrivatePIDs=yes",
        257,
        Topic::Pid,
        "Check supervision, host PID signalling and /proc dependencies. Exclude Type=forking services.",
    ),
    (
        "PrivateMounts=yes",
        239,
        Topic::Mount,
        "Confirm mounts need not propagate back to the host or persist across service commands.",
    ),
    (
        "MountAPIVFS=yes",
        233,
        Topic::Api,
        "Inspect RootDirectory or RootImage and required /proc, /sys and /dev mounts; check what becomes visible.",
    ),
    (
        "ProtectProc=noaccess",
        247,
        Topic::Proc,
        "Test cross-user process inspection with procfs hidepid support; check root and CAP_SYS_PTRACE bypasses.",
    ),
    (
        "RestrictAddressFamilies=~",
        211,
        Topic::Network,
        "Exclude only independently unnecessary families (e.g. AF_PACKET). Preserve observed requirements and check inherited sockets and ABI coverage.",
    ),
    (
        "StateDirectory",
        235,
        Topic::Directory("/var/lib/"),
        "Confirm persistent service-owned state before migrating writes.",
    ),
    (
        "CacheDirectory",
        235,
        Topic::Directory("/var/cache/"),
        "Verify cached data can be regenerated before moving it.",
    ),
    (
        "RuntimeDirectory",
        211,
        Topic::Directory("/run/"),
        "Confirm cleanup on stop is safe for sockets and PID files.",
    ),
    (
        "LogsDirectory",
        235,
        Topic::Directory("/var/log/"),
        "Check log rotation and access by external readers.",
    ),
    (
        "StateDirectoryMode",
        235,
        Topic::Directory("/var/lib/"),
        MODE,
    ),
    (
        "CacheDirectoryMode",
        235,
        Topic::Directory("/var/cache/"),
        MODE,
    ),
    ("RuntimeDirectoryMode", 211, Topic::Directory("/run/"), MODE),
    (
        "LogsDirectoryMode",
        235,
        Topic::Directory("/var/log/"),
        MODE,
    ),
];

const MODE: &str = "Check system service ownership, ACLs and existing contents before any recursive ownership change. Test 0700 for exclusive access or 0750 for verified group readers.";

/// Labels shared with the CLI feature inventory.
#[must_use]
pub fn features() -> Vec<&'static str> {
    CHECKS.iter().map(|check| check.0).collect()
}

const fn requires_framework(topic: Topic) -> bool {
    matches!(topic, Topic::Bind | Topic::Interface)
}

pub fn framework_settings() -> Vec<&'static str> {
    CHECKS
        .iter()
        .filter(|check| requires_framework(check.2))
        .map(|check| check.0)
        .collect()
}

#[derive(Debug, Serialize)]
pub struct Review {
    setting: &'static str,
    advisory: bool,
    minimum_systemd: u32,
    version_compatibility: SystemdCompatibility,
    #[serde(skip_serializing_if = "Option::is_none")]
    manager_bpf_framework: Option<&'static str>,
    status: &'static str,
    evidence: evidence::Evidence,
    validation: &'static str,
}

impl fmt::Display for Review {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "review only: {} (systemd >= {}, version={}, {}",
            self.setting,
            self.minimum_systemd,
            self.version_compatibility.as_str(),
            self.status
        )?;
        if let Some(flag) = self.manager_bpf_framework {
            write!(f, ", BPF_FRAMEWORK={flag}")?;
        }
        write!(f, ")\n  {}\n  {}", self.evidence, self.validation)
    }
}

pub fn review(fixture: &Fixture, target: Option<SystemdVersion>, actionable: bool) -> Vec<Review> {
    let observations = evidence::collect(fixture);
    // A version override cannot transfer build flags to a different target.
    let framework = target
        .filter(|version| Some(version.major) == fixture.capture_systemd_version())
        .and_then(|_| fixture.manager_bpf_framework());
    CHECKS
        .iter()
        .map(|&(setting, minimum_systemd, topic, validation)| {
            let version_compatibility = compatibility_for(target, Some(minimum_systemd));
            let evidence = observations.get(&topic).cloned().unwrap_or_default();
            let needs_framework = requires_framework(topic);
            let status = if version_compatibility != SystemdCompatibility::Supported {
                "version_blocked"
            } else if needs_framework && framework.is_none() {
                "bpf_framework_unknown"
            } else if needs_framework && framework == Some(false) {
                "bpf_framework_disabled"
            } else if !actionable || !fixture.known_gaps().is_empty() {
                "coverage_insufficient"
            } else if evidence.matches == 0 {
                "missing_evidence"
            } else if evidence.unresolved > 0 {
                "incomplete_evidence"
            } else {
                "manual_review"
            };
            Review {
                setting,
                advisory: true,
                minimum_systemd,
                version_compatibility,
                manager_bpf_framework: needs_framework
                    .then_some(crate::manager_build::label(framework)),
                status,
                evidence,
                validation,
            }
        })
        .collect()
}
