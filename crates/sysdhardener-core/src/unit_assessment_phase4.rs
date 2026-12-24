//! Phase 4 extended unit-policy assessments (EXT, NET, PRIV, RES groups).
//!
//! These assess configured values and report ownership/sharing/manual-review
//! needs without generating paths, migrating data, minting MAC policies, or
//! choosing arbitrary resource caps.

#![allow(
    clippy::redundant_pub_crate,
    reason = "the private assessment module is crate-visible by construction"
)]

use crate::unit_assessment::{AssessmentEvidence, AssessmentStatus, DirectiveAssessment};
use crate::unit_policy::{EffectivePolicy, redact_directive_value};

struct Rule {
    id: &'static str,
    directive: &'static str,
    directives: &'static [&'static str],
    configured: AssessmentStatus,
    absent: AssessmentStatus,
    evidence: AssessmentEvidence,
    recommendation: Option<&'static str>,
    note: &'static str,
    sensitive: bool,
}

macro_rules! r {
    ($id:literal, $directive:literal, [$($d:literal),*], $conf:expr, $abs:expr, $ev:expr, $rec:expr, $note:literal, $sens:expr) => {
        Rule { id: $id, directive: $directive, directives: &[$($d),*], configured: $conf, absent: $abs, evidence: $ev, recommendation: $rec, note: $note, sensitive: $sens }
    };
}

#[rustfmt::skip]
static RULES: &[Rule] = &[
    r!("EXT-01", "InaccessiblePaths", ["InaccessiblePaths"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Path restrictions require filesystem context and validation; no paths are generated automatically.", false),
    r!("EXT-02", "NoExecPaths", ["NoExecPaths"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Executable-path restrictions require helper and mapping validation.", false),
    r!("EXT-03", "ExecPaths", ["ExecPaths"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Executable helper access requires validation before narrowing.", false),
    r!("EXT-04", "TemporaryFileSystem", ["TemporaryFileSystem"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Temporary filesystem mounts require storage persistence and namespace validation.", false),
    r!("EXT-05", "BindReadOnlyPaths", ["BindReadOnlyPaths"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Bind mounts require explicit storage topology and remount validation.", false),
    r!("EXT-06", "BindPaths", ["BindPaths"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Writable bind mounts require storage ownership and persistence validation.", false),
    r!("EXT-07", "StateDirectory", ["StateDirectory"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Directory ownership and persistence requirements require operator review without data migration.", false),
    r!("EXT-08", "RuntimeDirectory", ["RuntimeDirectory"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Runtime directory sharing and lifecycle need validation without migrating data.", false),
    r!("EXT-09", "CacheDirectory", ["CacheDirectory"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Cache directory ownership and sharing need validation without migrating data.", false),
    r!("EXT-10", "LogsDirectory", ["LogsDirectory"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Log directory ownership and retention need validation without migrating data.", false),
    r!("EXT-11", "DirectoryMode", ["StateDirectoryMode", "RuntimeDirectoryMode", "CacheDirectoryMode", "LogsDirectoryMode", "ConfigurationDirectoryMode", "DirectoryMode"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Directory modes affect shared-group and umask interactions; validate group ownership and file creation.", false),
    r!("EXT-12", "MountAPIVFS", ["MountAPIVFS"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "MountAPIVFS interacts with RootDirectory/RootImage and namespace layout; validate in a test unit.", false),
    r!("NET-01", "SocketBindAllow", ["SocketBindAllow"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Socket-bind rules must account for activation, ephemeral ports, protocols, and host support.", false),
    r!("NET-02", "SocketBindDeny", ["SocketBindDeny"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Socket-bind deny rules must account for activation and ephemeral port ranges.", false),
    r!("NET-03", "RestrictNetworkInterfaces", ["RestrictNetworkInterfaces"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Interface names can change across hotplug/failover; interface restrictions require host validation.", false),
    r!("NET-04", "NetworkNamespacePath", ["NetworkNamespacePath"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Network namespace paths encode deployment topology and are not derived automatically.", false),
    r!("NET-05", "IPAccounting", ["IPAccounting"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "IP accounting is an operational metric toggle; confirm monitoring and host support.", false),
    r!("PRIV-01", "Group", ["Group"], AssessmentStatus::Pass, AssessmentStatus::NotApplicable, AssessmentEvidence::Supported, None, "Group= is recorded as deployment policy; supplementary groups are assessed separately.", false),
    r!("PRIV-02", "SecureBits", ["SecureBits"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "SecureBits changes credential semantics; validate privilege-dependent helpers before adopting.", false),
    r!("PRIV-03", "LoadCredential", ["LoadCredential"], AssessmentStatus::Pass, AssessmentStatus::NotApplicable, AssessmentEvidence::Supported, None, "Credential sources are reported redacted; verify credential names, expiry, and helper access.", true),
    r!("PRIV-04", "LoadCredentialEncrypted", ["LoadCredentialEncrypted"], AssessmentStatus::Pass, AssessmentStatus::NotApplicable, AssessmentEvidence::Supported, None, "Encrypted credentials are reported redacted; verify keys and decryption availability.", true),
    r!("PRIV-05", "EnvironmentSecrets", ["Environment", "SetCredential", "SetCredentialEncrypted"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Synthetic secret values never appear in logs/reports; review environment secret scope and UnsetEnvironment.", true),
    r!("PRIV-06", "UnsetEnvironment", ["UnsetEnvironment"], AssessmentStatus::Pass, AssessmentStatus::NotApplicable, AssessmentEvidence::Supported, None, "UnsetEnvironment narrows inherited environment variables; verify no required helper variable is removed.", false),
    r!("PRIV-07", "MACPolicy", ["AppArmorProfile", "SELinuxContext", "SmackProcessLabel"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::Unsupported, None, "MAC/LSM configuration is assessed only as configured policy; sysdhardener never generates MAC policies.", false),
    r!("PRIV-08", "AppArmorPolicy", ["AppArmorProfile"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Configured AppArmor policy requires enforcement-state validation; configured is not proof of enforced policy.", false),
    r!("PRIV-09", "SELinuxPolicy", ["SELinuxContext"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Configured SELinux context requires enforcement-state validation; configured is not proof of enforced policy.", false),
    r!("PRIV-10", "ExecutablePermissions", ["ExecStart"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Executable ownership and permissions require filesystem metadata and runtime validation.", false),
    r!("RES-01", "TasksMax", ["TasksMax"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Measure representative process/thread use before advising TasksMax; no arbitrary caps.", false),
    r!("RES-02", "MemoryMax", ["MemoryMax"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Measure representative peak memory before advising MemoryMax.", false),
    r!("RES-03", "MemoryHigh", ["MemoryHigh"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Measure representative memory pressure before advising MemoryHigh.", false),
    r!("RES-04", "MemorySwapMax", ["MemorySwapMax"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Measure swap behavior before advising MemorySwapMax.", false),
    r!("RES-05", "CPUQuota", ["CPUQuota"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Measure representative CPU usage before advising CPUQuota.", false),
    r!("RES-06", "IOWeight", ["IOWeight"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Measure representative storage I/O before advising IOWeight.", false),
    r!("RES-07", "LimitNOFILE", ["LimitNOFILE"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Measure descriptor usage before advising LimitNOFILE.", false),
    r!("RES-08", "LimitCORE", ["LimitCORE"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Assess crash-dump policy before advising LimitCORE.", false),
    r!("RES-09", "StartLimitIntervalSec", ["StartLimitIntervalSec"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Assess restart behavior before advising StartLimitIntervalSec.", false),
    r!("RES-10", "StartLimitBurst", ["StartLimitBurst"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Assess restart behavior before advising StartLimitBurst.", false),
    r!("RES-11", "TimeoutStartSec", ["TimeoutStartSec"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Assess slow-start behavior before advising TimeoutStartSec.", false),
    r!("RES-12", "TimeoutStopSec", ["TimeoutStopSec"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Assess shutdown behavior before advising TimeoutStopSec.", false),
    r!("RES-13", "WatchdogSec", ["WatchdogSec"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Watchdog support depends on target implementation; validate before advising WatchdogSec.", false),
    r!("RES-14", "OOMPolicy", ["OOMPolicy"], AssessmentStatus::ManualReview, AssessmentStatus::NotApplicable, AssessmentEvidence::ManualReview, None, "Assess memory failure semantics before advising OOMPolicy.", false),
];

fn find_current(policy: &EffectivePolicy, rule: &Rule) -> Option<String> {
    for directive in rule.directives {
        if let Some(value) = policy.get(directive) {
            let value = redact_directive_value(directive, value);
            return Some(if rule.sensitive {
                value
            } else {
                format!("{directive}={value}")
            });
        }
    }
    None
}

/// Assess the EXT/NET/PRIV/RES unit policy groups from an effective policy.
#[must_use]
pub fn assess_extended_unit_policy(policy: &EffectivePolicy) -> Vec<DirectiveAssessment> {
    RULES
        .iter()
        .map(|rule| {
            let current = find_current(policy, rule);
            let configured = current.is_some();
            DirectiveAssessment {
                id: rule.id,
                directive: rule.directive,
                current,
                status: if configured {
                    rule.configured
                } else {
                    rule.absent
                },
                evidence: rule.evidence,
                recommendation: if configured {
                    None
                } else {
                    rule.recommendation
                },
                notes: vec![rule.note],
            }
        })
        .collect()
}
