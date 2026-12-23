//! Phase 4 extended assessments and secret-redaction tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on extended unit assessments"
)]

use std::collections::BTreeSet;

use sysdhardener_core::{
    AssessmentStatus, EffectivePolicy, UnitFragment, assess_extended_unit_policy, compare_policies,
};

fn policy(text: &str) -> EffectivePolicy {
    EffectivePolicy::parse(&[UnitFragment {
        label: "test.conf".to_owned(),
        text: text.to_owned(),
    }])
    .expect("policy parses")
}

#[test]
fn extended_assessments_cover_all_ext_net_priv_res_groups() {
    let policy = policy(
        "[Service]\nInaccessiblePaths=/secret\nStateDirectory=demo\nStateDirectoryMode=0750\nSocketBindAllow=443\nGroup=app\nLoadCredential=token:secret\nEnvironment=API_TOKEN=synthetic-secret-value\nUnsetEnvironment=OLD\nAppArmorProfile=demo-profile\nMemoryMax=512M\nWatchdogSec=30s\n",
    );
    let assessments = assess_extended_unit_policy(&policy);
    assert_eq!(assessments.len(), 41);
    let ids: BTreeSet<&str> = assessments.iter().map(|a| a.id).collect();
    assert_eq!(ids.len(), 41);
    for prefix in ["EXT-", "NET-", "PRIV-", "RES-"] {
        assert!(ids.iter().any(|id| id.starts_with(prefix)), "{prefix}");
    }
    let serialized = serde_json::to_string(&assessments).expect("serializes");
    assert!(
        !serialized.contains("synthetic-secret-value"),
        "synthetic secret values must never appear in assessments"
    );
    let environment = assessments
        .iter()
        .find(|a| a.id == "PRIV-05")
        .expect("environment assessment");
    assert_eq!(environment.status, AssessmentStatus::ManualReview);
    assert!(
        environment
            .current
            .as_deref()
            .is_some_and(|value| value.contains("<redacted>"))
    );
    let memory = assessments
        .iter()
        .find(|a| a.id == "RES-02")
        .expect("memory assessment");
    assert_eq!(memory.status, AssessmentStatus::ManualReview);
    let dir_mode = assessments
        .iter()
        .find(|a| a.id == "EXT-11")
        .expect("dir mode assessment");
    assert_eq!(dir_mode.status, AssessmentStatus::ManualReview);
    let mac = assessments
        .iter()
        .find(|a| a.id == "PRIV-07")
        .expect("mac assessment");
    assert_eq!(mac.status, AssessmentStatus::ManualReview);
}

#[test]
fn redaction_is_applied_to_policy_snapshots_and_comparison_changes() {
    let current = policy("[Service]\nEnvironment=API_TOKEN=synthetic-secret-value\n");
    let candidate = policy("[Service]\nEnvironment=API_TOKEN=other-secret-value\n");
    let redacted = current.redacted();
    let serialized = serde_json::to_string(&redacted).expect("serialized");
    assert!(!serialized.contains("synthetic-secret-value"));
    assert!(
        redacted
            .get("Environment")
            .is_some_and(|value| value == "<redacted>")
    );
    let comparison = compare_policies(&current, &candidate);
    let change = comparison.changes.first().expect("environment change");
    assert_eq!(change.directive, "Environment");
    assert_eq!(change.current.as_deref(), Some("<redacted>"));
    assert_eq!(change.candidate.as_deref(), Some("<redacted>"));
    assert!(
        !serde_json::to_string(&comparison)
            .expect("serialized")
            .contains("secret-value")
    );
}
