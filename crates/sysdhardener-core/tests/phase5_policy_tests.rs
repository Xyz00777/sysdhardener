//! Phase 5 policy profiles, baselines, expiring exceptions, and drift tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on policy profile and drift APIs"
)]

use sysdhardener_core::{
    ApprovedBaseline, EffectivePolicy, PolicyException, PolicyProfile, ProfileRefusal,
    UnitFragment, apply_profile, check_drift,
};

fn policy(text: &str) -> EffectivePolicy {
    EffectivePolicy::parse(&[UnitFragment {
        label: "test.conf".to_owned(),
        text: text.to_owned(),
    }])
    .expect("policy parses")
}

#[test]
fn profiles_scale_from_conservative_to_strict_and_never_override_insufficient_evidence() {
    let current = policy("[Service]\n");
    let conservative = apply_profile(PolicyProfile::Conservative, &current, &[], true, 100);
    let balanced = apply_profile(PolicyProfile::Balanced, &current, &[], true, 100);
    let strict = apply_profile(PolicyProfile::Strict, &current, &[], true, 100);
    for application in [&conservative, &balanced, &strict] {
        assert_eq!(application.refusal, None);
    }
    let conservative = conservative.policy.expect("conservative policy");
    let balanced = balanced.policy.expect("balanced policy");
    let strict = strict.policy.expect("strict policy");
    assert_eq!(conservative.get("NoNewPrivileges"), Some("yes"));
    assert_eq!(conservative.get("PrivateTmp"), None);
    assert_eq!(balanced.get("PrivateTmp"), Some("yes"));
    assert_eq!(balanced.get("ProtectSystem"), Some("strict"));
    assert_eq!(strict.get("ProtectHome"), Some("yes"));
    assert_eq!(strict.get("RestrictNamespaces"), Some("yes"));
    assert!(strict.entries().len() > balanced.entries().len());

    let refused = apply_profile(PolicyProfile::Strict, &current, &[], false, 100);
    assert_eq!(refused.refusal, Some(ProfileRefusal::InsufficientEvidence));
    assert!(refused.policy.is_none());

    let stricter_current = policy("[Service]\nProtectHome=yes\n");
    let unsafe_profile = apply_profile(PolicyProfile::Balanced, &stricter_current, &[], true, 100);
    assert_eq!(unsafe_profile.refusal, Some(ProfileRefusal::UnsafeChange));
    assert!(unsafe_profile.policy.is_none());
}

#[test]
fn expiring_exceptions_apply_until_expiry_then_report_expired() {
    let current = policy("[Service]\n");
    let active = vec![PolicyException {
        directive: "ProtectSystem".to_owned(),
        value: Some("full".to_owned()),
        expires_unix_ms: 200,
        reason: "legacy workload".to_owned(),
    }];
    let applied = apply_profile(PolicyProfile::Strict, &current, &active, true, 100);
    let policy = applied.policy.expect("active exception applies");
    assert_eq!(policy.get("ProtectSystem"), Some("full"));
    assert!(applied.expired_exceptions.is_empty());

    let expired = apply_profile(PolicyProfile::Strict, &current, &active, true, 300);
    let policy = expired.policy.expect("expired exception ignored");
    assert_eq!(policy.get("ProtectSystem"), Some("strict"));
    assert_eq!(expired.expired_exceptions, vec!["ProtectSystem:expired"]);
}

#[test]
fn approved_baseline_drift_detects_regression_and_requires_exception_expiry_state() {
    let baseline_policy = policy("[Service]\nNoNewPrivileges=yes\nProtectSystem=strict\n");
    let baseline = ApprovedBaseline {
        unit: "demo.service".to_owned(),
        policy: baseline_policy,
        approved_by: "operator".to_owned(),
        approved_at_unix_ms: 10,
    };
    let same = policy("[Service]\nNoNewPrivileges=yes\nProtectSystem=strict\n");
    let unchanged = check_drift(&baseline, &same, &[], 100);
    assert!(unchanged.unchanged);
    assert!(!unchanged.regressed);

    let regressed = policy("[Service]\nNoNewPrivileges=no\nProtectSystem=strict\n");
    let drift = check_drift(&baseline, &regressed, &[], 100);
    assert!(!drift.comparison.changes.is_empty());
    assert!(drift.regressed);
    assert!(!drift.unchanged);

    let expired = vec![PolicyException {
        directive: "ProtectSystem".to_owned(),
        value: Some("full".to_owned()),
        expires_unix_ms: 50,
        reason: "temporary".to_owned(),
    }];
    let drift = check_drift(&baseline, &same, &expired, 100);
    assert!(!drift.unchanged);
    assert_eq!(drift.expired_exceptions, vec!["ProtectSystem:expired"]);
}
