//! Effective policy comparison, weakening guard, implications, and SD audits.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on policy comparison and assessments"
)]

use sysdhardener_core::{
    AssessmentStatus, ChangeClass, EffectivePolicy, UnitFragment, assess_unit_policy,
    compare_policies, policy_implications, validate_policy,
};

fn policy(text: &str) -> EffectivePolicy {
    EffectivePolicy::parse(&[UnitFragment {
        label: "test.conf".to_owned(),
        text: text.to_owned(),
    }])
    .expect("policy parses")
}

#[test]
fn scalar_strength_changes_classify_and_block_weakening() {
    let current = policy("[Service]\nProtectSystem=strict\nProtectHome=read-only\n");
    let stronger = policy("[Service]\nProtectSystem=strict\nProtectHome=yes\n");
    let stronger_cmp = compare_policies(&current, &stronger);
    assert!(!stronger_cmp.weakened && !stronger_cmp.blocked);
    assert_eq!(
        stronger_cmp.changes.first().map(|change| change.class),
        Some(ChangeClass::Stronger)
    );
    let weaker = policy("[Service]\nProtectSystem=full\nProtectHome=read-only\n");
    let weaker_cmp = compare_policies(&current, &weaker);
    assert!(weaker_cmp.weakened && weaker_cmp.blocked);
    assert_eq!(
        weaker_cmp.changes.first().map(|change| change.class),
        Some(ChangeClass::Weaker)
    );
}

#[test]
fn list_directives_use_subset_superset_and_drop_semantics() {
    let current = policy(
        "[Service]\nRestrictAddressFamilies=AF_UNIX AF_INET\nReadWritePaths=/var/a\nCapabilityBoundingSet=~CAP_SYS_ADMIN\n",
    );
    let stronger = policy(
        "[Service]\nRestrictAddressFamilies=AF_UNIX\nReadWritePaths=/var/a\nCapabilityBoundingSet=~CAP_SYS_ADMIN ~CAP_MKNOD\n",
    );
    let cmp = compare_policies(&current, &stronger);
    assert!(!cmp.blocked && !cmp.weakened, "cmp: {cmp:?}");
    let weaker = policy(
        "[Service]\nRestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK\nReadWritePaths=/var/a /etc\nCapabilityBoundingSet=~CAP_SYS_ADMIN\n",
    );
    let cmp = compare_policies(&current, &weaker);
    assert!(cmp.weakened && cmp.blocked);
    let disjoint = policy(
        "[Service]\nRestrictAddressFamilies=AF_PACKET\nReadWritePaths=/var/a\nCapabilityBoundingSet=~CAP_SYS_ADMIN\n",
    );
    let cmp = compare_policies(&current, &disjoint);
    assert!(cmp.blocked && !cmp.weakened, "disjoint change is ambiguous");
    assert!(
        cmp.changes
            .iter()
            .any(|change| change.class == ChangeClass::Ambiguous)
    );
}

#[test]
fn invalid_values_and_conflicts_are_reported_as_notes() {
    let bad = policy("[Service]\nProtectSystem=bogus\nNoNewPrivileges=maybe\n");
    let errors = validate_policy(&bad);
    assert!(errors.len() >= 2, "errors: {errors:?}");
    let cmp = compare_policies(&policy("[Service]\n"), &bad);
    assert!(cmp.blocked);
    assert!(!cmp.notes.is_empty());

    let conflict = policy(
        "[Service]\nPrivateUsers=yes\nRestrictFileSystems=ext4\nProtectSystem=strict\nDelegate=yes\n",
    );
    let notes = policy_implications(&conflict);
    assert!(
        notes
            .iter()
            .any(|note| note.contains("ProtectSystem=strict"))
    );
    assert!(
        notes
            .iter()
            .any(|note| note.contains("RestrictFileSystems"))
    );
    assert!(notes.iter().any(|note| note.contains("Delegate=yes")));
}

#[test]
fn sd_assessments_cover_roots_identities_helpers_and_inapplicable_cases() {
    let root_unit = assess_unit_policy(&policy(
        "[Service]\nUser=root\nSupplementaryGroups=video\nNotifyAccess=all\nDelegate=yes\nRootDirectory=/srv/root\n",
    ));
    let sd02 = root_unit.iter().find(|a| a.id == "SD-02").expect("SD-02");
    assert_eq!(sd02.status, AssessmentStatus::ManualReview);
    assert!(sd02.recommendation.is_some());
    let sd03 = root_unit.iter().find(|a| a.id == "SD-03").expect("SD-03");
    assert_eq!(sd03.status, AssessmentStatus::ManualReview);
    let sd04 = root_unit.iter().find(|a| a.id == "SD-04").expect("SD-04");
    assert_eq!(sd04.status, AssessmentStatus::ManualReview);
    let sd05 = root_unit.iter().find(|a| a.id == "SD-05").expect("SD-05");
    assert_eq!(sd05.status, AssessmentStatus::ManualReview);
    let sd06 = root_unit.iter().find(|a| a.id == "SD-06").expect("SD-06");
    assert_eq!(sd06.status, AssessmentStatus::ManualReview);
    let sd08 = root_unit.iter().find(|a| a.id == "SD-08").expect("SD-08");
    assert_eq!(sd08.status, AssessmentStatus::ManualReview);

    let dedicated = assess_unit_policy(&policy(
        "[Service]\nUser=app\nNoNewPrivileges=yes\nKeyringMode=private\n",
    ));
    assert_eq!(
        dedicated.iter().find(|a| a.id == "SD-01").map(|a| a.status),
        Some(AssessmentStatus::AlreadyHardened)
    );
    assert_eq!(
        dedicated.iter().find(|a| a.id == "SD-02").map(|a| a.status),
        Some(AssessmentStatus::Pass)
    );
    assert_eq!(
        dedicated.iter().find(|a| a.id == "SD-07").map(|a| a.status),
        Some(AssessmentStatus::AlreadyHardened)
    );
    assert_eq!(
        dedicated.iter().find(|a| a.id == "SD-08").map(|a| a.status),
        Some(AssessmentStatus::NotApplicable)
    );

    let dynamic = assess_unit_policy(&policy("[Service]\nDynamicUser=yes\n"));
    assert_eq!(
        dynamic.iter().find(|a| a.id == "SD-02").map(|a| a.status),
        Some(AssessmentStatus::Pass)
    );
    let plain = assess_unit_policy(&policy("[Service]\n"));
    assert_eq!(
        plain.iter().find(|a| a.id == "SD-01").map(|a| a.status),
        Some(AssessmentStatus::Improvement)
    );
    assert_eq!(
        plain.iter().find(|a| a.id == "SD-05").map(|a| a.status),
        Some(AssessmentStatus::NotApplicable)
    );
}
