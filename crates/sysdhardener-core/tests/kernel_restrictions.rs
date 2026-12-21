//! Kernel, clock, and hostname restriction mapping and version-gating tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the kernel restriction contract"
)]

use sysdhardener_core::{
    AddressFamily, Capability, CoverageQuality, EventLoss, EventOutcome, Fixture, FixtureTimestamp,
    ObservedEvent, RestrictAddressFamilies, SourceId, SystemdVersion, derive_kernel_restrictions,
    parse_fixture, run_analysis_from_fixture,
};

fn syscall_event(id: &str, syscall: &str, outcome: EventOutcome) -> ObservedEvent {
    ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        id.to_owned(),
        FixtureTimestamp::from_raw_checked(100),
        AddressFamily::Other("capability"),
        outcome,
        format!("{syscall} family=capability ret=0"),
    )
}

fn event_loss(dropped: u32) -> EventLoss {
    let fixture = Fixture::from_observation(vec![], CoverageQuality::Complete, dropped, false);
    let summary = run_analysis_from_fixture(
        &fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        None,
        &[],
    )
    .expect("empty analysis");
    summary.finding.event_loss()
}

fn zero_loss() -> EventLoss {
    event_loss(0)
}

fn values(events: &[ObservedEvent], host: Option<SystemdVersion>) -> Vec<String> {
    derive_kernel_restrictions(
        events,
        Capability::ExpectedRoot,
        CoverageQuality::Complete,
        zero_loss(),
        host,
    )
    .into_iter()
    .map(|finding| finding.directive().to_owned())
    .collect()
}

#[test]
fn absent_evidence_with_complete_coverage_emits_all_four_candidates() {
    let findings = derive_kernel_restrictions(
        &[],
        Capability::ExpectedRoot,
        CoverageQuality::Complete,
        zero_loss(),
        Some(SystemdVersion { major: 255 }),
    );
    let directives: Vec<&str> = findings
        .iter()
        .map(sysdhardener_core::Finding::directive)
        .collect();
    assert_eq!(
        directives,
        vec![
            "ProtectKernelModules",
            "ProtectKernelLogs",
            "ProtectClock",
            "ProtectHostname"
        ]
    );
    for finding in findings {
        assert_eq!(finding.recommended_value(), Some("yes"));
        assert_eq!(finding.evidence_domain().as_str(), "capabilities");
        assert!(finding.evidence_sufficient());
    }
}

#[test]
fn exercising_each_syscall_suppresses_only_its_directive() {
    let events = vec![
        syscall_event("e1", "finit_module", EventOutcome::Success),
        syscall_event("e2", "syslog", EventOutcome::Success),
        syscall_event("e3", "clock_settime", EventOutcome::Success),
        syscall_event("e4", "sethostname", EventOutcome::Success),
    ];
    let directives = values(&events, Some(SystemdVersion { major: 255 }));
    assert!(
        directives.is_empty(),
        "all four must be suppressed: {directives:?}"
    );

    let only_module = vec![syscall_event("e1", "delete_module", EventOutcome::Success)];
    assert_eq!(
        values(&only_module, Some(SystemdVersion { major: 255 })),
        vec!["ProtectKernelLogs", "ProtectClock", "ProtectHostname"]
    );
}

#[test]
fn failed_syscall_attempt_does_not_suppress_a_restriction() {
    let events = vec![syscall_event("e1", "init_module", EventOutcome::Error)];
    let directives = values(&events, Some(SystemdVersion { major: 255 }));
    assert!(directives.contains(&"ProtectKernelModules".to_owned()));
}

#[test]
fn incomplete_coverage_or_event_loss_emits_no_absence_candidate() {
    let degraded = derive_kernel_restrictions(
        &[],
        Capability::ExpectedRoot,
        CoverageQuality::Degraded,
        zero_loss(),
        Some(SystemdVersion { major: 255 }),
    );
    assert!(degraded.is_empty());

    let non_root = derive_kernel_restrictions(
        &[],
        Capability::DegradedNonRoot,
        CoverageQuality::Complete,
        zero_loss(),
        Some(SystemdVersion { major: 255 }),
    );
    assert!(non_root.is_empty());

    let lossy = event_loss(1);
    let with_loss = derive_kernel_restrictions(
        &[],
        Capability::ExpectedRoot,
        CoverageQuality::Complete,
        lossy,
        Some(SystemdVersion { major: 255 }),
    );
    assert!(with_loss.is_empty());
}

#[test]
fn each_directive_is_version_gated() {
    let at_231 = values(&[], Some(SystemdVersion { major: 231 }));
    assert!(at_231.is_empty(), "231: {at_231:?}");
    assert_eq!(
        values(&[], Some(SystemdVersion { major: 232 })),
        vec!["ProtectKernelModules"]
    );
    assert_eq!(
        values(&[], Some(SystemdVersion { major: 242 })),
        vec!["ProtectKernelModules", "ProtectHostname"]
    );
    assert_eq!(
        values(&[], Some(SystemdVersion { major: 244 })),
        vec![
            "ProtectKernelModules",
            "ProtectKernelLogs",
            "ProtectHostname"
        ]
    );
    assert_eq!(
        values(&[], Some(SystemdVersion { major: 245 })),
        vec![
            "ProtectKernelModules",
            "ProtectKernelLogs",
            "ProtectClock",
            "ProtectHostname"
        ]
    );
    assert_eq!(
        values(&[], None),
        vec![
            "ProtectKernelModules",
            "ProtectKernelLogs",
            "ProtectClock",
            "ProtectHostname"
        ],
        "unknown host remains conservative"
    );
}

#[test]
fn canonical_fixture_suppresses_observed_syscalls_and_ignores_errors() {
    let bytes = std::fs::read("tests/fixtures/kernel-restrictions.json").expect("fixture");
    let fixture = parse_fixture(&bytes).expect("kernel fixture parses");
    let summary = run_analysis_from_fixture(
        &fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        Some(SystemdVersion { major: 255 }),
        &[],
    )
    .expect("analysis");
    let directives: Vec<&str> = summary
        .findings
        .iter()
        .map(sysdhardener_core::Finding::directive)
        .collect();
    assert!(!directives.contains(&"ProtectHostname"));
    assert!(directives.contains(&"ProtectKernelModules"));
    assert!(directives.contains(&"ProtectKernelLogs"));
    assert!(directives.contains(&"ProtectClock"));
}

#[test]
fn analysis_pipeline_emits_kernel_restrictions_only_with_sufficient_coverage() {
    let events = vec![syscall_event("e1", "sethostname", EventOutcome::Success)];
    let fixture = Fixture::from_observation(events, CoverageQuality::Complete, 0, false);
    let summary = run_analysis_from_fixture(
        &fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        10,
        Some(SystemdVersion { major: 255 }),
        &[],
    )
    .expect("analysis");
    let directives: Vec<&str> = summary
        .findings
        .iter()
        .map(sysdhardener_core::Finding::directive)
        .collect();
    assert!(directives.contains(&"ProtectKernelModules"));
    assert!(directives.contains(&"ProtectKernelLogs"));
    assert!(directives.contains(&"ProtectClock"));
    assert!(!directives.contains(&"ProtectHostname"));
}
