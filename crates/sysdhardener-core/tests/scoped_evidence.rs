//! Mixed evidence must select the same settings across configuration sinks.
#![allow(clippy::unwrap_used, reason = "test fixtures are known valid")]

use sysdhardener_core::{
    AddressFamily, Capability, CoverageQuality, EventOutcome, EvidenceContext, Fixture,
    FixtureTimestamp, ObservedEvent, OutputSummary, REQUIRED_SCENARIOS, RestrictAddressFamilies,
    SourceId, TargetStatus, merge_fixtures, parse_fixture_v2,
    run_analysis_from_fixture_with_context, serialize_fixture_v2, to_nixos,
};

fn event(time: i64, family: AddressFamily, syscall: &str, args: &str) -> ObservedEvent {
    ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        format!("event-{time}"),
        FixtureTimestamp::from_raw_checked(time),
        family,
        EventOutcome::Success,
        format!("{syscall} {args}"),
    )
    .with_syscall_metadata(Some(syscall.to_owned()), false)
}

fn mixed() -> Fixture {
    Fixture::from_observation(
        vec![
            event(1, AddressFamily::Inet, "socket", "family=inet ret=3"),
            event(2, AddressFamily::Other("capability"), "mount", "ret=0"),
            event(
                3,
                AddressFamily::Other("fs"),
                "openat",
                "family=fs path=/var/lib/app write=true ret=4",
            ),
        ],
        CoverageQuality::Complete,
        0,
        false,
    )
    .with_capture_metadata(None, Some(262))
}

fn analyze(fixture: &Fixture, gaps: &[&'static str], context: EvidenceContext) -> OutputSummary {
    run_analysis_from_fixture_with_context(
        fixture,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
        0,
        None,
        gaps,
        context,
    )
    .unwrap()
}

#[test]
fn scoped_gaps_preserve_independent_settings() {
    for gap in ["getpeername", "getsockname", "socketpair", "setpriority"] {
        let fixture = mixed().with_known_gaps(vec![gap.to_owned()]);
        let summary = analyze(&fixture, &[], EvidenceContext::fixture());
        assert!(summary.actionability.is_actionable());
        let config = summary.concise.lines().join("\n");
        let nix = to_nixos("demo", &summary.findings);
        for output in [config, nix] {
            assert!(output.contains("ProtectSystem"), "{output}");
            assert_eq!(
                output.contains("RestrictAddressFamilies"),
                gap == "setpriority"
            );
            assert_eq!(
                output.contains("CapabilityBoundingSet"),
                gap != "setpriority"
            );
            assert!(!output.contains("AmbientCapabilities"));
        }
        assert!(String::from_utf8_lossy(&summary.report_bytes).contains(gap));
    }
}

#[test]
fn global_blockers_cannot_be_masked_by_scoped_gaps() {
    let fixture = mixed().with_known_gaps(vec!["getpeername".to_owned()]);
    for (gaps, context) in [
        (vec!["unknown_syscall"], EvidenceContext::fixture()),
        (vec!["observer_probe_failed"], EvidenceContext::fixture()),
        (vec!["partial_attach"], EvidenceContext::fixture()),
        (vec!["future_gap"], EvidenceContext::fixture()),
        (vec![], EvidenceContext::live_observed_incomplete()),
        (
            vec![],
            EvidenceContext::live_observed().with_target_outcome(TargetStatus::Exited { code: 2 }),
        ),
        (
            vec![],
            EvidenceContext::fixture().with_identity(None, None, true, None),
        ),
    ] {
        let summary = analyze(&fixture, &gaps, context);
        assert!(!summary.actionability.is_actionable());
        assert_eq!(summary.concise.lines().len(), 2);
        assert!(
            summary
                .findings
                .iter()
                .all(sysdhardener_core::Finding::is_advisory)
        );
        assert!(!to_nixos("demo", &summary.findings).contains("ProtectSystem"));
    }
}

fn windows() -> Vec<Fixture> {
    REQUIRED_SCENARIOS
        .iter()
        .zip(1_i64..)
        .map(|(scenario, time)| {
            Fixture::from_observation_with_id(
                (*scenario).to_owned(),
                vec![event(
                    time,
                    AddressFamily::Other("syscall"),
                    if time == 5 { "mount" } else { "read" },
                    "ret=0",
                )],
                CoverageQuality::Complete,
                0,
                false,
            )
            .with_provenance(
                Some("/bin/demo".to_owned()),
                Some("1".to_owned()),
                Some((*scenario).to_owned()),
                Some(1),
            )
            .with_capture_architecture(std::env::consts::ARCH)
            .with_capture_metadata(None, Some(262))
        })
        .collect()
}

#[test]
fn automatic_filter_is_native_and_excludes_observed_calls_across_windows() {
    let fixture = merge_fixtures(&windows()).unwrap();
    let bytes = serialize_fixture_v2(&fixture).unwrap();
    let parsed = parse_fixture_v2(&bytes).unwrap();
    let summary = analyze(&parsed, &[], EvidenceContext::fixture());
    let config = summary.concise.lines();
    let filter = config
        .iter()
        .find_map(|line| line.strip_prefix("SystemCallFilter=~"))
        .unwrap();
    assert!(!filter.contains('@'));
    assert!(filter.split_whitespace().any(|name| name == "reboot"));
    assert!(!filter.split_whitespace().any(|name| name == "mount"));
    let lone_filter = summary
        .findings
        .iter()
        .find(|f| f.directive() == "SystemCallFilter")
        .unwrap();
    let subset = std::slice::from_ref(lone_filter);
    assert!(!to_nixos("demo", subset).contains("SystemCall"));
    assert!(
        !sysdhardener_core::project_concise(subset)
            .unwrap()
            .has_settings()
    );
    assert!(
        config
            .iter()
            .any(|line| line == "SystemCallArchitectures=native")
    );
    assert!(
        config
            .iter()
            .any(|line| line == "SystemCallErrorNumber=EPERM")
    );
}

#[test]
fn malformed_provenance_and_partial_syscall_sets_do_not_qualify() {
    let fixture = merge_fixtures(&windows()).unwrap();
    let bytes = serialize_fixture_v2(&fixture).unwrap();
    let original: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    for (pointer, value) in [
        ("/windows", serde_json::json!([])),
        ("/windows/1/first_timestamp_unix_ms", serde_json::json!(1)),
        ("/windows/2/fixture_id", serde_json::json!("startup")),
        ("/windows/3/executable_version", serde_json::Value::Null),
        ("/events/3/timestamp_unix_ms", serde_json::json!(1)),
        ("/events/4/syscall", serde_json::Value::Null),
        ("/events/4/syscall", serde_json::json!("unknown_call")),
        ("/capture_architecture", serde_json::Value::Null),
    ] {
        let mut wire = original.clone();
        *wire.pointer_mut(pointer).unwrap() = value;
        let parsed = parse_fixture_v2(&serde_json::to_vec(&wire).unwrap()).unwrap();
        let summary = analyze(&parsed, &[], EvidenceContext::fixture());
        assert!(summary.actionability.is_actionable(), "{pointer}");
        assert!(
            !to_nixos("demo", &summary.findings).contains("SystemCall"),
            "{pointer}"
        );
    }
}

#[test]
fn ineligible_automatic_policy_does_not_fail_an_ordinary_run() {
    let mut inputs = windows();
    let complete = merge_fixtures(&inputs).unwrap();
    let _ = inputs.pop();
    let incomplete = merge_fixtures(&inputs).unwrap();
    inputs.push(complete.clone().with_capture_architecture("other"));
    let mixed = merge_fixtures(&inputs).unwrap();
    assert!(mixed.capture_architecture().is_none());
    for fixture in [
        mixed,
        incomplete,
        complete.clone().with_target_systemd_version(Some(259)),
        complete.with_capture_architecture("other"),
    ] {
        let summary = analyze(&fixture, &[], EvidenceContext::fixture());
        assert!(summary.actionability.is_actionable());
        assert!(
            !summary
                .findings
                .iter()
                .any(|f| f.directive().starts_with("SystemCall"))
        );
    }
}
