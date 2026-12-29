//! Fixture v2 capture, replay, and merge regressions.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the fixture workflow contract directly"
)]

use std::os::unix::fs::PermissionsExt as _;

use sysdhardener_core::{
    AddressFamily, CoverageQuality, Error, EventOutcome, Fixture, FixtureFileSink, OutputSink,
    SourceId, merge_fixtures, parse_fixture, parse_fixture_v2, serialize_fixture_v2,
};

fn event(id: &str, family: AddressFamily, timestamp: i64) -> sysdhardener_core::ObservedEvent {
    sysdhardener_core::ObservedEvent::new_with_pid_cgroup(
        SourceId::from_static("SRC-12"),
        id.to_owned(),
        sysdhardener_core::FixtureTimestamp::from_raw_checked(timestamp),
        family,
        EventOutcome::Success,
        "args".to_owned(),
        Some(42),
        Some("/system.slice/demo.service".to_owned()),
    )
}

fn v2_fixture(id: &str, coverage: CoverageQuality) -> Fixture {
    Fixture::from_observation_with_id(
        id.to_owned(),
        vec![
            event("e1", AddressFamily::Inet, 100),
            event("e2", AddressFamily::Other("capability"), 200),
        ],
        coverage,
        3,
        true,
    )
}

#[test]
fn replay_cannot_hide_ring_loss_behind_zero_summary_counts() {
    let fixture = v2_fixture("ring", CoverageQuality::Complete);
    let mut wire: serde_json::Value =
        serde_json::from_slice(&serialize_fixture_v2(&fixture).unwrap()).unwrap();
    let fields = wire.as_object_mut().unwrap();
    fields.insert("dropped_events".into(), 0.into());
    fields.insert("truncated".into(), false.into());
    fields.insert(
        "bpf_collection".into(),
        serde_json::json!({
            "ring_bytes": 1_048_576, "received_records": 4, "kernel_dropped_records": 500
        }),
    );
    let parsed = parse_fixture(&serde_json::to_vec(&wire).unwrap()).unwrap();
    assert_eq!(parsed.dropped_events(), 500);
    assert!(parsed.truncated());
    assert_eq!(parsed.coverage(), CoverageQuality::Degraded);
    assert_eq!(parsed.bpf_collection().unwrap().received_records, 4);
    let merged = merge_fixtures(&[parsed, fixture]).unwrap();
    assert!(merged.bpf_collection().is_none());
    assert_eq!(merged.dropped_events(), 503);
    assert!(merged.truncated());
}

#[test]
fn v1_fixture_ignores_transport_counters() {
    let v1_bytes = br#"{"schema_version":1,"fixture_id":"v1","first_timestamp_unix_ms":0,"last_timestamp_unix_ms":1,"coverage":"complete","seen_events":1,"dropped_events":0,"events":[{"source_id":"SRC-01","event_id":"e1","timestamp_unix_ms":0,"address_family":"unix","outcome":"success","args":"x"}],"bpf_collection":{"ring_bytes":1048576,"received_records":4,"kernel_dropped_records":500}}"#;
    let parsed = parse_fixture(v1_bytes).expect("v1 parses");
    assert_eq!(parsed.schema_version().get(), 1);
    assert!(parsed.bpf_collection().is_none());
    assert_eq!(parsed.dropped_events(), 0);
    assert!(!parsed.truncated());
    assert_eq!(parsed.coverage(), CoverageQuality::Complete);
}

#[test]
fn manager_build_flag_requires_agreement_across_all_windows() {
    for left in [None, Some(true), Some(false)] {
        let a = v2_fixture("a", CoverageQuality::Complete).with_manager_bpf_framework(left);
        let bytes = serialize_fixture_v2(&a).unwrap();
        assert_eq!(parse_fixture(&bytes).unwrap().manager_bpf_framework(), left);
        for right in [None, Some(true), Some(false)] {
            let b = v2_fixture("b", CoverageQuality::Complete).with_manager_bpf_framework(right);
            let merged = merge_fixtures(&[a.clone(), b]).unwrap();
            assert_eq!(
                merged.manager_bpf_framework(),
                if left == right { left } else { None }
            );
        }
    }
}

#[test]
fn captured_v2_fixture_round_trips_with_provenance_and_loss() {
    let fixture = v2_fixture("window-a", CoverageQuality::Complete);
    let bytes = serialize_fixture_v2(&fixture).expect("fixture serializes");
    let parsed = parse_fixture(&bytes).expect("v2 fixture parses");
    assert_eq!(parsed.schema_version().get(), 2);
    assert_eq!(parsed.fixture_id(), "window-a");
    assert_eq!(parsed.coverage(), CoverageQuality::Complete);
    assert!(parsed.truncated());
    assert_eq!(parsed.seen_events(), 2);
    assert_eq!(parsed.dropped_events(), 3);
    assert_eq!(parsed.events().len(), 2);
    let capability = parsed.events().get(1).expect("capability event");
    assert_eq!(
        capability.address_family(),
        AddressFamily::Other("capability")
    );
    assert_eq!(capability.pid(), Some(42));
    assert_eq!(capability.cgroup(), Some("/system.slice/demo.service"));
}

#[test]
fn merge_preserves_window_provenance_and_worst_coverage() {
    let a = v2_fixture("window-a", CoverageQuality::Complete);
    let b = v2_fixture("window-b", CoverageQuality::Degraded);
    let merged = merge_fixtures(&[a, b]).expect("same-generation merge");
    assert_eq!(merged.schema_version().get(), 2);
    assert_eq!(merged.coverage(), CoverageQuality::Degraded);
    assert!(merged.truncated());
    assert_eq!(merged.seen_events(), 4);
    assert_eq!(merged.dropped_events(), 6);
    assert_eq!(merged.events().len(), 4);
    assert_eq!(merged.merged_from(), &["window-a", "window-b"]);
    let first_id = merged.events().first().expect("first event").event_id();
    let third_id = merged.events().get(2).expect("third event").event_id();
    assert!(first_id.starts_with("0:window-a:"), "{first_id}");
    assert!(third_id.starts_with("1:window-b:"), "{third_id}");

    let bytes = serialize_fixture_v2(&merged).expect("merged serializes");
    let reparsed = parse_fixture(&bytes).expect("merged v2 parses");
    assert_eq!(reparsed.merged_from(), &["window-a", "window-b"]);
    assert_eq!(reparsed.dropped_events(), 6);
}

#[test]
fn merge_rejects_mixed_schema_generations() {
    let v1_bytes = br#"{"schema_version":1,"fixture_id":"v1","first_timestamp_unix_ms":0,"last_timestamp_unix_ms":1,"coverage":"complete","seen_events":1,"dropped_events":0,"events":[{"source_id":"SRC-01","event_id":"e1","timestamp_unix_ms":0,"address_family":"unix","outcome":"success","args":"x"}]}"#;
    let v1 = parse_fixture(v1_bytes).expect("v1 parses");
    let v2 = v2_fixture("window-a", CoverageQuality::Complete);
    let error = merge_fixtures(&[v1, v2]).expect_err("mixed generations must reject");
    assert!(matches!(error, Error::MergeSchemaIncompatible { .. }));
}

#[test]
fn merge_rejects_empty_input_and_v2_parser_rejects_v1() {
    assert!(matches!(merge_fixtures(&[]), Err(Error::MergeEmpty)));
    let v1_bytes = br#"{"schema_version":1,"fixture_id":"v1","first_timestamp_unix_ms":0,"last_timestamp_unix_ms":0,"coverage":"complete","seen_events":0,"dropped_events":0,"events":[]}"#;
    assert!(matches!(
        parse_fixture_v2(v1_bytes),
        Err(Error::SchemaUnknown { .. })
    ));
}

#[test]
fn v1_rejects_live_only_family_but_v2_accepts_it() {
    let v2_bytes = br#"{"schema_version":2,"fixture_id":"cap","first_timestamp_unix_ms":0,"last_timestamp_unix_ms":0,"coverage":"complete","seen_events":1,"dropped_events":0,"truncated":false,"events":[{"source_id":"SRC-14","event_id":"e1","timestamp_unix_ms":0,"address_family":"capability","outcome":"unknown","args":"ebpf"}]}"#;
    let v2 = parse_fixture(v2_bytes).expect("v2 capability tag parses");
    assert_eq!(
        v2.events().first().expect("event").address_family(),
        AddressFamily::Other("capability")
    );
    let v1_text = String::from_utf8(v2_bytes.to_vec()).expect("utf8");
    let v1_text = v1_text.replace("\"schema_version\":2", "\"schema_version\":1");
    assert!(matches!(
        parse_fixture(&v1_text.into_bytes()),
        Err(Error::AddressFamilyUnknown(_))
    ));
}

#[test]
fn fixture_sink_writes_atomic_0600_capture() {
    let path = std::env::temp_dir().join(format!(
        "sysdhardener-capture-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    let fixture = v2_fixture("window-sink", CoverageQuality::Complete);
    let sink = FixtureFileSink::new(&path, &fixture).expect("sink constructs");
    sink.write().expect("capture writes");
    let mode = std::fs::metadata(&path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let parsed =
        parse_fixture(&std::fs::read(&path).expect("capture readable")).expect("capture parses");
    assert_eq!(parsed.fixture_id(), "window-sink");
    let _ = std::fs::remove_file(path);
}

#[test]
fn syscall_metadata_known_gaps_and_syscall_family_round_trip_and_merge() {
    let event = event("e1", AddressFamily::Other("syscall"), 300)
        .with_syscall_metadata(Some("read".to_owned()), true);
    let fixture = Fixture::from_observation_with_id(
        "window-syscall".to_owned(),
        vec![event],
        CoverageQuality::Complete,
        0,
        false,
    )
    .with_known_gaps(vec!["getpeername".to_owned()]);
    let bytes = serialize_fixture_v2(&fixture).expect("fixture serializes");
    let parsed = parse_fixture(&bytes).expect("fixture parses");
    let parsed_event = parsed.events().first().expect("event");
    assert_eq!(
        parsed_event.address_family(),
        AddressFamily::Other("syscall")
    );
    assert_eq!(parsed_event.syscall(), Some("read"));
    assert!(parsed_event.args_unknown());
    assert_eq!(parsed.known_gaps(), &["getpeername"]);
    assert_eq!(parsed.windows_evaluated(), 1);

    let merged = merge_fixtures(&[parsed.clone(), parsed]).expect("merge");
    assert_eq!(merged.windows_evaluated(), 1);
    assert_eq!(merged.known_gaps(), &["getpeername"]);
    let merged_event = merged.events().first().expect("merged event");
    assert_eq!(merged_event.syscall(), Some("read"));
    assert!(merged_event.args_unknown());
}

#[test]
fn malformed_syscall_metadata_is_rejected() {
    let bytes = br#"{"schema_version":2,"fixture_id":"bad-syscall","first_timestamp_unix_ms":0,"last_timestamp_unix_ms":0,"coverage":"complete","seen_events":1,"dropped_events":0,"truncated":false,"events":[{"source_id":"SRC-12","event_id":"e1","timestamp_unix_ms":0,"address_family":"syscall","outcome":"success","args":"x","syscall":" "}]}"#;
    assert!(matches!(
        parse_fixture(bytes),
        Err(Error::SyscallMetadataMalformed { index: 0 })
    ));
}

#[test]
fn report_coverage_includes_syscalls_domain_not_applicable_by_default() {
    let fixture = v2_fixture("window-coverage", CoverageQuality::Complete);
    let summary = sysdhardener_core::run_analysis_from_fixture(
        &fixture,
        sysdhardener_core::Capability::ExpectedRoot,
        &sysdhardener_core::RestrictAddressFamilies::record(),
        0,
        None,
        &[],
    )
    .expect("analysis runs");
    let report: serde_json::Value = serde_json::from_slice(&summary.report_bytes).expect("json");
    let domains = report
        .get("coverage")
        .and_then(serde_json::Value::as_array)
        .expect("coverage array");
    assert!(domains.iter().any(|entry| {
        entry.get("domain") == Some(&serde_json::json!("syscalls"))
            && entry.get("state") == Some(&serde_json::json!("not_applicable"))
    }));
}
