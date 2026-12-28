//! Tests for workload coverage, user paths, trigger discovery, and policy diffs.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on extension behavior"
)]

use std::path::{Path, PathBuf};

use sysdhardener_core::{
    AddressFamily, CoverageQuality, EffectivePolicy, EventOutcome, Fixture, FixtureTimestamp,
    ObservedEvent, SourceId, UnitFragment, UnitSearchPaths, WorkloadActivity, render_policy_diff,
    resolve_audit_unit, summarize_workload,
};

fn temp_root(label: &str) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "sysd-phase6-{label}-{}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).expect("temp root");
    root
}

fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("parent");
    }
    std::fs::write(path, text).expect("write");
}

fn event(id: &str, family: AddressFamily, args: &str, syscall: Option<&str>) -> ObservedEvent {
    ObservedEvent::new(
        SourceId::from_static("SRC-12"),
        id.to_owned(),
        FixtureTimestamp::from_raw_checked(100),
        family,
        EventOutcome::Success,
        args.to_owned(),
    )
    .with_syscall_metadata(syscall.map(ToOwned::to_owned), false)
}

#[test]
fn workload_coverage_distinguishes_exercised_and_inferred_absent_domains() {
    let fixture = Fixture::from_observation_with_id(
        "workload".to_owned(),
        vec![
            event("e1", AddressFamily::Inet, "socket family=inet ret=3", None),
            event(
                "e2",
                AddressFamily::Other("fs"),
                "openat family=fs ret=3 path=/etc/demo write=false",
                None,
            ),
            event(
                "e3",
                AddressFamily::Other("syscall"),
                "read family=syscall ret=1",
                Some("read"),
            ),
        ],
        CoverageQuality::Complete,
        0,
        false,
    )
    .with_provenance(
        Some("/usr/bin/demo".to_owned()),
        None,
        Some("normal".to_owned()),
        Some(250),
    );
    let coverage = summarize_workload(&fixture);
    assert_eq!(coverage.scenarios, vec!["normal"]);
    assert_eq!(coverage.duration_ms, 250);
    let find = |name: &str| {
        coverage
            .domains
            .iter()
            .find(|domain| domain.domain.as_str() == name)
            .expect("domain present")
    };
    assert_eq!(
        find("address_families").activity,
        WorkloadActivity::Exercised
    );
    assert_eq!(find("address_families").events, 1);
    assert_eq!(find("filesystem").activity, WorkloadActivity::Exercised);
    assert_eq!(find("syscalls").activity, WorkloadActivity::Exercised);
    assert_eq!(
        find("capabilities").activity,
        WorkloadActivity::InferredAbsent
    );
    assert_eq!(
        find("process_tree").activity,
        WorkloadActivity::NotApplicable
    );
}

#[test]
fn incomplete_coverage_never_reports_inferred_absence() {
    let fixture = Fixture::from_observation_with_id(
        "degraded".to_owned(),
        Vec::new(),
        CoverageQuality::Degraded,
        0,
        false,
    );
    let coverage = summarize_workload(&fixture);
    let address = coverage
        .domains
        .iter()
        .find(|domain| domain.domain.as_str() == "address_families")
        .expect("address domain");
    assert_eq!(address.activity, WorkloadActivity::Unknown);
}

#[test]
fn trigger_discovery_handles_service_and_trigger_inputs() {
    let root = temp_root("triggers");
    let dir = root.join("units");
    write(
        &dir.join("demo.service"),
        "[Service]\nExecStart=/bin/true\nNoNewPrivileges=yes\n",
    );
    write(
        &dir.join("demo.socket"),
        "[Socket]\nListenStream=/run/demo.sock\nSocketMode=0660\nService=demo.service\n",
    );
    write(
        &dir.join("demo.timer"),
        "[Timer]\nOnCalendar=daily\nUnit=demo.service\n",
    );
    write(
        &dir.join("other.timer"),
        "[Timer]\nOnCalendar=hourly\nUnit=other.service\n",
    );
    write(
        &dir.join("other.service"),
        "[Service]\nExecStart=/bin/true\n",
    );
    let paths = UnitSearchPaths::new(vec![dir]);
    let service = resolve_audit_unit("demo.service", &paths).expect("service resolves");
    assert_eq!(service.requested_unit, "demo.service");
    assert_eq!(service.triggers.len(), 2);
    let socket = service
        .triggers
        .iter()
        .find(|entry| entry.unit == "demo.socket")
        .expect("socket trigger");
    assert!(socket
        .settings
        .iter()
        .any(|setting| setting.directive == "ListenStream"
            && setting.value == "/run/demo.sock"));

    let trigger = resolve_audit_unit("demo.socket", &paths).expect("socket resolves");
    assert_eq!(trigger.requested_unit, "demo.socket");
    assert_eq!(trigger.service.name, "demo.service");
    assert!(
        trigger
            .triggers
            .iter()
            .any(|entry| entry.unit == "demo.socket")
    );
    let other = resolve_audit_unit("other.timer", &paths).expect("timer resolves");
    assert_eq!(other.service.name, "other.service");
    std::fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn policy_diff_is_unified_and_redacts_sensitive_values() {
    let current = EffectivePolicy::parse(&[UnitFragment {
        label: "demo.service".to_owned(),
        text: "[Service]\nNoNewPrivileges=yes\nProtectSystem=full\nEnvironment=TOKEN=old-secret\n"
            .to_owned(),
    }])
    .expect("current parse");
    let candidate = EffectivePolicy::parse(&[
        UnitFragment {
            label: "demo.service".to_owned(),
            text: "[Service]\nNoNewPrivileges=yes\nProtectSystem=strict\nReadWritePaths=/var/lib/demo\nEnvironment=TOKEN=new-secret\n"
                .to_owned(),
        },
    ])
    .expect("candidate parse");
    let diff = render_policy_diff("demo.service", &current, &candidate);
    assert!(diff.starts_with("--- a/demo.service\n+++ b/demo.service\n"));
    assert!(diff.contains("@@ -1,3 +1,4 @@"));
    assert!(diff.contains("-ProtectSystem=full"));
    assert!(diff.contains("+ProtectSystem=strict"));
    assert!(diff.contains("+ReadWritePaths=/var/lib/demo"));
    assert!(diff.contains("Environment=<redacted>"));
    assert!(!diff.contains("old-secret"));
    assert!(!diff.contains("new-secret"));
}
