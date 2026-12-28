//! Fixture-only review integration: evidence, gates and rendering.

#![allow(clippy::expect_used, reason = "assert fixture and CLI contracts")]

mod common;

use std::process::Command;

use common::{binary_path, fixture_path, unique_tempdir};
use serde_json::Value;

fn explain(events: &[(&str, &str, &str)], options: &[&str]) -> String {
    explain_with_build(events, options, None)
}

fn explain_with_build(
    events: &[(&str, &str, &str)],
    options: &[&str],
    build: Option<bool>,
) -> String {
    let dir = unique_tempdir("review");
    let path = dir.path().join("input.json");
    let events: Vec<_> = events
        .iter()
        .enumerate()
        .map(|(i, (family, args, outcome))| {
            serde_json::json!({
                "source_id":"SRC-01", "event_id":format!("evt-{i}"),
                "timestamp_unix_ms":1_700_000_000_000_i64, "address_family":family,
                "args":args, "outcome":outcome
            })
        })
        .collect();
    let mut fixture = serde_json::json!({
        "schema_version":2, "fixture_id":"review", "coverage":"complete",
        "first_timestamp_unix_ms":1_700_000_000_000_i64, "last_timestamp_unix_ms":1_700_000_000_000_i64,
        "seen_events":events.len(), "dropped_events":0, "events":events
    });
    if let Some(flag) = build {
        let fields = fixture.as_object_mut().expect("fixture object");
        fields.insert("capture_systemd_version".into(), Value::from(262));
        fields.insert("manager_bpf_framework".into(), Value::Bool(flag));
    }
    std::fs::write(&path, fixture.to_string()).expect("write fixture");
    let output = Command::new(binary_path())
        .arg("explain")
        .arg(path)
        .args(options)
        .output()
        .expect("run explain");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8")
}

#[test]
fn replay_requires_matching_captured_manager_flags() {
    for (flag, target, label, blocked) in [
        (None, "262", "unknown", Some("bpf_framework_unknown")),
        (
            Some(false),
            "262",
            "disabled",
            Some("bpf_framework_disabled"),
        ),
        (Some(true), "261", "unknown", Some("bpf_framework_unknown")),
        (
            Some(true),
            "262",
            "build_present_enforcement_unverified",
            None,
        ),
    ] {
        let text = explain_with_build(
            &[("inet", "bind endpoint=0.0.0.0:80 protocol=6", "success")],
            &["--json", "--target-systemd-version", target],
            flag,
        );
        let report: Value = serde_json::from_str(&text).expect("JSON");
        for setting in [
            "SocketBindAllow",
            "SocketBindDeny",
            "RestrictNetworkInterfaces",
        ] {
            let row = entry(&report, setting);
            assert_eq!(row.get("manager_bpf_framework"), Some(&Value::from(label)));
            if let Some(status) = blocked {
                assert_eq!(row.get("status"), Some(&Value::from(status)));
            } else if setting != "RestrictNetworkInterfaces" {
                assert_eq!(row.get("status"), Some(&Value::from("manual_review")));
            }
        }
        assert!(
            entry(&report, "PrivateMounts=yes")
                .get("manager_bpf_framework")
                .is_none()
        );
    }
}

fn entry<'a>(report: &'a Value, setting: &str) -> &'a Value {
    report
        .pointer("/hardening_review")
        .and_then(Value::as_array)
        .expect("reviews")
        .iter()
        .find(|row| row.get("setting").and_then(Value::as_str) == Some(setting))
        .expect("setting")
}

#[test]
fn bind_samples_do_not_infer_protocol_or_service_ownership() {
    let text = explain(
        &[
            ("inet", "bind endpoint=0.0.0.0:80 protocol=6", "success"),
            ("inet6", "bind endpoint=[::]:0 protocol=udp", "success"),
            ("inet", "bind 127.0.0.1:8080", "success"),
            ("inet", "bind endpoint=[::1]:90 protocol=17", "success"),
            (
                "inet",
                "bind endpoint=127.0.0.1:99 protocol=udp activated=true",
                "success",
            ),
            ("inet", "connect endpoint=127.0.0.1:443", "success"),
        ],
        &["--json", "--target-systemd-version", "262"],
    );
    let report: Value = serde_json::from_str(&text).expect("JSON");
    let row = entry(&report, "SocketBindAllow");
    assert_eq!(row.pointer("/evidence/matches"), Some(&Value::from(5)));
    assert_eq!(row.pointer("/evidence/unresolved"), Some(&Value::from(4)));
    for sample in [
        "ipv4:tcp:80",
        "ipv6:udp:ephemeral",
        "unresolved protocol",
        "verify socket activation",
    ] {
        assert!(row.to_string().contains(sample));
    }
    assert!(row.get("recommended_value").is_none());
    assert_eq!(row.get("advisory"), Some(&Value::Bool(true)));
    assert_eq!(
        entry(&report, "RestrictNetworkInterfaces").pointer("/evidence/unresolved"),
        Some(&Value::from(6))
    );
}

#[test]
fn namespace_reviews_distinguish_paths_and_operations() {
    let text = explain(
        &[
            (
                "fs",
                "openat path=/sys/fs/cgroup/app/cgroup.procs write=true",
                "success",
            ),
            ("fs", "openat path=/proc/10/status write=false", "success"),
            ("fs", "openat path=/tmpfile write=true", "success"),
            ("capability", "sethostname", "success"),
            ("syscall", "mount target=/opt", "success"),
            ("syscall", "setgroups", "success"),
            ("syscall", "kill", "success"),
        ],
        &["--json", "--target-systemd-version", "258"],
    );
    let report: Value = serde_json::from_str(&text).expect("JSON");
    for setting in [
        "ProtectControlGroups=strict",
        "ProtectControlGroups=private",
        "ProtectProc=noaccess",
        "ProtectHostname=private",
        "PrivateUsers=identity",
        "PrivateMounts=yes",
        "PrivatePIDs=yes",
    ] {
        assert_eq!(
            entry(&report, setting).pointer("/evidence/matches"),
            Some(&Value::from(1)),
            "{setting}"
        );
    }
    assert_eq!(
        entry(&report, "PrivateTmp=disconnected").pointer("/evidence/matches"),
        Some(&Value::from(0))
    );
    assert_eq!(
        entry(&report, "MountAPIVFS=yes").pointer("/evidence/matches"),
        Some(&Value::from(2))
    );
}

#[test]
fn write_evidence_and_value_specific_version_gates() {
    let text = explain(
        &[
            (
                "fs",
                "openat path=/var/lib/demo/state write=true",
                "success",
            ),
            ("fs", "openat path=/var/log/demo/file write=true", "error"),
            (
                "fs",
                "openat path=/var/cache/demo/file write=false",
                "success",
            ),
            ("fs", "openat path=/run/../demo/file write=true", "success"),
            ("syscall", "execve path=/usr/bin/demo", "success"),
        ],
        &["--json", "--target-systemd-version", "257"],
    );
    let report: Value = serde_json::from_str(&text).expect("JSON");
    for setting in ["StateDirectory", "StateDirectoryMode", "ExecPaths"] {
        assert_eq!(
            entry(&report, setting).pointer("/evidence/matches"),
            Some(&Value::from(1))
        );
    }
    for setting in ["RuntimeDirectory", "LogsDirectoryMode", "CacheDirectory"] {
        assert_eq!(
            entry(&report, setting).pointer("/evidence/matches"),
            Some(&Value::from(0))
        );
    }
    assert_eq!(
        entry(&report, "ProtectHostname=private").get("status"),
        Some(&Value::from("version_blocked"))
    );
    assert_ne!(
        entry(&report, "PrivateTmp=disconnected").get("status"),
        Some(&Value::from("version_blocked"))
    );
}

#[test]
fn unknown_target_and_degraded_coverage_are_explicit() {
    let text = explain(&[("inet", "bind 0.0.0.0:80", "success")], &[]);
    assert!(text.contains("review only: SocketBindAllow"));
    assert!(text.contains("version_blocked"));
    let result = Command::new(binary_path())
        .arg("explain")
        .arg(fixture_path("degraded.json"))
        .args(["--target-systemd-version", "262"])
        .output()
        .expect("run degraded");
    assert!(result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains("coverage_insufficient"));
}
