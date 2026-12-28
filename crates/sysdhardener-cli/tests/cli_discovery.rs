//! Build inventory is distinct from runtime readiness and recorded coverage.
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "assert CLI process and JSON contracts"
)]

mod common;

use common::{binary_path, fixture_path};
use serde_json::Value;
use std::process::Command;

fn report(command: &mut Command) -> Value {
    let output = command.arg("--json").output().expect("run CLI");
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("JSON report")
}

#[test]
fn inventory_tracks_build_and_separates_review_items() {
    let data = report(Command::new(binary_path()).arg("features").env("PATH", ""));
    let commands = data["commands"].as_array().expect("commands");
    for name in ["features", "doctor", "monitor", "validate", "coverage"] {
        assert!(commands.contains(&Value::from(name)));
    }
    assert_eq!(
        commands.contains(&Value::from("bpf-observe")),
        cfg!(feature = "bpf-observe")
    );
    assert_eq!(data["bpf_compiled"], cfg!(feature = "bpf-observe"));
    assert_eq!(
        data["requires_manager_bpf_framework"],
        serde_json::json!([
            "SocketBindAllow",
            "SocketBindDeny",
            "RestrictNetworkInterfaces"
        ])
    );
    assert!(
        data["hardening_review"]
            .as_array()
            .expect("reviews")
            .contains(&Value::from("StateDirectory"))
    );
    assert_eq!(
        data["directives"].as_array().expect("registry").len(),
        sysdhardener_core::directive_registry().len()
    );
}

#[test]
fn unlabeled_capture_does_not_infer_scenarios() {
    let mut command = Command::new(binary_path());
    command
        .args(["coverage", "--fixture"])
        .arg(fixture_path("happy.json"));
    let text = command.output().expect("coverage");
    assert!(text.status.success());
    let data = report(&mut command);
    let missing = data["next_captures"].as_array().expect("next captures");
    assert_eq!(missing.len(), sysdhardener_core::REQUIRED_SCENARIOS.len());
    for scenario in sysdhardener_core::REQUIRED_SCENARIOS {
        assert!(String::from_utf8_lossy(&text.stdout).contains(&format!("{scenario}: missing")));
        assert!(missing.iter().any(|entry| entry[0] == scenario));
    }
    assert!(data["evidence"].is_object());
}

#[test]
fn merged_scenarios_survive_replay_and_enable_only_a_deny_list() {
    let dir = common::unique_tempdir("qualified-scenarios");
    let merged = dir.path().join("merged.json");
    let mut merge = Command::new(binary_path());
    merge.args(["merge-fixtures", "--output"]).arg(&merged);
    for (time, label) in [
        "startup",
        "steady-state",
        "maintenance",
        "failover",
        "shutdown",
    ]
    .into_iter()
    .enumerate()
    {
        let window = serde_json::json!({
            "schema_version": 2, "fixture_id": label, "scenario": label,
            "first_timestamp_unix_ms": time, "last_timestamp_unix_ms": time,
            "executable": "/bin/test-service", "executable_version": "test-version",
            "capture_architecture": std::env::consts::ARCH, "capture_systemd_version": 262,
            "coverage": "complete", "seen_events": 1, "dropped_events": 0, "truncated": false,
            "events": [{"source_id":"SRC-12", "event_id":"read-1", "timestamp_unix_ms":time,
                "address_family":"syscall", "outcome":"success", "syscall":"read",
                "args":"read family=syscall ret=0", "args_unknown":false}]
        });
        let path = dir.path().join(format!("{label}.json"));
        std::fs::write(&path, window.to_string()).expect("write fixture");
        merge.arg(path);
    }
    let result = merge.output().expect("merge");
    assert!(result.status.success(), "{result:?}");
    let data = report(
        Command::new(binary_path())
            .args(["coverage", "--fixture"])
            .arg(&merged),
    );
    assert_eq!(data["next_captures"], serde_json::json!([]));
    let out = dir.path().join("out");
    let result = Command::new(binary_path())
        .args(["analyze-fixture", "--emit-config", "--output-dir"])
        .arg(&out)
        .arg(merged)
        .output()
        .expect("replay");
    assert!(result.status.success(), "{result:?}");
    let config = std::fs::read_to_string(out.join("hardening.conf")).expect("candidate");
    let filter = config
        .lines()
        .find_map(|line| line.strip_prefix("SystemCallFilter=~"))
        .expect("deny list");
    assert!(!filter.contains('@'));
    assert!(!filter.split_whitespace().any(|name| matches!(
        name,
        "read" | "execve" | "exit" | "exit_group" | "rt_sigreturn"
    )));
    assert!(config.contains("SystemCallArchitectures=native"));
    assert!(config.contains("SystemCallErrorNumber=EPERM"));
}
