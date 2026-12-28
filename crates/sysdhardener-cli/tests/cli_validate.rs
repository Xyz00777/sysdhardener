//! Offline validation contract. Fixture and event references are one-based.
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test failures should identify missing JSON fields and fixture setup errors"
)]

use serde_json::{Value, json};
use std::fs;
use std::process::{Command, Output};

fn capture(events: &[(&str, &str)]) -> Value {
    let rows: Vec<_> = events
        .iter()
        .enumerate()
        .map(|(index, (family, args))| {
            json!({
                "source_id":"SRC-12", "timestamp_unix_ms":0, "event_id":format!("SECRET-{index}"),
                "address_family":family, "args":args, "outcome":"success"
            })
        })
        .collect();
    json!({
        "schema_version":2, "fixture_id":"SECRET", "first_timestamp_unix_ms":0,
        "last_timestamp_unix_ms":1, "coverage":"complete", "seen_events":rows.len(),
        "dropped_events":0, "truncated":false, "events":rows
    })
}

fn command() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sysdhardener"));
    cmd.args(["validate", "--candidate"]);
    cmd
}

fn invoke(candidate: &str, fixtures: &[Value], json: bool, code: i32) -> Output {
    let dir = tempfile::tempdir().expect("private inputs");
    let path = dir.path().join("SECRET.conf");
    fs::write(&path, format!("[Service]\n{candidate}\n")).expect("candidate");
    let mut cmd = command();
    cmd.arg(path);
    for (n, fixture) in fixtures.iter().enumerate() {
        let file = dir.path().join(format!("SECRET-{n}"));
        fs::write(&file, fixture.to_string()).expect("fixture");
        cmd.arg("--fixture").arg(file);
    }
    if json {
        cmd.arg("--json");
    }
    let output = cmd.output().expect("validate");
    if code == 4 {
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("candidate conflicts with captured behavior"));
        assert!(!error.contains("fixture could not be loaded"));
    }
    for bytes in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains("SECRET"));
        assert!(!text.contains("PASS"));
    }
    assert_eq!(
        output.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn compare(candidate: &str, fixtures: &[Value], code: i32) -> Value {
    serde_json::from_slice(&invoke(candidate, fixtures, true, code).stdout).expect("JSON report")
}

#[test]
fn groups_resets_inversions_and_default_syscalls() {
    let fixture = capture(&[
        ("syscall", "read"),
        ("syscall", "execve"),
        ("inet", "socket"),
    ]);
    let inputs = &[fixture];
    let allowed = compare(
        "SystemCallFilter=~@basic-io\nSystemCallFilter=\nSystemCallFilter=@basic-io socket",
        inputs,
        0,
    );
    assert_eq!(allowed["status"], "no_observed_conflict");
    for policy in [
        "@basic-io",
        "~@network-io",
        "@basic-io socket\nSystemCallFilter=~socket",
    ] {
        let result = compare(&format!("SystemCallFilter={policy}"), inputs, 4);
        assert_eq!(result["status"], "conflict");
        assert_eq!(
            result["fixtures"][0]["checks"]["SystemCallFilter"]["first_conflict_event"],
            3
        );
    }
    assert_eq!(
        compare("SystemCallFilter=@SECRET", inputs, 6)["status"],
        "unknown"
    );
}

#[test]
fn compare_all_windows_with_path_boundaries_and_exec_exceptions() {
    let first = capture(&[
        ("fs", "openat path=/var/lib/SECRET write=true"),
        ("syscall", "execve path=/usr/bin/SECRET"),
    ]);
    let second = capture(&[
        ("fs", "openat path=/var/library/SECRET write=true"),
        ("syscall", "execve path=/usr/binary/SECRET"),
    ]);
    let policy = "ProtectSystem=strict\nReadOnlyPaths=/var\nReadWritePaths=/var/lib\nNoExecPaths=/\nExecPaths=/usr/bin\nEnvironment=TOKEN=SECRET";
    let result = compare(policy, &[first, second], 4);
    for key in ["ProtectSystem", "ReadOnlyPaths", "NoExecPaths"] {
        assert_eq!(result["fixtures"][0]["checks"][key]["conflicts"], 0);
        assert_eq!(result["fixtures"][1]["checks"][key]["conflicts"], 1);
    }
}

#[test]
fn socket_creation_ip_and_bind_have_distinct_evidence() {
    let fixture = capture(&[
        ("inet", "socket type=stream"),
        ("inet", "connect endpoint=203.0.113.1:80"),
        ("inet", "connect endpoint=127.0.0.1:80"),
        ("inet", "bind endpoint=0.0.0.0:443 protocol=tcp"),
        ("inet6", "bind endpoint=[::]:8080 protocol=tcp"),
        ("inet", "bind endpoint=0.0.0.0:443"),
    ]);
    let policy = "RestrictAddressFamilies=AF_UNIX\nIPAddressDeny=any\nIPAddressAllow=127.0.0.0/8\nPrivateNetwork=yes\nSocketBindDeny=any\nSocketBindAllow=ipv4:tcp:440-445";
    let result = compare(policy, &[fixture], 4);
    let checks = &result["fixtures"][0]["checks"];
    for key in [
        "RestrictAddressFamilies",
        "PrivateNetwork",
        "IPAddressDeny",
        "SocketBindDeny",
    ] {
        assert_eq!(checks[key]["conflicts"], 1, "{key}");
    }
    assert_eq!(checks["SocketBindDeny"]["unknown"], 1);
}

#[test]
fn unknowns_and_failed_calls_are_never_counted_as_conflicts() {
    let mut fixture = capture(&[
        ("syscall", "mmap prot=0x5"),
        ("syscall", "mmap prot=0x7"),
        ("syscall", "mprotect prot=4"),
        ("syscall", "mprotect"),
    ]);
    fixture["events"][1]["outcome"] = json!("error");
    fixture["events"][2]["args_unknown"] = json!(true);
    fixture["truncated"] = json!(true);
    fixture["dropped_events"] = json!(1);
    let result = compare("MemoryDenyWriteExecute=yes", &[fixture], 6);
    assert_eq!(result["status"], "unknown");
    assert_eq!(
        result["fixtures"][0]["checks"]["MemoryDenyWriteExecute"]["checked"],
        1
    );
    assert!(
        result["fixtures"][0]["gaps"]
            .as_array()
            .expect("gaps")
            .len()
            >= 4
    );
    let good = capture(&[("syscall", "mmap prot=PROT_WRITE|PROT_EXEC")]);
    let text = invoke("MemoryDenyWriteExecute=yes", &[good], false, 4);
    assert!(String::from_utf8_lossy(&text.stdout).contains("first conflict at event 1"));
}

#[test]
fn invalid_input_is_atomic_and_redacted() {
    let bad = capture(&[("SECRET", "SECRET")]);
    let output = invoke("PrivateNetwork=yes", &[capture(&[]), bad], true, 3);
    assert!(output.stdout.is_empty());
    let dir = tempfile::tempdir().expect("directory");
    let link = dir.path().join("link");
    let file = dir.path().join("file");
    fs::write(&file, "[Service]\nProtectHome=yes").expect("candidate");
    std::os::unix::fs::symlink(&file, &link).expect("link");
    let result = command()
        .arg(link)
        .args([
            "--fixture",
            "../sysdhardener-core/tests/fixtures/happy.json",
        ])
        .output()
        .expect("run");
    assert_eq!(result.status.code(), Some(3));
    assert!(result.stdout.is_empty());
}
