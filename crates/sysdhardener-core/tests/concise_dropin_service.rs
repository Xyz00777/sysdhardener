//! systemd drop-in structure and `systemd-analyze verify` coverage for the
//! concise `[Service]` projection.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the generated drop-in structure directly"
)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use sysdhardener_core::{
    CONCISE_WARNING, Capability, RestrictAddressFamilies, SERVICE_HEADER,
    aggregate_address_family_evidence, parse_fixture_v1, project_concise,
    recommend_restrict_address_families,
};

fn concise_text() -> String {
    let bytes = fs::read("tests/fixtures/happy.json").expect("happy fixture readable");
    let fixture = parse_fixture_v1(&bytes).expect("happy fixture parses");
    let bundle = aggregate_address_family_evidence(fixture.events(), &fixture).expect("bundle");
    let finding = recommend_restrict_address_families(
        &bundle,
        Capability::ExpectedRoot,
        &RestrictAddressFamilies::record(),
    )
    .expect("candidate");
    let concise = project_concise(std::slice::from_ref(&finding)).expect("concise projection");
    concise.lines().join("\n")
}

fn valid_dropin(text: &str) -> bool {
    let lines: Vec<&str> = text.lines().collect();
    lines.first().copied() == Some(CONCISE_WARNING)
        && lines.get(1).copied() == Some(SERVICE_HEADER)
        && lines
            .iter()
            .filter(|line| **line == CONCISE_WARNING)
            .count()
            == 1
        && lines.iter().filter(|line| **line == SERVICE_HEADER).count() == 1
        && lines
            .iter()
            .skip(2)
            .any(|line| line.contains("RestrictAddressFamilies="))
}

fn unique_tempdir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "sysdhardener-dropin-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&path).expect("tempdir");
    path
}

fn executable_for_unit() -> Option<PathBuf> {
    for candidate in [
        "/bin/true",
        "/usr/bin/true",
        "/run/current-system/sw/bin/true",
    ] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

#[test]
fn concise_projection_is_a_valid_service_dropin() {
    let text = concise_text();
    assert!(valid_dropin(&text), "generated drop-in is invalid: {text}");

    let stripped: String = text
        .lines()
        .filter(|line| *line != SERVICE_HEADER)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !valid_dropin(&stripped),
        "validation must fail when [Service] is removed: {stripped}"
    );
}

#[test]
fn generated_dropin_passes_systemd_analyze_verify() {
    let Ok(version) = Command::new("systemd-analyze").arg("--version").output() else {
        eprintln!("SKIP: systemd-analyze unavailable; runtime verification gap recorded");
        return;
    };
    assert!(
        version.status.success(),
        "systemd-analyze --version must succeed"
    );
    let Some(executable) = executable_for_unit() else {
        eprintln!("SKIP: no host executable available for minimal unit; verification gap recorded");
        return;
    };

    let dir = unique_tempdir("verify");
    let unit = dir.join("sysdhardener-test.service");
    fs::write(
        &unit,
        format!(
            "[Unit]\nDescription=sysdhardener drop-in verification\n[Service]\nExecStart={}\n",
            executable.display()
        ),
    )
    .expect("unit written");
    let dropin_dir = dir.join("sysdhardener-test.service.d");
    fs::create_dir_all(&dropin_dir).expect("dropin dir");
    let good_dropin = concise_text();
    fs::write(dropin_dir.join("override.conf"), &good_dropin).expect("good dropin");
    let output = Command::new("systemd-analyze")
        .arg("verify")
        .arg("--man=no")
        .arg(&unit)
        .output()
        .expect("systemd-analyze verify runs");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "systemd-analyze verify failed: {stderr}"
    );
    assert!(
        !stderr.contains("Assignment outside of section"),
        "generated drop-in had top-level assignments: {stderr}"
    );

    // Failure fixture: removing [Service] makes systemd ignore every setting.
    let stripped: String = good_dropin
        .lines()
        .filter(|line| *line != SERVICE_HEADER)
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(dropin_dir.join("override.conf"), &stripped).expect("bad dropin");
    let bad = Command::new("systemd-analyze")
        .arg("verify")
        .arg("--man=no")
        .arg(&unit)
        .output()
        .expect("systemd-analyze verify runs");
    let bad_stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(
        !bad.status.success() || bad_stderr.contains("Assignment outside of section"),
        "missing [Service] must be detected by the validation: {bad_stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}
