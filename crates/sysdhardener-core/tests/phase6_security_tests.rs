//! Hardened input/output handling and expanded redaction tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on security boundary behavior"
)]

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use sysdhardener_core::{
    EffectivePolicy, MAX_INPUT_BYTES, UnitFragment, assess_extended_unit_policy, compare_policies,
    read_regular_file, read_regular_file_to_string, redact_directive_value, render_policy_diff,
    write_private_atomic,
};

fn temp_root(label: &str) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "sysd-phase6-sec-{label}-{}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).expect("temp root");
    root
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("parent");
    }
    std::fs::write(path, bytes).expect("write");
}

#[test]
fn regular_file_reader_rejects_symlinks_and_non_regular_files() {
    let root = temp_root("inputs");
    let target = root.join("target.json");
    write(&target, b"{\"ok\":true}");
    let link = root.join("link.json");
    symlink(&target, &link).expect("symlink");
    assert!(
        read_regular_file(&link, MAX_INPUT_BYTES, false)
            .expect_err("symlink must be refused")
            .contains("symbolic link")
    );
    assert_eq!(
        read_regular_file(&link, MAX_INPUT_BYTES, true).expect("allowed symlink"),
        b"{\"ok\":true}"
    );
    assert!(
        read_regular_file_to_string(&root, MAX_INPUT_BYTES, false)
            .expect_err("directory must be refused")
            .contains("not a regular file")
    );
    let fifo = root.join("fifo.json");
    let status = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo runs");
    assert!(status.success(), "mkfifo failed");
    assert!(
        read_regular_file(&fifo, MAX_INPUT_BYTES, true)
            .expect_err("FIFO must be refused without blocking")
            .contains("not a regular file")
    );
    let mut binary = b"abc".to_vec();
    binary.push(0xff);
    write(&root.join("bad-utf8.json"), &binary);
    assert!(
        read_regular_file_to_string(&root.join("bad-utf8.json"), MAX_INPUT_BYTES, false)
            .expect_err("invalid UTF-8 must be refused")
            .contains("UTF-8")
    );
    std::fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn atomic_private_writer_refuses_symlink_and_directory_destinations() {
    let root = temp_root("outputs");
    let victim = root.join("victim.txt");
    write(&victim, b"KEEP");
    let link = root.join("baseline.json");
    symlink(&victim, &link).expect("symlink");
    assert!(
        write_private_atomic(&link, b"OVERWRITE")
            .expect_err("symlink destination must fail")
            .contains("symbolic link")
    );
    assert_eq!(std::fs::read(&victim).expect("victim readable"), b"KEEP");
    let directory = root.join("dir-as-baseline");
    std::fs::create_dir(&directory).expect("dir");
    assert!(write_private_atomic(&directory, b"x").is_err());
    let valid = root.join("valid.json");
    write_private_atomic(&valid, b"{\"ok\":true}").expect("atomic write");
    assert_eq!(
        std::fs::read(&valid).expect("written file readable"),
        b"{\"ok\":true}"
    );
    std::fs::remove_dir_all(root).expect("cleanup");
}

fn policy(text: &str) -> EffectivePolicy {
    EffectivePolicy::parse(&[UnitFragment {
        label: "test.service".to_owned(),
        text: text.to_owned(),
    }])
    .expect("policy parses")
}

#[test]
fn redaction_covers_url_credentials_environment_values_and_unusual_paths() {
    let raw = concat!(
        "[Service]\n",
        "Environment=HTTPS_PROXY=https://env-user:env-pass@proxy.example:8443/v1 \"QUOTED=value with spaces\" PERCENT=mysql://u:p%40ss@db/app\n",
        "LoadCredential=token:/run/credentials dir/with:colon and spaces\n",
        "LoadCredentialEncrypted=enc:/very/long/path%20with weird:bits\n",
        "SetCredential=cred:/run/a b:c\n",
        "SetCredentialEncrypted=enc2:/run/x:y z\n",
        "ExecStart=/usr/bin/curl --url=https://user:password@example.com/api?x=1 https://token@host/path\n",
        "Description=see https://desc-user:desc-pass@docs.example/view\n",
    );
    let parsed = policy(raw);
    let redacted = parsed.redacted();
    for directive in [
        "Environment",
        "LoadCredential",
        "LoadCredentialEncrypted",
        "SetCredential",
        "SetCredentialEncrypted",
    ] {
        assert_eq!(redacted.get(directive), Some("<redacted>"));
    }
    let exec_start = redacted.get("ExecStart").expect("exec start");
    assert!(exec_start.contains("https://<redacted>@example.com/api?x=1"));
    assert!(exec_start.contains("https://<redacted>@host/path"));
    let description = redacted.get("Description").expect("description");
    assert_eq!(description, "see https://<redacted>@docs.example/view");
    let serialized = serde_json::to_string(&redacted).expect("serialized");
    for secret in [
        "env-user",
        "env-pass",
        "value with spaces",
        "p%40ss",
        "credentials dir",
        "very/long/path",
        "a b:c",
        "x:y z",
        "user:password",
        "token@",
        "desc-user",
        "desc-pass",
    ] {
        assert!(
            !serialized.contains(secret),
            "redacted policy leaked {secret:?}: {serialized}"
        );
    }
    assert_eq!(
        redact_directive_value("ExecStart", "plain https://host/path"),
        "plain https://host/path"
    );
    let assessments = serde_json::to_string(&assess_extended_unit_policy(&parsed))
        .expect("assessments serialize");
    assert!(!assessments.contains("user:password"));
    assert!(!assessments.contains("env-pass"));
}

#[test]
fn comparison_and_diff_redact_url_credentials_and_sensitive_paths() {
    let current = policy(
        "[Service]\nExecStart=/usr/bin/curl https://old-user:old-pass@example.com/a\nEnvironment=TOKEN=old-env-secret\n",
    );
    let candidate = policy(
        "[Service]\nExecStart=/usr/bin/curl https://new-user:new-pass@example.com/a\nEnvironment=TOKEN=new-env-secret\n",
    );
    let comparison = compare_policies(&current, &candidate);
    let serialized = serde_json::to_string(&comparison).expect("comparison serializes");
    for secret in [
        "old-user", "old-pass", "new-user", "new-pass", "old-env", "new-env",
    ] {
        assert!(!serialized.contains(secret), "comparison leaked {secret}");
    }
    let diff = render_policy_diff("demo.service", &current, &candidate);
    assert!(
        diff.contains("https://<redacted>@example.com/a"),
        "diff: {diff}"
    );
    for secret in [
        "old-user", "old-pass", "new-user", "new-pass", "old-env", "new-env",
    ] {
        assert!(!diff.contains(secret), "diff leaked {secret}");
    }
}
