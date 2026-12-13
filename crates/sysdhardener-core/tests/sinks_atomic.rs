//! Atomic artifact replacement and confidentiality checks.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the atomic-write contract directly"
)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use sysdhardener_core::{
    Capability, DetailedFileSink, Error, OutputSink, SinkWriteFailure,
    aggregate_address_family_evidence, parse_fixture_v1, recommend_restrict_address_families,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "sysdhardener-atomic-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        ));
        fs::create_dir_all(&path).expect("temp dir");
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn finding() -> sysdhardener_core::Finding {
    let bytes = fs::read("tests/fixtures/happy.json").expect("fixture readable");
    let fixture = parse_fixture_v1(&bytes).expect("fixture parses");
    let bundle = aggregate_address_family_evidence(fixture.events(), &fixture)
        .expect("aggregation succeeds");
    recommend_restrict_address_families(
        &bundle,
        Capability::ExpectedRoot,
        &sysdhardener_core::RestrictAddressFamilies::record(),
    )
    .expect("candidate")
}

#[test]
fn replacement_is_atomic_and_uses_restrictive_permissions() {
    let temp = TempDir::new("replace");
    let destination = temp.path().join("findings.txt");
    fs::write(&destination, b"old artifact").expect("seed artifact");
    fs::set_permissions(&destination, fs::Permissions::from_mode(0o644)).expect("seed mode");

    let sink = DetailedFileSink::new(&destination, &[finding()]);
    sink.write().expect("atomic replacement");

    let written = fs::read(&destination).expect("new artifact");
    assert_ne!(written, b"old artifact");
    assert!(!written.is_empty());
    let mode = fs::metadata(&destination)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "artifact must be confidential");
    let leftovers: Vec<_> = fs::read_dir(temp.path())
        .expect("directory")
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "no temporary files may remain");
}

#[test]
fn failed_temporary_creation_leaves_previous_artifact_intact() {
    let temp = TempDir::new("failed-create");
    let destination = temp.path().join("a".repeat(250));
    fs::write(&destination, b"previous valid artifact").expect("seed artifact");

    let sink = DetailedFileSink::new(&destination, &[finding()]);
    let error = sink.write().expect_err("overlong temporary name must fail");
    let Error::SinkWriteFailed { kind, .. } = error else {
        panic!("expected SinkWriteFailed, got {error:?}");
    };
    assert!(
        matches!(kind, SinkWriteFailure::Create { .. }),
        "expected Create failure, got {kind:?}"
    );
    assert_eq!(
        fs::read(&destination).expect("previous artifact"),
        b"previous valid artifact",
        "failed replacement must not truncate the destination"
    );
}
