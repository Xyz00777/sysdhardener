//! Documentation and refusal contract for the release support matrix.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert the release qualification contract"
)]

use std::path::PathBuf;
use std::process::Command;

const SUPPORT_DOC: &str = include_str!("../../../docs/release-support.md");
const README: &str = include_str!("../../../README.md");
const RELEASE_WORKFLOW: &str = include_str!("../../../.github/workflows/release.yml");

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root resolves")
}

fn script_path() -> PathBuf {
    repo_root().join("scripts/check-release-qualification.py")
}

#[test]
fn support_matrix_is_explicit_and_documents_packaging_gaps() {
    for needle in [
        "x86_64-unknown-linux-gnu",
        "Qualified release target",
        "aarch64-unknown-linux-gnu",
        "x86_64-unknown-linux-musl",
        "Not qualified",
        "Reproducible builds",
        "Partially qualified",
        "unsigned",
        "SBOM",
        "generate-sbom.py",
        "Release-qualification checklist",
        "Explicit refusal policy",
        "not a `1.0` commitment",
    ] {
        assert!(
            SUPPORT_DOC.contains(needle),
            "release support doc missing {needle:?}"
        );
    }
    assert!(
        README.contains("docs/release-support.md"),
        "README must link the release support matrix"
    );
    assert!(
        README.contains("glibc 2.35") && README.contains("musl build is not provided"),
        "README must keep the documented glibc baseline and musl refusal"
    );
}

#[test]
fn release_workflow_matches_the_documented_qualified_target() {
    for needle in [
        "x86_64-unknown-linux-gnu",
        "--locked --release",
        "sysdhardener --help",
        "sha256sum",
        "publish-linux-x86_64",
        "generate-sbom.py",
        "sysdhardener-ebpf",
        "bpf-observe",
        "build-ebpf.sh",
        "attest-build-provenance",
        "--sort=name",
        "--remap-path-prefix",
        "sigstore/cosign-installer",
        "verify-reproducible-release.sh",
        "cosign sign-blob",
        ".bundle",
    ] {
        assert!(
            RELEASE_WORKFLOW.contains(needle),
            "release workflow missing {needle:?}"
        );
    }
    for line in RELEASE_WORKFLOW.lines() {
        let trimmed = line.trim();
        if let Some(uses) = trimmed.strip_prefix("- uses: ") {
            let reference = uses.split_whitespace().next().unwrap_or("");
            let Some((_, revision)) = reference.split_once('@') else {
                panic!("workflow action reference lacks @revision: {reference}");
            };
            assert_eq!(
                revision.len(),
                40,
                "workflow action must be pinned to a full SHA: {reference}"
            );
            assert!(
                revision.chars().all(|ch| ch.is_ascii_hexdigit()),
                "workflow action revision must be hex: {reference}"
            );
        }
    }
    assert!(
        !RELEASE_WORKFLOW.contains("aarch64-unknown-linux-gnu")
            && !RELEASE_WORKFLOW.contains("x86_64-unknown-linux-musl"),
        "release workflow must not claim unqualified targets"
    );
}

#[test]
fn qualification_script_accepts_only_qualified_target() {
    let supported = Command::new("python3")
        .arg(script_path())
        .args(["--target", "x86_64-unknown-linux-gnu"])
        .output()
        .expect("python3 runs qualification script");
    assert!(supported.status.success());
    assert!(String::from_utf8_lossy(&supported.stdout).contains("QUALIFIED"));

    for target in [
        "aarch64-unknown-linux-gnu",
        "x86_64-unknown-linux-musl",
        "riscv64gc-unknown-linux-gnu",
    ] {
        let refused = Command::new("python3")
            .arg(script_path())
            .args(["--target", target])
            .output()
            .expect("python3 runs qualification script");
        assert_eq!(refused.status.code(), Some(2), "target {target}");
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(stderr.contains("REFUSED"), "target {target}: {stderr}");
        assert!(
            !String::from_utf8_lossy(&refused.stdout).contains("QUALIFIED"),
            "refused target must not print a support claim: {target}"
        );
    }
}
