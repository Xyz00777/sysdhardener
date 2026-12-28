//! Offline unit selection, override order, drop-in merging, resets, and masks.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on offline resolution behavior"
)]

use std::path::PathBuf;

use sysdhardener_core::{EffectivePolicy, UnitOrigin, UnitSearchPaths, resolve_unit};

fn temp_root(label: &str) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("sysd-unit-{label}-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&root).expect("temp root");
    root
}

fn write(path: &std::path::Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("parent dir");
    }
    std::fs::write(path, text).expect("write fixture");
}

#[test]
fn resolves_vendor_unit_with_ordered_dropins_and_duplicate_precedence() {
    let root = temp_root("overrides");
    let etc = root.join("etc");
    let usr = root.join("usr");
    write(
        &usr.join("demo.service"),
        "[Service]\nUser=root\nProtectSystem=full\n",
    );
    write(
        &usr.join("demo.service.d/10-base.conf"),
        "[Service]\nNoNewPrivileges=no\n",
    );
    write(
        &usr.join("demo.service.d/20-paths.conf"),
        "[Service]\nReadWritePaths=/var/a\n",
    );
    write(
        &etc.join("demo.service.d/10-base.conf"),
        "[Service]\nNoNewPrivileges=yes\n",
    );
    write(
        &etc.join("demo.service.d/30-override.conf"),
        "[Service]\nProtectSystem=strict\nReadWritePaths=/var/b\n",
    );
    let paths = UnitSearchPaths::new(vec![etc, usr]);
    let resolved = resolve_unit("demo.service", &paths).expect("resolves");
    assert!(!resolved.missing && !resolved.masked);
    assert_eq!(
        resolved.fragments.first().map(|f| f.origin),
        Some(UnitOrigin::UnitFile)
    );
    assert_eq!(resolved.fragments.len(), 4);
    let policy = resolved.effective_policy().expect("policy parses");
    assert_eq!(policy.get("NoNewPrivileges"), Some("yes"));
    assert_eq!(policy.get("ProtectSystem"), Some("strict"));
    assert_eq!(policy.get("ReadWritePaths"), Some("/var/a /var/b"));
    assert_eq!(policy.identity().user.as_deref(), Some("root"));
    std::fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn empty_assignments_reset_lists_and_scalars() {
    let root = temp_root("resets");
    let dir = root.join("etc");
    write(
        &dir.join("reset.service"),
        "[Service]\nReadWritePaths=/var/a /var/b\nUser=root\nProtectSystem=full\n",
    );
    write(
        &dir.join("reset.service.d/10-reset.conf"),
        "[Service]\nReadWritePaths=\nReadWritePaths=/var/c\nUser=\n",
    );
    let resolved =
        resolve_unit("reset.service", &UnitSearchPaths::new(vec![dir])).expect("resolves");
    let policy = resolved.effective_policy().expect("policy parses");
    assert_eq!(policy.get("ReadWritePaths"), Some("/var/c"));
    assert!(policy.get("User").is_none());
    assert!(policy.is_reset("User"));
    assert_eq!(policy.get("ProtectSystem"), Some("full"));
    std::fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn empty_high_precedence_unit_masks_vendor_unit() {
    let root = temp_root("mask");
    let etc = root.join("etc");
    let usr = root.join("usr");
    write(&usr.join("masked.service"), "[Service]\nUser=root\n");
    write(&etc.join("masked.service"), "");
    let resolved =
        resolve_unit("masked.service", &UnitSearchPaths::new(vec![etc, usr])).expect("resolves");
    assert!(resolved.masked);
    assert!(!resolved.missing);
    assert_eq!(resolved.fragments.len(), 1);
    assert_eq!(
        resolved.fragments.first().map(|f| f.origin),
        Some(UnitOrigin::Mask)
    );
    std::fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn missing_unit_and_malformed_fragment_are_explicit() {
    let root = temp_root("missing");
    let dir = root.join("etc");
    std::fs::create_dir_all(&dir).expect("dir");
    let resolved =
        resolve_unit("absent.service", &UnitSearchPaths::new(vec![dir.clone()])).expect("lookup");
    assert!(resolved.missing);
    assert!(!resolved.masked);
    write(&dir.join("bad.service"), "[Service]\nnot-an-assignment\n");
    let bad = resolve_unit("bad.service", &UnitSearchPaths::new(vec![dir]))
        .expect("resolves")
        .effective_policy();
    assert!(bad.is_err(), "malformed assignment must fail parsing");
    std::fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn policy_entry_tracks_source_provenance() {
    let resolved = sysdhardener_core::ResolvedUnit {
        name: "demo.service".to_owned(),
        masked: false,
        missing: false,
        fragments: vec![sysdhardener_core::SelectedFragment {
            path: PathBuf::from("/etc/systemd/system/demo.service.d/10.conf"),
            origin: UnitOrigin::DropIn,
            text: Some("[Service]\nProtectHome=read-only\n".to_owned()),
        }],
    };
    let policy = EffectivePolicy::parse(&[sysdhardener_core::UnitFragment {
        label: "10.conf".to_owned(),
        text: "[Service]\nProtectHome=read-only\n".to_owned(),
    }])
    .expect("parse");
    assert_eq!(
        policy
            .entry("ProtectHome")
            .map(|entry| entry.source.as_str()),
        Some("10.conf")
    );
    assert_eq!(resolved.source_labels().len(), 1);
}
