//! Advanced socket/timer trigger discovery: templates, instances, and mismatches.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert directly on trigger resolution behavior"
)]

use std::path::{Path, PathBuf};

use sysdhardener_core::{UnitSearchPaths, resolve_audit_unit};

fn temp_root(label: &str) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "sysd-trigger-adv-{label}-{}-{stamp}",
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

#[test]
fn instance_services_discover_instance_triggers_and_map_trigger_inputs() {
    let root = temp_root("instance");
    write(
        &root.join("svc@bar.service"),
        "[Service]\nExecStart=/bin/true\n",
    );
    write(
        &root.join("svc@bar.socket"),
        "[Socket]\nListenStream=/run/svc-bar.sock\n",
    );
    write(&root.join("svc@bar.timer"), "[Timer]\nOnCalendar=daily\n");
    let paths = UnitSearchPaths::new(vec![root.clone()]);
    let service = resolve_audit_unit("svc@bar.service", &paths).expect("instance resolves");
    let names: Vec<&str> = service.triggers.iter().map(|t| t.unit.as_str()).collect();
    assert_eq!(names, vec!["svc@bar.socket", "svc@bar.timer"]);
    assert!(service.triggers.iter().all(|t| t.mismatch.is_none()));
    let socket = resolve_audit_unit("svc@bar.socket", &paths).expect("instance socket resolves");
    assert_eq!(socket.service.name, "svc@bar.service");
    assert_eq!(socket.requested_unit, "svc@bar.socket");
    let timer = resolve_audit_unit("svc@bar.timer", &paths).expect("instance timer resolves");
    assert_eq!(timer.service.name, "svc@bar.service");
    std::fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn template_services_and_socket_accept_yes_map_to_template_service() {
    let root = temp_root("template");
    write(
        &root.join("worker@.service"),
        "[Service]\nExecStart=/bin/true\n",
    );
    write(
        &root.join("worker@.socket"),
        "[Socket]\nListenStream=/run/worker.sock\n",
    );
    write(&root.join("worker@.timer"), "[Timer]\nOnActiveSec=10s\n");
    write(
        &root.join("accept.socket"),
        "[Socket]\nListenStream=127.0.0.1:19001\nAccept=yes\n",
    );
    write(
        &root.join("accept@.service"),
        "[Service]\nExecStart=/bin/true\n",
    );
    write(
        &root.join("accept@inst.service"),
        "[Service]\nExecStart=/bin/true\n",
    );
    let paths = UnitSearchPaths::new(vec![root.clone()]);
    let template = resolve_audit_unit("worker@.service", &paths).expect("template resolves");
    let names: Vec<&str> = template.triggers.iter().map(|t| t.unit.as_str()).collect();
    assert_eq!(names, vec!["worker@.socket", "worker@.timer"]);
    let template_socket = resolve_audit_unit("worker@.socket", &paths).expect("socket resolves");
    assert_eq!(template_socket.service.name, "worker@.service");

    let accept_service = resolve_audit_unit("accept@.service", &paths).expect("accept template");
    assert!(
        accept_service
            .triggers
            .iter()
            .any(|t| t.unit == "accept.socket" && t.service == "accept@.service")
    );
    let accept_instance = resolve_audit_unit("accept@inst.service", &paths).expect("accept inst");
    assert!(
        accept_instance
            .triggers
            .iter()
            .any(|t| t.unit == "accept.socket" && t.mismatch.is_none())
    );
    let accept_socket = resolve_audit_unit("accept.socket", &paths).expect("accept socket");
    assert_eq!(accept_socket.service.name, "accept@.service");
    std::fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn declared_triggers_and_service_mismatches_are_reported() {
    let root = temp_root("declared");
    write(
        &root.join("app.service"),
        "[Unit]\nTriggeredBy=declared.socket missing.timer wrong.socket\n[Service]\nExecStart=/bin/true\n",
    );
    write(
        &root.join("declared.socket"),
        "[Socket]\nListenStream=/run/declared.sock\nService=app.service\n",
    );
    write(
        &root.join("wrong.socket"),
        "[Socket]\nListenStream=/run/wrong.sock\nService=other.service\n",
    );
    write(
        &root.join("other.service"),
        "[Service]\nExecStart=/bin/true\n",
    );
    write(
        &root.join("app.socket"),
        "[Socket]\nListenStream=/run/app.sock\nService=other.service\n",
    );
    let paths = UnitSearchPaths::new(vec![root.clone()]);
    let service = resolve_audit_unit("app.service", &paths).expect("declared resolves");
    let declared = service
        .triggers
        .iter()
        .find(|t| t.unit == "declared.socket")
        .expect("declared trigger");
    assert!(declared.found);
    assert!(declared.declared_by_service);
    assert!(declared.mismatch.is_none());
    let missing = service
        .triggers
        .iter()
        .find(|t| t.unit == "missing.timer")
        .expect("missing declared trigger");
    assert!(!missing.found);
    assert!(missing.declared_by_service);
    assert!(
        missing
            .mismatch
            .as_deref()
            .is_some_and(|text| text.contains("not found"))
    );
    let wrong = service
        .triggers
        .iter()
        .find(|t| t.unit == "wrong.socket")
        .expect("wrong declared trigger");
    assert!(
        wrong
            .mismatch
            .as_deref()
            .is_some_and(|text| text.contains("other.service"))
    );
    let sibling = service
        .triggers
        .iter()
        .find(|t| t.unit == "app.socket")
        .expect("sibling trigger");
    assert!(
        sibling
            .mismatch
            .as_deref()
            .is_some_and(|text| text.contains("other.service"))
    );
    std::fs::remove_dir_all(root).expect("cleanup");
}
