//! Activity frame and object compatibility contracts.
use sysdhardener_bpf_loader::{AvailabilityCode, check_startup};

#[test]
fn built_object_passes_symbol_checks_without_loading() -> std::io::Result<()> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../sysdhardener-ebpf/target/bpfel-unknown-none/release/sysdhardener-ebpf"
    );
    if !std::path::Path::new(path).exists() {
        return Ok(());
    }
    let bytes = std::fs::read(path)?;
    let report = check_startup(Some(&bytes), std::path::Path::new("/dev/null"));
    assert_eq!(
        report.codes(),
        [AvailabilityCode::CgroupMissingOrNotDirectory]
    );
    Ok(())
}
