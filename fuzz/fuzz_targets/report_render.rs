#![no_main]

use libfuzzer_sys::fuzz_target;
use sysdhardener_core::{
    Capability, RestrictAddressFamilies, SystemdVersion, parse_fixture, run_analysis_from_fixture,
    summarize_workload, to_html_with_workload, to_markdown_with_workload, to_nixos, to_sarif,
};

fuzz_target!(|data: &[u8]| {
    let Ok(fixture) = parse_fixture(data) else {
        return;
    };
    let compatibility = RestrictAddressFamilies::record();
    let workload = summarize_workload(&fixture);
    let _ = to_markdown_with_workload(&[], Some(&workload));
    let _ = to_html_with_workload(&[], Some(&workload));
    if let Ok(summary) = run_analysis_from_fixture(
        &fixture,
        Capability::ExpectedRoot,
        &compatibility,
        10,
        Some(SystemdVersion { major: 262 }),
        &[],
    ) {
        let _ = to_sarif(&summary.findings);
        let _ = to_markdown_with_workload(&summary.findings, Some(&workload));
        let _ = to_html_with_workload(&summary.findings, Some(&workload));
        let _ = to_nixos("fuzz.service", &summary.findings);
    }
});
