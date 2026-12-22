//! Unit-level tests for the central actionable-output gate.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests use direct assertions on the evidence gate contract"
)]

use sysdhardener_core::{
    CoverageQuality, CoverageState, EvidenceDomain, EvidenceSignals, gate_actionable_output,
};

const fn complete_signals() -> EvidenceSignals {
    EvidenceSignals {
        coverage: CoverageQuality::Complete,
        dropped_events: 0,
        truncated: false,
        unknown_address_family: false,
        address_family_scope: CoverageState::Complete,
        has_capability_evidence: false,
        has_filesystem_evidence: false,
        process_tree: CoverageState::NotApplicable,
        target_status: CoverageState::NotApplicable,
        seccomp: CoverageState::NotApplicable,
    }
}

#[test]
fn complete_evidence_is_actionable() {
    let gate = gate_actionable_output(complete_signals());
    assert!(gate.is_actionable());
    assert!(gate.withheld_reason().is_none());
}

#[test]
fn degraded_coverage_withholds_output() {
    let mut signals = complete_signals();
    signals.coverage = CoverageQuality::Degraded;
    let gate = gate_actionable_output(signals);
    assert!(!gate.is_actionable());
    assert!(
        gate.withheld_reason()
            .is_some_and(|reason| reason.contains("address_families"))
    );
}

#[test]
fn unknown_family_withholds_output() {
    let mut signals = complete_signals();
    signals.unknown_address_family = true;
    let gate = gate_actionable_output(signals);
    assert!(!gate.is_actionable());
    assert!(!gate.domain_is_sufficient(EvidenceDomain::AddressFamilies));
}

#[test]
fn incomplete_address_family_scope_withholds_output() {
    let mut signals = complete_signals();
    signals.address_family_scope = CoverageState::Partial;
    let gate = gate_actionable_output(signals);
    assert!(!gate.is_actionable());
    assert!(!gate.domain_is_sufficient(EvidenceDomain::AddressFamilies));
}

#[test]
fn missing_target_status_withholds_output() {
    let mut signals = complete_signals();
    signals.target_status = CoverageState::Missing;
    let gate = gate_actionable_output(signals);
    assert!(!gate.is_actionable());
    assert!(!gate.domain_is_sufficient(EvidenceDomain::TargetStatus));
}

#[test]
fn event_loss_withholds_output() {
    let mut signals = complete_signals();
    signals.dropped_events = 1;
    let gate = gate_actionable_output(signals);
    assert!(!gate.is_actionable());
    assert!(!gate.domain_is_sufficient(EvidenceDomain::EventLoss));
}

#[test]
fn capture_truncation_withholds_output() {
    let mut signals = complete_signals();
    signals.truncated = true;
    let gate = gate_actionable_output(signals);
    assert!(!gate.is_actionable());
    assert!(!gate.domain_is_sufficient(EvidenceDomain::EventLoss));
}

#[test]
fn absent_optional_domains_do_not_block() {
    let gate = gate_actionable_output(complete_signals());
    assert!(gate.domain_is_sufficient(EvidenceDomain::Capabilities));
    assert!(gate.domain_is_sufficient(EvidenceDomain::Filesystem));
}
