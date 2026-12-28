//! Unit-level tests for the central actionable-output gate.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests use direct assertions on the evidence gate contract"
)]

use sysdhardener_core::{
    CoverageQuality, CoverageState, EvidenceDomain, EvidenceDomainStatus, EvidenceSignals,
    gate_actionable_output,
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

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one exhaustive table test asserts every evidence-gate detail string"
)]
fn evidence_gate_details_cover_all_states() {
    let detail = |signals: EvidenceSignals, domain: EvidenceDomain| {
        gate_actionable_output(signals)
            .domains()
            .iter()
            .find(|status| status.domain() == domain)
            .map(EvidenceDomainStatus::detail)
            .expect("domain present")
    };
    let base = complete_signals();
    assert_eq!(
        detail(base, EvidenceDomain::AddressFamilies),
        "observation coverage complete"
    );
    assert_eq!(
        detail(base, EvidenceDomain::Capabilities),
        "no directive from this domain was emitted"
    );
    assert_eq!(
        detail(base, EvidenceDomain::ProcessTree),
        "no live process tree applies"
    );
    assert_eq!(
        detail(base, EvidenceDomain::TargetStatus),
        "no spawned target applies"
    );
    assert_eq!(
        detail(base, EvidenceDomain::EventLoss),
        "no events were reported dropped"
    );
    assert_eq!(
        detail(base, EvidenceDomain::Syscalls),
        "no seccomp directive was emitted"
    );
    let mut degraded = base;
    degraded.coverage = CoverageQuality::Degraded;
    assert_eq!(
        detail(degraded, EvidenceDomain::AddressFamilies),
        "observation coverage degraded"
    );
    let mut unknown = base;
    unknown.coverage = CoverageQuality::Unknown;
    assert_eq!(
        detail(unknown, EvidenceDomain::AddressFamilies),
        "observation coverage unknown"
    );
    let mut unknown_family = base;
    unknown_family.unknown_address_family = true;
    assert_eq!(
        detail(unknown_family, EvidenceDomain::AddressFamilies),
        "an address family outside the modeled set was observed"
    );
    let mut partial_scope = base;
    partial_scope.address_family_scope = CoverageState::Partial;
    assert_eq!(
        detail(partial_scope, EvidenceDomain::AddressFamilies),
        "observer mode does not cover the complete address-family scope"
    );
    let mut dropped = base;
    dropped.dropped_events = 1;
    assert_eq!(
        detail(dropped, EvidenceDomain::EventLoss),
        "events were dropped during observation"
    );
    let mut truncated = base;
    truncated.truncated = true;
    assert_eq!(
        detail(truncated, EvidenceDomain::EventLoss),
        "a capture budget truncated the observation window"
    );
    for (state, expected) in [
        (CoverageState::Complete, "process-tree observation complete"),
        (
            CoverageState::Partial,
            "process-tree observation incomplete",
        ),
        (CoverageState::Unknown, "process-tree coverage unknown"),
        (CoverageState::Missing, "process-tree evidence missing"),
    ] {
        let mut signals = base;
        signals.process_tree = state;
        assert_eq!(detail(signals, EvidenceDomain::ProcessTree), expected);
    }
    for (state, expected) in [
        (CoverageState::Complete, "target status observed"),
        (CoverageState::Partial, "target status incomplete"),
        (CoverageState::Unknown, "target status unknown"),
        (CoverageState::Missing, "target status missing"),
    ] {
        let mut signals = base;
        signals.target_status = state;
        assert_eq!(detail(signals, EvidenceDomain::TargetStatus), expected);
    }
    for (state, expected) in [
        (CoverageState::Complete, "seccomp evidence complete"),
        (CoverageState::Partial, "seccomp evidence incomplete"),
        (CoverageState::Unknown, "seccomp evidence unknown"),
        (CoverageState::Missing, "seccomp evidence missing"),
    ] {
        let mut signals = base;
        signals.seccomp = state;
        assert_eq!(detail(signals, EvidenceDomain::Syscalls), expected);
    }
}
