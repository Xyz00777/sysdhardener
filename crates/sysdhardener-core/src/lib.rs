//! `sysdhardener-core` - typed domain values, ports, and errors for the
//! deterministic evidence pipeline.
//!
//! This crate is the typed interior of the workspace. It owns the
//! versioned fixture/report envelope parsers ([`parse_fixture_v1`],
//! [`serialize_report_v2`]), the public value objects ([`Fixture`],
//! [`ObservedEvent`], [`AddressFamily`], [`EventOutcome`],
//! [`CoverageQuality`], [`Report`]), the newtype primitives
//! ([`SchemaVersion`], [`SourceId`], [`FixtureTimestamp`]), the typed
//! [`Error`], and the public ports ([`EventSource`], [`OutputSink`],
//! [`CapabilityProbe`], [`Capability`]).
//!
//! This crate ships the fixture-backed [`EventSource`] implementation
//! ([`FixtureEventSource`]), the real Linux capability probe
//! ([`ProcStatusCapabilityProbe`]), the three file sink adapters, the
//! single address-family recommendation rule, the two-view
//! projections, the logging seam ([`AnalysisInput`], [`run_analysis`],
//! [`RawEventLog`]), and the sink aggregation. The sibling
//! `sysdhardener-cli` binary consumes this crate through the public
//! re-exports below; private wire DTOs and helpers stay `pub(crate)`.

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]
#![warn(missing_docs)]

mod aggregate;
mod analysis;
mod analysis_evidence;
mod analysis_output;
mod analysis_recommend;
mod analysis_restrictions;
mod analysis_run;
mod atomic_write;
mod capability;
mod capability_evidence;
mod capture_limits;
mod compatibility;
mod concise_render;
mod detailed_entry;
mod directive_registry;
mod directive_registry_data;
mod endpoint_stability;
mod error;
mod evidence;
mod evidence_context;
mod evidence_gate;
pub mod filesystem;
mod filesystem_device;
mod filesystem_event;
mod filesystem_extended;
mod filesystem_lifecycle;
mod filesystem_path;
mod filesystem_type_map;
mod filesystem_type_restriction;
mod finding;
mod fixture;
mod fixture_event_source;
mod fixture_events;
mod fixture_merge;
mod fixture_parse;
mod fixture_provenance;
mod fixture_serialize;
mod fixture_sink;
mod fixture_wire;
mod fleet_inventory;
mod fs_cluster;
mod history_diff;
mod identity;
mod identity_render;
mod kernel_restrictions;
mod logging;
mod network_restrictions;
mod observed_event;
mod outcome;
mod outcome_class;
mod path_norm;
mod policy_baseline;
mod policy_compare;
mod policy_compare_rules;
mod policy_diff;
mod ports;
mod privilege_transition;
mod probe;
mod process_arg_states;
mod process_evidence;
mod process_ipc_users;
mod process_restrictions;
mod projection;
#[cfg(feature = "testing")]
mod projection_seam;
mod recommendation;
mod report;
mod report_formats;
mod safe_io;
mod schema;
mod seccomp_findings;
mod seccomp_production;
mod seccomp_production_model;
#[cfg(feature = "seccomp-experimental")]
pub mod seccomp_prototype;
#[cfg(feature = "seccomp-experimental")]
mod seccomp_prototype_model;
#[cfg(feature = "seccomp-experimental")]
mod seccomp_prototype_tables;
mod sink_outcome;
mod sinks;
mod sinks_render;
mod sinks_render_labels;
mod socket_correlation;
mod source_id;
mod syscall_catalog;
mod systemd_version;
mod target_status;
mod timestamp;
mod unit_assessment;
mod unit_assessment_extra;
mod unit_assessment_phase4;
mod unit_policy;
mod unit_policy_tokens;
mod unit_redaction;
mod unit_selection;
mod unit_trigger_parse;
mod unit_triggers;
mod workload_coverage;

pub use aggregate::{
    AddressFamilyAggregate, AddressFamilyBundle, aggregate_address_family_evidence,
};
pub use analysis::{
    AnalysisInput, DEFAULT_RAW_EVENT_LOG_LIMIT, OutputSummary, run_analysis,
    run_analysis_from_fixture, run_analysis_from_fixture_with_context,
    run_analysis_from_fixture_with_context_and_seccomp, run_analysis_with_seccomp,
};
pub use capability::{
    ALL_CAPABILITIES, AMBIENT_CAPABILITIES_DIRECTIVE, CAPABILITY_DIRECTIVE, CAPABILITY_SOURCE_ID,
    LinuxCapability, syscall_to_capabilities, syscall_to_inherent_capabilities,
};
pub use capability_evidence::{
    capability_has_complete_observation_mapping, is_capability_event, observed_capabilities,
    possible_capabilities, recommend_ambient_capabilities, recommend_capability_bounding_set,
    substantiated_capabilities, successfully_used_capabilities,
};
pub use capture_limits::{
    BoundedEventBuffer, CaptureLimit, CaptureLimits, CaptureStats, CapturedEvents,
    DEFAULT_MAX_CAPTURE_BYTES, DEFAULT_MAX_CAPTURE_EVENTS,
};
pub use compatibility::{
    CompatibilityRecord, RestrictAddressFamilies, SupportStatus, SystemdCompatibility,
    VerificationStatus, VersionFact, is_known_source_id, known_source_ids, validate_compatibility,
};
pub use directive_registry::{
    DirectiveSpec, DirectiveValueSpec, directive_introduced_in, directive_registry, directive_spec,
    directive_value_introduced_in, render_inventory,
};
pub use endpoint_stability::{
    EndpointStability, EndpointStabilityKind, analyze_endpoint_stability,
};
pub use error::{Error, SUPPORTED_FIXTURE_SCHEMA, SUPPORTED_REPORT_SCHEMA, SinkWriteFailure};
pub use evidence::{
    ActionableOutput, CoverageState, EvidenceContext, EvidenceDomain, EvidenceDomainStatus,
    ExecutionContext,
};
pub use evidence_gate::{EvidenceSignals, gate_actionable_output};
pub use filesystem_lifecycle::{
    DeviceIdentityChange, FilesystemLifecycle, MountLifecycleEvent, WritableScope,
    analyze_filesystem_lifecycle,
};
pub use finding::{
    Finding, recommend_ambient_capabilities_finding, recommend_capability_bounding_set_finding,
};
pub use fixture::{AddressFamily, CoverageQuality, EventOutcome, Fixture};
pub use fixture_event_source::FixtureEventSource;
pub use fixture_merge::merge_fixtures;
pub use fixture_parse::{parse_fixture, parse_fixture_v1, parse_fixture_v2};
pub use fixture_provenance::{REQUIRED_SCENARIOS, WindowMetadata};
pub use fixture_serialize::serialize_fixture_v2;
pub use fixture_sink::FixtureFileSink;
pub use fleet_inventory::{FleetInventory, FleetUnitEntry, build_fleet_inventory};
pub use history_diff::{FindingChange, HistoryDiff, compare_history, render_history_diff};
pub use identity::ProcessIdentity;
pub use kernel_restrictions::{derive_kernel_restrictions, kernel_restriction_directives};
pub use logging::RawEventLog;
pub use network_restrictions::{derive_network_restrictions, network_restriction_directives};
pub use observed_event::ObservedEvent;
pub use outcome::{InconclusiveReason, ProcessOutcome, exit_code_to_u8, usage_exit_code};
pub use outcome_class::{
    ClassifiedOutcome, ExecutableMapping, OutcomeCounts, classify_event_outcome, count_outcomes,
    executable_mappings, has_jit_executable_mappings,
};
pub use path_norm::{normalize_path, normalize_path_str};
pub use policy_baseline::{
    ApprovedBaseline, DriftReport, PolicyException, PolicyProfile, ProfileApplication,
    ProfileRefusal, apply_profile, check_drift,
};
pub use policy_compare::{
    ChangeClass, PolicyChange, PolicyComparison, compare_policies, policy_implications,
    validate_policy,
};
pub use policy_diff::render_policy_diff;
pub use ports::{Capability, CapabilityProbe, EventSource, OutputSink, combine_visibility};
pub use privilege_transition::{
    PrivilegeTransition, PrivilegeTransitionKind, privilege_transitions,
};
#[cfg(feature = "testing")]
pub use probe::FixedCapabilityProbe;
pub use probe::{
    EffectiveUid, ProbeError, ProcStatusCapabilityProbe, parse_effective_uid,
    parse_status_visibility, read_proc_status,
};
pub use process_restrictions::{derive_process_restrictions, process_restriction_directives};
pub use projection::{
    CONCISE_WARNING, ConciseProjection, DetailedEntry, DetailedProjection, SERVICE_HEADER,
    project_concise, project_detailed,
};
#[cfg(feature = "testing")]
pub use projection_seam::{compatibility_risk_synthetic_for_test, finding_synthetic_for_test};
pub use recommendation::{
    CompatibilityRisk, ContradictionCondition, EventLoss, FindingBasis, ProvisionalStatus,
    ValidationProcedure, recommend_restrict_address_families,
};
pub use report::{Report, serialize_report_v2};
pub use report_formats::{
    rendered_finding_value, to_html, to_html_with_workload, to_markdown, to_markdown_with_workload,
    to_nixos, to_sarif,
};
pub use safe_io::{
    MAX_INPUT_BYTES, MAX_UNIT_BYTES, open_private_output, read_regular_file,
    read_regular_file_to_string, write_private_atomic,
};
pub use schema::SchemaVersion;
pub use seccomp_production::{
    SeccompMode, SeccompPolicy, SeccompRefusal, SeccompRequest, derive_seccomp_from_fixture,
    derive_seccomp_policy,
};
pub use seccomp_production_model::SeccompOptions;
pub use sink_outcome::{SinkWriteReport, SinkWriteSuccess, attempt_all_sinks};
pub use sinks::{ConciseFileSink, DetailedFileSink, JsonFileSink};
pub use socket_correlation::{
    SocketCorrelation, SocketReference, UnixSocketKind, correlate_sockets,
    has_unresolved_external_dependency,
};
pub use source_id::SourceId;
pub use syscall_catalog::{syscall_known_for_arch, syscall_name_for_arch, syscall_number_for_name};
pub use systemd_version::{
    SystemdVersion, compatibility_for, compatibility_for_value, directive_supported,
    probe_host_kernel_version, probe_host_systemd_version,
};
pub use target_status::TargetStatus;
pub use timestamp::{FixtureTimestamp, check_fixture_window};
pub use unit_assessment::{
    AssessmentEvidence, AssessmentStatus, DirectiveAssessment, assess_unit_policy,
};
pub use unit_assessment_phase4::assess_extended_unit_policy;
pub use unit_policy::{
    EffectivePolicy, PolicyEntry, UnitFragment, UnitIdentity, UnitParseError,
    redact_directive_value,
};
pub use unit_selection::{
    ResolvedUnit, SelectedFragment, UnitOrigin, UnitSearchPaths, resolve_unit,
};
pub use unit_triggers::{
    TriggerKind, TriggerResolution, TriggerSetting, TriggerUnitInfo, resolve_audit_unit,
    trigger_kind,
};
pub use workload_coverage::{
    WorkloadActivity, WorkloadCoverage, WorkloadDomainCoverage, summarize_workload,
};
