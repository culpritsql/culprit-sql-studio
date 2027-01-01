//! Portable models and shared primitives for Culprit. The ownership derive is compiled on the host.

pub mod actual;
pub mod advice_sql;
#[cfg(not(culprit_browser_catalog))]
pub mod analysis_provenance;
pub mod auth_kind;
pub mod authentication_endpoint;
pub mod capability;
pub mod catalog;
#[cfg(not(culprit_browser_catalog))]
pub mod cause;
#[cfg(not(culprit_browser_catalog))]
pub mod check_evidence;
#[cfg(not(culprit_browser_catalog))]
pub mod cleanup_report;
mod client_name;
#[cfg(not(culprit_browser_catalog))]
pub mod cloud;
pub mod cloud_provider;
pub mod connection_security;
mod original_digest;
mod original_name;
// The standalone plan package omits native capture and report presentation.
pub mod counter_rates;
#[cfg(not(culprit_browser_catalog))]
pub mod coverage;
#[cfg(not(culprit_browser_catalog))]
pub mod deadlock;
pub mod dialect;
pub mod disclosure;
pub mod engine;
#[cfg(not(culprit_browser_catalog))]
pub mod engine_access;
mod engine_facts;
pub mod engine_owners;
pub mod error;
pub mod error_detail;
pub mod file_kind;
#[cfg(not(culprit_browser_catalog))]
pub mod finding;
pub mod fix;
pub mod format;
pub mod i18n;
pub mod identity;
pub mod ids;
pub mod index_change;
pub mod index_parts;
pub mod index_state;
#[cfg(not(culprit_browser_catalog))]
pub mod interactive;
#[cfg(not(culprit_browser_catalog))]
pub mod ledger;
pub mod limits;
pub mod live_values;
pub mod measurement;
pub mod moment;
mod named_fields;
pub mod native_counters;
pub mod native_failures;
#[cfg(not(culprit_browser_catalog))]
pub mod outlook;
pub mod own_facts;
#[cfg(not(culprit_browser_catalog))]
pub mod period;
pub mod plan;
pub mod plan_leaves;
pub mod plan_names;
pub mod plan_policy;
pub mod platform;
pub mod policy_values;
#[cfg(not(culprit_browser_catalog))]
pub mod posture;
pub mod presentation;
pub mod products;
pub mod profile;
mod provenance;
pub mod proxy_endpoint;
mod query_hash;
#[cfg_attr(culprit_browser_catalog, path = "redact/recorded.rs")]
pub mod redact;
pub use redact::REDACTED_PLACEHOLDER;
#[cfg(not(culprit_browser_catalog))]
pub mod refinement;
#[cfg(not(culprit_browser_catalog))]
pub mod releases;
#[cfg(not(culprit_browser_catalog))]
pub mod replication;
#[cfg(not(culprit_browser_catalog))]
pub mod request_code;
#[cfg(not(culprit_browser_catalog))]
pub mod resources;
pub mod roster;
#[cfg(not(culprit_browser_catalog))]
pub mod runtime_measurement;
mod secret;
#[cfg(not(culprit_browser_catalog))]
pub mod sections;
pub mod serialization;
pub mod server;
pub mod server_address;
#[cfg(not(culprit_browser_catalog))]
pub use sections::*;
#[cfg(not(culprit_browser_catalog))]
pub mod changes;
#[cfg(all(test, not(culprit_browser_catalog)))]
mod coverage_tests;
#[cfg(not(culprit_browser_catalog))]
pub mod events;
pub mod session;
#[cfg(not(culprit_browser_catalog))]
#[cfg(not(culprit_browser_catalog))]
pub mod snapshot;
#[cfg(not(culprit_browser_catalog))]
pub mod snapshot_options;
#[cfg(not(culprit_browser_catalog))]
pub mod span;
pub mod sql;
#[cfg(not(culprit_browser_catalog))]
pub mod statement_end;
pub mod statement_metrics;
#[cfg(not(culprit_browser_catalog))]
pub mod storage_summary;
pub mod time;
#[cfg(all(test, not(culprit_browser_catalog)))]
mod ts_exports;
#[cfg(not(culprit_browser_catalog))]
pub mod wait_categories;
#[cfg(not(culprit_browser_catalog))]
pub mod wait_resources;
#[cfg(not(culprit_browser_catalog))]
pub mod waits;
#[cfg(not(culprit_browser_catalog))]
pub mod window;
pub mod wire_leaves;
#[cfg(not(culprit_browser_catalog))]
pub mod workload;

#[cfg(not(culprit_browser_catalog))]
pub mod blocking;
#[cfg(not(culprit_browser_catalog))]
pub mod derived_diagnosis;
#[cfg(not(culprit_browser_catalog))]
pub mod reports;

pub use advice_sql::{
    AdviceDisclosure, AdviceFragment, AdviceFragmentSet, AdviceIdentifierQuote, AdviceIndexKeys, AdviceLiteralStyle,
    AdvicePart, AdvicePresentation, AdviceProductText, AdviceRelation, AdviceSizeUnit, AdviceSql, AdviceSqlBuilder,
    AdviceSyntax, MAX_ADVICE_EXPRESSION_BYTES, MAX_ADVICE_IDENTIFIER_BYTES, MAX_ADVICE_VALUE_BYTES, NewIndexSpec,
    PresentedJson, SettingValue, StatementSqlSource, SuggestedSql, TableDdlSyntax, present_advice,
    present_json_for_engine, present_json_for_owners, present_json_pretty_with_map, present_json_string,
    present_json_string_with_map, present_json_value, present_json_value_with_map, present_suggested,
    presentation_map_for_roster, resolve_read_advice_fragments, with_advice_fragments, with_engine_advice_fragments,
    with_optional_advice_fragments, with_optional_engine_advice_fragments, with_presentation, with_presentation_map,
    with_roster_advice_fragments,
};
#[cfg(not(culprit_browser_catalog))]
pub use analysis_provenance::{
    AnalysisExtension, AnalysisOrigin, AnalysisProvenance, AnalysisStage, CollectionProvenance, PipelineProvenance,
};
pub use auth_kind::AuthKind;
pub use capability::*;
#[cfg(not(culprit_browser_catalog))]
pub use check_evidence::{CheckAssessment, CheckEvidence, CheckStatus, PLAN_VARIANT_MIN_RUNS};
pub use client_name::{ClientName, hide_secrets, without_secrets};
pub use cloud_provider::CloudProvider;
pub use connection_security::{ConnectionSecurityMode, ConnectionSecuritySpec};
#[cfg(not(culprit_browser_catalog))]
pub use coverage::{
    Bounded, ClosedSource, ClosedSources, CollectorNote, Coverage, MissingRight, Source, SourceFailure, SourceOutcome,
    SourceState, StateSourceCoverage,
};
pub use dialect::*;
pub use engine::{Engine, EngineId};
#[cfg(not(culprit_browser_catalog))]
pub use engine_access::{CheckEngines, CheckPlans, EngineAccess};
pub use engine_facts::EngineFacts;
pub use engine_owners::{EngineOwners, OwnerVisitor, OwnerWalkError, OwnerWalkResult};
pub use error::{Error, ErrorCode, ErrorDetail, Result, UnplacedAnswer};
pub use file_kind::FileKind;
#[cfg(not(culprit_browser_catalog))]
pub use finding::FindingFacts;
pub use fix::Fix;
pub use format::span_when;
pub use i18n::LocalizedText;
pub use identity::{
    ActivityKey, ActivityScopeBasis, BaselinePurpose, BaselineReference, CaptureIdentity, CaptureRevision,
    ConfiguredConnectionIdentity, DatabaseIdentity, DatabaseLocation, NativeActivityIdentity, NativeIdentity,
    NativePlanIdentity, NativeQueryIdentity, ScanReference, SharedResourceIdentity, SharedResourceKind,
};
#[cfg(not(culprit_browser_catalog))]
pub use ids::ConnectionName;
pub use ids::{CheckId, FindingId, MetricKey, SourceId, StoreKind};
pub use index_change::{IndexStep, UnfinishedIndexOperation};
pub use index_parts::{
    AttachedIndexPart, MissingIndexPart, MissingIndexParts, NewIndexPart, PartOwner, PartitionKind, PresentIndexPart,
    RelationName,
};
pub use index_state::IndexState;
pub use live_values::*;
pub use measurement::{LimitedResource, MeasuredLoad, MeasurementScope};
pub use original_digest::OriginalDigest;
pub use original_name::{NativeValue, OriginalName, SavedCopy};
pub use plan::Deadlock;
#[cfg(culprit_browser_catalog)]
pub use plan::deadlock;
pub use plan::facts as plan_facts;
pub use plan_leaves::*;
pub use plan_names::*;
pub use plan_policy::PlanPolicy;
pub use platform::Platform;
pub use policy_values::*;
#[cfg(not(culprit_browser_catalog))]
pub use posture::{POSTURE_SOURCE, PostureSnapshot};
pub use presentation::*;
pub use products::*;
pub use profile::*;
pub use provenance::ComponentVersion;
pub use query_hash::QueryHash;
#[cfg(not(culprit_browser_catalog))]
pub use refinement::{FixWithholdingBasis, HistoryBasis, PresentationAspect, RefinementDecision, RefinementOutcome};
#[cfg(not(culprit_browser_catalog))]
pub use resources::OpenTransaction;
pub use roster::{EngineRefusal, ResolveResult, Roster, RosterBuildError, ValueAdmissionError};
pub use secret::{Secret, ZeroizeOnDrop, Zeroizing};
pub use server::{ResolvedServer, ServerInfo, version_at_least};
pub use session::{SessionAction, session_number};
#[cfg(not(culprit_browser_catalog))]
pub use snapshot::{Environment, SnapshotBase, SnapshotBaseFields};
#[cfg(not(culprit_browser_catalog))]
pub use span::*;
pub use statement_metrics::*;
pub use time::{
    Comparison, ComparisonReason, CountedFrom, CounterStart, CounterTransition, MeasurementContext, MeasurementPeriod,
    MeasurementSource, ObservationBounds, ObservationWindow, ResetMarker, SourceContinuity, TelemetryInterval,
    WorkloadKind,
};
pub use wire_leaves::{
    Counter, Digest, MAX_INSTANT_BYTES, UtcInstant, parse_utc_instant, parse_zero_offset, valid_digest,
};

/// The exact string used by a wire-tagged enum in saved data and generated facts.
pub fn wire_name<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

fn invalid_source() -> Error {
    Error::invalid(t!("collection.invalid_source"))
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod json_changes;

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod lookup_observer;

#[cfg(all(feature = "native-profile", feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;

/// Shares the native lookup witness with roster and profile probes. Production
/// builds have no counters, and the empty call inlines away.
#[doc(hidden)]
#[inline]
pub fn record_native_lookup() {
    #[cfg(feature = "test-support")]
    lookup_observer::native();
}
