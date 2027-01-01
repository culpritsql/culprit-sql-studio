//! Typed capture framing and session settlement over portable model values.

mod statement_counters;
pub use statement_counters::{
    CountedHistory, CountedNumbers, CountedSource, CountedStatements, EarlierTotals, LoggedParts, MAX_BLOCK_STATEMENTS,
    ShownStatements, StatementCapture, StatementContribution, StatementCounter, StatementCounterBlock,
    StatementCounterRead, StatementCounterRow, StatementCounterSample, StatementCounterSnapshot, StatementDistribution,
    StatementObservation, StatementPoint, StatementPopulation, StatementQueryMetrics, StatementsSince,
    UnlistedStatements,
};
mod sample_history;
pub use sample_history::{SampleHistoryDescription, SampleHistoryHeader};

pub mod activity;
pub mod list_parts;
mod local_resource_scope;
pub mod maintenance;
pub mod maintenance_progress;
pub mod runtime_population;
pub mod wait_semantics;
pub use activity::{
    ActivityBlockingStatus, ActivityCondition, ActivityDetailStatus, ActivityPopulation, ActivityProgress,
    ActivitySnapshotDescription, ActivityWaitClass, ActivityWaitOwner, BlockingObservation, TransactionWaitOwner,
    UnknownWaitOwner,
};
pub use local_resource_scope::LocalResourceReadScope;
pub use shared_resource_scope::SharedResourceReadScope;
mod admission;
mod archive_metrics;
mod archive_outbox;
mod archive_selector;
mod boxed;
pub use boxed::boxed;
mod budget;
mod capture;
mod capture_files;
mod capture_source;
pub use capture_source::{
    BindFrozenFrame, CaptureSource, FrozenBinding, FrozenDomain, FrozenObservation, HistoryBinding, PageBinding,
    ProfileDomain, ProfileSelection, SettingsBinding, SnapshotDomain, SourceDomain, invalid_source,
};
mod capture_headers;
pub mod capture_history;
pub mod capture_references;
pub mod captured_snapshot;
pub use capture_headers::{
    ActivityCaptureHeader, PagedCaptureHeader, SnapshotCaptureHeader, SnapshotCompletionHeader, SourceReadHeader,
};
pub mod connection;
mod event_history;
pub use event_history::{DeadlockEvent, EVENTS_ARRIVE_WITHIN, EventHistoryDescription, EventWindow};
pub mod collector_diagnostics;
pub mod collector_outbox;
pub mod connection_outcomes;
pub mod counter_history;
mod credentials;
mod custody;
pub mod declared_reads;
mod delivery;
mod diagnostic_capture;
mod diagnostic_inputs;
pub use diagnostic_capture::{
    CheckpointEpisode, DiagnosisRefusal, DiagnosticAnalysisStatus, DiagnosticCaptureDescription, DiagnosticCheckpoint,
    DiagnosticCheckpointPart, DiagnosticInputIneligibility, DiagnosticInputQualification, DiagnosticLifecycle,
    DiagnosticRecoveryProof, DiagnosticScopeKey, RefusalCause, diagnostic_checkpoint_key, named_refusals,
    qualify_history_reader,
};
pub use diagnostic_inputs::{DiagnosticInputs, MAX_DIAGNOSTIC_INPUTS, OwnDiagnosticInputs};
mod diagnostic_restore;
pub mod diagnostic_revision;
pub use diagnostic_revision::EpisodeRevision;
pub mod diagnostic_scope;
mod file_feed;
mod fleet_lifecycle;
pub mod followed_log;
mod incident_read;
mod interactive_session;
#[cfg(any(test, feature = "native-test-support"))]
pub mod measured_cost;
pub use interactive_session::{
    Session, SessionActionOutcome, SessionActionRequest, SessionActionRoute, SessionActionTarget, SessionResourceUsage,
    SessionStatementContext,
};
mod native_read_sql;
mod observation;
pub mod text_query;
pub use observation::{ObservedSample, ObservedSourceId, SamplePayload};
mod outbox;
pub mod own_cached_statements;
pub mod own_datasets;
pub mod own_explanations;
pub mod own_failures;
pub mod own_focus;
pub mod own_followups;
pub mod own_histories;
pub mod own_incidents;
pub mod own_intervals;
pub mod own_promised_rows;
pub mod own_recipes;
pub mod own_remote_reads;
pub mod own_rows;
pub mod own_scan;
pub mod own_settings_sources;
mod published_resources;
mod range_domain;
mod read_connections;
mod recorded_hour;
pub use read_connections::{
    MAX_READ_CONNECTION_ATTEMPTS, MAX_READ_CONNECTION_PHASES, ReadConnectionAttempt, ReadConnectionOutcome,
    ReadConnectionPhase, ReadConnectionStage, ReadConnectionUse, ReadConnectionWork,
};
pub mod read_metrics;
mod read_statements;
pub use read_statements::{
    MAX_READ_TEMPLATE_PREVIEW_BYTES, MAX_READ_TEMPLATE_TEXT_BYTES, MAX_READ_TEMPLATES, ReadQueryMetrics, ReadStopCount,
    StatementTiming, valid_read_templates,
};
mod read_fingerprint;
mod recorded_statement;
pub mod redact;
pub use recorded_statement::RecordedStatement;
mod retained_plan;
pub use retained_plan::{OwnRetainedPlan, RetainedActualPlanRequest};
pub mod lost_read;
pub mod query_definitions;
mod query_history;
pub mod query_progress;
pub use query_history::{
    IntervalRecording, PartlyRecorded, QueryExecutionPopulation, QueryHistoryDescription,
    QueryHistoryPopulationBinding, QueryHistoryPopulationBindingEntry, QueryIdGeneration, QueryIdOwner,
    RestOfPopulation,
};
mod dataset;
pub use dataset::{DatasetFields, DeclaredDataset, NativeDatasetRules};
pub mod collection_selection;
pub mod connection_control;
pub mod own_logs;
pub mod recipes;
mod request;
pub mod request_work;
pub mod required_answers;
pub mod saved_catalog;
pub mod saved_report;
pub mod saved_scan;
pub mod scan_sources;
pub mod scheduler;
pub mod secondary_recovery;
mod session;
pub mod settings;
mod shared_resource_scope;
pub mod slow_source;
mod snapshot;
pub mod source_observation;
pub mod source_overhead;
pub mod source_read;
pub use snapshot::{
    PagedSnapshotDescription, SnapshotRecheck, SnapshotRecord, SnapshotScope, SnapshotStreams,
    StateSnapshotDescription, TelemetryCollection,
};
pub mod collected_analysis;
pub mod collected_window;
mod stream;
mod subject;
pub mod synthesis_archived_advice;
pub mod synthesis_catalog;
mod synthesis_contract;
pub mod synthesis_output_budget;
mod warehouse_artifact;
mod warehouse_connection;
mod warehouse_fleet;
mod warehouse_projection;
mod warehouse_window;

pub mod blocking;
pub mod collector_fleet;
pub mod derived_diagnosis;
pub mod editor;
pub mod monitor;
pub mod provider_observation;
pub mod reports;

pub use admission::{
    CollectionAdmissionRecord, CollectionAdmissionStatus, ConnectionTestKind, CurrentRecoveryTarget, RecipePurpose,
    RecipeQualificationGap, RecoveryLabel, RecoveryTransport, SavedAdmissionTarget, ScanRecoveryRoute,
    ScanRecoveryStatus, SourceAdmissionRoute, SourceAdmissionStart,
};
pub use archive_metrics::{
    ArchiveRootRead, CollectedEvidenceMetrics, DamagedRows, DecodedProjection, EvidenceGap, EvidenceGapReason,
    MAX_DERIVED_OUTPUT_BYTES,
};
pub use archive_outbox::{ArchiveOutbox, ArchivedCapture};
pub use archive_selector::IncidentDatabaseSelector;
#[cfg(feature = "native-test-support")]
pub use budget::QueryAllowance;
pub use budget::{CollectionBudget, ReadBudget};
pub use capture::{
    CapturedRead, CapturedReadFields, CollectionDescription, CollectionDescriptionFields, CollectionReadFields,
    EngineTypes, MAX_CURSOR_BYTES, ObservationFrame, Sample, SourceCompletionFields,
};
pub use capture_files::{CaptureArtifact, CaptureFileAdmission, CaptureFileDomain, CaptureFileManifest};
pub use collected_window::{
    CollectedComparisonGap, CollectedWindowGap, CollectedWindowInput, CollectedWindowSupersession,
};
pub use connection::{ConnectionSecurity, ConnectionSecurityInfo, ResolvedConnection, describe_connection_security};
pub use counter_history::{CounterEndpoint, MAX_COUNTER_HISTORY_SPAN};
pub use credentials::{
    AccessKeyCredential, AccessKeyProvider, BearerTokenProvider, CredentialResolver, DatabaseCredential,
    DatabaseTokenProvider, DatabaseTokenRequest, PasswordCredential,
};
pub use custody::*;
pub use delivery::{DeliveryBacklog, DeliveryEntry, DeliveryPhase, DeliveryTimes, QuarantineCounts};
pub use diagnostic_restore::DiagnosticCapturePolicy;
pub use file_feed::{FileFeedPosition, FileFeedRange};
pub use fleet_lifecycle::{
    ChangedDatabase, FleetCollectionEvent, FleetGap, FleetGapPage, FleetGapReason, FleetHealthInventory,
    FleetHealthSchedule, FleetScheduleRetry, FleetSummary, FleetWork, MonitoringEnrollmentSummary, MonitoringGap,
    MonitoringGapReason, MonitoringScheduleSummary, OutboxHealthSample, OutboxHealthStatus, PoolRest, RefusedFollowup,
    RestReason, UntrackedSessions, WorkTimes,
};
pub use incident_read::*;
pub use native_read_sql::{CatalogDefinitionKind, GenericExplain, NativeRow};
pub use outbox::*;
pub use published_resources::*;
pub use range_domain::{RangeDomain, StreamAdvance};
pub use read_fingerprint::declared_read_fingerprint;
pub use recipes::{RecipeQualificationAssessment, RecipeQualificationState, RecipeQualificationSummary};
pub use recorded_hour::{AnalyzedHour, RecordedHour, RecordedText};
pub use request::{
    CollectionRequest, CollectionRequestFields, Dataset, MAX_HISTORY_WINDOW_SECONDS, RequestBinding, Selection,
    SelectionFields, history_bounds,
};
pub use session::{SettledSession, SourceShutdown, confirm_shutdown};
pub use stream::{TelemetrySemantics, TelemetryStream};
pub use subject::MAX_FOCUSED_LOCK_SNAPSHOT_ROWS;
pub use subject::MAX_NATIVE_RELATION_LOCK_MODES;
pub use subject::{CAPTURE_SCOPE_DOMAIN, READABLE_SECONDARY_RECOVERY_SOURCE, RetainedPointFamily};
pub use subject::{
    CollectionResource, CollectionSubject, CollectionTarget, MAX_DISCOVERED_RESOURCES, MAX_RESOURCE_COLLECTIONS,
    NativeReadContext, ObservationReadContext, ResourceDiscoveryRequest, SourcePartition, database_resource_id,
    scoped_id,
};
pub use subject::{MAX_BLOCKING_LOOKUPS, MAX_BLOCKING_PARTICIPANTS, MAX_FOCUSED_REQUEST_OBSERVATIONS};
pub use synthesis_catalog::{CatalogCandidate, CatalogHeads, ProjectedCatalog, ProjectedCatalogRow, WithOwn};
pub use synthesis_contract::{
    AssessedChecks, CollectedAnalysisRecord, CollectedEvidenceContext, EvaluationSink, MAX_SYNTHESIS_CAPTURES,
    MeaningKey, ProjectedEvidence, ProjectedFindings, RefusedEvidence, ReplayOrigin, ReplaySource, ReportInput,
    ReportParts, RetainedRead, SynthesisProjection, assemble_report,
};
pub use warehouse_artifact::*;
pub use warehouse_connection::*;
pub use warehouse_fleet::*;
pub use warehouse_projection::*;
pub use warehouse_window::*;

pub use culprit_model::{error_detail::CollectionStop, ids::SourceId};

use culprit_model::ids::valid_evidence_key as valid_key;

fn invalid_page() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod custody_tests;
#[cfg(test)]
mod tests;

pub mod replication_membership;
pub mod replication_pressure;

/// Upper bound for original replication observations in a single capture.
pub const MAX_REPLICATION_OBSERVATIONS: usize = CollectionBudget::upper_limits().max_snapshot_rows as usize;

/// Require the field on the wire, even when its value is unknown.
pub(crate) fn required_nullable<'de, D: serde::Deserializer<'de>, T: serde::Deserialize<'de>>(
    reader: D,
) -> std::result::Result<Option<T>, D::Error> {
    <Option<T> as serde::Deserialize>::deserialize(reader)
}
