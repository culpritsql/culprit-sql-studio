//! Bounded source observations. Export completeness describes reads, never atomicity or proven source continuity.

#[cfg(test)]
export_bindings!(CollectionRequest, TelemetryRecord,);

use culprit_mssql::dataset::DatasetRules;

use culprit_protocol::NativeRecordIdentity;
pub type CollectionManifest = culprit_protocol::CollectionManifest<
    CollectionRequest,
    DiagnosticInvestigationLineage,
    CollectionDescription,
    ReadWorkMetrics,
>;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use crate::derived_diagnosis::{
    DerivedCaller, DerivedChange, DerivedDiagnosis, DerivedFinding, DerivedIncident, DerivedIncidentQuery,
    DerivedQueryIdentity,
};
// Concrete legacy read types remain below their existing names in this module.
pub use crate::observation::{Observation, ObservationBody};
use culprit_model::{
    error::{Error, Result},
    t,
};
use culprit_protocol::{
    CollectionBudget, CollectionReadFields, SourceCompletionFields, SourceShutdown, TelemetryStream,
};

#[doc(hidden)]
pub mod publication;

mod primitives;
use culprit_model::{error_detail::CollectionStop, valid_digest};
pub use primitives::{ConfiguredConnectionIdentityExt, DatabaseIdentityExt};
pub(crate) use primitives::{exact_counter, valid_key, valid_utc_instant};

mod activity;
mod activity_census;
pub mod family_activity;
pub use activity_census::ActivityCensusRead;
pub(crate) mod activity_frame;
mod blocking;
mod capture_files;
pub use capture_files::BuiltinCaptureFiles;
mod captured_operational_read;
mod captured_reference;
mod captured_snapshot;
pub use captured_operational_read::{
    CapturedOperationalRead, MAX_RECORDED_OPERATIONAL_READS, RecordedOperationalRead, append_recorded_operational_read,
};
pub use captured_reference::{
    CapturedPosition, CapturedReadBinding, CapturedReadRef, CapturedRecordReference, CapturedStreamRows,
};
pub use captured_snapshot::{CapturedSnapshotOrigin, CapturedSnapshotPosition};
mod catalog;
pub(crate) use catalog::MssqlDefinitionFact;
mod collection_activity;
mod collection_references;
pub use collection_activity::ActivityRecords;
pub use collection_references::ObservationReferences;
mod counter_history;
mod counters;
mod current_request_work;
mod definitions;
pub mod diagnostic_custody;
mod diagnostic_focus;
pub(crate) use diagnostic_focus::MssqlFocusFact;
mod diagnostic_observation;
mod diagnostics;
mod discovery;
mod events;
mod export;
mod fleet;
mod focus;
mod focused_request;
mod identity;
mod investigation_events;
mod investigations;
mod io;
mod jobs;
mod maintenance_progress;
mod monitoring;
mod mssql;
mod mysql;
#[cfg(test)]
pub(in crate::telemetry) use mssql::compiler_admission;
pub use mssql::{
    CachedRuntimeRead, CachedRuntimeReadOrigin, CleanupSnapshot, CompilationSnapshot, CompilerAdmissionReferences,
    CompilerAdmissionSnapshot, CompilerWaiterObservation, CurrentExecutionProfileReport, ExecutionGrantObservation,
    HyperscaleLogComponentRead, MAX_CLEANUP_OBSERVATIONS, MAX_PRESENTED_WORKER_ACTORS, MAX_WAIT_COUNTER_OBSERVATIONS,
    MssqlCurrentExecutionProfilePoint, MssqlPageTaskHolder, MssqlPageTaskHolderPoint, MssqlPoolOperationalRead,
    MssqlWorkerRequest, MssqlWorkerStarvationPoint, PageTaskHolderFocus, PageTaskHolderObservation,
    PageWaitObservation, PageWaitSnapshot, PageWaitWriterCandidate, PageWaitWriterFocus, PageWaitWriterObservation,
    PageWaitWriterRequest, RecordedChangeCaptureHistories, RequestMemorySnapshot, StatementGrantSnapshot,
    WaitCounterSnapshot, WorkerBlockingContribution, WorkerStarvationEvidence, backup_history_context,
    backup_history_header_is_valid, bind_cached_relational_inputs, bind_retained_parameter_context,
    bind_retained_relational_inputs, cached_plan_proofs_match, cached_relational_inputs_match,
    cached_statement_read_id, cached_statement_read_key, cdc_from_capture, cdc_from_original, cdc_header_is_valid,
    change_feed_from_capture, change_feed_from_original, columnstore_point_fits_source, columnstore_rowgroup_context,
    columnstore_rowgroup_header_is_valid, compilation_baseline_from_observations, compilation_baseline_from_snapshot,
    compilation_counter_point, compiler_gateway_facts, configured_log_rate_read, execution_profile_fits_source,
    full_text_population_context, full_text_population_header_is_valid, full_text_populations_from_capture,
    full_text_populations_from_original, mssql_pool_current_authority, page_wait_fits_source,
    parameter_context_matches_source, request_memory_acquisition_context, retained_plan_proofs_match,
    retained_relational_inputs_match, retained_suspect_pages, source_supports_parameter_context,
    source_supports_relational_inputs, suspect_page_context, suspect_page_observation, suspect_page_sample,
    suspect_pages_header_is_valid, table_memory_context, table_memory_from_capture, table_memory_from_original,
    table_memory_header_is_valid, valid_change_capture_header, worker_point_fits_source, worker_starvation_evidence,
};
pub(crate) use mssql::{
    backup_history_point_fits_source, component_fits_source, component_read, database_file_fits_source,
    database_properties_point_fits_source, instance_resource_point_fits_source, pool_accepts_operational,
    pool_authority_matches_snapshot, qualified_backup_original, qualified_columnstore_original,
    request_grant_fits_source, retained_suspect_pages_from_captured, selected_suspect_pages_description,
};
pub use mssql::{
    cdc_point_fits_source, change_feed_point_fits_source, database_properties_read, full_text_point_fits_source,
    instance_resource_read, table_memory_point_fits_source,
};
pub use mysql::MetadataLockContextReceipt;
pub use mysql::{
    MetadataLockContextDescription, bind_mariadb_thread_group, galera_context, galera_header_is_valid,
    galera_point_fits_source, group_point_fits_source, group_replication_context, group_replication_header_is_valid,
};
mod native_failures;
mod native_identity;
mod native_range;
pub use native_range::NativeRange;
mod native_read_context;
mod observation;
mod outbox;
mod parallel_workers;
mod payloads;
mod performance_counters;
pub use performance_counters::{
    RecordedPerformanceCounters, database_performance_context, database_performance_header_is_valid,
    database_performance_sample_fits_source, resource_governor_fits_source,
};
mod postgres;
pub(crate) use postgres::oldest_retention_holders;
#[cfg(test)]
pub(in crate::telemetry) use postgres::transaction_metadata;
pub use postgres::{
    PostgresErrorFrame, PostgresSubtransactionCache, PostgresTransactionMetadata, postgres_error_history_source,
    postgres_error_predecessor, transaction_metadata_fits_source,
};
#[cfg(test)]
mod query_history_completion {
    mod tests;
}
mod query_history_read;
pub use query_history_read::{
    CapturedQueryHistoryRead, CapturedQueryHistoryRow, MAX_CAPTURED_QUERY_HISTORY_ROWS, QueryHistoryFragment,
    RecordedQueryHistoryRead,
};
#[cfg(test)]
mod query_populations {
    mod tests;
}
mod read_metrics;
mod readable_secondary_recovery;
use readable_secondary_recovery::supports_readable_secondary_recovery;
pub use readable_secondary_recovery::{
    MssqlReadableSecondaryRecoveryPoint, PostgresReadableSecondaryRecoveryPoint, PostgresRecoveryEndpoint,
    ReadableSecondaryRecoveryReport, RecoveryReaderEvidence, RecoveryReaderRole, postgres_recovery_fits_source,
    postgres_recovery_key, postgres_recovery_source_read,
};
pub(crate) use readable_secondary_recovery::{postgres_recovery_matches_answer, postgres_recovery_readers};
mod recipe_safety;
pub use recipe_safety::{BuiltinRecipeSafety, RecipeExecutionAdmission};
mod recipes;
mod replication;
mod replication_snapshot;
mod replication_trends;
mod resources;
mod retained_actual;
mod retained_plans;
mod runtime;
mod runtime_distributions;
mod settings;
mod snapshot_acquisition;
mod source_partition;
mod source_read;
use source_read::same_time;
pub use source_read::{
    CurrentExecutionPrerequisite, CurrentExecutionProfileAnswer, MAX_SOURCE_READ_STAGES,
    MAX_TRANSACTION_METADATA_OBSERVATIONS, MetadataLockContextAnswer, MssqlAnswer, MssqlPrerequisite, MysqlAnswer,
    MysqlPrerequisite, OutputGrantRetentionAnswer, OutputGrantRetentionReport, OutputGrantRetentionStatus,
    PostgresAnswer, PostgresPrerequisite, ReadableSecondaryRecoveryAnswer, RelationalInputAnswer, RelationalInputGap,
    RelationalInputSelection, SourceReadAnswer, SourceReadContextReuse, SourceReadExecutionScope, SourceReadFocus,
    SourceReadPrerequisite, SourceReadQuestion, SourceReadStage, SourceReadStageState, SourceReadStages,
    TransactionMetadataContinuation, WorkerStarvationAnswer, reopen_mysql_metadata_lock_answer,
};
mod state;
mod statement_counters;
mod storage;
pub use storage::{OperationalSpaceExt, StoragePointRef, StorageRead};
mod subject;
mod task_space;
mod temporary_work;
mod tuning;
mod wait_semantics;
mod yugabyte;
pub use activity::{
    ActivityEvidence, ActivityObservation, ActivitySessionContext, ActivityWait, PostgresSessionContext,
    SessionNativeContext,
};
pub use activity_frame::{ActivityFrameEvidence, ActivityFrameRow};
pub use blocking::ActivityBlockingFocusResult;
pub use catalog::{ObjectDefinitionFact, ObjectDefinitionRecord};
pub use counter_history::{
    CounterIncidentFrame, CounterIncidentInterval, MysqlOperationalFrame, counter_history_barrier,
    counter_history_depth, counter_history_namespace, counter_history_predecessor, counter_history_predecessors,
    counter_history_series_key, counter_history_source,
};
pub use counters::{cpu_profile_header_is_valid, cpu_profile_observation_fits, numa_node_header_is_valid};
use culprit_model::identity::SharedResourceKind;
use culprit_model::runtime_measurement::{NativeMeasurementKey, WaitMeasurement};
use culprit_mssql::resources::managed_instance::MssqlManagedInstanceResourceSample;
use culprit_mssql::resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE;
use culprit_protocol::DeadlockEvent;
use culprit_protocol::QueryHistoryDescription;
use culprit_protocol::SourcePartition;
use culprit_protocol::wait_semantics::WaitCounterObservation;
use culprit_protocol::{CollectionSubject, CollectionTarget};
pub(crate) use current_request_work::request_work_fits_source;
pub use current_request_work::{
    CurrentRequestWorkProfile, CurrentRequestWorkSnapshot, bind_mysql_request_work, bind_postgres_copy,
    mssql_request_work_fits_source, mssql_request_work_observation, mysql_request_work_fits_source,
    postgres_copy_fits_source,
};
pub(crate) use definitions::plan_for_profile;
pub use definitions::{NativePlanIdentityExt, NativeQueryIdentityExt, PlanDefinition, QueryDefinition, plan_in};
pub use diagnostic_focus::{
    DiagnosticCompilerRow, DiagnosticCurrentRequestWorkRow, DiagnosticFocusRow, DiagnosticFocusUpdate,
    DiagnosticMemoryRow, DiagnosticPageTaskHolderRow, DiagnosticPageWriterRow, FocusedAnalysis, FocusedAnalysisInput,
    ReferencedObservation, analyze_diagnostic_blocking, analyze_diagnostic_compilation_admission,
    analyze_diagnostic_current_request_work, analyze_diagnostic_focus, analyze_diagnostic_focus_with_intent,
    analyze_diagnostic_memory, analyze_diagnostic_page_task_holders, analyze_diagnostic_page_writers,
};
pub use diagnostic_observation::{
    DiagnosticActivityRow, DiagnosticObservationUpdate, DiagnosticOriginalEvidence, DiagnosticOriginalRow,
    ReplicationHistoryFrame, ReplicationPressureFrame, RetainedDiagnosticRoute, observe_diagnostic_activity,
    observe_diagnostic_original, observe_diagnostic_page_task,
};
pub use diagnostics::{
    CompilationAdmissionReport, DIAGNOSTIC_CONTROLLER_VERSION, DIAGNOSTICS_SOURCE, DiagnosticCheckpoint,
    DiagnosticCheckpointPart, DiagnosticEpisode, DiagnosticInputIneligibility, DiagnosticInputQualification,
    DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticRecoveryProof, DiagnosticReport, DiagnosticRevision,
    DiagnosticScope, DiagnosticSignal, DiagnosticSourceKind, MAX_DIAGNOSTIC_INPUTS, OriginalIncidentDetail,
    OriginalObservationVerdict, PageFocusPrerequisite, PageSelectionPrerequisite, PostgresCleanupPin, ProviderIncident,
    ProviderIncidentSource, ReplicationIncident, ReportActivityEvidence, diagnostic_baseline_can_resolve,
    diagnostic_original_input_qualification, diagnostic_original_observed_until, diagnostic_original_source_kind,
    mysql_purged_gtids_from_observation, original_revision,
};
pub use fleet::{FleetInventory, FleetSchedule, FleetTarget, ScheduledCollection};
pub use focus::{
    ActivityCompilationAdmissionFocusResult, ActivityRequestFocus, ActivityRequestMemoryFocusResult, ActivityWaitFocus,
    ActivityWaitFocusResult, CompilationAdmissionMembership, DiagnosticFocus, DiagnosticFocusPlan, FocusSourceState,
    MssqlDiagnosticFocus, PageWaitFocusPlan, RecordedExecutionFocus, RecordedExecutionLookup, RequestMemoryMembership,
    plan_page_task_holder_focus, plan_page_wait_writer_focus, supports_page_wait_writers,
};
pub(crate) use focused_request::focused_request_coverage_fits_context;
pub use focused_request::{
    FocusedRequestResult, focused_request_original_scope_matches, focused_request_scope_changed,
};
pub use identity::ExportedRecord;
pub use investigation_events::{DiagnosticInvestigationEvent, DiagnosticInvestigationOutcome};
pub use investigations::{
    DiagnosticExecutionBinding, DiagnosticInvestigationIntent, DiagnosticInvestigationLineage, DiagnosticSharedOwner,
    RecipeCostReceipt, RecipeCostScope,
};
pub use jobs::{
    MAX_MSSQL_AGENT_JOB_OBSERVATIONS, MAX_MYSQL_SCHEDULED_EVENTS, MssqlAgentJobsSnapshot, MysqlEventsSnapshot,
    TimescaleJobsSnapshot, bind_event_acquisition, check_mysql_event_wire_size, event_fits_source,
    event_metadata_matches_source, reopen_mysql_events, timescale_jobs_from_source,
};
pub(crate) use jobs::{
    agent_accepts_row, agent_metadata_matches_snapshot, agent_metadata_matches_source, event_metadata_matches_snapshot,
    timescale_metadata_accepts, timescale_metadata_matches_snapshot, timescale_metadata_matches_source,
};
pub use maintenance_progress::{MaintenanceProgressSnapshot, bind_postgres_maintenance, bind_yugabyte_maintenance};
pub(crate) use maintenance_progress::{
    maintenance_fits_source, maintenance_matches_waiter, postgres_maintenance_matches, yugabyte_maintenance_matches,
};
pub use monitoring::SourceProfileAdmission;
pub use native_identity::StatementReferencesExt;
pub use observation::{
    ActivityCaptureHeader, CollectionDescription, CollectionSelection, DiagnosticCaptureDescription,
    FocusedSnapshotHeader, PagedCaptureHeader, SnapshotCaptureHeader, SnapshotSelectionFocus, SourceObservation,
    SourceObservationEnvelope, TelemetryCollection,
};
pub use outbox::{OutboxEntry, OutboxStatus};
pub use read_metrics::{
    MssqlQualificationReadWork, MssqlSessionReadWork, NativeSessionReadWork, ReadPhaseAccounting, ReadWorkMetrics,
    ReadWorkSummary,
};
pub use recipes::{
    FocusedRecipeKind, MAX_TELEMETRY_RECIPES, RecipeAdmission, RecipeDescriptor, RecipeSelector, RecipeSubject,
    recipe_catalog_is_valid,
};
pub use replication::{ReplicationFact, ReplicationObservation, mysql_channel_observation};
pub use replication_snapshot::{ReplicationReadContext, ReplicationSnapshot};
pub use replication_trends::{
    REPLICATION_PRESSURE_CAPTURE_COUNT, ReplicationGauge, ReplicationGaugeKey, ReplicationGaugeReading,
    ReplicationGaugeSample, ReplicationHistory, ReplicationHistoryBoundary, ReplicationPressureConfirmation,
    ReplicationPressurePoint, ReplicationPressureTrigger, ReplicationReadings, replication_scope_complete,
    replication_trend_context,
};
pub use resources::{
    CapturedManagedInstanceResourceRead, MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE, NativeResourceReplicaRole,
    RecordedManagedInstanceResourceRead, ResourceMeasurement, ResourceSampleRecord, managed_instance_observation,
    readable_resource_observation,
};
pub(crate) use resources::{managed_instance_history_matches, readable_resource_accepts};
pub use retained_actual::RetainedActualPlan;
pub use retained_plans::NativeRetainedPlan;
pub use runtime::{RuntimeMeasurement, RuntimeMeasurementExt};
pub use settings::{
    CapturedPoolSettingsRead, NativeSettingsContext, NativeSettingsFormat, PostgresSettingsRead,
    RecordedPoolSettingsRead, SettingDefaultSource, SettingNature, SettingObservation, mssql_pool_settings_membership,
    pool_settings_match_snapshot, validate_mssql_pool_settings_read,
};
pub use state::{PagedSnapshotDescription, SnapshotDataset, StateSnapshotDescription};
pub use statement_counters::{StatementCounterEvidence, StatementCounterSnapshot};
pub use subject::{CollectionResource, MAX_DISCOVERED_RESOURCES, MAX_RESOURCE_COLLECTIONS, ResourceDiscoveryRequest};
pub use task_space::{TaskSpaceObservation, TaskSpaceSnapshot};
pub use temporary_work::{runtime_temporary_space, statement_temporary_work};
pub use tuning::{TuningFact, TuningObservation};
pub use wait_semantics::WaitCounterBinding;
pub use yugabyte::StorageWaitObservation;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
pub struct CollectionRequest {
    pub subject: CollectionSubject,
    pub selection: CollectionSelection,
    pub budget: CollectionBudget,
}

impl CollectionRequest {
    pub fn focus(&self) -> Option<&ActivityRequestFocus> {
        self.selection.focus()
    }
    pub fn collection(&self) -> TelemetryCollection {
        self.selection.collection()
    }
    pub fn bounds(&self) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
        let (from, until) = match &self.selection {
            CollectionSelection::QueryHistory { from, until }
            | CollectionSelection::ResourceHistory { from, until }
            | CollectionSelection::DeadlockHistory { from, until } => (from, until),
            _ => return Err(Error::invalid(t!("collection.invalid_interval"))),
        };
        culprit_protocol::history_bounds(from, until)
    }

    pub fn validate(&self) -> Result<()> {
        let binding = match self.selection {
            CollectionSelection::CollectorConnection { .. } => culprit_protocol::RequestBinding::ConnectionAttempt,
            _ => culprit_protocol::RequestBinding::Evidence,
        };
        binding.validate(&self.subject, &self.budget)?;
        match &self.selection {
            CollectionSelection::CollectorConnection { attempt } => {
                if !attempt.is_valid() {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
            }
            CollectionSelection::SourceRead { focus, execution } => {
                if self.subject != execution.subject()
                    || !focus.is_valid()
                    || !execution.accepts_question(focus.question)
                    || !execution.matches_target(&focus.target)
                {
                    return Err(culprit_model::locate_error!(
                        CollectionStop::InvalidPage.error(),
                        "telemetry.request.source_read_binding"
                    ));
                }
            }
            CollectionSelection::Activity { focus: None } => {}
            CollectionSelection::Activity { focus: Some(focus) } => {
                self.subject.require_database()?;
                if !focus.is_blocking_focus() {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
            }
            CollectionSelection::Snapshot { dataset, source, focus, target, partition } => {
                match (dataset, source, focus, target, partition) {
                    (dataset, None, None, None, None) => match dataset {
                        SnapshotDataset::Mssql(dataset) => dataset.validate_plain_subject(&self.subject)?,
                        SnapshotDataset::Mysql(dataset) => dataset.validate_plain_subject(&self.subject)?,
                        SnapshotDataset::Jobs => {
                            if matches!(&self.subject, CollectionSubject::Shared { resource } if resource.kind != SharedResourceKind::Instance)
                            {
                                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                            }
                        }
                        SnapshotDataset::MaintenanceProgress | SnapshotDataset::CurrentRequestWork => {
                            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                        }
                        _ => {}
                    },
                    (dataset, Some(source), None, None, None) => {
                        if !valid_key(source)
                            || *dataset != SnapshotDataset::Settings
                            || source != MSSQL_POOL_SETTINGS_SOURCE
                            || !culprit_mssql::resources::pool::settings::permits_settings_subject(&self.subject)
                        {
                            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                        }
                    }
                    (
                        SnapshotDataset::MaintenanceProgress,
                        None,
                        Some(SnapshotSelectionFocus::Request(focus)),
                        None,
                        None,
                    ) => {
                        self.subject.require_database()?;
                        if !focus.is_valid() {
                            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                        }
                    }
                    (
                        SnapshotDataset::CurrentRequestWork,
                        None,
                        Some(SnapshotSelectionFocus::Request(focus)),
                        None,
                        None,
                    ) => {
                        self.subject.require_database()?;
                        if !focus.is_current_request_work_focus() {
                            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                        }
                    }
                    (dataset @ SnapshotDataset::Mssql(_), None, Some(focus), None, partition) => {
                        dataset.validate_focused_request(self, focus, partition.as_ref())?;
                    }
                    (dataset, None, None, Some(target), None) => {
                        if !target.is_valid_snapshot_selection(&self.subject, *dataset) {
                            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                        }
                    }
                    _ => {
                        return Err(culprit_model::locate_error!(
                            CollectionStop::InvalidPage.error(),
                            "telemetry.request.snapshot_selection_shape"
                        ));
                    }
                }
            }
            CollectionSelection::Diagnostics { parent, controller_version, step_id } => {
                if !parent.is_valid() || *controller_version == 0 || !valid_digest(step_id) {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
            }
            CollectionSelection::DerivedDiagnosis { analysis_id } => {
                if !valid_digest(analysis_id) {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
            }
            CollectionSelection::QueryHistory { .. }
            | CollectionSelection::ResourceHistory { .. }
            | CollectionSelection::DeadlockHistory { .. } => {
                self.bounds()?;
            }
        }
        Ok(())
    }

    fn validate_shared_participant(&self, focus: &ActivityRequestFocus, partition: &SourcePartition) -> Result<()> {
        let CollectionSubject::Shared { resource } = &self.subject else {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        };
        if !focus.is_valid_for(&self.subject)
            || !partition.is_valid_for(&CollectionTarget::Shared(resource.clone()))
            || !matches!(partition, SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) }
                if member == resource)
        {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "stream", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
pub enum TelemetryRecord {
    QueryRuntime(RuntimeMeasurement),
    QueryWaits(WaitMeasurement),
    #[serde(rename = "query-definitions")]
    QueryDefinition(QueryDefinition),
    #[serde(rename = "plan-definitions")]
    PlanDefinition(PlanDefinition),
    #[serde(rename = "resource-samples")]
    ResourceSample(ResourceSampleRecord),
    #[serde(rename = "activity-observations")]
    Activity(Box<ActivityObservation>),
    #[serde(rename = "diagnostic-checkpoints")]
    DiagnosticCheckpoint(DiagnosticCheckpointPart),
    #[serde(rename = "deadlock-events")]
    Deadlock(DeadlockEvent),
    #[serde(rename = "operational-samples")]
    Operational(crate::Observation),
    #[serde(rename = "wait-counter-samples")]
    WaitCounter(WaitCounterObservation),
    #[serde(rename = "replication-samples")]
    Replication(ReplicationObservation),
    #[serde(rename = "setting-observations")]
    Setting(SettingObservation),
    #[serde(rename = "tuning-observations")]
    Tuning(TuningObservation),
    #[serde(rename = "object-definitions")]
    ObjectDefinition(ObjectDefinitionRecord),
    #[serde(rename = "derived-incidents")]
    DerivedIncident(Box<DerivedIncident>),
    #[serde(rename = "derived-findings")]
    DerivedFinding(Box<DerivedFinding>),
    #[serde(rename = "derived-changes")]
    DerivedChange(Box<DerivedChange>),
    #[serde(rename = "collector-connections")]
    CollectorConnection(Box<CollectorConnectionObservation>),
}

impl From<ActivityObservation> for TelemetryRecord {
    fn from(observation: ActivityObservation) -> Self {
        Self::Activity(Box::new(observation))
    }
}

impl From<ResourceMeasurement> for TelemetryRecord {
    fn from(measurement: ResourceMeasurement) -> Self {
        Self::ResourceSample(ResourceSampleRecord::Portable(measurement))
    }
}

impl From<MssqlManagedInstanceResourceSample> for TelemetryRecord {
    fn from(sample: MssqlManagedInstanceResourceSample) -> Self {
        Self::ResourceSample(ResourceSampleRecord::ManagedInstance(Box::new(sample)))
    }
}

fn invalid_page() -> Error {
    CollectionStop::InvalidPage.error()
}

fn require_rule(valid: bool, refusal: impl FnOnce() -> Error) -> Result<()> {
    valid.then_some(()).ok_or_else(refusal)
}

impl TelemetryRecord {
    pub fn operational(&self) -> Option<&crate::Observation> {
        match self {
            Self::Operational(row) => Some(row),
            _ => None,
        }
    }

    pub fn activity_observation(&self) -> Option<&ActivityObservation> {
        match self {
            Self::Activity(row) => Some(row),
            _ => None,
        }
    }

    pub fn native_identity(&self) -> NativeRecordIdentity {
        match self {
            Self::CollectorConnection(row) => {
                NativeRecordIdentity::CollectorConnection { attempt: row.original.capture.observation_id.clone() }
            }
            Self::DerivedIncident(row) => {
                NativeRecordIdentity::DerivedIncident { analysis_id: row.analysis_id.clone(), key: row.key() }
            }
            Self::DerivedFinding(row) => {
                NativeRecordIdentity::DerivedFinding { analysis_id: row.analysis_id.clone(), key: row.key() }
            }
            Self::DerivedChange(row) => {
                NativeRecordIdentity::DerivedChange { analysis_id: row.analysis_id.clone(), key: row.key() }
            }
            Self::QueryRuntime(record) => NativeRecordIdentity::Runtime(record.key.native.clone()),
            Self::QueryWaits(record) => {
                NativeRecordIdentity::Waits { key: record.key.native.clone(), category: record.category.clone() }
            }
            Self::QueryDefinition(record) => NativeRecordIdentity::QueryDefinition(record.id.clone()),
            Self::PlanDefinition(record) => NativeRecordIdentity::PlanDefinition(record.id.clone()),
            Self::ResourceSample(row) => NativeRecordIdentity::ResourceSample {
                at: row.at().into(),
                replica_id: row.replica_id().map(str::to_owned),
            },
            Self::Activity(row) => NativeRecordIdentity::Activity(row.key.clone()),
            Self::DiagnosticCheckpoint(row) => NativeRecordIdentity::DiagnosticCheckpoint(row.id.clone()),
            Self::Deadlock(row) => {
                NativeRecordIdentity::Deadlock { position: row.position.clone(), ordinal: row.graph_ordinal }
            }
            Self::Operational(row) => {
                NativeRecordIdentity::Operational { source: row.source.to_string(), key: row.key.clone() }
            }
            Self::WaitCounter(row) => {
                NativeRecordIdentity::WaitCounter { source: row.source.clone(), wait_type: row.wait_type.clone() }
            }
            Self::Replication(row) => {
                NativeRecordIdentity::Replication { source: row.source.clone(), key: row.fact.key() }
            }
            Self::Tuning(row) => NativeRecordIdentity::Tuning { source: row.source.clone(), key: row.fact.key() },
            Self::ObjectDefinition(row) => {
                NativeRecordIdentity::ObjectDefinition { source: row.source.clone(), key: row.key.clone() }
            }
            Self::Setting(row) => NativeRecordIdentity::Setting {
                source: row.source.clone(),
                namespace: row.namespace.clone(),
                name: row.name.clone(),
            },
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::QueryRuntime(row) => row.is_valid(),
            Self::QueryWaits(row) => row.is_valid(),
            Self::QueryDefinition(row) => row.is_valid(),
            Self::PlanDefinition(row) => row.is_valid(),
            Self::ResourceSample(row) => row.is_valid(),
            Self::Activity(row) => row.is_valid(),
            Self::DiagnosticCheckpoint(row) => row.is_valid(),
            Self::Deadlock(row) => row.is_valid(),
            Self::Operational(row) => row.is_valid(),
            Self::WaitCounter(row) => row.is_valid(),
            Self::Replication(row) => row.is_valid(),
            Self::Setting(row) => row.is_valid(),
            Self::Tuning(row) => row.is_valid(),
            Self::ObjectDefinition(row) => row.is_valid(),
            Self::DerivedIncident(row) => row.is_valid(),
            Self::DerivedFinding(row) => row.is_valid(),
            Self::DerivedChange(row) => row.is_valid(),
            Self::CollectorConnection(row) => row.is_valid(),
        }
    }

    pub fn stream(&self) -> TelemetryStream {
        match self {
            Self::QueryRuntime(_) => TelemetryStream::QueryRuntime,
            Self::QueryWaits(_) => TelemetryStream::QueryWaits,
            Self::QueryDefinition(_) => TelemetryStream::QueryDefinitions,
            Self::PlanDefinition(_) => TelemetryStream::PlanDefinitions,
            Self::ResourceSample(_) => TelemetryStream::ResourceSamples,
            Self::Activity(_) => TelemetryStream::ActivityObservations,
            Self::DiagnosticCheckpoint(_) => TelemetryStream::DiagnosticCheckpoints,
            Self::Deadlock(_) => TelemetryStream::DeadlockEvents,
            Self::Operational(row) => row.stream(),
            Self::WaitCounter(_) => TelemetryStream::WaitCounterSamples,
            Self::Replication(_) => TelemetryStream::ReplicationSamples,
            Self::Setting(_) => TelemetryStream::SettingObservations,
            Self::Tuning(_) => TelemetryStream::TuningObservations,
            Self::ObjectDefinition(_) => TelemetryStream::ObjectDefinitions,
            Self::DerivedIncident(_) => TelemetryStream::DerivedIncidents,
            Self::DerivedFinding(_) => TelemetryStream::DerivedFindings,
            Self::DerivedChange(_) => TelemetryStream::DerivedChanges,
            Self::CollectorConnection(_) => TelemetryStream::CollectorConnections,
        }
    }

    pub fn measurement_key(&self) -> Option<&NativeMeasurementKey> {
        match self {
            Self::QueryRuntime(record) => Some(&record.key),
            Self::QueryWaits(record) => Some(&record.key),
            _ => None,
        }
    }
}

pub type CollectionRead = CollectionReadFields<TelemetryRecord, String>;

fn unscoped_operational_row_fits(row: &crate::Observation, source: &CollectionDescription) -> Result<bool> {
    use crate::ObservationBody;
    Ok(match &row.body {
        ObservationBody::CounterSet(sample) => source.accepts_unscoped_counter_set(sample, row.source.as_str())?,
        ObservationBody::OperationalSpace(point) => point.fits_source(source),
        ObservationBody::StatementCounters(point) => point.fits_source_scope(source),
        ObservationBody::DiagnosticRevision(_) | ObservationBody::DeclaredSample(_) => false,
        ObservationBody::Engine(fact) => fact.fits_unscoped_operational_source(source),
        _ => true,
    })
}

pub type SnapshotCompletionHeader = culprit_protocol::SnapshotCompletionHeader<NativeSettingsContext>;
pub type SourceCompletion =
    SourceCompletionFields<QueryHistoryDescription, StateSnapshotDescription, SnapshotCompletionHeader>;

/// A collector owns one source session. A dropped caller must cancel/disconnect native work; never return an
/// uncertain session to a pool. Paged snapshots may deliver provisional batches from one owned statement; `finish`
/// must drain its completion and late errors before final coverage can authorize publication.
/// `describe` reports the source-native observation and retention evidence for the selected logical collection.
/// Sources do not schedule other databases, persist cursors or publish to destinations; the controller owns those steps.
#[async_trait]
pub trait TelemetrySource: Send {
    async fn describe(&mut self) -> Result<CollectionDescription>;
    fn query_count(&self) -> u32;
    /// None when the provider cannot measure its native read tasks.
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        None
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead>;
    /// Recheck native ownership/identity and finish coverage. Acquired history owners and paged snapshots
    /// require their typed completion; a plain Verified result cannot bypass those final checks.
    async fn finish(&mut self) -> Result<SourceCompletion>;
    /// Finish cancellation/disconnect handling before a controller exits its runtime.
    async fn close(&mut self) -> SourceShutdown;
}

#[cfg(test)]
mod tests {
    use super::{CollectionRequest, CollectionSelection, TelemetryRecord};
    use culprit_model::runtime_measurement::{NativeMeasurementKey, WaitMeasurement};
    use culprit_protocol::CollectionBudget;

    #[test]
    fn budgets_and_time_bounds_fail_before_any_source_work() {
        let mut request = CollectionRequest {
            subject: culprit_protocol::CollectionSubject::Database,
            selection: crate::telemetry::CollectionSelection::QueryHistory {
                from: "2026-11-09T06:00:00Z".into(),
                until: "2026-11-09T07:00:00Z".into(),
            },
            budget: CollectionBudget::default(),
        };
        assert!(request.validate().is_ok());
        request.budget.page_rows = 0;
        assert!(request.validate().is_err());
        request.budget = CollectionBudget::default();
        request.selection = CollectionSelection::QueryHistory {
            from: "2026-11-09T06:00:00Z".into(),
            until: "2026-11-09T06:00:00Z".into(),
        };
        assert!(request.validate().is_err());
        request.selection = CollectionSelection::QueryHistory {
            from: "2026-11-09T06:00:00Z".into(),
            until: "2026-11-11T07:00:00Z".into(),
        };
        assert!(request.validate().is_err());
    }
    #[test]
    fn wait_categories_are_part_of_native_record_identity() {
        let key = NativeMeasurementKey {
            cohort: None,
            native: culprit_model::identity::NativeIdentity::new("1")
                .qualified("plan_id", "2")
                .qualified("replica_group_id", "3")
                .qualified("execution_type", (0).to_string()),
            references: culprit_model::runtime_measurement::StatementReferences {
                query: Some(culprit_model::runtime_measurement::NativeDefinitionReference {
                    native: culprit_model::identity::NativeIdentity::new("q"),
                    definition_id: Some("b".repeat(64)),
                }),
                plan: Some(culprit_model::runtime_measurement::NativeDefinitionReference {
                    native: culprit_model::identity::NativeIdentity::new("2"),
                    definition_id: None,
                }),
            },
        };
        let mut wait = WaitMeasurement {
            key,
            category: "1".into(),
            unit: culprit_model::runtime_measurement::RuntimeMetricUnit::Milliseconds,
            total: culprit_model::runtime_measurement::MeasurementValue::Integer("9007199254740993".into()),
            average: Some(1.0),
            minimum: Some(culprit_model::runtime_measurement::MeasurementValue::Integer("1".into())),
            maximum: Some(culprit_model::runtime_measurement::MeasurementValue::Integer("2".into())),
            last: None,
            standard_deviation: None,
            category_description: None,
            outcome_description: None,
        };
        let first = TelemetryRecord::QueryWaits(wait.clone());
        wait.category = "2".into();
        let second = TelemetryRecord::QueryWaits(wait);
        assert!(first.is_valid() && second.is_valid());
        assert_ne!(first.native_identity(), second.native_identity());
        assert_eq!(serde_json::to_value(first).unwrap()["data"]["total"]["value"], "9007199254740993");
    }
}

#[cfg(test)]
mod contracts_tests;

mod connection_control;
#[cfg(test)]
mod read_connection_tests;
pub use connection_control::{
    COLLECTOR_CONNECTION_SOURCE, CollectorCaptureOutcome, CollectorConnectionDescription,
    CollectorConnectionNativeLink, CollectorConnectionObservation, CollectorConnectionOriginalEvidence,
    MAX_CONNECTION_CONTROL_BYTES,
};
