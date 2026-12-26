//! Bounded source observations. Export completeness describes reads, never atomicity or proven source continuity.

use culprit_protocol::connection_control::CollectorConnectionObservation;
use culprit_protocol::settings::SettingObservation;
#[cfg(test)]
export_bindings!(TelemetryRecord,);

use culprit_protocol::NativeRecordIdentity;
pub type CollectionManifest = culprit_protocol::CollectionManifest<
    CollectionRequest,
    DiagnosticInvestigationLineage,
    CollectionDescription,
    ReadWorkMetrics,
>;

pub use culprit_protocol::CaptureSource;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use crate::derived_diagnosis::{DerivedChange, DerivedDiagnosis, DerivedFinding, DerivedIncident};
pub use crate::observation::{Observation, ObservationBody};
use culprit_model::error::{Error, Result};
use culprit_protocol::{CollectionReadFields, SourceCompletionFields, TelemetryStream, own_rows::RowFits};

#[doc(hidden)]
pub mod publication;

use culprit_model::error_detail::CollectionStop;
pub(crate) use culprit_model::ids::valid_evidence_key as valid_key;

mod activity;
mod activity_census;
pub use activity_census::ActivityCensusRead;
pub(crate) mod activity_frame;
mod blocking;
#[cfg(test)]
pub(crate) use blocking::tests::fixture as blocking_fixture;
mod capture_files;
pub use capture_files::BuiltinCaptureFiles;
mod captured_operational_read;
#[cfg(test)]
mod captured_reference;
mod captured_snapshot;
pub use captured_operational_read::{CapturedOperationalRead, RecordedOperationalRead, VerifiedOperationalRead};
pub(crate) mod catalog;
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
#[cfg(test)]
mod discovery;
#[cfg(test)]
mod events;
mod export;
mod fleet;
mod focus;
mod focused_request;
mod identity;
mod investigations;
mod jobs;
mod maintenance_progress;
mod monitoring;
mod mssql;
mod mysql;
#[cfg(test)]
pub(in crate::telemetry) use mssql::compiler_admission;
pub(crate) use mssql::instance_operations;
pub use mssql::{
    CachedRuntimeRead, CleanupSnapshot, CompilationSnapshot, CompilerAdmissionSnapshot, CompilerWaiterObservation,
    ExecutionGrantObservation, HyperscaleLogComponentRead, MssqlCurrentExecutionProfilePoint, MssqlPageTaskHolder,
    MssqlPageTaskHolderPoint, MssqlWorkerRequest, MssqlWorkerStarvationPoint, PageTaskHolderFocus,
    PageTaskHolderObservation, PageWaitObservation, PageWaitSnapshot, PageWaitWriterCandidate, PageWaitWriterFocus,
    PageWaitWriterObservation, RecordedChangeCaptureHistories, RequestMemorySnapshot, StatementGrantSnapshot,
    WaitCounterSnapshot, backup_history_context, cdc_from_capture, cdc_from_original, change_feed_from_capture,
    change_feed_from_original, columnstore_point_fits_source, columnstore_rowgroup_context,
    compilation_baseline_from_observations, compilation_baseline_from_snapshot, compilation_counter_point,
    full_text_population_context, full_text_populations_from_capture, full_text_populations_from_original,
    mssql_pool_current_authority, page_wait_fits_source, request_memory_acquisition_context, retained_suspect_pages,
    suspect_page_context, suspect_page_observation, suspect_page_sample, table_memory_context,
    table_memory_from_capture, table_memory_from_original, validate_change_capture,
};
pub use mssql::{full_text_point_fits_source, instance_resource_read, table_memory_point_fits_source};
pub(crate) use mssql::{
    mssql_wait_counter_fits_source, retained_suspect_pages_from_captured, selected_suspect_pages_description,
};
pub use mysql::MetadataLockContextReceipt;
pub use mysql::{
    MetadataLockContextDescription, galera_context, galera_point_fits_source, group_point_fits_source,
    group_replication_context,
};
#[cfg(test)]
mod native_failures;
mod native_range;
pub use native_range::NativeRange;
mod native_read_context;
#[cfg(test)]
pub(crate) use native_read_context::tests::read_context;
mod observation;
mod own_rows;
pub(crate) use own_rows::{MemberRules, RowRules};
#[cfg(test)]
pub(crate) use own_rows::{archive_admits, capture_holds, capture_holds_body};
mod parallel_workers;
mod payloads;
mod performance_counters;
pub use performance_counters::database_performance_context;
mod postgres;
#[cfg(test)]
pub(in crate::telemetry) use postgres::transaction_metadata;
pub use postgres::{PostgresSubtransactionCache, PostgresTransactionMetadata, transaction_metadata_fits_source};
#[cfg(test)]
mod query_history_completion {
    mod tests;
}
mod query_history_read;
pub use query_history_read::CapturedQueryHistoryRead;
#[cfg(test)]
mod query_populations {
    mod tests;
}
mod read_metrics;
mod readable_secondary_recovery;
use readable_secondary_recovery::supports_readable_secondary_recovery;
pub use readable_secondary_recovery::{
    MssqlReadableSecondaryRecoveryPoint, PostgresReadableSecondaryRecoveryPoint, PostgresRecoveryEndpoint,
    ReadableSecondaryRecoveryReport, recovery_source_read,
};
mod recipes;
mod recorded_history;
mod replication;
mod replication_snapshot;
mod replication_trends;
mod resources;
mod retained_actual;
mod runtime;
#[cfg(test)]
mod runtime_distributions;
mod settings;
mod source_partition;
pub(crate) mod source_read;
pub(crate) use source_read::shared_answer;
pub use source_read::{
    CurrentExecutionPrerequisite, MAX_SOURCE_READ_STAGES, MetadataLockContextAnswer, MssqlAnswer, MssqlPrerequisite,
    MysqlAnswer, MysqlPrerequisite, PostgresAnswer, PostgresPrerequisite, ReadableSecondaryRecoveryAnswer,
    SourceReadAnswer, SourceReadContextReuse, SourceReadExecutionScope, SourceReadFocus, SourceReadPrerequisite,
    SourceReadQuestion, SourceReadStage, SourceReadStageState, SourceReadStages, TransactionMetadataContinuation,
};
mod state;
mod statement_counters;
mod storage;
pub use storage::StorageRead;
mod task_space;
mod tuning;
mod wait_semantics;
pub use activity::{
    ActivityEvidence, ActivityObservation, ActivitySessionContext, ActivityWait, CapturedActivity, SessionNativeContext,
};
pub use activity_frame::{ActivityFrameEvidence, ActivityFrameRow};
pub use blocking::ActivityBlockingFocusResult;
pub use catalog::{ObjectDefinitionFact, ObjectDefinitionRecord};
pub use counter_history::{
    CounterIncidentFrame, CounterIncidentInterval, counter_history_barrier, counter_history_depth,
    counter_history_predecessors, counter_history_series_key, counter_history_source,
};
pub use counters::{cpu_profile_header_is_valid, numa_node_header_is_valid};
use culprit_model::runtime_measurement::{NativeMeasurementKey, WaitMeasurement};
use culprit_mssql::resources::managed_instance::MssqlManagedInstanceResourceSample;
#[cfg(test)]
pub(crate) use culprit_plans::redact::plan_in;
use culprit_protocol::CollectionSubject;
use culprit_protocol::DeadlockEvent;
use culprit_protocol::QueryHistoryDescription;
pub use culprit_protocol::diagnostic_revision::DiagnosticInvestigationOutcome;
use culprit_protocol::query_definitions::{PlanDefinition, QueryDefinition};
use culprit_protocol::wait_semantics::WaitCounterObservation;
pub use current_request_work::{CurrentRequestWorkProfile, CurrentRequestWorkSnapshot, mssql_request_work_observation};
pub(crate) fn plan_for_profile(raw: &str, profile: &culprit_model::Profile) -> culprit_model::plan::DefinitionPayload {
    culprit_plans::redact::plan_for_profile(raw, profile.plan, profile.grammar())
}
pub use diagnostic_focus::{
    DiagnosticFocusUpdate, ReferencedObservation, analyze_diagnostic_blocking,
    analyze_diagnostic_compilation_admission, analyze_diagnostic_current_request_work, analyze_diagnostic_memory,
    analyze_diagnostic_page_task_holders, analyze_diagnostic_page_wait, analyze_diagnostic_page_writers,
};
pub(crate) use diagnostic_focus::{FocusedAnalysis, FocusedAnalysisInput};
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use diagnostic_observation::a_second_earlier;
pub use diagnostic_observation::{
    DiagnosticActivityRow, DiagnosticObservationUpdate, DiagnosticOriginalEvidence, DiagnosticOriginalRow,
    HeavyStatementEvidence, OriginalEvidence, ReplicationHistoryFrame, RequestWaitObservation, can_change_incidents,
    observe_diagnostic_activity, observe_diagnostic_original, observe_diagnostic_page_tasks,
};
pub(crate) use diagnostics::logged_failure;
pub use diagnostics::{
    DIAGNOSTIC_CONTROLLER_VERSION, DIAGNOSTICS_SOURCE, DiagnosticCheckpoint, DiagnosticCheckpointPart,
    DiagnosticEpisode, DiagnosticInputQualification, DiagnosticOriginalCondition, DiagnosticPopulation,
    DiagnosticRecoveryProof, DiagnosticReport, DiagnosticRevision, DiagnosticScope, DiagnosticSignal,
    DiagnosticSourceKind, EngineCondition, EngineConditionSource, EngineDiagnosis, EngineIncident, EngineSignal,
    MAX_DIAGNOSTIC_INPUTS, MssqlDiagnosticSignal, OriginalObservationVerdict, PageFocusPrerequisite,
    PageSelectionPrerequisite, PostgresDiagnosticSignal, ProviderIncident, ProviderIncidentSource,
    ReportActivityEvidence, diagnostic_original_input_qualification, diagnostic_original_observed_until,
    diagnostic_original_source_kind, original_revision,
};
pub use fleet::{FleetInventory, FleetSchedule, FleetTarget, ScheduledCollection};
pub use focus::{
    ActivityCompilationAdmissionFocusResult, ActivityRequestFocus, ActivityRequestMemoryFocusResult, ActivityWaitFocus,
    ActivityWaitFocusResult, DiagnosticFocus, DiagnosticFocusPlan, EngineFocus, MssqlDiagnosticFocus,
    PageWaitFocusPlan, ProvableHere, RecordedExecutionFocus, RecordedExecutionLookup, RequestFocusPolicy, is_proven,
    plan_page_task_holder_focus, plan_page_wait_writer_focus,
};
pub use focused_request::FocusedRequestResult;
pub use identity::ExportedRecord;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use identity::fixture;
pub type DiagnosticInvestigationEvent =
    culprit_protocol::diagnostic_revision::DiagnosticInvestigationEvent<DiagnosticInvestigationIntent>;
pub use investigations::{
    DiagnosticInvestigationIntent, DiagnosticInvestigationLineage, DiagnosticSharedOwner, RecipeCostScope,
};
pub use jobs::{
    MssqlAgentJobsSnapshot, MysqlEventsSnapshot, TimescaleJobsSnapshot, bind_event_acquisition,
    check_mysql_event_wire_size,
};
pub use maintenance_progress::MaintenanceProgressSnapshot;
pub use observation::{
    ActivityCaptureHeader, CollectionDescription, CollectionSelection, DiagnosticCaptureDescription,
    FocusedSnapshotHeader, PagedCaptureHeader, SnapshotCaptureHeader, SnapshotInput, SnapshotSelectionFocus,
    SourceObservation, SourceObservationEnvelope, TelemetryCollection,
};
pub type OutboxEntry = culprit_protocol::OutboxEntry<CollectionRequest>;
pub type OutboxStatus = culprit_protocol::OutboxStatus<CollectionRequest>;
pub use read_metrics::only_probed_profile;
pub use read_metrics::{
    MssqlQualificationReadWork, MssqlSessionReadWork, NativeSessionReadWork, NativeSessionSummary, ReadPhaseAccounting,
    ReadWorkMetrics, ReadWorkSummary,
};
pub use recipes::{
    BuiltinRecipeSafety, FocusedRecipeKind, RecipeAdmission, RecipeCostReceipt, RecipeDescriptor,
    RecipeExecutionAdmission, RecipeSelector,
};
pub use replication::{ReplicationFact, ReplicationObservation};
pub use replication_snapshot::{ReplicationReadContext, ReplicationSnapshot};
pub use replication_trends::{ReplicationGauge, ReplicationPressureTrigger};
pub use resources::{
    CapturedManagedInstanceResourceRead, MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE, NativeResourceReplicaRole,
    RecordedManagedInstanceResourceRead, ResourceMeasurement, ResourceSampleRecord, managed_instance_observation,
    readable_resource_observation,
};
pub use retained_actual::RetainedActualPlan;
pub use runtime::RuntimeMeasurement;
pub use settings::{
    CapturedPoolSettingsRead, NativeSettingsContext, NativeSettingsFormat, RecordedPoolSettingsRead,
    mssql_pool_settings_membership, validate_mssql_pool_settings_read,
};
pub use state::{NativeDataset, PagedSnapshotDescription, SnapshotDataset, StateSnapshotDescription};
pub use statement_counters::StatementCounterSnapshot;
pub type CollectionResource = culprit_protocol::CollectionResource<TelemetryCollection>;
pub use task_space::{TaskSpaceObservation, TaskSpaceSnapshot};
pub use tuning::{TuningFact, TuningObservation};
pub use wait_semantics::{WaitCounterBinding, checked_wait_counters};

/// Only admitted focused selections can choose a recipe or a scope.
enum FocusedSnapshot<'a> {
    Maintenance(&'a ActivityRequestFocus),
    CurrentWork(&'a ActivityRequestFocus),
    /// A question that only one engine asks. That engine admits it.
    Engine {
        recipe: FocusedRecipeKind,
        dataset: NativeDataset,
        focus: &'a SnapshotSelectionFocus,
        partition: Option<&'a culprit_protocol::SourcePartition>,
    },
}

impl<'a> FocusedSnapshot<'a> {
    fn bind(
        dataset: SnapshotDataset,
        focus: &'a SnapshotSelectionFocus,
        partition: Option<&'a culprit_protocol::SourcePartition>,
    ) -> Option<Self> {
        match (dataset, focus, partition) {
            (SnapshotDataset::Native(dataset), focus, partition) => {
                let recipe = EngineFocus::recipe_of_request(dataset, focus, partition)?;
                Some(Self::Engine { recipe, dataset, focus, partition })
            }
            (SnapshotDataset::MaintenanceProgress, SnapshotSelectionFocus::Request(request), None) => {
                Some(Self::Maintenance(request))
            }
            (SnapshotDataset::CurrentRequestWork, SnapshotSelectionFocus::Request(request), None) => {
                Some(Self::CurrentWork(request))
            }
            _ => None,
        }
    }
    fn recipe(&self) -> FocusedRecipeKind {
        match self {
            Self::Maintenance(_) => FocusedRecipeKind::MaintenanceProgress,
            Self::CurrentWork(_) => FocusedRecipeKind::CurrentRequestWork,
            Self::Engine { recipe, .. } => *recipe,
        }
    }
    fn validate(&self, subject: &CollectionSubject) -> Result<()> {
        let eligible = match self {
            Self::Engine { dataset, focus, partition, .. } => {
                match EngineFocus::admit_request(*dataset, focus, *partition, subject) {
                    Some(admitted) => return admitted,
                    None => false,
                }
            }
            Self::Maintenance(request) => {
                subject.require_database()?;
                request.is_valid()
            }
            Self::CurrentWork(request) => {
                subject.require_database()?;
                request.is_current_request_work_focus()
            }
        };
        eligible.then_some(()).ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
}

pub type CollectionRequest = culprit_protocol::CollectionRequestFields<CollectionSelection>;

impl culprit_protocol::collection_selection::SnapshotAdmission<ActivityObservation> for NativeDataset {
    fn permits_settings_source(source: &str, subject: &CollectionSubject) -> bool {
        <dyn crate::NativeSettings>::permits_any_settings_source(source, subject)
    }

    fn validate_focus(
        dataset: SnapshotDataset,
        focus: &SnapshotSelectionFocus,
        partition: Option<&culprit_protocol::SourcePartition>,
        subject: &CollectionSubject,
    ) -> Result<()> {
        FocusedSnapshot::bind(dataset, focus, partition)
            .ok_or_else(|| {
                culprit_model::locate_error!(
                    CollectionStop::InvalidPage.error(),
                    "telemetry.request.snapshot_selection_shape"
                )
            })?
            .validate(subject)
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

    /// Only snapshot payloads have an acquisition source. Borrow it without constructing a durable key.
    pub(crate) fn snapshot_source(&self) -> Option<&str> {
        match self {
            Self::Operational(row) => Some(row.source.as_str()),
            Self::WaitCounter(row) => Some(&row.source),
            Self::Replication(row) => Some(&row.source),
            Self::Tuning(row) => Some(&row.source),
            Self::ObjectDefinition(row) => Some(&row.source),
            Self::Setting(row) => Some(&row.source),
            _ => None,
        }
    }

    pub fn native_identity(&self) -> NativeRecordIdentity {
        self.record_key().into()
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

fn unscoped_operational_row_fits(
    row: &crate::Observation,
    source: &CollectionDescription,
    rules: &dyn RowRules,
) -> Result<bool> {
    use crate::ObservationBody;
    let dataset = source.observation.snapshot_dataset();
    if dataset == Some(SnapshotDataset::NativeFailures) {
        return Ok(crate::facts::NativeFailureRead::bind(source).is_some_and(|read| read.accepts(row)));
    }
    if dataset == Some(SnapshotDataset::StatementCounters) {
        return Ok(match &row.body {
            ObservationBody::StatementCounters(point) => SourceObservation::accepts_statement_counter(source, point),
            ObservationBody::StatementCounterBlock(block) => {
                block.samples.iter().all(|point| SourceObservation::accepts_statement_counter(source, point))
            }
            ObservationBody::StatementPopulation(all) => SourceObservation::accepts_statement_population(source, all),
            ObservationBody::ShownStatements(shown) => SourceObservation::accepts_shown_statements(source, shown)?,
            _ => false,
        });
    }
    if let ObservationBody::CounterSet(sample) = &row.body
        && !<dyn crate::NativeSamples>::counter_set_fits_owner(sample, row.source.as_str(), &source.target.engine())
    {
        return Ok(false);
    }
    if let Some(dataset) = dataset {
        match rules.plain_read_holds(dataset, source, row)? {
            RowFits::Yes => return Ok(true),
            RowFits::No => return Ok(false),
            RowFits::NoRule => {}
        }
    }
    // An engine's own row without a rule of its engine falls through to the refusal.
    Ok(match &row.body {
        ObservationBody::CounterSet(sample) => sample.is_valid(),
        ObservationBody::Sequence(_) => {
            matches!(dataset, Some(SnapshotDataset::Operational | SnapshotDataset::Sequences))
        }
        ObservationBody::CounterSample(_) => {
            matches!(dataset, Some(SnapshotDataset::Operational | SnapshotDataset::Cleanup))
        }
        ObservationBody::CatalogCounters(_) => matches!(
            dataset,
            Some(
                SnapshotDataset::Sequences
                    | SnapshotDataset::Tables
                    | SnapshotDataset::Indexes
                    | SnapshotDataset::Statistics
            )
        ),
        _ => false,
    })
}

pub type SnapshotCompletionHeader = culprit_protocol::SnapshotCompletionHeader<NativeSettingsContext>;
pub type SourceCompletion =
    SourceCompletionFields<QueryHistoryDescription, StateSnapshotDescription, SnapshotCompletionHeader>;

/// A session reading the installed engine union through the protocol's native source contract.
pub type TelemetrySource = dyn CaptureSource<BuiltinCaptureFiles>;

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
    fn only_a_history_asks_for_an_interval() {
        use super::{BuiltinCaptureFiles, SnapshotDataset};
        use culprit_model::error::ReadInterval;
        let (from, until) = ("2026-11-09T06:00:00Z", "2026-11-09T07:00:00Z");
        let interval = |selection| {
            <BuiltinCaptureFiles as culprit_protocol::SourceDomain>::interval(&CollectionRequest {
                subject: culprit_protocol::CollectionSubject::Database,
                selection,
                budget: CollectionBudget::default(),
            })
        };
        for selection in [
            CollectionSelection::QueryHistory { from: from.into(), until: until.into() },
            CollectionSelection::ResourceHistory { from: from.into(), until: until.into() },
            CollectionSelection::DeadlockHistory { from: from.into(), until: until.into(), after: None },
        ] {
            assert_eq!(interval(selection), Some(ReadInterval { from: from.into(), until: until.into() }));
        }
        assert_eq!(interval(CollectionSelection::plain_snapshot(SnapshotDataset::Operational)), None);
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
            total: Some(culprit_model::runtime_measurement::MeasurementValue::count(9_007_199_254_740_993)),
            average: Some(1.0),
            minimum: Some(culprit_model::runtime_measurement::MeasurementValue::count(1)),
            maximum: Some(culprit_model::runtime_measurement::MeasurementValue::count(2)),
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
