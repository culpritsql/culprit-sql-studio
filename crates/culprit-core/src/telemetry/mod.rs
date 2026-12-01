//! Bounded source observations. Export completeness describes reads, never atomicity or proven source continuity.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use crate::derived_diagnosis::*;
pub use crate::observation::{Observation, ObservationBody, ObservationWindow, SourceId};
use crate::{DatabaseIdentity, Error, ErrorCode, Result, t};
pub(crate) use storage::{storage_name, storage_time};

mod primitives;
pub use primitives::*;

mod activity;
mod activity_census;
pub use activity_census::ActivityCensusRead;
pub(crate) mod activity_frame;
mod admission;
mod blocking;
mod cached_statements;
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
mod clickhouse;
mod counter_history;
mod counters;
mod current_request_work;
mod definitions;
mod delivery;
mod diagnostic_focus;
mod diagnostic_observation;
mod diagnostics;
mod discovery;
mod events;
mod fleet;
mod focus;
mod focused_request;
mod grants;
mod identity;
mod investigation_events;
mod investigations;
mod io;
mod jobs;
mod maintenance_progress;
mod memory_clerks;
pub use memory_clerks::{MEMORY_CLERK_NATIVE_OBJECT, memory_clerk_candidate, memory_clerk_source_is_valid};
mod monitor;
mod monitoring;
mod mssql;
mod mysql;
pub use clickhouse::*;
#[cfg(test)]
pub(in crate::telemetry) use mssql::compiler_admission;
pub(in crate::telemetry) use mssql::worker_starvation;
pub use mssql::*;
pub use mysql::*;
mod native_failures;
mod native_identity;
mod native_read_context;
mod observation;
mod observation_read_context;
mod outbox;
mod parallel_workers;
pub use parallel_workers::*;
mod payloads;
pub use payloads::DefinitionContentKind;
mod performance_counters;
pub use performance_counters::*;
mod postgres;
#[cfg(test)]
pub(in crate::telemetry) use postgres::transaction_metadata;
pub use postgres::*;
mod query_history_completion;
mod query_history_read;
pub use query_history_read::*;
mod query_populations;
mod read_accounting;
mod read_metrics;
mod readable_secondary_recovery;
pub use readable_secondary_recovery::*;
mod recipe_safety;
pub use recipe_safety::*;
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
    CurrentExecutionProfileAnswer, LocalResourceReadScope, MAX_SOURCE_READ_STAGES,
    MAX_TRANSACTION_METADATA_OBSERVATIONS, MetadataLockContextAnswer, NativeSourceReadScope,
    OutputGrantRetentionAnswer, OutputGrantRetentionReport, OutputGrantRetentionStatus, QueryCompilationAnswer,
    QueryCompilationGap, QueryCompilationSelection, ReadableSecondaryRecoveryAnswer, RelationalInputAnswer,
    RelationalInputGap, RelationalInputSelection, SharedResourceReadScope, SourceReadAnswer, SourceReadExecutionScope,
    SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion, SourceReadStage, SourceReadStageState,
    SourceReadStages, TemporaryResourceAnswer, TemporaryResourceContribution, TemporaryResourceMechanism,
    TransactionMetadataAnswer, TransactionMetadataContinuation, WorkerStarvationAnswer, local_resource_header_is_valid,
};
mod state;
mod statement_counters;
mod storage;
pub use storage::{StorageFileSizeBasis, StoragePointRef, StoragePopulation, StorageRead};
mod subject;
mod target;
mod task_space;
mod temporary_work;
mod transactions;
mod tuning;
mod wait_counter_snapshot;
pub use wait_counter_snapshot::{MAX_WAIT_COUNTER_OBSERVATIONS, WaitCounterSnapshot};
mod wait_semantics;
mod yugabyte;
pub use activity::*;
pub use activity_frame::*;
pub use admission::*;
pub use blocking::*;
pub use cached_statements::*;
pub use catalog::*;
pub use counter_history::*;
pub use counters::*;
pub use current_request_work::*;
pub use definitions::*;
pub use delivery::*;
pub use diagnostic_focus::*;
pub use diagnostic_observation::*;
pub use diagnostics::*;
pub use discovery::*;
pub use events::*;
pub use fleet::*;
pub use focus::*;
pub use focused_request::*;
pub use grants::*;
pub use identity::*;
pub use investigation_events::*;
pub use investigations::*;
pub use io::*;
pub use jobs::*;
pub use maintenance_progress::*;
pub use monitor::*;
pub use monitoring::*;
pub use native_failures::*;
pub use native_identity::*;
pub use native_read_context::*;
pub use observation::*;
pub use observation_read_context::*;
pub use outbox::*;
pub use payloads::*;
pub use query_populations::*;
pub use read_accounting::*;
pub use read_metrics::*;
pub use recipes::*;
pub use replication::*;
pub use replication_snapshot::*;
pub use replication_trends::*;
pub use resources::*;
pub use retained_actual::*;
pub use retained_plans::*;
pub use runtime::*;
pub use runtime_distributions::*;
pub use settings::*;
pub use source_partition::*;
pub use state::*;
pub use statement_counters::*;
pub use subject::*;
pub use target::*;
pub use task_space::*;
pub use temporary_work::*;
pub use transactions::*;
pub use tuning::*;
pub use wait_semantics::*;
pub use yugabyte::*;

pub const MAX_CURSOR_BYTES: usize = 16 * 1024;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct CollectionBudget {
    pub page_rows: u32,
    pub max_snapshot_rows: u32,
    pub page_bytes: u32,
    pub total_bytes: u32,
    pub max_sql_bytes: u32,
    pub max_plan_bytes: u32,
    pub max_pages: u32,
    pub max_queries: u32,
    pub statement_timeout_ms: u32,
    pub total_timeout_ms: u32,
}

impl Default for CollectionBudget {
    fn default() -> Self {
        Self {
            page_rows: 500,
            max_snapshot_rows: 500,
            page_bytes: 4 * 1024 * 1024,
            total_bytes: 64 * 1024 * 1024,
            max_sql_bytes: 256 * 1024,
            max_plan_bytes: 2 * 1024 * 1024,
            max_pages: 32,
            max_queries: 128,
            statement_timeout_ms: 5_000,
            total_timeout_ms: 60_000,
        }
    }
}

impl CollectionBudget {
    /// The validated protocol ceiling, not a suggested collection profile or a production cost qualification.
    /// Provider-owned limits clamp this envelope; an actual read still intersects its caller's budget.
    pub const fn upper_limits() -> Self {
        Self {
            page_rows: 10_000,
            max_snapshot_rows: 100_000,
            page_bytes: 8 * 1024 * 1024,
            total_bytes: 1024 * 1024 * 1024,
            max_sql_bytes: 4 * 1024 * 1024,
            max_plan_bytes: 4 * 1024 * 1024,
            max_pages: 10_000,
            max_queries: 100_000,
            statement_timeout_ms: 60_000,
            total_timeout_ms: 900_000,
        }
    }
    pub fn validate(&self) -> Result<()> {
        let upper = Self::upper_limits();
        if !(1..=upper.max_snapshot_rows).contains(&self.max_snapshot_rows)
            || !(1..=upper.page_rows).contains(&self.page_rows)
            || !(1024..=upper.page_bytes).contains(&self.page_bytes)
            || self.total_bytes < self.page_bytes
            || self.total_bytes > upper.total_bytes
            || !(1024..=upper.max_sql_bytes).contains(&self.max_sql_bytes)
            || !(1024..=upper.max_plan_bytes).contains(&self.max_plan_bytes)
            || !(1..=upper.max_pages).contains(&self.max_pages)
            || !(1..=upper.max_queries).contains(&self.max_queries)
            || !(1..=upper.statement_timeout_ms).contains(&self.statement_timeout_ms)
            || self.total_timeout_ms < self.statement_timeout_ms
            || self.total_timeout_ms > upper.total_timeout_ms
        {
            return Err(Error::invalid(t!("collection.invalid_budget")));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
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
        history_bounds(from, until)
    }

    pub fn validate(&self) -> Result<()> {
        self.subject.validate()?;
        self.budget.validate()?;
        if matches!(self.subject, CollectionSubject::ConfiguredConnection { .. })
            != matches!(self.selection, CollectionSelection::CollectorConnection { .. })
        {
            return Err(CollectionStop::InvalidPage.error());
        }
        match &self.selection {
            CollectionSelection::CollectorConnection { attempt } => {
                if !attempt.is_valid() {
                    return Err(CollectionStop::InvalidPage.error());
                }
            }
            CollectionSelection::SourceRead { focus, execution } => {
                if self.subject != execution.subject()
                    || !focus.is_valid()
                    || !execution.accepts_question(focus.question)
                    || !execution.matches_target(&focus.target)
                {
                    return Err(CollectionStop::InvalidPage.error());
                }
            }
            CollectionSelection::Activity { focus: None } => {}
            CollectionSelection::Activity { focus: Some(focus) } => {
                self.subject.require_database()?;
                if !focus.is_blocking_focus() {
                    return Err(CollectionStop::InvalidPage.error());
                }
            }
            CollectionSelection::Snapshot { dataset, source, focus, target, partition } => {
                match (dataset, source, focus, target, partition) {
                    (dataset, None, None, None, None) => match dataset {
                        SnapshotDataset::ProcessCpu => {
                            if !mssql::supports_process_cpu_subject(&self.subject) {
                                return Err(CollectionStop::InvalidPage.error());
                            }
                        }
                        SnapshotDataset::GroupReplication | SnapshotDataset::Galera => {
                            if !matches!(&self.subject, CollectionSubject::Shared { resource } if resource.kind == SharedResourceKind::Instance)
                            {
                                return Err(CollectionStop::InvalidPage.error());
                            }
                        }
                        SnapshotDataset::Jobs => {
                            if matches!(&self.subject, CollectionSubject::Shared { resource } if resource.kind != SharedResourceKind::Instance)
                            {
                                return Err(CollectionStop::InvalidPage.error());
                            }
                        }
                        SnapshotDataset::HyperscaleLogComponents => {
                            self.subject.require_database()?;
                        }
                        SnapshotDataset::CacheEntryMemory
                        | SnapshotDataset::ColumnstoreRowgroups
                        | SnapshotDataset::TableMemory
                        | SnapshotDataset::FullTextPopulations
                        | SnapshotDataset::MaintenanceProgress
                        | SnapshotDataset::CurrentRequestWork
                        | SnapshotDataset::PageWaitWriters
                        | SnapshotDataset::PageTaskHolders => {
                            return Err(CollectionStop::InvalidPage.error());
                        }
                        _ => {}
                    },
                    (dataset, Some(source), None, None, None) => {
                        if !valid_key(source)
                            || !mssql::is_valid_source_snapshot_selection(&self.subject, *dataset, source)
                        {
                            return Err(CollectionStop::InvalidPage.error());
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
                            return Err(CollectionStop::InvalidPage.error());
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
                            return Err(CollectionStop::InvalidPage.error());
                        }
                    }
                    (
                        SnapshotDataset::CurrentRequestMemory,
                        None,
                        Some(SnapshotSelectionFocus::Request(focus)),
                        None,
                        None,
                    ) => {
                        self.subject.require_database()?;
                        if !(DiagnosticFocus::RequestMemory { focus: focus.clone() }).is_valid() {
                            return Err(CollectionStop::InvalidPage.error());
                        }
                    }
                    (
                        SnapshotDataset::CompilerAdmission,
                        None,
                        Some(SnapshotSelectionFocus::Request(focus)),
                        None,
                        None,
                    ) => {
                        self.subject.require_database()?;
                        if !focus.is_compilation_admission_focus() {
                            return Err(CollectionStop::InvalidPage.error());
                        }
                    }
                    (
                        SnapshotDataset::CompilerAdmission,
                        None,
                        Some(SnapshotSelectionFocus::Request(focus)),
                        None,
                        Some(partition),
                    ) => {
                        if !focus.is_compilation_admission_focus() {
                            return Err(CollectionStop::InvalidPage.error());
                        }
                        self.validate_shared_participant(focus, partition)?;
                    }
                    (SnapshotDataset::PageWaitTargets, None, Some(SnapshotSelectionFocus::Wait(focus)), None, None) => {
                        if self.subject != CollectionSubject::Database || !focus.is_valid_for(&self.subject) {
                            return Err(CollectionStop::InvalidPage.error());
                        }
                    }
                    (
                        SnapshotDataset::PageWaitTargets,
                        None,
                        Some(SnapshotSelectionFocus::Wait(focus)),
                        None,
                        Some(partition),
                    ) => {
                        if !focus.is_valid_for(&self.subject) {
                            return Err(CollectionStop::InvalidPage.error());
                        }
                        self.validate_shared_participant(focus.participant(), partition)?;
                    }
                    (dataset, None, None, Some(target), None) => {
                        if !target.is_valid_snapshot_selection(&self.subject, *dataset) {
                            return Err(CollectionStop::InvalidPage.error());
                        }
                    }
                    _ => return Err(CollectionStop::InvalidPage.error()),
                }
            }
            CollectionSelection::Diagnostics { parent, controller_version, step_id } => {
                if !parent.is_valid() || *controller_version == 0 || !valid_digest(step_id) {
                    return Err(CollectionStop::InvalidPage.error());
                }
            }
            CollectionSelection::DerivedDiagnosis { analysis_id } => {
                if !valid_digest(analysis_id) {
                    return Err(CollectionStop::InvalidPage.error());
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
            return Err(CollectionStop::InvalidPage.error());
        };
        if !focus.is_valid_for(&self.subject)
            || !partition.is_valid_for(&CollectionTarget::Shared(resource.clone()))
            || !matches!(partition, SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) }
                if member == resource)
        {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(())
    }
}

pub const MAX_HISTORY_WINDOW_SECONDS: u32 = 86_400;
fn history_bounds(from: &str, until: &str) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    bounded_history_bounds(from, until, MAX_HISTORY_WINDOW_SECONDS, || {
        Error::invalid(t!("collection.invalid_interval"))
    })
}
fn bounded_history_bounds(
    from: &str,
    until: &str,
    maximum_seconds: u32,
    invalid: fn() -> Error,
) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    let parse = |value: &str| {
        if value.len() > 64 {
            return Err(invalid());
        }
        DateTime::parse_from_rfc3339(value).map(|time| time.with_timezone(&Utc)).map_err(|_| invalid())
    };
    let (from, until) = (parse(from)?, parse(until)?);
    if from >= until || until - from > chrono::Duration::seconds(i64::from(maximum_seconds)) {
        return Err(invalid());
    }
    Ok((from, until))
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum TelemetryStream {
    QueryRuntime,
    QueryWaits,
    QueryDefinitions,
    PlanDefinitions,
    ResourceSamples,
    ActivityObservations,
    DiagnosticCheckpoints,
    DeadlockEvents,
    OperationalSamples,
    WaitCounterSamples,
    ReplicationSamples,
    SettingObservations,
    TuningObservations,
    ObjectDefinitions,
    DerivedIncidents,
    DerivedFindings,
    DerivedChanges,
    CollectorConnections,
}

impl TelemetryStream {
    /// Checkpoints travel through exact private recovery; warehouse publication contains analytical records.
    pub fn delivery_required(self) -> bool {
        self != Self::DiagnosticCheckpoints
    }

    pub const ALL: [Self; 18] = [
        Self::QueryRuntime,
        Self::QueryWaits,
        Self::QueryDefinitions,
        Self::PlanDefinitions,
        Self::ResourceSamples,
        Self::ActivityObservations,
        Self::DiagnosticCheckpoints,
        Self::DeadlockEvents,
        Self::OperationalSamples,
        Self::WaitCounterSamples,
        Self::ReplicationSamples,
        Self::SettingObservations,
        Self::TuningObservations,
        Self::ObjectDefinitions,
        Self::DerivedIncidents,
        Self::DerivedFindings,
        Self::DerivedChanges,
        Self::CollectorConnections,
    ];

    pub fn file_name(self) -> &'static str {
        match self {
            Self::QueryRuntime => "runtime.ndjson",
            Self::QueryWaits => "waits.ndjson",
            Self::QueryDefinitions => "queries.ndjson",
            Self::PlanDefinitions => "plans.ndjson",
            Self::ResourceSamples => "resources.ndjson",
            Self::ActivityObservations => "activity.ndjson",
            Self::DiagnosticCheckpoints => "diagnostic-state.ndjson",
            Self::DeadlockEvents => "deadlocks.ndjson",
            Self::OperationalSamples => "operations.ndjson",
            Self::WaitCounterSamples => "wait-counters.ndjson",
            Self::ReplicationSamples => "replication.ndjson",
            Self::SettingObservations => "settings.ndjson",
            Self::TuningObservations => "tuning.ndjson",
            Self::ObjectDefinitions => "objects.ndjson",
            Self::DerivedIncidents => "derived-incidents.ndjson",
            Self::DerivedFindings => "derived-findings.ndjson",
            Self::DerivedChanges => "derived-changes.ndjson",
            Self::CollectorConnections => "collector-connections.ndjson",
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct TelemetryInterval {
    pub native_id: String,
    pub from: String,
    pub until: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum SourceContinuity {
    Unverified,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "stream", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum TelemetryRecord {
    QueryRuntime(RuntimeMeasurement),
    QueryWaits(WaitMeasurement),
    #[serde(rename = "query-definitions")]
    QueryDefinition(QueryDefinition),
    #[serde(rename = "plan-definitions")]
    PlanDefinition(PlanDefinition),
    #[serde(rename = "resource-samples")]
    ResourceSample(ResourceMeasurement),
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

/// Identity within one source interval and observation; it does not prove continuity across source resets.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum NativeRecordIdentity {
    Runtime(NativeIdentity),
    Waits {
        key: NativeIdentity,
        category: String,
    },
    QueryDefinition(String),
    PlanDefinition(String),
    ResourceSample {
        at: String,
        replica_id: Option<String>,
    },
    Activity(ActivityKey),
    DiagnosticCheckpoint(String),
    Deadlock {
        position: String,
        ordinal: u32,
    },
    Operational {
        source: String,
        key: String,
    },
    WaitCounter {
        source: String,
        wait_type: String,
    },
    Replication {
        source: String,
        key: String,
    },
    Setting {
        source: String,
        namespace: String,
        name: String,
    },
    Tuning {
        source: String,
        key: String,
    },
    ObjectDefinition {
        source: String,
        key: String,
    },
    /// Collector control identity is the original allocated attempt, never a native execution or health sample.
    CollectorConnection {
        attempt: String,
    },
    /// Derived identities never claim to be native DMV row identities.
    DerivedIncident {
        analysis_id: String,
        key: String,
    },
    DerivedFinding {
        analysis_id: String,
        key: String,
    },
    DerivedChange {
        analysis_id: String,
        key: String,
    },
}

impl From<ActivityObservation> for TelemetryRecord {
    fn from(observation: ActivityObservation) -> Self {
        Self::Activity(Box::new(observation))
    }
}

impl TelemetryRecord {
    fn for_export(&self, source: &CollectionDescription) -> Result<Self> {
        if !source.observation.collection().streams().contains(&self.stream())
            || !self.definition_payloads().all(|field| field.payload.is_valid())
        {
            return Err(CollectionStop::InvalidPage.error());
        }
        let mut record = self.clone();
        let valid_identity = match &mut record {
            Self::QueryDefinition(row) => {
                if let DefinitionPayload::Available { text, .. } = &row.sql {
                    row.sql = DefinitionPayload::sql(text, source.target.engine());
                }
                row.matches_source(source)?
            }
            Self::PlanDefinition(row) => {
                if let DefinitionPayload::Available { text, .. } = &row.plan {
                    row.plan = DefinitionPayload::plan(text, source.target.engine());
                }
                row.id == row.identity.definition_id(source)?
                    && row
                        .query_definition_id
                        .as_ref()
                        .is_none_or(|id| row.identity.query.definition_id(source).is_ok_and(|expected| *id == expected))
            }
            Self::ResourceSample(row) => {
                row.at = canonical_time(&row.at)?;
                match &source.observation {
                    SourceObservation::SampleHistory { header, scope: Some(scope) } => {
                        scope.accepts_resource_sample(source, header, row)
                    }
                    SourceObservation::SampleHistory { header: SampleHistoryHeader::Retained(_), scope: None } => {
                        row.mssql_managed_instance.is_none() && source.observation.accepts_sample(&row.at)
                    }
                    _ => false,
                }
            }
            Self::Activity(row) => {
                row.redact(source.target.engine());
                source.observation.activity().is_some()
                    && row.native_locks_fit_source(source)
                    && match &source.observation {
                        SourceObservation::Activity {
                            header: Some(ActivityCaptureHeader::FocusedBlocking { result }),
                            ..
                        } => result.accepts_row(row),
                        SourceObservation::Activity {
                            header: Some(ActivityCaptureHeader::SourceRead(_)),
                            scope: Some(scope),
                            ..
                        } => scope.accepts_activity_row(row),
                        SourceObservation::Activity { header: None, scope: None, .. } => true,
                        _ => false,
                    }
                    && row.fits_source_scope(source)
            }
            Self::DiagnosticCheckpoint(row) => match &source.observation {
                SourceObservation::Diagnostics(description) => {
                    row.is_valid()
                        && row.target == source.target
                        && row.input == description.parent
                        && row.controller_version == description.controller_version
                        && row.episodes.iter().all(|episode| description.accepts_scope(&episode.scope))
                }
                _ => false,
            },
            Self::Deadlock(row) => {
                row.at = canonical_time(&row.at)?;
                row.redact(source.target.engine());
                source.observation.events().is_some_and(|history| history.accepts(&row.at))
            }
            Self::Operational(row) => {
                use crate::ObservationBody;
                row.body.redact_sample(source.target.engine());
                if !source.observation.accepts_snapshot_record(row.stream(), &row.source) {
                    false
                } else {
                    match (&source.observation, &row.body) {
                        (
                            SourceObservation::Diagnostics(description),
                            ObservationBody::DiagnosticRevision(revision),
                        ) => {
                            revision.controller_version == description.controller_version
                                && revision.episode.scope.target.telemetry_id()? == source.target.telemetry_id()?
                                && description.accepts_scope(&revision.episode.scope)
                        }
                        (SourceObservation::Diagnostics(_), _) | (_, ObservationBody::DiagnosticRevision(_)) => false,
                        (
                            SourceObservation::Snapshot {
                                header:
                                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork {
                                        profile: Some(_),
                                        ..
                                    })),
                                scope: None,
                                ..
                            },
                            ObservationBody::Engine(fact),
                        ) => fact.is_current_request_work() && fact.fits_current_request_work_source(source),
                        (
                            SourceObservation::Snapshot {
                                header:
                                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork {
                                        profile: Some(_),
                                        ..
                                    })),
                                ..
                            },
                            _,
                        ) => false,
                        (
                            SourceObservation::Snapshot {
                                header:
                                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork {
                                        profile: None,
                                        ..
                                    })),
                                scope: None,
                                ..
                            },
                            ObservationBody::Engine(fact),
                        ) => fact.is_maintenance_progress_sample() && fact.fits_maintenance_progress_source(source),
                        (
                            SourceObservation::Snapshot {
                                header:
                                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork {
                                        profile: None,
                                        ..
                                    })),
                                ..
                            },
                            _,
                        ) => false,
                        (
                            SourceObservation::Snapshot {
                                header:
                                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestMemory {
                                        result,
                                    })),
                                scope: None,
                                ..
                            },
                            ObservationBody::Engine(fact),
                        ) => fact.fits_focused_request_memory_source(source, result),
                        (
                            SourceObservation::Snapshot {
                                header:
                                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestMemory {
                                        ..
                                    })),
                                ..
                            },
                            _,
                        ) => false,
                        (
                            SourceObservation::Snapshot {
                                snapshot,
                                header: Some(SnapshotCaptureHeader::SourceRead(header)),
                                scope: None,
                            },
                            body,
                        ) if matches!(
                            snapshot.dataset,
                            SnapshotDataset::CurrentRequestMemory
                                | SnapshotDataset::ReadableSecondaryRecovery
                                | SnapshotDataset::TransactionMetadata
                                | SnapshotDataset::WorkerStarvation
                                | SnapshotDataset::CurrentExecutionProfile
                        ) =>
                        {
                            match body {
                                ObservationBody::Engine(fact) => {
                                    fact.fits_restricted_source_read(source, snapshot.dataset, &header.execution)
                                }
                                _ => false,
                            }
                        }
                        (SourceObservation::Snapshot { snapshot, header: None, scope: Some(scope) }, _) => {
                            match scope.accepts_scoped_operational_row(source, snapshot, row)? {
                                Some(valid) => valid,
                                None => {
                                    !mssql_pool_operational_candidate(source)
                                        && unscoped_operational_row_fits(row, source)?
                                }
                            }
                        }
                        (SourceObservation::Snapshot { header: Some(_), scope: Some(_), .. }, _)
                        | (SourceObservation::PagedSnapshot { scope: Some(_), .. }, _) => false,
                        (SourceObservation::Snapshot { snapshot, header: None, scope: None }, _)
                            if snapshot.dataset == SnapshotDataset::ProcessCpu =>
                        {
                            !mssql_pool_operational_candidate(source) && cpu_profile_observation_fits(row, source)
                        }
                        (SourceObservation::Snapshot { snapshot, header: None, scope: None }, body)
                            if snapshot.dataset == SnapshotDataset::NumaNodes =>
                        {
                            !mssql_pool_operational_candidate(source)
                                && matches!(body, ObservationBody::CounterSet(sample) if numa_node_candidate(sample))
                                && unscoped_operational_row_fits(row, source)?
                        }
                        (SourceObservation::Snapshot { snapshot, header: None, scope: None }, body)
                            if matches!(snapshot.dataset, SnapshotDataset::Cdc | SnapshotDataset::ChangeFeed) =>
                        {
                            !mssql_pool_operational_candidate(source)
                                && matches!(body, ObservationBody::Engine(fact) if fact.is_change_capture_sample())
                                && unscoped_operational_row_fits(row, source)?
                        }
                        _ => !mssql_pool_operational_candidate(source) && unscoped_operational_row_fits(row, source)?,
                    }
                }
            }
            Self::ObjectDefinition(row) => {
                *row = row.for_export(source.target.engine())?;
                source.observation.accepts_snapshot_record(TelemetryStream::ObjectDefinitions, &row.source)
                    && match &row.fact {
                        ObjectDefinitionFact::Statement(statement) => statement.matches_source(source)?,
                        _ => true,
                    }
                    && row.fact.native_plan_proofs_match(source)
            }
            Self::WaitCounter(row) => {
                row.fits_source(source)
                    && row.is_valid_for(source.target.engine())
                    && source.observation.accepts_snapshot_record(TelemetryStream::WaitCounterSamples, &row.source)
            }
            Self::Replication(row) => {
                source.observation.accepts_snapshot_record(TelemetryStream::ReplicationSamples, &row.source)
                    && row.fits_source(source)
            }
            Self::Setting(row) => {
                source.observation.accepts_snapshot_record(TelemetryStream::SettingObservations, &row.source)
                    && row.fits_source(source)
            }
            Self::Tuning(row) => {
                row.fact.redact(source.target.engine());
                source.observation.accepts_snapshot_record(TelemetryStream::TuningObservations, &row.source)
            }
            Self::QueryRuntime(row) => {
                row.canonicalize_instants()?;
                source.accepts_measurement(&row.key) && row.page_server_reads_match_source(source)
            }
            Self::QueryWaits(row) => source.accepts_measurement(&row.key),
            Self::CollectorConnection(row) => row.fits_source(source),
            Self::DerivedIncident(row) => {
                row.redact(source.target.engine());
                matches!(&source.observation, SourceObservation::DerivedDiagnosis(header)
                    if row.fits_description(header) && row.entry.target_id == source.target.telemetry_id()?
                        && row.entry.target_scope == source.target.measurement_scope()
                        && IncidentDatabaseSelector::matches_target(&row.database, &source.target))
            }
            Self::DerivedFinding(row) => {
                row.redact(source.target.engine());
                matches!(&source.observation, SourceObservation::DerivedDiagnosis(header) if row.fits_description(header) && IncidentDatabaseSelector::matches_target(&row.database, &source.target))
            }
            Self::DerivedChange(row) => {
                row.redact(source.target.engine());
                matches!(&source.observation, SourceObservation::DerivedDiagnosis(header) if row.fits_description(header) && IncidentDatabaseSelector::matches_target(&row.database, &source.target))
            }
        };
        if !valid_identity || !record.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(record)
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
            Self::ResourceSample(row) => {
                NativeRecordIdentity::ResourceSample { at: row.at.clone(), replica_id: row.replica_id.clone() }
            }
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

#[derive(Clone, Debug)]
pub enum CollectionRead {
    Page { records: Vec<TelemetryRecord>, next_cursor: Option<String> },
    Stopped(CollectionStop),
}

#[must_use = "SourceShutdown must be verified before returning provisional database evidence"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceShutdown {
    Quiescent,
    Unconfirmed,
}

fn unscoped_operational_row_fits(row: &crate::Observation, source: &CollectionDescription) -> Result<bool> {
    use crate::ObservationBody;
    Ok(match &row.body {
        ObservationBody::CounterSet(sample) => mssql::counter_set_fits_source(sample, row, source)?,
        ObservationBody::OperationalSpace(point) => point.fits_source(source),
        ObservationBody::StatementCounters(point) => point.fits_source_scope(source),
        ObservationBody::DiagnosticRevision(_) => false,
        ObservationBody::Engine(fact) => fact.fits_unscoped_operational_source(source),
        _ => true,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotCompletionHeader {
    /// Ordinary bounded data retains its actual read owner separately from the data namespace.
    Acquisition {
        execution: Box<NativeReadContext>,
        settings_context: Option<NativeSettingsContext>,
    },
    /// A local catalog closes through the same snapshot worker with its final native acquisition owner.
    LocalResource {
        execution: Box<NativeReadContext>,
    },
    SourceRead {
        execution: Box<NativeReadContext>,
    },
}

/// A completed native read verifies its advertised observation or closes its source-specific header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceCompletion {
    Verified,
    Changed,
    QueryHistory(Box<QueryHistoryDescription>),
    Snapshot { snapshot: StateSnapshotDescription, header: Option<SnapshotCompletionHeader> },
}
impl SourceCompletion {
    pub fn plain_snapshot(snapshot: StateSnapshotDescription) -> Self {
        Self::Snapshot { snapshot, header: None }
    }

    pub fn snapshot_acquisition(
        snapshot: StateSnapshotDescription,
        execution: impl Into<Box<NativeReadContext>>,
        settings_context: Option<NativeSettingsContext>,
    ) -> Self {
        Self::Snapshot {
            snapshot,
            header: Some(SnapshotCompletionHeader::Acquisition { execution: execution.into(), settings_context }),
        }
    }

    pub fn local_resource(snapshot: StateSnapshotDescription, execution: impl Into<Box<NativeReadContext>>) -> Self {
        Self::Snapshot {
            snapshot,
            header: Some(SnapshotCompletionHeader::LocalResource { execution: execution.into() }),
        }
    }

    pub fn source_read(snapshot: StateSnapshotDescription, execution: impl Into<Box<NativeReadContext>>) -> Self {
        Self::Snapshot { snapshot, header: Some(SnapshotCompletionHeader::SourceRead { execution: execution.into() }) }
    }

    pub fn verified_if(unchanged: bool) -> Self {
        if unchanged { Self::Verified } else { Self::Changed }
    }
    pub fn is_verified(&self) -> bool {
        !matches!(self, Self::Changed)
    }
}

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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", content = "reason", rename_all = "kebab-case")]
#[ts(export)]
pub enum CollectionStatus {
    Complete,
    Incomplete(CollectionStop),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct CollectedFile {
    pub batch_id: String,
    pub stream: TelemetryStream,
    pub semantics: TelemetrySemantics,
    pub file: String,
    pub status: CollectionStatus,
    pub error_code: Option<ErrorCode>,
    pub rows: u32,
    pub bytes: u32,
    pub pages: u32,
    pub sha256: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct CollectionManifest {
    pub format_version: u32,
    pub capture: CaptureIdentity,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub request: CollectionRequest,
    /// Admitted owner provenance, written before credentials or native source description are requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub investigation: Option<DiagnosticInvestigationLineage>,
    pub description: Option<CollectionDescription>,
    /// Complete means the declared native streams finished. Reads are reconcilable observations, not an atomic
    /// snapshot; unavailable definition payloads and unverified continuity still limit analytical use.
    pub status: CollectionStatus,
    pub source_queries: u32,
    pub read_metrics: Option<ReadWorkMetrics>,
    pub directory_synced: bool,
    pub files: Vec<CollectedFile>,
    pub references: ReferenceCoverage,
}

impl CollectionManifest {
    /// Recover owner provenance independently of native availability or completion. Structural validity never
    /// substitutes for independently authenticated parent/cost evidence or the selected source's authority.
    pub fn investigation_intent(&self) -> Result<Option<DiagnosticInvestigationIntent>> {
        self.investigation
            .as_ref()
            .map(|lineage| {
                let intent = lineage.intent_for_request(&self.request)?;
                if self.description.as_ref().is_some_and(|source| !source.matches_request(&self.request)) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(intent)
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budgets_and_time_bounds_fail_before_any_source_work() {
        let mut request = CollectionRequest {
            subject: crate::telemetry::CollectionSubject::Database,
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
            native: crate::telemetry::NativeIdentity::new("1")
                .qualified("plan_id", "2")
                .qualified("replica_group_id", "3")
                .qualified("execution_type", (0).to_string()),
            references: crate::telemetry::StatementReferences {
                query: Some(crate::telemetry::NativeDefinitionReference {
                    native: crate::telemetry::NativeIdentity::new("q"),
                    definition_id: Some("b".repeat(64)),
                }),
                plan: Some(crate::telemetry::NativeDefinitionReference {
                    native: crate::telemetry::NativeIdentity::new("2"),
                    definition_id: None,
                }),
            },
        };
        let mut wait = WaitMeasurement {
            key,
            category: "1".into(),
            unit: crate::telemetry::RuntimeMetricUnit::Milliseconds,
            total: crate::telemetry::MeasurementValue::Integer("9007199254740993".into()),
            average: Some(1.0),
            minimum: Some(crate::telemetry::MeasurementValue::Integer("1".into())),
            maximum: Some(crate::telemetry::MeasurementValue::Integer("2".into())),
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
mod read_connections;
pub use connection_control::*;
pub use read_connections::*;
mod read_connection_accounting;
pub use read_connection_accounting::{ReadConnectionAttemptRecorder, ReadConnectionPhaseGuard, ReadConnectionRecorder};
