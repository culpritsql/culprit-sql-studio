//! Original source signals reuse the incident journal without inventing an Activity participant or event lifetime.
use super::{
    ActivityKey, CollectionDescription, CollectionTarget, DIAGNOSTICS_SOURCE, Deserialize, DiagnosticAnalysisIssue,
    DiagnosticAnalysisStatus, DiagnosticEpisode, DiagnosticLifecycle, DiagnosticReport, DiagnosticRevision,
    DiagnosticScope, DiagnosticSignal, NativeIdentity, NativeRecordIdentity, Observation, ObservationBody,
    ObservationBounds, Result, Serialize, SourcePartition, SourceState, TS, TelemetryRecord,
    diagnostic_baseline_can_resolve, digest, digest_value, invalid,
};
use crate::t;
use crate::telemetry::valid_key;
use crate::telemetry::{
    ActivityPopulation, CounterIncidentInterval, ReplicationPressureTrigger, SnapshotDataset, TelemetryCollection,
    owns_database_events,
};
use culprit_model::{NativeActivityIdentity, SharedResourceKind};
use culprit_mssql::query_store::failure::QueryHistoryFailure;
use culprit_protocol as protocol;
use culprit_protocol::TelemetryRange;
mod classifier;
pub(in crate::telemetry) use classifier::OriginalCaptureClassifier;
pub use culprit_clickhouse_knowledge::health::original::ClickHouseOriginalCondition;
mod mssql;
mod provider;
pub(in crate::telemetry) use provider::PostgresCleanupRoster;
pub use provider::{
    MysqlPurgedGtids, OriginalIncidentDetail, OriginalObservationVerdict, PostgresCleanupPin, ProviderIncident,
    ProviderIncidentSource, ReplicationIncident, mysql_purged_gtids_from_observation,
};
mod qualification;
pub use qualification::{
    DiagnosticInputIneligibility, DiagnosticInputQualification, diagnostic_original_input_qualification,
};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum DiagnosticSourceKind {
    Provider(ProviderIncidentSource),
    ClickHouseOperational,
    MemoryFailures,
    NativeFailures,
    Cleanup,
    TaskSpace,
    QueryHistory,
    WorkerQueues,
    Deadlocks,
}
impl DiagnosticSourceKind {
    fn admission_owner(&self) -> Option<crate::EngineId> {
        match self {
            Self::ClickHouseOperational => Some(crate::engines::admission_ids::CLICKHOUSE),
            Self::MemoryFailures | Self::Cleanup | Self::TaskSpace | Self::QueryHistory | Self::WorkerQueues => {
                Some(crate::engines::admission_ids::MSSQL)
            }
            Self::Provider(_) | Self::NativeFailures | Self::Deadlocks => None,
        }
    }

    /// Eligible collection families only; native original headers/rows still establish actual applicability.
    pub fn supports_collection(collection: TelemetryCollection) -> bool {
        match collection {
            TelemetryCollection::Snapshot(SnapshotDataset::Mssql(dataset)) => dataset.admits_incident_original(),
            TelemetryCollection::Snapshot(SnapshotDataset::Mysql(dataset)) => dataset.admits_incident_original(),
            _ => matches!(
                collection,
                TelemetryCollection::QueryHistory
                    | TelemetryCollection::DeadlockHistory
                    | TelemetryCollection::Snapshot(
                        SnapshotDataset::Operational
                            | SnapshotDataset::Sequences
                            | SnapshotDataset::Replication
                            | SnapshotDataset::Jobs
                            | SnapshotDataset::Cleanup
                            | SnapshotDataset::NativeFailures
                    )
            ),
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum DiagnosticPopulation {
    Activity { population: ActivityPopulation },
    Source { source: DiagnosticSourceKind, range: TelemetryRange },
}

impl DiagnosticPopulation {
    pub(super) fn is_valid(&self) -> bool {
        match self {
            Self::Activity { .. } => true,
            Self::Source {
                source: DiagnosticSourceKind::QueryHistory,
                range: TelemetryRange::NativeInterval { interval },
            } => valid_key(&interval.native_id) && ObservationBounds::new(&interval.from, &interval.until).is_some(),
            Self::Source {
                source: DiagnosticSourceKind::Deadlocks,
                range: TelemetryRange::TimeWindow { from, until },
            } => ObservationBounds::new(from, until).is_some(),
            Self::Source { source, range: TelemetryRange::Current } => {
                !matches!(source, DiagnosticSourceKind::QueryHistory | DiagnosticSourceKind::Deadlocks)
            }
            _ => false,
        }
    }
}

/// Native failure records and historical counts remain captured observations, not current/global incident counts.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum DiagnosticOriginalCondition {
    Provider {
        incident: ProviderIncident,
    },
    ClickHouse(ClickHouseOriginalCondition),
    MssqlOutOfMemory,
    /// Positive native worker wait/work queue only; no actor or selected-database ownership is invented.
    MssqlWorkerQueue,
    MysqlError,
    PostgresFailure,
    /// Qualified failure, deadlock or client-attention Extended Event; routine handled user errors are excluded.
    MssqlExtendedEvent,
    /// Retained deadlock graph occurrence from a qualified shared or database deadlock source.
    DeadlockEvent,
    MssqlCleanupBoundary {
        session: NativeActivityIdentity,
        transaction: NativeActivityIdentity,
    },
    /// Checked request context only, never the statement which allocated earlier retained pages.
    MssqlTemporarySpace {
        request: ActivityKey,
        statement_identity: NativeIdentity,
    },
    /// A native Query Store population fragment, not new errors or distinct failed current executions.
    MssqlQueryHistory {
        execution_type: u8,
        query: NativeIdentity,
        plan: NativeIdentity,
        cohort: NativeIdentity,
    },
}
impl DiagnosticOriginalCondition {
    fn admission_owner(&self) -> Option<crate::EngineId> {
        match self {
            Self::MssqlOutOfMemory
            | Self::MssqlWorkerQueue
            | Self::MssqlExtendedEvent
            | Self::MssqlCleanupBoundary { .. }
            | Self::MssqlTemporarySpace { .. }
            | Self::MssqlQueryHistory { .. } => Some(crate::engines::admission_ids::MSSQL),
            Self::MysqlError => Some(crate::engines::admission_ids::MYSQL),
            Self::PostgresFailure => Some(crate::engines::admission_ids::POSTGRES),
            Self::Provider { .. } | Self::DeadlockEvent | Self::ClickHouse(_) => None,
        }
    }

    pub fn investigation_label(&self) -> String {
        match self {
            Self::Provider { incident } => incident.title(),
            Self::ClickHouse(condition) => condition.investigation_label(),
            Self::MssqlWorkerQueue => crate::t!("view.worker_starvation.question"),
            Self::MssqlCleanupBoundary { .. } => crate::t!("view.tempdb_question.question"),
            _ => crate::t!("view.incident_history.condition", kind = "other"),
        }
    }

    pub fn counter_interval(&self) -> Option<CounterIncidentInterval<'_>> {
        match self {
            Self::Provider { incident } => incident.counter_interval(),
            _ => None,
        }
    }
    pub fn replication_pressure(&self) -> Option<&ReplicationPressureTrigger> {
        match self {
            Self::Provider { incident: ProviderIncident::ReplicationPressure { trigger } } => Some(trigger),
            _ => None,
        }
    }

    fn source_kind(&self) -> DiagnosticSourceKind {
        match self {
            Self::Provider { incident } => DiagnosticSourceKind::Provider(incident.source()),
            Self::MssqlOutOfMemory => DiagnosticSourceKind::MemoryFailures,
            Self::MssqlWorkerQueue => DiagnosticSourceKind::WorkerQueues,
            Self::ClickHouse(_) => DiagnosticSourceKind::ClickHouseOperational,
            Self::MysqlError | Self::PostgresFailure | Self::MssqlExtendedEvent => DiagnosticSourceKind::NativeFailures,
            Self::DeadlockEvent => DiagnosticSourceKind::Deadlocks,
            Self::MssqlCleanupBoundary { .. } => DiagnosticSourceKind::Cleanup,
            Self::MssqlTemporarySpace { .. } => DiagnosticSourceKind::TaskSpace,
            Self::MssqlQueryHistory { .. } => DiagnosticSourceKind::QueryHistory,
        }
    }
    fn is_valid(&self) -> bool {
        match self {
            Self::MssqlCleanupBoundary { session, transaction } => {
                known_generation(session) && known_generation(transaction)
            }
            Self::MssqlTemporarySpace { request, statement_identity } => {
                request.is_valid()
                    && known_generation(&request.session)
                    && request.request.as_ref().is_some_and(known_generation)
                    && statement_identity.is_valid()
            }
            Self::MssqlQueryHistory { execution_type, query, plan, cohort } => {
                QueryHistoryFailure { execution_type: *execution_type, query, plan, cohort }.is_valid()
            }
            Self::Provider { incident } => incident.valid(),
            Self::ClickHouse(condition) => condition.is_valid(),
            Self::MssqlOutOfMemory
            | Self::MssqlWorkerQueue
            | Self::MysqlError
            | Self::PostgresFailure
            | Self::MssqlExtendedEvent
            | Self::DeadlockEvent => true,
        }
    }
    pub(super) fn accepts_identity(&self, key: &NativeRecordIdentity) -> bool {
        if !self.is_valid() || !key.is_valid() {
            return false;
        }
        match (self, key) {
            (Self::Provider { incident }, key) => incident.accepts_identity(key),
            (
                Self::MssqlQueryHistory { execution_type, query, plan, cohort },
                NativeRecordIdentity::Runtime(native),
            ) => QueryHistoryFailure { execution_type: *execution_type, query, plan, cohort }.matches_record(native),
            (Self::DeadlockEvent, NativeRecordIdentity::Deadlock { .. }) => true,
            (
                Self::MssqlOutOfMemory
                | Self::MssqlWorkerQueue
                | Self::ClickHouse(_)
                | Self::MysqlError
                | Self::PostgresFailure
                | Self::MssqlExtendedEvent
                | Self::MssqlCleanupBoundary { .. }
                | Self::MssqlTemporarySpace { .. },
                NativeRecordIdentity::Operational { .. },
            ) => true,
            _ => false,
        }
    }
    pub(super) fn groups_originals(&self) -> bool {
        matches!(self, Self::ClickHouse(condition) if condition.groups_originals())
            || matches!(
                self,
                Self::MssqlQueryHistory { .. }
                    | Self::Provider {
                        incident: ProviderIncident::TimescaleJobFailed { .. }
                            | ProviderIncident::ReplicationPressure { .. }
                    }
            )
    }
    pub(super) fn has_current_lifecycle(&self) -> bool {
        matches!(self, Self::MssqlCleanupBoundary { .. })
            || matches!(self,Self::Provider{incident} if incident.tracks_current_state())
    }
    /// This classification is shared by the observer and authenticated journal validation.
    /// It cannot grant source admission or restore an unavailable body.
    pub fn from_record(source: &CollectionDescription, record: &TelemetryRecord) -> Option<Self> {
        let source_kind = diagnostic_original_source_kind(source)?;
        Self::from_qualified_record(source_kind, source, record)
    }
    pub(crate) fn from_qualified_record(
        source_kind: DiagnosticSourceKind,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<Self> {
        let condition = match (source_kind, record) {
            (DiagnosticSourceKind::Provider(input), record) => {
                Self::Provider { incident: ProviderIncident::from_record(input, source, record)? }
            }
            (DiagnosticSourceKind::Deadlocks, TelemetryRecord::Deadlock(row)) if row.is_valid() => Self::DeadlockEvent,
            (DiagnosticSourceKind::NativeFailures, TelemetryRecord::Operational(row)) => {
                row.body.engine_fact()?.original_failure(&source.target.engine())?
            }
            (DiagnosticSourceKind::QueryHistory, TelemetryRecord::QueryRuntime(row)) => {
                let failure = culprit_mssql::query_store::failure::from_runtime(
                    &source.target.engine(),
                    &source.source,
                    &row.executions,
                    &row.key.native,
                    &row.key.references.query.as_ref()?.native,
                    &row.key.references.plan.as_ref()?.native,
                    row.key.cohort.as_ref()?,
                )?;
                Self::MssqlQueryHistory {
                    execution_type: failure.execution_type,
                    query: failure.query.clone(),
                    plan: failure.plan.clone(),
                    cohort: failure.cohort.clone(),
                }
            }
            (DiagnosticSourceKind::ClickHouseOperational, TelemetryRecord::Operational(row)) => {
                Self::ClickHouse(source.qualified_columnar_point(row).ok()?.incident()?)
            }
            (DiagnosticSourceKind::TaskSpace, TelemetryRecord::Operational(row)) => {
                let (request, statement) = row.body.retaining_task_request(&source.target.engine())?;
                Self::MssqlTemporarySpace { request: request.clone(), statement_identity: statement.clone() }
            }
            (DiagnosticSourceKind::WorkerQueues, TelemetryRecord::Operational(row))
                if row.has_positive_worker_queue() =>
            {
                Self::MssqlWorkerQueue
            }
            (
                DiagnosticSourceKind::MemoryFailures | DiagnosticSourceKind::Cleanup,
                TelemetryRecord::Operational(row),
            ) => row.body.engine_fact()?.original_resource_condition(source_kind, &source.target.engine())?,
            _ => return None,
        };
        condition.is_valid().then_some(condition)
    }
}
fn known_generation(identity: &NativeActivityIdentity) -> bool {
    identity.is_valid() && !identity.generation.is_empty()
}

#[cfg(test)]
mod tests {
    use super::{
        ActivityKey, ActivityPopulation, ClickHouseOriginalCondition, CollectionDescription, CollectionTarget,
        CounterIncidentInterval, DIAGNOSTICS_SOURCE, Deserialize, DiagnosticAnalysisIssue, DiagnosticAnalysisStatus,
        DiagnosticEpisode, DiagnosticLifecycle, DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticReport,
        DiagnosticRevision, DiagnosticScope, DiagnosticSignal, DiagnosticSourceKind, NativeActivityIdentity,
        NativeIdentity, NativeRecordIdentity, Observation, ObservationBody, ObservationBounds,
        OriginalCaptureClassifier, ProviderIncident, ProviderIncidentSource, QueryHistoryFailure,
        ReplicationPressureTrigger, Result, Serialize, SharedResourceKind, SnapshotDataset, SourcePartition,
        SourceState, TS, TelemetryCollection, TelemetryRange, TelemetryRecord, classifier,
        diagnostic_baseline_can_resolve, diagnostic_original_input_qualification, diagnostic_original_observed_until,
        diagnostic_original_source_kind, digest, digest_value, invalid, known_generation, mssql, original_revision,
        owns_database_events, protocol, provider, qualification, t,
    };
    use crate::evidence::test_support::{DiagnosticOriginalCase, diagnostic_original_evidence};
    use crate::telemetry::diagnostics;

    #[test]
    fn task_space_incidents_require_observed_positive_pages_in_the_checked_request() {
        use DiagnosticOriginalCase as Case;

        for (case, expected) in [(Case::Temporary, true), (Case::TemporaryZero, false), (Case::TemporaryUnknown, false)]
        {
            let (source, rows) = diagnostic_original_evidence(case);
            assert_eq!(diagnostic_original_source_kind(&source), Some(DiagnosticSourceKind::TaskSpace));
            let retained = serde_json::from_slice::<Vec<TelemetryRecord>>(&serde_json::to_vec(&rows).unwrap()).unwrap();
            let qualifies = |rows: &[TelemetryRecord]| {
                rows.iter().any(|row| {
                    matches!(
                        DiagnosticOriginalCondition::from_record(&source, row),
                        Some(DiagnosticOriginalCondition::MssqlTemporarySpace { .. })
                    )
                })
            };
            assert_eq!(qualifies(&rows), expected);
            assert_eq!(qualifies(&retained), expected);
        }
    }

    #[test]
    fn agent_history_reports_only_failed_run_summaries_with_the_original_key() {
        use crate::evidence::test_support::{MssqlAgentJobsCase as Case, mssql_agent_jobs_evidence};

        for (case, expected) in
            [(Case::Failed, true), (Case::Retry, false), (Case::InProgress, false), (Case::Denied, false)]
        {
            let (source, rows) = mssql_agent_jobs_evidence(case);
            let mut retained =
                serde_json::from_slice::<Vec<TelemetryRecord>>(&serde_json::to_vec(&rows).unwrap()).unwrap();
            let condition = |row: &TelemetryRecord| DiagnosticOriginalCondition::from_record(&source, row);
            let incidents = |rows: &[TelemetryRecord]| rows.iter().filter_map(condition).collect::<Vec<_>>();
            let live = incidents(&rows);
            assert_eq!(live.len(), usize::from(expected));
            assert_eq!(incidents(&retained), live);
            for record in &mut retained {
                if matches!(
                    condition(record),
                    Some(DiagnosticOriginalCondition::Provider { incident: ProviderIncident::AgentJobFailed { .. } })
                ) {
                    let TelemetryRecord::Operational(point) = record else { panic!() };
                    point.key = digest(b"unrelated run");
                }
            }
            assert!(incidents(&retained).is_empty());
        }
    }

    #[test]
    fn columnar_incident_requires_the_exact_native_point_and_its_original_scope() {
        let (source, row) = crate::evidence::test_support::clickhouse_failure();
        let expected = DiagnosticOriginalCondition::from_record(&source, &row).unwrap();
        assert!(matches!(expected, DiagnosticOriginalCondition::ClickHouse(_)));
        let mut retained = serde_json::from_slice::<TelemetryRecord>(&serde_json::to_vec(&row).unwrap()).unwrap();
        assert_eq!(DiagnosticOriginalCondition::from_record(&source, &retained), Some(expected));
        let mut foreign_scope = source.clone();
        let CollectionTarget::Database(target) = &mut foreign_scope.target else { panic!() };
        target.database = "inventory".into();
        assert!(DiagnosticOriginalCondition::from_record(&foreign_scope, &retained).is_none());
        let TelemetryRecord::Operational(point) = &mut retained else { panic!() };
        point.key = digest(b"another position");
        assert!(DiagnosticOriginalCondition::from_record(&source, &retained).is_none());
    }

    #[test]
    fn original_failure_points_keep_their_owner_and_the_owners_incident_verdict_on_readback() {
        let fixtures = [
            (DiagnosticOriginalCase::MysqlError, DiagnosticOriginalCondition::MysqlError),
            (DiagnosticOriginalCase::PostgresFailure, DiagnosticOriginalCondition::PostgresFailure),
            (DiagnosticOriginalCase::MssqlExtendedEvent, DiagnosticOriginalCondition::MssqlExtendedEvent),
        ]
        .map(|(case, expected)| (diagnostic_original_evidence(case), expected));
        for ((source, rows), condition) in &fixtures {
            let live = rows.iter().find(|row| DiagnosticOriginalCondition::from_record(source, row).is_some()).unwrap();
            assert_eq!(DiagnosticOriginalCondition::from_record(source, live).as_ref(), Some(condition));
            let retained = serde_json::from_slice::<TelemetryRecord>(&serde_json::to_vec(live).unwrap()).unwrap();
            assert_eq!(DiagnosticOriginalCondition::from_record(source, &retained).as_ref(), Some(condition));
            for ((foreign_source, _), _) in &fixtures {
                if foreign_source.target.engine() != source.target.engine() {
                    assert!(DiagnosticOriginalCondition::from_record(foreign_source, &retained).is_none());
                }
            }
        }
        for case in [DiagnosticOriginalCase::MysqlWarning, DiagnosticOriginalCase::MssqlRoutineError] {
            let (source, rows) = diagnostic_original_evidence(case);
            assert_eq!(diagnostic_original_source_kind(&source), Some(DiagnosticSourceKind::NativeFailures));
            assert!(rows.iter().all(|row| DiagnosticOriginalCondition::from_record(&source, row).is_none()));
        }
    }
}

/// One native acquisition owner is necessary; a name or ordinary target-only snapshot is insufficient.
/// The target identifies the original database route, not ownership of shared error-log/OOM resources.
pub fn diagnostic_original_source_kind(source: &CollectionDescription) -> Option<DiagnosticSourceKind> {
    diagnostic_original_input_qualification(Some(source)).source()
}
pub(super) fn scope(source: &CollectionDescription) -> Result<DiagnosticScope> {
    let kind = diagnostic_original_source_kind(source).ok_or_else(|| crate::locate_error!(invalid()))?;
    let scope = DiagnosticScope {
        target: source.target.clone(),
        partition: source.partition.clone(),
        source: source.source.clone(),
        population: DiagnosticPopulation::Source { source: kind, range: source.observation.range()?.canonical()? },
        measurement_scope: match (&source.target, kind) {
            (_, DiagnosticSourceKind::Provider(input)) => input.measurement(),
            (_, DiagnosticSourceKind::ClickHouseOperational) => source.target.measurement_scope(),
            (CollectionTarget::Database(_), DiagnosticSourceKind::NativeFailures | DiagnosticSourceKind::Deadlocks) => {
                crate::MeasurementScope::Database
            }
            (
                _,
                DiagnosticSourceKind::MemoryFailures
                | DiagnosticSourceKind::NativeFailures
                | DiagnosticSourceKind::WorkerQueues
                | DiagnosticSourceKind::Deadlocks,
            ) => crate::MeasurementScope::Server,
            _ => crate::MeasurementScope::Database,
        },
        // Query history remains in its data namespace. The present acquisition process is not a historical executor.
        native_epoch: source.partition.native_epoch().map(str::to_owned),
    };
    scope.is_valid().then_some(scope).ok_or_else(|| crate::locate_error!(invalid()))
}
impl DiagnosticSignal {
    pub(super) fn generation_bound_subject(&self) -> Option<&NativeRecordIdentity> {
        match self {
            Self::OriginalObservation { condition: DiagnosticOriginalCondition::Provider { incident }, native_key }
                if incident.has_generation_bound_subject() =>
            {
                Some(native_key)
            }
            _ => None,
        }
    }
    pub(crate) fn is_capture_point(&self) -> bool {
        self.is_task_point()
            || matches!(self, Self::OriginalObservation { condition, .. } if !condition.has_current_lifecycle())
    }
}
impl DiagnosticEpisode {
    /// Stable native grouping, independent of a later capture receipt or source-read answer. This is a lookup
    /// key only; an immutable original revision must be authenticated before its episode can be reused.
    /// Finish local classification after the one question-planning pass. Native question state is independent
    /// and still owes its admitted work; the original observation does not become an established cause.
    pub fn finish_original_observation_planning(&self) -> Result<Self> {
        if !self.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        let mut settled = self.clone();
        if matches!(settled.signal, DiagnosticSignal::OriginalObservation { .. })
            && settled.analysis == DiagnosticAnalysisStatus::Pending
        {
            if matches!(
                settled.signal,
                DiagnosticSignal::OriginalObservation { condition: DiagnosticOriginalCondition::Provider { .. }, .. }
            ) && matches!(settled.report, Some(DiagnosticReport::OriginalObservation { .. }))
            {
                settled.analysis = DiagnosticAnalysisStatus::Analyzed;
                settled.issue = None;
            } else {
                settled.analysis = DiagnosticAnalysisStatus::Unresolved;
                settled.issue = Some(DiagnosticAnalysisIssue::Unsupported);
            }
        }
        if !settled.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(settled)
    }
    pub fn original_group_key(&self) -> Result<Option<String>> {
        if !self.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        match &self.signal {
            DiagnosticSignal::OriginalObservation { condition, .. }
                if self.signal.is_capture_point() && condition.counter_interval().is_none() =>
            {
                self.scope.original_group_key(&self.signal).map(Some)
            }
            _ => Ok(None),
        }
    }
    pub(super) fn original_point_is_consistent(&self) -> bool {
        let DiagnosticSignal::OriginalObservation { condition, .. } = &self.signal else {
            return true;
        };
        if let Some(interval) = condition.counter_interval()
            && (&self.first != interval.after() || self.latest != self.first || self.peak.is_some())
        {
            return false;
        }
        if let Some(trigger) = condition.replication_pressure()
            && (self.first != trigger.confirmation.reference || self.peak.is_some())
        {
            return false;
        }
        matches!(&self.scope.population, DiagnosticPopulation::Source { source, .. } if *source == condition.source_kind())
            && match (&self.scope.target, &self.scope.partition, condition.source_kind()) {
                (_, _, DiagnosticSourceKind::Provider(input)) => input.fits_scope(&self.scope),
                (_, _, DiagnosticSourceKind::ClickHouseOperational) => {
                    let DiagnosticOriginalCondition::ClickHouse(condition) = condition else { return false };
                    condition.fits_scope(
                        &self.scope.target,
                        &self.scope.partition,
                        &self.scope.source,
                        self.scope.measurement_scope,
                    )
                }
                (
                    CollectionTarget::Shared(owner),
                    SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) },
                    DiagnosticSourceKind::MemoryFailures
                    | DiagnosticSourceKind::NativeFailures
                    | DiagnosticSourceKind::WorkerQueues
                    | DiagnosticSourceKind::Deadlocks,
                ) => {
                    owner == member
                        && (owner.kind == SharedResourceKind::Instance
                            || condition.source_kind() == DiagnosticSourceKind::WorkerQueues
                                && owner.kind == SharedResourceKind::Node)
                        && self.scope.measurement_scope == crate::MeasurementScope::Server
                }
                (
                    CollectionTarget::Database(db),
                    SourcePartition::InstanceLocal { member: None, epoch: Some(_) },
                    DiagnosticSourceKind::NativeFailures,
                ) => {
                    culprit_mssql::native_failures::extended_events::owns_database_events(db, &self.scope.source)
                        && db.incarnation.is_some()
                        && self.scope.measurement_scope == crate::MeasurementScope::Database
                }
                (CollectionTarget::Database(_), SourcePartition::Target, DiagnosticSourceKind::Deadlocks) => {
                    self.scope.measurement_scope == crate::MeasurementScope::Database
                }
                (
                    CollectionTarget::Database(_),
                    _,
                    DiagnosticSourceKind::Cleanup
                    | DiagnosticSourceKind::TaskSpace
                    | DiagnosticSourceKind::QueryHistory
                    | DiagnosticSourceKind::WorkerQueues,
                ) => true,
                _ => false,
            }
            && (condition.has_current_lifecycle()
                || (self.peak.is_none() && self.lifecycle == DiagnosticLifecycle::Uncertain && self.recovery.is_none()))
    }
    pub fn original_observation_matches(&self, source: &CollectionDescription, row: &TelemetryRecord) -> bool {
        let DiagnosticSignal::OriginalObservation { condition, native_key } = &self.signal else {
            return false;
        };
        condition.accepts_identity(&row.native_identity())
            && (condition.groups_originals() || native_key == &row.native_identity())
            && DiagnosticScope::from_source(source).is_ok_and(|scope| scope.key().ok() == self.scope.key().ok())
            && match condition {
                DiagnosticOriginalCondition::Provider { incident } => incident.matches_point(source, row),
                _ => DiagnosticOriginalCondition::from_record(source, row).as_ref() == Some(condition),
            }
    }
}

/// Acquisition bounds qualify when Culprit observed the original; they are never the event or query interval.
pub fn diagnostic_original_observed_until(source: &CollectionDescription) -> Option<&str> {
    diagnostic_original_source_kind(source)?;
    source
        .observation
        .snapshot()
        .map(|snapshot| snapshot.observed_until.as_str())
        .or_else(|| source.observation.events().map(|events| events.observed_at.as_str()))
        .or_else(|| source.query_history()?.acquisition_owner.as_deref().map(|owner| owner.observed_until.as_str()))
}
impl DiagnosticEpisode {
    pub(crate) fn original_scope_can_resolve(&self, source: &CollectionDescription) -> bool {
        let DiagnosticSignal::OriginalObservation { condition, native_key } = &self.signal else {
            return false;
        };
        if !condition.has_current_lifecycle() {
            return false;
        }
        let (NativeRecordIdentity::Operational { source: native_source, .. }
        | NativeRecordIdentity::Replication { source: native_source, .. }) = native_key
        else {
            return false;
        };
        DiagnosticScope::from_source(source).is_ok_and(|scope| scope.key().ok() == self.scope.key().ok())
            && diagnostic_original_observed_until(source)
                .is_some_and(|at| ObservationBounds::new(&self.last_seen_at, at).is_some())
            && source.observation.snapshot().is_some_and(|snapshot| {
                snapshot.sources.iter().any(|coverage| {
                    coverage.source == *native_source
                        && (diagnostic_baseline_can_resolve(&self.scope, coverage.state, coverage.complete_scope)
                            || self.signal.generation_bound_subject().is_some()
                                && coverage.complete_scope
                                && coverage.state == crate::SourceState::Collected
                                && ObservationBounds::new(&self.last_seen_at, &snapshot.observed_from).is_some())
                        && coverage.error_code.is_none()
                        && coverage.stopped.is_none()
                })
            })
    }
}

impl DiagnosticScope {
    pub fn original_group_key(&self, signal: &DiagnosticSignal) -> Result<String> {
        if !self.is_valid() || !matches!(signal, DiagnosticSignal::OriginalObservation { .. }) || !signal.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        digest_value(&("diagnostic-original-group-v1", self.key()?, signal.key()?))
    }
}

pub fn original_revision(record: &TelemetryRecord) -> Option<&DiagnosticRevision> {
    let TelemetryRecord::Operational(crate::Observation {
        source,
        key,
        body: crate::ObservationBody::DiagnosticRevision(revision),
        ..
    }) = record
    else {
        return None;
    };
    (source == DIAGNOSTICS_SOURCE
        && key == &revision.id
        && revision.is_valid()
        && matches!(revision.episode.signal, DiagnosticSignal::OriginalObservation { .. }))
    .then_some(revision.as_ref())
}

impl culprit_protocol::OriginalHistoryRow for TelemetryRecord {
    fn original_group_key(&self) -> Result<Option<String>> {
        match original_revision(self) {
            Some(revision) => revision.episode.original_group_key(),
            None => Ok(None),
        }
    }
}
