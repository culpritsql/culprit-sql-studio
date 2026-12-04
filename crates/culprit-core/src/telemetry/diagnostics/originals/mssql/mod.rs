//! SQL Server original diagnostic conditions, classifiers, and input qualification.
use super::*;
use crate::telemetry::MssqlDataset;

pub(super) fn condition_from_record(
    source_kind: DiagnosticSourceKind,
    source: &CollectionDescription,
    record: &TelemetryRecord,
) -> Option<DiagnosticOriginalCondition> {
    match (source_kind, record) {
        (DiagnosticSourceKind::WorkerQueues, TelemetryRecord::Operational(row))
            if worker_starvation::positive_worker_queue(row) =>
        {
            Some(DiagnosticOriginalCondition::MssqlWorkerQueue)
        }
        (
            DiagnosticSourceKind::MemoryFailures,
            TelemetryRecord::Operational(crate::Observation {
                body:
                    crate::ObservationBody::EngineId(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlOutOfMemory(_),
                    )),
                ..
            }),
        ) if source.target.engine() == crate::engine_ids::MSSQL => Some(DiagnosticOriginalCondition::MssqlOutOfMemory),
        (
            DiagnosticSourceKind::NativeFailures,
            TelemetryRecord::Operational(crate::Observation {
                body:
                    crate::ObservationBody::EngineId(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlExtendedEvent(row),
                    )),
                ..
            }),
        ) if source.target.engine() == crate::engine_ids::MSSQL && mssql_event_is_incident_condition(row) => {
            Some(DiagnosticOriginalCondition::MssqlExtendedEvent)
        }
        (
            DiagnosticSourceKind::Cleanup,
            TelemetryRecord::Operational(crate::Observation {
                body:
                    crate::ObservationBody::EngineId(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlCleanupHorizon(row),
                    )),
                ..
            }),
        ) if source.target.engine() == crate::engine_ids::MSSQL => {
            let boundary = row.oldest_confirmed.as_deref()?;
            Some(DiagnosticOriginalCondition::MssqlCleanupBoundary {
                session: boundary.session.clone(),
                transaction: boundary.transaction.clone(),
            })
        }
        (
            DiagnosticSourceKind::TaskSpace,
            TelemetryRecord::Operational(crate::Observation {
                body:
                    crate::ObservationBody::EngineId(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TaskSpace(
                        row,
                    ))),
                ..
            }),
        ) if source.target.engine() == crate::engine_ids::MSSQL
            && row.request_context() == TaskRequestContext::CheckedAtBounds
            && retained_temporary_pages(row).is_some_and(|pages| pages > 0) =>
        {
            let request = row.request.as_ref()?;
            if !request.has_session_generation_authority() {
                return None;
            }
            // The same original row and both native checks must retain the same statement token.
            let statement = row.statement_identity.as_ref()?;
            if request.statement_identity.as_ref() != Some(statement) {
                return None;
            }
            Some(DiagnosticOriginalCondition::MssqlTemporarySpace {
                request: request.key.clone(),
                statement_identity: statement.clone(),
            })
        }
        (DiagnosticSourceKind::QueryHistory, TelemetryRecord::QueryRuntime(row))
            if source.target.engine() == crate::engine_ids::MSSQL
                && source.source == crate::source_id::QUERY_STORE
                && positive(&row.executions).is_some()
                && positive(&row.key.native.id).is_some() =>
        {
            // The supported native parser owns this code; unknown values remain unclassified.
            // https://learn.microsoft.com/sql/relational-databases/system-catalog-views/sys-query-store-runtime-stats-transact-sql
            let code = row.key.native.qualifiers.get("execution_type")?;
            let execution_type = code.parse::<u8>().ok()?;
            let query = row.key.references.query.as_ref()?.native.clone();
            let plan = row.key.references.plan.as_ref()?.native.clone();
            let cohort = row.key.cohort.as_ref()?.clone();
            let mut expected = row.key.native.clone();
            expected.id = "query-store-execution-population".into();
            expected.qualifiers.remove("plan_id");
            if cohort != expected || row.key.native.qualifiers.get("plan_id") != Some(&plan.id) {
                return None;
            }
            Some(DiagnosticOriginalCondition::MssqlQueryHistory { execution_type, query, plan, cohort })
        }
        _ => None,
    }
}

fn retained_temporary_pages(row: &TaskSpaceObservation) -> Option<u64> {
    let remaining = |allocated: &Option<String>, released: &Option<String>| {
        allocated.as_deref()?.parse::<u64>().ok()?.checked_sub(released.as_deref()?.parse::<u64>().ok()?)
    };
    remaining(&row.user_allocated_pages, &row.user_deallocated_pages)?
        .checked_add(remaining(&row.internal_allocated_pages, &row.internal_deallocated_pages)?)
}

/// Distinguish observed resource/deadlock/cancellation events from informational or routine handled user errors.
pub fn mssql_event_is_incident_condition(row: &MssqlExtendedEventObservation) -> bool {
    match row.kind {
        MssqlExtendedEventKind::Attention { .. } | MssqlExtendedEventKind::DeadlockReport { .. } => true,
        MssqlExtendedEventKind::ErrorReported { number, severity, intercepted, .. } => {
            if intercepted == Some(true) && severity <= 16 {
                return false;
            }
            severity >= 17
                || matches!(
                    number,
                    701 | 802 | 1101 | 1105 | 1204 | 1205 | 1222 | 3960 | 3961 | 8628 | 8645 | 8651 | 9002
                )
        }
    }
}

pub(super) fn native_failure_database_point_is_consistent(scope: &DiagnosticScope, db: &DatabaseIdentity) -> bool {
    db.engine == crate::engine_ids::MSSQL
        && scope.source == MSSQL_DATABASE_EVENTS_SOURCE
        && db.incarnation.is_some()
        && scope.measurement_scope == crate::MeasurementScope::Database
}

pub(super) fn task_space_request(record: &TelemetryRecord) -> Option<&ActivityObservation> {
    let TelemetryRecord::Operational(crate::Observation {
        body:
            crate::ObservationBody::EngineId(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TaskSpace(task))),
        ..
    }) = record
    else {
        return None;
    };
    task.request.as_ref()
}

pub(super) fn qualify_query_history(
    source: &CollectionDescription,
    history: &QueryHistoryDescription,
) -> std::result::Result<DiagnosticSourceKind, DiagnosticInputIneligibility> {
    use DiagnosticInputIneligibility as Issue;
    if source.source != crate::source_id::QUERY_STORE || source.target.engine() != crate::engine_ids::MSSQL {
        return Err(Issue::UnsupportedSource);
    }
    if query_store_database_namespace(&source.target, &source.partition).is_none() {
        return Err(Issue::HistoricalNamespaceUnavailable);
    }
    let owner = history.acquisition_owner.as_deref().ok_or(Issue::DatabaseReadOwnerUnavailable)?;
    if !owner.has_qualified_local_owner() || owner.target != source.target {
        return Err(Issue::DatabaseReadOwnerUnavailable);
    }
    (history.is_valid() && source.partition_is_consistent())
        .then_some(DiagnosticSourceKind::QueryHistory)
        .ok_or(Issue::InvalidSource)
}

pub(super) fn supports_retained_or_native_failures(engine: crate::EngineId) -> bool {
    engine == crate::engine_ids::MSSQL
}

pub(super) fn snapshot_dataset_kind(engine: crate::EngineId, dataset: SnapshotDataset) -> Option<DiagnosticSourceKind> {
    if engine != crate::engine_ids::MSSQL {
        return None;
    }
    match dataset {
        SnapshotDataset::Operational => Some(DiagnosticSourceKind::WorkerQueues),
        SnapshotDataset::Mssql(MssqlDataset::MemoryFailures) => Some(DiagnosticSourceKind::MemoryFailures),
        SnapshotDataset::Cleanup => Some(DiagnosticSourceKind::Cleanup),
        SnapshotDataset::Mssql(MssqlDataset::TaskSpace) => Some(DiagnosticSourceKind::TaskSpace),
        _ => None,
    }
}

pub(super) fn is_mssql_database_events(database: &DatabaseIdentity, source_name: &str) -> bool {
    database.engine == crate::engine_ids::MSSQL && source_name == MSSQL_DATABASE_EVENTS_SOURCE
}

impl crate::telemetry::MssqlDataset {
    pub(super) fn admits_incident_original(self) -> bool {
        matches!(self, Self::MemoryFailures | Self::TaskSpace)
    }
}
