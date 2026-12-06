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
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlOutOfMemory(_),
                    )),
                ..
            }),
        ) if source.target.engine() == crate::engine_ids::MSSQL => Some(DiagnosticOriginalCondition::MssqlOutOfMemory),
        (
            DiagnosticSourceKind::NativeFailures,
            TelemetryRecord::Operational(crate::Observation {
                body:
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlExtendedEvent(row),
                    )),
                ..
            }),
        ) if source.target.engine() == crate::engine_ids::MSSQL
            && culprit_mssql::native_failures::extended_events::is_incident_event(row) =>
        {
            Some(DiagnosticOriginalCondition::MssqlExtendedEvent)
        }
        (
            DiagnosticSourceKind::Cleanup,
            TelemetryRecord::Operational(crate::Observation {
                body:
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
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
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TaskSpace(row))),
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

pub(super) fn task_space_request(record: &TelemetryRecord) -> Option<&ActivityObservation> {
    let TelemetryRecord::Operational(crate::Observation {
        body: crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TaskSpace(task))),
        ..
    }) = record
    else {
        return None;
    };
    task.request.as_ref()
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
