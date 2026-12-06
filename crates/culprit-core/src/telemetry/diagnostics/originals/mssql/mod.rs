//! SQL Server original diagnostic conditions, classifiers, and input qualification.
use super::*;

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
