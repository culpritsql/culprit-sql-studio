//! SQL Server original diagnostic conditions, classifiers, and input qualification.
use super::{
    CollectionDescription, DiagnosticOriginalCondition, DiagnosticSourceKind, Observation, ObservationBody,
    TelemetryRecord,
};
use crate::telemetry::mssql::worker_starvation;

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
        _ => None,
    }
}
