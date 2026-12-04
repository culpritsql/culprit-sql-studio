//! PostgreSQL original diagnostic conditions and input qualification.
use super::*;

pub(super) fn condition_from_record(
    source_kind: DiagnosticSourceKind,
    source: &CollectionDescription,
    record: &TelemetryRecord,
) -> Option<DiagnosticOriginalCondition> {
    match (source_kind, record) {
        (
            DiagnosticSourceKind::NativeFailures,
            TelemetryRecord::Operational(crate::Observation {
                body:
                    crate::ObservationBody::EngineId(crate::facts::EngineFact::Postgres(
                        crate::facts::PostgresFact::PostgresLog(_),
                    )),
                ..
            }),
        ) if source.target.engine() == crate::engine_ids::POSTGRES => {
            Some(DiagnosticOriginalCondition::PostgresFailure)
        }
        _ => None,
    }
}

pub(super) fn supports_retained_or_native_failures(engine: crate::EngineId) -> bool {
    engine == crate::engine_ids::POSTGRES
}
