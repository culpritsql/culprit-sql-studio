//! MySQL original diagnostic conditions and input qualification.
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
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MysqlErrorLog(
                        row,
                    ))),
                ..
            }),
        ) if source.target.engine() == crate::Engine::Mysql && row.priority == "Error" => {
            Some(DiagnosticOriginalCondition::MysqlError)
        }
        _ => None,
    }
}

pub(super) fn supports_retained_or_native_failures(engine: crate::Engine) -> bool {
    engine == crate::Engine::Mysql
}
