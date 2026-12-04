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
                    crate::ObservationBody::EngineId(crate::facts::EngineFact::Mysql(
                        crate::facts::MysqlFact::MysqlErrorLog(row),
                    )),
                ..
            }),
        ) if source.target.engine() == crate::engine_ids::MYSQL && row.priority == "Error" => {
            Some(DiagnosticOriginalCondition::MysqlError)
        }
        _ => None,
    }
}

pub(super) fn supports_retained_or_native_failures(engine: crate::EngineId) -> bool {
    engine == crate::engine_ids::MYSQL
}

impl crate::telemetry::MysqlDataset {
    pub(super) fn admits_incident_original(self) -> bool {
        matches!(self, Self::Galera | Self::GroupReplication)
    }
}
