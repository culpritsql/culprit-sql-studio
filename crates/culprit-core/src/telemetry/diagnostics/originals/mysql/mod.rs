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
        ) if culprit_mysql_knowledge::native_failures::owns_failure_history(&source.target.engine())
            && row.establishes_failure() =>
        {
            Some(DiagnosticOriginalCondition::MysqlError)
        }
        _ => None,
    }
}

impl crate::telemetry::MysqlDataset {
    pub(super) fn admits_incident_original(self) -> bool {
        matches!(self, Self::Galera | Self::GroupReplication)
    }
}
