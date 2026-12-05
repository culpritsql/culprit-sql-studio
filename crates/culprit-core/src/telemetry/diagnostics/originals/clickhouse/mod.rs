//! ClickHouse original diagnostic conditions and input qualification.
use super::*;
use culprit_clickhouse_knowledge::health::original as meaning;

pub(super) fn condition_from_record(
    source_kind: DiagnosticSourceKind,
    source: &CollectionDescription,
    record: &TelemetryRecord,
) -> Option<DiagnosticOriginalCondition> {
    let (DiagnosticSourceKind::ClickHouseOperational, TelemetryRecord::Operational(row)) = (source_kind, record) else {
        return None;
    };
    let point = crate::telemetry::checked_observation(source, row).ok()?;
    Some(DiagnosticOriginalCondition::ClickHouse {
        incident: point.incident()?,
        subject: Some(point.incident_subject()?),
    })
}

pub(super) fn operational_point_is_consistent(
    scope: &DiagnosticScope,
    condition: &DiagnosticOriginalCondition,
) -> bool {
    let DiagnosticOriginalCondition::ClickHouse { incident, .. } = condition else { return false };
    meaning::matches_diagnostic_incident(
        &scope.target.clone().into(),
        &scope.partition.clone().into(),
        &scope.source,
        scope.measurement_scope,
        *incident,
    )
}

pub(super) fn qualifies_diagnostic_target(source: &CollectionDescription) -> bool {
    meaning::qualifies_diagnostic_target(
        &source.target.clone().into(),
        &source.partition.clone().into(),
        &source.source,
    )
}

pub(super) fn is_operational_snapshot(source: &CollectionDescription, dataset: SnapshotDataset) -> bool {
    dataset == SnapshotDataset::Operational
        && matches!(source.observation, SourceObservation::Snapshot { header: None, scope: None, .. })
        && source.target.engine() == crate::engine_ids::CLICKHOUSE
        && is_clickhouse_operational_source(&source.source)
}
