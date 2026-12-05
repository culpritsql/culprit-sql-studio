//! ClickHouse original diagnostic conditions and input qualification.
use super::*;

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
    match (&scope.target, &scope.partition) {
        (CollectionTarget::Shared(node), SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) }) => {
            node == member
                && node.engine == crate::engine_ids::CLICKHOUSE
                && node.kind == SharedResourceKind::Node
                && scope.source == CLICKHOUSE_NODE_SOURCE
                && scope.measurement_scope == crate::MeasurementScope::Node
                && matches!(condition, DiagnosticOriginalCondition::ClickHouse { incident, .. } if incident.is_shared_node())
        }
        (CollectionTarget::Database(db), SourcePartition::Target) => {
            db.engine == crate::engine_ids::CLICKHOUSE
                && matches!(condition, DiagnosticOriginalCondition::ClickHouse { incident, .. } if !incident.is_shared_node())
                && db.incarnation.is_some()
                && scope.measurement_scope == crate::MeasurementScope::Database
        }
        _ => false,
    }
}

pub(super) fn is_operational_snapshot(source: &CollectionDescription, dataset: SnapshotDataset) -> bool {
    dataset == SnapshotDataset::Operational
        && matches!(source.observation, SourceObservation::Snapshot { header: None, scope: None, .. })
        && source.target.engine() == crate::engine_ids::CLICKHOUSE
        && is_clickhouse_operational_source(&source.source)
}
