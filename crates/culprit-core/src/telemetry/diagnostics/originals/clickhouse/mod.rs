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
    let crate::ObservationBody::EngineId(crate::facts::EngineFact::Clickhouse(
        crate::facts::ClickhouseFact::Observation(point),
    )) = &row.body
    else {
        return None;
    };
    if !point.fits_source(source) || row.source != point.source_name() || row.key != point.identity().key().ok()? {
        return None;
    }
    Some(DiagnosticOriginalCondition::ClickHouse {
        incident: point.incident()?,
        subject: if clickhouse_groups_query_families(&source.source) { Some(point.incident_subject()?) } else { None },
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
        && (matches!(source.observation, SourceObservation::Snapshot { header: None, scope: None, .. })
            || (matches!(source.source.as_str(), "clickhouse-system-tables-v1" | "clickhouse-system-tables-v2")
                && matches!(
                    source.observation,
                    SourceObservation::Snapshot {
                        header: None,
                        scope: Some(crate::facts::EngineFact::Clickhouse(
                            crate::facts::ClickhouseFact::ClickHouseInvestigationScope { .. }
                        )),
                        ..
                    }
                )))
        && source.target.engine() == crate::engine_ids::CLICKHOUSE
        && is_clickhouse_operational_source(&source.source)
}
