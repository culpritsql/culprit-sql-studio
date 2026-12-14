//! Publish the scope actually observed for the selected SQL Server replication families.

use culprit_mssql::replication::MSSQL_REPLICATION_STATE_SOURCE;

use crate::{
    read_adapter::{FrozenBinding, FrozenObservation},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_mssql::{replication::ReplicationFrame, row::invalid_data};
pub fn bind_replication_frame(frame: ReplicationFrame) -> Result<FrozenObservation> {
    let context = frame.context;
    let records = frame.rows.into_iter().map(|row| TelemetryRecord::Replication(row.into())).collect::<Vec<_>>();
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Replication,
        observed_from: context.observed_from,
        observed_until: context.observed_until,
        records: records.len() as u32,
        sources: frame.sources,
    };
    let observation = match frame.scope {
        Some(scope) => SourceObservation::engine_snapshot(
            snapshot,
            super::MssqlFact::MssqlReplicationScope {
                scope: Box::new(scope),
                database_writable: context.database_writable.ok_or_else(invalid_data)?,
            },
        ),
        None => SourceObservation::plain_snapshot(snapshot),
    };
    let description = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: MSSQL_REPLICATION_STATE_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation,
    };
    Ok(FrozenObservation { description, records })
}
pub fn prepare_replication_capture(request: &CollectionRequest) -> Result<FrozenBinding<ReplicationFrame>> {
    request.validate()?;
    request.subject.require_database()?;
    if request.selection != CollectionSelection::plain_snapshot(SnapshotDataset::Replication) {
        return Err(invalid_data());
    }
    Ok(FrozenBinding::new(request.clone(), |frame, _| bind_replication_frame(frame)))
}
