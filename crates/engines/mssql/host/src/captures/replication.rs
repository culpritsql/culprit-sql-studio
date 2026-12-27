//! Publish the scope actually observed for the selected SQL Server replication families.

use super::capture_binding::{CaptureBinding, require_snapshot};
use culprit_mssql::replication::MSSQL_REPLICATION_STATE_SOURCE;
use culprit_mssql::replication::reads::capture::ReplicationRequest;

use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_mssql::{
    replication::{ReplicationFrame, samples::ReplicationPoint},
    row::invalid_data,
};

pub(crate) fn bind_replica(point: ReplicationPoint) -> ReplicationObservation {
    ReplicationObservation {
        source: point.source,
        fact: ReplicationFact::Engine(super::MssqlFact::from(point.fact).into()),
    }
}

pub(crate) fn bind_replication_frame(frame: ReplicationFrame) -> Result<FrozenObservation> {
    let context = frame.context;
    let records = frame.rows.into_iter().map(|row| TelemetryRecord::Replication(bind_replica(row))).collect::<Vec<_>>();
    let snapshot = StateSnapshotDescription::of_rows(
        SnapshotDataset::Replication,
        [context.observed_from, context.observed_until],
        records.len(),
        frame.sources,
    )?;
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
    let description =
        CollectionDescription::of_read(context.target, context.partition, MSSQL_REPLICATION_STATE_SOURCE, observation);
    Ok(FrozenObservation { description, records })
}
impl CaptureBinding for ReplicationRequest {
    type Frame = ReplicationFrame;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        request.subject.require_database()?;
        require_snapshot(request, SnapshotDataset::Replication)?;
        Ok(Self)
    }

    fn bind(frame: ReplicationFrame, _: &CollectionRequest) -> Result<FrozenObservation> {
        bind_replication_frame(frame)
    }
}
