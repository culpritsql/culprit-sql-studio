//! Compose one native operational capture and validate the pool's original rows against its membership.

use culprit_mssql::resources::pool::MSSQL_POOL_OPERATIONAL_SOURCE;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;

use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_mssql::operations::current::OperationalFrame;

pub fn bind_operational_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = OperationalFrame, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<OperationalFrame, SourceReadMetrics>>> {
    request.validate()?;
    if request.selection != CollectionSelection::plain_snapshot(SnapshotDataset::Operational) {
        return Err(culprit_mssql::row::invalid_data());
    }
    FrozenSource::with_envelope(BoundFrozenReader::new(reader, bind_frame), request, super::STATE_RECORD_ENVELOPE)
}
fn bind_frame(frame: OperationalFrame, _: &CollectionRequest) -> Result<FrozenObservation> {
    let source = frame.capture_source();
    let mut observations = Vec::new();
    for batch in frame.batches {
        observations.extend(super::bind_operational_batch(batch)?);
    }
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        observed_from: frame.context.observed_from,
        observed_until: frame.context.observed_until,
        records: observations.len().try_into().map_err(|_| culprit_mssql::row::invalid_data())?,
        sources: frame.sources,
    };
    let observation = match frame.pool {
        Some(authority) => SourceObservation::engine_snapshot(
            snapshot,
            super::MssqlFact::MssqlPoolCurrentScope { authority: Box::new(authority) },
        ),
        None => SourceObservation::plain_snapshot(snapshot),
    };
    let description = CollectionDescription {
        target: frame.context.target,
        partition: frame.context.partition,
        source: source.into(),
        observation,
        continuity: SourceContinuity::Unverified,
    };
    if source == MSSQL_POOL_OPERATIONAL_SOURCE {
        let read = MssqlPoolOperationalRead { source: description, observations };
        if !read.is_valid() {
            return Err(culprit_mssql::row::invalid_data());
        }
        return Ok(FrozenObservation {
            records: read.observations.into_iter().map(TelemetryRecord::Operational).collect(),
            description: read.source,
        });
    }
    Ok(FrozenObservation { records: observations.into_iter().map(TelemetryRecord::Operational).collect(), description })
}
