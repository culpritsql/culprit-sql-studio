//! Frame the original SQL Server waits or memory failures with their selected scope and native coverage.

use crate::telemetry::NativeDataset;
use crate::{
    Observation,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_mssql::resources::counter_capture::{CounterFrame, CounterRead, CounterRows};
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;

pub fn bind_counter_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = CounterFrame, Work = SourceReadMetrics>>,
    point: CounterRead,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<CounterFrame, SourceReadMetrics>>> {
    request.validate()?;
    if request.selection
        != CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(point.dataset())))
    {
        return Err(culprit_mssql::row::invalid_data());
    }
    FrozenSource::with_envelope(BoundFrozenReader::new(reader, bind_frame), request, super::STATE_RECORD_ENVELOPE)
}
fn bind_frame(frame: CounterFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
    let TelemetryCollection::Snapshot(dataset @ SnapshotDataset::Native(NativeDataset::Mssql(mssql_dataset))) =
        request.collection()
    else {
        return Err(culprit_mssql::row::invalid_data());
    };
    let source = frame.capture_source(mssql_dataset).ok_or_else(culprit_mssql::row::invalid_data)?;
    let records = match frame.rows {
        None => vec![],
        Some(CounterRows::Waits(rows)) => {
            rows.into_iter().map(|sample| TelemetryRecord::WaitCounter(sample.into())).collect()
        }
        Some(CounterRows::MemoryFailures(rows)) => rows
            .into_iter()
            .map(|fact| {
                Ok(TelemetryRecord::Operational(Observation::engine_sample(
                    culprit_mssql::read_sources::resources::MEMORY_FAILURES.id,
                    fact.key()?,
                    super::MssqlFact::MssqlOutOfMemory(Box::new(fact)).into(),
                )))
            })
            .collect::<Result<Vec<_>>>()?,
    };
    let snapshot = StateSnapshotDescription {
        dataset,
        observed_from: frame.context.observed_from,
        observed_until: frame.context.observed_until,
        records: records.len().try_into().map_err(|_| culprit_mssql::row::invalid_data())?,
        sources: vec![frame.coverage],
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
    mssql_pool_current_authority(&description)?;
    Ok(FrozenObservation { records, description })
}
