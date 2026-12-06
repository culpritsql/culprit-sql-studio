//! Frame the original SQL Server waits or memory failures with their selected scope and native coverage.
use crate::{
    Observation, Result,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_mssql::resources::{
    counter_capture::{CounterFrame, CounterRead, CounterRows},
    pool::MSSQL_POOL_CURRENT_SOURCE,
};

pub fn bind_counter_capture<W: Send + 'static>(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = CounterFrame, Work = W>>,
    point: CounterRead,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> Result<FrozenSource<BoundFrozenReader<CounterFrame, W>>> {
    request.validate()?;
    if request.selection != CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(point.dataset())) {
        return Err(culprit_mssql::row::invalid_data());
    }
    FrozenSource::with_envelope(BoundFrozenReader::new(reader, bind_frame, work), request, super::STATE_RECORD_ENVELOPE)
}
fn bind_frame(frame: CounterFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
    let dataset = match request.collection() {
        TelemetryCollection::Snapshot(dataset) => dataset,
        _ => return Err(culprit_mssql::row::invalid_data()),
    };
    let source = match (dataset, &frame.pool, &frame.context.target) {
        (SnapshotDataset::Mssql(MssqlDataset::WaitCounters), Some(_), CollectionTarget::Shared(_)) => {
            MSSQL_POOL_CURRENT_SOURCE
        }
        (SnapshotDataset::Mssql(MssqlDataset::WaitCounters), None, CollectionTarget::Shared(_)) => {
            "shared-wait-counter-state"
        }
        (SnapshotDataset::Mssql(MssqlDataset::WaitCounters), None, CollectionTarget::Database(_)) => {
            "wait-counter-state"
        }
        (SnapshotDataset::Mssql(MssqlDataset::MemoryFailures), None, CollectionTarget::Shared(_)) => {
            "shared-memory-failure-state"
        }
        _ => return Err(culprit_mssql::row::invalid_data()),
    };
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
