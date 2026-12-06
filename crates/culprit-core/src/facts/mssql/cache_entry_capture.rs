//! Bind a whole-cache-entry point to the exact statement selection that the installed reader observed.
use super::{EngineFact, MssqlFact};
use crate::{
    Observation, ObservationBody, Result,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_mssql::{
    plan_cache::memory::{CacheEntryFrame, CacheEntryMemoryFocus},
    read_sources::query_store::CACHE_ENTRY_MEMORY,
};

pub fn cache_entry_focus(request: &CollectionRequest) -> Result<&CacheEntryMemoryFocus> {
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::Mssql(MssqlDataset::CacheEntryMemory),
        source: None,
        focus: None,
        target: Some(target),
        partition: None,
    } = &request.selection
    else {
        return Err(culprit_mssql::row::invalid_data());
    };
    let EngineFact::Mssql(MssqlFact::CacheEntryMemorySelection(focus)) = target.as_ref() else {
        return Err(culprit_mssql::row::invalid_data());
    };
    if !focus.is_valid() {
        return Err(culprit_mssql::row::invalid_data());
    }
    Ok(focus)
}
fn bind_frame(frame: CacheEntryFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
    if cache_entry_focus(request)? != &frame.focus {
        return Err(CollectionStop::SourceChanged.error());
    }
    let source = CACHE_ENTRY_MEMORY.id;
    let records = frame
        .entries
        .into_iter()
        .map(|entry| {
            Ok(TelemetryRecord::Operational(Observation::sample(
                source,
                entry.key()?,
                ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCacheEntryMemory(Box::new(entry)))),
            )))
        })
        .collect::<Result<Vec<_>>>()?;
    let count = u32::try_from(records.len()).map_err(|_| culprit_mssql::row::invalid_data())?;
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Mssql(MssqlDataset::CacheEntryMemory),
        observed_from: frame.at.clone(),
        observed_until: frame.at,
        records: count,
        sources: vec![StateSourceCoverage::observed(source.into(), count, false)],
    };
    Ok(FrozenObservation {
        records,
        description: CollectionDescription {
            target: frame.target,
            partition: frame.partition,
            source: source.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::engine_snapshot(
                snapshot,
                MssqlFact::CacheEntryMemoryScope { focus: Box::new(frame.focus) },
            ),
        },
    })
}
pub fn bind_cache_entry_capture<W: Send + 'static>(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = CacheEntryFrame, Work = W>>,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> Result<FrozenSource<BoundFrozenReader<CacheEntryFrame, W>>> {
    cache_entry_focus(request)?;
    FrozenSource::new(BoundFrozenReader::new(reader, bind_frame, work), request)
}
