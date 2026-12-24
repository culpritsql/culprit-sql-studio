//! Bind a whole-cache-entry point to the exact statement selection that the installed reader observed.

use super::capture_binding::CaptureBinding;
use crate::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

use super::{EngineFact, MssqlFact};
use crate::{Observation, ObservationBody, read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::{
    plan_cache::memory::{CacheEntryFrame, CacheEntryMemoryFocus},
    read_sources::query_store::CACHE_ENTRY_MEMORY,
};

fn cache_entry_focus(request: &CollectionRequest) -> Result<&CacheEntryMemoryFocus> {
    let super::MssqlFact::CacheEntryMemorySelection(focus) =
        super::selected_snapshot::selected_target(request, MssqlDataset::CacheEntryMemory)?
    else {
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
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CacheEntryMemory)),
        observed_from: frame.at.clone(),
        observed_until: frame.at,
        records: count,
        sources: vec![CacheEntryFrame::observed_coverage(count)],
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
impl CaptureBinding for CacheEntryMemoryFocus {
    type Frame = CacheEntryFrame;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        cache_entry_focus(request).cloned()
    }

    fn bind(frame: CacheEntryFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
        bind_frame(frame, request)
    }
}
