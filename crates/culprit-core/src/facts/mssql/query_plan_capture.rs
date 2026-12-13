//! Publish the observations and independent source coverage of a native query-plan snapshot.

use super::{bind_cache_summary, bind_tuning_row};
use crate::telemetry::NativeDataset;
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_mssql::query_store::snapshot::{QueryPlanFrame, QueryPlanPoint, QueryPlanRows};
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;

fn bind_frame(frame: QueryPlanFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
    let (point, records) = match frame.rows {
        QueryPlanRows::Tuning(rows) => (QueryPlanPoint::Tuning, rows.into_iter().map(bind_tuning_row).collect()),
        QueryPlanRows::CacheSummary(summary) => {
            (QueryPlanPoint::CacheSummary, summary.as_ref().map(bind_cache_summary).unwrap_or_default())
        }
    };
    let dataset = SnapshotDataset::Native(NativeDataset::Mssql(point.dataset()));
    if request.selection != CollectionSelection::plain_snapshot(dataset) {
        return Err(culprit_mssql::row::invalid_data());
    }
    let snapshot = StateSnapshotDescription {
        dataset,
        records: u32::try_from(records.len()).map_err(|_| culprit_mssql::row::invalid_data())?,
        observed_from: frame.window.observed_from.into_string(),
        observed_until: frame.window.observed_until.into_string(),
        sources: frame.sources,
    };
    Ok(FrozenObservation {
        records,
        description: CollectionDescription {
            target: frame.target,
            partition: frame.partition,
            source: point.name().into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(snapshot),
        },
    })
}

pub fn bind_query_plan_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = QueryPlanFrame, Work = SourceReadMetrics>>,
    point: QueryPlanPoint,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<QueryPlanFrame, SourceReadMetrics>>> {
    request.validate()?;
    request.subject.require_database()?;
    if request.selection
        != CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(point.dataset())))
    {
        return Err(culprit_mssql::row::invalid_data());
    }
    FrozenSource::with_envelope(BoundFrozenReader::new(reader, bind_frame), request, super::STATE_RECORD_ENVELOPE)
}
