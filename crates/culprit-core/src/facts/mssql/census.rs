//! Bind the settled SQL Server census at the native host.
use crate::{
    Result,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_mssql::activity::MssqlActivityPoint;
use culprit_protocol::activity::ActivityFrame;

pub fn bind_census_description(
    context: &NativeReadContext,
    snapshot: ActivitySnapshotDescription,
) -> CollectionDescription {
    CollectionDescription {
        target: context.target.clone(),
        partition: context.partition.clone(),
        source: crate::source_id::SESSIONS.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(snapshot),
    }
}

pub fn bind_census(frame: ActivityFrame<MssqlActivityPoint>) -> Result<FrozenObservation> {
    let description = bind_census_description(&frame.context, frame.snapshot);
    if description.activity_read_context()? != frame.context {
        return Err(CollectionStop::InvalidPage.error());
    }
    let records = frame.rows.into_iter().map(super::bind_activity_point).map(TelemetryRecord::from).collect();
    Ok(FrozenObservation { description, records })
}

pub fn require_census_selection(request: &CollectionRequest) -> Result<()> {
    request.validate()?;
    if request.selection != CollectionSelection::plain_activity() {
        return Err(culprit_mssql::row::invalid_data());
    }
    Ok(())
}

pub fn bind_census_capture<W: Send + 'static>(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = ActivityFrame<MssqlActivityPoint>, Work = W>>,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> Result<FrozenSource<BoundFrozenReader<ActivityFrame<MssqlActivityPoint>, W>>> {
    require_census_selection(request)?;
    FrozenSource::new(BoundFrozenReader::new(reader, |frame, _| bind_census(frame), work), request)
}
