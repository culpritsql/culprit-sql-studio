//! Attach original SQL Extended Events and their coverage to the selected archive.
use crate::{
    Observation, Result,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_mssql::{
    native_failures::extended_events::ExtendedEventsFrame, read_sources::native_failures::NATIVE_FAILURES,
    row::invalid_data,
};

pub fn bind_extended_events(frame: ExtendedEventsFrame) -> Result<FrozenObservation> {
    let source = match &frame.target {
        CollectionTarget::Database(_) => MSSQL_DATABASE_EVENTS_SOURCE,
        CollectionTarget::Shared(_) => MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE,
        _ => return Err(invalid_data()),
    };
    let count = frame.observations.len() as u32;
    let description = CollectionDescription {
        partition: frame.partition,
        target: frame.target,
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::NativeFailures,
            observed_from: frame.observed_from,
            observed_until: frame.observed_until,
            records: count,
            sources: vec![StateSourceCoverage::observed(NATIVE_FAILURES.id.into(), count, frame.complete_scope)],
        }),
    };
    let records = frame
        .observations
        .into_iter()
        .map(|row| {
            Ok(TelemetryRecord::Operational(Observation::engine_sample(
                NATIVE_FAILURES.id,
                row.key()?,
                super::EngineFact::Mssql(super::MssqlFact::MssqlExtendedEvent(Box::new(row))),
            )))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(FrozenObservation { description, records })
}

pub fn bind_extended_events_capture<W: Send + 'static>(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = ExtendedEventsFrame, Work = W>>,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> Result<FrozenSource<BoundFrozenReader<ExtendedEventsFrame, W>>> {
    if request.selection != CollectionSelection::plain_snapshot(SnapshotDataset::NativeFailures) {
        return Err(invalid_data());
    }
    FrozenSource::new(
        BoundFrozenReader::new(
            reader,
            |frame, request| {
                let capture = bind_extended_events(frame)?;
                capture
                    .description
                    .matches_request(request)
                    .map_err(|error| invalid_data().with_diagnostic_from(&error))?;
                Ok(capture)
            },
            work,
        ),
        request,
    )
}
