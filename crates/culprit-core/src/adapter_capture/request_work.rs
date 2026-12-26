//! The work of one running request: attach the native read to the request it was asked for, then publish its receipt.
use crate::Observation;
use crate::read_adapter::FrozenObservation;
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, CurrentRequestWorkProfile, CurrentRequestWorkSnapshot,
    FocusedRequestResult, FocusedSnapshotHeader, SourceObservation, TelemetryRecord,
};
use culprit_model::{Result, SourceContinuity, error_detail::CollectionStop};
use culprit_protocol::{ObservedSourceId, request_work::FocusedRequestRead};

type BoundRequestRead = FocusedRequestRead<Observation, FocusedRequestResult>;

/// Refuses a read whose engine, source or rows don't belong together. `project` turns the engine's row into Core's.
pub fn current_work_snapshot<Row>(
    read: FocusedRequestRead<Row>,
    focus: Option<Box<ActivityRequestFocus>>,
    project: fn(Row, ObservedSourceId) -> Result<Observation>,
) -> Result<CurrentRequestWorkSnapshot> {
    let invalid = || CollectionStop::InvalidPage.error();
    let read = read.bind(focus, project)?;
    let snapshot = CurrentRequestWorkSnapshot {
        profile: CurrentRequestWorkProfile::of(&read.context.target.engine()).ok_or_else(invalid)?,
        source: read.coverage.source.clone(),
        context: read.context,
        coverage: read.coverage,
        result: read.outcome,
        observations: read.observations,
    };
    snapshot.is_valid().then_some(snapshot).ok_or_else(invalid)
}

pub fn current_work_frame(snapshot: CurrentRequestWorkSnapshot) -> FrozenObservation {
    let CurrentRequestWorkSnapshot { profile, source, context, coverage, result, observations } = snapshot;
    frame(source, Some(profile), FocusedRequestRead { context, coverage, outcome: result, observations })
}

/// Other work of a request, such as maintenance. One route can read a different native source for each command, so
/// `source` names the route.
pub fn request_frame(source: impl Into<String>, read: BoundRequestRead) -> FrozenObservation {
    frame(source.into(), None, read)
}

fn frame(source: String, profile: Option<CurrentRequestWorkProfile>, read: BoundRequestRead) -> FrozenObservation {
    let header = FocusedSnapshotHeader { profile, result: Box::new(read.outcome) };
    let description = CollectionDescription {
        target: read.context.target,
        partition: read.context.partition,
        source,
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::from_request_read(
            header,
            read.context.observed_from,
            read.context.observed_until,
            read.coverage,
        ),
    };
    let records = read.observations.into_iter().map(TelemetryRecord::Operational).collect();
    FrozenObservation { description, records }
}
