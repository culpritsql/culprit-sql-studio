//! An original activity capture uses the same population and receipt proof as its reopened frame.
use crate::read_adapter::FrozenObservation;
use crate::telemetry::{
    ActivityFrameEvidence, ActivityObservation, CollectionDescription, CollectionRequest, SourceObservation,
    TelemetryRecord,
};
use culprit_model::{EngineId, Result, SourceContinuity, error_detail::CollectionStop};
use culprit_protocol::{NativeReadContext, activity::ActivityFrame};

impl CollectionDescription {
    pub(crate) fn held_activity(
        context: &NativeReadContext,
        source: impl Into<String>,
        observation: SourceObservation,
    ) -> Self {
        Self {
            target: context.target.clone(),
            partition: context.partition.clone(),
            source: source.into(),
            continuity: SourceContinuity::Unverified,
            observation,
        }
    }
}

/// Everything that one poll saw. `bind` turns the engine's row into Core's.
pub fn activity_frame<Row>(
    frame: ActivityFrame<Row>,
    owner: EngineId,
    source: impl Into<String>,
    bind: fn(Row) -> ActivityObservation,
) -> Result<FrozenObservation> {
    let description =
        CollectionDescription::held_activity(&frame.context, source, SourceObservation::plain_activity(frame.snapshot));
    activity_rows(description, &frame.context, owner, frame.rows.into_iter().map(bind), None)
}

/// The sessions around one wait, for the request that asked about it.
pub fn blocking_frame(
    request: &CollectionRequest,
    context: NativeReadContext,
    owner: EngineId,
    source: &str,
    observation: SourceObservation,
    rows: impl Iterator<Item = ActivityObservation>,
) -> Result<FrozenObservation> {
    let description = CollectionDescription::held_activity(&context, source, observation);
    activity_rows(description, &context, owner, rows, Some(request))
}

fn activity_rows(
    description: CollectionDescription,
    context: &NativeReadContext,
    owner: EngineId,
    rows: impl Iterator<Item = ActivityObservation>,
    blocking_request: Option<&CollectionRequest>,
) -> Result<FrozenObservation> {
    if let Some(request) = blocking_request {
        description
            .matches_request(request)
            .map_err(|mismatch| CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch))?;
    }
    let rows: Vec<_> = rows.collect();
    let frame = ActivityFrameEvidence::from_native(&description, &rows, context, owner)?;
    if blocking_request.is_some() && !description.accepts_blocking_frame(&frame) {
        return Err(CollectionStop::InvalidPage.error());
    }
    let records = rows.into_iter().map(TelemetryRecord::from).collect();
    Ok(FrozenObservation { description, records })
}
