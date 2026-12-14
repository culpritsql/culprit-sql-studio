//! An original activity capture uses the same population and receipt proof as its reopened frame.
use super::FrozenObservation;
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

impl FrozenObservation {
    pub(crate) fn activity<Row>(
        frame: ActivityFrame<Row>,
        owner: EngineId,
        source: impl Into<String>,
        bind: fn(Row) -> ActivityObservation,
    ) -> Result<Self> {
        let description = CollectionDescription::held_activity(
            &frame.context,
            source,
            SourceObservation::plain_activity(frame.snapshot),
        );
        Self::activity_rows(description, &frame.context, owner, frame.rows.into_iter().map(bind), None)
    }

    pub(crate) fn blocking(
        request: &CollectionRequest,
        context: NativeReadContext,
        owner: EngineId,
        source: &str,
        observation: SourceObservation,
        rows: impl Iterator<Item = ActivityObservation>,
    ) -> Result<Self> {
        let description = CollectionDescription::held_activity(&context, source, observation);
        Self::activity_rows(description, &context, owner, rows, Some(request))
    }

    fn activity_rows(
        description: CollectionDescription,
        context: &NativeReadContext,
        owner: EngineId,
        rows: impl Iterator<Item = ActivityObservation>,
        blocking_request: Option<&CollectionRequest>,
    ) -> Result<Self> {
        if let Some(request) = blocking_request {
            description.require_frozen_request(request)?;
        }
        let rows: Vec<_> = rows.collect();
        let frame = ActivityFrameEvidence::from_native(&description, &rows, context, owner)?;
        if blocking_request.is_some() && !description.accepts_blocking_frame(&frame) {
            return Err(CollectionStop::InvalidPage.error());
        }
        let records = rows.into_iter().map(TelemetryRecord::from).collect();
        Ok(Self { description, records })
    }
}
