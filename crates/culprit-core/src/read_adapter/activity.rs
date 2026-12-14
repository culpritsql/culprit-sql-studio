//! An original activity capture uses the same population and receipt proof as its reopened frame.
use super::FrozenObservation;
use crate::telemetry::{
    ActivityFrameEvidence, ActivityObservation, CollectionDescription, SourceObservation, TelemetryRecord,
};
use culprit_model::{EngineId, Result, SourceContinuity};
use culprit_protocol::{ActivitySnapshotDescription, NativeReadContext, activity::ActivityFrame};

impl CollectionDescription {
    pub(crate) fn plain_activity(
        context: &NativeReadContext,
        source: impl Into<String>,
        snapshot: ActivitySnapshotDescription,
    ) -> Self {
        Self {
            target: context.target.clone(),
            partition: context.partition.clone(),
            source: source.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_activity(snapshot),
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
        let description = CollectionDescription::plain_activity(&frame.context, source, frame.snapshot);
        let rows: Vec<_> = frame.rows.into_iter().map(bind).collect();
        ActivityFrameEvidence::from_native(&description, &rows, &frame.context, owner)?;
        let records = rows.into_iter().map(TelemetryRecord::from).collect();
        Ok(Self { description, records })
    }
}
