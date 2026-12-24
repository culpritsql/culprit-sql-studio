//! Attach original SQL Extended Events and their coverage to the selected archive.

use super::capture_binding::{CaptureBinding, require_snapshot};
use crate::{Observation, read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::{coverage::StateSourceCoverage, time::SourceContinuity};
use culprit_mssql::native_failures::reads::NativeFailuresRequest;
use culprit_mssql::{
    native_failures::extended_events::ExtendedEventsFrame, read_sources::native_failures::NATIVE_FAILURES,
    row::invalid_data,
};

pub fn bind_extended_events(frame: ExtendedEventsFrame) -> Result<FrozenObservation> {
    let source = frame.source_id()?;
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

impl CaptureBinding for NativeFailuresRequest {
    type Frame = ExtendedEventsFrame;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        require_snapshot(request, SnapshotDataset::NativeFailures)?;
        Ok(Self)
    }

    fn bind(frame: ExtendedEventsFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
        let capture = bind_extended_events(frame)?;
        capture.description.matches_request(request).map_err(|error| invalid_data().with_diagnostic_from(&error))?;
        Ok(capture)
    }
}
