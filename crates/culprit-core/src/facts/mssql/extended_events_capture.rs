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
            sources: vec![
                StateSourceCoverage::observed(NATIVE_FAILURES.id.into(), count, frame.complete_scope)
                    .with_unread_log(frame.unread),
            ],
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

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, coverage::UnreadLog};
    use culprit_protocol::{CollectionTarget, SourcePartition};

    #[test]
    fn failures_that_were_not_read_to_the_oldest_never_count_as_all_of_them() {
        for unread in [
            None,
            Some(UnreadLog::Before { time: "2026-10-11T12:00:00Z".into() }),
            Some(UnreadLog::NewestFile { file: "/log/events_1.xel".into(), bytes: 1 << 20 }),
        ] {
            let frame = ExtendedEventsFrame {
                target: CollectionTarget::Database(DatabaseIdentity::server(
                    culprit_mssql::ID,
                    "app",
                    "fixture.invalid",
                    1433,
                    None,
                )),
                partition: SourcePartition::Target,
                observed_from: "2026-10-11T12:01:00Z".into(),
                observed_until: "2026-10-11T12:01:01Z".into(),
                complete_scope: true,
                unread: unread.clone(),
                observations: Vec::new(),
            };
            let bound = bind_extended_events(frame).unwrap();
            let [source] = bound.description.observation.snapshot().unwrap().sources.as_slice() else {
                panic!("one source")
            };
            assert!(source.is_valid());
            assert_eq!(source.fully_observed(), unread.is_none());
            assert_eq!(source.unread_log, unread);
        }
    }
}
