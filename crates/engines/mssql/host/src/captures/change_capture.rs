//! Attach the selected SQL log capture family to the confirmed original database epoch.

use super::capture_binding::{CaptureBinding, requested};
use culprit_core::telemetry::NativeDataset;
use culprit_mssql::operations::change_capture::ChangeCaptureSource;

use culprit_core::{Observation, read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_mssql::operations::change_capture::{ChangeCaptureFrame, ChangeCaptureRecord, MssqlChangeCaptureFamily};
impl CaptureBinding for MssqlChangeCaptureFamily {
    type Frame = ChangeCaptureFrame;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        request.subject.require_database()?;
        requested(request, [Self::Cdc, Self::ChangeFeed], ChangeCaptureSource::dataset)
    }

    fn bind(frame: ChangeCaptureFrame, _: &CollectionRequest) -> Result<FrozenObservation> {
        bind_frame(frame)
    }
}
fn bind_frame(frame: ChangeCaptureFrame) -> Result<FrozenObservation> {
    let records = frame
        .records
        .into_iter()
        .map(|point| {
            let (source, key, fact) = match point {
                ChangeCaptureRecord::Cdc(row) => (row.source(), row.key()?, super::MssqlFact::MssqlCdc(Box::new(row))),
                ChangeCaptureRecord::ChangeFeed(row) => {
                    (row.source(), row.key()?, super::MssqlFact::MssqlChangeFeed(Box::new(row)))
                }
            };
            Ok(TelemetryRecord::Operational(Observation::engine_sample(source, key, super::EngineFact::Mssql(fact))))
        })
        .collect::<Result<Vec<_>>>()?;
    let description = CollectionDescription::of_read(
        frame.context.target,
        frame.context.partition,
        frame.family.source(),
        SourceObservation::plain_snapshot(StateSnapshotDescription::of_rows(
            SnapshotDataset::Native(NativeDataset::Mssql(frame.family.dataset())),
            [frame.context.observed_from, frame.context.observed_until],
            records.len(),
            frame.sources,
        )?),
    );
    Ok(FrozenObservation { description, records })
}
