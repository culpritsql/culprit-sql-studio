//! Attach the selected SQL log capture family to the confirmed original database epoch.

use crate::telemetry::NativeDataset;
use culprit_mssql::operations::change_capture::ChangeCaptureSource;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;

use crate::{
    Observation,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_mssql::{
    operations::change_capture::{ChangeCaptureFrame, ChangeCaptureRecord, MssqlChangeCaptureFamily},
    row::invalid_data,
};
pub fn bind_change_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = ChangeCaptureFrame, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
    family: MssqlChangeCaptureFamily,
) -> Result<FrozenSource<BoundFrozenReader<ChangeCaptureFrame, SourceReadMetrics>>> {
    request.subject.require_database()?;
    if request.selection
        != CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(family.dataset())))
    {
        return Err(invalid_data());
    }
    FrozenSource::new(BoundFrozenReader::new(reader, bind_frame), request)
}
fn bind_frame(frame: ChangeCaptureFrame, _: &CollectionRequest) -> Result<FrozenObservation> {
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
    let description = CollectionDescription {
        target: frame.context.target,
        partition: frame.context.partition,
        source: frame.family.source().into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(frame.family.dataset())),
            observed_from: frame.context.observed_from,
            observed_until: frame.context.observed_until,
            records: records.len().try_into().map_err(|_| invalid_data())?,
            sources: frame.sources,
        }),
    };
    Ok(FrozenObservation { description, records })
}
