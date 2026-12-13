//! Scope native optimizer advice to the same database and retain association and visibility gaps.

use crate::telemetry::NativeDataset;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::MssqlDataset;

use super::{EngineFact, MssqlFact};
use crate::{
    Observation, ObservationBody,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_mssql::{
    catalog::missing_indexes::{MISSING_INDEX_CAPTURE_SOURCE, MissingIndexFrame},
    read_sources::catalog::MISSING_INDEXES,
};

fn bind_frame(frame: MissingIndexFrame) -> Result<FrozenObservation> {
    let source = MISSING_INDEXES.id;
    let local_database_writable = frame.local_database_writable();
    let records = frame
        .indexes
        .into_iter()
        .map(|index| {
            Ok(TelemetryRecord::Operational(Observation::sample(
                source,
                index.key()?,
                ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlMissingIndex(Box::new(index)))),
            )))
        })
        .collect::<Result<Vec<_>>>()?;
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::MissingIndexes)),
        records: u32::try_from(records.len()).map_err(|_| culprit_mssql::row::invalid_data())?,
        observed_from: frame.window.observed_from.into_string(),
        observed_until: frame.window.observed_until.into_string(),
        sources: vec![frame.coverage],
    };
    let observation = match local_database_writable {
        Some(writable) => SourceObservation::local_resource(snapshot, writable),
        None => SourceObservation::plain_snapshot(snapshot),
    };
    Ok(FrozenObservation {
        records,
        description: CollectionDescription {
            target: frame.target,
            partition: frame.partition,
            source: MISSING_INDEX_CAPTURE_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation,
        },
    })
}
pub fn bind_missing_index_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = MissingIndexFrame, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<MissingIndexFrame, SourceReadMetrics>>> {
    request.validate()?;
    request.subject.require_database()?;
    if request.selection
        != CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::MissingIndexes,
        )))
    {
        return Err(culprit_mssql::row::invalid_data());
    }
    FrozenSource::with_envelope(
        BoundFrozenReader::new(reader, |frame, _| bind_frame(frame)),
        request,
        super::STATE_RECORD_ENVELOPE,
    )
}
