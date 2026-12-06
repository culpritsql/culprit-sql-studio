//! Scope native optimizer advice to the same database and retain association and visibility gaps.
use super::{EngineFact, MssqlFact};
use crate::{
    Observation, ObservationBody, Result,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_mssql::{catalog::missing_indexes::MissingIndexFrame, read_sources::catalog::MISSING_INDEXES};

fn bind_frame(frame: MissingIndexFrame) -> Result<FrozenObservation> {
    let source = MISSING_INDEXES.id;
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
        dataset: SnapshotDataset::Mssql(MssqlDataset::MissingIndexes),
        records: u32::try_from(records.len()).map_err(|_| culprit_mssql::row::invalid_data())?,
        observed_from: frame.window.observed_from,
        observed_until: frame.window.observed_until,
        sources: vec![frame.coverage],
    };
    let observation = if frame.local {
        SourceObservation::local_resource(snapshot, true)
    } else {
        SourceObservation::plain_snapshot(snapshot)
    };
    Ok(FrozenObservation {
        records,
        description: CollectionDescription {
            target: frame.target,
            partition: frame.partition,
            source: "missing-index-state".into(),
            continuity: SourceContinuity::Unverified,
            observation,
        },
    })
}
pub fn bind_missing_index_capture<W: Send + 'static>(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = MissingIndexFrame, Work = W>>,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> Result<FrozenSource<BoundFrozenReader<MissingIndexFrame, W>>> {
    request.validate()?;
    request.subject.require_database()?;
    if request.selection != CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::MissingIndexes)) {
        return Err(culprit_mssql::row::invalid_data());
    }
    FrozenSource::with_envelope(
        BoundFrozenReader::new(reader, |frame, _| bind_frame(frame), work),
        request,
        super::STATE_RECORD_ENVELOPE,
    )
}
