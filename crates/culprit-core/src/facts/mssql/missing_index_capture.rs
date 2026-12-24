//! Scope native optimizer advice to the same database and retain association and visibility gaps.

use crate::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

use super::capture_binding::{CaptureBinding, require_snapshot};
use super::{EngineFact, MssqlFact};
use crate::{Observation, ObservationBody, read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_mssql::{
    catalog::{
        missing_indexes::{MISSING_INDEX_CAPTURE_SOURCE, MissingIndexFrame},
        reads::missing_indexes::capture::MissingIndexesRequest,
    },
    read_sources::catalog::MISSING_INDEXES,
};

const DATASET: SnapshotDataset = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::MissingIndexes));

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
        dataset: DATASET,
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
impl CaptureBinding for MissingIndexesRequest {
    type Frame = MissingIndexFrame;
    const ENVELOPE_BYTES: Option<usize> = Some(super::STATE_RECORD_ENVELOPE_BYTES);

    fn admit(request: &CollectionRequest) -> Result<Self> {
        request.subject.require_database()?;
        require_snapshot(request, DATASET)?;
        Ok(Self)
    }

    fn bind(frame: MissingIndexFrame, _: &CollectionRequest) -> Result<FrozenObservation> {
        bind_frame(frame)
    }
}
