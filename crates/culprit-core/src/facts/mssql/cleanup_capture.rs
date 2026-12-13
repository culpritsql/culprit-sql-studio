//! Bind the independent SQL Server cleanup sources to their retained record keys.
use crate::{Observation, ObservationBody, source_id, telemetry::CleanupSnapshot};
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql::{
    cleanup::capture::{
        CLEANUP_CAPTURE_SOURCE, CLEANUP_HORIZON_OBSERVATION_KEY, CleanupSample,
        PERSISTENT_VERSION_STORE_OBSERVATION_KEY,
    },
    operations::{persistent_versions::MssqlPersistentVersionStore, transactions::MssqlCleanupHorizon},
};

pub fn bind_cleanup_horizon(sample: MssqlCleanupHorizon) -> Observation {
    Observation::sample(
        source_id::OPEN_TRANSACTIONS,
        CLEANUP_HORIZON_OBSERVATION_KEY,
        ObservationBody::Engine(super::MssqlFact::MssqlCleanupHorizon(sample).into()),
    )
}
pub fn bind_persistent_versions(sample: MssqlPersistentVersionStore) -> Observation {
    Observation::sample(
        source_id::PERSISTENT_VERSION_STORE,
        PERSISTENT_VERSION_STORE_OBSERVATION_KEY,
        ObservationBody::Engine(super::MssqlFact::MssqlPersistentVersionStore(Box::new(sample)).into()),
    )
}
pub fn bind_version_store(sample: culprit_model::native_counters::NativeCounterSample) -> Observation {
    Observation::sample(source_id::VERSION_STORE, sample.key.clone(), ObservationBody::CounterSample(sample))
}
pub(super) fn bind_sample<T>(sample: CleanupSample<T>, bind: fn(T) -> Observation) -> CleanupSnapshot {
    let observation = bind(sample.value);
    CleanupSnapshot {
        source: observation.source.to_string(),
        observed_from: sample.observed_from,
        observed_until: sample.observed_until,
        observations: vec![observation],
    }
}

pub fn bind_cleanup_row(row: culprit_mssql::cleanup::capture::CleanupRow) -> Observation {
    use culprit_mssql::cleanup::capture::CleanupRow;
    match row {
        CleanupRow::Horizon(sample) => bind_cleanup_horizon(sample),
        CleanupRow::Tempdb(sample) => bind_version_store(sample),
        CleanupRow::Persistent(sample) => bind_persistent_versions(*sample),
    }
}

use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::{CollectionRequest, CollectionSelection, SnapshotDataset},
};
use culprit_model::error::Result;
use culprit_mssql::cleanup::capture::CleanupRead;

pub fn require_cleanup_selection(request: &CollectionRequest) -> Result<()> {
    request.validate()?;
    request.subject.require_database()?;
    if request.selection != CollectionSelection::plain_snapshot(SnapshotDataset::Cleanup) {
        return Err(culprit_mssql::row::invalid_data());
    }
    Ok(())
}
pub fn bind_cleanup_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = CleanupRead, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<CleanupRead, SourceReadMetrics>>> {
    require_cleanup_selection(request)?;
    FrozenSource::new(BoundFrozenReader::new(reader, |read, _| bind_cleanup(read)), request)
}
fn bind_cleanup(read: CleanupRead) -> Result<FrozenObservation> {
    use crate::telemetry::*;
    use culprit_model::time::SourceContinuity;
    use culprit_protocol::SourcePartition;
    let context = read.context;
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Cleanup,
        observed_from: context.observed_from,
        observed_until: context.observed_until,
        records: read.observations.len().try_into().map_err(|_| culprit_mssql::row::invalid_data())?,
        sources: read.sources,
    };
    let observation = if context.partition == SourcePartition::Target {
        SourceObservation::plain_snapshot(snapshot)
    } else {
        SourceObservation::local_resource(
            snapshot,
            context.database_writable.ok_or_else(culprit_mssql::row::invalid_data)?,
        )
    };
    let description = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: CLEANUP_CAPTURE_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation,
    };
    let records = read.observations.into_iter().map(bind_cleanup_row).map(TelemetryRecord::Operational).collect();
    Ok(FrozenObservation { description, records })
}
