//! Bind the independent SQL Server cleanup sources to their retained record keys.
use culprit_core::{Observation, ObservationBody, source_id};
use culprit_mssql::{
    cleanup::capture::{
        CLEANUP_CAPTURE_SOURCE, CLEANUP_HORIZON_OBSERVATION_KEY, PERSISTENT_VERSION_STORE_OBSERVATION_KEY,
    },
    operations::{persistent_versions::MssqlPersistentVersionStore, transactions::MssqlCleanupHorizon},
};

pub(crate) fn bind_cleanup_horizon(sample: MssqlCleanupHorizon) -> Observation {
    Observation::sample(
        source_id::OPEN_TRANSACTIONS,
        CLEANUP_HORIZON_OBSERVATION_KEY,
        ObservationBody::Engine(super::MssqlFact::MssqlCleanupHorizon(sample).into()),
    )
}
pub(crate) fn bind_persistent_versions(sample: MssqlPersistentVersionStore) -> Observation {
    Observation::sample(
        culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id,
        PERSISTENT_VERSION_STORE_OBSERVATION_KEY,
        ObservationBody::Engine(super::MssqlFact::MssqlPersistentVersionStore(Box::new(sample)).into()),
    )
}
fn bind_version_store(sample: culprit_model::native_counters::NativeCounterSample) -> Observation {
    Observation::sample(
        culprit_mssql::read_sources::resources::VERSION_STORE.id,
        sample.key.clone(),
        ObservationBody::CounterSample(sample),
    )
}

pub(super) fn bind_cleanup_row(row: culprit_mssql::cleanup::capture::CleanupRow) -> Observation {
    use culprit_mssql::cleanup::capture::CleanupRow;
    match row {
        CleanupRow::Horizon(sample) => bind_cleanup_horizon(sample),
        CleanupRow::Tempdb(sample) => bind_version_store(sample),
        CleanupRow::Persistent(sample) => bind_persistent_versions(*sample),
    }
}

use super::capture_binding::{CaptureBinding, require_snapshot};
use culprit_core::{
    read_adapter::FrozenObservation,
    telemetry::{CollectionRequest, SnapshotDataset},
};
use culprit_model::error::Result;
use culprit_mssql::{cleanup::capture::CleanupRead, operations::reads::cleanup::CleanupRequest};

impl CaptureBinding for CleanupRequest {
    type Frame = CleanupRead;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        request.subject.require_database()?;
        require_snapshot(request, SnapshotDataset::Cleanup)?;
        Ok(Self)
    }

    fn bind(read: CleanupRead, _: &CollectionRequest) -> Result<FrozenObservation> {
        bind_cleanup(read)
    }
}

fn bind_cleanup(read: CleanupRead) -> Result<FrozenObservation> {
    use culprit_core::telemetry::*;
    use culprit_protocol::SourcePartition;
    let context = read.context;
    let snapshot = StateSnapshotDescription::of_rows(
        SnapshotDataset::Cleanup,
        [context.observed_from, context.observed_until],
        read.observations.len(),
        read.sources,
    )?;
    let observation = if context.partition == SourcePartition::Target {
        SourceObservation::plain_snapshot(snapshot)
    } else {
        SourceObservation::local_resource(
            snapshot,
            context.database_writable.ok_or_else(culprit_mssql::row::invalid_data)?,
        )
    };
    let description =
        CollectionDescription::of_read(context.target, context.partition, CLEANUP_CAPTURE_SOURCE, observation);
    let records = read.observations.into_iter().map(bind_cleanup_row).map(TelemetryRecord::Operational).collect();
    Ok(FrozenObservation { description, records })
}
