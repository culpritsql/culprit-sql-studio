//! Bind the independent SQL Server cleanup sources to their retained record keys.
use crate::{Observation, ObservationBody, source_id, telemetry::CleanupSnapshot};
use culprit_mssql::{
    cleanup::capture::CleanupSample,
    operations::{persistent_versions::MssqlPersistentVersionStore, transactions::MssqlCleanupHorizon},
};

pub fn bind_cleanup_horizon(sample: MssqlCleanupHorizon) -> Observation {
    Observation::sample(
        source_id::OPEN_TRANSACTIONS,
        "oldest-cleanup-transaction",
        ObservationBody::Engine(super::MssqlFact::MssqlCleanupHorizon(sample).into()),
    )
}
pub fn bind_persistent_versions(sample: MssqlPersistentVersionStore) -> Observation {
    Observation::sample(
        source_id::PERSISTENT_VERSION_STORE,
        "persistent-version-store",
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
