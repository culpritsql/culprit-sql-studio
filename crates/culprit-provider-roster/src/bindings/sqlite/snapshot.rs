//! Join the native facts of a finished file read to the snapshot of its scan.
use culprit_core::{Observation, ObservationBody, Snapshot, SnapshotAcquisition, SnapshotNative, facts::EngineFact};
use culprit_model::error::Result;
use culprit_sqlite_knowledge::{ID, scan::SqliteAcquisition};

pub(crate) fn bind(input: SqliteAcquisition) -> Result<SnapshotAcquisition> {
    let (base, facts) = input.into_parts();
    let mut native = SnapshotNative::empty(ID);
    native.observations.extend(facts.into_iter().filter_map(|fact| {
        let (source, _) = fact.singleton_envelope()?;
        Some(Observation::database(source, ObservationBody::Engine(EngineFact::Sqlite(fact))))
    }));
    Snapshot::from_parts(base, native).map(SnapshotAcquisition::from)
}
