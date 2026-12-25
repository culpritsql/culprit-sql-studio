use crate::{Observation, ObservationBody, SnapshotNative, facts::EngineFact};
use culprit_sqlite_knowledge::{ID, scan::SqliteAcquisition};

impl TryFrom<SqliteAcquisition> for crate::Snapshot {
    type Error = culprit_model::error::Error;

    fn try_from(input: SqliteAcquisition) -> culprit_model::error::Result<Self> {
        let (base, facts) = input.into_parts();
        let mut native = SnapshotNative::empty(ID);
        native.observations.extend(facts.into_iter().map(|fact| {
            let (source, _) = fact.singleton_envelope();
            Observation::database(source, ObservationBody::Engine(EngineFact::Sqlite(fact)))
        }));
        Self::from_parts(base, native)
    }
}
