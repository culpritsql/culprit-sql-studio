use crate::{Observation, ObservationBody, SnapshotNative, facts::EngineFact};
use culprit_sqlite_knowledge::evidence::SqliteFact;
use culprit_sqlite_knowledge::{ID, reads::WAL_FILE, scan::SqliteAcquisition};

impl TryFrom<SqliteAcquisition> for crate::Snapshot {
    type Error = culprit_model::error::Error;

    fn try_from(input: SqliteAcquisition) -> culprit_model::error::Result<Self> {
        let (base, wal) = input.into_parts();
        let mut native = SnapshotNative::empty(ID);
        if let Some(health) = wal {
            native.observations.push(Observation::database(
                WAL_FILE,
                ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(Box::new(health)))),
            ));
        }
        Self::from_parts(base, native)
    }
}
