//! Native lock-resource points. Mode interpretation stays with the native type, not engine-name branches in views.
use crate::telemetry::*;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod mysql;

pub use culprit_mssql::activity::locks::{
    MssqlBlockingSessionPoint, MssqlLockTransaction, MssqlObjectLockAvailability, MssqlObjectLockBlocker,
    MssqlObjectLockMode, MssqlObjectLockPoint, MssqlObjectLockResource, MssqlObjectLockWaitEdge,
};
pub use culprit_postgres_knowledge::relation_locks::{PostgresLockBlocker, PostgresLockPoint};
pub use culprit_postgres_knowledge::secondary_recovery::{PostgresRelationLockMode, PostgresRelationLockTag};
pub use mysql::{
    MysqlMetadataLockAvailability, MysqlMetadataLockOrigin, MysqlMetadataLockPoint, MysqlMetadataLockResource,
    MysqlMetadataLockTicket, MysqlMetadataTransactionEvent,
};

pub use culprit_protocol::MAX_FOCUSED_LOCK_SNAPSHOT_ROWS;
pub use culprit_protocol::MAX_NATIVE_RELATION_LOCK_MODES;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum NativeLockEvidence {
    Postgres(Box<PostgresLockPoint>),
    MssqlBlockingSession(Box<MssqlBlockingSessionPoint>),
    MssqlObject(Box<MssqlObjectLockPoint>),
    MysqlMetadata(Box<MysqlMetadataLockPoint>),
}
impl NativeLockEvidence {
    fn admission_owner(&self) -> Option<crate::EngineId> {
        match self {
            Self::Postgres(_) => Some(crate::engines::admission_ids::POSTGRES),
            Self::MssqlBlockingSession(_) | Self::MssqlObject(_) => Some(crate::engines::admission_ids::MSSQL),
            Self::MysqlMetadata(_) => Some(crate::engines::admission_ids::MYSQL),
        }
    }

    pub fn is_valid_for(&self, key: &ActivityKey) -> bool {
        match self {
            Self::Postgres(point) => point.is_valid_for(key),
            Self::MssqlBlockingSession(point) => point.is_valid_for(key),
            Self::MssqlObject(point) => point.is_valid_for(key),
            Self::MysqlMetadata(point) => point.is_valid_for(key),
        }
    }
    pub fn is_valid_for_lock(&self, key: &ActivityKey, lock: &super::LockWait) -> bool {
        match self {
            Self::MssqlBlockingSession(point) => point.matches_lock(key, lock),
            Self::MssqlObject(point) => point.matches_lock(key, lock),
            Self::MysqlMetadata(point) => point.matches_lock_resource(key, lock.resource.as_deref()),
            Self::Postgres(point) => point.matches_lock_resource(key, lock.resource.as_deref(), lock.mode.as_deref()),
        }
    }
    pub fn accepts_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::MysqlMetadata(point) => {
                source.observation.metadata_lock_context().is_some_and(|(snapshot, _, context)| {
                    point.fits_activity_capture(
                        &source.target,
                        &context.request.focus.original.key,
                        &snapshot.observed_from,
                        &snapshot.observed_until,
                    )
                })
            }
            Self::MssqlObject(point) => {
                mssql_focus(source).is_some_and(|(focus, bounds)| point.fits_focus(focus, &bounds))
            }
            Self::MssqlBlockingSession(point) => {
                mssql_focus(source).is_some_and(|(_, bounds)| point.observed_within(&bounds))
            }
            Self::Postgres(point) => {
                source.target.engine() == crate::engine_ids::POSTGRES
                    && source.observation.focused_blocking_result().is_some()
                    && source.observation.activity().is_some_and(|snapshot| {
                        ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)
                            .is_some_and(|bounds| bounds.contains(&point.observed_at))
                    })
            }
        }
    }
}

fn mssql_focus(source: &CollectionDescription) -> Option<(&NativeIdentity, ObservationBounds)> {
    if source.target.engine() != culprit_mssql::ID {
        return None;
    }
    let (snapshot, result) = source.observation.focused_blocking_result()?;
    let bounds = ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)?;
    Some((&result.focus.statement_identity, bounds))
}

pub use culprit_protocol::activity::NativeRelationLockEdge;

impl culprit_protocol::activity::ActivityLock for NativeLockEvidence {
    fn is_valid_for_lock(&self, key: &ActivityKey, lock: &super::LockWait) -> bool {
        self.is_valid_for_lock(key, lock)
    }
}
