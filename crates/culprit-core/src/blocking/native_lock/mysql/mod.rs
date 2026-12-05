//! Bind the owner lock point to an authenticated activity collection.
use super::CollectionDescription;

pub use culprit_mysql_knowledge::metadata_locks::{
    MysqlMetadataLockAvailability, MysqlMetadataLockOrigin, MysqlMetadataLockPoint, MysqlMetadataLockResource,
    MysqlMetadataLockTicket, MysqlMetadataTransactionEvent,
};

pub(super) fn accepts_source(point: &MysqlMetadataLockPoint, source: &CollectionDescription) -> bool {
    source.target.engine() == culprit_mysql_knowledge::ID
        && source
            .observation
            .metadata_lock_context()
            .is_some_and(|(_, _, result)| result.request.focus.original.key == point.subject)
        && source.observation.activity().is_some_and(|snapshot| {
            let Some(database) = source.target.database() else { return false };
            point.inside_original(&snapshot.observed_from, &snapshot.observed_until, &database.database)
        })
}
