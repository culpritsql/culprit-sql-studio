//! MySQL and MariaDB telemetry observations, replication membership, and metadata lock contexts.
use super::*;

mod galera;
mod group_replication;
mod mariadb_thread_pool;
mod metadata_lock_context;
mod replication_original;
mod session_memory;
mod sources;

pub use galera::{
    MARIADB_GALERA_FIELDS, MARIADB_GALERA_SOURCE, MARIADB_SERVER_UID_NAMESPACE, MariadbGaleraMetadata,
    MariadbGaleraPoint, galera_context, galera_header_is_valid, galera_point_fits_source,
};
pub use group_replication::{
    MYSQL_GROUP_MAX_MEMBERS, MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_REPLICATION_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE,
    MysqlGroupMember, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint, MysqlGroupStatistics,
    group_point_fits_source, group_replication_context, group_replication_header_is_valid,
};
pub use mariadb_thread_pool::{MARIADB_THREAD_POOL_GROUPS, MariadbThreadGroup, bind_mariadb_thread_group};
pub use metadata_lock_context::MetadataLockContextDescription;
pub(crate) use metadata_lock_context::MetadataLockContextReceipt;
pub use session_memory::{
    MAX_SESSION_MEMORY_OBSERVATIONS, SessionMemoryContext, SessionMemoryObservation, SessionMemorySnapshot,
};
pub use sources::{
    MYSQL_GLOBAL_STATUS_SOURCE, MYSQL_REPLICATION_CHANNELS_SOURCE, MYSQL_SOURCE_PREFIX, MYSQL_TABLES_SOURCE,
    mysql_telemetry_source,
};
