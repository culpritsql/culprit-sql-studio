//! MySQL and MariaDB telemetry observations, replication membership, and metadata lock contexts.
use super::*;

mod galera;
mod group_replication;
mod mariadb_thread_pool;
mod metadata_lock_context;
mod session_memory;
mod sources;

pub use galera::*;
pub use group_replication::*;
pub use mariadb_thread_pool::{MARIADB_THREAD_POOL_GROUPS, MariadbThreadGroup};
pub use metadata_lock_context::*;
pub use session_memory::*;
pub use sources::*;

pub(in crate::telemetry) fn supports_database_replication_acquisition(engine: crate::EngineId) -> bool {
    engine == crate::engine_ids::MYSQL
}
