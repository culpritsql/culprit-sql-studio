//! MySQL and MariaDB telemetry observations, replication membership, and metadata lock contexts.

mod galera;
mod group_replication;
mod mariadb_thread_pool;
mod metadata_lock_context;
mod replication_original;

pub use galera::{galera_context, galera_point_fits_source};
pub use group_replication::{group_point_fits_source, group_replication_context};
pub use mariadb_thread_pool::bind_mariadb_thread_group;
pub use metadata_lock_context::MetadataLockContextDescription;
pub use metadata_lock_context::MetadataLockContextReceipt;

#[cfg(test)]
mod session_memory {
    mod tests;
}
