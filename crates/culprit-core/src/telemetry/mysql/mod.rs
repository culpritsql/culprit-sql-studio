//! MySQL and MariaDB telemetry observations, replication membership, and metadata lock contexts.

mod metadata_lock_context;
mod replication_original;

pub use metadata_lock_context::MetadataLockContextDescription;
pub use metadata_lock_context::MetadataLockContextReceipt;
