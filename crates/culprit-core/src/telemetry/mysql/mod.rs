//! MySQL and MariaDB telemetry observations, replication membership, and metadata lock contexts.

mod replication_original;

pub type MetadataLockContextDescription =
    culprit_mysql_knowledge::metadata_locks::MetadataLockContextDescription<super::ActivityBlockingFocusResult>;
