//! MySQL and MariaDB telemetry observations and metadata lock contexts.

pub type MetadataLockContextDescription =
    culprit_mysql_knowledge::metadata_locks::MetadataLockContextDescription<super::ActivityBlockingFocusResult>;
