//! Canonical MySQL and MariaDB telemetry source identifiers.

pub const MYSQL_SOURCE_PREFIX: &str = "mysql-";
pub use culprit_mysql_knowledge::incidents::{
    ALLOCATOR_CAPTURE as MYSQL_TABLES_SOURCE, GLOBAL_STATUS_CAPTURE as MYSQL_GLOBAL_STATUS_SOURCE,
};
pub use culprit_mysql_knowledge::replication_trends::CHANNEL_CAPTURE as MYSQL_REPLICATION_CHANNELS_SOURCE;

pub fn mysql_telemetry_source(native_source: &str) -> String {
    format!("{MYSQL_SOURCE_PREFIX}{native_source}")
}
