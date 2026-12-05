//! Canonical MySQL and MariaDB telemetry source identifiers.

pub const MYSQL_SOURCE_PREFIX: &str = "mysql-";
pub const MYSQL_TABLES_SOURCE: &str = "mysql-information_schema.tables";
pub const MYSQL_GLOBAL_STATUS_SOURCE: &str = "mysql-global-status";
pub use culprit_mysql_knowledge::replication_trends::CHANNEL_CAPTURE as MYSQL_REPLICATION_CHANNELS_SOURCE;

pub fn mysql_telemetry_source(native_source: &str) -> String {
    format!("{MYSQL_SOURCE_PREFIX}{native_source}")
}
