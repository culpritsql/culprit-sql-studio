//! SQL Server Query Store reads. Plan decompression and connection shutdown belong to the transport.
pub mod catalog_sql;
pub mod compilation;
pub mod costs;
pub mod definitions;
pub mod families;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod history;
pub mod intervals;
pub mod layout;
pub mod options;
pub mod page_server;
pub mod payload;
pub mod period_sql;
pub mod periods;
pub mod points;
pub mod reader;
pub mod replicas;
pub mod runtime;
pub mod series_sql;
pub mod spread;
pub mod statement;
pub mod timeline;
pub mod tuning;
pub mod variants_sql;
pub mod waits;
pub mod window_sql;
pub mod workload;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod read_tests;
