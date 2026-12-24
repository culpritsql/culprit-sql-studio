//! SQL Server Query Store reads. Plan decompression and connection shutdown belong to the transport.
pub mod catalog_sql;
#[cfg(feature = "plan-codecs")]
pub mod compilation;
pub mod costs;
#[cfg(feature = "plan-codecs")]
pub mod definitions;
pub mod families;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(feature = "plan-codecs")]
pub mod history;
pub mod intervals;
pub mod layout;
pub mod options;
pub mod page_server;
pub mod payload;
pub mod period_sql;
#[cfg(feature = "plan-codecs")]
pub mod periods;
pub mod points;
#[cfg(feature = "plan-codecs")]
pub mod reader;
pub mod replicas;
pub mod runtime;
pub mod series_sql;
#[cfg(feature = "plan-codecs")]
pub mod spread;
#[cfg(feature = "plan-codecs")]
pub mod statement;
#[cfg(feature = "plan-codecs")]
pub mod timeline;
pub mod tuning;
pub mod variants_sql;
pub mod waits;
pub mod window_sql;
#[cfg(feature = "plan-codecs")]
pub mod workload;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod read_tests;
