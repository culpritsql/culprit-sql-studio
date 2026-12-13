//! Native Query Store operations shared by interactive projections and telemetry capture.
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) use culprit_mssql_knowledge::query_store::reads::catalog_sql;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod decode;
pub(crate) mod intervals;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::query_store::reads::layout;
#[cfg(test)]
pub(crate) mod mode;
#[cfg(test)]
pub(crate) mod options;
#[cfg(test)]
pub(crate) mod page_server;
pub(crate) mod reader;
pub(crate) mod replicas;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod runtime;
#[cfg(test)]
mod runtime_fields;
pub(crate) use culprit_mssql_knowledge::query_store::reads::definitions;
pub(crate) use culprit_mssql_knowledge::query_store::reads::payload;
pub(crate) use reader::Reader;
pub(crate) mod plan_transport;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::query_store::reads::variants_sql;
#[cfg(test)]
pub(crate) mod waits;
pub(crate) mod window_sql;

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod native_tests;

pub(crate) mod costs;

pub(crate) mod tuning;
