//! Interval aggregates carry their actual units. Missing measurements remain absent.

#[cfg(test)]
mod page_server_reads;
use culprit_mssql_portable::reports::page_reads::PageServerReadStatistics;

pub type RuntimeMeasurement = culprit_model::runtime_measurement::RuntimeMeasurement<PageServerReadStatistics>;
