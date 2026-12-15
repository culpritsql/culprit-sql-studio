//! Interval aggregates carry their actual units. Missing measurements remain absent.

#[cfg(test)]
mod page_server_reads;
use culprit_mssql_portable::reports::page_reads::PageServerReadStatistics;
#[cfg(test)]
mod cohort_tests;
#[cfg(test)]
mod runtime_fragment_tests;
#[cfg(test)]
mod wait_fragment_tests;

pub type RuntimeMeasurement = culprit_model::runtime_measurement::RuntimeMeasurement<PageServerReadStatistics>;
