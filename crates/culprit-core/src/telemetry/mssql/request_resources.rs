//! SQL Server native request-memory rows tied to the host capture and its authenticated context.
use crate::telemetry::ActivityObservation;
pub type ExecutionGrantObservation =
    culprit_mssql::request_work::memory::ExecutionGrantObservation<ActivityObservation>;
pub type RequestMemorySnapshot = culprit_mssql::request_work::memory::RequestMemorySnapshot<ActivityObservation>;

#[cfg(test)]
pub(in crate::telemetry) mod tests;
#[cfg(test)]
mod workload_group_tempdb;
