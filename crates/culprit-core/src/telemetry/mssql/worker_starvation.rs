//! The worker point over the host's own request rows.
use crate::telemetry::ActivityObservation;

pub type MssqlWorkerRequest = culprit_mssql::request_work::workers::MssqlWorkerRequest<ActivityObservation>;
pub type MssqlWorkerStarvationPoint =
    culprit_mssql::request_work::workers::MssqlWorkerStarvationPoint<ActivityObservation>;

#[cfg(test)]
mod tests;
