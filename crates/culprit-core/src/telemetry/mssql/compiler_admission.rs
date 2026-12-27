//! Bind gateway counters and native waiters without interpreting a gateway or inventing a read clock.
use crate::telemetry::ActivityObservation;
#[cfg(test)]
use culprit_mssql::request_work::compiler::GATEWAY_OBJECT;

pub type CompilerWaiterObservation =
    culprit_mssql::request_work::compiler::CompilerWaiterObservation<ActivityObservation>;
pub type CompilerAdmissionSnapshot =
    culprit_mssql::request_work::compiler::snapshot::CompilerAdmissionSnapshot<crate::Observation>;

#[cfg(test)]
pub(in crate::telemetry) mod tests;
