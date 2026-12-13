//! Bind gateway counters and native waiters without interpreting a gateway or inventing a read clock.
use crate::telemetry::ActivityObservation;
use culprit_mssql::operations::compiler_receipts::CompilerInput;
#[cfg(test)]
use culprit_mssql::request_work::compiler::GATEWAY_OBJECT;

pub type CompilerWaiterObservation =
    culprit_mssql::request_work::compiler::CompilerWaiterObservation<ActivityObservation>;
pub type CompilerAdmissionSnapshot =
    culprit_mssql::request_work::compiler::snapshot::CompilerAdmissionSnapshot<crate::Observation>;

impl culprit_mssql::request_work::compiler::focus::CompilerEvidence for crate::Observation {
    type Request = ActivityObservation;
    fn compiler_sample(&self) -> Option<CompilerInput<'_, ActivityObservation>> {
        match &self.body {
            crate::ObservationBody::CounterSet(counters) => Some(CompilerInput::Gateway(counters)),
            body => body.compiler_waiter().map(CompilerInput::Waiter),
        }
    }
}

#[cfg(test)]
pub(in crate::telemetry) mod tests;
