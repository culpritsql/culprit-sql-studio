use super::*;
use culprit_core::facts::YugabyteFact;

pub(super) fn project(_observation: &SourceObservation, fact: &YugabyteFact) -> Result<Value> {
    match fact {
        YugabyteFact::Termination(_)
        | YugabyteFact::MaintenanceProgress(_)
        | YugabyteFact::ActivityHistory(_)
        | YugabyteFact::TerminationHistory(_)
        | YugabyteFact::NodeResources(_)
        | YugabyteFact::MaintenanceProgressRead(_) => Err(DeliveryProblem::Integrity.error()),
    }
}
