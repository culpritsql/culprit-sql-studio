use super::*;
use culprit_core::facts::YugabyteFact;
use culprit_model::locate_error;

pub(super) fn project(_observation: &SourceObservation, fact: &YugabyteFact) -> Result<Value> {
    match fact {
        YugabyteFact::Termination(_)
        | YugabyteFact::MaintenanceProgress(_)
        | YugabyteFact::ActivityHistory(_)
        | YugabyteFact::TerminationHistory(_)
        | YugabyteFact::NodeResources(_)
        | YugabyteFact::MaintenanceProgressRead(_) => {
            Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.yugabyte_fact"))
        }
    }
}
