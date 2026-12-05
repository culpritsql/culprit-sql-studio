use super::*;
use crate::facts::YugabyteFact;
use culprit_model::locate_error;

impl YugabyteFact {
    pub(crate) fn project_observation(&self, _observation: &SourceObservation) -> Result<Value> {
        match self {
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
}
