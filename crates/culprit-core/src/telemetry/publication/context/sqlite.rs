use super::*;
use crate::facts::SqliteFact;
use culprit_model::locate_error;

impl SqliteFact {
    pub(crate) fn project_observation(&self, _observation: &SourceObservation) -> Result<Value> {
        match self {
            SqliteFact::FileHealth(_) => {
                Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.sqlite_fact"))
            }
        }
    }
}
