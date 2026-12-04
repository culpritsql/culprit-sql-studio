use super::*;
use culprit_core::facts::SqliteFact;
use culprit_model::locate_error;

pub(super) fn project(_observation: &SourceObservation, fact: &SqliteFact) -> Result<Value> {
    match fact {
        SqliteFact::FileHealth(_) => {
            Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.sqlite_fact"))
        }
    }
}
