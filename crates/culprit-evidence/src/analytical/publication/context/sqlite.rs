use super::*;
use culprit_core::facts::SqliteFact;

pub(super) fn project(_observation: &SourceObservation, fact: &SqliteFact) -> Result<Value> {
    match fact {
        SqliteFact::FileHealth(_) => Err(DeliveryProblem::Integrity.error()),
    }
}
