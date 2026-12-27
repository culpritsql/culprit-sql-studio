//! What the read before had of a statement that this one lists.
use super::{StatementCounter, StatementCounterSample, valid_totals};
use culprit_model::{ResetMarker, time::valid_reset};
use std::mem::discriminant;

/// The numbers are the ones of the server. Nobody has taken a difference yet, so a rule that turns out to be wrong can be
/// corrected for old captures too.
#[derive(Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum EarlierTotals {
    /// Its totals then, and since when the server had counted them.
    Counted { reset: ResetMarker, totals: Vec<StatementCounter> },
    /// The server has counted it only since then.
    Absent,
    /// The read before had left it out, so nobody knows which part of its totals is new.
    NotListed,
}

impl EarlierTotals {
    /// Both reads must have the same counters in the same form. After a change of the server's columns nothing is compared.
    pub fn is_valid_before(&self, sample: &StatementCounterSample) -> bool {
        let Self::Counted { reset, totals } = self else { return true };
        valid_reset(reset)
            && valid_totals(totals)
            && totals.len() == sample.totals.len()
            && totals.iter().zip(&sample.totals).all(|(before, now)| {
                (&before.key, before.unit) == (&now.key, now.unit)
                    && discriminant(&before.total) == discriminant(&now.total)
            })
    }
}
