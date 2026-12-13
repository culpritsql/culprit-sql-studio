//! Exact counts and source coverage are portable. Additional scope evidence belongs to the source owner.
use super::{WaitCounterObservation, WaitRules, counters::WaitCounterRead};
use crate::ObservationReadContext;
use culprit_model::{EngineId, StateSourceCoverage};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[serde(bound(deserialize = "Authority: Deserialize<'de>"))]
pub struct WaitCounterSnapshot<Authority> {
    #[serde(deserialize_with = "crate::required_nullable")]
    pub pool_current: Option<Box<Authority>>,
    /// A client acquisition window is not a native counter clock, reset or physical-member proof.
    pub context: Option<ObservationReadContext>,
    pub sources: Vec<StateSourceCoverage>,
    pub observations: Vec<WaitCounterObservation>,
    /// Body availability, separate from original native population/visibility and presentation limits.
    pub read_complete: bool,
}

/// A native scope can require its own evidence even when no rows were retained.
pub trait WaitCounterAuthority: Sized {
    fn accepts(authority: Option<&Self>, read: &WaitCounterRead<'_>, owner: Option<&EngineId>) -> bool;
}

impl<Authority: WaitCounterAuthority> WaitCounterSnapshot<Authority> {
    pub fn is_valid(&self) -> bool {
        self.checked(None).is_some()
    }

    fn checked(&self, owner: Option<&EngineId>) -> Option<WaitCounterRead<'_>> {
        let read =
            WaitCounterRead::checked(self.context.as_ref(), &self.sources, &self.observations, self.read_complete)?;
        Authority::accepts(self.pool_current.as_deref(), &read, owner).then_some(read)
    }

    pub fn checked_for(&self, owner: &EngineId, rules: &WaitRules) -> Option<WaitCounterRead<'_>> {
        let read = self.checked(Some(owner))?;
        let native = read.context().and_then(ObservationReadContext::native);
        (native.is_none_or(|context| &context.target.engine() == owner)
            && read.observations().iter().all(|row| row.matches_mechanism(rules)))
        .then_some(read)
    }
}
