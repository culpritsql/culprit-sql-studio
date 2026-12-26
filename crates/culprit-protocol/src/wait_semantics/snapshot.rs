//! Exact counts and source coverage are portable. What a read recorded about whose counters it has belongs to the engine.
use super::{WaitCounterObservation, WaitRules, counters::WaitCounterRead};
use crate::{CollectionTarget, ObservationReadContext, own_rows::FactOwner};
use culprit_model::{EngineId, StateSourceCoverage, i18n::Message};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[serde(bound(deserialize = "Scope: Deserialize<'de>"))]
pub struct WaitCounterSnapshot<Scope> {
    /// What the read recorded about whose counters these are, if its engine needs a proof of that.
    #[serde(deserialize_with = "crate::required_nullable")]
    pub scope: Option<Box<Scope>>,
    /// A client acquisition window is not a native counter clock, reset or physical-member proof.
    pub context: Option<ObservationReadContext>,
    pub sources: Vec<StateSourceCoverage>,
    pub observations: Vec<WaitCounterObservation>,
    /// Body availability, separate from original native population/visibility and presentation limits.
    pub read_complete: bool,
}

/// The type in which a host keeps such a scope. It holds the facts of every engine and asks the one that owns the read.
pub trait WaitCounterScope: Sized {
    /// `owner` is the engine that the caller expects. Without one, the read says itself whose it is, if it knows.
    fn accepts(scope: Option<&Self>, read: &WaitCounterRead<'_>, owner: Option<&EngineId>) -> bool;
}

/// An engine that saves the exact counters of its waits. The rules that hold for every engine are checked before it is
/// asked.
pub trait OwnWaitCounters: FactOwner {
    /// The one kind of capture that holds them.
    const DATASET: Self::Dataset;

    /// Whether the read has the proof that its counters need, and none that belongs to another read. A read without any
    /// rows is judged too.
    fn proves(scope: Option<&Self>, read: &WaitCounterRead<'_>) -> bool;

    /// Whether a capture of this target, with this scope, may hold the row.
    fn holds(scope: Option<&Self>, target: &CollectionTarget, wait: &WaitCounterObservation) -> bool;

    /// What a reader has to know about a read with this scope.
    fn limitations(&self) -> Vec<Message>;
}

impl WaitCounterSnapshot<Infallible> {
    /// The same counters in the host's type. A read that can't record a scope has none.
    pub fn bind<Scope>(self) -> WaitCounterSnapshot<Scope> {
        let Self { scope, context, sources, observations, read_complete } = self;
        let scope = scope.map(|never| match *never {});
        WaitCounterSnapshot { scope, context, sources, observations, read_complete }
    }
}

impl<Scope: WaitCounterScope> WaitCounterSnapshot<Scope> {
    pub fn is_valid(&self) -> bool {
        self.checked(None).is_some()
    }

    fn checked(&self, owner: Option<&EngineId>) -> Option<WaitCounterRead<'_>> {
        let read =
            WaitCounterRead::checked(self.context.as_ref(), &self.sources, &self.observations, self.read_complete)?;
        Scope::accepts(self.scope.as_deref(), &read, owner).then_some(read)
    }

    pub fn checked_for(&self, owner: &EngineId, rules: &WaitRules) -> Option<WaitCounterRead<'_>> {
        let read = self.checked(Some(owner))?;
        let native = read.context().and_then(ObservationReadContext::native);
        (native.is_none_or(|context| &context.target.engine() == owner)
            && read.observations().iter().all(|row| row.matches_mechanism(rules)))
        .then_some(read)
    }
}
