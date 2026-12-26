//! Whose read made a set of counters, and whether it is whole.

use super::own_policies::owner_of;
use culprit_model::native_counters::NativeCounterSet;
use culprit_model::{EngineId, OwnerWalkResult};
use culprit_protocol::ObservedSample;

pub(crate) fn owner(sample: &NativeCounterSet, source: &str) -> OwnerWalkResult<Option<EngineId>> {
    owner_of(|engine| engine.counters.owns.is_some_and(|owns| owns(sample, source)))
}

pub(crate) fn fits_owner(sample: &NativeCounterSet, source: &str, expected: &EngineId) -> bool {
    owner(sample, source).is_ok_and(|owner| owner.is_none_or(|engine| engine == *expected))
}

pub(crate) fn is_valid(sample: &NativeCounterSet, observed: &ObservedSample<'_>) -> bool {
    observed.scope == sample.scope
        && sample.is_valid()
        && sample.key().is_ok_and(|key| key == observed.key)
        && owner(sample, observed.source).is_ok_and(|owner| {
            let engine = owner.map(|engine| super::own_policies(&engine));
            engine.and_then(|engine| engine.counters.admits).is_none_or(|admits| admits(sample, observed))
        })
}
