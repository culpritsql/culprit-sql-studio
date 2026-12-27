//! Bounded selection of persistent activity issues and their blocker context over a validated frame.
use super::{
    ActivityCondition, ActivityFrameEvidence, ActivityFrameSource, ActivityIndex, ActivityLock, BlockingObservation,
    RequestPoint, RequestSession, all_observed, selection::ActivityTiming,
};
use crate::collector_fleet::ActivityPolicy;
use culprit_model::{ActivityKey, Result};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(any(test, feature = "native-test-support"))]
mod by_engine;

pub struct ActivityEvidence<Row> {
    pub observations: Vec<Row>,
    pub blocking: Vec<BlockingObservation>,
    pub conditions: BTreeMap<ActivityKey, Vec<ActivityCondition>>,
    pub uncertain: BTreeSet<ActivityKey>,
}

impl<N: RequestSession, L: ActivityLock> ActivityEvidence<RequestPoint<N, L>>
where
    RequestPoint<N, L>: Clone,
{
    pub fn blocking_for_frame<Source: ActivityFrameSource<RequestPoint<N, L>>>(
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> Vec<BlockingObservation> {
        frame.index().blocking_observations()
    }

    pub fn validate(rows: &[RequestPoint<N, L>]) -> Result<()> {
        ActivityIndex::validate(rows)
    }

    pub fn context_for_frame<Source: ActivityFrameSource<RequestPoint<N, L>>>(
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
        roots: &BTreeSet<ActivityKey>,
    ) -> BTreeSet<ActivityKey> {
        all_observed(&roots.iter().cloned().collect::<Vec<_>>(), frame.index())
    }

    pub fn select_frame<Source: ActivityFrameSource<RequestPoint<N, L>>>(
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
        policy: &ActivityPolicy,
        known_limit_ms: impl Fn(&RequestPoint<N, L>) -> Option<u32>,
    ) -> Result<Self> {
        Self::select_index(frame.index(), policy, frame.source().has_qualified_instance_activity(), known_limit_ms)
    }

    fn select_index(
        index: &ActivityIndex<'_, RequestPoint<N, L>>,
        policy: &ActivityPolicy,
        instance_member: bool,
        known_limit_ms: impl Fn(&RequestPoint<N, L>) -> Option<u32>,
    ) -> Result<Self> {
        let timing = |row: &RequestPoint<N, L>| ActivityTiming { known_limit_ms: known_limit_ms(row), ..row.timing() };
        let selection = index.select_activity(policy, instance_member, timing)?;
        let observations = selection.keys.iter().map(|key| (*index.by_key()[key]).clone()).collect();
        Ok(Self {
            observations,
            blocking: selection.blocking,
            conditions: selection.conditions,
            uncertain: selection.uncertain,
        })
    }
}
