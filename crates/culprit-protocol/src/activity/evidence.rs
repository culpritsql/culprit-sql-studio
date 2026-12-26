//! Bounded selection of persistent activity issues and their blocker context over a validated frame.
use super::{
    ActivityCondition, ActivityFrameEvidence, ActivityFrameSource, ActivityIndex, ActivityLock, BlockingObservation,
    RequestPoint, RequestSession, all_observed, selection::ActivityTiming,
};
use crate::collector_fleet::ActivityPolicy;
use culprit_model::{ActivityKey, EngineId, NativeActivityIdentity, Result};
use std::collections::{BTreeMap, BTreeSet};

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
    fn has_authority_for_engine(row: &RequestPoint<N, L>, engine: &EngineId) -> bool {
        N::profile_for_engine(engine).is_some_and(|profile| row.has_session_generation_authority_for_profile(profile))
    }

    /// All native owner relationships in one validated frame, without applying incident-age selection policy.
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn blocking_observations_for_engine(
        rows: &[RequestPoint<N, L>],
        engine: &EngineId,
    ) -> Result<Vec<BlockingObservation>> {
        let index = ActivityIndex::with_authority(rows, |row| Self::has_authority_for_engine(row, engine))?;
        Ok(index.blocking_observations())
    }

    pub fn blocking_for_frame<Source: ActivityFrameSource<RequestPoint<N, L>>>(
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> Vec<BlockingObservation> {
        frame.index().blocking_observations()
    }

    pub fn validate(rows: &[RequestPoint<N, L>]) -> Result<()> {
        ActivityIndex::validate(rows)
    }

    /// Validate one supplied population and return only its recorded native-generation refusals. Absence from
    /// this set supplies no source, scope, complete-population or positive generation authority.
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn disqualified_session_generations_for_engine<'a>(
        rows: impl IntoIterator<Item = &'a RequestPoint<N, L>>,
        engine: &EngineId,
    ) -> Result<BTreeSet<NativeActivityIdentity>>
    where
        N: 'a,
        L: 'a,
    {
        Ok(ActivityIndex::with_authority(rows, |row| Self::has_authority_for_engine(row, engine))?
            .into_disqualified_sessions())
    }

    /// Recorded refusals from borrowed points only. Repeated workers and different observed generations do not
    /// form a complete Activity frame; absence here supplies no positive generation or population authority.
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn observed_session_generation_refusals_for_engine<'a>(
        rows: impl IntoIterator<Item = &'a RequestPoint<N, L>>,
        engine: &EngineId,
    ) -> Result<BTreeSet<NativeActivityIdentity>>
    where
        N: 'a,
        L: 'a,
    {
        ActivityIndex::observed_generation_refusals(rows, |row| Self::has_authority_for_engine(row, engine))
    }

    /// Follow previously observed blockers when current native lock details cannot establish their status.
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn context_for_engine(
        rows: &[RequestPoint<N, L>],
        roots: &BTreeSet<ActivityKey>,
        engine: &EngineId,
    ) -> Result<BTreeSet<ActivityKey>> {
        let index = ActivityIndex::with_authority(rows, |row| Self::has_authority_for_engine(row, engine))?;
        Ok(all_observed(&roots.iter().cloned().collect::<Vec<_>>(), &index))
    }

    /// Select the same generation-qualified owner context under the shared focused-reader bounds.
    /// This bounds a retained frame traversal, not native server work or a complete lock population.
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn bounded_context_for_engine(
        rows: &[RequestPoint<N, L>],
        roots: &BTreeSet<ActivityKey>,
        max_participants: u32,
        engine: &EngineId,
    ) -> Result<super::BlockingContextSelection> {
        let index = ActivityIndex::with_authority(rows, |row| Self::has_authority_for_engine(row, engine))?;
        super::bounded_context_for_index(&index, roots, max_participants)
    }

    pub fn context_for_frame<Source: ActivityFrameSource<RequestPoint<N, L>>>(
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
        roots: &BTreeSet<ActivityKey>,
    ) -> BTreeSet<ActivityKey> {
        all_observed(&roots.iter().cloned().collect::<Vec<_>>(), frame.index())
    }

    #[cfg(any(test, feature = "native-test-support"))]
    pub fn select_for_engine(rows: &[RequestPoint<N, L>], policy: &ActivityPolicy, engine: &EngineId) -> Result<Self> {
        let index = ActivityIndex::with_authority(rows, |row| Self::has_authority_for_engine(row, engine))?;
        Self::select_index(&index, policy, false, |_| None)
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
