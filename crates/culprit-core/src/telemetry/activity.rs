//! Provider-neutral activity facts and bounded selection of persistent issues and their blocker context.
use culprit_protocol::activity::{BlockingContextSelection, RequestPoint, RequestSession};
use culprit_protocol::{ActivityCondition, BlockingObservation};

use super::{ActivityFrameEvidence, CollectionDescription, Deserialize, Result, Serialize, TS};
#[cfg(test)]
use culprit_model::plan::DefinitionPayload;
use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
mod context;
mod session_context;
pub use session_context::{ActivitySessionContext, SessionNativeContext};

use culprit_protocol::collector_fleet::ActivityPolicy;

use culprit_model::{ActivityKey, NativeActivityIdentity};

pub type ActivityWait = culprit_protocol::activity::ActivityWait<crate::blocking::NativeLockEvidence>;

/// A captured activity row binds the native session and lock unions exactly once.
///
/// The engine is selected by the capture and may not be inferred from a missing session.
/// ```compile_fail
/// use culprit_core::telemetry::ActivityObservation;
/// use culprit_protocol::activity::ActivityFrameParticipant;
/// fn accepts_only_native<T: ActivityFrameParticipant>() {}
/// accepts_only_native::<ActivityObservation>();
/// ```
pub type ActivityObservation = RequestPoint<SessionNativeContext, crate::blocking::NativeLockEvidence>;

impl RequestSession for SessionNativeContext {
    fn profile_for_engine(engine: &culprit_model::EngineId) -> Option<&'static culprit_model::Profile> {
        culprit_portable_roster::profile_for_id(engine)
    }
}

/// The host supplies the owner when inspecting a row read back from heterogeneous storage.
pub trait CapturedActivity {
    fn has_session_generation_authority_for_engine(&self, engine: &culprit_model::EngineId) -> bool;
    fn conditions_for_engine(
        &self,
        policy: &ActivityPolicy,
        engine: &culprit_model::EngineId,
    ) -> Vec<ActivityCondition>;
    #[cfg(test)]
    fn has_session_generation_authority(&self) -> bool;
    #[cfg(test)]
    fn conditions(&self, policy: &ActivityPolicy) -> Vec<ActivityCondition>;
}

impl CapturedActivity for ActivityObservation {
    /// Unscoped session-generation authority is test-only and deny-by-default: an absent session context or absent
    /// native details never grants authority. Production consumers must use the engine-scoped checks below.
    #[cfg(test)]
    fn has_session_generation_authority(&self) -> bool {
        if !self.key.is_valid() {
            return false;
        }
        culprit_protocol::activity::ActivitySession::has_session_generation_authority(&self.session_context, &self.key)
    }

    /// Resolve a built-in engine ID's declared generation rule; unknown engines and engines with no rule refuse.
    fn has_session_generation_authority_for_engine(&self, engine: &culprit_model::EngineId) -> bool {
        SessionNativeContext::profile_for_engine(engine)
            .is_some_and(|profile| self.has_session_generation_authority_for_profile(profile))
    }

    #[cfg(test)]
    fn conditions(&self, policy: &ActivityPolicy) -> Vec<ActivityCondition> {
        self.timing().conditions(self, policy, false, self.has_session_generation_authority())
    }
    fn conditions_for_engine(
        &self,
        policy: &ActivityPolicy,
        engine: &culprit_model::EngineId,
    ) -> Vec<ActivityCondition> {
        self.timing().conditions(self, policy, false, self.has_session_generation_authority_for_engine(engine))
    }
}

impl CollectionDescription {
    pub(crate) fn accepts_activity_scope(&self, row: &ActivityObservation) -> bool {
        let instance =
            self.observation.activity().is_some_and(|frame| frame.scope == culprit_model::MeasurementScope::Server);
        if instance || row.scope == ActivityScopeBasis::InstanceMember {
            return row.scope == ActivityScopeBasis::InstanceMember && self.has_qualified_instance_activity();
        }
        self.target.database().is_none_or(|database| row.database_context_is_consistent(&database.database))
    }
    /// Canonical publication and retained frames use the same source/clock guard for optional native points.
    pub(crate) fn accepts_activity_locks(&self, row: &ActivityObservation) -> bool {
        row.wait.as_ref().and_then(|wait| wait.resources.as_ref()).is_none_or(|resources| {
            resources.iter().all(|resource| resource.native.as_deref().is_none_or(|native| native.accepts_source(self)))
        })
    }
}

use culprit_model::ActivityScopeBasis;

pub struct ActivityEvidence {
    pub observations: Vec<ActivityObservation>,
    pub blocking: Vec<BlockingObservation>,
    pub conditions: BTreeMap<ActivityKey, Vec<ActivityCondition>>,
    pub uncertain: BTreeSet<ActivityKey>,
}
impl ActivityEvidence {
    /// All native owner relationships in one validated frame, without applying incident-age selection policy.
    pub fn blocking_observations_for_profile(
        rows: &[ActivityObservation],
        profile: &culprit_model::Profile,
    ) -> Result<Vec<BlockingObservation>> {
        let index =
            ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_profile(profile))?;
        Ok(index.blocking_observations())
    }
    pub fn blocking_observations_for_engine(
        rows: &[ActivityObservation],
        engine: &culprit_model::EngineId,
    ) -> Result<Vec<BlockingObservation>> {
        let index = ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_engine(engine))?;
        Ok(index.blocking_observations())
    }
    pub fn blocking_for_frame(frame: &ActivityFrameEvidence<'_>) -> Vec<BlockingObservation> {
        frame.index().blocking_observations()
    }
    pub fn validate(rows: &[ActivityObservation]) -> Result<()> {
        ActivityIndex::validate(rows)
    }
    pub fn validate_references<'a>(rows: impl IntoIterator<Item = &'a ActivityObservation>) -> Result<()> {
        ActivityIndex::validate(rows)
    }
    /// Validate one supplied population and return only its recorded native-generation refusals. Absence from
    /// this set supplies no source, scope, complete-population or positive generation authority.
    pub fn disqualified_session_generations_for_profile<'a>(
        rows: impl IntoIterator<Item = &'a ActivityObservation>,
        profile: &culprit_model::Profile,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        Ok(ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_profile(profile))?
            .into_disqualified_sessions())
    }
    pub fn disqualified_session_generations_for_engine<'a>(
        rows: impl IntoIterator<Item = &'a ActivityObservation>,
        engine: &culprit_model::EngineId,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        Ok(ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_engine(engine))?
            .into_disqualified_sessions())
    }
    /// Recorded refusals from borrowed points only. Repeated workers and different observed generations do not
    /// form a complete Activity frame; absence here supplies no positive generation or population authority.
    pub fn observed_session_generation_refusals_for_profile<'a>(
        rows: impl IntoIterator<Item = &'a ActivityObservation>,
        profile: &culprit_model::Profile,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        ActivityIndex::observed_generation_refusals(rows, |row| {
            row.has_session_generation_authority_for_profile(profile)
        })
    }
    pub fn observed_session_generation_refusals_for_engine<'a>(
        rows: impl IntoIterator<Item = &'a ActivityObservation>,
        engine: &culprit_model::EngineId,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        ActivityIndex::observed_generation_refusals(rows, |row| row.has_session_generation_authority_for_engine(engine))
    }
    /// Follow previously observed blockers when current native lock details cannot establish their status.
    pub fn context_for_profile(
        rows: &[ActivityObservation],
        roots: &BTreeSet<ActivityKey>,
        profile: &culprit_model::Profile,
    ) -> Result<BTreeSet<ActivityKey>> {
        let index =
            ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_profile(profile))?;
        Ok(culprit_protocol::activity::all_observed(&roots.iter().cloned().collect::<Vec<_>>(), &index))
    }
    pub fn context_for_engine(
        rows: &[ActivityObservation],
        roots: &BTreeSet<ActivityKey>,
        engine: &culprit_model::EngineId,
    ) -> Result<BTreeSet<ActivityKey>> {
        let index = ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_engine(engine))?;
        Ok(culprit_protocol::activity::all_observed(&roots.iter().cloned().collect::<Vec<_>>(), &index))
    }
    /// Select the same generation-qualified owner context under the shared focused-reader bounds.
    /// This bounds a retained frame traversal, not native server work or a complete lock population.
    pub fn bounded_context_for_engine(
        rows: &[ActivityObservation],
        roots: &BTreeSet<ActivityKey>,
        max_participants: u32,
        engine: &culprit_model::EngineId,
    ) -> Result<BlockingContextSelection> {
        let index = ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_engine(engine))?;
        culprit_protocol::activity::bounded_context_for_index(&index, roots, max_participants)
    }
    pub fn context_for_frame(
        frame: &ActivityFrameEvidence<'_>,
        roots: &BTreeSet<ActivityKey>,
    ) -> BTreeSet<ActivityKey> {
        culprit_protocol::activity::all_observed(&roots.iter().cloned().collect::<Vec<_>>(), frame.index())
    }
    #[cfg(test)]
    pub fn select(rows: &[ActivityObservation], policy: &ActivityPolicy) -> Result<Self> {
        let index = ActivityIndex::with_authority(rows, ActivityObservation::has_session_generation_authority)?;
        Self::select_index(&index, policy, false)
    }
    pub fn select_for_profile(
        rows: &[ActivityObservation],
        policy: &ActivityPolicy,
        profile: &culprit_model::Profile,
    ) -> Result<Self> {
        let index =
            ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_profile(profile))?;
        Self::select_index(&index, policy, false)
    }
    pub fn select_for_engine(
        rows: &[ActivityObservation],
        policy: &ActivityPolicy,
        engine: &culprit_model::EngineId,
    ) -> Result<Self> {
        let index = ActivityIndex::with_authority(rows, |row| row.has_session_generation_authority_for_engine(engine))?;
        Self::select_index(&index, policy, false)
    }
    pub fn select_frame(frame: &ActivityFrameEvidence<'_>, policy: &ActivityPolicy) -> Result<Self> {
        Self::select_index(frame.index(), policy, frame.source().has_qualified_instance_activity())
    }
    fn select_index(index: &ActivityIndex<'_>, policy: &ActivityPolicy, instance_member: bool) -> Result<Self> {
        let selection = index.select_activity(policy, instance_member, ActivityObservation::timing)?;
        let observations = selection.keys.iter().map(|key| (*index.by_key()[key]).clone()).collect();
        Ok(Self {
            observations,
            blocking: selection.blocking,
            conditions: selection.conditions,
            uncertain: selection.uncertain,
        })
    }
}

pub(super) type ActivityIndex<'a> = culprit_protocol::activity::ActivityIndex<'a, ActivityObservation>;

#[cfg(test)]
mod baseline_tests;
#[cfg(test)]
pub(crate) mod tests;
