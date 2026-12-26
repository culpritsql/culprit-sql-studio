//! Provider-neutral activity facts and bounded selection of persistent issues and their blocker context.
use culprit_protocol::ActivityCondition;
use culprit_protocol::activity::{RequestPoint, RequestSession};

#[cfg(test)]
use culprit_model::plan::DefinitionPayload;
#[cfg(test)]
use std::collections::BTreeSet;
#[cfg(test)]
mod context;
mod session_context;
pub use session_context::{ActivitySessionContext, SessionNativeContext};

use culprit_protocol::collector_fleet::ActivityPolicy;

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

    fn waits_between_statements(engine: &culprit_model::EngineId) -> bool {
        crate::own_policies(engine).requests.is_some_and(|policy| policy.waits_between_statements)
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

pub type ActivityEvidence = culprit_protocol::activity::ActivityEvidence<ActivityObservation>;

#[cfg(test)]
mod baseline_tests;
#[cfg(test)]
pub(crate) mod tests;
