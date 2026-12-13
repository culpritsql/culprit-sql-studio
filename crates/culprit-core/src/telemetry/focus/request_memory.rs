//! A later execution-grant point can explain a retained request, never absence of that request or its cause.
#[cfg(test)]
export_bindings!(RequestMemoryMembership, ActivityRequestMemoryFocusResult,);

use super::{
    ActivityRequestFocus, ActivityScopeBasis, Deserialize, FocusSourceState, NativeIdentity, ObservationBounds,
    Serialize, TS,
};
use culprit_model::waits::WaitMechanism;
use culprit_protocol::ActivityWaitClass;

use culprit_mssql::request_work::{
    memory::{
        ExecutionGrantObservation,
        focus::{GrantPoint, GrantRole, GrantRoster},
    },
    participant::RequestObservation,
};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
pub enum RequestMemoryMembership {
    Observed,
    /// No matching qualified grant row. This grants-driven source does not prove request disappearance.
    NotObserved,
    Unverified,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub struct ActivityRequestMemoryFocusResult {
    pub focus: ActivityRequestFocus,
    pub observed_from: String,
    pub observed_until: String,
    pub source: FocusSourceState,
    pub membership: RequestMemoryMembership,
    /// Exact original native grant; other rows cannot replace the retained activity participant.
    pub subject: Option<NativeIdentity>,
    /// Resource reported by that subject in this read. A missing/masked identity cannot qualify peers.
    pub resource: Option<NativeIdentity>,
    /// Exact native roster only; original generations, tokens and metrics remain in authenticated raw rows.
    pub peers: Vec<NativeIdentity>,
}

impl ActivityRequestFocus {
    pub(in crate::telemetry) fn output_memory_wait(&self) -> Option<&str> {
        if !self.is_valid()
            || self.original.scope != ActivityScopeBasis::RequestDatabase
            || self.partition.native_epoch().is_none()
        {
            return None;
        }
        self.original.wait.as_ref()?.native_type.as_deref().filter(|wait| !wait.is_empty())
    }

    /// Exact source-owned result-output meaning; elapsed time and generic long-running state confer no admission.
    pub fn is_output_memory_focus(&self) -> bool {
        self.output_memory_wait().is_some_and(|wait| {
            crate::engines::native_spec_for_id(&self.target.engine()).native_wait_mechanism(wait)
                == Some(WaitMechanism::ClientResultOutput)
        })
    }

    pub(in crate::telemetry) fn is_output_memory_focus_in(&self, owner: culprit_model::ResolvedEngine) -> bool {
        self.output_memory_wait().is_some_and(|wait| {
            crate::native_spec(owner).native_wait_mechanism(wait) == Some(WaitMechanism::ClientResultOutput)
        })
    }
    /// A grant follow-up requires the original connected compute member and generation, not a target namespace.
    pub fn is_request_memory_focus(&self) -> bool {
        self.is_valid()
            && self.original.scope == ActivityScopeBasis::RequestDatabase
            && self.partition.native_epoch().is_some()
            && (self.original.wait.as_ref().is_some_and(|wait| wait.class == Some(ActivityWaitClass::ExecutionGrant))
                || self.is_output_memory_focus())
    }
}

impl ActivityRequestMemoryFocusResult {
    fn roster(&self) -> GrantRoster<'_> {
        GrantRoster { subject: self.subject.as_ref(), resource: self.resource.as_ref(), peers: &self.peers }
    }

    pub(in crate::telemetry) fn point(&self) -> Option<GrantPoint<'_>> {
        if !self.focus.is_request_memory_focus()
            || self.source == FocusSourceState::Matched
                && ObservationBounds::new(&self.focus.original_observed_at, &self.observed_from).is_none()
            || self.source != FocusSourceState::Matched && self.membership != RequestMemoryMembership::Unverified
            || (self.membership == RequestMemoryMembership::Observed) != self.subject.is_some()
        {
            return None;
        }
        GrantPoint::new(self.focus.request_origin(), &self.observed_from, &self.observed_until, Some(self.roster()))
    }

    pub fn is_valid(&self) -> bool {
        self.point().is_some()
    }

    fn role<Request: RequestObservation>(&self, row: &ExecutionGrantObservation<Request>) -> Option<GrantRole> {
        self.point()?.member(row)
    }

    pub fn is_subject<Request: RequestObservation>(&self, row: &ExecutionGrantObservation<Request>) -> bool {
        self.role(row) == Some(GrantRole::Subject)
    }

    pub fn is_peer<Request: RequestObservation>(&self, row: &ExecutionGrantObservation<Request>) -> bool {
        self.role(row) == Some(GrantRole::Peer)
    }

    pub fn accepts_observation<Request: RequestObservation>(&self, row: &ExecutionGrantObservation<Request>) -> bool {
        self.role(row).is_some()
    }

    /// Full native input closure; partial archive reads remain partial and cannot settle incident analysis.
    pub fn matches_observations<'a, Request: RequestObservation + 'a>(
        &self,
        rows: impl IntoIterator<Item = &'a ExecutionGrantObservation<Request>>,
    ) -> bool {
        self.point().is_some_and(|point| point.subject_index(rows).is_ok())
    }
}
