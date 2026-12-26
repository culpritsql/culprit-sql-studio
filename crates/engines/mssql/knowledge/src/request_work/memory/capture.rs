//! Original request coordinates and rows from the held execution-grant source.
use super::{NativeExecutionGrant, focused::ActivityRequestMemoryFocusResult};
use crate::request_work::participant::{MssqlRequestFocus, is_result_output};
use culprit_model::{NativeIdentity, Result};
use culprit_mssql_portable::reports::focus::{FocusSourceState, RequestMemoryMembership};
use culprit_protocol::activity::{
    ACTIVITY_SESSIONS_SOURCE, ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession,
};
use culprit_protocol::{CollectionStop, LocalResourceReadScope, NativeReadContext, request_work::NativeRequestOrigin};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub struct GrantLookup {
    pub origin: NativeRequestOrigin,
    pub epoch: String,
    /// The output-wait investigation also requires this qualified local execution owner.
    pub execution: Option<LocalResourceReadScope>,
}

pub enum GrantParticipants {
    Observed { subject: NativeIdentity, resource: Option<NativeIdentity>, peers: Vec<NativeIdentity> },
    NotObserved,
    Unverified,
}

pub struct GrantRead {
    pub context: NativeReadContext,
    pub complete_scope: bool,
    pub participants: Option<GrantParticipants>,
    pub grants: Vec<NativeExecutionGrant>,
    pub unread_counts: Vec<culprit_model::coverage::UnreadCount>,
}

impl GrantRead {
    pub fn coverage(&self) -> Result<culprit_model::StateSourceCoverage> {
        let records = u32::try_from(self.grants.len()).map_err(|_| CollectionStop::InvalidPage.error())?;
        Ok(culprit_model::StateSourceCoverage::observed(
            culprit_model::Source::CURRENT_REQUEST_MEMORY.name.into(),
            records,
            self.complete_scope,
        )
        .with_unread_counts(self.unread_counts.clone()))
    }
}

impl GrantLookup {
    pub fn for_request<N: RequestSession, L: ActivityLock>(
        focus: &ActivityRequestFocus<RequestPoint<N, L>>,
        execution: Option<&LocalResourceReadScope>,
    ) -> Result<Self> {
        if focus.source != ACTIVITY_SESSIONS_SOURCE
            || !focus.is_request_memory_focus()
            || focus.database_writable.is_none()
            || execution.is_some_and(|scope| {
                !focus.request_origin().matches_execution(scope)
                    || !focus.output_memory_wait().is_some_and(is_result_output)
            })
        {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(Self {
            origin: focus.request_origin().into_owned(),
            epoch: focus.epoch.clone(),
            execution: execution.cloned(),
        })
    }
}

impl GrantParticipants {
    /// The same native membership proof applies to a focused snapshot and an output-wait answer.
    pub fn bind<N: RequestSession + Clone, L: ActivityLock + Clone>(
        self,
        focus: &ActivityRequestFocus<RequestPoint<N, L>>,
        context: &NativeReadContext,
        grants: &[NativeExecutionGrant],
    ) -> Result<ActivityRequestMemoryFocusResult<RequestPoint<N, L>>> {
        if focus.source != ACTIVITY_SESSIONS_SOURCE || !focus.matches_original_scope(context) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let (membership, subject, resource, peers) = match self {
            Self::Observed { subject, resource, peers } => {
                (RequestMemoryMembership::Observed, Some(subject), resource, peers)
            }
            Self::Unverified => (RequestMemoryMembership::Unverified, None, None, Vec::new()),
            Self::NotObserved => (RequestMemoryMembership::NotObserved, None, None, Vec::new()),
        };
        let result = ActivityRequestMemoryFocusResult {
            focus: focus.clone(),
            observed_from: context.observed_from.clone(),
            observed_until: context.observed_until.clone(),
            source: FocusSourceState::Matched,
            membership,
            subject,
            resource,
            peers,
        };
        result.matches_observations(grants).then_some(result).ok_or_else(|| CollectionStop::InvalidPage.error())
    }
}

#[cfg(test)]
mod tests;
