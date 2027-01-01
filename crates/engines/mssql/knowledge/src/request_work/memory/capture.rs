//! Original request coordinates and rows from the held execution-grant source.
use super::{
    NativeExecutionGrant, RequestGrantAssociation,
    choice::{Choice, RequestNumber},
    focused::ActivityRequestMemoryFocusResult,
};
use crate::activity::reads::held::blocking::RecordedWork;
use crate::local_source::HiddenServer;
use crate::request_work::{
    asked_texts::{self, AskedTexts},
    participant::{MssqlRequestFocus, is_result_output},
};
use culprit_model::{
    NativeIdentity, Result,
    coverage::{SourcePart, WhyPartial},
};
use culprit_mssql_portable::reports::focus::{FocusSourceState, RequestMemoryMembership};
use culprit_protocol::activity::{
    ACTIVITY_SESSIONS_SOURCE, ActivityLock, ActivityRequestFocus, AskedChain, RequestPoint, RequestSession,
};
use culprit_protocol::{
    CollectionStop, NativeReadContext, request_work::NativeRequestOrigin, source_read::SourceReadExecutionScope,
};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub struct GrantLookup {
    pub origin: NativeRequestOrigin,
    /// `None` if the server hid it from the poll.
    pub epoch: Option<String>,
    /// The output-wait investigation also requires this qualified owner.
    pub execution: Option<SourceReadExecutionScope>,
    /// What the poll had recorded of everybody whom the question names. `None` if it asks for no texts of others.
    pub ran: Option<Vec<RecordedWork>>,
}

pub enum GrantParticipants {
    Observed { subject: NativeIdentity, resource: Option<NativeIdentity>, peers: u32 },
    NotObserved,
    Unverified,
}

pub struct GrantRead {
    pub context: NativeReadContext,
    pub complete_scope: bool,
    pub hidden: HiddenServer,
    pub participants: Option<GrantParticipants>,
    /// Set if there were more requests than the read describes.
    pub choice: Option<Choice>,
    pub grants: Vec<NativeExecutionGrant>,
    pub unread_counts: Vec<culprit_model::coverage::UnreadCount>,
    pub unfit_rows: Vec<culprit_model::coverage::UnfitRows>,
    /// What everybody ran whom the question names. `None` if nobody asked.
    pub texts: Option<AskedTexts>,
}

impl GrantRead {
    pub fn coverage(&self) -> Result<culprit_model::StateSourceCoverage> {
        let records = u32::try_from(self.grants.len()).map_err(|_| CollectionStop::InvalidPage.error())?;
        let part = self.part(records);
        let unlisted = self.choice.as_ref().filter(|_| part.is_some()).and_then(Choice::unlisted);
        let coverage = culprit_model::StateSourceCoverage::collected(
            culprit_model::Source::CURRENT_REQUEST_MEMORY.name.into(),
            records,
        )
        .with_part(self.why_partial().map(SourcePart::Because))
        .with_part(part)
        .with_query_memory(unlisted)
        .with_unread_counts(self.unread_counts.clone())
        .with_unfit_rows(self.unfit_rows.clone());
        Ok(match self.participants {
            // Whoever asked about one request has to know the server, whether or not that request has memory.
            Some(_) => coverage.with_hidden_start(self.hidden.start().cloned()),
            None => self.hidden.mark(coverage),
        })
    }
}

impl GrantRead {
    fn why_partial(&self) -> Option<WhyPartial> {
        let is_checked =
            |grant: &NativeExecutionGrant| grant.request_association == RequestGrantAssociation::GenerationChecked;
        let why = if self.grants.iter().all(is_checked) { WhyPartial::UnknownServer } else { WhyPartial::RequestsGone };
        (!self.complete_scope).then_some(why)
    }

    /// A question is about the memory for which its request waits, so only those with the same one were left out of it.
    fn part(&self, records: u32) -> Option<SourcePart> {
        let choice = self.choice.as_ref()?;
        match &self.participants {
            None => choice.part(records, None),
            Some(GrantParticipants::Observed { resource: Some(resource), .. }) => choice.part(records, Some(resource)),
            Some(_) => None,
        }
    }
}

impl GrantLookup {
    /// The request of the incident first, and then everybody whom the question names and who ran a request.
    pub fn asked_requests(&self) -> Result<Vec<RequestNumber>> {
        let origin = self.origin.as_origin();
        let named = self.ran.iter().flatten().map(RecordedWork::key);
        let asked = std::iter::once(origin.actor).chain(named).filter_map(|key| Some((key, key.request.as_ref()?)));
        let number = |id: &str| id.parse::<i64>().map_err(|_| crate::row::invalid_data());
        asked.map(|(key, request)| Ok((number(&key.session.id)?, number(&request.id)?))).collect()
    }

    pub fn for_request<N: RequestSession, L: ActivityLock>(
        focus: &ActivityRequestFocus<RequestPoint<N, L>>,
        others: Option<&AskedChain>,
        execution: Option<&SourceReadExecutionScope>,
    ) -> Result<Self> {
        if focus.source != ACTIVITY_SESSIONS_SOURCE
            || !focus.is_request_memory_focus()
            || !focus.request_origin().is_placed()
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
            ran: others.map(|others| asked_texts::recorded(focus, others)),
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
            Self::Unverified => (RequestMemoryMembership::Unverified, None, None, 0),
            Self::NotObserved => (RequestMemoryMembership::NotObserved, None, None, 0),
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
            others: None,
        };
        result.matches_observations(grants).then_some(result).ok_or_else(|| CollectionStop::InvalidPage.error())
    }
}

#[cfg(test)]
mod tests;
