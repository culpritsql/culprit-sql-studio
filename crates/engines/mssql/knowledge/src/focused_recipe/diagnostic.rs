//! SQL Server follow-up questions preserve the precise earlier request, including every
//! selected participant and page receipt when moving from one lookup to the next.
use super::MssqlFocusedRecipeKind;
use crate::dataset::FocusedSelection;
use crate::request_work::{
    page_waits::{
        PageWaitObservation,
        capture::{ActivityRequestSelector, AskedRequests, RequestsOfPoll, can_be_asked, waiting_tasks},
        focus::{holders::PageTaskHolderFocus, writers::PageWaitWriterFocus},
    },
    participant::MssqlRequestFocus,
};
use culprit_model::{Result, StateSourceCoverage, i18n::Message};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeReadContext,
    activity::{
        ActivityFrameEvidence, ActivityLock, ActivityRequestFocus, ActivityWaitFocus, AskedChain, RequestPoint,
        RequestSession,
    },
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum MssqlDiagnosticFocus<Row> {
    PageWait {
        focus: Box<ActivityWaitFocus<Row>>,
        /// The others who waited for this page. `None` if the texts of all of them are known.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        waiters: Option<AskedChain>,
    },
    PageWaitWriters {
        focus: Box<PageWaitWriterFocus<Row>>,
    },
    PageTaskHolders {
        focus: Box<PageTaskHolderFocus<Row>>,
    },
    RequestMemory {
        focus: Box<ActivityRequestFocus<Row>>,
        /// The others who have or await query memory. `None` if the texts of all of them are known.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        others: Option<AskedChain>,
    },
    CompilationAdmission {
        focus: Box<ActivityRequestFocus<Row>>,
        /// The others who waited to compile. `None` if the texts of all of them are known.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        waiters: Option<AskedChain>,
    },
    /// The incident participant justifies a bounded population lookup. It never makes other task rows this
    /// request's exclusive population; every result still names the exact earlier Activity capture.
    PageWaitTasks {
        focus: Box<ActivityRequestFocus<Row>>,
        original_context: Box<NativeReadContext>,
        original_requests: AskedRequests,
    },
}

impl<Row> MssqlDiagnosticFocus<Row> {
    pub fn participant(&self) -> &ActivityRequestFocus<Row> {
        match self {
            Self::PageWait { focus, .. } => &focus.participant,
            Self::PageWaitWriters { focus } => &focus.waiter.participant,
            Self::PageTaskHolders { focus } => &focus.participant,
            Self::RequestMemory { focus, .. }
            | Self::CompilationAdmission { focus, .. }
            | Self::PageWaitTasks { focus, .. } => focus,
        }
    }
    pub fn participant_mut(&mut self) -> &mut ActivityRequestFocus<Row> {
        match self {
            Self::PageWait { focus, .. } => &mut focus.participant,
            Self::PageWaitWriters { focus } => &mut focus.waiter.participant,
            Self::PageTaskHolders { focus } => &mut focus.participant,
            Self::RequestMemory { focus, .. }
            | Self::CompilationAdmission { focus, .. }
            | Self::PageWaitTasks { focus, .. } => focus,
        }
    }
    pub fn recipe(&self) -> MssqlFocusedRecipeKind {
        match self {
            Self::PageWait { .. } => MssqlFocusedRecipeKind::PageWait,
            Self::PageWaitWriters { .. } => MssqlFocusedRecipeKind::PageWaitWriters,
            Self::PageTaskHolders { .. } => MssqlFocusedRecipeKind::PageTaskHolders,
            Self::RequestMemory { .. } => MssqlFocusedRecipeKind::RequestMemory,
            Self::CompilationAdmission { .. } => MssqlFocusedRecipeKind::CompilationAdmission,
            Self::PageWaitTasks { .. } => MssqlFocusedRecipeKind::PageWaitTasks,
        }
    }

    pub fn original_context(&self) -> Option<&NativeReadContext> {
        if let Self::PageWaitTasks { original_context, .. } = self { Some(original_context) } else { None }
    }

    /// The request whose tasks the answer counts, and how many others the question has no room for. The other questions have a report of their own.
    fn counted(&self) -> Option<(&ActivityRequestFocus<Row>, u32)> {
        match self {
            Self::PageWaitTasks { focus, original_requests, .. } => Some((focus, original_requests.left_out)),
            Self::PageWait { .. }
            | Self::PageWaitWriters { .. }
            | Self::PageTaskHolders { .. }
            | Self::RequestMemory { .. }
            | Self::CompilationAdmission { .. } => None,
        }
    }

    /// The words for what [`Self::found`] counted.
    pub fn finding(&self, found: Option<u32>) -> Option<Message> {
        self.counted().map(|(_, left_out)| super::waiting_tasks(found, left_out))
    }

    pub fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        match self {
            Self::PageWaitWriters { focus } => focus.references().collect(),
            Self::PageTaskHolders { focus } => vec![&focus.participant.parent, &focus.page],
            _ => vec![&self.participant().parent],
        }
    }
}

impl<N: RequestSession, L: ActivityLock> MssqlDiagnosticFocus<RequestPoint<N, L>> {
    /// How often the answer has what this incident asked for. None if the question's own report says it, or if the read
    /// can't tell.
    pub fn found<'a>(
        &self,
        sources: &[StateSourceCoverage],
        pages: impl IntoIterator<Item = &'a PageWaitObservation<RequestPoint<N, L>>>,
    ) -> Result<Option<u32>>
    where
        N: 'a,
        L: 'a,
    {
        self.counted().map_or(Ok(None), |(request, _)| waiting_tasks(&request.original.key, sources, pages))
    }

    /// Only the original session census can authorize reading tasks from its member.
    pub fn supports_page_task_population<Source>(
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> bool {
        frame.context().has_qualified_local_owner()
            && frame.context().database_writable.is_some()
            && frame.native().scope == culprit_model::MeasurementScope::Database
            && frame.context().target.database().is_some()
            && frame.context().target.engine() == crate::ID
            && frame.source_name() == culprit_protocol::activity::ACTIVITY_SESSIONS_SOURCE
    }

    /// Every eligible request of the poll. The question names as many of them as it has room for and counts the rest.
    pub fn page_wait_task_requests<Source>(
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> culprit_model::Result<RequestsOfPoll> {
        if !frame.read_complete() || frame.context().target.engine() != crate::ID {
            return Err(culprit_protocol::CollectionStop::InvalidPage.error());
        }
        let mut requests = Vec::new();
        for row in frame.rows() {
            let observation = row.observation;
            if !frame.has_session_generation_authority(&observation.key.session)
                || observation.scope != culprit_model::ActivityScopeBasis::RequestDatabase
                || observation.key.request.is_none()
            {
                continue;
            }
            let Some(statement_identity) = &observation.statement_identity else { continue };
            if row.reference.is_none() {
                return Err(culprit_protocol::CollectionStop::InvalidPage.error());
            }
            let named = ActivityRequestSelector {
                key: observation.key.clone(),
                statement_identity: statement_identity.clone(),
            };
            requests.push((observation, named));
        }
        Ok(RequestsOfPoll::of(requests))
    }

    /// Only a question of the whole poll has room for what the others ran.
    pub fn ask_about(&mut self, others: AskedChain) {
        if let Self::PageWait { waiters: named, .. }
        | Self::CompilationAdmission { waiters: named, .. }
        | Self::RequestMemory { others: named, .. } = self
        {
            *named = Some(others);
        }
    }

    pub fn is_valid(&self) -> bool {
        if self.participant().target.engine() != crate::ID {
            return false;
        }
        match self {
            Self::PageWait { focus, waiters } => {
                focus.is_valid() && waiters.as_ref().is_none_or(|waiters| focus.participant.accepts_chain(waiters))
            }
            Self::PageWaitWriters { focus } => focus.is_valid(),
            Self::PageTaskHolders { focus } => focus.is_valid(),
            Self::RequestMemory { focus, others } => {
                focus.is_request_memory_focus() && others.as_ref().is_none_or(|others| focus.accepts_chain(others))
            }
            Self::CompilationAdmission { focus, waiters } => {
                focus.is_compilation_admission_focus()
                    && waiters.as_ref().is_none_or(|waiters| focus.accepts_chain(waiters))
            }
            Self::PageWaitTasks { focus, original_context, original_requests } => {
                focus.is_page_wait_tasks_focus(original_context)
                    && can_be_asked(original_requests)
                    && original_requests.named.iter().any(|request| {
                        request.key == focus.original.key
                            && focus.statement_identity.as_ref() == Some(&request.statement_identity)
                    })
            }
        }
    }
}

impl<Row: Clone> From<FocusedSelection<'_, Row>> for MssqlDiagnosticFocus<Row> {
    fn from(selection: FocusedSelection<'_, Row>) -> Self {
        match selection {
            FocusedSelection::RequestMemory { focus, others } => {
                Self::RequestMemory { focus: Box::new(focus.clone()), others: others.cloned() }
            }
            FocusedSelection::CompilationAdmission { focus, waiters, .. } => {
                Self::CompilationAdmission { focus: Box::new(focus.clone()), waiters: waiters.cloned() }
            }
            FocusedSelection::PageWait { focus, waiters, .. } => {
                Self::PageWait { focus: Box::new(focus.clone()), waiters: waiters.cloned() }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{activity::MssqlActivityPoint, test_support::page_waits::holder};

    #[test]
    fn only_the_question_about_all_tasks_says_how_many_waited() {
        let (holders, original_context, _) = holder();
        let about = |left_out| MssqlDiagnosticFocus::PageWaitTasks {
            focus: Box::new(holders.participant.clone()),
            original_context: Box::new(original_context.clone()),
            original_requests: AskedRequests { named: vec![], left_out },
        };
        let tasks = about(0);
        for (found, said) in [
            (Some(0), "none of this query's tasks waited"),
            (Some(1), "one of this query's tasks waited"),
            (Some(3), "3 of this query's tasks waited"),
            (None, "can't say how many waited"),
        ] {
            let words = tasks.finding(found).unwrap().render();
            assert!(words.contains(said), "{words}");
            assert!(!words.contains("left out"), "{words}");
            let of_a_longer_list = about(1234).finding(found).unwrap().render();
            assert!(of_a_longer_list.starts_with(&words), "{of_a_longer_list}");
            assert!(of_a_longer_list.contains("Requests left out: 1,234."), "{of_a_longer_list}");
        }
        let holders = MssqlDiagnosticFocus::PageTaskHolders { focus: Box::new(holders) };
        assert_eq!(holders.finding(Some(1)), None, "its answer names the holder");
        assert_eq!(holders.found(&[], std::iter::empty::<&PageWaitObservation<MssqlActivityPoint>>()).unwrap(), None);
    }
}
