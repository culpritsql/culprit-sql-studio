//! SQL Server follow-up questions preserve the precise earlier request, including every
//! selected participant and page receipt when moving from one lookup to the next.
use crate::dataset::FocusedSelection;
use crate::request_work::{
    page_waits::{
        capture::{ActivityRequestSelector, AskedRequests, RequestsOfPoll},
        focus::{holders::PageTaskHolderFocus, writers::PageWaitWriterFocus},
    },
    works_there,
};
use culprit_model::MeasurementScope;
use culprit_protocol::{
    CollectionTarget, NativeReadContext,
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
    /// The original participants. This question cannot say whether the wait continues.
    BlockingStatements {
        focus: Box<ActivityRequestFocus<Row>>,
        chain: AskedChain,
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
    /// The request whose tasks the answer counts, and how many others the question has no room for. The other questions have a report of their own.
    pub(crate) fn counted(&self) -> Option<(&ActivityRequestFocus<Row>, u32)> {
        match self {
            Self::PageWaitTasks { focus, original_requests, .. } => Some((focus, original_requests.left_out)),
            Self::PageWait { .. }
            | Self::PageWaitWriters { .. }
            | Self::PageTaskHolders { .. }
            | Self::BlockingStatements { .. }
            | Self::RequestMemory { .. }
            | Self::CompilationAdmission { .. } => None,
        }
    }
}

impl<N: RequestSession, L: ActivityLock> MssqlDiagnosticFocus<RequestPoint<N, L>> {
    /// Only the original session census can authorize reading tasks from its member.
    pub fn supports_page_task_population<Source>(
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> bool {
        let of_the_poll = match frame.context().target {
            CollectionTarget::Database(_) => MeasurementScope::Database,
            _ => MeasurementScope::Server,
        };
        frame.context().has_qualified_local_owner()
            && frame.context().missing_part().is_none()
            && frame.native().scope == of_the_poll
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
                || !works_there(observation.scope)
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
}

impl<Row: Clone> From<FocusedSelection<'_, Row>> for MssqlDiagnosticFocus<Row> {
    fn from(selection: FocusedSelection<'_, Row>) -> Self {
        match selection {
            FocusedSelection::BlockingStatements { focus, chain } => {
                Self::BlockingStatements { focus: Box::new(focus.clone()), chain: chain.clone() }
            }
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
    use crate::{activity::MssqlActivityPoint, facts::MssqlFact, test_support::page_waits::holder};
    use culprit_protocol::own_focus::{FocusedQuestion, QuestionRead};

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
            assert!(of_a_longer_list.contains("Requests left out: 1.2K."), "{of_a_longer_list}");
        }
        let holders = MssqlDiagnosticFocus::PageTaskHolders { focus: Box::new(holders) };
        assert_eq!(holders.finding(Some(1)), None, "its answer names the holder");
        let no_rows: [&MssqlFact<MssqlActivityPoint, (), ()>; 0] = [];
        assert_eq!(holders.found(&[], &no_rows).unwrap(), None);
    }
}
