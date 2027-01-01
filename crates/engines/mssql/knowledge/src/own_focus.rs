//! What SQL Server's follow-up questions are about, which incident may ask them, and how its facts carry them.
use crate::{
    dataset::{FocusedSelection, MssqlDataset},
    diagnostic_report::MssqlDiagnosticReport,
    diagnostic_signal::{BEFORE_CURRENT_WORK, MssqlDiagnosticSignal},
    facts::MssqlFact,
    focused_recipe::{self, MssqlFocusedRecipeKind, diagnostic::MssqlDiagnosticFocus},
    request_work::{
        page_waits::{
            capture::{can_be_asked, waiting_tasks},
            focus::{holders::PageTaskHolderFocus, writers::PageWaitWriterFocus},
        },
        participant::{MssqlRequestFocus, waits_for_its_workers},
        works_there,
    },
};
use culprit_model::{ActivityKey, Result, StateSourceCoverage, i18n::Message, locate_error};
use culprit_protocol::{
    CollectionStop, CollectionSubject, DatasetFields, DiagnosticEvidenceRef, NativeReadContext, SourcePartition,
    activity::{
        ActivityFocusSource, ActivityFrameEvidence, ActivityLock, ActivityRequestFocus, ActivityWaitFocus, AskedChain,
        RequestPoint, RequestSession, RequestWork, SnapshotSelectionFocus,
    },
    collection_selection::{CollectionSelection, SnapshotInput},
    collector_fleet::{DiagnosticAnalysisIssue, MissingIdentity},
    diagnostic_revision::FocusPlan,
    own_focus::{AskingIncident, FocusedQuestion, QuestionRead},
};

impl<N: RequestSession, L: ActivityLock> FocusedQuestion for MssqlDiagnosticFocus<RequestPoint<N, L>>
where
    RequestPoint<N, L>: Clone,
{
    type Request = RequestPoint<N, L>;
    type Dataset = MssqlDataset;
    type Recipe = MssqlFocusedRecipeKind;
    type Signal = MssqlDiagnosticSignal;
    type Answer = MssqlDiagnosticReport;

    fn recipe(&self) -> MssqlFocusedRecipeKind {
        match self {
            Self::PageWait { .. } => MssqlFocusedRecipeKind::PageWait,
            Self::PageWaitWriters { .. } => MssqlFocusedRecipeKind::PageWaitWriters,
            Self::PageTaskHolders { .. } => MssqlFocusedRecipeKind::PageTaskHolders,
            Self::BlockingStatements { .. } => MssqlFocusedRecipeKind::BlockingStatements,
            Self::RequestMemory { .. } => MssqlFocusedRecipeKind::RequestMemory,
            Self::CompilationAdmission { .. } => MssqlFocusedRecipeKind::CompilationAdmission,
            Self::PageWaitTasks { .. } => MssqlFocusedRecipeKind::PageWaitTasks,
        }
    }

    fn is_valid(&self) -> bool {
        if self.participant().target.engine() != crate::ID {
            return false;
        }
        match self {
            Self::PageWait { focus, waiters } => {
                focus.is_valid() && waiters.as_ref().is_none_or(|waiters| focus.participant.accepts_chain(waiters))
            }
            Self::PageWaitWriters { focus } => focus.is_valid(),
            Self::PageTaskHolders { focus } => focus.is_valid(),
            Self::BlockingStatements { focus, chain } => crate::activity::blocking::accepts(focus, chain),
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

    fn participant(&self) -> &ActivityRequestFocus<RequestPoint<N, L>> {
        match self {
            Self::PageWait { focus, .. } => &focus.participant,
            Self::PageWaitWriters { focus } => &focus.waiter.participant,
            Self::PageTaskHolders { focus } => &focus.participant,
            Self::BlockingStatements { focus, .. }
            | Self::RequestMemory { focus, .. }
            | Self::CompilationAdmission { focus, .. }
            | Self::PageWaitTasks { focus, .. } => focus,
        }
    }

    fn participant_mut(&mut self) -> &mut ActivityRequestFocus<RequestPoint<N, L>> {
        match self {
            Self::PageWait { focus, .. } => &mut focus.participant,
            Self::PageWaitWriters { focus } => &mut focus.waiter.participant,
            Self::PageTaskHolders { focus } => &mut focus.participant,
            Self::BlockingStatements { focus, .. }
            | Self::RequestMemory { focus, .. }
            | Self::CompilationAdmission { focus, .. }
            | Self::PageWaitTasks { focus, .. } => focus,
        }
    }

    fn whole_poll(&self) -> Option<&NativeReadContext> {
        if let Self::PageWaitTasks { original_context, .. } = self { Some(original_context) } else { None }
    }

    fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        match self {
            Self::PageWaitWriters { focus } => focus.references().collect(),
            Self::PageTaskHolders { focus } => vec![&focus.participant.parent, &focus.page],
            _ => vec![&self.participant().parent],
        }
    }

    fn with_participants(mut self, others: AskedChain) -> Option<Self> {
        match &mut self {
            Self::BlockingStatements { focus, chain } => {
                if !crate::activity::blocking::statements::can_read_any(focus, &others) {
                    return None;
                }
                *chain = others;
            }
            Self::PageWait { waiters, .. }
            | Self::CompilationAdmission { waiters, .. }
            | Self::RequestMemory { others: waiters, .. } => *waiters = Some(others),
            Self::PageWaitWriters { .. } | Self::PageTaskHolders { .. } | Self::PageWaitTasks { .. } => {}
        }
        Some(self)
    }

    fn missing_right(&self) -> Option<Message> {
        focused_recipe::missing_right(self.recipe())
    }

    fn finding(&self, found: Option<u32>) -> Option<Message> {
        self.counted().map(|(_, left_out)| focused_recipe::waiting_tasks(found, left_out))
    }

    fn next(incident: &impl AskingIncident<Self::Request, Self::Signal, Self::Answer>) -> Vec<MssqlFocusedRecipeKind> {
        if incident.is_lock_wait() {
            return vec![MssqlFocusedRecipeKind::BlockingStatements];
        }
        if incident.is_slow_request() {
            return vec![BEFORE_CURRENT_WORK];
        }
        incident.own_signal().map(|signal| signal.primary_questions(incident.own_answer())).unwrap_or_default()
    }

    fn about_request<Source: ActivityFocusSource>(
        incident: &impl AskingIncident<Self::Request, Self::Signal, Self::Answer>,
        request: std::result::Result<ActivityRequestFocus<Self::Request>, MissingIdentity>,
        seen: &Self::Request,
        poll: Option<&ActivityFrameEvidence<'_, Self::Request, Source>>,
    ) -> Result<FocusPlan<Self>> {
        if incident.is_lock_wait() {
            let focus = match request {
                Ok(focus) => focus,
                Err(part) => return Ok(part.into()),
            };
            let Some(frame) = poll else { return Ok(FocusPlan::NotRequired) };
            let observed = frame
                .established_row(&seen.key)
                .is_some_and(|(_, parent)| focus.matches_original_capture(parent, frame.context()));
            if !observed || !incident.is_about(&focus) || !crate::activity::blocking::accepts_focus(&focus) {
                return Ok(FocusPlan::Unavailable(DiagnosticAnalysisIssue::EvidenceUnavailable));
            }
            return Ok(FocusPlan::Ready(Box::new(Self::BlockingStatements {
                focus: Box::new(focus),
                chain: AskedChain::none(),
            })));
        }
        if incident.is_slow_request() {
            return poll.map_or(Ok(FocusPlan::NotRequired), |poll| about_tasks(request, seen, poll));
        }
        let Some(signal) = incident.own_signal() else { return Ok(FocusPlan::NotRequired) };
        if matches!(signal, MssqlDiagnosticSignal::PageWait { .. }) {
            let plan = signal.plan_page_wait(incident.scope().follows_sessions(), request, seen);
            return Ok(plan.bind(|focus| Self::PageWait { focus, waiters: None }));
        }
        let Some(about) = signal.question_about_request() else { return Ok(FocusPlan::NotRequired) };
        let focus = match request {
            Ok(focus) => focus,
            Err(part) => return Ok(part.into()),
        };
        if let Some(part) = focus.partition.missing_part() {
            return Ok(part.into());
        }
        if !works_there(seen.scope) {
            return Ok(MissingIdentity::Database.into());
        }
        if seen.work() == RequestWork::Unnamed {
            return Ok(MissingIdentity::Statement.into());
        }
        Ok(FocusPlan::Ready(Box::new(about(Box::new(focus)))))
    }

    fn asks_about(&self, request: &ActivityKey) -> bool {
        match self {
            Self::PageWaitTasks { original_requests, .. } => {
                original_requests.named.iter().any(|named| named.key == *request)
            }
            _ => self.participant().original.key == *request,
        }
    }

    fn is_asked_by(&self, incident: &impl AskingIncident<Self::Request, Self::Signal, Self::Answer>) -> bool {
        match self {
            Self::PageWait { focus, .. } => asks_about_page(incident, focus),
            Self::PageWaitWriters { focus } => asks_about_writers(incident, focus),
            Self::PageTaskHolders { focus } => asks_about_holders(incident, focus),
            Self::BlockingStatements { focus, chain } => {
                incident.is_lock_wait() && incident.is_about(focus) && crate::activity::blocking::accepts(focus, chain)
            }
            Self::RequestMemory { focus, .. } => asks_about_memory(incident, focus),
            Self::CompilationAdmission { focus, .. } => asks_about_compiling(incident, focus),
            Self::PageWaitTasks { focus, original_context, .. } => asks_about_tasks(incident, focus, original_context),
        }
    }

    fn of_request(
        dataset: MssqlDataset,
        focus: &SnapshotSelectionFocus<Self::Request>,
        partition: Option<&SourcePartition>,
    ) -> Option<Self> {
        FocusedSelection::from_parts(dataset, focus, partition).map(Self::from)
    }

    fn recipe_of_request(
        dataset: MssqlDataset,
        focus: &SnapshotSelectionFocus<Self::Request>,
        partition: Option<&SourcePartition>,
    ) -> Option<MssqlFocusedRecipeKind> {
        FocusedSelection::from_parts(dataset, focus, partition).map(|selection| selection.recipe())
    }

    fn admit_request(
        dataset: MssqlDataset,
        focus: &SnapshotSelectionFocus<Self::Request>,
        partition: Option<&SourcePartition>,
        subject: &CollectionSubject,
    ) -> Result<()> {
        FocusedSelection::from_parts(dataset, focus, partition)
            .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?
            .validate(subject)
    }
}

impl<N, L, Source, Row> QuestionRead<MssqlFact<RequestPoint<N, L>, Source, Row>>
    for MssqlDiagnosticFocus<RequestPoint<N, L>>
where
    N: RequestSession,
    L: ActivityLock,
    RequestPoint<N, L>: Clone,
{
    fn selection<D, Target, Focus, Execution>(
        &self,
        partition: Option<&SourcePartition>,
        target: impl Fn(MssqlFact<RequestPoint<N, L>, Source, Row>) -> Target,
    ) -> Option<CollectionSelection<D, RequestPoint<N, L>, Target, Focus, Execution>>
    where
        D: From<MssqlDataset>,
    {
        let rules = focused_recipe::rules(self.recipe());
        if self.participant().target.engine() != crate::ID || partition.is_some() && !rules.recipe.shared_execution {
            return None;
        }
        let of = |fact| SnapshotInput::Target(Box::new(target(fact)));
        let about = |focus| SnapshotInput::Focused { focus, partition: partition.cloned().map(Box::new) };
        let input = match self {
            Self::PageWait { focus, waiters } => {
                about(SnapshotSelectionFocus::Wait { focus: focus.clone(), waiters: waiters.clone() })
            }
            Self::BlockingStatements { focus, chain: others }
            | Self::CompilationAdmission { focus, waiters: Some(others) }
            | Self::RequestMemory { focus, others: Some(others) } => {
                about(SnapshotSelectionFocus::RequestAmongOthers { focus: focus.clone(), others: others.clone() })
            }
            Self::CompilationAdmission { focus, waiters: None } | Self::RequestMemory { focus, others: None } => {
                about(SnapshotSelectionFocus::Request(focus.clone()))
            }
            Self::PageWaitWriters { focus } => of(MssqlFact::PageWaitWritersSelection(focus.clone())),
            Self::PageTaskHolders { focus } => of(MssqlFact::PageTaskHoldersSelection(focus.clone())),
            Self::PageWaitTasks { focus, original_context, original_requests } => {
                of(MssqlFact::PageWaitTasksSelection {
                    activity: focus.parent.capture_ref(),
                    original_context: original_context.clone(),
                    original_requests: original_requests.clone(),
                })
            }
        };
        Some(CollectionSelection::Snapshot { dataset: DatasetFields::Native(rules.dataset.into()), input: Some(input) })
    }

    fn of_target(
        target: &MssqlFact<RequestPoint<N, L>, Source, Row>,
        dataset: DatasetFields<MssqlDataset>,
    ) -> Option<Self> {
        target.selection_recipe_kind(dataset)?;
        match target {
            MssqlFact::PageWaitWritersSelection(focus) => Some(Self::PageWaitWriters { focus: focus.clone() }),
            MssqlFact::PageTaskHoldersSelection(focus) => Some(Self::PageTaskHolders { focus: focus.clone() }),
            _ => None,
        }
    }

    fn of_answer(scope: &MssqlFact<RequestPoint<N, L>, Source, Row>) -> Option<Self> {
        Some(match scope {
            MssqlFact::BlockingStatementsScope { result } => {
                Self::BlockingStatements { focus: Box::new(result.focus.clone()), chain: result.asked.clone() }
            }
            MssqlFact::FocusedRequestMemoryScope { result } => {
                Self::RequestMemory { focus: Box::new(result.focus.clone()), others: None }
            }
            MssqlFact::FocusedCompilationAdmissionScope { result } => {
                Self::CompilationAdmission { focus: Box::new(result.focus.clone()), waiters: None }
            }
            MssqlFact::FocusedPageWaitScope { result } => {
                Self::PageWait { focus: Box::new(result.focus.clone()), waiters: None }
            }
            MssqlFact::PageWaitWritersScope { focus, .. } => Self::PageWaitWriters { focus: focus.clone() },
            MssqlFact::PageTaskHoldersScope { focus, .. } => Self::PageTaskHolders { focus: focus.clone() },
            _ => return None,
        })
    }

    /// A page that a task waits for. The request of the task doesn't say so itself.
    fn finds_incidents(scope: &MssqlFact<RequestPoint<N, L>, Source, Row>) -> bool {
        matches!(scope, MssqlFact::PageWaitTargetsScope { .. })
    }

    fn found(
        &self,
        sources: &[StateSourceCoverage],
        rows: &[&MssqlFact<RequestPoint<N, L>, Source, Row>],
    ) -> Result<Option<u32>> {
        let Some((request, _)) = self.counted() else { return Ok(None) };
        let pages = rows.iter().filter_map(|fact| match fact {
            MssqlFact::PageWait(page) => Some(&**page),
            _ => None,
        });
        waiting_tasks(&request.original.key, sources, pages)
    }
}

/// The tasks of everybody in the poll. Only a request that waits for its workers there has tasks worth asking about.
fn about_tasks<N: RequestSession, L: ActivityLock, Source: ActivityFocusSource>(
    request: std::result::Result<ActivityRequestFocus<RequestPoint<N, L>>, MissingIdentity>,
    seen: &RequestPoint<N, L>,
    poll: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
) -> Result<FocusPlan<MssqlDiagnosticFocus<RequestPoint<N, L>>>>
where
    RequestPoint<N, L>: Clone,
{
    if !poll.read_complete() {
        return Ok(FocusPlan::Unavailable(DiagnosticAnalysisIssue::EvidenceUnavailable));
    }
    if !waits_for_its_workers(seen) {
        return Ok(FocusPlan::NotRequired);
    }
    let focus = match request {
        Ok(focus) => focus,
        Err(part) => return Ok(part.into()),
    };
    let context = poll.context();
    if !focus.is_page_wait_tasks_focus(context) {
        let of_request = match focus.statement_identity {
            None => MissingIdentity::Statement,
            Some(_) => MissingIdentity::Database,
        };
        return Ok(context.missing_part().unwrap_or(of_request).into());
    }
    let original_requests = MssqlDiagnosticFocus::page_wait_task_requests(poll)?.asked_about(&focus.original.key);
    Ok(FocusPlan::Ready(Box::new(MssqlDiagnosticFocus::PageWaitTasks {
        focus: Box::new(focus),
        original_context: Box::new(context.clone()),
        original_requests,
    })))
}

/// Anybody who waits for the page can be asked about it.
pub fn asks_about_page<N: RequestSession, L: ActivityLock>(
    incident: &impl AskingIncident<RequestPoint<N, L>, MssqlDiagnosticSignal, MssqlDiagnosticReport>,
    focus: &ActivityWaitFocus<RequestPoint<N, L>>,
) -> bool {
    focus.is_valid() && shows_the_page(incident, focus)
}

fn shows_the_page<N: RequestSession, L: ActivityLock>(
    incident: &impl AskingIncident<RequestPoint<N, L>, MssqlDiagnosticSignal, MssqlDiagnosticReport>,
    focus: &ActivityWaitFocus<RequestPoint<N, L>>,
) -> bool {
    incident.has_seen(focus.participant())
        && incident.own_signal().is_some_and(|signal| signal.identifies_page_wait(focus))
}

/// Its writers are looked for only after a read found the page.
pub fn asks_about_writers<N: RequestSession, L: ActivityLock>(
    incident: &impl AskingIncident<RequestPoint<N, L>, MssqlDiagnosticSignal, MssqlDiagnosticReport>,
    focus: &PageWaitWriterFocus<RequestPoint<N, L>>,
) -> bool {
    focus.is_valid()
        && shows_the_page(incident, &focus.waiter)
        && incident.own_answer().is_some_and(|answer| answer.matches_writer_focus(focus))
}

/// The task keeps its own original receipt and resource even if its coordinator waited on something else.
pub fn asks_about_holders<N: RequestSession, L: ActivityLock>(
    incident: &impl AskingIncident<RequestPoint<N, L>, MssqlDiagnosticSignal, MssqlDiagnosticReport>,
    focus: &PageTaskHolderFocus<RequestPoint<N, L>>,
) -> bool {
    incident.own_signal().is_some_and(|signal| signal.matches_task(incident.scope(), focus))
}

pub fn asks_about_memory<N: RequestSession, L: ActivityLock>(
    incident: &impl AskingIncident<RequestPoint<N, L>, MssqlDiagnosticSignal, MssqlDiagnosticReport>,
    focus: &ActivityRequestFocus<RequestPoint<N, L>>,
) -> bool {
    incident.has_seen(focus) && incident.own_signal().is_some_and(|signal| signal.matches_request_memory(focus))
}

pub fn asks_about_compiling<N: RequestSession, L: ActivityLock>(
    incident: &impl AskingIncident<RequestPoint<N, L>, MssqlDiagnosticSignal, MssqlDiagnosticReport>,
    focus: &ActivityRequestFocus<RequestPoint<N, L>>,
) -> bool {
    incident.has_seen(focus) && incident.own_signal().is_some_and(|signal| signal.matches_compilation_admission(focus))
}

/// Only the poll that opened the incident shows which tasks a slow request had then.
pub fn asks_about_tasks<N: RequestSession, L: ActivityLock>(
    incident: &impl AskingIncident<RequestPoint<N, L>, MssqlDiagnosticSignal, MssqlDiagnosticReport>,
    focus: &ActivityRequestFocus<RequestPoint<N, L>>,
    context: &NativeReadContext,
) -> bool {
    focus.parent == *incident.opened_by()
        && incident.is_slow_request()
        && incident.is_about(focus)
        && focus.is_page_wait_tasks_focus(context)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::page_waits::{identified_request, request, writer};
    use culprit_mssql_portable::reports::page_holders::{ActivityRequestSelector, AskedRequests};

    /// The same request number of another session is another request. What a question finds says nothing about that one.
    #[test]
    fn a_question_about_one_request_is_about_no_other() {
        let focus = identified_request();
        let (own, other) = (focus.original.key.clone(), request("another session").key);
        let question = MssqlDiagnosticFocus::RequestMemory { focus: Box::new(focus), others: None };
        assert!(question.asks_about(&own) && !question.asks_about(&other));
    }

    /// A question about waiting tasks names several requests of one poll, and it's about each of them.
    #[test]
    fn a_question_about_waiting_tasks_is_about_every_request_that_it_names() {
        let focus = identified_request();
        let of = |key: ActivityKey| ActivityRequestSelector {
            key,
            statement_identity: focus.original.statement_identity.clone().unwrap(),
        };
        let [own, second, unnamed] =
            [focus.original.key.clone(), request("a second session").key, request("a third session").key];
        let original_requests = AskedRequests { named: vec![of(own.clone()), of(second.clone())], left_out: 1 };
        let question = MssqlDiagnosticFocus::PageWaitTasks {
            focus: Box::new(focus),
            original_context: Box::new(writer().1),
            original_requests,
        };
        assert_eq!([&own, &second, &unnamed].map(|request| question.asks_about(request)), [true, true, false]);
    }
}
