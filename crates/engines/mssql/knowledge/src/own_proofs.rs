//! Which earlier captures SQL Server's questions, and the facts that name what a read was for, are made from, and what
//! those captures have to show.
use crate::{
    facts::MssqlFact,
    focused_recipe::diagnostic::MssqlDiagnosticFocus,
    request_work::page_waits::{
        PageWaitObservation,
        capture::AskedRequests,
        focus::{
            PageCapture,
            holders::{PageTaskHolderFocus, matches_task_origin},
            writers::PageWaitWriterFocus,
        },
    },
};
use culprit_model::Result;
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext,
    activity::{ActivityFrameEvidence, ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    own_focus::{BuildsOn, BuiltFrom, FocusedQuestion, LaterRow, Provable},
};

/// A row that a later read of SQL Server found.
type OwnLaterRow<'a, N, L, Source, Row> = LaterRow<'a, Source, MssqlFact<RequestPoint<N, L>, Source, Row>>;

/// What a question, or a read for it, says about earlier captures.
enum Basis<'a, Request> {
    /// A request of a poll. The others of that poll say who blocked it.
    Request(&'a ActivityRequestFocus<Request>),
    /// The requests of a poll that may write the page that one of them waited for, as a later read found it.
    Writers(&'a PageWaitWriterFocus<Request>),
    /// The page that a task of a request of a poll waited for, as a later read found it.
    Holders(&'a PageTaskHolderFocus<Request>),
    /// Every request of a poll.
    Tasks(TasksOfPoll<'a, Request>),
}

struct TasksOfPoll<'a, Request> {
    poll: DiagnosticCaptureRef,
    /// The read, and the requests in it that the question names. An answer names only the poll.
    asked: Option<(&'a NativeReadContext, &'a AskedRequests)>,
    /// The request whose incident asks.
    about: Option<&'a ActivityRequestFocus<Request>>,
}

impl<'a, Request> Basis<'a, Request> {
    fn built_from(self) -> BuiltFrom<'a> {
        let (parent, row): (&DiagnosticEvidenceRef, _) = match self {
            Self::Request(focus) => (&focus.parent, None),
            Self::Writers(focus) => (&focus.waiter.participant.parent, Some(&focus.page)),
            Self::Holders(focus) => (&focus.participant.parent, Some(&focus.page)),
            Self::Tasks(tasks) => return BuiltFrom { poll: tasks.poll, row: None },
        };
        BuiltFrom { poll: parent.capture_ref(), row }
    }
}

impl<N: RequestSession, L: ActivityLock> Basis<'_, RequestPoint<N, L>>
where
    RequestPoint<N, L>: Clone + PartialEq,
{
    fn is_shown_by<Source, Row>(
        &self,
        poll: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
        row: Option<&OwnLaterRow<'_, N, L, Source, Row>>,
    ) -> Result<bool>
    where
        Source: PageCapture<RequestPoint<N, L>>,
    {
        let page =
            row.and_then(|row| if let MssqlFact::PageWait(page) = row.fact { Some((row, &**page)) } else { None });
        Ok(match self {
            Self::Request(focus) => poll.row(&focus.original.key).is_some_and(|seen| {
                seen.reference.is_some_and(|reference| focus.matches_parent(poll.source(), seen.observation, reference))
            }),
            Self::Writers(focus) => page.is_some_and(|(row, page)| {
                focus.matches_activity_frame(poll)
                    && focus.matches_page(row.source, page, row.reference)
                    && was_found_for(row, page, &focus.waiter.participant)
            }),
            Self::Holders(focus) => page.is_some_and(|(row, page)| {
                matches!(row.scope, MssqlFact::PageWaitTargetsScope { .. })
                    && focus.matches_activity_frame(poll)
                    && focus.matches_page(row.source, page, row.reference)
            }),
            Self::Tasks(tasks) => tasks.are_shown_by(poll)?,
        })
    }
}

impl<N: RequestSession, L: ActivityLock> TasksOfPoll<'_, RequestPoint<N, L>>
where
    RequestPoint<N, L>: Clone + PartialEq,
{
    fn are_shown_by<Source: PageCapture<RequestPoint<N, L>>>(
        &self,
        poll: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> Result<bool> {
        if !MssqlDiagnosticFocus::supports_page_task_population(poll) || !poll.read_complete() {
            return Ok(false);
        }
        let Some((context, named)) = self.asked else { return Ok(true) };
        let seen = MssqlDiagnosticFocus::page_wait_task_requests(poll)?;
        Ok(poll.context() == context
            && match self.about {
                Some(focus) => focus.matches_frame(poll) && seen.asked_about(&focus.original.key) == *named,
                None => seen.admits(named),
            })
    }
}

/// A read for one request finds only the page of that request. A read for a whole poll finds the pages of everybody in
/// that poll.
fn was_found_for<N: RequestSession, L: ActivityLock, Source: PageCapture<RequestPoint<N, L>>, Row>(
    row: &OwnLaterRow<'_, N, L, Source, Row>,
    page: &PageWaitObservation<RequestPoint<N, L>>,
    waiter: &ActivityRequestFocus<RequestPoint<N, L>>,
) -> bool
where
    RequestPoint<N, L>: PartialEq,
{
    page.matches_waiter(waiter)
        && match row.scope {
            MssqlFact::FocusedPageWaitScope { result } => {
                result.focus.participant == *waiter && result.accepts_observation(page)
            }
            MssqlFact::PageWaitTargetsScope { original_activity: Some(_), .. } => {
                matches_task_origin(row.source, &waiter.parent, waiter.database_writable)
            }
            MssqlFact::PageWaitTargetsScope { original_activity: None, .. } => true,
            _ => false,
        }
}

impl<Request> MssqlDiagnosticFocus<Request> {
    fn basis(&self) -> Option<Basis<'_, Request>> {
        Some(match self {
            Self::PageWaitWriters { focus } => Basis::Writers(focus),
            Self::PageTaskHolders { focus } => Basis::Holders(focus),
            Self::PageWaitTasks { focus, original_context, original_requests } => Basis::Tasks(TasksOfPoll {
                poll: focus.parent.capture_ref(),
                asked: Some((original_context, original_requests)),
                about: Some(focus),
            }),
            Self::PageWait { .. } | Self::RequestMemory { .. } | Self::CompilationAdmission { .. } => return None,
        })
    }
}

impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
    fn basis(&self) -> Option<Basis<'_, Request>> {
        Some(match self {
            Self::FocusedPageWaitScope { result } => Basis::Request(&result.focus.participant),
            Self::PageWaitWritersSelection(focus) | Self::PageWaitWritersScope { focus, .. } => Basis::Writers(focus),
            Self::PageTaskHoldersSelection(focus) | Self::PageTaskHoldersScope { focus, .. } => Basis::Holders(focus),
            Self::PageWaitTasksSelection { activity, original_context, original_requests } => {
                Basis::Tasks(TasksOfPoll {
                    poll: activity.clone(),
                    asked: Some((original_context, original_requests)),
                    about: None,
                })
            }
            Self::PageWaitTargetsScope { original_activity: Some(activity), .. } => {
                Basis::Tasks(TasksOfPoll { poll: activity.clone(), asked: None, about: None })
            }
            _ => return None,
        })
    }
}

impl<Request> BuildsOn for MssqlDiagnosticFocus<Request> {
    fn built_from(&self) -> Option<BuiltFrom<'_>> {
        self.basis().map(Basis::built_from)
    }
}

impl<Request, Source, Row> BuildsOn for MssqlFact<Request, Source, Row> {
    fn built_from(&self) -> Option<BuiltFrom<'_>> {
        self.basis().map(Basis::built_from)
    }
}

impl<N, L, Source, Row> Provable<Source, RequestPoint<N, L>, MssqlFact<RequestPoint<N, L>, Source, Row>>
    for MssqlDiagnosticFocus<RequestPoint<N, L>>
where
    N: RequestSession,
    L: ActivityLock,
    RequestPoint<N, L>: Clone + PartialEq,
    Source: PageCapture<RequestPoint<N, L>>,
{
    fn is_proven_by(
        &self,
        poll: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
        row: Option<&OwnLaterRow<'_, N, L, Source, Row>>,
    ) -> Result<bool> {
        match self.basis() {
            Some(basis) if self.is_valid() => basis.is_shown_by(poll, row),
            _ => Ok(false),
        }
    }
}

impl<N, L, Source, Row> Provable<Source, RequestPoint<N, L>, Self> for MssqlFact<RequestPoint<N, L>, Source, Row>
where
    N: RequestSession,
    L: ActivityLock,
    RequestPoint<N, L>: Clone + PartialEq,
    Source: PageCapture<RequestPoint<N, L>>,
{
    fn is_proven_by(
        &self,
        poll: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
        row: Option<&LaterRow<'_, Source, Self>>,
    ) -> Result<bool> {
        self.basis().map_or(Ok(false), |basis| basis.is_shown_by(poll, row))
    }
}

#[cfg(test)]
mod tests;
