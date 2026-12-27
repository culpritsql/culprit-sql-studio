//! What SQL Server makes out of a page that a later read found for a poll: a further question, or an incident of its own.
use crate::{
    diagnostic_signal::MssqlDiagnosticSignal,
    facts::MssqlFact,
    focused_recipe::diagnostic::MssqlDiagnosticFocus,
    own_proofs::OwnLaterRow,
    request_work::page_waits::{
        PageWaitObservation,
        focus::{PageCapture, holders::PageTaskHolderFocus, writers::PageWaitWriterFocus},
    },
};
use culprit_model::{Result, error::Error, locate_error};
use culprit_protocol::{
    CollectionStop,
    activity::{ActivityFrameEvidence, ActivityLock, RequestPoint, RequestSession},
    diagnostic_revision::FocusPlan,
    own_focus::FromLaterRow,
};

/// Who may write the page that a request waited for, or who holds the one that a task of it waited for.
impl<N, L, Source, Row> FromLaterRow<Source, RequestPoint<N, L>, MssqlFact<RequestPoint<N, L>, Source, Row>>
    for MssqlDiagnosticFocus<RequestPoint<N, L>>
where
    N: RequestSession,
    L: ActivityLock,
    RequestPoint<N, L>: Clone + PartialEq,
    Source: PageCapture<RequestPoint<N, L>>,
{
    fn from_later_row(
        row: &OwnLaterRow<'_, N, L, Source, Row>,
        poll: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> Result<FocusPlan<Self>> {
        let page = page_of(row)?;
        if let MssqlFact::FocusedPageWaitScope { result } = row.scope {
            if !result.accepts_observation(page) {
                return Err(locate_error!(invalid()));
            }
            let plan = PageWaitWriterFocus::plan(row.source, page, row.reference, &result.focus, poll)?;
            return Ok(plan.bind(|focus| Self::PageWaitWriters { focus }));
        }
        let plan = PageTaskHolderFocus::plan(row.source, page, row.reference, poll)?;
        Ok(plan.bind(|focus| Self::PageTaskHolders { focus }))
    }
}

/// The wait of a task, also when the login may not see its page and nobody can ask who holds it.
impl<N, L, Source, Row> FromLaterRow<Source, RequestPoint<N, L>, MssqlFact<RequestPoint<N, L>, Source, Row>>
    for MssqlDiagnosticSignal
where
    N: RequestSession,
    L: ActivityLock,
    RequestPoint<N, L>: Clone + PartialEq,
    Source: PageCapture<RequestPoint<N, L>>,
{
    fn from_later_row(
        row: &OwnLaterRow<'_, N, L, Source, Row>,
        poll: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> Result<FocusPlan<Self>> {
        let seen = Self::from_page(row.source, page_of(row)?, row.reference, poll)?;
        Ok(seen.map_or(FocusPlan::NotRequired, |signal| FocusPlan::Ready(Box::new(signal))))
    }
}

type Page<N, L> = PageWaitObservation<RequestPoint<N, L>>;

/// The page of a row that belongs to its read.
fn page_of<'a, N, L, Source, Row>(row: &OwnLaterRow<'a, N, L, Source, Row>) -> Result<&'a Page<N, L>>
where
    Source: PageCapture<RequestPoint<N, L>>,
{
    match row.fact {
        MssqlFact::PageWait(page) if row.source.contains_page(page, row.reference) => Ok(page),
        _ => Err(locate_error!(invalid())),
    }
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
