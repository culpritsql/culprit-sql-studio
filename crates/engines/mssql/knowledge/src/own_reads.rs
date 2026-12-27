//! What SQL Server makes of the reads that answered its questions. The rows are the ones of the read, whether it has just
//! ended or comes back from the archive.
use crate::{
    diagnostic_report::MssqlDiagnosticReport,
    facts::{
        MssqlFact,
        snapshot::{FactIn, OwnSource, RequestIn, SnapshotSample},
    },
    focused_recipe::{MssqlFocusedRecipeKind, diagnostic::MssqlDiagnosticFocus},
    operations::compiler_receipts::CompilationAdmissionReport,
    page_wait_blocking,
    request_work::{
        compiler::focus::ActivityCompilationAdmissionFocusResult,
        memory::{MAX_REQUEST_MEMORY_OBSERVATIONS, focused::ActivityRequestMemoryFocusResult, receipts::GrantReceipts},
        page_waits::focus::{
            ActivityWaitFocusResult, PageCapture, PageFollowup, recorded_followup, writers::PageWaitWriterFocus,
        },
    },
};
use culprit_model::{Result, error::Error, locate_error};
use culprit_protocol::{
    CollectionStop, DiagnosticEvidenceRef,
    activity::{
        ActivityFocusSource, ActivityFrameEvidence, ActivityFrameSource, ActivityLock, ActivityRequestFocus,
        NativeSessionDetails, RequestPoint,
    },
    diagnostic_revision::{FocusResult, NativeAnswer, NewAnswer},
    own_focus::{AnswerOf, AnswerRead, LaterRow, ReadsAnswer},
};
use serde::Serialize;

type Read<'a, Source> = AnswerRead<'a, Source, RequestIn<<Source as culprit_protocol::own_rows::HostSource>::Row>>;
type Found = FocusResult<MssqlDiagnosticReport>;

impl<Source> ReadsAnswer<Source, FactIn<Source::Row>> for MssqlDiagnosticFocus<RequestIn<Source::Row>>
where
    Source: OwnSource + ActivityFrameSource<RequestIn<Source::Row>> + ActivityFocusSource,
    Source::Record: From<RequestIn<Source::Row>>,
    RequestIn<Source::Row>: Clone + PartialEq + Serialize,
{
    fn read<'a>(
        scope: &'a FactIn<Source::Row>,
        read: &Read<'a, Source>,
    ) -> Result<AnswerOf<'a, RequestIn<Source::Row>, MssqlDiagnosticReport>> {
        Ok(match scope {
            MssqlFact::BlockingStatementsScope { result } => {
                if !read.rows.is_empty() || !read.poll.is_some_and(|poll| result.matches_poll(poll)) {
                    return Err(locate_error!(invalid()));
                }
                let chain = result.read(read.capture);
                let found = match result.issue() {
                    Some(issue) => FocusResult::partial(None, issue),
                    None => FocusResult::awaiting_context(NewAnswer::of(&chain)),
                };
                AnswerOf { found, texts: None }
            }
            MssqlFact::FocusedPageWaitScope { result } => {
                AnswerOf { found: page(scope, result, read)?, texts: result.read(read.capture) }
            }
            MssqlFact::FocusedCompilationAdmissionScope { result } => {
                AnswerOf { found: gateways(result, read)?, texts: result.read(read.capture) }
            }
            MssqlFact::FocusedRequestMemoryScope { result } => {
                AnswerOf { found: grants(result, read)?, texts: result.read(read.capture) }
            }
            MssqlFact::PageWaitWritersScope { .. } | MssqlFact::PageTaskHoldersScope { .. } => {
                AnswerOf { found: behind_the_page(read)?, texts: None }
            }
            _ => return Err(locate_error!(invalid())),
        })
    }

    fn has_rows_of(scope: &FactIn<Source::Row>, read: &Read<'_, Source>, saved: &MssqlDiagnosticReport) -> bool {
        match (scope, saved) {
            (
                MssqlFact::FocusedCompilationAdmissionScope { result },
                MssqlDiagnosticReport::CompilationAdmission { report },
            ) => gateway_rows(result, read).is_ok_and(|found| found.is_some_and(|found| found.same_inputs(report))),
            (
                MssqlFact::FocusedRequestMemoryScope { result },
                MssqlDiagnosticReport::RequestMemory { observation, peers, statements },
            ) => grant_rows(result, read)
                .is_ok_and(|found| found.is_some_and(|found| found.matches(observation, peers, statements))),
            (
                _,
                MssqlDiagnosticReport::PageWait { .. }
                | MssqlDiagnosticReport::PageWaitWriters { .. }
                | MssqlDiagnosticReport::PageTaskHolders { .. },
            ) => {
                let Ok(Some((reference, row))) = read.only_row() else { return false };
                let Some(fact) = row.native_fact() else { return false };
                reference == saved.inputs().observation
                    && Self::is_about(&LaterRow { source: read.source, scope, reference, fact }, saved)
                    && read.poll.is_some_and(|poll| names_who_blocked(scope, saved, read.source, poll).unwrap_or(false))
            }
            _ => false,
        }
    }

    fn is_about(row: &LaterRow<'_, Source, FactIn<Source::Row>>, saved: &MssqlDiagnosticReport) -> bool {
        match (row.scope, row.fact, saved) {
            (
                MssqlFact::FocusedPageWaitScope { result },
                MssqlFact::PageWait(page),
                MssqlDiagnosticReport::PageWait { after_wait, .. },
            ) => result.accepts_observation(page) && (!after_wait || page.came_after_wait()),
            (
                MssqlFact::FocusedCompilationAdmissionScope { result },
                MssqlFact::CompilerWaiter(waiter),
                MssqlDiagnosticReport::CompilationAdmission { .. },
            ) => result.accepts_waiter(waiter),
            (
                MssqlFact::FocusedRequestMemoryScope { result },
                MssqlFact::ExecutionGrant(grant),
                MssqlDiagnosticReport::RequestMemory { .. },
            ) => result.is_subject(grant),
            (_, _, MssqlDiagnosticReport::PageWaitWriters { .. } | MssqlDiagnosticReport::PageTaskHolders { .. }) => {
                let Ok(context) = row.source.operational_context() else { return false };
                match row.scope.page_followup(&context, Some(row.fact)) {
                    Some(PageFollowup::Writers { focus, .. }) => saved.matches_writer_focus(focus),
                    Some(PageFollowup::Holders { focus, .. }) => saved.matches_holder_focus(focus),
                    None => false,
                }
            }
            _ => false,
        }
    }

    /// Who may write a page is worth a question only if somebody still waits for a page that has writers. Who holds the
    /// page of a task is always worth one. If the login may not see the page, the plan says so.
    fn called_for_by(row: &LaterRow<'_, Source, FactIn<Source::Row>>) -> Option<MssqlFocusedRecipeKind> {
        match (row.scope, row.fact) {
            (MssqlFact::FocusedPageWaitScope { result }, MssqlFact::PageWait(page)) => {
                PageWaitWriterFocus::eligibility(row.source, page, &result.focus).ok()?;
                Some(MssqlFocusedRecipeKind::PageWaitWriters)
            }
            (MssqlFact::PageWaitTargetsScope { original_activity: Some(_), .. }, MssqlFact::PageWait(_)) => {
                Some(MssqlFocusedRecipeKind::PageTaskHolders)
            }
            _ => None,
        }
    }
}

/// The page that a request waited for, and the requests of the poll that blocked it there.
fn page<Source>(
    scope: &FactIn<Source::Row>,
    result: &ActivityWaitFocusResult<RequestIn<Source::Row>>,
    read: &Read<'_, Source>,
) -> Result<Found>
where
    Source: OwnSource + ActivityFrameSource<RequestIn<Source::Row>> + ActivityFocusSource,
    Source::Record: From<RequestIn<Source::Row>>,
    RequestIn<Source::Row>: Clone + PartialEq,
{
    let Some((receipt, row)) = read.only_row()? else { return Ok(result.page_analysis(read.source, None, vec![])) };
    let Some(MssqlFact::PageWait(page)) = row.native_fact() else { return Err(locate_error!(invalid())) };
    let page = page.as_ref();
    if !result.accepts_observation(page) || !read.source.contains_page(page, receipt) {
        return Err(locate_error!(invalid()));
    }
    let contexts = match read.poll {
        Some(poll) => who_blocked(scope, result, read.source, poll)?,
        None => vec![],
    };
    Ok(result.page_analysis(read.source, Some((receipt, page)), contexts))
}

fn who_blocked<Source>(
    scope: &FactIn<Source::Row>,
    result: &ActivityWaitFocusResult<RequestIn<Source::Row>>,
    source: &Source,
    poll: &ActivityFrameEvidence<'_, RequestIn<Source::Row>, Source>,
) -> Result<Vec<DiagnosticEvidenceRef>>
where
    Source: OwnSource + ActivityFrameSource<RequestIn<Source::Row>> + ActivityFocusSource,
    Source::Record: From<RequestIn<Source::Row>>,
    RequestIn<Source::Row>: Clone + PartialEq,
{
    let waiter = result.focus.participant();
    scope.page_activity_lookup(source, &source.operational_context()?, Some(waiter), poll)?;
    blocked_in(poll, waiter)
}

fn blocked_in<N: NativeSessionDetails, L: ActivityLock, Source>(
    poll: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    waiter: &ActivityRequestFocus<RequestPoint<N, L>>,
) -> Result<Vec<DiagnosticEvidenceRef>> {
    // The question names a request, and never one of its tasks.
    let participation = page_wait_blocking::participation(poll, &waiter.original.key, false)?;
    Ok(participation.references().cloned().collect())
}

/// Whether the requests that a saved answer gives as those who blocked the waiter are the ones that the poll shows. The
/// host has proven with this poll what the read was for, so it also shows the waiter, and the task whose page is held.
fn names_who_blocked<Source>(
    scope: &FactIn<Source::Row>,
    saved: &MssqlDiagnosticReport,
    source: &Source,
    poll: &ActivityFrameEvidence<'_, RequestIn<Source::Row>, Source>,
) -> Result<bool>
where
    Source: OwnSource + ActivityFrameSource<RequestIn<Source::Row>> + ActivityFocusSource,
    Source::Record: From<RequestIn<Source::Row>>,
    RequestIn<Source::Row>: Clone + PartialEq,
{
    Ok(match (scope, saved) {
        (MssqlFact::FocusedPageWaitScope { result }, MssqlDiagnosticReport::PageWait { blocking_contexts, .. }) => {
            who_blocked(scope, result, source, poll)? == *blocking_contexts
        }
        (
            MssqlFact::PageWaitWritersScope { focus, .. },
            MssqlDiagnosticReport::PageWaitWriters { blocking_contexts, .. },
        ) => blocked_in(poll, focus.waiter.participant())? == *blocking_contexts,
        (MssqlFact::PageTaskHoldersScope { .. }, MssqlDiagnosticReport::PageTaskHolders { .. }) => true,
        _ => false,
    })
}

/// The gateways that a request waited for to compile its statement.
fn gateways<Source: OwnSource + ActivityFocusSource>(
    result: &ActivityCompilationAdmissionFocusResult<RequestIn<Source::Row>>,
    read: &Read<'_, Source>,
) -> Result<Found> {
    let snapshot = read.source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
    Ok(result.compiler_analysis(snapshot, gateway_rows(result, read)?))
}

fn gateway_rows<Source: OwnSource + ActivityFocusSource>(
    result: &ActivityCompilationAdmissionFocusResult<RequestIn<Source::Row>>,
    read: &Read<'_, Source>,
) -> Result<Option<CompilationAdmissionReport>> {
    let snapshot = read.source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
    if !matches!(snapshot.sources.as_slice(), [coverage] if coverage.source == read.source.source_name())
        || !result.focus.matches_capture_scope(read.source)
    {
        return Err(locate_error!(invalid()));
    }
    result.report(read.rows.iter().map(|row| Ok(*row)))
}

/// The memory that a request waited for or used up, and the others that had some of the same.
fn grants<Source: OwnSource>(
    result: &ActivityRequestMemoryFocusResult<RequestIn<Source::Row>>,
    read: &Read<'_, Source>,
) -> Result<Found> {
    Ok(result.memory_analysis(grant_rows(result, read)?.as_ref()))
}

fn grant_rows<'a, Source: OwnSource>(
    result: &ActivityRequestMemoryFocusResult<RequestIn<Source::Row>>,
    read: &Read<'a, Source>,
) -> Result<Option<GrantReceipts<'a>>> {
    if read.rows.len() > MAX_REQUEST_MEMORY_OBSERVATIONS {
        return Err(locate_error!(invalid()));
    }
    let grants = read.rows.iter().map(|(receipt, row)| match row.native_fact() {
        Some(MssqlFact::ExecutionGrant(grant)) => Ok((*receipt, &**grant)),
        _ => Err(locate_error!(invalid())),
    });
    let point = result.point().ok_or_else(|| locate_error!(invalid()))?;
    point.receipts(&grants.collect::<Result<Vec<_>>>()?)
}

/// Who may write a page, and who holds it. An answer about a holder always has its one row.
fn behind_the_page<Source: OwnSource>(read: &Read<'_, Source>) -> Result<Found>
where
    RequestIn<Source::Row>: Serialize,
{
    let snapshot = read.source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
    let row = read.only_row()?;
    let (_, answer) = recorded_followup(read.source, row.map(|(_, row)| row))?;
    let receipt = row.map(|(receipt, _)| receipt);
    match answer {
        PageFollowup::Writers { focus, observation } => Ok(focus.writer_analysis(snapshot, receipt.zip(observation))),
        PageFollowup::Holders { focus, observation } => {
            let (receipt, point) = receipt.zip(observation).ok_or_else(|| locate_error!(invalid()))?;
            Ok(focus.holder_analysis(receipt, point))
        }
    }
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
