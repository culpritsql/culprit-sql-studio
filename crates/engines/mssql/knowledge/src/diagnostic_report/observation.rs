//! Bind each saved report to its original SQL Server question and the typed observation
//! from the same read. Only a page question needs a second, earlier activity frame.
use super::MssqlDiagnosticReport;
use crate::{
    diagnostic_signal::MssqlDiagnosticSignal,
    facts::MssqlFact,
    request_work::page_waits::{
        PageWaitObservation,
        focus::{PageCapture, PageFollowup, holders::PageTaskHolderFocus, writers::PageWaitWriterFocus},
    },
};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeReadContext,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    diagnostic_revision::EpisodeHistory,
};
use serde::Serialize;

pub enum ReportObservation<'a, Request> {
    Page(PageEvidence<'a, Request>),
    CompilationAdmission,
    RequestMemory,
}

pub enum PageEvidence<'a, Request> {
    Wait {
        page: &'a PageWaitObservation<Request>,
        participant: &'a ActivityRequestFocus<Request>,
        contexts: &'a [DiagnosticEvidenceRef],
    },
    Writers {
        focus: &'a PageWaitWriterFocus<Request>,
        contexts: &'a [DiagnosticEvidenceRef],
    },
    Holders(&'a PageTaskHolderFocus<Request>),
}

impl<'a, Request> PageEvidence<'a, Request> {
    pub fn activity(&self) -> &'a DiagnosticEvidenceRef {
        match self {
            Self::Wait { participant, .. } => &participant.parent,
            Self::Writers { focus, .. } => &focus.waiter.participant().parent,
            Self::Holders(focus) => &focus.participant.parent,
        }
    }

    pub fn related_page(&self) -> Option<&'a DiagnosticEvidenceRef> {
        match self {
            Self::Wait { .. } => None,
            Self::Writers { focus, .. } => Some(&focus.page),
            Self::Holders(focus) => Some(&focus.page),
        }
    }
}

impl<N: RequestSession, L: ActivityLock> PageEvidence<'_, RequestPoint<N, L>> {
    /// An earlier point must be the page the admitted follow-up actually selected.
    pub fn matches_related_page(
        &self,
        source: &impl PageCapture<RequestPoint<N, L>>,
        row: &PageWaitObservation<RequestPoint<N, L>>,
        receipt: &DiagnosticEvidenceRef,
    ) -> bool {
        match self {
            Self::Writers { focus, .. } => focus.matches_page(source, row, receipt),
            Self::Holders(focus) => focus.matches_page(source, row, receipt),
            Self::Wait { .. } => false,
        }
    }
}

impl<N: RequestSession, L: ActivityLock, Source, Row> MssqlFact<RequestPoint<N, L>, Source, Row>
where
    RequestPoint<N, L>: Serialize,
{
    /// The caller validates the snapshot and its native read context before projecting the facts.
    pub fn report_observation<'a, D, Signal, Report, Stages>(
        &'a self,
        point: &'a Self,
        report: &'a MssqlDiagnosticReport,
        signal: &MssqlDiagnosticSignal,
        enrolled: Option<&MssqlDiagnosticReport>,
        history: &EpisodeHistory<D, Signal, Report, Stages>,
        context: &NativeReadContext,
    ) -> Option<ReportObservation<'a, RequestPoint<N, L>>> {
        use MssqlDiagnosticReport as Report;
        let request = self.scope_activity_focus()?;
        // A task is identified by its own page receipt. The request names its coordinator.
        if !matches!(self, Self::PageTaskHoldersScope { .. }) && !history.matches_request_source(request) {
            return None;
        }
        match (report, self, point) {
            (
                Report::PageWait { blocking_contexts, after_wait, .. },
                Self::FocusedPageWaitScope { result },
                Self::PageWait(page),
            ) => (signal.identifies_page_wait(&result.focus)
                && result.accepts_observation(page)
                && (!after_wait || page.came_after_wait()))
            .then_some(ReportObservation::Page(PageEvidence::Wait {
                page,
                participant: request,
                contexts: blocking_contexts,
            })),
            (Report::PageWaitWriters { blocking_contexts, .. }, _, _) => {
                let PageFollowup::Writers { focus, .. } = self.page_followup(context, Some(point))? else {
                    return None;
                };
                (signal.identifies_page_wait(&focus.waiter)
                    && report.matches_writer_focus(focus)
                    && enrolled.is_some_and(|earlier| earlier.matches_writer_focus(focus)))
                .then_some(ReportObservation::Page(PageEvidence::Writers { focus, contexts: blocking_contexts }))
            }
            (Report::PageTaskHolders { page, parent, .. }, _, _) => {
                let PageFollowup::Holders { focus, .. } = self.page_followup(context, Some(point))? else {
                    return None;
                };
                (signal.matches_task(&history.scope, focus)
                    && page.as_ref() == &focus.page
                    && parent.as_ref() == &request.parent)
                    .then_some(ReportObservation::Page(PageEvidence::Holders(focus)))
            }
            (
                Report::CompilationAdmission { .. },
                Self::FocusedCompilationAdmissionScope { result },
                Self::CompilerWaiter(waiter),
            ) => (signal.matches_compilation_admission(request) && result.accepts_waiter(waiter))
                .then_some(ReportObservation::CompilationAdmission),
            (Report::RequestMemory { .. }, Self::FocusedRequestMemoryScope { result }, Self::ExecutionGrant(grant)) => {
                (signal.matches_request_memory(request) && result.is_subject(grant))
                    .then_some(ReportObservation::RequestMemory)
            }
            _ => None,
        }
    }
}
