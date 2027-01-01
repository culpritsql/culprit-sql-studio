//! A checked page may justify a later writer or holder question. It says nothing about whether others still wait for it.
use super::MssqlDiagnosticReport;
use crate::request_work::page_waits::{
    PageWaitObservation, PageWaitRelation, PageWaitRequestState, PageWaitResolution, RequestPageEvidence,
    busy_page::PageContent,
    focus::{ActivityWaitFocusResult, holders::PageTaskHolderFocus, writers::PageWaitWriterFocus},
    holders::{PageTaskHolderObservation, PageTaskHolderRelation},
    writers::{PageWaitWriterObservation, PageWriterTargetState},
};
use crate::rights;
use culprit_model::error::SourceRefusal;
use culprit_mssql_portable::reports::{focus::FocusSourceState, page_writers::PageWriterRelation};
use culprit_protocol::{
    DiagnosticEvidenceRef, StateSnapshotDescription,
    activity::{ActivityFocusSource, ActivityLock, RequestPoint, RequestSession},
    collector_fleet::{DiagnosticAnalysisIssue as Issue, MissingIdentity},
    diagnostic_revision::FocusResult,
};

impl MssqlDiagnosticReport {
    pub fn matches_writer_focus<Row>(&self, focus: &PageWaitWriterFocus<Row>) -> bool {
        match self {
            Self::PageWait { observation, .. } => *observation == focus.page,
            Self::PageWaitWriters { page, candidates, .. } => {
                page.as_ref() == &focus.page
                    && candidates.iter().eq(focus.candidates.iter().map(|candidate| &candidate.parent))
            }
            _ => false,
        }
    }

    pub fn matches_holder_focus<Row>(&self, focus: &PageTaskHolderFocus<Row>) -> bool {
        matches!(self, Self::PageTaskHolders { page, parent, .. }
            if **page == focus.page && **parent == focus.participant.parent)
    }
}

impl<N: RequestSession, L: ActivityLock> ActivityWaitFocusResult<RequestPoint<N, L>> {
    /// What this answer says about the page.
    pub fn page_analysis(
        &self,
        source: &impl ActivityFocusSource,
        row: Option<(&DiagnosticEvidenceRef, &PageWaitObservation<RequestPoint<N, L>>)>,
        blocking_contexts: Vec<DiagnosticEvidenceRef>,
    ) -> FocusResult<MssqlDiagnosticReport> {
        match row {
            Some((receipt, page)) => self.mapped_page(source, receipt, page, blocking_contexts),
            None => FocusResult::unresolved(None, self.missing_page_issue()),
        }
    }

    fn mapped_page(
        &self,
        source: &impl ActivityFocusSource,
        receipt: &DiagnosticEvidenceRef,
        page: &PageWaitObservation<RequestPoint<N, L>>,
        blocking_contexts: Vec<DiagnosticEvidenceRef>,
    ) -> FocusResult<MssqlDiagnosticReport> {
        let of = |after_wait| MssqlDiagnosticReport::PageWait {
            observation: receipt.clone(),
            blocking_contexts,
            after_wait,
        };
        if page.target.is_some() && PageWaitWriterFocus::eligibility(source, page, &self.focus).is_err() {
            return FocusResult::analyzed(of(false));
        }
        let issue = match page.resolution {
            PageWaitResolution::Limit => Issue::BudgetExhausted,
            PageWaitResolution::Unsupported | PageWaitResolution::OutsideDatabase => Issue::Unsupported,
            // The next question would be refused as well.
            PageWaitResolution::PermissionDenied => Issue::EvidenceUnavailable,
            // What the page belonged to later is worth showing. The next wait for it can still show more.
            _ if page.came_after_wait() => {
                return FocusResult::unresolved(Some(of(true)), Issue::NativeContextGone).with_gaps();
            }
            // The request still waits, and nobody can say more about a page of another database.
            PageWaitResolution::ReadOnce if page.content().is_some_and(|content| content != PageContent::Unknown) => {
                return FocusResult::analyzed(of(false));
            }
            _ => Issue::EvidenceUnavailable,
        };
        FocusResult::partial(Some(of(false)), issue)
    }

    fn missing_page_issue(&self) -> Issue {
        match self.source {
            FocusSourceState::Changed => Issue::SourceChanged,
            FocusSourceState::Matched if self.request.ends_wait(self.wait) => Issue::NativeContextGone,
            _ => Issue::EvidenceUnavailable,
        }
    }
}

impl<Row> PageWaitWriterFocus<Row> {
    pub fn writer_analysis<D>(
        &self,
        snapshot: &StateSnapshotDescription<D>,
        row: Option<(&DiagnosticEvidenceRef, &PageWaitWriterObservation<Row>)>,
    ) -> FocusResult<MssqlDiagnosticReport> {
        let Some((receipt, point)) = row else {
            return FocusResult::unresolved(None, Issue::EvidenceUnavailable);
        };
        let report = MssqlDiagnosticReport::PageWaitWriters {
            observation: receipt.clone(),
            page: Box::new(self.page.clone()),
            candidates: self.candidates.iter().map(|candidate| candidate.parent.clone()).collect(),
            // Only the answer about the page says who blocked those who waited for it.
            blocking_contexts: vec![],
        };
        match point.target_state {
            PageWriterTargetState::ChangedTarget => FocusResult::unresolved(Some(report), Issue::SourceChanged),
            PageWriterTargetState::NoLongerObserved
            | PageWriterTargetState::NotCompared
            | PageWriterTargetState::Unavailable => FocusResult::unresolved(Some(report), Issue::EvidenceUnavailable),
            // A read of pages never covers the whole server, so this reason has to come before that one.
            PageWriterTargetState::CurrentMapped
                if point.candidates.iter().any(|candidate| candidate.relation == PageWriterRelation::UnnamedTarget) =>
            {
                let refusal = SourceRefusal::missing_right(rights::DEFINITION.named);
                FocusResult::partial(Some(report), Issue::Refused { refusal })
            }
            PageWriterTargetState::CurrentMapped
                if snapshot.sources.iter().any(|source| !source.complete_scope)
                    || point
                        .candidates
                        .iter()
                        .any(|candidate| candidate.relation == PageWriterRelation::Unavailable) =>
            {
                FocusResult::partial(Some(report), Issue::EvidenceUnavailable)
            }
            PageWriterTargetState::CurrentMapped
                if point.candidates.iter().any(|candidate| candidate.relation == PageWriterRelation::Unsupported) =>
            {
                FocusResult::unresolved(Some(report), Issue::Unsupported)
            }
            PageWriterTargetState::CurrentMapped => FocusResult::analyzed(report),
        }
    }
}

impl<Row> PageTaskHolderFocus<Row> {
    pub fn holder_analysis(
        &self,
        receipt: &DiagnosticEvidenceRef,
        point: &PageTaskHolderObservation<Row>,
    ) -> FocusResult<MssqlDiagnosticReport> {
        let report = MssqlDiagnosticReport::PageTaskHolders {
            observation: receipt.clone(),
            page: Box::new(self.page.clone()),
            parent: Box::new(self.participant.parent.clone()),
        };
        let issue = match point.target_state {
            PageWriterTargetState::ChangedTarget => Some(Issue::SourceChanged),
            PageWriterTargetState::NoLongerObserved => Some(Issue::NativeContextGone),
            PageWriterTargetState::Unavailable => Some(Issue::EvidenceUnavailable),
            PageWriterTargetState::CurrentMapped | PageWriterTargetState::NotCompared => point_issue(point),
        };
        match issue {
            Some(issue) => FocusResult::unresolved(Some(report), issue),
            None => FocusResult::analyzed(report),
        }
    }
}

fn point_issue<Row>(point: &PageTaskHolderObservation<Row>) -> Option<Issue> {
    let points = [&point.before, &point.after];
    if points.iter().any(|point| {
        point.request != PageWaitRequestState::SameStatement || point.wait != PageWaitRelation::OriginalObserved
    }) {
        return Some(Issue::NativeContextGone);
    }
    if points.iter().any(|point| point.holder.relation == PageTaskHolderRelation::Unavailable) {
        return Some(Issue::EvidenceUnavailable);
    }
    if points.iter().any(|point| point.holder.relation == PageTaskHolderRelation::Changed) {
        return Some(Issue::SourceChanged);
    }
    points
        .iter()
        .any(|point| point.holder.relation != PageTaskHolderRelation::QualifiedRequest)
        .then_some(Issue::MissingNativeIdentity { part: MissingIdentity::Holder })
}

#[cfg(test)]
mod tests;
