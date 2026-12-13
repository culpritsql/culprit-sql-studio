//! A task can recover its earlier request, never a later recheck. A focused lookup can
//! recover the incident even when no page is still waiting at the time of the lookup.

use super::{PageWaitBlockingParticipation, PageWaitObservation, PageWaitRecordedIncident, PageWaitRecordedRequest};
use crate::{page_wait_blocking::OriginalFrame, request_work::participant::RequestObservation};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeActivityIdentity, Result, dialect::GrammarProfile,
    wait_resources::ObservedWaitResource,
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    activity::{ActivityIndex, ActivityLock, NativeSessionDetails, RequestPoint},
};
use std::collections::BTreeSet;

pub enum Lookup<'a> {
    Focused { waiter: &'a ActivityKey, resource: Option<&'a ObservedWaitResource> },
    Tasks,
}

pub struct PageActivity<'a, Row> {
    pub frame: OriginalFrame<'a, Row>,
    pub lookup: Lookup<'a>,
    pub grammar: &'a GrammarProfile,
}

impl<'a, N: NativeSessionDetails, L: ActivityLock> OriginalFrame<'a, RequestPoint<N, L>> {
    /// A matching recycled request ID, a later check or a partial frame cannot restore SQL.
    pub fn recorded_task_request(
        &self,
        page: &PageWaitObservation<RequestPoint<N, L>>,
    ) -> Option<(&'a RequestPoint<N, L>, &'a DiagnosticEvidenceRef)> {
        if page.task_wait.is_none()
            || !self.native.coverage.complete_scope
            || page.request.scope != ActivityScopeBasis::RequestDatabase
            || !page.request.has_established_session()
        {
            return None;
        }
        let (row, receipt) = self.established_request(&page.request.key)?;
        (row.scope == ActivityScopeBasis::RequestDatabase
            && row.statement_identity.is_some()
            && row.statement_identity == page.request.statement_identity)
            .then_some((row, receipt))
    }
}

impl<N: NativeSessionDetails, L: ActivityLock> PageActivity<'_, RequestPoint<N, L>> {
    pub(super) fn task_refusals(
        &self,
        observations: &[&PageWaitObservation<RequestPoint<N, L>>],
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        if matches!(self.lookup, Lookup::Tasks) {
            ActivityIndex::observed_generation_refusals(
                observations.iter().map(|page| &page.request),
                RequestObservation::has_established_session,
            )
        } else {
            Ok(BTreeSet::new())
        }
    }

    pub(super) fn recorded_incident(&self) -> Option<PageWaitRecordedIncident> {
        let Lookup::Focused { waiter, resource: Some(resource) } = &self.lookup else { return None };
        if !self.frame.native.coverage.complete_scope {
            return None;
        }
        let (row, receipt) = self.frame.established_request(waiter)?;
        let PageWaitRecordedRequest { original, observed_at, request, sql, client } =
            self.recorded_request(row, receipt);
        Some(PageWaitRecordedIncident { original, observed_at, request, resource: (*resource).clone(), sql, client })
    }

    pub(super) fn entry(
        &self,
        page: &PageWaitObservation<RequestPoint<N, L>>,
        refused_generations: &BTreeSet<NativeActivityIdentity>,
    ) -> Result<(PageWaitBlockingParticipation, Option<PageWaitRecordedRequest>)> {
        match &self.lookup {
            Lookup::Focused { waiter, .. } => Ok((self.frame.participation(waiter, page.task_wait.is_some())?, None)),
            Lookup::Tasks => {
                let recorded = if refused_generations.contains(&page.request.key.session) {
                    None
                } else {
                    self.frame.recorded_task_request(page).map(|(row, receipt)| self.recorded_request(row, receipt))
                };
                Ok((PageWaitBlockingParticipation::task_unresolved(), recorded))
            }
        }
    }

    fn recorded_request(&self, row: &RequestPoint<N, L>, receipt: &DiagnosticEvidenceRef) -> PageWaitRecordedRequest {
        PageWaitRecordedRequest {
            original: receipt.clone(),
            observed_at: self.frame.native.at.clone(),
            request: row.key.clone(),
            sql: row.statement.clone_redacted_for_grammar(self.grammar),
            client: row.client.clone(),
        }
    }
}
