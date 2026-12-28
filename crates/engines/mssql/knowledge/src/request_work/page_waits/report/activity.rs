//! A task can recover its earlier request, never a later recheck. A focused lookup can
//! recover the incident even when no page is still waiting at the time of the lookup.

use super::{PageWaitBlockingParticipation, PageWaitObservation, PageWaitRecordedIncident, PageWaitRecordedRequest};
use crate::{page_wait_blocking::participation, request_work::participant::RequestObservation};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeActivityIdentity, Result, dialect::GrammarProfile, plan::ActivityClient,
    wait_resources::ObservedWaitResource,
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    activity::{ActivityFrameEvidence, ActivityIndex, ActivityLock, NativeSessionDetails, RequestPoint, RequestWork},
};
use std::collections::BTreeSet;

mod source;
pub use source::{PageWaitActivityEvidence, check_captured_scope, focused_page_wait, unpack_captured_pages};

pub fn explain<'a, Source>(
    observations: &[&PageWaitObservation<crate::facts::snapshot::RequestIn<Source::Row>>],
    source: Option<&culprit_model::SourceOutcome>,
    activity: Option<PageWaitActivityEvidence<'a, Source, crate::facts::snapshot::RequestIn<Source::Row>>>,
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<super::PageWaitReport>
where
    Source: crate::facts::snapshot::OwnSource
        + culprit_protocol::activity::ActivityFrameSource<crate::facts::snapshot::RequestIn<Source::Row>>,
    Source::Record: From<crate::facts::snapshot::RequestIn<Source::Row>>,
    crate::facts::snapshot::RequestIn<Source::Row>: Clone + PartialEq,
{
    let verified =
        activity.map(|evidence| evidence.admit(observations).map(|lookup| (lookup, evidence.frame()))).transpose()?;
    let activity = if let Some((lookup, frame)) = verified {
        engine.require_owner(frame.source().target_partition().0.engine())?;
        Some(PageActivity { lookup, frame, grammar: engine.grammar() })
    } else {
        None
    };
    super::explain_observations(observations, source, activity)
}

pub enum Lookup<'a> {
    Focused { waiter: &'a ActivityKey, resource: Option<&'a ObservedWaitResource> },
    Tasks,
}

pub struct PageActivity<'a, Row, Source> {
    pub frame: &'a ActivityFrameEvidence<'a, Row, Source>,
    pub lookup: Lookup<'a>,
    pub grammar: &'a GrammarProfile,
}

impl<N: NativeSessionDetails, L: ActivityLock> PageWaitObservation<RequestPoint<N, L>> {
    /// A matching recycled request ID, a later check or a partial frame cannot restore SQL.
    pub fn recorded_task_request<'a, Source>(
        &self,
        frame: &ActivityFrameEvidence<'a, RequestPoint<N, L>, Source>,
    ) -> Option<(&'a RequestPoint<N, L>, &'a DiagnosticEvidenceRef)> {
        if self.task_wait.is_none()
            || !frame.native().coverage.complete_scope
            || self.request.scope != ActivityScopeBasis::RequestDatabase
            || !self.request.has_established_session()
        {
            return None;
        }
        let (row, receipt) = frame.established_row(&self.request.key)?;
        (row.scope == ActivityScopeBasis::RequestDatabase
            && row.work() != RequestWork::Unnamed
            && row.work().goes_on_as(self.request.work()))
        .then_some((row, receipt))
    }
}

impl<N: NativeSessionDetails, L: ActivityLock, Source> PageActivity<'_, RequestPoint<N, L>, Source> {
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
        if !self.frame.native().coverage.complete_scope {
            return None;
        }
        let (row, receipt) = self.frame.established_row(waiter)?;
        let PageWaitRecordedRequest { original, observed_at, request, sql, code, client } =
            self.recorded_request(row, receipt);
        let resource = (*resource).clone();
        Some(PageWaitRecordedIncident { original, observed_at, request, resource, sql, code, client })
    }

    pub(super) fn entry(
        &self,
        page: &PageWaitObservation<RequestPoint<N, L>>,
        refused_generations: &BTreeSet<NativeActivityIdentity>,
    ) -> Result<(PageWaitBlockingParticipation, Option<PageWaitRecordedRequest>)> {
        match &self.lookup {
            Lookup::Focused { waiter, .. } => Ok((participation(self.frame, waiter, page.task_wait.is_some())?, None)),
            Lookup::Tasks => {
                let recorded = if refused_generations.contains(&page.request.key.session) {
                    None
                } else {
                    page.recorded_task_request(self.frame).map(|(row, receipt)| self.recorded_request(row, receipt))
                };
                Ok((PageWaitBlockingParticipation::task_unresolved(), recorded))
            }
        }
    }

    fn recorded_request(&self, row: &RequestPoint<N, L>, receipt: &DiagnosticEvidenceRef) -> PageWaitRecordedRequest {
        let mut code = row.code.clone();
        if let Some(code) = &mut code {
            code.redact_for_grammar(self.grammar);
        }
        PageWaitRecordedRequest {
            original: receipt.clone(),
            observed_at: self.frame.native().at.clone(),
            request: row.key.clone(),
            sql: row.statement.clone_redacted_for_grammar(self.grammar),
            code,
            client: row.client.as_ref().map(ActivityClient::shown),
        }
    }
}

#[cfg(test)]
mod tests;
