use super::super::writers::{
    MAX_PAGE_WAIT_WRITER_CANDIDATES, PageWaitWriterObservation, PageWaitWriterRequest, PageWriterTargetState,
};
use super::*;
use culprit_protocol::ActivityWaitOwner;

impl PageWaitWriterRequest {
    /// Preserve the waiter first, then reported owner sessions, then native request order.
    /// This is a bounded investigation roster and makes no claim about omitted writers.
    pub fn select<'r, Request: PageWaitRequest + 'r>(
        waiter: &ActivityKey,
        owners: &[ActivityWaitOwner],
        frame: impl Iterator<Item = (&'r Request, &'r DiagnosticEvidenceRef)>,
    ) -> Vec<Self> {
        let owners = owners.iter().filter_map(ActivityWaitOwner::session).collect::<BTreeSet<_>>();
        let mut candidates = frame
            .filter(|(row, _)| {
                !row.is_idle()
                    && row.scope() == ActivityScopeBasis::RequestDatabase
                    && row.key().request.is_some()
                    && row.statement_identity().is_some()
            })
            .collect::<Vec<_>>();
        candidates.sort_by_key(|&(row, _)| {
            let priority = if row.key() == waiter {
                0
            } else if owners.contains(&row.key().session) {
                1
            } else {
                2
            };
            (priority, row.key())
        });
        candidates
            .into_iter()
            .take(MAX_PAGE_WAIT_WRITER_CANDIDATES)
            .filter_map(|(row, reference)| {
                Some(Self {
                    parent: reference.clone(),
                    key: row.key().clone(),
                    statement_identity: row.statement_identity()?.clone(),
                })
            })
            .collect()
    }

    pub fn matches_request<Request: RequestObservation>(&self, target: &CollectionTarget, request: &Request) -> bool {
        request.key() == &self.key
            && request.statement_identity() == Some(&self.statement_identity)
            && request.scope() == ActivityScopeBasis::RequestDatabase
            && target.database().is_some_and(|db| request.fits_database(&db.database))
    }
}

impl<Request: PageWaitRequest> PageWaitObservation<Request> {
    pub fn supports_writers(&self, resource: &ObservedWaitResource) -> bool {
        &self.resource == resource
            && self.task_wait.is_none()
            && self.resolution == PageWaitResolution::ObservedAtBothBounds
            && self
                .observed_address
                .zip(self.target.as_deref())
                .is_some_and(|(address, target)| address.matches_focused_target(resource, target))
            && [&self.before_check, &self.after_check].into_iter().all(|check| {
                check.as_ref().is_some_and(|check| {
                    check.request == PageWaitRequestState::SameStatement
                        && check.wait == PageWaitRelation::OriginalObserved
                })
            })
    }
}

/// A checked coordinator wait and its original writer candidates.
pub struct WriterSelection<'a> {
    wait: MappedWait<'a>,
    candidates: &'a [PageWaitWriterRequest],
}

impl<'a> WriterSelection<'a> {
    pub fn accepts_waiter(origin: RequestOrigin<'_>, resource: &ObservedWaitResource) -> bool {
        MappedWait::accepts_waiter(origin, resource)
    }

    pub fn new(
        origin: RequestOrigin<'a>,
        waiter: &DiagnosticEvidenceRef,
        reference: &'a DiagnosticEvidenceRef,
        resource: &'a ObservedWaitResource,
        address: PageWaitAddress,
        target: &'a MappedPageTarget,
        candidates: &'a [PageWaitWriterRequest],
    ) -> Option<Self> {
        let wait = MappedWait::new(origin, reference, resource, address, target, None)?;
        PageWaitWriterRequest::valid_roster(waiter, origin, candidates).then_some(Self { wait, candidates })
    }

    pub fn matches_page<Request: PageWaitRequest>(&self, page: &PageWaitObservation<Request>) -> bool {
        page.task_wait.is_none() && self.wait.matches_original(page)
    }

    pub fn accepts_observation<Request: PageWaitRequest>(
        &self,
        context: &NativeReadContext,
        row: &PageWaitWriterObservation<Request>,
    ) -> bool {
        if !row.is_valid()
            || !self.wait.contains_result(
                context,
                self.wait.origin.observed_at,
                &row.observed_from,
                &row.observed_until,
            )
            || row.candidates.len() != self.candidates.len()
            || row.page.as_deref().is_some_and(|page| !self.wait.in_original_database(page))
        {
            return false;
        }
        if row.target_state == PageWriterTargetState::CurrentMapped {
            let Some(page) = &row.page else { return false };
            if page.request.key() != self.wait.origin.actor
                || page.statement_identity.as_ref() != Some(self.wait.origin.statement_identity)
                || !page.supports_writers(self.wait.resource)
                || !page.target.as_deref().is_some_and(|target| self.wait.matches_target(target))
            {
                return false;
            }
        }
        self.candidates.iter().zip(&row.candidates).all(|(original, current)| {
            current.parent == original.parent
                && current
                    .request
                    .as_ref()
                    .is_none_or(|request| original.matches_request(self.wait.origin.target, request))
                && current.binding.as_ref().is_none_or(|proof| proof.matches(self.wait.target, current))
        })
    }
}
