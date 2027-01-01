use super::super::writers::{
    MAX_PAGE_WAIT_WRITER_CANDIDATES, PageWaitWriterObservation, PageWaitWriterRequest, PageWriterTargetState,
    WriterLookup,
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
struct WriterSelection<'a> {
    wait: MappedWait<'a>,
    candidates: &'a [PageWaitWriterRequest],
}

impl WriterSelection<'_> {
    fn matches_page<Request: PageWaitRequest>(&self, page: &PageWaitObservation<Request>) -> bool {
        page.task_wait.is_none() && self.wait.matches_original(page)
    }

    fn accepts_observation<Request: PageWaitRequest>(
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
            || row.page.as_deref().is_some_and(|page| !self.wait.in_original_place(page))
        {
            return false;
        }
        if row.target_state == PageWriterTargetState::CurrentMapped {
            let Some(page) = &row.page else { return false };
            if page.request.key() != self.wait.origin.actor
                || !page.continues(self.wait.origin.work())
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
                && current
                    .binding
                    .as_ref()
                    .is_none_or(|proof| self.wait.target.is_some_and(|target| proof.matches(target, current)))
        })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct PageWaitWriterFocus<Row> {
    pub waiter: ActivityWaitFocus<Row>,
    pub page: DiagnosticEvidenceRef,
    pub address: PageWaitAddress,
    pub target: Box<MappedPageTarget>,
    pub candidates: Vec<PageWaitWriterRequest>,
}

impl<Row> PageWaitWriterFocus<Row> {
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        [&self.waiter.participant.parent, &self.page]
            .into_iter()
            .chain(self.candidates.iter().map(|candidate| &candidate.parent))
    }
}

impl<N: RequestSession, L: ActivityLock> PageWaitWriterFocus<RequestPoint<N, L>> {
    /// Only a checked coordinator page in its original database and native generation
    /// admits a writer question. Missing role and unsupported page are distinct refusals.
    pub fn eligibility(
        source: &impl culprit_protocol::activity::ActivityFocusSource,
        page: &PageWaitObservation<RequestPoint<N, L>>,
        original: &ActivityWaitFocus<RequestPoint<N, L>>,
    ) -> std::result::Result<(), culprit_protocol::collector_fleet::DiagnosticAnalysisIssue> {
        use culprit_protocol::collector_fleet::{DiagnosticAnalysisIssue, MissingIdentity};
        let (target, partition) = source.target_partition();
        let participant = original.participant();
        // The tables of a plan are in the catalog of one database.
        if target.database().is_none() {
            return Err(DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Database });
        }
        if target != &participant.target
            || partition != &participant.partition
            || !partition.is_qualified_for(target)
            || !page.supports_writers(&original.resource)
        {
            return Err(DiagnosticAnalysisIssue::Unsupported);
        }
        if participant.database_writable.is_none() {
            return Err(DiagnosticAnalysisIssue::EvidenceUnavailable);
        }
        if !Self::accepts_waiter(original) {
            return Err(DiagnosticAnalysisIssue::Unsupported);
        }
        Ok(())
    }

    /// This SQL Server question needs a known original database role and one qualified native local owner.
    /// Read-only is a known role; neither role permits mutation or establishes that a plan executed a write.
    pub fn accepts_waiter(waiter: &ActivityWaitFocus<RequestPoint<N, L>>) -> bool {
        waiter.is_valid() && MappedWait::accepts_waiter(waiter.participant().request_origin(), &waiter.resource)
    }

    fn native_selection(&self) -> Option<WriterSelection<'_>> {
        if !self.waiter.is_valid() {
            return None;
        }
        let waiter = self.waiter.participant();
        let origin = waiter.request_origin();
        let wait = MappedWait::new(waiter, &self.page, &self.waiter.resource, self.address, Some(&self.target), None)?;
        PageWaitWriterRequest::valid_roster(&waiter.parent, origin, &self.candidates)
            .then_some(WriterSelection { wait, candidates: &self.candidates })
    }

    pub fn is_valid(&self) -> bool {
        self.native_selection().is_some()
    }

    pub fn lookup(&self) -> Result<WriterLookup>
    where
        Self: Serialize,
    {
        Ok(WriterLookup {
            waiter: super::super::capture::PageWaitLookup::for_wait(&self.waiter)?,
            key: self.key()?,
            address: self.address,
            target: self.target.clone(),
            candidates: self.candidates.clone(),
        })
    }

    pub fn key(&self) -> Result<String>
    where
        Self: Serialize,
    {
        self.native_selection().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        self.encoded_key()
    }

    fn encoded_key(&self) -> Result<String>
    where
        Self: Serialize,
    {
        culprit_protocol::capture_id(&("page-wait-writer-focus-v1", self))
    }

    /// The frame authenticates request generations and statements for the entire candidate roster.
    pub fn matches_activity_frame(
        &self,
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, impl ActivityFocusSource>,
    ) -> bool
    where
        RequestPoint<N, L>: Clone + PartialEq,
    {
        let original = self.waiter.participant();
        self.is_valid()
            && original.matches_frame(frame)
            && self.candidates.iter().all(|candidate| {
                frame.established_row(&candidate.key).is_some_and(|(request, reference)| {
                    reference == &candidate.parent && candidate.matches_request(&original.target, request)
                })
            })
    }

    pub fn matches_page(
        &self,
        source: &impl PageCapture<RequestPoint<N, L>>,
        row: &PageWaitObservation<RequestPoint<N, L>>,
        reference: &DiagnosticEvidenceRef,
    ) -> bool {
        self.native_selection()
            .is_some_and(|selected| selected.wait.belongs_to(source, row, reference) && selected.matches_page(row))
    }

    pub fn accepts_observation(
        &self,
        context: &NativeReadContext,
        row: &PageWaitWriterObservation<RequestPoint<N, L>>,
    ) -> bool
    where
        Self: Serialize,
    {
        self.native_selection().is_some_and(|selected| {
            self.encoded_key().is_ok_and(|key| key == row.focus_key) && selected.accepts_observation(context, row)
        })
    }

    pub(crate) fn matches_snapshot<D>(
        &self,
        snapshot: &StateSnapshotDescription<D>,
        database_writable: Option<bool>,
    ) -> bool {
        self.is_valid()
            && crate::request_work::page_waits::writers::validates_scope_header(
                snapshot.records,
                database_writable,
                self.waiter.participant.database_writable,
            )
    }
}

#[cfg(test)]
mod tests;
