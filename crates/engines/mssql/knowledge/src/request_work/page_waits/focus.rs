//! One authenticated page and original request can support two distinct investigations.
//! Writers retain the coordinator wait. Holders retain the exact parallel task.
use super::*;
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_protocol::{DiagnosticEvidenceRef, NativeRecordIdentity, request_work::RequestOrigin};
use culprit_protocol::{
    StateSnapshotDescription,
    activity::{ActivityLock, ActivityWaitFocus, RequestPoint, RequestSession},
};

pub mod holders;
mod plan;
pub mod writers;

/// The host binds the page row and original Activity receipt to its authenticated native capture.
pub trait PageCapture<Row>: culprit_protocol::activity::ActivityFocusSource {
    fn contains_page(&self, row: &PageWaitObservation<Row>, reference: &DiagnosticEvidenceRef) -> bool;
    fn activity_receipt(&self) -> Option<&culprit_protocol::DiagnosticCaptureRef>;
    fn observed_role(&self) -> Result<Option<bool>>;
}

/// A current request id is insufficient. Every actor needs an established generation and a retained receipt.
pub trait PageActivityFrame<Row> {
    fn activity_source(&self) -> &impl culprit_protocol::activity::ActivityFocusSource;
    fn page_activity(&self) -> crate::page_wait_blocking::OriginalFrame<'_, Row>;
}

impl<Row: culprit_protocol::activity::ActivityFrameEntry, Source: culprit_protocol::activity::ActivityFocusSource>
    PageActivityFrame<Row> for culprit_protocol::activity::ActivityFrameEvidence<'_, Row, Source>
{
    fn activity_source(&self) -> &impl culprit_protocol::activity::ActivityFocusSource {
        self.source()
    }
    fn page_activity(&self) -> crate::page_wait_blocking::OriginalFrame<'_, Row> {
        crate::page_wait_blocking::OriginalFrame {
            source: self.source_name(),
            native: self.native(),
            context: self.context(),
            index: self.index(),
            references: self.references(),
            read_complete: self.read_complete(),
        }
    }
}

impl<N: RequestSession, L: ActivityLock> crate::page_wait_blocking::OriginalFrame<'_, RequestPoint<N, L>> {
    fn matches_participant(
        &self,
        source: &impl culprit_protocol::activity::ActivityFocusSource,
        focus: &culprit_protocol::activity::ActivityRequestFocus<RequestPoint<N, L>>,
    ) -> bool
    where
        RequestPoint<N, L>: PartialEq,
    {
        self.established_request(&focus.original.key)
            .is_some_and(|(row, receipt)| focus.matches_parent(source, row, receipt))
    }
}

struct MappedWait<'a> {
    origin: RequestOrigin<'a>,
    reference: &'a DiagnosticEvidenceRef,
    resource: &'a ObservedWaitResource,
    address: PageWaitAddress,
    target: &'a MappedPageTarget,
}

impl<'a> MappedWait<'a> {
    fn accepts_waiter(origin: RequestOrigin<'_>, resource: &ObservedWaitResource) -> bool {
        resource.kind == WaitResourceKind::MemoryPage
            && origin.target.engine() == crate::ID
            && matches!(origin.partition, SourcePartition::InstanceLocal { .. })
            && origin.partition.is_qualified()
            && origin.database_writable.is_some()
    }

    fn new<N: RequestSession, L: ActivityLock>(
        participant: &'a culprit_protocol::activity::ActivityRequestFocus<RequestPoint<N, L>>,
        reference: &'a DiagnosticEvidenceRef,
        resource: &'a ObservedWaitResource,
        address: PageWaitAddress,
        target: &'a MappedPageTarget,
        task: Option<&MssqlPageTaskWait>,
    ) -> Option<Self> {
        let origin = participant.request_origin();
        (Self::accepts_waiter(origin, resource)
            && reference.is_valid()
            && address.matches_focused_target(resource, target)
            && matches_page_receipt(&participant.parent, reference, origin.actor, resource, task))
        .then_some(Self { origin, reference, resource, address, target })
    }

    fn belongs_to<Request>(
        &self,
        source: &impl PageCapture<Request>,
        row: &PageWaitObservation<Request>,
        reference: &DiagnosticEvidenceRef,
    ) -> bool {
        self.reference == reference
            && source.target_partition() == (self.origin.target, self.origin.partition)
            && source.contains_page(row, reference)
    }

    fn matches_original<Request: PageWaitRequest>(&self, row: &PageWaitObservation<Request>) -> bool {
        row.request.key() == self.origin.actor
            && row.statement_identity.as_ref() == Some(self.origin.statement_identity)
            && &row.resource == self.resource
            && row.observed_address == Some(self.address)
            && row.target.as_deref() == Some(self.target)
            && matches!(&self.reference.native_key, NativeRecordIdentity::Operational { source, .. } if source == &row.source)
    }

    fn contains_result(&self, context: &NativeReadContext, after: &str, from: &str, until: &str) -> bool {
        context.has_qualified_local_owner()
            && &context.target == self.origin.target
            && &context.partition == self.origin.partition
            && context.database_writable == self.origin.database_writable
            && ObservationBounds::new(&context.observed_from, &context.observed_until)
                .is_some_and(|bounds| bounds.contains(from) && bounds.contains(until))
            && ObservationBounds::new(after, from).is_some()
    }

    fn matches_target(&self, current: &MappedPageTarget) -> bool {
        current.writer_target_key().is_ok_and(|key| self.target.writer_target_key().ok() == Some(key))
    }

    fn in_original_database<Request: PageWaitRequest>(&self, page: &PageWaitObservation<Request>) -> bool {
        self.origin.target.database().is_some_and(|db| page.fits_database_lookup(&db.database))
    }
}

impl<Request: PageWaitRequest> PageWaitObservation<Request> {
    /// Task evidence names its own resource. Coordinator evidence must match the original wait.
    pub fn matches_waiter(&self, waiter: &culprit_protocol::activity::ActivityRequestFocus<Request>) -> bool {
        ObservationBounds::new(&waiter.original_observed_at, &self.observed_from).is_some()
            && self.request.key() == waiter.original.key()
            && self.request.statement_identity() == Some(&waiter.statement_identity)
            && (self.task_wait.is_some()
                || waiter.original.observed_wait_resources().contains(&self.resource)
                    && waiter.original.native_wait_type() == self.request.native_wait_type())
    }

    /// A shared target belongs to its own capture and cannot change the affected request's database.
    pub fn fits_capture(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        bounds: &ObservationBounds,
    ) -> bool {
        if !self.is_valid() || !bounds.contains(&self.observed_from) || !bounds.contains(&self.observed_until) {
            return false;
        }
        match self.target.as_ref().map(|target| &target.scope) {
            Some(PageTargetScope::SharedResource { context }) => {
                &context.target == target
                    && &context.partition == partition
                    && bounds.contains(&context.observed_from)
                    && bounds.contains(&context.observed_until)
            }
            Some(PageTargetScope::RequestDatabase) => {
                target.database().is_some_and(|db| self.fits_database_capture(&db.database))
            }
            None => match target {
                CollectionTarget::Database(database) => self.fits_database_capture(&database.database),
                CollectionTarget::Shared(_) => partition.is_valid_for(target) && partition.is_qualified(),
                CollectionTarget::ConfiguredConnection(_) => false,
            },
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ActivityWaitFocusResult<Row> {
    pub focus: ActivityWaitFocus<Row>,
    pub observed_from: String,
    pub observed_until: String,
    pub source: FocusSourceState,
    pub request: PageWaitRequestState,
    pub wait: PageWaitRelation,
}

impl<N: RequestSession, L: ActivityLock> ActivityWaitFocusResult<RequestPoint<N, L>> {
    pub fn confirms_disappearance(&self, parent: &DiagnosticEvidenceRef, last_positive_at: &str) -> bool {
        &self.focus.participant().parent == parent
            && self.request.confirms_disappearance(
                self.wait,
                last_positive_at,
                (self.source == FocusSourceState::Matched).then_some(self.observed_until.as_str()),
            )
    }

    /// A later frame keeps its own counters and SQL availability. Only exact native binding links it to the parent.
    pub fn accepts_observation(&self, page: &PageWaitObservation<RequestPoint<N, L>>) -> bool {
        let Some(bounds) = ObservationBounds::new(&self.observed_from, &self.observed_until) else {
            return false;
        };
        self.is_valid()
            && page.is_valid()
            // This focus names an original coordinator observation, not any parallel task sharing its request.
            && page.task_wait.is_none()
            && self.source == FocusSourceState::Matched
            && bounds.contains(&page.observed_from)
            && bounds.contains(&page.observed_until)
            && page.matches_waiter(self.focus.participant())
            && page.resource == self.focus.resource
    }

    pub fn is_valid(&self) -> bool {
        self.focus.participant().target.engine() == crate::ID
            && self.focus.is_valid()
            && ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
            && (self.source != FocusSourceState::Matched
                || ObservationBounds::new(&self.focus.participant().original_observed_at, &self.observed_from)
                    .is_some())
            && (self.source == FocusSourceState::Matched
                || self.request == PageWaitRequestState::Unverified && self.wait == PageWaitRelation::Unqualified)
            && self.request.admits_wait_relation(self.wait)
    }

    /// Eligibility for bounded header work at this observation, not proof of continuous waiting or a latch owner.
    pub fn permits_page_lookup(&self) -> bool {
        self.is_valid() && self.source == FocusSourceState::Matched && self.request.permits_page_lookup(self.wait)
    }

    pub(crate) fn matches_snapshot<D>(&self, snapshot: &StateSnapshotDescription<D>) -> bool {
        self.is_valid()
            && crate::request_work::page_waits::capture::matches_focused_snapshot(
                snapshot,
                &self.observed_from,
                &self.observed_until,
            )
    }
}
