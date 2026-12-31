//! One authenticated page and original request can support two distinct investigations.
//! Writers retain the coordinator wait. Holders retain the exact parallel task.
use super::*;
use crate::{
    facts::{
        MssqlFact,
        snapshot::{FactIn, OwnSource, RequestIn},
    },
    request_work::{asked_texts, participant::Place},
};
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeRecordIdentity, request_work::RequestOrigin,
};
use culprit_protocol::{
    StateSnapshotDescription,
    activity::{
        ActivityFocusSource, ActivityFrameEvidence, ActivityLock, ActivityWaitFocus, AskedChain, ChainAnswers,
        ChainRead, RequestPoint, RequestSession,
    },
};

mod followup;
pub use followup::{PageFollowup, explain_recorded_holders, explain_recorded_writers, recorded_followup};
pub mod holders;
pub(crate) mod plan;
pub mod writers;

/// The host binds the page row and original Activity receipt to its authenticated native capture.
pub trait PageCapture<Row>: ActivityFocusSource {
    fn contains_page(&self, row: &PageWaitObservation<Row>, reference: &DiagnosticEvidenceRef) -> bool;
    fn activity_receipt(&self) -> Option<&culprit_protocol::DiagnosticCaptureRef>;
    fn observed_role(&self) -> Result<Option<bool>>;
}

impl<Source: OwnSource + ActivityFocusSource> PageCapture<RequestIn<Source::Row>> for Source {
    fn contains_page(
        &self,
        page: &PageWaitObservation<RequestIn<Source::Row>>,
        reference: &DiagnosticEvidenceRef,
    ) -> bool {
        page_fits_source(page, self)
            && self.captured_range().is_ok_and(|range| range.scope_id == reference.source_scope_id)
    }

    fn activity_receipt(&self) -> Option<&DiagnosticCaptureRef> {
        let scope: Option<&FactIn<Source::Row>> = self.lend();
        let Some(MssqlFact::PageWaitTargetsScope { original_activity, .. }) = scope else { return None };
        original_activity.as_ref()
    }

    fn observed_role(&self) -> Result<Option<bool>> {
        self.operational_context().map(|context| context.database_writable)
    }
}

struct MappedWait<'a> {
    origin: RequestOrigin<'a>,
    reference: &'a DiagnosticEvidenceRef,
    resource: &'a ObservedWaitResource,
    address: PageWaitAddress,
    /// What the page belonged to, if it was compared with the catalog of its database.
    target: Option<&'a MappedPageTarget>,
}

impl<'a> MappedWait<'a> {
    fn accepts_waiter(origin: RequestOrigin<'_>, resource: &ObservedWaitResource) -> bool {
        resource.kind == WaitResourceKind::MemoryPage
            && origin.target.engine() == crate::ID
            && matches!(origin.partition, SourcePartition::InstanceLocal { .. })
            && origin.partition.is_qualified()
            && origin.database_writable.is_some() == origin.target.database().is_some()
    }

    fn new<N: RequestSession, L: ActivityLock>(
        participant: &'a culprit_protocol::activity::ActivityRequestFocus<RequestPoint<N, L>>,
        reference: &'a DiagnosticEvidenceRef,
        resource: &'a ObservedWaitResource,
        address: PageWaitAddress,
        target: Option<&'a MappedPageTarget>,
        task: Option<&MssqlPageTaskWait>,
    ) -> Option<Self> {
        let origin = participant.request_origin();
        (Self::accepts_waiter(origin, resource)
            && reference.is_valid()
            && (target.is_none() || origin.target.database().is_some())
            && address.is_of(resource)
            && target.is_none_or(|target| address.matches_focused_target(resource, target))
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
            && row.continues(self.origin.work())
            && &row.resource == self.resource
            && row.observed_address == Some(self.address)
            && row.target_known_in(self.origin.target) == self.target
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
        self.target.is_some_and(|target| current.is_still(target) == Some(true))
    }

    fn in_original_place<Request: PageWaitRequest>(&self, page: &PageWaitObservation<Request>) -> bool {
        Place::of(self.origin.target).is_some_and(|place| match place {
            Place::Database(name) => page.fits_database_lookup(name),
            Place::Server => place.holds(&page.request),
        })
    }
}

impl<Request: PageWaitRequest> PageWaitObservation<Request> {
    /// What the page belongs to, as far as a question about this target can compare it later. A question about a whole
    /// server can't: its connection has the catalog of one database only.
    fn target_known_in(&self, asked: &CollectionTarget) -> Option<&MappedPageTarget> {
        asked.database()?;
        self.target.as_deref()
    }

    /// Task evidence names its own resource. Coordinator evidence must match the original wait.
    pub fn matches_waiter(&self, waiter: &culprit_protocol::activity::ActivityRequestFocus<Request>) -> bool {
        ObservationBounds::new(&waiter.original_observed_at, &self.observed_from).is_some()
            && self.request.key() == waiter.original.key()
            && waiter.original.work().goes_on_as(self.request.work())
            && (self.task_wait.is_some()
                || waiter.original.observed_wait_resources().contains(&self.resource)
                    && waiter.original.native_wait_type() == self.request.native_wait_type())
    }

    pub fn fits_snapshot<D: From<crate::dataset::MssqlDataset> + PartialEq>(
        &self,
        source: &impl culprit_protocol::source_observation::CollectionSource,
        snapshot: &StateSnapshotDescription<culprit_protocol::DatasetFields<D>>,
    ) -> bool {
        let (target, partition) = source.target_partition();
        snapshot.dataset
            == culprit_protocol::DatasetFields::Native(crate::dataset::MssqlDataset::PageWaitTargets.into())
            && source.partition_is_consistent()
            && ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)
                .is_some_and(|bounds| self.fits_capture(target, partition, &bounds))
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
                CollectionTarget::Database(database) => {
                    self.request.scope() != ActivityScopeBasis::InstanceMember
                        && self.fits_database_capture(&database.database)
                }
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
    /// What the server said about those who waited in the poll, also if nobody waits any more. `None` if nobody asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub waiters: Option<ChainAnswers>,
}

impl<N: RequestSession, L: ActivityLock> ActivityWaitFocusResult<RequestPoint<N, L>> {
    /// Whether it says something about exactly those whom the question named.
    pub fn answers(&self, waiters: Option<&AskedChain>) -> bool {
        asked_texts::is_answer_about(self.focus.participant(), waiters, self.waiters.as_ref())
    }

    /// What it brought back of the statements, as a follow-up about a lock does.
    pub fn read<'f>(&'f self, capture: &'f DiagnosticCaptureRef) -> Option<ChainRead<'f, RequestPoint<N, L>>> {
        asked_texts::read(self.waiters.as_ref(), self.focus.participant(), &self.observed_until, capture)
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
            && self.waiters.as_ref().is_none_or(ChainAnswers::is_valid)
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

/// Whether a capture asked for this page wait.
pub fn page_fits_source<Source: OwnSource>(
    page: &PageWaitObservation<RequestIn<Source::Row>>,
    source: &Source,
) -> bool {
    source.operational_header().is_some_and(|snapshot| page.fits_snapshot(source, snapshot))
}
