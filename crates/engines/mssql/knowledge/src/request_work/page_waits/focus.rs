//! One authenticated page and original request can support two distinct investigations.
//! Writers retain the coordinator wait. Holders retain the exact parallel task.
use super::*;
use culprit_protocol::{DiagnosticEvidenceRef, NativeRecordIdentity, request_work::RequestOrigin};

mod holders;
mod writers;
pub use holders::TaskSelection;
pub use writers::WriterSelection;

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

    fn new(
        origin: RequestOrigin<'a>,
        reference: &'a DiagnosticEvidenceRef,
        resource: &'a ObservedWaitResource,
        address: PageWaitAddress,
        target: &'a MappedPageTarget,
        task: Option<&MssqlPageTaskWait>,
    ) -> Option<Self> {
        let NativeRecordIdentity::Operational { key, .. } = &reference.native_key else { return None };
        (Self::accepts_waiter(origin, resource)
            && reference.is_valid()
            && address.matches_focused_target(resource, target)
            && *key == page_key(origin.actor, resource, task).ok()?)
        .then_some(Self { origin, reference, resource, address, target })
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
