//! Bind the native page evidence to the exact host capture.
use super::{CollectionDescription, SnapshotDataset};
use crate::telemetry::ActivityObservation;
use culprit_model::ObservationBounds;
use culprit_model::wait_resources::ObservedWaitResource;
#[cfg(test)]
use culprit_model::wait_resources::WaitResourceKind;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::CollectionTarget;

mod holders;
mod writers;
pub use holders::{
    MAX_PAGE_TASK_HOLDER_ROWS, MssqlPageTaskHolder, MssqlPageTaskHolderPoint, MssqlPageTaskIdentity,
    PageTaskHolderFocus, PageTaskHolderObservation, PageTaskHolderRelation, PageTaskHolderTargetCheck,
};
pub use writers::{
    MAX_PAGE_WAIT_WRITE_ACCESSES, MAX_PAGE_WAIT_WRITER_CANDIDATES, MssqlPageWriteAccess, MssqlPageWritePlanProof,
    PageWaitWriterCandidate, PageWaitWriterFocus, PageWaitWriterObservation, PageWaitWriterRequest, PageWriteOperation,
    PageWriterRelation, PageWriterTargetState,
};

pub use culprit_mssql::request_work::page_waits::{
    MAX_PAGE_WAIT_OBSERVATIONS, MSSQL_SHARED_TEMPDB_DATABASE_KIND, MSSQL_TEMPDB_PRIMARY_FILE_KIND, MappedPageTarget,
    MssqlPageTaskWait, PageHeaderFacts, PageIndexOperationRelation, PageIndexOperations, PageTargetIdentityBasis,
    PageTargetScope, PageWaitAddress, PageWaitObject, PageWaitObservedWait, PageWaitRecheck, PageWaitRelation,
    PageWaitRequestState, PageWaitResolution, PageWaitTargetKind, classify_sql_server_page_header,
    same_sql_server_page,
};
pub type PageWaitObservation = culprit_mssql::request_work::page_waits::PageWaitObservation<ActivityObservation>;
pub type PageWaitSnapshot = culprit_mssql::request_work::page_waits::PageWaitSnapshot<ActivityObservation>;

impl culprit_mssql::request_work::page_waits::PageWaitRequest for ActivityObservation {
    fn native_wait_type(&self) -> Option<&str> {
        self.wait.as_ref().and_then(|wait| wait.native_type.as_deref())
    }

    fn native_wait_elapsed_ms(&self) -> Option<&str> {
        self.wait.as_ref().and_then(|wait| wait.elapsed_ms.as_deref())
    }

    fn observed_wait_resources(&self) -> &[ObservedWaitResource] {
        self.wait.as_ref().map_or(&[], |wait| wait.identified_resources.as_slice())
    }
}

/// The shared target must come from this exact capture. It cannot change the affected request's database.
pub fn page_wait_fits_source(page: &PageWaitObservation, source: &CollectionDescription) -> bool {
    let Some(snapshot) = source.observation.snapshot() else { return false };
    let Some(bounds) = ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until) else {
        return false;
    };
    if !page.is_valid()
        || !source.partition_is_consistent()
        || snapshot.dataset != SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets)
        || !bounds.contains(&page.observed_from)
        || !bounds.contains(&page.observed_until)
    {
        return false;
    }
    match page.target.as_ref().map(|target| &target.scope) {
        Some(PageTargetScope::SharedResource { context }) => {
            context.target == source.target
                && context.partition == source.partition
                && bounds.contains(&context.observed_from)
                && bounds.contains(&context.observed_until)
        }
        Some(PageTargetScope::RequestDatabase) => {
            source.target.database().is_some_and(|database| page.fits_database_capture(&database.database))
        }
        None => match &source.target {
            CollectionTarget::Database(database) => page.fits_database_capture(&database.database),
            CollectionTarget::Shared(_) => source.is_partition_qualified(),
            CollectionTarget::ConfiguredConnection(_) => false,
        },
    }
}

#[cfg(test)]
mod tests;
