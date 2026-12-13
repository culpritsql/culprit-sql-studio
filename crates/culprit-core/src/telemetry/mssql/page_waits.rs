//! Bind the native page evidence to the exact host capture.
use super::{CollectionDescription, SnapshotDataset};
use crate::telemetry::NativeDataset;
use crate::telemetry::{ActivityFrameEvidence, ActivityObservation, ActivityRequestFocus};
use culprit_model::ObservationBounds;
use culprit_model::wait_resources::ObservedWaitResource;
#[cfg(test)]
use culprit_model::wait_resources::WaitResourceKind;
use culprit_mssql_portable::capture::MssqlDataset;

mod holders;
mod writers;
pub use holders::{MssqlPageTaskHolder, MssqlPageTaskHolderPoint, PageTaskHolderFocus, PageTaskHolderObservation};
pub use writers::{PageWaitWriterCandidate, PageWaitWriterFocus, PageWaitWriterObservation};

pub type PageWaitObservation = culprit_mssql::request_work::page_waits::PageWaitObservation<ActivityObservation>;
pub type PageWaitSnapshot = culprit_mssql::request_work::page_waits::PageWaitSnapshot<ActivityObservation>;

impl culprit_mssql::request_work::page_waits::PageWaitRequest for ActivityObservation {
    fn is_idle(&self) -> bool {
        self.idle
    }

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
    snapshot.dataset == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets))
        && source.partition_is_consistent()
        && page.fits_capture(&source.target, &source.partition, &bounds)
}

impl ActivityRequestFocus {
    fn matches_page_activity(&self, frame: &ActivityFrameEvidence<'_>) -> bool {
        frame.read_complete()
            && frame.context().has_qualified_local_owner()
            && frame.has_session_generation_authority(&self.original.key.session)
            && frame.row(&self.original.key).is_some_and(|row| {
                row.reference.is_some_and(|reference| self.matches_parent(frame.source(), row.observation, reference))
            })
    }
}

#[cfg(test)]
mod tests;
