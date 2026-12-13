//! Bind the native page evidence to the exact host capture.
use super::{CollectionDescription, SnapshotDataset};
use crate::telemetry::NativeDataset;
use crate::telemetry::{ActivityFrameEvidence, ActivityObservation};
use culprit_model::ObservationBounds;
#[cfg(test)]
use culprit_model::wait_resources::WaitResourceKind;
use culprit_mssql::page_wait_blocking::OriginalFrame;
use culprit_mssql::request_work::page_waits::focus::{PageActivityFrame, PageCapture};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

mod holders;
mod writers;
pub use holders::{MssqlPageTaskHolder, MssqlPageTaskHolderPoint, PageTaskHolderFocus, PageTaskHolderObservation};
pub use writers::{PageWaitWriterCandidate, PageWaitWriterFocus, PageWaitWriterObservation};

pub type PageWaitObservation = culprit_mssql::request_work::page_waits::PageWaitObservation<ActivityObservation>;
pub type PageWaitSnapshot = culprit_mssql::request_work::page_waits::PageWaitSnapshot<ActivityObservation>;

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

impl PageCapture<ActivityObservation> for CollectionDescription {
    fn contains_page(&self, page: &PageWaitObservation, reference: &DiagnosticEvidenceRef) -> bool {
        page_wait_fits_source(page, self)
            && self.captured_range().is_ok_and(|range| range.scope_id == reference.source_scope_id)
    }

    fn activity_receipt(&self) -> Option<&DiagnosticCaptureRef> {
        self.page_wait_targets()?.original_activity
    }

    fn observed_role(&self) -> culprit_model::Result<Option<bool>> {
        self.snapshot_read_context().map(|context| context.database_writable)
    }
}

impl PageActivityFrame<ActivityObservation> for ActivityFrameEvidence<'_> {
    fn activity_source(&self) -> &impl culprit_protocol::activity::ActivityFocusSource {
        self.source()
    }

    fn page_activity(&self) -> OriginalFrame<'_, ActivityObservation> {
        OriginalFrame {
            source: &self.source().source,
            native: self.native(),
            context: self.native_context(),
            index: self.index(),
            references: self.references(),
            read_complete: self.read_complete(),
        }
    }
}

#[cfg(test)]
mod tests;
