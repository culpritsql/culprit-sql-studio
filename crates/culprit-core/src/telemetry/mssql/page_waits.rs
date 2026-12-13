//! Bind the native page evidence to the exact host capture.
use super::{CollectionDescription, SnapshotDataset};
use crate::telemetry::NativeDataset;
use crate::telemetry::{ActivityFrameEvidence, ActivityObservation, ActivityRequestFocus};
#[cfg(test)]
use culprit_model::wait_resources::WaitResourceKind;
use culprit_model::{ActivityKey, ObservationBounds};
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
    fn matches_page_activity(&self, focus: &ActivityRequestFocus) -> bool {
        self.established_request(&focus.original.key)
            .is_some_and(|(row, receipt)| focus.matches_parent(self.source(), row, receipt))
    }

    fn established_request(&self, key: &ActivityKey) -> Option<(&ActivityObservation, &DiagnosticEvidenceRef)> {
        if !self.read_complete()
            || !self.context().has_qualified_local_owner()
            || !self.has_session_generation_authority(&key.session)
        {
            return None;
        }
        let row = self.row(key)?;
        Some((row.observation, row.reference?))
    }
}

#[cfg(test)]
mod tests;
