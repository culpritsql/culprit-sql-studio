//! Bind the native page evidence to the exact host capture.
use super::{CollectionDescription, SnapshotDataset};
use crate::telemetry::ActivityObservation;
use crate::telemetry::NativeDataset;
use culprit_model::ObservationBounds;
#[cfg(test)]
use culprit_model::wait_resources::WaitResourceKind;
use culprit_mssql::request_work::page_waits::focus::{PageCapture, PageFollowup};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext};

mod holders;
mod writers;
pub use holders::{MssqlPageTaskHolder, MssqlPageTaskHolderPoint, PageTaskHolderFocus, PageTaskHolderObservation};
pub use writers::{PageWaitWriterCandidate, PageWaitWriterFocus, PageWaitWriterObservation};

pub type PageWaitObservation = culprit_mssql::request_work::page_waits::PageWaitObservation<ActivityObservation>;
pub type PageWaitSnapshot = culprit_mssql::request_work::page_waits::PageWaitSnapshot<ActivityObservation>;

impl CollectionDescription {
    /// Let the native question bind the response. A foreign body cannot impersonate
    /// an unavailable response by dropping out of a filter.
    pub(crate) fn page_followup<'a>(
        &'a self,
        point: Option<&'a crate::Observation>,
    ) -> culprit_model::Result<(NativeReadContext, PageFollowup<'a, ActivityObservation>)> {
        use crate::facts::EngineFact;
        use crate::telemetry::{SourceObservation, invalid_page};
        let SourceObservation::Snapshot { header: None, scope: Some(EngineFact::Mssql(scope)), .. } = &self.observation
        else {
            return Err(invalid_page());
        };
        let context = self.snapshot_read_context()?;
        if !self.observation.covers_request() {
            return Err(invalid_page());
        }
        let row = match point {
            Some(point) => {
                let Some(EngineFact::Mssql(fact)) = point.body.engine_fact() else { return Err(invalid_page()) };
                Some(fact)
            }
            None => None,
        };
        let followup = scope.page_followup(&context, row).ok_or_else(invalid_page)?;
        Ok((context, followup))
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

#[cfg(test)]
mod tests;
