//! The native selection supplies its existing prerequisite captures to the outbox.
use crate::telemetry::ReadWorkMetrics;
use crate::telemetry::{BuiltinCaptureFiles, CollectionRead, CollectionRequest, SourceCompletion, TelemetrySource};
use crate::telemetry::{CollectionDescription, DiagnosticFocus, ObservationReferences, TelemetryRecord};
use crate::telemetry::{DiagnosticInvestigationIntent, DiagnosticInvestigationLineage};
use culprit_model::{CaptureIdentity, Result, error_detail::CollectionStop, locate_error};
use culprit_protocol::SourceShutdown;
use culprit_protocol::{
    PagePrerequisite, ReferenceCoverage, TelemetryStream,
    collector_outbox::{CapturePrerequisites, CaptureReadDomain, CaptureReferences, CaptureSource, RecordReferences},
};

impl CapturePrerequisites for CollectionRequest {
    fn visit_capture_prerequisites(&self, visit: &mut dyn FnMut(&CaptureIdentity)) {
        // A direct focus and an interpreted diagnostic focus can carry distinct prerequisites.
        if let Some(focus) = self.focus() {
            visit(&focus.parent.capture);
        }
        if let Some(focus) = DiagnosticFocus::from_selection(&self.selection) {
            for reference in focus.references() {
                visit(&reference.capture);
            }
        }
        if let Some(PagePrerequisite::Tasks { activity, .. }) =
            self.selection.snapshot_target().and_then(crate::facts::EngineFact::page_prerequisite)
        {
            visit(&activity.capture);
        }
    }
}

impl RecordReferences<TelemetryRecord> for ObservationReferences {
    fn accepts(&self, row: &TelemetryRecord) -> bool {
        self.accepts_page(std::slice::from_ref(row))
    }

    fn record(&mut self, row: &TelemetryRecord) {
        ObservationReferences::record(self, row);
    }
}

impl CaptureReferences<TelemetryRecord> for ObservationReferences {
    fn accepts_page(&self, rows: &[TelemetryRecord]) -> bool {
        ObservationReferences::accepts_page(self, rows)
    }

    fn coverage(&self, complete: bool, source: Option<&CollectionDescription>) -> ReferenceCoverage {
        ObservationReferences::coverage(self, complete, source)
    }
}

impl CaptureReadDomain for BuiltinCaptureFiles {
    type Session = dyn TelemetrySource;
    type Intent = DiagnosticInvestigationIntent;
    type References = ObservationReferences;

    fn investigation(
        intent: &DiagnosticInvestigationIntent,
        request: &CollectionRequest,
    ) -> Result<DiagnosticInvestigationLineage> {
        let lineage = DiagnosticInvestigationLineage::from_intent(intent)?;
        if !lineage.matches_request(request) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(lineage)
    }

    fn has_unconfirmed_work(metrics: &ReadWorkMetrics) -> bool {
        metrics.has_unconfirmed_work()
    }

    fn source_streams(request: &CollectionRequest) -> &'static [TelemetryStream] {
        request.collection().source_streams()
    }

    fn completion_verified(completion: &SourceCompletion) -> bool {
        completion.is_verified()
    }
}

#[async_trait::async_trait]
impl CaptureSource<BuiltinCaptureFiles> for dyn TelemetrySource + '_ {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        TelemetrySource::describe(self).await
    }

    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        TelemetrySource::read_page(self, stream, cursor).await
    }

    async fn finish(&mut self) -> Result<SourceCompletion> {
        TelemetrySource::finish(self).await
    }

    async fn close(&mut self) -> SourceShutdown {
        TelemetrySource::close(self).await
    }

    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        TelemetrySource::read_metrics(self)
    }

    fn query_count(&self) -> u32 {
        TelemetrySource::query_count(self)
    }
}
