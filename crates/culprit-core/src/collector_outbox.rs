//! The native selection supplies its existing prerequisite captures to the outbox.
use crate::telemetry::{BuiltinCaptureFiles, CollectionRead, CollectionRequest, SourceCompletion, TelemetrySource};
use crate::telemetry::{
    CollectionDescription, CollectionSelection, DiagnosticFocus, ObservationReferences, TelemetryRecord,
};
use culprit_model::{CaptureIdentity, Result};
use culprit_protocol::{
    PagePrerequisite, ReferenceCoverage, TelemetryStream,
    collector_outbox::{CapturePrerequisites, CaptureReadDomain, CaptureReferences, CaptureSource, RecordReferences},
};

impl CapturePrerequisites for CollectionSelection {
    fn visit_capture_prerequisites(&self, visit: &mut dyn FnMut(&CaptureIdentity)) {
        // A direct focus and an interpreted diagnostic focus can carry distinct prerequisites.
        if let Some(focus) = self.focus() {
            visit(&focus.parent.capture);
        }
        if let Some(focus) = DiagnosticFocus::from_selection(self) {
            for reference in focus.references() {
                visit(&reference.capture);
            }
        }
        if let Some(PagePrerequisite::Tasks { activity, .. }) = self.page_prerequisite() {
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
    type References = ObservationReferences;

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
}
