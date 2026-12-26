//! The native selection supplies its existing prerequisite captures to the outbox.
use crate::telemetry::ReadWorkMetrics;
use crate::telemetry::{BuiltinCaptureFiles, CollectionRequest, SourceCompletion};
use crate::telemetry::{
    CollectionDescription, DiagnosticFocus, ObservationReferences, TelemetryRecord, originals_of_read,
};
use crate::telemetry::{DiagnosticInvestigationIntent, DiagnosticInvestigationLineage};
use culprit_model::{CaptureIdentity, Result, error_detail::CollectionStop, locate_error};
use culprit_protocol::{
    ReferenceCoverage,
    collector_outbox::{CaptureReadDomain, CaptureReferences, RecordReferences},
};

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
    fn visit_capture_prerequisites(request: &CollectionRequest, visit: &mut dyn FnMut(&CaptureIdentity)) {
        // A direct focus and an interpreted diagnostic focus can carry distinct prerequisites.
        if let Some(focus) = request.focus() {
            visit(&focus.parent.capture);
        }
        let question = DiagnosticFocus::from_selection(&request.selection);
        for capture in originals_of_read(question.as_ref(), request.selection.snapshot_target()) {
            visit(&capture);
        }
    }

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

    fn completion_verified(completion: &SourceCompletion) -> bool {
        completion.is_verified()
    }
}
