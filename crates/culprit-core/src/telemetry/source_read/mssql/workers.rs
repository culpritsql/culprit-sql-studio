//! An authenticated point answers one worker-resource question without declaring exclusive cause or recovery.
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    CollectionDescription, ExportedRecord, SourceReadFocus, SourceReadQuestion, worker_point_fits_source,
};
use culprit_model::error::Result;
use culprit_mssql::source_read::workers::WorkerStarvationAnswer;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

impl SourceReadFocus {
    pub fn worker_starvation_answer(
        &self,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<WorkerStarvationAnswer> {
        let result = self.snapshot_result(
            SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation),
            original_source,
            original,
            source,
            capture,
            rows,
        )?;
        let (reference, observation) = result.single_point()?;
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlWorkerStarvation(point),
        )) = &observation.body
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if !worker_point_fits_source(point, source) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        WorkerStarvationAnswer::from_point(result.receipts, reference, point)
    }
}
