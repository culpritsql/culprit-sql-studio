//! An authenticated point answers one worker-resource question without declaring exclusive cause or recovery.
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    CollectionDescription, ExportedRecord, SourceReadFocus, SourceReadQuestion, worker_point_fits_source,
};
use culprit_model::error::Result;
use culprit_mssql::request_work::workers::WorkerStarvationEvidence;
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
        )?;
        if result.snapshot.records != 1 || rows.len() != 1 {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let (reference, row) = rows[0];
        let observation = result.point(reference, row)?;
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlWorkerStarvation(point),
        )) = &observation.body
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if !worker_point_fits_source(point, source) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let answer = WorkerStarvationAnswer {
            basis: self.basis.as_ref().clone(),
            basis_context: self.original_context(original_source)?,
            result: capture.clone(),
            result_context: result.context.clone(),
            point: reference.clone(),
            worker_scope: point.worker_scope.clone(),
            observed_at: point.observed_at.clone(),
            source_state: result.snapshot.coverage_state()?,
            evidence: WorkerStarvationEvidence::from_point(point)?,
        };
        answer.is_valid().then_some(answer).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }
}
