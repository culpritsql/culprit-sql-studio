//! An authenticated point answers one worker-resource question without declaring exclusive cause or recovery.
use crate::telemetry::source_read::{answer::snapshot::SourceReadSnapshot, invalid};
use crate::telemetry::{CollectionDescription, ExportedRecord, SourceReadFocus, SourceReadQuestion};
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
        result.worker_starvation()
    }
}

impl SourceReadSnapshot<'_> {
    pub(super) fn worker_starvation(self) -> Result<WorkerStarvationAnswer> {
        let (reference, observation) = self.single_point()?;
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlWorkerStarvation(point),
        )) = &observation.body
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        WorkerStarvationAnswer::from_point(self.receipts, reference, point)
    }
}
