//! Authenticate the cleanup receipt, source question and full task roster before native interpretation.
use super::TelemetryRecord;
use crate::telemetry::source_read::{answer::response::SourceReadResponse, invalid};
use crate::telemetry::{
    CollectionDescription, ExportedRecord, SourceReadFocus, SourceReadQuestion, TaskSpaceObservation,
};
use culprit_model::error::Result;
use culprit_mssql::source_read::temporary::MAX_TEMPORARY_ANSWER_TASKS;
use culprit_mssql::source_read::temporary::TemporaryResourceAnswer;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

impl SourceReadFocus {
    /// Bind one SQL Server task-space read to the original cleanup observation.
    pub fn temporary_resource_answer(
        &self,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<TemporaryResourceAnswer> {
        let result = self.read_result(
            SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors),
            original_source,
            original,
            source,
            capture,
            rows,
        )?;
        let TelemetryRecord::Operational(row) = &original.record else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let (_, boundary) = row.cleanup_boundary().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let tasks = result.task_rows()?;
        TemporaryResourceAnswer::from_tasks(result.receipts, boundary, &tasks)
    }
}

impl<'a> SourceReadResponse<'a> {
    pub(super) fn task_rows(&self) -> Result<Vec<(&'a DiagnosticEvidenceRef, &'a TaskSpaceObservation)>> {
        if self.rows.declared() as usize > MAX_TEMPORARY_ANSWER_TASKS {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.points()
            .map(|row| {
                let (receipt, point) = row?;
                let task = point.body.task_allocation().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
                Ok((receipt, task))
            })
            .collect()
    }
}
