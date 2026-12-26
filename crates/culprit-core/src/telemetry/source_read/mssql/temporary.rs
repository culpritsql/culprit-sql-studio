//! Authenticate the cleanup receipt, source question and full task roster before native interpretation.
use super::TelemetryRecord;
use crate::telemetry::TaskSpaceObservation;
use crate::telemetry::source_read::{answer::response::SourceReadResponse, invalid};
use culprit_model::error::Result;
use culprit_mssql::source_read::temporary::MAX_TEMPORARY_ANSWER_TASKS;
use culprit_mssql::source_read::temporary::TemporaryResourceAnswer;
use culprit_protocol::DiagnosticEvidenceRef;

impl SourceReadResponse<'_> {
    /// A task population is attributable only to the original cleanup observation.
    pub(super) fn temporary_resources(self, original: &TelemetryRecord) -> Result<TemporaryResourceAnswer> {
        let TelemetryRecord::Operational(row) = original else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let (_, boundary) = row.cleanup_boundary().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let tasks = self.task_rows()?;
        TemporaryResourceAnswer::from_tasks(self.receipts, boundary, &tasks)
    }
}

impl<'a> SourceReadResponse<'a> {
    pub(super) fn task_rows(&self) -> Result<Vec<(&'a DiagnosticEvidenceRef, &'a TaskSpaceObservation)>> {
        self.facts_up_to(MAX_TEMPORARY_ANSWER_TASKS, crate::ObservationBody::task_allocation)
    }
}
