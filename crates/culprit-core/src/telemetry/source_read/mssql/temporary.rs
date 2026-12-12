//! Authenticate the cleanup receipt, source question and full task roster before native interpretation.
use super::{MssqlAnswer, TelemetryRecord};
use crate::Result;
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    CollectionDescription, DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent, ExportedRecord,
    MssqlQuestion, SnapshotCaptureHeader, SourceObservation, SourceReadAnswer, SourceReadExecutionScope,
    SourceReadFocus, SourceReadHeader, SourceReadQuestion, SourceReadStageState,
};
use culprit_mssql::source_read::temporary::MAX_TEMPORARY_ANSWER_TASKS;
pub use culprit_mssql::source_read::temporary::{
    TemporaryResourceAnswer, TemporaryResourceContribution, TemporaryResourceMechanism,
};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

impl SourceReadFocus {
    /// Bind one SQL Server task-space read to the original cleanup observation.
    /// Call `focus.temporary_resource_answer(...)` in place of `TemporaryResourceAnswer::from_originals(focus, ...)`.
    pub fn temporary_resource_answer(
        &self,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<TemporaryResourceAnswer> {
        let basis_context = self.original_context(original_source)?;
        let execution = SourceReadExecutionScope::from_context(
            self.question,
            source.observation.execution_context().ok_or_else(|| crate::locate_error!(invalid()))?,
        )?;
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { focus_key, execution: result_context })),
            scope: Some(_),
        } = &source.observation
        else {
            return Err(crate::locate_error!(invalid()));
        };
        if source.observation.source_read_question()
            != Some(SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors))
        {
            return Err(crate::locate_error!(invalid()));
        }
        if self.question != SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors)
            || !self.matches_basis(original_source, original, &execution)
            || !source.partition_is_consistent()
            || !source.observation.covers_request()
            || self.key()? != *focus_key
            || !execution.matches_context(result_context)
            || !capture.is_valid()
            || capture.capture == self.basis.capture
            || source.captured_range()?.scope_id != capture.source_scope_id
            || snapshot.records as usize != rows.len()
            || rows.len() > MAX_TEMPORARY_ANSWER_TASKS
        {
            return Err(crate::locate_error!(invalid()));
        }
        let TelemetryRecord::Operational(row) = &original.record else {
            return Err(crate::locate_error!(invalid()));
        };
        let (_, boundary) = row.cleanup_boundary().ok_or_else(|| crate::locate_error!(invalid()))?;
        let tasks = rows
            .iter()
            .map(|(receipt, row)| {
                receipt.validate_canonical_record(source, &row.record)?;
                if receipt.capture != row.capture
                    || receipt.batch_id != row.batch_id
                    || receipt.payload_sha256 != row.payload_sha256()?
                {
                    return Err(crate::locate_error!(invalid()));
                }
                let TelemetryRecord::Operational(point) = &row.record else {
                    return Err(crate::locate_error!(invalid()));
                };
                let task = point.body.task_allocation().ok_or_else(|| crate::locate_error!(invalid()))?;
                Ok((*receipt, task))
            })
            .collect::<Result<Vec<_>>>()?;
        TemporaryResourceAnswer::from_tasks(
            &self.basis,
            basis_context,
            boundary,
            capture,
            result_context,
            snapshot.coverage_state()?,
            &tasks,
        )
    }
}

impl DiagnosticEpisode {
    pub fn complete_temporary_resource_read(
        &self,
        intent: &DiagnosticInvestigationIntent,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<Self> {
        let DiagnosticFocus::SourceRead { focus } = &intent.focus else { return Err(crate::locate_error!(invalid())) };
        if !self.is_valid()
            || !self.needs_question(&intent.focus)
            || !intent.matches_episode(self)
            || !intent.matches_result_source(source)
        {
            return Err(crate::locate_error!(invalid()));
        }
        let answer = focus.temporary_resource_answer(original_source, original, source, capture, rows)?;
        self.transition_source_read(
            focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Mssql(MssqlAnswer::TemporaryResources(Box::new(answer)))),
            },
        )
    }
}
