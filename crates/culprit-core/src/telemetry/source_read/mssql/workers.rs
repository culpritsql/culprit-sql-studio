//! An authenticated point answers one worker-resource question without declaring exclusive cause or recovery.
use super::{MssqlAnswer, TelemetryRecord};
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    CollectionDescription, DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent, ExportedRecord,
    SnapshotCaptureHeader, SourceObservation, SourceReadAnswer, SourceReadExecutionScope, SourceReadFocus,
    SourceReadQuestion, SourceReadStageState, worker_point_fits_source,
};
use culprit_model::error::Result;
use culprit_mssql::request_work::workers::WorkerStarvationEvidence;
use culprit_mssql::source_read::workers::WorkerStarvationAnswer;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::SourceReadHeader;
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
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { focus_key, execution })),
            scope: Some(_),
        } = &source.observation
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if source.observation.source_read_question() != Some(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation))
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let scope = SourceReadExecutionScope::from_context(
            SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation),
            execution,
        )?;
        if self.question != SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation)
            || !self.matches_basis(original_source, original, &scope)
            || self.key()? != *focus_key
            || !source.partition_is_consistent()
            || !source.observation.covers_request()
            || !capture.is_valid()
            || source.captured_range()?.scope_id != capture.source_scope_id
            || snapshot.records != 1
            || rows.len() != 1
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let (reference, row) = rows[0];
        if reference.capture_ref() != *capture || reference.validate_canonical_record(source, &row.record).is_err() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let TelemetryRecord::Operational(crate::Observation {
            body:
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlWorkerStarvation(point),
                )),
            ..
        }) = &row.record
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
            result_context: execution.as_ref().clone(),
            point: reference.clone(),
            worker_scope: point.worker_scope.clone(),
            observed_at: point.observed_at.clone(),
            source_state: snapshot.coverage_state()?,
            evidence: WorkerStarvationEvidence::from_point(point)?,
        };
        answer.is_valid().then_some(answer).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }
}
impl DiagnosticEpisode {
    pub fn complete_worker_starvation_read(
        &self,
        intent: &DiagnosticInvestigationIntent,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<Self> {
        if !intent.matches_episode(self) || !intent.matches_result_source(source) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let DiagnosticFocus::SourceRead { focus } = &intent.focus else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let answer = focus.worker_starvation_answer(original_source, original, source, capture, rows)?;
        self.transition_source_read(
            focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Mssql(MssqlAnswer::WorkerStarvation(Box::new(answer)))),
            },
        )
    }
}
