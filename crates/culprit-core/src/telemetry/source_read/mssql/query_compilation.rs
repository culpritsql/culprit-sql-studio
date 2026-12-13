//! Authenticate the historical runtime receipt and the selected compilation capture before
//! binding their retained native query candidates.
use super::{MssqlAnswer, MssqlPrerequisite, NativeQueryIdentity, TelemetryRecord};
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    CollectionDescription, DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent,
    DiagnosticOriginalCondition, ExportedRecord, SnapshotCaptureHeader, SnapshotDataset, SourceObservation,
    SourceReadAnswer, SourceReadExecutionScope, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion,
    SourceReadStageState, compilation_counter_point,
};
use culprit_model::error::Result;
use culprit_model::{NativePlanIdentity, ObservationBounds};
use culprit_mssql::query_store::compilation::baseline::MAX_QUERY_COMPILATION_OBSERVATIONS;
use culprit_mssql::source_read::query_compilation::{
    QueryCompilationAnswer, QueryCompilationGap, QueryCompilationSelection,
};
use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};
use culprit_protocol::SourceReadHeader;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

impl CollectionDescription {
    /// The original Query Store target and partition authorize a database incarnation together.
    pub fn query_store_namespace(&self) -> Option<String> {
        culprit_mssql::query_store::identity::query_store_database_namespace(&self.target, &self.partition)
    }
}

impl SourceReadFocus {
    /// Call `focus.query_compilation_answer(...)` in place of `QueryCompilationAnswer::from_originals(focus, ...)`.
    /// Both captures and their canonical row rosters must be independently authenticated by the caller.
    /// The same canonical observer verifies the complete roster, retaining every selected native-query candidate
    /// and its original ordinal. A manually chosen prefix supplies no authentication or completeness.
    pub fn query_compilation_answer(
        &self,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<QueryCompilationAnswer> {
        let basis_context = self.original_context(original_source)?;
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { focus_key, execution: result_context })),
            scope: Some(_),
        } = &source.observation
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if source.observation.source_read_question()
            != Some(SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory))
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let execution = SourceReadExecutionScope::from_context(self.question, result_context)?;
        let Some(DiagnosticOriginalCondition::MssqlQueryHistory { execution_type, query, plan, cohort }) =
            DiagnosticOriginalCondition::from_record(original_source, &original.record)
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let TelemetryRecord::QueryRuntime(original_runtime) = &original.record else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let query = NativeQueryIdentity { query_id: query.id, qualifiers: query.qualifiers };
        let plan = NativePlanIdentity { plan_id: plan.id, query: query.clone(), qualifiers: plan.qualifiers };
        let namespace =
            original_source.query_store_namespace().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let history = original_source.query_history().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if self.question != SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory)
            || !matches!(
                self.prerequisite,
                SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedQueryHistoryFailure { .. })
            )
            || !self.matches_basis(original_source, original, &execution)
            || !source.partition_is_consistent()
            || !source.observation.covers_request()
            || source.target.engine() != culprit_portable_roster::engine_ids::MSSQL
            || self.key()? != *focus_key
            || !capture.is_valid()
            || capture.capture == self.basis.capture
            || source.captured_range()?.scope_id != capture.source_scope_id
            || snapshot.dataset != SnapshotDataset::Mssql(MssqlDataset::QueryCompilation)
            || (snapshot.records as usize) > MAX_QUERY_COMPILATION_OBSERVATIONS
            || (snapshot.records as usize) < rows.len()
            || rows.len() > MAX_QUERY_COMPILATION_OBSERVATIONS
            || source.query_store_namespace() != Some(namespace)
            || ObservationBounds::new(&basis_context.observed_until, &result_context.observed_from).is_none()
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let candidates = rows.iter().map(|(receipt, row)| {
            let point = super::original_point(source, receipt, row)?;
            Ok((*receipt, compilation_counter_point(point)?))
        });
        let selection = QueryCompilationSelection::from_candidates(&query, capture, snapshot.records, candidates)?;
        let answer = QueryCompilationAnswer {
            basis: self.basis.as_ref().clone(),
            basis_context,
            original_interval: history.interval.clone(),
            original_references: original_runtime.key.references.clone(),
            query,
            plan,
            cohort,
            execution_type,
            result: capture.clone(),
            result_context: result_context.as_ref().clone(),
            source_state: snapshot.coverage_state()?,
            selection,
            unresolved: QueryCompilationGap::ALL.to_vec(),
        };
        if !answer.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(answer)
    }
}

impl DiagnosticEpisode {
    pub fn complete_query_compilation_read(
        &self,
        intent: &DiagnosticInvestigationIntent,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<Self> {
        if !intent.matches_episode(self) || !intent.matches_result_source(source) || !self.needs_question(&intent.focus)
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let DiagnosticFocus::SourceRead { focus } = &intent.focus else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let answer = focus.query_compilation_answer(original_source, original, source, capture, rows)?;
        self.transition_source_read(
            focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Mssql(MssqlAnswer::QueryCompilation(Box::new(answer)))),
            },
        )
    }
}

#[cfg(test)]
mod tests;
