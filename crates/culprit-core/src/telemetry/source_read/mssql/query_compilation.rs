//! Authenticate the historical runtime receipt and the selected compilation capture before
//! binding their retained native query candidates.
use super::{MssqlPrerequisite, NativeQueryIdentity, TelemetryRecord};
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    CollectionDescription, DiagnosticOriginalCondition, ExportedRecord, SnapshotDataset, SourceReadFocus,
    SourceReadPrerequisite, SourceReadQuestion, compilation_counter_point,
};
use culprit_model::error::Result;
use culprit_model::{NativePlanIdentity, ObservationBounds};
use culprit_mssql::query_store::compilation::baseline::MAX_QUERY_COMPILATION_OBSERVATIONS;
use culprit_mssql::source_read::query_compilation::{
    QueryCompilationAnswer, QueryCompilationGap, QueryCompilationSelection,
};
use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

impl CollectionDescription {
    /// The original Query Store target and partition authorize a database incarnation together.
    pub fn query_store_namespace(&self) -> Option<String> {
        culprit_mssql::query_store::identity::query_store_database_namespace(&self.target, &self.partition)
    }
}

impl SourceReadFocus {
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
        let result = self.snapshot_result(
            SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory),
            original_source,
            original,
            source,
            capture,
        )?;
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
        if !matches!(
            self.prerequisite,
            SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedQueryHistoryFailure { .. })
        ) || source.target.engine() != culprit_portable_roster::engine_ids::MSSQL
            || result.snapshot.dataset != SnapshotDataset::Mssql(MssqlDataset::QueryCompilation)
            || (result.snapshot.records as usize) > MAX_QUERY_COMPILATION_OBSERVATIONS
            || (result.snapshot.records as usize) < rows.len()
            || rows.len() > MAX_QUERY_COMPILATION_OBSERVATIONS
            || source.query_store_namespace() != Some(namespace)
            || ObservationBounds::new(&basis_context.observed_until, &result.context.observed_from).is_none()
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let candidates = rows.iter().map(|(receipt, row)| {
            let point = result.point(receipt, row)?;
            Ok((*receipt, compilation_counter_point(point)?))
        });
        let selection =
            QueryCompilationSelection::from_candidates(&query, capture, result.snapshot.records, candidates)?;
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
            result_context: result.context.clone(),
            source_state: result.snapshot.coverage_state()?,
            selection,
            unresolved: QueryCompilationGap::ALL.to_vec(),
        };
        if !answer.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(answer)
    }
}

#[cfg(test)]
mod tests;
