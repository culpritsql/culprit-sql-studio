//! Authenticate the historical runtime receipt and the selected compilation capture before
//! binding their retained native query candidates.
use super::TelemetryRecord;
use crate::telemetry::source_read::{answer::response::SourceReadResponse, invalid};
use crate::telemetry::{
    CollectionDescription, ExportedRecord, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion,
    compilation_counter_point,
};
use culprit_model::error::Result;
use culprit_mssql::query_store::compilation::baseline::CompilationCounterPoint;
use culprit_mssql::source_read::query_compilation::{QueryCompilationAnswer, QueryCompilationSelection};
use culprit_mssql_portable::capture::MssqlQuestion;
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
        let result = self.read_result(
            SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory),
            original_source,
            original,
            source,
            capture,
            rows,
        )?;
        let (SourceReadPrerequisite::Mssql(proof), TelemetryRecord::QueryRuntime(runtime)) =
            (&self.prerequisite, &original.record)
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let query = proof.result_query().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let namespace =
            original_source.query_store_namespace().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if source.query_store_namespace() != Some(namespace) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let history = original_source.query_history().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let selection = QueryCompilationSelection::from_candidates(
            query,
            capture,
            result.rows.declared(),
            result.compilation_candidates(),
        )?;
        QueryCompilationAnswer::from_runtime(
            result.receipts,
            &original_source.source,
            &history.interval,
            runtime,
            selection,
        )
    }
}

impl<'a> SourceReadResponse<'a> {
    pub(super) fn compilation_candidates(
        &self,
    ) -> impl Iterator<Item = Result<(&'a DiagnosticEvidenceRef, CompilationCounterPoint)>> + '_ {
        self.points().map(|candidate| {
            let (receipt, point) = candidate?;
            Ok((receipt, compilation_counter_point(point)?))
        })
    }
}

#[cfg(test)]
mod tests;
