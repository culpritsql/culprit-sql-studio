//! Local original compilation history uses the same pure view, without fabricating an archive capture.

use super::*;
use crate::reports::mssql::CompilationReport;
use culprit_core::analysis::compilation::CompilationEvidence;
use culprit_core::telemetry::NativeDataset;
use culprit_model::{error::Result, error_detail::DeliveryProblem};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_native_collector::collector::outbox::CompletedSnapshot;

/// The canonical local read remains available once, independently of its derived explanation. This value is
/// deliberately not serializable: it cannot masquerade as an archive EvidenceCapture or a freshly acquired read.
#[derive(Debug)]
pub struct CompletedCompilationAnalysis {
    original: CompletedSnapshot,
    report: Box<CompilationReport>,
}
impl CompletedCompilationAnalysis {
    pub fn original(&self) -> &CompletedSnapshot {
        &self.original
    }
    pub fn report(&self) -> &CompilationReport {
        &self.report
    }
}

/// Explain only original, fully verified local bytes. Definition/body hydration and native collection are
/// separate explicit actions; the physical execution header never replaces Query Store's Target data context.
pub fn completed_compilation(
    original: CompletedSnapshot,
    roster: &culprit_model::Roster,
) -> Result<CompletedCompilationAnalysis> {
    let source = original.source();
    let native = source.observation.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    if native.dataset != SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation)) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    if !source.partition_is_consistent() || !source.observation.covers_request() {
        return Err(invalid());
    }
    let [coverage] = native.sources.as_slice() else { return Err(invalid()) };
    let rows = original
        .records()
        .iter()
        .map(|record| match &record.record {
            TelemetryRecord::Operational(row) if row.source == coverage.source => Ok(row),
            _ => Err(invalid()),
        })
        .collect::<Result<Vec<_>>>()?;
    let outcome = culprit_model::coverage::read_outcome(coverage, rows.len(), original.is_read_complete())?;
    let context = source.snapshot_read_context()?;
    let owner = roster.require(&source.target.engine())?;
    culprit_evidence::original_projection::admit_records_in(source, original.records().iter(), roster)?;
    let report = culprit_core::analysis::compilation::explain(CompilationEvidence {
        engine: culprit_model::engine_access::EngineAccess::admitted(owner),
        context: Some(&context),
        observations: &rows,
        source: Some(&outcome),
        definitions: None,
    })?;
    Ok(CompletedCompilationAnalysis { original, report: Box::new(report) })
}

#[cfg(test)]
mod tests;
