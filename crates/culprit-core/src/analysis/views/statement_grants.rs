//! Open native snapshot envelopes, preserving independent captures and archive decode coverage.
use crate::telemetry::StatementGrantSnapshot;
use culprit_model::{Result, SourceOutcome};
use culprit_mssql_portable::reports::statements::StatementGrantReport;

pub fn explain(snapshots: &[StatementGrantSnapshot], sources: &[SourceOutcome]) -> Result<StatementGrantReport> {
    explain_read(snapshots, sources, true)
}

/// Decode availability qualifies the derived explanation, never the original native source descriptor.
pub fn explain_read(
    snapshots: &[StatementGrantSnapshot],
    sources: &[SourceOutcome],
    read_complete: bool,
) -> Result<StatementGrantReport> {
    culprit_mssql::plan_cache::grants_report::explain(
        snapshots.iter().map(StatementGrantSnapshot::retained_read),
        sources,
        read_complete,
    )
}

#[cfg(test)]
mod tests;
