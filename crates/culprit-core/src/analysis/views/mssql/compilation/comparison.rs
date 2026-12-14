//! Bind compilation comparison inputs to the owner's pure comparison interpreter.
use super::{CompilationEvidence, Result};
use culprit_mssql::query_store::compilation::baseline::CompilationBaseline;
use culprit_mssql_portable::reports::compilation::CompilationComparisonReport;

pub fn compare(input: CompilationEvidence<'_>, previous: &CompilationBaseline) -> Result<CompilationComparisonReport> {
    super::qualify(input)?.compare(previous)
}

#[cfg(test)]
mod tests;
