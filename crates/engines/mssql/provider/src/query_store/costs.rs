//! Native Query Store cost projections. Compilation totals retain their own lifetime and never borrow a runtime window.
#[cfg(test)]
mod statement;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::query_store::compilation::Compilation;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::query_store::reads::statement::CompilationStatement;

pub(crate) use culprit_mssql_knowledge::query_store::reads::costs::*;
