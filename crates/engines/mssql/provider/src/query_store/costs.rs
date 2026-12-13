//! Native Query Store cost projections. Compilation totals retain their own lifetime and never borrow a runtime window.
#[cfg(test)]
mod statement;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::query_store::compilation::Compilation;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::query_store::reads::statement::CompilationStatement;
#[cfg(test)]
#[path = "costs/timings/tests.rs"]
mod timing_tests;

pub(crate) use culprit_mssql_knowledge::query_store::reads::costs::*;
