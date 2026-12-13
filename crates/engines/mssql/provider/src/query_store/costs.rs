//! Native Query Store cost projections. Compilation totals retain their own lifetime and never borrow a runtime window.
#[cfg(test)]
mod statement;
pub(crate) use compilation::Compilation;
use culprit_mssql_knowledge::query_store::compilation;
pub(crate) use culprit_mssql_knowledge::query_store::reads::statement::{CompilationStatement, bind_statement};
#[cfg(test)]
#[path = "costs/timings/tests.rs"]
mod timing_tests;

pub(crate) use culprit_mssql_knowledge::query_store::reads::costs::*;
