//! Query compilation explanations reference the retained native facts, independently of execution or current memory.
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_mssql::query_store::compilation::report::{
    CompilationChange, CompilationComparisonIssue, CompilationComparisonReport, CompilationExplanation,
    CompilationReport,
};
