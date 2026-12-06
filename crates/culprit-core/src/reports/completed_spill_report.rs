//! Completed cache statistics identify a statement incarnation, never a current request or spilling operator.
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_mssql::plan_cache::runtime::spills_report::{
    CompletedSpillEntry, CompletedSpillReference, CompletedSpillReport, CompletedSpillState,
    CompletedSpillStatementBinding,
};
