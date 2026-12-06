//! Cached grant explanations retain exact read and entry references, independently of current request ownership.
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_mssql::plan_cache::grants_report::{
    StatementGrantExplanation, StatementGrantRead, StatementGrantReport,
};
