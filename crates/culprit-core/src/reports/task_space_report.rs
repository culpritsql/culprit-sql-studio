//! Explanations reference original task counters without treating current request context as allocation ownership.
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_mssql::request_work::task_space::report::{
    TaskAllocationActivity, TaskSpaceCurrentRequest, TaskSpaceExplanation, TaskSpaceReport,
};
