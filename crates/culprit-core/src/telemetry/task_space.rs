//! Bind the native task capture to the existing host activity observation.
pub use culprit_mssql::request_work::task_space::{
    MAX_TASK_SPACE_OBSERVATIONS, TaskRequestCheck, TaskRequestContext, TaskRequestState, TaskSpaceIdentity,
};
pub type TaskSpaceObservation =
    culprit_mssql::request_work::task_space::TaskSpaceObservation<super::ActivityObservation>;
pub type TaskSpaceSnapshot = culprit_mssql::request_work::task_space::TaskSpaceSnapshot<super::ActivityObservation>;

#[cfg(test)]
mod tests;
