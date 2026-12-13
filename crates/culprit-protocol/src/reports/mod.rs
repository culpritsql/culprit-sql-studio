//! Engine-independent operational report DTOs over `culprit-protocol` and `culprit-model` contracts.

pub mod blocking;
pub mod cached_plans;
pub mod commit_pipeline;
pub mod connection_outcome_report;
pub mod current_request_work_report;
pub mod incident_history_report;
pub mod maintenance_progress_report;
pub mod replication_report;
pub mod retained_failure_report;
pub mod session_census_report;
pub mod statement_work_report;
pub mod wait_counter_report;
