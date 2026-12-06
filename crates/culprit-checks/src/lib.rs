//! Portable analysis over an admitted scan with host-supplied check declarations.

pub mod big_result;
pub mod chatty_query;
pub mod connection_churn;
pub mod deadlocks;
pub mod failing_query;
pub mod heavy_query;
pub mod held_cleanup;
pub mod indexes;
pub mod large_rows;
pub mod lock_time;
pub mod log_volume;
pub mod network_wait;
pub mod operational_errors;
pub mod plan_advice;
pub mod plan_catalog;
pub mod plan_insights;
pub mod plan_presentation;
pub mod plan_runs;
pub mod plan_warnings;
pub mod planning_time;
mod plugin_scan;
pub mod posture;
pub mod query_family;
pub mod repeated_request;
pub mod replica_lag;
pub mod runtime_variation;
pub mod sequence_capacity;
pub mod slow_storage;
pub mod stale_statistics;
pub mod temporary_work;
pub mod temporary_work_evidence;
pub mod unstable_query;
pub mod untrusted_constraint;
pub mod waits;
pub mod worker_pressure;

pub use plugin_scan::{analyze, open_scan, rank_by, rank_findings};
