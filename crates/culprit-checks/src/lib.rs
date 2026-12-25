//! Portable analysis over an admitted scan with host-supplied check declarations.

pub mod big_result;
pub mod blocking;
pub mod case;
pub mod chatty_query;
pub mod connection_churn;
pub mod deadlocks;
pub mod failing_query;
pub mod finding_names;
pub mod health;
pub mod heavy_query;
pub mod held_cleanup;
pub mod history;
pub mod indexes;
pub mod large_rows;
pub mod ledger;
pub mod lock_time;
pub mod log_volume;
pub mod network_wait;
pub mod operational_errors;
pub mod pipeline;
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
pub mod query_ranking;
pub mod refine;
pub mod regression;
pub mod repeated_request;
pub mod replica_lag;
pub mod runtime_variation;
pub mod sequence_capacity;
pub mod slow_storage;
pub mod sql_lint;
pub mod stale_statistics;
pub mod summary;
mod table_catalog;
pub mod temporary_work;
pub mod temporary_work_evidence;
#[cfg(test)]
mod test_grammar;
#[cfg(test)]
mod tests;
pub mod unstable_query;
pub mod untrusted_constraint;
pub mod views;
pub mod waits;
pub mod work_share;
pub mod worker_pressure;
mod workload_evidence;

pub use plugin_scan::{AdmittedScan, analyze, open_scan, rank_by, rank_findings};
