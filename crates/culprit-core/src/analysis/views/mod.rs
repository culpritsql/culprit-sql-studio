//! What is built on a report, adding no findings of its own: the dashboard, the index advisor, the digest for scheduled
//! jobs, the agent brief, drift between two databases, and the waits explained. Each follows the same evidence rules
//! as the checks.

pub(crate) mod advisor;
pub(crate) mod brief;
pub mod cleanup;
pub mod commit_pipeline;
pub mod connection_outcomes;
pub mod current_request_work;
pub mod dashboard;
pub(crate) mod digest;
pub mod drift;
pub mod focused_blocking;
pub mod history_diff;
pub mod incident_history;
pub mod jobs;
pub mod maintenance;
pub mod maintenance_blocking;
pub mod maintenance_progress;
pub mod native_failures;
pub mod provider_acquisition;
pub mod readable_secondary_recovery;
pub mod replication;
pub mod session_census;
pub mod source_overhead;
pub mod sql_lint;
pub mod statement_work;
pub mod wait_counters;
pub(crate) mod waits;
