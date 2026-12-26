//! Portable report views built over findings and snapshots without adding new findings.

#[cfg(test)]
mod activity_fixture;
pub mod advisor;
pub mod brief;
pub mod cleanup;
pub mod commit_pipeline;
pub mod comparison;
pub mod connection_outcomes;
pub mod current_request_work;
pub mod dashboard;
mod database_time;
pub mod digest;
pub mod drift;
pub mod early_warnings;
pub mod focused_blocking;
mod focused_request;
pub mod history_diff;
pub mod incident_history;
pub mod jobs;
#[cfg(test)]
mod made_up_followups;
pub mod maintenance;
pub mod maintenance_progress;
pub mod replication;
pub mod retained_failures;
pub mod secondary_recovery;
pub mod sections;
pub mod session_census;
pub mod source_overhead;
pub mod statement_work;
pub mod unanswered;
pub mod verification;
pub mod wait_counters;
pub mod waits;
