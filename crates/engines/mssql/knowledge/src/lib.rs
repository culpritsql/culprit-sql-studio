//! SQL Server's pure read declarations and native authority checks.

pub use check_list::MssqlCheck;
pub use culprit_mssql_portable::ID;
pub use culprit_mssql_portable::mssql_statistics_target as statistics_maintenance_table;

const APPLICABLE_ENGINES: &[culprit_model::EngineId] = &[ID];

#[cfg(test)]
mod bindings;
#[cfg(test)]
mod shipped_sources;
#[cfg(test)]
mod tests;

pub mod activity;
pub mod agent_jobs;
pub mod analysis_policy;
pub mod attach_options;
pub mod backup_history;
pub mod capture_recipes;
mod capture_room;
pub mod catalog;
pub mod changing_modules;
mod check_list;
pub mod columnstore_rowgroups;
pub mod commit_evidence;
pub mod config_check;
pub mod configured_log_rates;
mod connection_churn;
mod damaged_pages;
pub mod database_identity;
pub mod dataset;
pub mod deadlock_history;
pub mod declared_read;
pub mod diagnostic_incident;
pub mod diagnostic_report;
pub mod diagnostic_signal;
pub mod event_files;
pub mod focused_recipe;
pub mod heap_table;
pub mod host_ext;
pub mod included_columns;
pub mod index_filter;
pub mod index_widening;
pub mod instance;
pub mod last_actual_plans;
pub mod local_point;
pub mod local_source;
pub mod lost_read;
pub mod native_failures;
mod native_time;
mod numbers_in_a_text;
pub mod operational_sections;
pub mod operations;
mod own_answers;
pub mod own_catalog;
pub mod own_checks;
mod own_cleanup;
mod own_commits;
mod own_conditions;
mod own_failures;
pub mod own_focus;
mod own_history;
mod own_incidents;
mod own_later_rows;
mod own_logs;
pub mod own_policies;
mod own_proofs;
mod own_reads;
mod own_replication;
pub mod own_reports;
pub mod own_rows;
mod own_saved_catalog;
pub mod own_scans;
mod own_schedule;
mod own_scopes;
pub mod own_waits;
pub mod page_wait_blocking;
pub mod plan_cache;
pub mod plan_capture;
mod plan_catalog;
pub mod plan_labels;
pub mod platform;
pub mod presentation;
pub mod probe;
pub mod publication;
pub mod publication_references;
pub mod query_spills;
pub mod query_store;
mod questions;
pub mod read_contract;
pub mod read_sources;
pub mod reads;
pub mod recorded_troubles;
pub mod redact;
pub mod replica;
pub mod replication;
pub mod report_sections;
mod request_policy;
pub mod request_work;
pub mod resources;
pub mod rights;
pub mod row;
pub mod safety;
pub mod scan;
pub mod secondary_recovery;
pub mod selections;
pub mod session;
pub mod session_work;
pub mod snapshot_facts;
pub mod source_read;
pub mod sources;
pub mod sql_lint;
pub mod sql_parameter;
pub mod sql_time;
pub mod stale_statistics;
pub mod statement_family;
pub mod statement_origin;
pub mod statement_texts;
pub mod storage_file_census;
pub mod subject;
pub mod suspect_pages;
pub mod synthesis;
#[cfg(any(test, feature = "native-test-support"))]
pub mod test_support;
pub mod wait_policy;
pub mod worker_queue;

mod authority;
pub use authority::{AzureDatabaseAuthority, LocalDatabaseAuthority, SqlServerVersion};

pub mod cleanup;

pub mod incident_history;

pub mod optimizer_index_check;
pub mod optimizer_requests;

pub mod plan_replacement;
pub mod pressure_checks;
pub mod scan_workload;
pub mod workload_advice;

mod view_columns;
pub mod warehouse_replay;

pub mod error_capture;
pub mod facts;

pub mod memory_failures;
pub mod memory_grant;

pub mod memory_queue;

pub mod hot_rows;

pub mod lock_escalations;

pub mod plan_warnings;
pub mod who;
