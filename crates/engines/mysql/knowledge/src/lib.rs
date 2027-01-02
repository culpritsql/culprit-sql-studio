//! Declared MySQL and MariaDB reads and pure interpretation of their typed results.
//! The provider supplies the native session, authenticates the source, and settles the read.

pub use check_list::MysqlCheck;
pub use culprit_mysql_portable::ID;
use culprit_protocol::CollectionStop;

#[cfg(test)]
mod bindings;

pub mod activity;
pub mod admission_history;
pub mod analysis_policy;
mod application_locks;
mod audit_trail;
pub mod auto_increment;
pub mod blocking_capture;
pub mod capture_dataset;
pub mod catalog;
mod check_list;
pub mod checks;
pub mod conflict_losers;
mod connection_churn;
pub mod connection_clients;
pub mod connection_limit_words;
pub mod digest_history;
mod digest_text;
pub mod facts;
pub mod frozen_capture;
pub mod galera;
pub mod grants;
pub mod group_replication;
pub mod histograms;
pub mod index_advice;
mod innodb_transactions;
pub mod instance;
pub mod jobs;
pub mod lost_read;
pub mod names;
pub mod native_failures;
pub mod operational_history;
pub mod operational_sections;
pub mod operations;
mod own_answers;
pub mod own_catalog;
pub mod own_checks;
pub mod own_conditions;
mod own_failures;
mod own_health;
pub mod own_histories;
mod own_incidents;
mod own_members;
pub mod own_policies;
pub mod own_reports;
pub mod own_rows;
mod own_saved_catalog;
pub mod own_scans;
mod own_schedule;
mod own_session;
pub mod paged_capture;
mod plan_catalog;
pub mod plan_labels;
mod prepared_runs;
pub mod probe;
mod questions;
pub mod read_request;
pub mod reads;
pub mod redact;
pub mod replica_view;
pub mod replication;
pub mod replication_reports;
pub mod replication_trends;
pub mod report_sections;
pub mod request_work;
pub mod resource_discovery;
pub mod runtime_distribution_report;
pub mod saved_cluster;
pub mod scan;
mod server_clock;
pub mod session_context;
pub mod session_memory;
pub mod settings;
pub use settings::NON_CONFIG_SETTINGS;
mod request_policy;
pub mod source_question;
pub mod sql_lint;
pub mod synthesis;
pub mod thread_pool;
pub mod wait_policy;
pub mod workload;

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

fn label(value: &str) -> bool {
    culprit_model::ids::valid_evidence_key(value) && !value.trim().is_empty()
}

#[cfg(test)]
mod tests;

pub mod diagnostic_incident;
pub mod incident_history;
pub mod incidents;
pub mod innodb_history;
pub mod innodb_purge;
pub mod innodb_waits;

pub mod lock_capture;
pub mod member_history;
pub mod member_log;
pub mod member_loss;
pub mod metadata_locks;
pub mod replica_writers;

pub mod failure_advice;
pub mod recorded_statements;
pub mod who;
