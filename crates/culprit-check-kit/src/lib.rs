//! Portable check declarations, evidence rules, and section builders.
//!
//! An external consumer receives the admitted inputs and can produce a model finding directly.
//!
//! ```
//! use culprit_check_kit::{Check, Contributions, Findings, Scan, engine_policy::AnalysisPolicies};
//! use culprit_model::{Engine, Result, SnapshotBase};
//!
//! fn analyze(
//!     check: &dyn Check,
//!     base: &SnapshotBase,
//!     engine: Engine,
//!     contributions: &Contributions,
//!     policies: &AnalysisPolicies,
//! ) -> Result<Findings> {
//!     check.run(&Scan::open(base, engine, contributions, policies)?)
//! }
//! ```
//!
//! The crate's unit tests are also consumers of the public interface.
#[cfg(test)]
extern crate self as culprit_check_kit;

#[doc(hidden)]
pub use culprit_model::{Result, finding::Finding};

pub mod acquisition;
pub mod captured;
pub mod compiling;
pub mod connection_churn;
pub mod counter_growth;
pub mod counter_period;
pub mod declared_incident;
pub mod engine_policy;
pub mod evidence;
pub mod full_reads;
pub mod guessed_filters;
pub mod incident_limit;
pub mod index_definition;
pub mod index_filter;
pub mod index_findings;
pub mod index_remedy;
pub mod lock_advice;
pub mod maintenance;
pub mod named_parts;
pub mod outlook;
pub mod own_catalog;
pub mod own_checks;
pub mod own_cleanup;
pub mod own_commits;
pub mod own_conditions;
pub mod own_dashboard;
pub mod own_gaps;
pub mod own_health;
pub mod own_history;
pub mod own_incidents;
pub mod own_machines;
pub mod own_policies;
pub mod own_replication;
pub mod own_reports;
pub mod own_schedule;
pub mod own_session;
pub mod own_settings;
pub mod own_signals;
pub mod own_statement_counts;
pub mod own_waits;
pub mod plan_catalog;
pub mod plan_rule_labels;
pub mod plan_warnings;
pub mod predicate_columns;
pub mod preparation;
pub mod presentation;
pub mod query_health;
pub mod query_memory;
pub mod recorded_statement;
pub mod recorded_waits;
pub mod replication;
pub mod request_policy;
pub mod request_work;
pub mod sections;
pub mod settings;
pub mod shared_incident;
pub mod sql_lint;
pub mod statement_changes;
pub mod statement_handle;
pub mod statement_report;
pub mod statement_work;
pub mod statements_beside;
pub mod statistics;
pub mod storage;
pub mod table_advice;
pub mod wait_policy;
pub mod who;
pub mod work_comparison;
pub mod worker_queue;
pub mod workload_family;
pub mod workload_finding;

mod check;
mod check_list;
pub mod recipes;
mod scan;
mod wording;

pub use check::{
    Applicability, Check, CheckDecl, CheckText, Decision, Diagnosis, Evidence, Findings, GradedSignal, ImpactEvidence,
    Judges, MetricEvidence, MetricValue, SavedHours, ScoreBasis, SignalGradeKind, Tense, Verdict, Words, WorstCases,
    first_few, run_diagnosis, severity_score, share_score, word_decision,
};
pub use check_list::{ListedCheck, SharedCheck, SharedFinding};
pub use scan::{Contributed, Contributions, DAYS_WITH_A_REPLACED_PLAN, DashboardSignal, PlansOfDay, Scan};
pub use wording::{IndexTarget, Wording};

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

// The lower adapter also has a distinct name for source-level item tooling.
pub use crate::diagnose as check;

pub mod partition_tail;

pub fn index_columns_subject_key(table: &str, columns: &[String]) -> String {
    format!("{table}({})", columns.join(","))
}
