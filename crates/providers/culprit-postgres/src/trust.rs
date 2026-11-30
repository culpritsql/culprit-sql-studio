//! PostgreSQL planner trust re-exports plus `pg_stat_statements` recorded-statement ownership.
pub use culprit_pgwire::trust::*;
pub(crate) mod recorded;
