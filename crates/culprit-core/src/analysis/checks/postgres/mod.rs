//! PostgreSQL checks and check-side helpers.

pub(crate) mod checkpoint_pressure;
pub(crate) mod config;
pub(crate) mod dead_rows;
pub(crate) mod hot_updates;
pub(crate) mod jit_overhead;
pub(crate) mod json_columns;
pub(crate) mod multixact_age;
pub(crate) mod parallel_worker_shortfall;
pub(crate) mod stale_stats;
pub(crate) mod table_bloat;
pub(crate) mod xid_age;

pub(crate) fn config_cases(
    s: &crate::SnapshotDraft,
    access: crate::EngineAccess,
) -> Vec<crate::analysis::checks::config::ConfigCase<'_>> {
    if access.id() == crate::engine_ids::POSTGRES {
        config::decide(s).into_iter().map(crate::analysis::checks::config::ConfigCase::Postgres).collect()
    } else {
        Vec::new()
    }
}
