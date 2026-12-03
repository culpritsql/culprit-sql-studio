//! SQL Server and Azure SQL checks and check-side helpers.

pub(crate) mod actual;
pub(crate) mod compilation_policy;
pub(crate) mod compile_pressure;
pub(crate) mod compile_queue;
pub(crate) mod config;
pub(crate) mod heap_table;
pub(crate) mod hot_rows;
pub(crate) mod last_page_insert;
pub(crate) mod lock_escalations;
pub(crate) mod log_reuse_blocked;
pub(crate) mod memory_grant;
pub(crate) mod memory_queue;
pub(crate) mod missing_index;
pub(crate) mod parent;
pub(crate) mod plan_regression;
pub(crate) mod stale_stats;
pub(crate) mod storage_capacity;
pub(crate) mod sync_stats_refresh;
pub(crate) mod tier_limit;
pub(crate) mod tuning_advice;
pub(crate) mod worker_pressure;

pub(crate) fn config_cases(
    s: &culprit_core::Snapshot,
    access: culprit_core::EngineAccess,
) -> Vec<crate::checks::config::ConfigCase<'_>> {
    if access.id() == culprit_core::Engine::Mssql {
        config::decide(s, access).into_iter().map(crate::checks::config::ConfigCase::Mssql).collect()
    } else {
        Vec::new()
    }
}
