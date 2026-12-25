//! SQL Server and Azure SQL checks and check-side helpers.

pub(crate) mod actual;
pub(crate) mod compilation_policy;
pub(crate) mod compile_pressure;
pub(crate) mod compile_queue;
pub(crate) mod heap_table;
pub(crate) mod hot_rows;
pub(crate) mod last_page_insert;
pub(crate) mod lock_escalations;
pub(crate) mod log_reuse_blocked;
pub(crate) mod memory_grant;
pub(crate) mod memory_queue;
pub(crate) mod plan_regression;
pub(super) mod prepared;
pub(crate) mod query_spills;
pub(crate) mod query_store;
pub(crate) mod scope;
pub(crate) mod storage_capacity;
pub(crate) mod sync_stats_refresh;
pub(crate) mod tier_limit;

/// Read contention and escalation links from one admitted workload.
pub(crate) fn index_workload<'a>(
    snapshot: &'a crate::SnapshotDraft,
    base: &'a culprit_model::SnapshotBase,
    plans: culprit_model::CheckPlans<'_>,
) -> culprit_model::Result<culprit_mssql::catalog::index_operations::contention::workload::IndexWorkload<'a>> {
    use culprit_portable_roster::BuiltinPlanExt;
    culprit_mssql::catalog::index_operations::contention::workload::IndexWorkload::observe(
        base,
        snapshot.queries(),
        plans,
        |wire| wire.mssql_facts(),
    )
}
