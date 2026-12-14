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
pub(crate) mod plan_regression;
pub(crate) mod storage_capacity;
pub(crate) mod sync_stats_refresh;
pub(crate) mod tier_limit;
pub(crate) mod tuning_advice;

pub(crate) fn optimizer_checks<'a>(
    source: crate::ResolvedSnapshot<'a>,
    catalog: culprit_checks::indexes::AdmittedCatalog<'a>,
) -> culprit_model::error::Result<[Box<dyn culprit_check_kit::Check + 'a>; 3]> {
    let base = catalog.base();
    Ok([
        Box::new(missing_index::bind(source, base)),
        Box::new(culprit_mssql::workload_advice::plan_regression::PlanRegression::bind(base)),
        Box::new(tuning_advice::bind(source, catalog)?),
    ])
}
