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
pub(crate) mod missing_index;
pub(crate) mod plan_regression;
pub(crate) mod storage_capacity;
pub(crate) mod sync_stats_refresh;
pub(crate) mod tier_limit;
pub(crate) mod tuning_advice;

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

/// Both optimizer roles use the same admitted positions and native parent evidence.
pub(crate) fn optimizer_inputs<'a>(
    source: crate::ResolvedSnapshot<'a>,
    catalog: culprit_checks::indexes::AdmittedCatalog<'a>,
) -> culprit_model::Result<std::sync::Arc<culprit_mssql::optimizer_requests::observations::OptimizerInputs<'a>>> {
    let snapshot = source.wire();
    culprit_mssql::optimizer_requests::observations::OptimizerInputs::bind(
        catalog,
        super::indexes::diagnosis::catalog_origin(source)?,
        crate::facts::mssql::indexed_views(snapshot),
        snapshot.tuning.as_ref(),
        snapshot.queries(),
        source.plans(),
    )
}

pub(crate) fn optimizer_checks<'a>(
    source: crate::ResolvedSnapshot<'a>,
    catalog: culprit_checks::indexes::AdmittedCatalog<'a>,
) -> culprit_model::error::Result<[Box<dyn culprit_check_kit::Check + 'a>; 3]> {
    let base = catalog.base();
    let inputs = optimizer_inputs(source, catalog)?;
    Ok([
        Box::new(culprit_mssql::optimizer_index_check::OptimizerIndexes::bind(
            inputs.clone(),
            source.server(),
            source.policies(),
        )),
        Box::new(culprit_mssql::workload_advice::plan_regression::PlanRegression::bind(base)),
        Box::new(culprit_mssql::workload_advice::tuning::TuningCheck::bind(inputs)),
    ])
}
