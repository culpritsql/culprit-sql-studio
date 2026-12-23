//! Portable plan catalog enrichment: stamps catalog facts (table indexes, partition parents and index access methods)
//! onto plans without engine-specific branches. The plan's engine adds its own.

pub mod observations;

use culprit_check_kit::engine_policy::AnalysisPolicies;
use culprit_model::PlanPolicy;

use culprit_model::plan::{PlanIndexColumns, PortablePlan};
use culprit_model::workload::{QueryStat, Workload};
use culprit_plans::insights::{TABLE_GONE, TABLE_INDEXES};

const STATISTICS_MAINTENANCE: &str = "Statistics maintenance";

/// The recorded operation is authoritative when an engine captures its internal scan/sort instead of the
/// enclosing statistics-maintenance statement. A user SELECT with a similar shape establishes no maintenance operation.
pub fn statistics_maintenance_note(
    policy: culprit_model::PlanPolicy,
    statement: &str,
    policies: &AnalysisPolicies,
) -> Option<culprit_model::i18n::Message> {
    policies
        .plan_for_policy(policy)
        .statistics_maintenance_operation(statement)
        .map(|_| culprit_model::message!("insight.note.statistics_maintenance"))
}

/// Mark the statement under the admitted owner and the caller’s analysis policy registry.
pub fn mark_query_with<F: culprit_model::plan::NativePlanFacts>(
    plan: &mut culprit_model::plan::PlanWire<F>,
    statement: &str,
    policy: culprit_model::PlanPolicy,
    policies: &AnalysisPolicies,
) -> culprit_model::error::Result<()> {
    let _ = culprit_model::engine_access::PlanView::open(plan, policy)?;
    plan.edit_portable(|plan| {
        mark_statistics_maintenance(plan, statement, policy, policies);
        Ok(())
    })
}

/// Mark or clear the engine-declared statistics-maintenance operation and display property on a plan.
pub fn mark_statistics_maintenance(
    plan: &mut PortablePlan,
    statement: &str,
    policy: PlanPolicy,
    policies: &AnalysisPolicies,
) {
    if &plan.engine != policy.id {
        return;
    }
    let operation = policies.plan_for_policy(policy).statistics_maintenance_operation(statement);
    plan.facts.statistics_maintenance = operation.map(str::to_owned);
    plan.props.remove(STATISTICS_MAINTENANCE);
    if let Some(operation) = operation {
        plan.props.insert(STATISTICS_MAINTENANCE.into(), operation.into());
    }
}

/// Each table of the catalog with its enabled indexes as [`TABLE_INDEXES`] writes them.
/// Empty without a catalog of indexes, which would make every table look like it has none.
#[derive(Clone)]
pub struct CatalogTable {
    pub schema: String,
    pub name: String,
    pub indexes: Vec<PlanIndexColumns>,
}

/// A missing table claim also requires a full day since the statement last ran.
pub fn stopped_for_catalog<P, C, V, W>(
    workload: &Workload<P, C, V, W>,
    query: &QueryStat<P, C, V, W>,
    complete: bool,
) -> bool {
    const CATALOG_SILENCE_SECONDS: f64 = 86_400.0;
    culprit_check_kit::evidence::query_stopped(workload, query, complete)
        .is_some_and(|(seconds, _)| seconds >= CATALOG_SILENCE_SECONDS)
}

#[cfg(test)]
mod tests;
