//! Bind the native SQL owner's guarded read to the installed selector and budget.
use culprit_core::telemetry::{BuiltinRecipeSafety, RecipeSelector};
use culprit_model::error::Result;
use culprit_mssql_provider::{capture_recipes::NativeRecipe, safety};
use culprit_protocol::{CollectionBudget, RecipePurpose};

pub(super) fn policy(
    recipe: &NativeRecipe,
    purpose: RecipePurpose,
    selector: RecipeSelector,
    budget: &CollectionBudget,
) -> Option<BuiltinRecipeSafety> {
    let read = recipe.guard?;
    Some(BuiltinRecipeSafety {
        id: format!("{}.sql16-azure-safety", recipe.id),
        version: 2,
        recipe_id: recipe.id.into(),
        recipe_version: recipe.version,
        purpose,
        selector,
        component: culprit_mssql_provider::component_version(),
        templates_sha256: safety::fingerprint(read, budget).ok()?,
        budget: budget.clone(),
    })
}

pub(crate) fn verify(policy: &BuiltinRecipeSafety) -> Result<bool> {
    Ok(policy.is_registered_in(super::recipes::registered_declarations()))
}

#[cfg(test)]
pub(crate) const BUILTIN_SAFETY_IDS: &[&str] = &[
    "mssql.activity",
    "mssql.blocking",
    "mssql.cache-entry-memory",
    "mssql.check-constraints",
    "mssql.cleanup",
    "mssql.columns",
    "mssql.current-execution-profile",
    "mssql.current-request-memory",
    "mssql.current-request-work",
    "mssql.deadlock-history",
    "mssql.focused-compiler-admission",
    "mssql.focused-page-task-holders",
    "mssql.focused-page-wait",
    "mssql.focused-page-wait-writers",
    "mssql.focused-request-memory",
    "mssql.focused-shared-compiler-admission",
    "mssql.focused-shared-tempdb-page-wait",
    "mssql.foreign-keys",
    "mssql.hyperscale-log-components",
    "mssql.index-operations",
    "mssql.indexes",
    "mssql.instance-wait-counters",
    "mssql.memory-failures",
    "mssql.missing-indexes",
    "mssql.objects",
    "mssql.operational",
    "mssql.page-wait-tasks",
    "mssql.partitions",
    "mssql.plan-cache-summary",
    "mssql.pool-operational",
    "mssql.pool-resource-history",
    "mssql.pool-wait-counters",
    "mssql.query-compilation",
    "mssql.query-history",
    "mssql.readable-secondary-recovery",
    "mssql.replication",
    "mssql.resource-history",
    "mssql.retained-plans",
    "mssql.settings",
    "mssql.shared-operational",
    "mssql.statistics",
    "mssql.system-health-deadlocks",
    "mssql.tables",
    "mssql.task-space",
    "mssql.triggers",
    "mssql.wait-counters",
    "mssql.worker-starvation",
];

#[cfg(test)]
mod tests;
