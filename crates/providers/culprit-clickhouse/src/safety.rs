//! The scheduled baseline is limited to this compiled set of bounded system-table reads.
use crate::{component_version, telemetry};
use culprit_clickhouse_knowledge::reads::query_templates;
use culprit_core::{Result, telemetry::*};
use std::sync::OnceLock;

pub(crate) fn policy(recipe: &RecipeDescriptor) -> BuiltinRecipeSafety {
    static TEMPLATES: OnceLock<String> = OnceLock::new();
    let hash = TEMPLATES.get_or_init(|| {
        let host_inputs = [
            include_str!("../../../../Cargo.lock"),
            include_str!("safety.rs"),
            include_str!("lib.rs"),
            include_str!("client.rs"),
            include_str!("live.rs"),
            include_str!("telemetry.rs"),
            include_str!("identity.rs"),
            include_str!("workload.rs"),
            include_str!("telemetry/followup.rs"),
            include_str!("telemetry/activity.rs"),
            include_str!("telemetry/node.rs"),
            include_str!("recorded_plans.rs"),
            include_str!("native_plan.rs"),
            include_str!("../../../culprit-core/src/facts/clickhouse.rs"),
            include_str!("../../../culprit-core/src/read_adapter/scope.rs"),
            include_str!("../../../culprit-core/src/telemetry/clickhouse/validation.rs"),
        ];
        let knowledge_inputs = [
            include_str!("../../../engines/clickhouse/knowledge/src/reads/health.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/reads/live.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/reads/mod.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/reads/parameters.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/reads/query_log.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/reads/recipes.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/reads/rows.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/reads/recorded.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/reads/validation.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/evidence/activity.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/evidence/execution_context.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/evidence/execution_pressure.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/evidence/fact.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/evidence/mod.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/evidence/pressure.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/evidence/validation.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/evidence/worker_pool.rs"),
            include_str!("../../../engines/clickhouse/knowledge/src/health/original.rs"),
        ];
        let templates: Vec<_> = host_inputs.into_iter().chain(knowledge_inputs).chain(query_templates()).collect();
        digest(templates.join("\0").as_bytes())
    });
    BuiltinRecipeSafety {
        id: format!("{}.bounded-system-tables", recipe.id),
        version: 2,
        recipe_id: recipe.id.clone(),
        recipe_version: recipe.version,
        purpose: recipe.purpose,
        selector: recipe.selector.clone(),
        component: component_version(),
        templates_sha256: hash.clone(),
        budget: recipe.budget.clone(),
    }
}
pub fn verify_builtin_safety(policy: &BuiltinRecipeSafety) -> Result<bool> {
    Ok(telemetry::telemetry_recipes().iter().any(|recipe| {
        policy.matches_recipe(recipe)
            && matches!(&recipe.admission,RecipeAdmission::BuiltinSafety(expected) if expected.as_ref()==policy)
    }))
}
pub fn telemetry_profile_selectors() -> Vec<RecipeSelector> {
    vec![
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational)),
        RecipeSelector::Collection(TelemetryCollection::Activity),
    ]
}
